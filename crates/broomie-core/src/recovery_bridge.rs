use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime};

use broomie_monitor::{SmartPredictiveReport, sample_smart_predictive_reports};
use broomie_platform::{ProcessInspector, StandardPaths};
use broomie_recovery::drives::partition::{parse_gpt, parse_mbr};
use broomie_recovery::drives::{detect_encryption_from_header, detect_partition_scheme};
use broomie_recovery::fs_meta::dir_tree::build_virtual_tree;
use broomie_recovery::fs_meta::{
    FilesystemKind, FreeExtentMap, detect_filesystem, finalize_metadata_candidates,
    scan_filesystem_metadata,
};
#[cfg(any(test, feature = "test-support"))]
use broomie_recovery::{
    AcrStitchReport, DdrescueMapRange, DdrescueMapfile, DdrescueProgress, DiskImageProgress,
    FileCorruptionReport, KeywordSearchHit, KeywordSearchReport, LostPartitionCandidate,
    LostPartitionStatus, MacbEventKind, MacbTimelineCluster, MacbTimelineEntry, MacbTimelineReport,
    Mp4RepairReport, PartitionConfidence, PartitionDiscoverySource, PreviewKind,
    RecoveryExportItemResult, SnapperChangeKind, SnapperDiffEntry, SnapperDiffReport,
    SnapperRollbackResult, SnapshotProvider, VirtualRaidInspection, build_bad_sector_heatmap,
};
use broomie_recovery::{
    AuditDeletionRef, AuditUndoSession, DdrescueOptions, DdrescuePhase, DdrescueRangeStatus,
    DdrescueSummary, DestinationCheck, DiskImageSummary, DriveEntry, DriveInspection,
    DriveSmartStatus, EMBEDDED_CARVING_RULES_TOML, EmptyTrashSummary, EncryptionStatus, Extent,
    ExternalCarvingMatcher, FillModeReport, LostPartitionReport, MediaCategory, MemorySource,
    NsrlBloomFilter, NsrlFilterReport, PartitionScheme, PreviewPayload, ReadAt, Recoverability,
    RecoveryCandidate, RecoveryError, RecoveryExportSummary, RecoveryScanConfig,
    RecoveryScanProgress, RecoveryScanSummary, RecoverySourceKind, RecoveryTier,
    RecoveryTimestamps, ScanCategories, ScanMode, SliceReadAt, SnapshotEntry, SnapshotInfo,
    SourceFile, TrashItem, TrashPermissionNotice, TrashScanReport, ValidationLevel,
    VirtualRaidReader, VirtualTreeNode, analyze_bad_sector_impact, browse_snapshot_dir,
    build_macb_timeline, carve_source_with_external_matcher, check_destination,
    correlate_audit_undo_sessions, create_ddrescue_image_with_thermal, create_disk_image,
    diff_snapper_snapshots, empty_linux_trash_roots, empty_macos_trash_roots, empty_trash,
    empty_windows_trash_roots, enforce_smart_recovery_gate, export_candidates,
    export_candidates_from_path, fill_bad_sectors_in_image, filter_known_good_candidates,
    format_gnu_mapfile, format_mactime_csv, generate_domain_mapfile_from_free_map, inspect_source,
    is_raw_block_device_path, list_drives, list_snapshots, load_external_carving_rules,
    parse_external_carving_rules, parse_gnu_mapfile, portable_name, preview_candidate,
    preview_candidate_from_path, probe_source_smart_status, repair_mp4_streaming,
    restore_snapshot_items, restore_trash_items, rollback_snapper_snapshot, scan_trash_items,
    search_lost_partitions_from_reader, search_unallocated_keywords,
    stitch_camera_video_acr_from_reader,
};
use broomie_storage::{
    AuditRecord, RecoveryCandidateFilter, RecoveryCandidateRecord, RecoverySessionRecord, StorageDb,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::engine::v14::{
    DEFAULT_UNLOCK_SESSION_TTL, UnlockedVolumeEntry, insert_unlocked_volume,
    insert_unlocked_volume_with_id, resolve_unlocked_volume,
};
use crate::error::{BroomieError, SafetyError};
use crate::events::{CoreCommand, CoreEvent, RecoverySessionSummary};
use crate::safety::SafetyGuard;

const PROGRESS_THROTTLE: Duration = Duration::from_millis(60);
const CANDIDATE_BATCH_SIZE: usize = 1024;
const AUDIT_UNDO_QUERY_LIMIT: usize = 2_000;
const MAX_SOURCE_HEX_BYTES: usize = 64 * 1024;
const PROBE_CACHE_TTL: Duration = Duration::from_secs(5);
const MAX_CACHED_INSPECTIONS: usize = 16;
const DDRESCUE_THERMAL_PROBE_INTERVAL: Duration = Duration::from_secs(2);
const DEFAULT_NSRL_MAX_HASH_BYTES: u64 = 64 * 1024 * 1024;
const MAX_DDRESCUE_MAPFILE_BYTES: u64 = 64 * 1024 * 1024;

static RECOVERY_SESSION_COUNTER: AtomicU64 = AtomicU64::new(1);

type FileFingerprint = (u64, Option<SystemTime>);
type SnapshotCacheSlot = Mutex<Option<(Instant, Vec<SnapshotInfo>)>>;
type InspectionCacheSlot = Mutex<HashMap<PathBuf, CachedInspectionEntry>>;
type RaidMemberBackingEntry = (Weak<dyn ReadAt>, Vec<PathBuf>);
type RaidMemberBackingMap = Mutex<HashMap<String, RaidMemberBackingEntry>>;
type ExternalMatcherSlot = RwLock<Option<Arc<ExternalCarvingMatcher>>>;

struct CachedInspectionEntry {
    captured_at: Instant,
    fingerprint: Option<FileFingerprint>,
    inspection: DriveInspection,
}

static SNAPSHOT_CACHE: OnceLock<SnapshotCacheSlot> = OnceLock::new();
static INSPECTION_CACHE: OnceLock<InspectionCacheSlot> = OnceLock::new();
static ACTIVE_EXTERNAL_MATCHER: OnceLock<ExternalMatcherSlot> = OnceLock::new();
static RAID_MEMBER_BACKING_PATHS: OnceLock<RaidMemberBackingMap> = OnceLock::new();

fn file_fingerprint(path: &Path) -> Option<(bool, FileFingerprint)> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.is_file(), (meta.len(), meta.modified().ok())))
}

fn list_snapshots_cached(force_refresh: bool) -> Result<Vec<SnapshotInfo>, BroomieError> {
    let cache = SNAPSHOT_CACHE.get_or_init(|| Mutex::new(None));
    if !force_refresh
        && let Ok(guard) = cache.lock()
        && let Some((captured_at, ref snaps)) = *guard
        && captured_at.elapsed() < PROBE_CACHE_TTL
    {
        return Ok(snaps.clone());
    }
    let fresh = list_snapshots()?;
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((Instant::now(), fresh.clone()));
    }
    Ok(fresh)
}

fn find_snapshot_by_id(snapshot_id: &str) -> Result<SnapshotInfo, BroomieError> {
    let cached = list_snapshots_cached(false)?;
    if let Some(found) = cached.into_iter().find(|s| s.id == snapshot_id) {
        return Ok(found);
    }
    let fresh = list_snapshots_cached(true)?;
    fresh
        .into_iter()
        .find(|s| s.id == snapshot_id)
        .ok_or_else(|| BroomieError::NotFound(format!("snapshot `{snapshot_id}` not found")))
}

fn store_cached_inspection(
    path: &Path,
    fingerprint: Option<FileFingerprint>,
    inspection: &DriveInspection,
) {
    let cache = INSPECTION_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= MAX_CACHED_INSPECTIONS && !guard.contains_key(path) {
            guard.clear();
        }
        guard.insert(
            path.to_path_buf(),
            CachedInspectionEntry {
                captured_at: Instant::now(),
                fingerprint,
                inspection: inspection.clone(),
            },
        );
    }
}

fn enrich_regular_image_fs_probes(path: &Path, inspection: &mut DriveInspection) {
    let Ok(source_file) = SourceFile::open(path) else {
        return;
    };
    let Ok(total_bytes) = source_file.len() else {
        return;
    };
    let source: Arc<dyn ReadAt> = Arc::new(source_file);

    if inspection.drive.filesystem.is_none()
        && let Ok(fs) = detect_filesystem(source.as_ref())
        && fs != FilesystemKind::Unknown
    {
        inspection.drive.filesystem = Some(fs.to_string());
    }

    for part in &mut inspection.partitions {
        if part.size_bytes > 0
            && part.start_offset < total_bytes
            && let Ok(slice) = SliceReadAt::new(
                Arc::clone(&source),
                part.start_offset,
                part.size_bytes.min(total_bytes - part.start_offset),
            )
            && let Ok(fs) = detect_filesystem(&slice)
            && fs != FilesystemKind::Unknown
        {
            part.filesystem_hint = Some(fs.to_string());
        }
    }

    if inspection.drive.filesystem.is_none() {
        inspection.drive.filesystem = if inspection.partitions.len() == 1 {
            inspection.partitions[0].filesystem_hint.clone()
        } else {
            inspection
                .partitions
                .iter()
                .find(|p| p.type_name != "EFI System" && p.filesystem_hint.is_some())
                .and_then(|p| p.filesystem_hint.clone())
                .or_else(|| {
                    inspection
                        .partitions
                        .iter()
                        .find_map(|p| p.filesystem_hint.clone())
                })
        };
    }
}

fn inspect_source_and_cache(path: &Path) -> Result<DriveInspection, BroomieError> {
    let fp_info = file_fingerprint(path);
    let fp = fp_info.map(|(_, fp)| fp);
    let mut inspection = inspect_source(path)?;
    let path_str = path.to_string_lossy();
    let is_regular_image = fp_info.is_some_and(|(is_file, _)| is_file)
        && !path_str.starts_with(r"\\.\")
        && !path_str.starts_with("/dev/");
    if is_regular_image {
        enrich_regular_image_fs_probes(path, &mut inspection);
    }
    if inspection.permission_notice.is_none() {
        store_cached_inspection(path, fp, &inspection);
    }
    Ok(inspection)
}

#[cfg(test)]
fn read_recovery_source_hex_with<F>(
    source_path: &Path,
    offset: u64,
    length: usize,
    read_fn: F,
) -> Result<Vec<u8>, BroomieError>
where
    F: FnOnce(&Path, u64, usize) -> Result<Vec<u8>, RecoveryError>,
{
    match read_fn(source_path, offset, length) {
        Ok(bytes) => Ok(bytes),
        Err(RecoveryError::PermissionDenied { .. }) if is_raw_block_device_path(source_path) => {
            Ok(Vec::new())
        }
        Err(err) => Err(err.into()),
    }
}

fn inspect_for_recovery_scan(path: &Path) -> Result<DriveInspection, BroomieError> {
    let fp_info = file_fingerprint(path);
    let current_fp = fp_info.map(|(_, fp)| fp);
    let cache = INSPECTION_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(entry) = guard.get(path)
        && entry.captured_at.elapsed() < PROBE_CACHE_TTL
        && entry.fingerprint == current_fp
    {
        return Ok(entry.inspection.clone());
    }

    let path_str = path.to_string_lossy();
    let is_regular_image = fp_info.is_some_and(|(is_file, _)| is_file)
        && !path_str.starts_with(r"\\.\")
        && !path_str.starts_with("/dev/");

    if is_regular_image {
        // Regular image files never appear in `list_drives()`, so inspect header, partition table,
        // and filesystem signatures directly without triggering a host-wide physical-drive probe.
        let source_file = SourceFile::open(path)?;
        let total_bytes = source_file.len()?;
        let sector_size = source_file.sector_size();
        let source: Arc<dyn ReadAt> = Arc::new(source_file);
        let probe_len = usize::try_from(total_bytes.min(256 * 1024)).unwrap_or(256 * 1024);
        let mut buf = vec![0u8; probe_len];
        let n = source.read_at(0, &mut buf)?;
        let header = &buf[..n];
        let encryption = detect_encryption_from_header(header);
        let scheme = detect_partition_scheme(header, sector_size);
        let mut partitions = match scheme {
            PartitionScheme::Gpt => parse_gpt(header, sector_size).unwrap_or_default(),
            PartitionScheme::Mbr => parse_mbr(header).unwrap_or_default(),
            PartitionScheme::Superfloppy | PartitionScheme::Unknown => Vec::new(),
        };

        let root_fs = detect_filesystem(source.as_ref())
            .ok()
            .filter(|fs| *fs != FilesystemKind::Unknown)
            .map(|fs| fs.to_string());

        for part in &mut partitions {
            if part.size_bytes > 0
                && part.start_offset < total_bytes
                && let Ok(slice) = SliceReadAt::new(
                    Arc::clone(&source),
                    part.start_offset,
                    part.size_bytes.min(total_bytes - part.start_offset),
                )
                && let Ok(fs) = detect_filesystem(&slice)
                && fs != FilesystemKind::Unknown
            {
                part.filesystem_hint = Some(fs.to_string());
            }
        }

        let filesystem = root_fs.or_else(|| {
            if partitions.len() == 1 {
                partitions[0].filesystem_hint.clone()
            } else {
                partitions
                    .iter()
                    .find(|p| p.type_name != "EFI System" && p.filesystem_hint.is_some())
                    .and_then(|p| p.filesystem_hint.clone())
                    .or_else(|| partitions.iter().find_map(|p| p.filesystem_hint.clone()))
            }
        });

        let inspection = DriveInspection {
            drive: DriveEntry {
                id: path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.display().to_string()),
                name: path.display().to_string(),
                device_path: path.to_path_buf(),
                mount_points: Vec::new(),
                total_bytes,
                sector_size,
                filesystem,
                removable: false,
                is_ssd: None,
                is_system_volume: false,
                encryption,
                scheme,
            },
            partitions,
            header_hex: None,
            warnings: Vec::new(),
            free_bytes_estimate: None,
            permission_notice: None,
        };
        store_cached_inspection(path, current_fp, &inspection);
        return Ok(inspection);
    }

    inspect_source_and_cache(path)
}

fn empty_isolated_test_trash_dirs(
    trash_dirs: &[PathBuf],
    dry_run: bool,
) -> Result<EmptyTrashSummary, RecoveryError> {
    let mut linux_dirs = Vec::new();
    let mut windows_sid_dirs = Vec::new();
    let mut macos_dirs = Vec::new();

    for dir in trash_dirs {
        let has_linux_layout = dir.join("files").is_dir()
            || dir.join("info").is_dir()
            || dir.join("expunged").is_dir();
        let is_win_recycle = dir
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("$Recycle.Bin"))
            || dir
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("$Recycle.Bin"));
        let is_macos_trash = dir
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n == ".Trash");

        if has_linux_layout {
            linux_dirs.push(dir.clone());
        } else if is_win_recycle {
            if dir
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("$Recycle.Bin"))
                && let Ok(entries) = std::fs::read_dir(dir)
            {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        windows_sid_dirs.push(p);
                    }
                }
            } else {
                windows_sid_dirs.push(dir.clone());
            }
        } else if is_macos_trash {
            macos_dirs.push(dir.clone());
        } else {
            linux_dirs.push(dir.clone());
        }
    }

    let mut combined = EmptyTrashSummary {
        dry_run,
        ..Default::default()
    };

    if !linux_dirs.is_empty() {
        let sub = empty_linux_trash_roots(&linux_dirs, dry_run)?;
        merge_empty_trash_summary(&mut combined, sub);
    }
    if !windows_sid_dirs.is_empty() {
        let sub = empty_windows_trash_roots(&windows_sid_dirs, dry_run)?;
        merge_empty_trash_summary(&mut combined, sub);
    }
    for dir in &macos_dirs {
        let sub = empty_macos_trash_roots(Some(dir), &[], dry_run)?;
        merge_empty_trash_summary(&mut combined, sub);
    }

    Ok(combined)
}

fn merge_empty_trash_summary(dst: &mut EmptyTrashSummary, src: EmptyTrashSummary) {
    dst.items_removed = dst.items_removed.saturating_add(src.items_removed);
    dst.bytes_freed = dst.bytes_freed.saturating_add(src.bytes_freed);
    dst.failed_count = dst.failed_count.saturating_add(src.failed_count);
    dst.errors.extend(src.errors);
    dst.permission_notices.extend(src.permission_notices);
    for root in src.trash_roots {
        if !dst.trash_roots.contains(&root) {
            dst.trash_roots.push(root);
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredExtentsPayload {
    extents: Vec<Extent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resident_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    extension: Option<String>,
}

fn extract_synthetic_session_id(source_path: &Path) -> Option<&str> {
    let raw = source_path.to_str()?;
    raw.strip_prefix("unlocked://")
        .or_else(|| raw.strip_prefix("raid://"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn register_raid_member_paths(
    session_id: &str,
    reader_weak: Weak<dyn ReadAt>,
    member_paths: Vec<PathBuf>,
) {
    let map = RAID_MEMBER_BACKING_PATHS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut guard) = map.lock() {
        guard.retain(|_, (weak, _)| weak.strong_count() > 0);
        guard.insert(session_id.to_string(), (reader_weak, member_paths));
    }
}

fn lookup_raid_member_paths(session_id: &str, reader: &Arc<dyn ReadAt>) -> Option<Vec<PathBuf>> {
    let map = RAID_MEMBER_BACKING_PATHS.get_or_init(|| Mutex::new(HashMap::new()));
    let guard = map.lock().ok()?;
    let (weak, paths) = guard.get(session_id)?;
    let upgraded = weak.upgrade()?;
    if Arc::ptr_eq(&upgraded, reader) && !paths.is_empty() {
        Some(paths.clone())
    } else {
        None
    }
}

struct ResolvedRecoverySource {
    reader: Arc<dyn ReadAt>,
    sector_size: u32,
    backing_paths: Vec<PathBuf>,
}

fn resolve_recovery_reader(
    source_path: &Path,
    unlocked_session_id: Option<&str>,
    unlocked_volumes: &Mutex<HashMap<String, UnlockedVolumeEntry>>,
) -> Result<ResolvedRecoverySource, BroomieError> {
    let explicit_sid = unlocked_session_id.map(str::trim).filter(|s| !s.is_empty());
    let synthetic_sid = extract_synthetic_session_id(source_path);
    if let Some(sid) = explicit_sid.or(synthetic_sid) {
        let (reader, sector_size, orig_path) = resolve_unlocked_volume(unlocked_volumes, sid)?;
        let backing_paths = lookup_raid_member_paths(sid, &reader).unwrap_or_else(|| {
            if extract_synthetic_session_id(&orig_path).is_some() {
                Vec::new()
            } else {
                vec![orig_path]
            }
        });
        return Ok(ResolvedRecoverySource {
            reader,
            sector_size,
            backing_paths,
        });
    }
    let source = SourceFile::open(source_path)?;
    let sector_size = source.sector_size();
    Ok(ResolvedRecoverySource {
        reader: Arc::new(source),
        sector_size,
        backing_paths: vec![source_path.to_path_buf()],
    })
}

fn enforce_destination_separate(
    backing_paths: &[PathBuf],
    dest_dir: &Path,
    allow_unknown_destination: bool,
) -> Result<(), BroomieError> {
    if backing_paths.is_empty() {
        if !allow_unknown_destination {
            return Err(BroomieError::Recovery(RecoveryError::UnknownDestination {
                source_path: PathBuf::from("raid://virtual"),
                dest: dest_dir.to_path_buf(),
                reason: "no backing physical/image paths recorded for recovery source".to_string(),
            }));
        }
        return Ok(());
    }

    let mut first_unknown: Option<(PathBuf, String)> = None;
    for src in backing_paths {
        match check_destination(src, dest_dir) {
            DestinationCheck::Separate => {}
            DestinationCheck::SameDrive { reason } => {
                return Err(BroomieError::Recovery(
                    RecoveryError::SameDriveDestination {
                        source_path: src.clone(),
                        dest: dest_dir.to_path_buf(),
                        reason,
                    },
                ));
            }
            DestinationCheck::Unknown { reason } => {
                if first_unknown.is_none() {
                    first_unknown = Some((src.clone(), reason));
                }
            }
        }
    }
    if !allow_unknown_destination && let Some((src, reason)) = first_unknown {
        return Err(BroomieError::Recovery(RecoveryError::UnknownDestination {
            source_path: src,
            dest: dest_dir.to_path_buf(),
            reason,
        }));
    }
    Ok(())
}

fn check_destination_for_source(
    source_path: &Path,
    dest_dir: &Path,
    unlocked_volumes: &Mutex<HashMap<String, UnlockedVolumeEntry>>,
) -> DestinationCheck {
    if let Some(sid) = extract_synthetic_session_id(source_path)
        && let Ok((reader, _, orig_path)) = resolve_unlocked_volume(unlocked_volumes, sid)
    {
        let backing_paths = lookup_raid_member_paths(sid, &reader).unwrap_or_else(|| {
            if extract_synthetic_session_id(&orig_path).is_some() {
                Vec::new()
            } else {
                vec![orig_path]
            }
        });
        if backing_paths.is_empty() {
            return check_destination(source_path, dest_dir);
        }
        let mut first_unknown: Option<String> = None;
        for src in &backing_paths {
            match check_destination(src, dest_dir) {
                DestinationCheck::Separate => {}
                same @ DestinationCheck::SameDrive { .. } => return same,
                DestinationCheck::Unknown { reason } => {
                    if first_unknown.is_none() {
                        first_unknown = Some(reason);
                    }
                }
            }
        }
        return match first_unknown {
            Some(reason) => DestinationCheck::Unknown { reason },
            None => DestinationCheck::Separate,
        };
    }
    check_destination(source_path, dest_dir)
}

fn reload_active_external_matcher(user_path: Option<&Path>) -> Result<usize, BroomieError> {
    let rules = load_external_carving_rules(user_path)?;
    let count = rules.len();
    let compiled = Arc::new(ExternalCarvingMatcher::compile(rules)?);
    let slot = ACTIVE_EXTERNAL_MATCHER.get_or_init(|| RwLock::new(None));
    let mut guard = slot
        .write()
        .map_err(|_| BroomieError::Other("external carving matcher lock poisoned".to_string()))?;
    *guard = Some(compiled);
    Ok(count)
}

fn current_external_matcher() -> Result<Arc<ExternalCarvingMatcher>, BroomieError> {
    let slot = ACTIVE_EXTERNAL_MATCHER.get_or_init(|| RwLock::new(None));
    {
        let guard = slot.read().map_err(|_| {
            BroomieError::Other("external carving matcher lock poisoned".to_string())
        })?;
        if let Some(ref matcher) = *guard {
            return Ok(Arc::clone(matcher));
        }
    }

    let rules = match load_external_carving_rules(None) {
        Ok(r) => r,
        Err(err) => {
            tracing::warn!(%err, "failed to load default user carving_rules.toml override; using embedded rules");
            parse_external_carving_rules(EMBEDDED_CARVING_RULES_TOML).unwrap_or_default()
        }
    };
    let compiled = Arc::new(ExternalCarvingMatcher::compile(rules)?);
    let mut guard = slot
        .write()
        .map_err(|_| BroomieError::Other("external carving matcher lock poisoned".to_string()))?;
    if let Some(ref existing) = *guard {
        Ok(Arc::clone(existing))
    } else {
        *guard = Some(Arc::clone(&compiled));
        Ok(compiled)
    }
}

fn ensure_unencrypted_header(reader: &dyn ReadAt, is_partition: bool) -> Result<(), RecoveryError> {
    let mut head = [0u8; 8192];
    let n = reader.read_exact_or_eof(0, &mut head)?;
    let scope = if is_partition { "partition" } else { "volume" };
    match detect_encryption_from_header(&head[..n]) {
        EncryptionStatus::Luks { version } => Err(RecoveryError::EncryptedVolume {
            provider: format!("LUKS{version}"),
            hint: if is_partition {
                "Unlock the LUKS partition first and scan the unlocked /dev/mapper/<name> device."
                    .to_string()
            } else {
                "Unlock the LUKS container first (e.g. `cryptsetup open`) and scan the unlocked /dev/mapper/<name> device.".to_string()
            },
        }),
        EncryptionStatus::BitLocker => Err(RecoveryError::EncryptedVolume {
            provider: "BitLocker".to_string(),
            hint: format!("Unlock the BitLocker {scope} first and scan the decrypted volume."),
        }),
        EncryptionStatus::FileVault => Err(RecoveryError::EncryptedVolume {
            provider: "FileVault".to_string(),
            hint: "Unlock the APFS FileVault volume before scanning.".to_string(),
        }),
        EncryptionStatus::Unencrypted | EncryptionStatus::DmCrypt | EncryptionStatus::Unknown => {
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_reader_with_external_matcher<P, C>(
    reader: &dyn ReadAt,
    sector_size: u32,
    config: &RecoveryScanConfig,
    start_offset: u64,
    external_matcher: &ExternalCarvingMatcher,
    cancel: &CancellationToken,
    mut on_progress: P,
    mut on_candidate: C,
) -> Result<RecoveryScanSummary, RecoveryError>
where
    P: FnMut(RecoveryScanProgress),
    C: FnMut(&RecoveryCandidate),
{
    let total_bytes = reader.len()?;
    let mut next_id = 1u64;

    on_progress(RecoveryScanProgress {
        phase: "metadata".to_string(),
        bytes_scanned: 0,
        total_bytes,
        candidates_found: 0,
        bad_sector_ranges: 0,
    });

    let mut meta_scan =
        scan_filesystem_metadata(reader, &mut next_id, config.include_resident_data, cancel)?;
    let virtual_tree = finalize_metadata_candidates(&mut meta_scan, reader);

    let mut candidates: Vec<RecoveryCandidate> = meta_scan
        .candidates
        .into_iter()
        .filter(|c| config.categories.contains(c.category))
        .collect();

    if let Some(cap) = config.max_candidates {
        candidates.truncate(cap);
    }

    let mut existing_offsets = HashSet::with_capacity(candidates.len());
    for cand in &candidates {
        if cand.offset > 0 {
            existing_offsets.insert(cand.offset);
        }
        if start_offset == 0 || cand.offset >= start_offset {
            on_candidate(cand);
        }
    }

    if start_offset > 0 {
        candidates.retain(|c| c.offset >= start_offset);
    }

    let mut warnings = meta_scan.warnings;
    if config.mode == ScanMode::UnusedOnly
        && meta_scan.free_map.is_none()
        && meta_scan.filesystem != FilesystemKind::Unknown
    {
        warnings.push(
            "Allocation bitmap unavailable; UnusedOnly mode refused to fall back to FullRaw."
                .to_string(),
        );
    } else if config.mode == ScanMode::UnusedOnly && meta_scan.filesystem == FilesystemKind::Unknown
    {
        warnings.push(
            "Raw/unformatted image in UnusedOnly mode: choose ScanMode::FullRaw to carve raw signatures."
                .to_string(),
        );
    }

    let remaining_cap = config
        .max_candidates
        .map(|cap| cap.saturating_sub(candidates.len()));
    let mut carve_config = config.clone();
    carve_config.max_candidates = remaining_cap;

    let carve_out = carve_source_with_external_matcher(
        reader,
        sector_size,
        &carve_config,
        meta_scan.free_map.as_ref(),
        &existing_offsets,
        &mut next_id,
        start_offset,
        external_matcher,
        cancel,
        &mut on_progress,
        &mut on_candidate,
    )?;

    candidates.extend(carve_out.candidates);

    Ok(RecoveryScanSummary {
        source_path: config.source_path.clone(),
        source_kind: config.source_kind,
        filesystem: meta_scan.filesystem.to_string(),
        mode: config.mode,
        total_bytes,
        bytes_scanned: carve_out.bytes_scanned,
        candidates,
        virtual_tree,
        bad_ranges: carve_out.bad_ranges,
        warnings,
        cancelled: cancel.is_cancelled() || carve_out.cancelled,
    })
}

fn is_volume_or_raw_block_device(path: &Path, source_kind: RecoverySourceKind) -> bool {
    if source_kind == RecoverySourceKind::Volume || is_raw_block_device_path(path) {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if let Ok(meta) = std::fs::metadata(path)
            && meta.file_type().is_block_device()
        {
            return true;
        }
    }
    false
}

fn enforce_smart_gate_with_probe<F>(
    source_path: &Path,
    source_kind: RecoverySourceKind,
    allow_failing_drive: bool,
    probe_fn: F,
) -> Result<(), RecoveryError>
where
    F: FnOnce(&Path) -> DriveSmartStatus,
{
    if is_volume_or_raw_block_device(source_path, source_kind) {
        let smart_status = probe_fn(source_path);
        enforce_smart_recovery_gate(source_path, &smart_status, allow_failing_drive)?;
    }
    Ok(())
}

fn map_failing_drive_error(source: PathBuf, reasons: &[String]) -> (String, BroomieError) {
    let detail = if reasons.is_empty() {
        "predictive S.M.A.R.T. failure detected".to_string()
    } else {
        reasons.join("; ")
    };
    let msg = format!(
        "S.M.A.R.T. safety gate blocked direct recovery scan on failing drive `{}` ({detail}). Create a sector-by-sector .img disk image first (CreateDiskImage), or re-run with explicit override (`allow_failing_drive = true`).",
        source.display()
    );
    let err = BroomieError::SafetyViolation(SafetyError::InvalidPath {
        path: source,
        reason: msg.clone(),
    });
    (msg, err)
}

fn read_bounded_mapfile_string(path: &Path) -> Result<String, BroomieError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(BroomieError::Recovery(RecoveryError::UnsafeTargetPath {
            path: path.to_path_buf(),
            reason: "ddrescue mapfile must be a regular non-symlink file".to_string(),
        }));
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits());
    }
    let file = opts.open(path)?;
    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() {
        return Err(BroomieError::Recovery(RecoveryError::UnsafeTargetPath {
            path: path.to_path_buf(),
            reason: "ddrescue mapfile must be a regular file".to_string(),
        }));
    }
    if opened_meta.len() > MAX_DDRESCUE_MAPFILE_BYTES {
        return Err(BroomieError::Recovery(RecoveryError::InvalidFormat(
            format!(
                "ddrescue mapfile `{}` exceeds {MAX_DDRESCUE_MAPFILE_BYTES} byte cap",
                path.display()
            ),
        )));
    }

    let mut raw = Vec::new();
    let mut limited = std::io::Read::take(file, MAX_DDRESCUE_MAPFILE_BYTES + 1);
    std::io::Read::read_to_end(&mut limited, &mut raw)?;
    if raw.len() as u64 > MAX_DDRESCUE_MAPFILE_BYTES {
        return Err(BroomieError::Recovery(RecoveryError::InvalidFormat(
            format!(
                "ddrescue mapfile `{}` exceeds {MAX_DDRESCUE_MAPFILE_BYTES} byte cap",
                path.display()
            ),
        )));
    }

    String::from_utf8(raw).map_err(|e| {
        BroomieError::Recovery(RecoveryError::InvalidFormat(format!(
            "ddrescue mapfile `{}` is not valid UTF-8: {e}",
            path.display()
        )))
    })
}

fn load_all_session_candidates(
    db: &StorageDb,
    session_id: &str,
) -> Result<Vec<RecoveryCandidate>, BroomieError> {
    const PAGE_SIZE: usize = 5_000;
    let filter = RecoveryCandidateFilter::default();
    let mut out = Vec::new();
    let mut after_id: Option<i64> = None;
    loop {
        let page = db.list_recovery_candidates_keyset(session_id, &filter, after_id, PAGE_SIZE)?;
        let count = page.len();
        let next_after = page.last().and_then(|rec| rec.id);
        out.extend(page.into_iter().map(record_to_candidate));
        if count < PAGE_SIZE {
            break;
        }
        match next_after {
            Some(id) if Some(id) != after_id => after_id = Some(id),
            _ => break,
        }
    }
    Ok(out)
}

fn inspect_reader_source(
    source_path: &Path,
    source: Arc<dyn ReadAt>,
    sector_size: u32,
) -> Result<DriveInspection, BroomieError> {
    let total_bytes = source.len()?;
    let probe_len = usize::try_from(total_bytes.min(256 * 1024)).unwrap_or(256 * 1024);
    let mut buf = vec![0u8; probe_len];
    let n = source.read_at(0, &mut buf)?;
    let header = &buf[..n];
    let encryption = detect_encryption_from_header(header);
    let scheme = detect_partition_scheme(header, sector_size);
    let mut partitions = match scheme {
        PartitionScheme::Gpt => parse_gpt(header, sector_size).unwrap_or_default(),
        PartitionScheme::Mbr => parse_mbr(header).unwrap_or_default(),
        PartitionScheme::Superfloppy | PartitionScheme::Unknown => Vec::new(),
    };

    let root_fs = detect_filesystem(source.as_ref())
        .ok()
        .filter(|fs| *fs != FilesystemKind::Unknown)
        .map(|fs| fs.to_string());

    for part in &mut partitions {
        if part.size_bytes > 0
            && part.start_offset < total_bytes
            && let Ok(slice) = SliceReadAt::new(
                Arc::clone(&source),
                part.start_offset,
                part.size_bytes.min(total_bytes - part.start_offset),
            )
            && let Ok(fs) = detect_filesystem(&slice)
            && fs != FilesystemKind::Unknown
        {
            part.filesystem_hint = Some(fs.to_string());
        }
    }

    let filesystem = root_fs.or_else(|| {
        if partitions.len() == 1 {
            partitions[0].filesystem_hint.clone()
        } else {
            partitions
                .iter()
                .find(|p| p.type_name != "EFI System" && p.filesystem_hint.is_some())
                .and_then(|p| p.filesystem_hint.clone())
                .or_else(|| partitions.iter().find_map(|p| p.filesystem_hint.clone()))
        }
    });

    Ok(DriveInspection {
        drive: DriveEntry {
            id: source_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| source_path.display().to_string()),
            name: source_path.display().to_string(),
            device_path: source_path.to_path_buf(),
            mount_points: Vec::new(),
            total_bytes,
            sector_size,
            filesystem,
            removable: false,
            is_ssd: None,
            is_system_volume: false,
            encryption,
            scheme,
        },
        partitions,
        header_hex: None,
        warnings: Vec::new(),
        free_bytes_estimate: None,
        permission_notice: None,
    })
}

/// Executes recovery-domain [`CoreCommand`] variants for [`crate::RealCoreBackend`].
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn execute_real_recovery_command(
    cmd: CoreCommand,
    paths: &StandardPaths,
    storage: Option<Arc<StorageDb>>,
    read_only: bool,
    guard: &SafetyGuard,
    inspector: Arc<dyn ProcessInspector>,
    helper_opt_in_enabled: bool,
    config_nsrl_bloom_path: Option<PathBuf>,
    config_ddrescue_thermal_pause_celsius: Option<i32>,
    unlocked_volumes: Arc<Mutex<HashMap<String, UnlockedVolumeEntry>>>,
    events: &mpsc::Sender<CoreEvent>,
    cancel: &CancellationToken,
) -> Result<(), BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }

    match cmd {
        CoreCommand::ScanTrashAndAuditUndo => {
            let outcome = tokio::task::spawn_blocking(move || {
                scan_trash_and_audit_undo_with_scanner(storage.as_deref(), scan_trash_items)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("trash undo scan join error: {e}")))??;

            emit_event(
                events,
                CoreEvent::TrashUndoReady {
                    sessions: outcome.sessions,
                    items: outcome.items,
                    permission_notices: outcome.permission_notices,
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::EmptyTrash { dry_run } => {
            if !dry_run && read_only {
                return Err(BroomieError::Other("backend is read-only".to_string()));
            }
            let is_real_home = paths.is_real_home();
            let trash_dirs = paths.trash_dirs.clone();
            let storage_for_audit = storage.clone();

            let summary = match tokio::task::spawn_blocking(
                move || -> Result<EmptyTrashSummary, BroomieError> {
                    let mut summary = if is_real_home {
                        #[cfg_attr(not(target_os = "windows"), allow(unused_mut))]
                        let mut direct = empty_trash(dry_run)?;
                        #[cfg(target_os = "windows")]
                        if !dry_run {
                            // Fall back to `trash::os_limited::purge_all` if shell Recycle Bin entries remain.
                            if let Ok(remaining) = trash::os_limited::list()
                                && !remaining.is_empty()
                            {
                                let extra_count = remaining.len();
                                match trash::os_limited::purge_all(remaining) {
                                    Ok(()) => {
                                        direct.items_removed =
                                            direct.items_removed.saturating_add(extra_count);
                                        direct.failed_count = 0;
                                        direct.errors.clear();
                                    }
                                    Err(err) => {
                                        direct.failed_count =
                                            direct.failed_count.saturating_add(extra_count);
                                        direct.errors.push(broomie_recovery::TrashEmptyError {
                                            path: PathBuf::from("$Recycle.Bin"),
                                            error: err.to_string(),
                                        });
                                    }
                                }
                            }
                        }
                        direct
                    } else {
                        empty_isolated_test_trash_dirs(&trash_dirs, dry_run)?
                    };

                    if !dry_run && let Some(db) = storage_for_audit.as_deref() {
                        let target_path = summary
                            .trash_roots
                            .first()
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "os_trash".to_string());
                        let outcome = if summary.failed_count == 0 {
                            "Emptied"
                        } else if summary.items_removed > 0 {
                            "PartialFailure"
                        } else {
                            "Failed"
                        };
                        let error_msg = summary
                            .errors
                            .first()
                            .map(|e| format!("{}: {}", e.path.display(), e.error));
                        let record = AuditRecord {
                            id: None,
                            session_id: format!("empty-trash-{}", Utc::now().timestamp_millis()),
                            timestamp: Utc::now(),
                            cleaner_id: "recovery.empty_trash".to_string(),
                            path: target_path,
                            size_bytes: summary.bytes_freed,
                            deletion_mode: "Permanent".to_string(),
                            risk_level: "Danger".to_string(),
                            outcome: outcome.to_string(),
                            error_msg,
                        };
                        if let Err(err) = db.record_audit(&record) {
                            tracing::warn!(%err, "failed to record empty trash audit entry");
                        }
                    }

                    // Keep response compact yet deterministic.
                    summary.errors.shrink_to_fit();
                    Ok(summary)
                },
            )
            .await
            .map_err(|e| BroomieError::Other(format!("empty trash join error: {e}")))?
            {
                Ok(summary) => summary,
                Err(err) => {
                    let err_str = err.to_string();
                    crate::engine::v13::maybe_emit_failure_locks(
                        "EmptyTrash",
                        paths.trash_dirs.clone(),
                        &[err_str.as_str()],
                        events,
                        inspector.clone(),
                        helper_opt_in_enabled,
                        read_only,
                    )
                    .await;
                    return Err(err);
                }
            };

            let lock_err_paths: Vec<PathBuf> = summary
                .errors
                .iter()
                .filter(|e| crate::engine::v13::is_lock_related_error_message(&e.error))
                .map(|e| e.path.clone())
                .collect();
            let lock_err_msgs: Vec<String> =
                summary.errors.iter().map(|e| e.error.clone()).collect();

            emit_event(events, CoreEvent::TrashEmptied(summary)).await;
            if !lock_err_paths.is_empty() {
                let lock_err_refs: Vec<&str> = lock_err_msgs.iter().map(String::as_str).collect();
                crate::engine::v13::maybe_emit_failure_locks(
                    "EmptyTrash",
                    lock_err_paths,
                    &lock_err_refs,
                    events,
                    inspector,
                    helper_opt_in_enabled,
                    read_only,
                )
                .await;
            }
            Ok(())
        }

        CoreCommand::RestoreTrashItems {
            item_ids,
            dest_dir,
            conflict_policy,
            dry_run,
        } => {
            if !dry_run && read_only {
                return Err(BroomieError::Other("backend is read-only".to_string()));
            }
            let guard_owned = guard.clone();
            let dest_dir_for_locks = dest_dir.clone();
            let summary = match tokio::task::spawn_blocking(
                move || -> Result<RecoveryExportSummary, BroomieError> {
                    if let Some(ref dir) = dest_dir {
                        guard_owned.validate_recovery_target(dir)?;
                    }

                    if item_ids.is_empty() {
                        return Ok(RecoveryExportSummary {
                            total_requested: 0,
                            succeeded: 0,
                            skipped: 0,
                            failed: 0,
                            bytes_written: 0,
                            dry_run,
                            items: Vec::new(),
                        });
                    }

                    let summary = restore_trash_items_with_scanner(
                        &item_ids,
                        dest_dir.as_deref(),
                        conflict_policy,
                        dry_run,
                        &guard_owned,
                        scan_trash_items,
                    )?;
                    Ok(summary)
                },
            )
            .await
            .map_err(|e| BroomieError::Other(format!("restore trash join error: {e}")))?
            {
                Ok(summary) => summary,
                Err(err) => {
                    let err_str = err.to_string();
                    let mut fallback_paths = paths.trash_dirs.clone();
                    if let Some(ref d) = dest_dir_for_locks {
                        fallback_paths.push(d.clone());
                    }
                    crate::engine::v13::maybe_emit_failure_locks(
                        "RestoreTrashItems",
                        fallback_paths,
                        &[err_str.as_str()],
                        events,
                        inspector.clone(),
                        helper_opt_in_enabled,
                        read_only,
                    )
                    .await;
                    return Err(err);
                }
            };

            let lock_err_paths: Vec<PathBuf> = summary
                .items
                .iter()
                .filter(|item| {
                    item.error
                        .as_deref()
                        .is_some_and(crate::engine::v13::is_lock_related_error_message)
                })
                .filter_map(|item| {
                    item.destination.clone().or_else(|| {
                        let p = PathBuf::from(&item.source_desc);
                        p.is_absolute()
                            .then_some(p)
                            .or_else(|| dest_dir_for_locks.clone())
                    })
                })
                .collect();
            let lock_err_msgs: Vec<String> = summary
                .items
                .iter()
                .filter_map(|item| item.error.clone())
                .collect();

            emit_event(events, CoreEvent::RecoveryExportCompleted(summary)).await;
            if !lock_err_paths.is_empty() {
                let lock_err_refs: Vec<&str> = lock_err_msgs.iter().map(String::as_str).collect();
                crate::engine::v13::maybe_emit_failure_locks(
                    "RestoreTrashItems",
                    lock_err_paths,
                    &lock_err_refs,
                    events,
                    inspector,
                    helper_opt_in_enabled,
                    read_only,
                )
                .await;
            }
            Ok(())
        }

        CoreCommand::ListSnapshots => {
            let snapshots = tokio::task::spawn_blocking(|| list_snapshots_cached(true))
                .await
                .map_err(|e| BroomieError::Other(format!("list snapshots join error: {e}")))??;
            emit_event(events, CoreEvent::SnapshotsReady(snapshots)).await;
            Ok(())
        }

        CoreCommand::BrowseSnapshotDir {
            snapshot_id,
            rel_path,
        } => {
            let snap_id_bg = snapshot_id.clone();
            let rel_bg = rel_path.clone();
            let entries =
                tokio::task::spawn_blocking(move || -> Result<Vec<SnapshotEntry>, BroomieError> {
                    let snap = find_snapshot_by_id(&snap_id_bg)?;
                    Ok(browse_snapshot_dir(&snap.root_path, &rel_bg)?)
                })
                .await
                .map_err(|e| BroomieError::Other(format!("browse snapshot join error: {e}")))??;

            emit_event(
                events,
                CoreEvent::SnapshotEntriesReady {
                    snapshot_id,
                    rel_path,
                    entries,
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::RestoreSnapshotItems {
            snapshot_id,
            rel_paths,
            dest_dir,
            conflict_policy,
            dry_run,
        } => {
            if !dry_run && read_only {
                return Err(BroomieError::Other("backend is read-only".to_string()));
            }
            let guard_owned = guard.clone();
            let summary = tokio::task::spawn_blocking(
                move || -> Result<RecoveryExportSummary, BroomieError> {
                    guard_owned.validate_recovery_target(&dest_dir)?;
                    for rel in &rel_paths {
                        if let Some(leaf) = rel.file_name() {
                            let target = dest_dir.join(portable_name(&leaf.to_string_lossy()));
                            guard_owned.validate_recovery_target(&target)?;
                        }
                    }

                    let snap = find_snapshot_by_id(&snapshot_id)?;

                    let forbidden = guard_owned.recovery_forbidden_prefixes();
                    Ok(restore_snapshot_items(
                        &snap.root_path,
                        &rel_paths,
                        &dest_dir,
                        conflict_policy,
                        dry_run,
                        &forbidden,
                    )?)
                },
            )
            .await
            .map_err(|e| BroomieError::Other(format!("restore snapshot join error: {e}")))??;

            emit_event(events, CoreEvent::RecoveryExportCompleted(summary)).await;
            Ok(())
        }

        CoreCommand::ListRecoveryDrives => {
            let drives = tokio::task::spawn_blocking(list_drives)
                .await
                .map_err(|e| BroomieError::Other(format!("list drives join error: {e}")))??;
            emit_event(events, CoreEvent::RecoveryDrivesReady(drives)).await;
            Ok(())
        }

        CoreCommand::InspectRecoverySource {
            source_path,
            unlocked_session_id,
        } => {
            let inspection = tokio::task::spawn_blocking(move || {
                let explicit_sid = unlocked_session_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let synthetic_sid = extract_synthetic_session_id(&source_path);
                if let Some(sid) = explicit_sid.or(synthetic_sid) {
                    let (reader, sector_size, _) = resolve_unlocked_volume(&unlocked_volumes, sid)?;
                    inspect_reader_source(&source_path, reader, sector_size)
                } else {
                    inspect_source_and_cache(&source_path)
                }
            })
            .await
            .map_err(|e| BroomieError::Other(format!("inspect source join error: {e}")))??;
            emit_event(
                events,
                CoreEvent::DriveInspectionReady(Box::new(inspection)),
            )
            .await;
            Ok(())
        }

        CoreCommand::ReadRecoverySourceHex {
            source_path,
            offset,
            length,
        } => {
            let src_bg = source_path.clone();
            let bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, BroomieError> {
                let resolved = match resolve_recovery_reader(&src_bg, None, &unlocked_volumes) {
                    Ok(r) => r,
                    Err(BroomieError::Recovery(RecoveryError::PermissionDenied { .. }))
                        if is_raw_block_device_path(&src_bg) =>
                    {
                        return Ok(Vec::new());
                    }
                    Err(err) => return Err(err),
                };
                let clamped = length.min(MAX_SOURCE_HEX_BYTES);
                if clamped == 0 {
                    return Ok(Vec::new());
                }
                let mut buf = vec![0u8; clamped];
                match resolved.reader.read_exact_or_eof(offset, &mut buf) {
                    Ok(n) => {
                        buf.truncate(n);
                        Ok(buf)
                    }
                    Err(err)
                        if err.kind() == std::io::ErrorKind::PermissionDenied
                            && is_raw_block_device_path(&src_bg) =>
                    {
                        Ok(Vec::new())
                    }
                    Err(err) => Err(err.into()),
                }
            })
            .await
            .map_err(|e| BroomieError::Other(format!("read source hex join error: {e}")))??;

            emit_event(
                events,
                CoreEvent::RecoverySourceHexReady {
                    source_path,
                    offset,
                    bytes,
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::CheckRecoveryDestination {
            source_path,
            dest_dir,
        } => {
            let src_bg = source_path.clone();
            let dst_bg = dest_dir.clone();
            let check = tokio::task::spawn_blocking(move || {
                check_destination_for_source(&src_bg, &dst_bg, &unlocked_volumes)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("check destination join error: {e}")))?;
            emit_event(
                events,
                CoreEvent::RecoveryDestinationChecked {
                    source_path,
                    dest_dir,
                    check,
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::StartRecoveryScan {
            source_path,
            mode,
            categories,
            resume_session_id,
            allow_failing_drive,
            unlocked_session_id,
            nsrl_skip_known_good,
        } => {
            let is_resume = resume_session_id.is_some();
            let session_id = resume_session_id.unwrap_or_else(next_recovery_session_id);
            let scan_categories = if categories.is_empty() {
                ScanCategories::all()
            } else {
                ScanCategories::from_slice(&categories)
            };
            let tier_mask = (1u32 << 2) | (1u32 << 3);

            let effective_nsrl_path: Option<PathBuf> = match nsrl_skip_known_good {
                Some(false) => None,
                Some(true) => Some(config_nsrl_bloom_path.unwrap_or_else(|| {
                    let p1 = paths.data_dir.join("data/nsrl_bloom.bin");
                    if p1.is_file() {
                        p1
                    } else {
                        let p2 = paths.data_dir.join("nsrl_bloom.bin");
                        if p2.is_file() { p2 } else { p1 }
                    }
                })),
                None => config_nsrl_bloom_path,
            };

            let session_id_bg = session_id.clone();
            let events_bg = events.clone();
            let cancel_bg = cancel.clone();

            let outcome = tokio::task::spawn_blocking(
                move || -> Result<(RecoveryScanSummary, Vec<VirtualTreeNode>, Option<NsrlFilterReport>), BroomieError> {
                    let explicit_sid = unlocked_session_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let synthetic_sid = extract_synthetic_session_id(&source_path);
                    let in_ram_reader = if let Some(sid) = explicit_sid.or(synthetic_sid) {
                        let (reader, sector_size, _) =
                            resolve_unlocked_volume(&unlocked_volumes, sid)?;
                        Some((reader, sector_size))
                    } else {
                        None
                    };

                    let (inspection, source_kind) = if let Some((ref reader, sector_size)) =
                        in_ram_reader
                    {
                        let insp =
                            inspect_reader_source(&source_path, Arc::clone(reader), sector_size)?;
                        (insp, RecoverySourceKind::Image)
                    } else {
                        let inspection = inspect_for_recovery_scan(&source_path)?;
                        if let Some(notice) = inspection.permission_notice {
                            return Err(BroomieError::Recovery(RecoveryError::PermissionDenied {
                                path: notice.path,
                                hint: notice.hint,
                            }));
                        }
                        if let Some((provider, hint)) =
                            locked_encryption_details(inspection.drive.encryption)
                        {
                            return Err(BroomieError::Recovery(RecoveryError::EncryptedVolume {
                                provider,
                                hint,
                            }));
                        }
                        let source_kind = detect_source_kind(&source_path, &inspection);
                        if source_kind == RecoverySourceKind::Volume {
                            let smart_status = probe_source_smart_status(&source_path);
                            enforce_smart_recovery_gate(
                                &source_path,
                                &smart_status,
                                allow_failing_drive,
                            )?;
                        }
                        (inspection, source_kind)
                    };
                    run_recovery_scan_blocking(
                        storage,
                        read_only,
                        session_id_bg,
                        is_resume,
                        source_path,
                        source_kind,
                        inspection,
                        mode,
                        scan_categories,
                        tier_mask,
                        allow_failing_drive,
                        in_ram_reader,
                        effective_nsrl_path,
                        events_bg,
                        cancel_bg,
                    )
                },
            )
            .await
            .map_err(|e| BroomieError::Other(format!("recovery scan join error: {e}")))?;

            let (summary, virtual_tree, nsrl_report) = match outcome {
                Ok(res) => res,
                Err(BroomieError::Recovery(RecoveryError::EncryptedVolume { provider, hint })) => {
                    let msg =
                        format!("Encrypted volume ({provider}) cannot be scanned directly: {hint}");
                    emit_event(events, CoreEvent::Error(msg)).await;
                    return Err(BroomieError::Recovery(RecoveryError::EncryptedVolume {
                        provider,
                        hint,
                    }));
                }
                Err(BroomieError::Recovery(RecoveryError::FailingDriveBlocked {
                    source,
                    reasons,
                })) => {
                    let (msg, err) = map_failing_drive_error(source, &reasons);
                    emit_event(events, CoreEvent::Error(msg)).await;
                    return Err(err);
                }
                Err(err) => return Err(err),
            };

            if let Some(report) = nsrl_report {
                emit_event(events, CoreEvent::NsrlKnownGoodFiltered(Box::new(report))).await;
            }

            emit_event(
                events,
                CoreEvent::RecoveryScanCompleted {
                    session_id,
                    summary: Box::new(summary),
                    virtual_tree,
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::CreateDiskImage {
            source_path,
            dest_img_path,
            resume_map_path,
            allow_unknown_destination,
        } => {
            if read_only {
                return Err(BroomieError::Other("backend is read-only".to_string()));
            }
            let guard_owned = guard.clone();
            let events_bg = events.clone();
            let cancel_bg = cancel.clone();

            let summary =
                tokio::task::spawn_blocking(move || -> Result<DiskImageSummary, BroomieError> {
                    let map_path = resume_map_path
                        .unwrap_or_else(|| default_disk_image_map_path(&dest_img_path));
                    guard_owned.validate_recovery_target(&dest_img_path)?;
                    guard_owned.validate_recovery_target(&map_path)?;

                    let mut last_emit = Instant::now() - PROGRESS_THROTTLE;
                    let summary = create_disk_image(
                        &source_path,
                        &dest_img_path,
                        &map_path,
                        allow_unknown_destination,
                        &cancel_bg,
                        |progress| {
                            if progress.bytes_done >= progress.total_bytes
                                || last_emit.elapsed() >= PROGRESS_THROTTLE
                            {
                                last_emit = Instant::now();
                                drop(events_bg.try_send(CoreEvent::DiskImageProgress(progress)));
                            }
                        },
                    )?;
                    Ok(summary)
                })
                .await
                .map_err(|e| BroomieError::Other(format!("disk image join error: {e}")))??;

            emit_event(events, CoreEvent::DiskImageCompleted(summary)).await;
            Ok(())
        }

        CoreCommand::CreateDdrescueImage {
            source_path,
            image_path,
            mapfile_path,
            options,
        } => {
            if read_only {
                return Err(BroomieError::Other("backend is read-only".to_string()));
            }
            let guard_owned = guard.clone();
            let events_bg = events.clone();
            let cancel_bg = cancel.clone();

            let summary =
                tokio::task::spawn_blocking(move || -> Result<DdrescueSummary, BroomieError> {
                    guard_owned.validate_recovery_target(&image_path)?;
                    guard_owned.validate_recovery_target(&mapfile_path)?;

                    let effective_options = resolve_effective_ddrescue_options(
                        &options,
                        config_ddrescue_thermal_pause_celsius,
                    );
                    let dest_dir = image_path.parent().ok_or_else(|| {
                        BroomieError::Recovery(RecoveryError::UnsafeTargetPath {
                            path: image_path.clone(),
                            reason: "image path has no parent directory".to_string(),
                        })
                    })?;

                    let resolved = resolve_recovery_reader(&source_path, None, &unlocked_volumes)?;
                    enforce_destination_separate(
                        &resolved.backing_paths,
                        dest_dir,
                        effective_options.allow_unknown_destination,
                    )?;
                    let backing_paths = resolved.backing_paths;

                    let mut last_emit = Instant::now() - PROGRESS_THROTTLE;
                    let mut last_temp_probe_at: Option<Instant> = None;
                    let mut cached_temp_c: Option<i32> = None;
                    let summary = create_ddrescue_image_with_thermal(
                        resolved.reader.as_ref(),
                        resolved.sector_size,
                        &source_path,
                        &image_path,
                        &mapfile_path,
                        &effective_options,
                        &cancel_bg,
                        || {
                            let should_probe = last_temp_probe_at
                                .is_none_or(|t| t.elapsed() >= DDRESCUE_THERMAL_PROBE_INTERVAL);
                            if should_probe {
                                last_temp_probe_at = Some(Instant::now());
                                cached_temp_c = backing_paths
                                    .iter()
                                    .filter_map(|p| probe_source_smart_temperature_c(p))
                                    .max();
                            }
                            cached_temp_c
                        },
                        |progress| {
                            if progress.phase == DdrescuePhase::Finished
                                || last_emit.elapsed() >= PROGRESS_THROTTLE
                            {
                                last_emit = Instant::now();
                                drop(events_bg.try_send(CoreEvent::DdrescueProgress(progress)));
                            }
                        },
                    )?;
                    Ok(summary)
                })
                .await
                .map_err(|e| BroomieError::Other(format!("ddrescue image join error: {e}")))??;

            emit_event(events, CoreEvent::DdrescueCompleted(Box::new(summary))).await;
            Ok(())
        }

        CoreCommand::SearchLostPartitions { source_path } => {
            let cancel_bg = cancel.clone();
            let report: LostPartitionReport = tokio::task::spawn_blocking(
                move || -> Result<LostPartitionReport, BroomieError> {
                    let resolved = resolve_recovery_reader(&source_path, None, &unlocked_volumes)?;
                    Ok(search_lost_partitions_from_reader(
                        resolved.reader.as_ref(),
                        &source_path,
                        resolved.sector_size,
                        &cancel_bg,
                    )?)
                },
            )
            .await
            .map_err(|e| {
                BroomieError::Other(format!("search lost partitions join error: {e}"))
            })??;

            emit_event(events, CoreEvent::LostPartitionsReady(Box::new(report))).await;
            Ok(())
        }

        CoreCommand::ScanLostPartition {
            source_path,
            partition_offset,
            partition_length,
            config,
            unlocked_session_id,
        } => {
            let session_id = next_recovery_session_id();
            let session_id_bg = session_id.clone();
            let events_bg = events.clone();
            let cancel_bg = cancel.clone();

            let outcome = tokio::task::spawn_blocking(
                move || -> Result<
                    (
                        RecoveryScanSummary,
                        Vec<VirtualTreeNode>,
                        Option<NsrlFilterReport>,
                    ),
                    BroomieError,
                > {
                    let explicit_sid = unlocked_session_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let synthetic_sid = extract_synthetic_session_id(&source_path);
                    let is_in_ram = explicit_sid.or(synthetic_sid).is_some();

                    let (base_reader, sector_size) = if let Some(sid) =
                        explicit_sid.or(synthetic_sid)
                    {
                        let (reader, sector_size, _) =
                            resolve_unlocked_volume(&unlocked_volumes, sid)?;
                        (reader, sector_size)
                    } else {
                        // CORE-25: enforce SMART failing-drive safety gate before opening raw block devices.
                        enforce_smart_gate_with_probe(
                            &source_path,
                            config.source_kind,
                            false,
                            probe_source_smart_status,
                        )?;
                        let source = SourceFile::open(&source_path)?;
                        let sector_size = source.sector_size();
                        let reader: Arc<dyn ReadAt> = Arc::new(source);
                        (reader, sector_size)
                    };

                    let total_len = base_reader.len()?;
                    let slice_len = if is_in_ram {
                        partition_length.min(total_len.saturating_sub(partition_offset))
                    } else {
                        partition_length
                    };
                    let slice = SliceReadAt::new(
                        Arc::clone(&base_reader),
                        partition_offset,
                        slice_len,
                    )?;
                    if !is_in_ram {
                        ensure_unencrypted_header(&slice, true)?;
                    }

                    // CORE-25: honor configured NSRL bloom filter using the un-sliced disk reader
                    // because candidate offsets/extents are shifted by `partition_offset` before flush.
                    let mut nsrl_ctx = if let Some(ref bloom_path) = config_nsrl_bloom_path {
                        let bloom = NsrlBloomFilter::load_from_path(bloom_path)?;
                        Some(NsrlScanFilterCtx {
                            bloom,
                            reader: Arc::clone(&base_reader),
                            acc: NsrlFilterReport::default(),
                        })
                    } else {
                        None
                    };

                    let active_matcher = current_external_matcher()?;

                    let persist_db = if read_only { None } else { storage.as_deref() };
                    let now = Utc::now();
                    let mut session_rec = RecoverySessionRecord {
                        id: session_id_bg.clone(),
                        source_path: source_path.display().to_string(),
                        source_kind: source_kind_str(config.source_kind).to_string(),
                        filesystem: "Unknown".to_string(),
                        scan_mode: scan_mode_str(config.mode).to_string(),
                        tier_mask: (1u32 << 2) | (1u32 << 3),
                        total_bytes: partition_length,
                        scanned_bytes: 0,
                        status: "Running".to_string(),
                        bad_ranges_json: "[]".to_string(),
                        candidate_count: 0,
                        created_at: now,
                        updated_at: now,
                        last_scanned_offset: partition_offset,
                    };
                    if let Some(db) = persist_db {
                        db.upsert_recovery_session(&session_rec)?;
                    }

                    let mut pending_candidates: Vec<RecoveryCandidate> =
                        Vec::with_capacity(CANDIDATE_BATCH_SIZE);
                    let mut id_map: HashMap<u64, u64> = HashMap::new();
                    let mut kept_raw_ids: HashSet<u64> = HashSet::new();
                    let mut last_progress = Instant::now() - PROGRESS_THROTTLE;
                    let scan_cancel = cancel_bg.child_token();
                    let mut batch_err: Option<BroomieError> = None;
                    let highest_scanned = Cell::new(0u64);

                    let scan_res = scan_reader_with_external_matcher(
                        &slice,
                        sector_size,
                        &config,
                        0,
                        &active_matcher,
                        &scan_cancel,
                        |progress| {
                            highest_scanned.set(highest_scanned.get().max(progress.bytes_scanned));
                            if last_progress.elapsed() >= PROGRESS_THROTTLE {
                                last_progress = Instant::now();
                                drop(events_bg.try_send(CoreEvent::RecoveryScanProgress {
                                    session_id: session_id_bg.clone(),
                                    progress,
                                }));
                            }
                        },
                        |candidate| {
                            if batch_err.is_some() || cancel_bg.is_cancelled() {
                                return;
                            }
                            kept_raw_ids.insert(candidate.id);
                            let mut shifted = candidate.clone();
                            shift_candidate_partition_offset(&mut shifted, partition_offset);
                            pending_candidates.push(shifted);
                            if pending_candidates.len() >= CANDIDATE_BATCH_SIZE
                                && let Err(err) = flush_and_maybe_filter_candidates(
                                    &mut nsrl_ctx,
                                    persist_db,
                                    &session_id_bg,
                                    &mut pending_candidates,
                                    &mut id_map,
                                    &mut kept_raw_ids,
                                    &events_bg,
                                    &cancel_bg,
                                )
                            {
                                batch_err = Some(err);
                                scan_cancel.cancel();
                            }
                        },
                    );

                    if batch_err.is_none()
                        && let Err(err) = flush_and_maybe_filter_candidates(
                            &mut nsrl_ctx,
                            persist_db,
                            &session_id_bg,
                            &mut pending_candidates,
                            &mut id_map,
                            &mut kept_raw_ids,
                            &events_bg,
                            &cancel_bg,
                        )
                    {
                        batch_err = Some(err);
                    }

                    if let Some(err) = batch_err {
                        if let Some(db) = persist_db {
                            drop(db.update_recovery_session_status(
                                &session_id_bg,
                                "Failed",
                                None,
                                Utc::now().timestamp_millis(),
                            ));
                        }
                        return Err(err);
                    }

                    let mut summary = match scan_res {
                        Ok(summary) => summary,
                        Err(err) => {
                            let is_cancelled =
                                matches!(err, RecoveryError::Cancelled) || cancel_bg.is_cancelled();
                            if let Some(db) = persist_db {
                                let status = if is_cancelled { "Paused" } else { "Failed" };
                                drop(db.update_recovery_session_status(
                                    &session_id_bg,
                                    status,
                                    Some(partition_offset.saturating_add(highest_scanned.get())),
                                    Utc::now().timestamp_millis(),
                                ));
                            }
                            return Err(if is_cancelled {
                                BroomieError::Cancelled
                            } else {
                                BroomieError::Recovery(err)
                            });
                        }
                    };

                    let nsrl_report = nsrl_ctx.map(|ctx| ctx.acc);

                    summary.candidates.retain_mut(|cand| {
                        if !kept_raw_ids.contains(&cand.id) {
                            return false;
                        }
                        shift_candidate_partition_offset(cand, partition_offset);
                        if let Some(&persisted_id) = id_map.get(&cand.id) {
                            cand.id = persisted_id;
                        }
                        true
                    });
                    if nsrl_report
                        .as_ref()
                        .is_some_and(|rep| rep.skipped_known_good > 0)
                    {
                        summary.virtual_tree =
                            build_virtual_tree(&[], &mut summary.candidates, &HashMap::new());
                    } else if let Some(ref mut tree) = summary.virtual_tree {
                        remap_virtual_tree_ids(tree, &id_map);
                    }

                    if let Some(db) = persist_db {
                        let persisted_count = db
                            .get_recovery_session(&session_id_bg)?
                            .map(|s| s.candidate_count)
                            .unwrap_or(0);
                        session_rec.filesystem = summary.filesystem.clone();
                        session_rec.total_bytes = summary.total_bytes;
                        session_rec.scanned_bytes =
                            highest_scanned.get().max(summary.bytes_scanned);
                        session_rec.status = if summary.cancelled {
                            "Paused".to_string()
                        } else {
                            "Completed".to_string()
                        };
                        session_rec.bad_ranges_json = serde_json::to_string(&summary.bad_ranges)
                            .unwrap_or_else(|_| "[]".to_string());
                        session_rec.candidate_count = persisted_count
                            .max(u64::try_from(summary.candidates.len()).unwrap_or(u64::MAX));
                        session_rec.last_scanned_offset =
                            partition_offset.saturating_add(session_rec.scanned_bytes);
                        session_rec.updated_at = Utc::now();
                        db.upsert_recovery_session(&session_rec)?;
                    }

                    let virtual_tree = summary.virtual_tree.take().into_iter().collect();
                    Ok((summary, virtual_tree, nsrl_report))
                },
            )
            .await
            .map_err(|e| BroomieError::Other(format!("scan lost partition join error: {e}")))?;

            let (summary, virtual_tree, nsrl_report) = match outcome {
                Ok(res) => res,
                Err(BroomieError::Recovery(RecoveryError::EncryptedVolume { provider, hint })) => {
                    let msg = format!(
                        "Encrypted partition ({provider}) cannot be scanned directly: {hint}"
                    );
                    emit_event(events, CoreEvent::Error(msg)).await;
                    return Err(BroomieError::Recovery(RecoveryError::EncryptedVolume {
                        provider,
                        hint,
                    }));
                }
                Err(BroomieError::Recovery(RecoveryError::FailingDriveBlocked {
                    source,
                    reasons,
                })) => {
                    let (msg, err) = map_failing_drive_error(source, &reasons);
                    emit_event(events, CoreEvent::Error(msg)).await;
                    return Err(err);
                }
                Err(err) => return Err(err),
            };

            if let Some(report) = nsrl_report {
                emit_event(events, CoreEvent::NsrlKnownGoodFiltered(Box::new(report))).await;
            }

            emit_event(
                events,
                CoreEvent::RecoveryScanCompleted {
                    session_id,
                    summary: Box::new(summary),
                    virtual_tree,
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::PreviewRecoveryCandidate {
            session_id,
            candidate_id,
            unlocked_session_id,
        } => {
            let sid_bg = session_id.clone();
            let preview =
                tokio::task::spawn_blocking(move || -> Result<PreviewPayload, BroomieError> {
                    let db = storage.as_deref().ok_or_else(|| {
                        BroomieError::NotFound(format!("recovery session `{sid_bg}` not found"))
                    })?;
                    let session = db.get_recovery_session(&sid_bg)?.ok_or_else(|| {
                        BroomieError::NotFound(format!("recovery session `{sid_bg}` not found"))
                    })?;
                    let cid = i64::try_from(candidate_id).map_err(|_| {
                        BroomieError::NotFound(format!("invalid candidate id {candidate_id}"))
                    })?;
                    let rows = db.get_recovery_candidates_by_ids(&sid_bg, &[cid])?;
                    let rec = rows.into_iter().next().ok_or_else(|| {
                        BroomieError::NotFound(format!(
                            "recovery candidate {candidate_id} not found in session `{sid_bg}`"
                        ))
                    })?;
                    let candidate = record_to_candidate(rec);
                    if candidate.resident_data.is_some() {
                        let empty = MemorySource::new(Vec::new());
                        return Ok(preview_candidate(&empty, &candidate)?);
                    }
                    let explicit_sid = unlocked_session_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let synthetic_sid =
                        extract_synthetic_session_id(Path::new(&session.source_path));
                    if let Some(usid) = explicit_sid.or(synthetic_sid) {
                        let (reader, _, _) = resolve_unlocked_volume(&unlocked_volumes, usid)?;
                        Ok(preview_candidate(reader.as_ref(), &candidate)?)
                    } else {
                        Ok(preview_candidate_from_path(
                            Path::new(&session.source_path),
                            &candidate,
                        )?)
                    }
                })
                .await
                .map_err(|e| BroomieError::Other(format!("preview candidate join error: {e}")))??;

            emit_event(
                events,
                CoreEvent::RecoveryPreviewReady {
                    session_id,
                    candidate_id,
                    preview,
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::ExportRecoveryCandidates {
            session_id,
            candidate_ids,
            dest_dir,
            conflict_policy,
            allow_unknown_destination,
            dry_run,
            unlocked_session_id,
        } => {
            if !dry_run && read_only {
                return Err(BroomieError::Other("backend is read-only".to_string()));
            }
            let guard_owned = guard.clone();
            let summary = tokio::task::spawn_blocking(
                move || -> Result<RecoveryExportSummary, BroomieError> {
                    guard_owned.validate_recovery_target(&dest_dir)?;

                    let db = storage.as_deref().ok_or_else(|| {
                        BroomieError::NotFound(format!("recovery session `{session_id}` not found"))
                    })?;
                    let session = db.get_recovery_session(&session_id)?.ok_or_else(|| {
                        BroomieError::NotFound(format!("recovery session `{session_id}` not found"))
                    })?;

                    if candidate_ids.is_empty() {
                        return Ok(RecoveryExportSummary {
                            total_requested: 0,
                            succeeded: 0,
                            skipped: 0,
                            failed: 0,
                            bytes_written: 0,
                            dry_run,
                            items: Vec::new(),
                        });
                    }

                    let mut i64_ids = Vec::with_capacity(candidate_ids.len());
                    for id in &candidate_ids {
                        i64_ids.push(i64::try_from(*id).map_err(|_| {
                            BroomieError::NotFound(format!("invalid candidate id {id}"))
                        })?);
                    }
                    let rows = db.get_recovery_candidates_by_ids(&session_id, &i64_ids)?;
                    if rows.is_empty() {
                        return Err(BroomieError::NotFound(format!(
                            "no requested candidates found in session `{session_id}`"
                        )));
                    }

                    let mut by_id: HashMap<u64, RecoveryCandidate> = rows
                        .into_iter()
                        .map(record_to_candidate)
                        .map(|c| (c.id, c))
                        .collect();
                    let mut candidates = Vec::with_capacity(candidate_ids.len());
                    for id in &candidate_ids {
                        let cand = by_id.remove(id).ok_or_else(|| {
                            BroomieError::NotFound(format!(
                                "recovery candidate {id} not found in session `{session_id}`"
                            ))
                        })?;
                        if let Some(ref orig_name) = cand.original_name {
                            let target = dest_dir.join(portable_name(orig_name));
                            guard_owned.validate_recovery_target(&target)?;
                        }
                        candidates.push(cand);
                    }

                    let forbidden = guard_owned.recovery_forbidden_prefixes();
                    let explicit_sid = unlocked_session_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let synthetic_sid =
                        extract_synthetic_session_id(Path::new(&session.source_path));
                    if explicit_sid.or(synthetic_sid).is_some() {
                        let resolved = resolve_recovery_reader(
                            Path::new(&session.source_path),
                            explicit_sid,
                            &unlocked_volumes,
                        )?;
                        enforce_destination_separate(
                            &resolved.backing_paths,
                            &dest_dir,
                            allow_unknown_destination,
                        )?;
                        let primary_source = resolved
                            .backing_paths
                            .first()
                            .map(PathBuf::as_path)
                            .unwrap_or_else(|| Path::new(&session.source_path));
                        Ok(export_candidates(
                            resolved.reader.as_ref(),
                            primary_source,
                            &candidates,
                            &dest_dir,
                            conflict_policy,
                            allow_unknown_destination,
                            dry_run,
                            &forbidden,
                        )?)
                    } else {
                        Ok(export_candidates_from_path(
                            Path::new(&session.source_path),
                            &candidates,
                            &dest_dir,
                            conflict_policy,
                            allow_unknown_destination,
                            dry_run,
                            &forbidden,
                        )?)
                    }
                },
            )
            .await
            .map_err(|e| BroomieError::Other(format!("export candidates join error: {e}")))??;

            emit_event(events, CoreEvent::RecoveryExportCompleted(summary)).await;
            Ok(())
        }

        CoreCommand::ListRecoverySessions { limit } => {
            let sessions = tokio::task::spawn_blocking(
                move || -> Result<Vec<RecoverySessionSummary>, BroomieError> {
                    if let Some(db) = storage.as_deref() {
                        let rows = db.list_recovery_sessions(limit)?;
                        Ok(rows.into_iter().map(session_record_to_summary).collect())
                    } else {
                        Ok(Vec::new())
                    }
                },
            )
            .await
            .map_err(|e| {
                BroomieError::Other(format!("list recovery sessions join error: {e}"))
            })??;

            emit_event(events, CoreEvent::RecoverySessionsReady(sessions)).await;
            Ok(())
        }

        CoreCommand::LoadRecoverySession {
            session_id,
            category,
            recoverability,
            search,
            limit,
            offset,
        } => {
            let (session, candidates, virtual_tree) = tokio::task::spawn_blocking(
                move || -> Result<
                    (
                        RecoverySessionSummary,
                        Vec<RecoveryCandidate>,
                        Vec<VirtualTreeNode>,
                    ),
                    BroomieError,
                > {
                    let db = storage.as_deref().ok_or_else(|| {
                        BroomieError::NotFound(format!("recovery session `{session_id}` not found"))
                    })?;
                    let rec = db.get_recovery_session(&session_id)?.ok_or_else(|| {
                        BroomieError::NotFound(format!("recovery session `{session_id}` not found"))
                    })?;

                    let filter = RecoveryCandidateFilter {
                        category: category.map(|c| media_category_str(c).to_string()),
                        recoverability,
                        search,
                        ..Default::default()
                    };
                    let cand_recs = db.list_recovery_candidates(
                        &session_id,
                        &filter,
                        limit,
                        offset,
                    )?;
                    let mut candidates: Vec<RecoveryCandidate> =
                        cand_recs.into_iter().map(record_to_candidate).collect();
                    let virtual_tree =
                        build_virtual_tree(&[], &mut candidates, &HashMap::new())
                            .into_iter()
                            .collect();
                    let session = session_record_to_summary(rec);
                    Ok((session, candidates, virtual_tree))
                },
            )
            .await
            .map_err(|e| BroomieError::Other(format!("load recovery session join error: {e}")))??;

            emit_event(
                events,
                CoreEvent::RecoverySessionLoaded {
                    session: Box::new(session),
                    candidates,
                    virtual_tree,
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::DeleteRecoverySession { session_id } => {
            if read_only {
                return Err(BroomieError::Other("backend is read-only".to_string()));
            }
            let sid_bg = session_id.clone();
            let deleted = tokio::task::spawn_blocking(move || -> Result<bool, BroomieError> {
                if let Some(db) = storage.as_deref() {
                    Ok(db.delete_recovery_session(&sid_bg)?)
                } else {
                    Ok(false)
                }
            })
            .await
            .map_err(|e| {
                BroomieError::Other(format!("delete recovery session join error: {e}"))
            })??;

            emit_event(
                events,
                CoreEvent::RecoverySessionDeleted {
                    session_id,
                    deleted,
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::GenerateDdrescueDomainMapfile {
            source_path,
            output_mapfile_path,
            rescue_allocated_only,
            unlocked_session_id,
        } => {
            if read_only {
                return Err(BroomieError::ReadOnly(
                    "GenerateDdrescueDomainMapfile cannot run in read-only mode".to_string(),
                ));
            }
            guard.validate_recovery_target(&output_mapfile_path)?;
            let cancel_bg = cancel.clone();
            let out_bg = output_mapfile_path.clone();

            let (range_count, domain_bytes, total_bytes) =
                tokio::task::spawn_blocking(move || -> Result<(usize, u64, u64), BroomieError> {
                    let parent = out_bg.parent().ok_or_else(|| {
                        BroomieError::Other("output mapfile has no parent dir".to_string())
                    })?;
                    let resolved = resolve_recovery_reader(
                        &source_path,
                        unlocked_session_id.as_deref(),
                        &unlocked_volumes,
                    )?;
                    enforce_destination_separate(&resolved.backing_paths, parent, false)?;

                    let total_bytes = resolved.reader.len()?;
                    let mut next_id = 1u64;
                    let meta = scan_filesystem_metadata(
                        resolved.reader.as_ref(),
                        &mut next_id,
                        false,
                        &cancel_bg,
                    )?;
                    let free_map = meta.free_map.unwrap_or(FreeExtentMap {
                        total_bytes,
                        free_ranges: Vec::new(),
                        cluster_size: u64::from(resolved.sector_size.max(512)),
                    });
                    let mapfile = generate_domain_mapfile_from_free_map(
                        total_bytes,
                        resolved.sector_size,
                        &free_map,
                        rescue_allocated_only,
                    );
                    let domain_bytes: u64 = mapfile
                        .ranges
                        .iter()
                        .filter(|r| r.status == DdrescueRangeStatus::Finished)
                        .map(|r| r.length)
                        .sum();
                    let range_count = mapfile.ranges.len();
                    let formatted = format_gnu_mapfile(&mapfile);
                    std::fs::create_dir_all(parent)?;
                    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
                    std::io::Write::write_all(&mut tmp, formatted.as_bytes())?;
                    tmp.as_file().sync_all()?;
                    tmp.persist(&out_bg)
                        .map_err(|e| BroomieError::Io(e.error))?;
                    Ok((range_count, domain_bytes, total_bytes))
                })
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("generate domain mapfile join error: {e}"))
                })??;

            emit_event(
                events,
                CoreEvent::DdrescueDomainMapfileReady {
                    output_mapfile_path,
                    range_count,
                    domain_bytes,
                    total_bytes,
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::ApplyDdrescueFillMode {
            image_path,
            mapfile_path,
            marker,
            dry_run,
        } => {
            if !dry_run && read_only {
                return Err(BroomieError::ReadOnly(
                    "ApplyDdrescueFillMode cannot run in read-only mode".to_string(),
                ));
            }
            guard.validate_recovery_target(&image_path)?;
            let report =
                tokio::task::spawn_blocking(move || -> Result<FillModeReport, BroomieError> {
                    if marker.is_empty() {
                        return Err(BroomieError::Recovery(RecoveryError::InvalidFormat(
                            "ddrescue --fill-mode marker must not be empty".to_string(),
                        )));
                    }
                    if is_raw_block_device_path(&image_path) {
                        return Err(BroomieError::Recovery(RecoveryError::UnsafeTargetPath {
                            path: image_path,
                            reason: "refused --fill-mode target on raw block device".to_string(),
                        }));
                    }
                    let img_meta = std::fs::symlink_metadata(&image_path)?;
                    if img_meta.file_type().is_symlink() || !img_meta.is_file() {
                        return Err(BroomieError::Recovery(RecoveryError::UnsafeTargetPath {
                            path: image_path,
                            reason: "fill-mode target must be a regular non-symlink .img file"
                                .to_string(),
                        }));
                    }
                    let total_bytes = img_meta.len();
                    let raw_map = read_bounded_mapfile_string(&mapfile_path)?;
                    let mapfile = parse_gnu_mapfile(&raw_map, total_bytes, 512)?;
                    if dry_run {
                        let bad_ranges_filled = mapfile
                            .ranges
                            .iter()
                            .filter(|r| r.status == DdrescueRangeStatus::BadSector && r.length > 0)
                            .count();
                        let bytes_filled = mapfile
                            .ranges
                            .iter()
                            .filter(|r| r.status == DdrescueRangeStatus::BadSector)
                            .map(|r| r.length)
                            .sum();
                        Ok(FillModeReport {
                            image_path,
                            bad_ranges_filled,
                            bytes_filled,
                            marker: marker.into_bytes(),
                        })
                    } else {
                        Ok(fill_bad_sectors_in_image(
                            &image_path,
                            &mapfile,
                            marker.as_bytes(),
                        )?)
                    }
                })
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("ddrescue fill-mode join error: {e}"))
                })??;

            emit_event(
                events,
                CoreEvent::DdrescueFillModeCompleted(Box::new(report)),
            )
            .await;
            Ok(())
        }

        CoreCommand::AnalyzeDdrescueBadSectorImpact {
            mapfile_path,
            session_id,
        } => {
            let reports = tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
                let (total_bytes, candidates) = if let Some(db) = storage.as_deref() {
                    let sess = db.get_recovery_session(&session_id)?;
                    let total = sess.as_ref().map_or(u64::MAX, |s| {
                        if s.total_bytes > 0 {
                            s.total_bytes
                        } else {
                            u64::MAX
                        }
                    });
                    let cands = load_all_session_candidates(db, &session_id)?;
                    (total, cands)
                } else {
                    (u64::MAX, Vec::new())
                };
                let raw_map = read_bounded_mapfile_string(&mapfile_path)?;
                let mapfile = parse_gnu_mapfile(&raw_map, total_bytes, 512)?;
                Ok(analyze_bad_sector_impact(&mapfile, &candidates))
            })
            .await
            .map_err(|e| {
                BroomieError::Other(format!("analyze bad sector impact join error: {e}"))
            })??;

            emit_event(events, CoreEvent::DdrescueBadSectorImpactReady(reports)).await;
            Ok(())
        }

        CoreCommand::RepairMp4Streaming {
            broken_path,
            reference_path,
            output_path,
            strategy,
            dry_run,
        } => {
            if !dry_run && read_only {
                return Err(BroomieError::ReadOnly(
                    "RepairMp4Streaming cannot run in read-only mode".to_string(),
                ));
            }
            guard.validate_recovery_target(&output_path)?;
            let forbidden = guard.recovery_forbidden_prefixes();
            let report = tokio::task::spawn_blocking(move || {
                repair_mp4_streaming(
                    &broken_path,
                    &reference_path,
                    &output_path,
                    strategy,
                    dry_run,
                    &forbidden,
                )
            })
            .await
            .map_err(|e| BroomieError::Other(format!("repair mp4 streaming join error: {e}")))??;

            emit_event(events, CoreEvent::Mp4RepairCompleted(Box::new(report))).await;
            Ok(())
        }

        CoreCommand::BuildRecoveryMacbTimeline {
            session_id,
            cluster_window_secs,
        } => {
            let (report, mactime_csv) =
                tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
                    let db = storage.as_deref().ok_or_else(|| {
                        BroomieError::NotFound(format!("recovery session `{session_id}` not found"))
                    })?;
                    let _sess = db.get_recovery_session(&session_id)?.ok_or_else(|| {
                        BroomieError::NotFound(format!("recovery session `{session_id}` not found"))
                    })?;
                    let candidates = load_all_session_candidates(db, &session_id)?;
                    let report = build_macb_timeline(&candidates, cluster_window_secs);
                    let csv = format_mactime_csv(&report);
                    Ok((report, csv))
                })
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("build MACB timeline join error: {e}"))
                })??;

            emit_event(
                events,
                CoreEvent::RecoveryMacbTimelineReady {
                    report: Box::new(report),
                    mactime_csv,
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::SearchUnallocatedKeywords {
            source_path,
            request,
            use_free_map,
            unlocked_session_id,
        } => {
            let cancel_bg = cancel.clone();
            let report = tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
                let resolved = resolve_recovery_reader(
                    &source_path,
                    unlocked_session_id.as_deref(),
                    &unlocked_volumes,
                )?;
                let free_map = if use_free_map {
                    let mut next_id = 1u64;
                    scan_filesystem_metadata(
                        resolved.reader.as_ref(),
                        &mut next_id,
                        false,
                        &cancel_bg,
                    )?
                    .free_map
                } else {
                    None
                };
                Ok(search_unallocated_keywords(
                    resolved.reader.as_ref(),
                    free_map.as_ref(),
                    &request,
                    &cancel_bg,
                )?)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("keyword search join error: {e}")))??;

            emit_event(
                events,
                CoreEvent::UnallocatedKeywordSearchReady(Box::new(report)),
            )
            .await;
            Ok(())
        }

        CoreCommand::DiffSnapperSnapshots {
            config_name,
            pre_id,
            post_id,
        } => {
            let report = tokio::task::spawn_blocking(move || {
                diff_snapper_snapshots(&config_name, pre_id, post_id)
            })
            .await
            .map_err(|e| {
                BroomieError::Other(format!("diff snapper snapshots join error: {e}"))
            })??;

            emit_event(events, CoreEvent::SnapperDiffReady(Box::new(report))).await;
            Ok(())
        }

        CoreCommand::RollbackSnapperSnapshot {
            config_name,
            snapshot_id,
            dry_run,
        } => {
            if !dry_run && read_only {
                return Err(BroomieError::ReadOnly(
                    "RollbackSnapperSnapshot cannot run in read-only mode".to_string(),
                ));
            }
            let result = tokio::task::spawn_blocking(move || {
                rollback_snapper_snapshot(&config_name, snapshot_id, dry_run)
            })
            .await
            .map_err(|e| {
                BroomieError::Other(format!("rollback snapper snapshot join error: {e}"))
            })??;

            emit_event(
                events,
                CoreEvent::SnapperRollbackCompleted(Box::new(result)),
            )
            .await;
            Ok(())
        }

        CoreCommand::ReloadExternalCarvingRules { user_path } => {
            let count = tokio::task::spawn_blocking(move || {
                reload_active_external_matcher(user_path.as_deref())
            })
            .await
            .map_err(|e| {
                BroomieError::Other(format!("reload external carving rules join error: {e}"))
            })??;
            emit_event(events, CoreEvent::ExternalCarvingRulesReloaded { count }).await;
            Ok(())
        }

        CoreCommand::StitchCameraVideoAcr {
            source_path,
            output_dir,
            options,
            unlocked_session_id,
        } => {
            if !options.dry_run && read_only {
                return Err(BroomieError::ReadOnly(
                    "StitchCameraVideoAcr cannot run in read-only mode".to_string(),
                ));
            }
            guard.validate_recovery_target(&output_dir)?;
            let forbidden = guard.recovery_forbidden_prefixes();
            let report = tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
                let resolved = resolve_recovery_reader(
                    &source_path,
                    unlocked_session_id.as_deref(),
                    &unlocked_volumes,
                )?;
                enforce_destination_separate(
                    &resolved.backing_paths,
                    &output_dir,
                    options.allow_unknown_destination,
                )?;
                let primary_source = resolved
                    .backing_paths
                    .first()
                    .map(PathBuf::as_path)
                    .unwrap_or(&source_path);
                Ok(stitch_camera_video_acr_from_reader(
                    resolved.reader.as_ref(),
                    primary_source,
                    &output_dir,
                    None,
                    &options,
                    &forbidden,
                )?)
            })
            .await
            .map_err(|e| {
                BroomieError::Other(format!("stitch camera video ACR join error: {e}"))
            })??;

            emit_event(events, CoreEvent::AcrVideoStitchCompleted(Box::new(report))).await;
            Ok(())
        }

        CoreCommand::ScanVirtualRaid {
            config,
            mode,
            categories,
            unlocked_session_id,
            run_scan,
        } => {
            let events_bg = events.clone();
            let cancel_bg = cancel.clone();
            let (raid_session_id, inspection, scan_res) =
                tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
                    let raid = VirtualRaidReader::open(config)?;
                    let inspection = raid.inspection().clone();
                    let sector_size = raid.config().sector_size;
                    let member_paths: Vec<PathBuf> = raid
                        .config()
                        .members
                        .iter()
                        .filter_map(|m| m.path.clone())
                        .collect();
                    let raid_arc: Arc<dyn ReadAt> = Arc::new(raid);
                    let synthetic_path = PathBuf::from(format!(
                        "raid://{}",
                        unlocked_session_id.as_deref().unwrap_or("virtual")
                    ));
                    let entry_source_path = member_paths.first().cloned().unwrap_or(synthetic_path);
                    let entry = UnlockedVolumeEntry {
                        reader: Arc::clone(&raid_arc),
                        sector_size,
                        source_path: entry_source_path,
                        created_at: Instant::now(),
                        ttl: DEFAULT_UNLOCK_SESSION_TTL,
                    };
                    let raid_session_id = if let Some(sid) = unlocked_session_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        register_raid_member_paths(
                            sid,
                            Arc::downgrade(&raid_arc),
                            member_paths.clone(),
                        );
                        insert_unlocked_volume_with_id(&unlocked_volumes, sid.to_string(), entry)?;
                        sid.to_string()
                    } else {
                        let sid = insert_unlocked_volume(&unlocked_volumes, "raid", entry)?;
                        register_raid_member_paths(&sid, Arc::downgrade(&raid_arc), member_paths);
                        sid
                    };

                    let scan_out = if run_scan {
                        let scan_session_id = next_recovery_session_id();
                        let scan_categories = if categories.is_empty() {
                            ScanCategories::all()
                        } else {
                            ScanCategories::from_slice(&categories)
                        };
                        let source_path = PathBuf::from(format!("raid://{raid_session_id}"));
                        let insp = inspect_reader_source(
                            &source_path,
                            Arc::clone(&raid_arc),
                            sector_size,
                        )?;
                        let (summary, virtual_tree, nsrl_report) = run_recovery_scan_blocking(
                            storage,
                            read_only,
                            scan_session_id.clone(),
                            false,
                            source_path,
                            RecoverySourceKind::Image,
                            insp,
                            mode.unwrap_or(ScanMode::UnusedOnly),
                            scan_categories,
                            (1u32 << 2) | (1u32 << 3),
                            false,
                            Some((raid_arc, sector_size)),
                            config_nsrl_bloom_path,
                            events_bg,
                            cancel_bg,
                        )?;
                        Some((scan_session_id, summary, virtual_tree, nsrl_report))
                    } else {
                        None
                    };

                    Ok((raid_session_id, inspection, scan_out))
                })
                .await
                .map_err(|e| BroomieError::Other(format!("scan virtual raid join error: {e}")))??;

            emit_event(
                events,
                CoreEvent::VirtualRaidReady {
                    session_id: raid_session_id,
                    inspection: Box::new(inspection),
                },
            )
            .await;

            if let Some((scan_session_id, summary, virtual_tree, nsrl_report)) = scan_res {
                if let Some(report) = nsrl_report {
                    emit_event(events, CoreEvent::NsrlKnownGoodFiltered(Box::new(report))).await;
                }
                emit_event(
                    events,
                    CoreEvent::RecoveryScanCompleted {
                        session_id: scan_session_id,
                        summary: Box::new(summary),
                        virtual_tree,
                    },
                )
                .await;
            }
            Ok(())
        }

        _ => Err(BroomieError::Other(
            "non-recovery command dispatched to recovery bridge".to_string(),
        )),
    }
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct ResumeCandidateKey {
    tier: u8,
    offset: u64,
    size_bytes: u64,
    kind: String,
    original_name: Option<String>,
    virtual_path: Option<String>,
}

fn candidate_resume_key(cand: &RecoveryCandidate) -> ResumeCandidateKey {
    ResumeCandidateKey {
        tier: cand.tier.tier_number(),
        offset: cand.offset,
        size_bytes: cand.size_bytes,
        kind: cand.kind.clone(),
        original_name: cand.original_name.clone(),
        virtual_path: cand.virtual_path.clone(),
    }
}

pub(crate) fn resolve_effective_ddrescue_options(
    options: &DdrescueOptions,
    config_thermal_pause_celsius: Option<i32>,
) -> DdrescueOptions {
    let mut effective = options.clone();
    let default_opts = DdrescueOptions::default();
    if let Some(cfg_pause) = config_thermal_pause_celsius
        && (effective.thermal_pause_celsius.is_none()
            || effective.thermal_pause_celsius == default_opts.thermal_pause_celsius)
    {
        effective.thermal_pause_celsius = Some(cfg_pause);
        if effective.thermal_resume_celsius == default_opts.thermal_resume_celsius
            || effective
                .thermal_resume_celsius
                .is_some_and(|r| r > cfg_pause)
        {
            effective.thermal_resume_celsius = Some(cfg_pause.saturating_sub(7));
        }
    }
    effective
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CanonicalDiskIdentity {
    whole_disk: String,
    nvme_controller: Option<String>,
}

fn canonical_disk_identity_from_str(raw: &str, allow_bare: bool) -> Option<CanonicalDiskIdentity> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let is_dev_prefix = trimmed.starts_with("/dev/");
    let is_win_prefix = trimmed.starts_with(r"\\.\")
        || trimmed.starts_with(r"\\?\")
        || trimmed.starts_with("//./")
        || trimmed.starts_with("//?/");
    let is_bare = allow_bare && !trimmed.contains('/') && !trimmed.contains('\\');

    if !is_dev_prefix && !is_win_prefix && !is_bare {
        return None;
    }

    let leaf = trimmed
        .rsplit(['/', '\\'])
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_ascii_lowercase();

    if let Some(num) = leaf.strip_prefix("physicaldrive")
        && !num.is_empty()
        && num.bytes().all(|b| b.is_ascii_digit())
    {
        return Some(CanonicalDiskIdentity {
            whole_disk: format!("physicaldrive{num}"),
            nvme_controller: None,
        });
    }

    let bsd = leaf.strip_prefix('r').unwrap_or(&leaf);
    if let Some(rest) = bsd.strip_prefix("disk")
        && !rest.is_empty()
    {
        if rest.bytes().all(|b| b.is_ascii_digit()) {
            return Some(CanonicalDiskIdentity {
                whole_disk: format!("disk{rest}"),
                nvme_controller: None,
            });
        }
        if let Some((disk_num, part_num)) = rest.split_once('s')
            && !disk_num.is_empty()
            && disk_num.bytes().all(|b| b.is_ascii_digit())
            && !part_num.is_empty()
            && part_num.bytes().all(|b| b.is_ascii_digit())
        {
            return Some(CanonicalDiskIdentity {
                whole_disk: format!("disk{disk_num}"),
                nvme_controller: None,
            });
        }
    }

    if let Some(after_nvme) = leaf.strip_prefix("nvme")
        && !after_nvme.is_empty()
    {
        if after_nvme.bytes().all(|b| b.is_ascii_digit()) {
            let ctrl = format!("nvme{after_nvme}");
            return Some(CanonicalDiskIdentity {
                whole_disk: ctrl.clone(),
                nvme_controller: Some(ctrl),
            });
        }
        if let Some((ctrl_num, ns_and_part)) = after_nvme.split_once('n')
            && !ctrl_num.is_empty()
            && ctrl_num.bytes().all(|b| b.is_ascii_digit())
        {
            let ns_num = match ns_and_part.split_once('p') {
                Some((ns, part))
                    if !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    ns
                }
                _ => ns_and_part,
            };
            if !ns_num.is_empty() && ns_num.bytes().all(|b| b.is_ascii_digit()) {
                return Some(CanonicalDiskIdentity {
                    whole_disk: format!("nvme{ctrl_num}n{ns_num}"),
                    nvme_controller: Some(format!("nvme{ctrl_num}")),
                });
            }
        }
    }

    for prefix in ["mmcblk", "loop", "md", "nbd", "ram", "zram"] {
        if let Some(rest) = leaf.strip_prefix(prefix) {
            let dev_num = match rest.split_once('p') {
                Some((d, part)) if !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()) => {
                    d
                }
                _ => rest,
            };
            if !dev_num.is_empty() && dev_num.bytes().all(|b| b.is_ascii_digit()) {
                return Some(CanonicalDiskIdentity {
                    whole_disk: format!("{prefix}{dev_num}"),
                    nvme_controller: None,
                });
            }
        }
    }

    for prefix in ["xvd", "sd", "hd", "vd"] {
        if let Some(rest) = leaf.strip_prefix(prefix) {
            let letters = rest.trim_end_matches(|c: char| c.is_ascii_digit());
            if !letters.is_empty() && letters.bytes().all(|b| b.is_ascii_lowercase()) {
                return Some(CanonicalDiskIdentity {
                    whole_disk: format!("{prefix}{letters}"),
                    nvme_controller: None,
                });
            }
        }
    }

    Some(CanonicalDiskIdentity {
        whole_disk: leaf,
        nvme_controller: None,
    })
}

fn disk_identities_match(src: &CanonicalDiskIdentity, rep: &CanonicalDiskIdentity) -> bool {
    if src.whole_disk == rep.whole_disk {
        return true;
    }
    if let (Some(src_ctrl), Some(rep_ctrl)) = (&src.nvme_controller, &rep.nvme_controller) {
        let rep_is_controller = rep.whole_disk == *rep_ctrl;
        let src_is_controller = src.whole_disk == *src_ctrl;
        if (rep_is_controller || src_is_controller) && src_ctrl == rep_ctrl {
            return true;
        }
    }
    false
}

fn probe_source_smart_temperature_c_with(
    source_path: &Path,
    reports: &[SmartPredictiveReport],
) -> Option<i32> {
    if std::fs::metadata(source_path).is_ok_and(|m| m.is_file()) {
        return None;
    }
    let mut src_ids = Vec::new();
    let raw_str = source_path.to_string_lossy();
    if let Some(id) = canonical_disk_identity_from_str(&raw_str, true) {
        src_ids.push(id);
    }
    if let Ok(canon) = std::fs::canonicalize(source_path) {
        let canon_str = canon.to_string_lossy();
        if let Some(id) = canonical_disk_identity_from_str(&canon_str, false)
            && !src_ids.contains(&id)
        {
            src_ids.push(id);
        }
    }
    if src_ids.is_empty() {
        return None;
    }

    reports
        .iter()
        .filter_map(|rep| {
            let rep_id = canonical_disk_identity_from_str(&rep.device_id, true)?;
            let matched = src_ids
                .iter()
                .any(|src_id| disk_identities_match(src_id, &rep_id));
            matched.then_some(rep.temperature_c).flatten()
        })
        .max()
}

fn probe_source_smart_temperature_c(source_path: &Path) -> Option<i32> {
    let reports = sample_smart_predictive_reports();
    probe_source_smart_temperature_c_with(source_path, &reports)
}

struct NsrlScanFilterCtx {
    bloom: NsrlBloomFilter,
    reader: Arc<dyn ReadAt>,
    acc: NsrlFilterReport,
}

#[allow(clippy::too_many_arguments)]
fn flush_and_maybe_filter_candidates(
    nsrl_ctx: &mut Option<NsrlScanFilterCtx>,
    persist_db: Option<&StorageDb>,
    session_id: &str,
    pending: &mut Vec<RecoveryCandidate>,
    id_map: &mut HashMap<u64, u64>,
    kept_raw_ids: &mut HashSet<u64>,
    events: &mpsc::Sender<CoreEvent>,
    cancel: &CancellationToken,
) -> Result<(), BroomieError> {
    if pending.is_empty() {
        return Ok(());
    }
    if let Some(ctx) = nsrl_ctx.as_mut() {
        let batch = std::mem::take(pending);
        let before_ids: Vec<u64> = batch.iter().map(|c| c.id).collect();
        let (retained, rep) = filter_known_good_candidates(
            ctx.reader.as_ref(),
            batch,
            &ctx.bloom,
            DEFAULT_NSRL_MAX_HASH_BYTES,
        );
        if rep.skipped_known_good > 0 {
            let retained_ids: HashSet<u64> = retained.iter().map(|c| c.id).collect();
            for raw_id in before_ids {
                if !retained_ids.contains(&raw_id) {
                    kept_raw_ids.remove(&raw_id);
                }
            }
        }
        ctx.acc.total_candidates = ctx
            .acc
            .total_candidates
            .saturating_add(rep.total_candidates);
        ctx.acc.skipped_known_good = ctx
            .acc
            .skipped_known_good
            .saturating_add(rep.skipped_known_good);
        ctx.acc.retained_candidates = ctx
            .acc
            .retained_candidates
            .saturating_add(rep.retained_candidates);
        ctx.acc.bytes_hashed = ctx.acc.bytes_hashed.saturating_add(rep.bytes_hashed);
        ctx.acc.skipped_oversize = ctx
            .acc
            .skipped_oversize
            .saturating_add(rep.skipped_oversize);
        *pending = retained;
    }
    flush_candidate_batch(persist_db, session_id, pending, id_map, events, cancel)
}

struct ScanFlushState {
    pending_candidates: Vec<RecoveryCandidate>,
    id_map: HashMap<u64, u64>,
    kept_raw_ids: HashSet<u64>,
    nsrl_ctx: Option<NsrlScanFilterCtx>,
    db_error: Option<BroomieError>,
    highest_offset: u64,
    last_persisted_offset: u64,
    last_offset_persist_at: Instant,
    last_progress_emit: Instant,
    new_candidates_count: usize,
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn run_recovery_scan_blocking(
    storage: Option<Arc<StorageDb>>,
    read_only: bool,
    session_id: String,
    is_resume: bool,
    source_path: PathBuf,
    source_kind: RecoverySourceKind,
    inspection: DriveInspection,
    mode: ScanMode,
    categories: ScanCategories,
    tier_mask: u32,
    allow_failing_drive: bool,
    in_ram_reader: Option<(Arc<dyn ReadAt>, u32)>,
    nsrl_bloom_path: Option<PathBuf>,
    events: mpsc::Sender<CoreEvent>,
    cancel: CancellationToken,
) -> Result<
    (
        RecoveryScanSummary,
        Vec<VirtualTreeNode>,
        Option<NsrlFilterReport>,
    ),
    BroomieError,
> {
    let persist_db = if read_only { None } else { storage.as_deref() };
    let now = Utc::now();

    let mut existing_candidates: Vec<RecoveryCandidate> = Vec::new();
    let mut existing_resume_key_counts: HashMap<ResumeCandidateKey, usize> = HashMap::new();
    let mut resume_offset: u64 = 0;

    let mut session_rec = if let (true, Some(db)) = (is_resume, persist_db)
        && let Some(existing) = db.get_recovery_session(&session_id)?
    {
        existing_candidates = load_all_session_candidates(db, &session_id)?;
        for cand in &existing_candidates {
            *existing_resume_key_counts
                .entry(candidate_resume_key(cand))
                .or_insert(0) += 1;
        }
        resume_offset = if existing.last_scanned_offset > 0 {
            existing.last_scanned_offset
        } else {
            existing.scanned_bytes
        };
        db.update_recovery_session_status(
            &session_id,
            "Running",
            Some(resume_offset),
            now.timestamp_millis(),
        )?;
        let mut rec = existing;
        rec.status = "Running".to_string();
        rec.last_scanned_offset = resume_offset;
        rec.updated_at = now;
        rec
    } else {
        let rec = RecoverySessionRecord {
            id: session_id.clone(),
            source_path: source_path.display().to_string(),
            source_kind: source_kind_str(source_kind).to_string(),
            filesystem: inspection
                .drive
                .filesystem
                .clone()
                .unwrap_or_else(|| "Unknown".to_string()),
            scan_mode: scan_mode_str(mode).to_string(),
            tier_mask,
            total_bytes: inspection.drive.total_bytes,
            scanned_bytes: 0,
            status: "Running".to_string(),
            bad_ranges_json: "[]".to_string(),
            candidate_count: 0,
            created_at: now,
            updated_at: now,
            last_scanned_offset: 0,
        };
        if let Some(db) = persist_db {
            db.upsert_recovery_session(&rec)?;
        }
        rec
    };

    let (scan_reader, scan_sector_size): (Arc<dyn ReadAt>, u32) =
        if let Some((reader, sector_size)) = in_ram_reader {
            (reader, sector_size)
        } else {
            if source_kind == RecoverySourceKind::Volume {
                let smart_status = probe_source_smart_status(&source_path);
                enforce_smart_recovery_gate(&source_path, &smart_status, allow_failing_drive)?;
            }
            let source = SourceFile::open(&source_path)?;
            let sector_size = source.sector_size();
            ensure_unencrypted_header(&source, false)?;
            (Arc::new(source), sector_size)
        };

    let nsrl_ctx: Option<NsrlScanFilterCtx> = if let Some(ref bloom_path) = nsrl_bloom_path {
        let bloom = NsrlBloomFilter::load_from_path(bloom_path)?;
        Some(NsrlScanFilterCtx {
            bloom,
            reader: Arc::clone(&scan_reader),
            acc: NsrlFilterReport::default(),
        })
    } else {
        None
    };

    let active_matcher = current_external_matcher()?;

    let config = RecoveryScanConfig {
        source_path,
        source_kind,
        mode,
        categories,
        max_candidates: None,
        max_file_size: None,
        include_resident_data: true,
    };

    let has_existing_candidates = !existing_candidates.is_empty();
    let existing_count = existing_candidates.len();
    let scan_cancel = cancel.child_token();
    let state = RefCell::new(ScanFlushState {
        pending_candidates: Vec::with_capacity(CANDIDATE_BATCH_SIZE),
        id_map: HashMap::new(),
        kept_raw_ids: HashSet::new(),
        nsrl_ctx,
        db_error: None,
        highest_offset: resume_offset,
        last_persisted_offset: resume_offset,
        last_offset_persist_at: Instant::now(),
        last_progress_emit: Instant::now() - PROGRESS_THROTTLE,
        new_candidates_count: 0,
    });

    let scan_res = scan_reader_with_external_matcher(
        scan_reader.as_ref(),
        scan_sector_size,
        &config,
        resume_offset,
        &active_matcher,
        &scan_cancel,
        |mut progress| {
            let mut st = state.borrow_mut();
            let new_highest = st.highest_offset.max(progress.bytes_scanned);
            st.highest_offset = new_highest;
            if progress.bytes_scanned < resume_offset {
                progress.bytes_scanned = resume_offset;
            }
            progress.candidates_found = existing_count.saturating_add(st.new_candidates_count);

            if let Some(db) = persist_db
                && st.db_error.is_none()
                && !cancel.is_cancelled()
                && new_highest > st.last_persisted_offset
                && st.last_offset_persist_at.elapsed() >= Duration::from_millis(500)
            {
                // CORE-23: never advance `last_scanned_offset` ahead of unflushed candidates.
                let flush_ok = if st.pending_candidates.is_empty() {
                    true
                } else {
                    let ScanFlushState {
                        nsrl_ctx,
                        pending_candidates,
                        id_map,
                        kept_raw_ids,
                        db_error,
                        ..
                    } = &mut *st;
                    match flush_and_maybe_filter_candidates(
                        nsrl_ctx,
                        Some(db),
                        &session_id,
                        pending_candidates,
                        id_map,
                        kept_raw_ids,
                        &events,
                        &cancel,
                    ) {
                        Ok(()) => true,
                        Err(err) => {
                            *db_error = Some(err);
                            scan_cancel.cancel();
                            false
                        }
                    }
                };
                if flush_ok
                    && st.pending_candidates.is_empty()
                    && db
                        .update_recovery_session_status(
                            &session_id,
                            "Running",
                            Some(new_highest),
                            Utc::now().timestamp_millis(),
                        )
                        .is_ok()
                {
                    st.last_persisted_offset = new_highest;
                    st.last_offset_persist_at = Instant::now();
                }
            }

            if st.last_progress_emit.elapsed() >= PROGRESS_THROTTLE {
                st.last_progress_emit = Instant::now();
                drop(events.try_send(CoreEvent::RecoveryScanProgress {
                    session_id: session_id.clone(),
                    progress,
                }));
            }
        },
        |candidate| {
            let mut st = state.borrow_mut();
            if st.db_error.is_some() || cancel.is_cancelled() {
                return;
            }
            // CORE-24: deduplicate against pre-existing DB rows only on resume.
            if is_resume {
                let key = candidate_resume_key(candidate);
                if let Some(count) = existing_resume_key_counts.get_mut(&key)
                    && *count > 0
                {
                    *count -= 1;
                    return;
                }
            }
            st.kept_raw_ids.insert(candidate.id);
            st.new_candidates_count = st.new_candidates_count.saturating_add(1);
            st.pending_candidates.push(candidate.clone());
            if st.pending_candidates.len() >= CANDIDATE_BATCH_SIZE {
                let flush_res = {
                    let ScanFlushState {
                        nsrl_ctx,
                        pending_candidates,
                        id_map,
                        kept_raw_ids,
                        ..
                    } = &mut *st;
                    flush_and_maybe_filter_candidates(
                        nsrl_ctx,
                        persist_db,
                        &session_id,
                        pending_candidates,
                        id_map,
                        kept_raw_ids,
                        &events,
                        &cancel,
                    )
                };
                if let Err(err) = flush_res {
                    st.db_error = Some(err);
                    scan_cancel.cancel();
                } else if let Some(db) = persist_db
                    && st.pending_candidates.is_empty()
                    && st.highest_offset > st.last_persisted_offset
                    && db
                        .update_recovery_session_status(
                            &session_id,
                            "Running",
                            Some(st.highest_offset),
                            Utc::now().timestamp_millis(),
                        )
                        .is_ok()
                {
                    let highest = st.highest_offset;
                    st.last_persisted_offset = highest;
                    st.last_offset_persist_at = Instant::now();
                }
            }
        },
    );

    let mut st = state.into_inner();
    if st.db_error.is_none()
        && let Err(err) = flush_and_maybe_filter_candidates(
            &mut st.nsrl_ctx,
            persist_db,
            &session_id,
            &mut st.pending_candidates,
            &mut st.id_map,
            &mut st.kept_raw_ids,
            &events,
            &cancel,
        )
    {
        st.db_error = Some(err);
    }

    if let Some(err) = st.db_error {
        if let Some(db) = persist_db {
            drop(db.update_recovery_session_status(
                &session_id,
                "Failed",
                None,
                Utc::now().timestamp_millis(),
            ));
        }
        return Err(err);
    }

    let mut summary = match scan_res {
        Ok(summary) => summary,
        Err(err) => {
            let is_cancelled = matches!(err, RecoveryError::Cancelled) || cancel.is_cancelled();
            if let Some(db) = persist_db {
                let status = if is_cancelled { "Paused" } else { "Failed" };
                drop(db.update_recovery_session_status(
                    &session_id,
                    status,
                    Some(st.highest_offset),
                    Utc::now().timestamp_millis(),
                ));
            }
            return Err(if is_cancelled {
                BroomieError::Cancelled
            } else {
                BroomieError::Recovery(err)
            });
        }
    };

    let final_highest_offset = st.highest_offset.max(summary.bytes_scanned);
    summary.bytes_scanned = final_highest_offset;

    let nsrl_report = st.nsrl_ctx.map(|ctx| ctx.acc);

    if has_existing_candidates {
        existing_candidates.reserve(st.kept_raw_ids.len());
        for mut cand in summary.candidates.drain(..) {
            if st.kept_raw_ids.contains(&cand.id) {
                if let Some(&persisted_id) = st.id_map.get(&cand.id) {
                    cand.id = persisted_id;
                }
                existing_candidates.push(cand);
            }
        }
        summary.candidates = existing_candidates;
        summary.virtual_tree = build_virtual_tree(&[], &mut summary.candidates, &HashMap::new());
    } else {
        summary.candidates.retain_mut(|cand| {
            if !st.kept_raw_ids.contains(&cand.id) {
                return false;
            }
            if let Some(&persisted_id) = st.id_map.get(&cand.id) {
                cand.id = persisted_id;
            }
            true
        });
        if nsrl_report
            .as_ref()
            .is_some_and(|rep| rep.skipped_known_good > 0)
        {
            summary.virtual_tree =
                build_virtual_tree(&[], &mut summary.candidates, &HashMap::new());
        } else if let Some(ref mut tree) = summary.virtual_tree {
            remap_virtual_tree_ids(tree, &st.id_map);
        }
    }

    let final_status = if summary.cancelled {
        "Paused"
    } else {
        "Completed"
    };

    if let Some(db) = persist_db {
        let persisted_count = db
            .get_recovery_session(&session_id)?
            .map(|s| s.candidate_count)
            .unwrap_or(0);
        session_rec.filesystem = summary.filesystem.clone();
        session_rec.total_bytes = summary.total_bytes;
        session_rec.scanned_bytes = summary.bytes_scanned;
        session_rec.status = final_status.to_string();
        session_rec.bad_ranges_json =
            serde_json::to_string(&summary.bad_ranges).unwrap_or_else(|_| "[]".to_string());
        session_rec.candidate_count =
            persisted_count.max(u64::try_from(summary.candidates.len()).unwrap_or(u64::MAX));
        session_rec.last_scanned_offset = final_highest_offset;
        session_rec.updated_at = Utc::now();
        db.upsert_recovery_session(&session_rec)?;
    }

    let virtual_tree = summary.virtual_tree.take().into_iter().collect();
    Ok((summary, virtual_tree, nsrl_report))
}

fn send_event_respecting_cancel(
    events: &mpsc::Sender<CoreEvent>,
    event: CoreEvent,
    cancel: &CancellationToken,
) -> bool {
    if cancel.is_cancelled() {
        return false;
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.block_on(async {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => false,
                res = events.send(event) => res.is_ok(),
            }
        })
    } else {
        events.blocking_send(event).is_ok()
    }
}

fn flush_candidate_batch(
    persist_db: Option<&StorageDb>,
    session_id: &str,
    pending: &mut Vec<RecoveryCandidate>,
    id_map: &mut HashMap<u64, u64>,
    events: &mpsc::Sender<CoreEvent>,
    cancel: &CancellationToken,
) -> Result<(), BroomieError> {
    if pending.is_empty() {
        return Ok(());
    }

    if let Some(db) = persist_db {
        let records: Vec<RecoveryCandidateRecord> = pending
            .iter()
            .map(|c| candidate_to_record(session_id, c))
            .collect();
        let inserted_ids = db.insert_recovery_candidates(session_id, &records)?;
        for (cand, row_id) in pending.iter_mut().zip(inserted_ids) {
            if let Ok(persisted_id) = u64::try_from(row_id) {
                id_map.insert(cand.id, persisted_id);
                cand.id = persisted_id;
            }
        }
    }

    for candidate in pending.drain(..) {
        if !send_event_respecting_cancel(
            events,
            CoreEvent::RecoveryCandidateFound {
                session_id: session_id.to_string(),
                candidate: Box::new(candidate),
            },
            cancel,
        ) {
            tracing::debug!("recovery candidate event delivery stopped on cancel or drop");
            break;
        }
    }

    Ok(())
}

fn shift_candidate_partition_offset(cand: &mut RecoveryCandidate, partition_offset: u64) {
    if partition_offset == 0 {
        return;
    }
    if cand.offset > 0 || !cand.extents.is_empty() {
        cand.offset = cand.offset.saturating_add(partition_offset);
    }
    for ext in &mut cand.extents {
        ext.offset = ext.offset.saturating_add(partition_offset);
    }
}

fn remap_virtual_tree_ids(node: &mut VirtualTreeNode, id_map: &HashMap<u64, u64>) {
    if let Some(cid) = node.candidate_id
        && let Some(&new_id) = id_map.get(&cid)
    {
        node.candidate_id = Some(new_id);
    }
    for child in &mut node.children {
        remap_virtual_tree_ids(child, id_map);
    }
}

fn locked_encryption_details(status: EncryptionStatus) -> Option<(String, String)> {
    match status {
        EncryptionStatus::Luks { version } => Some((
            format!("LUKS{version}"),
            "Unlock the LUKS container first (e.g. `cryptsetup open`) and scan the unlocked /dev/mapper/<name> device.".to_string(),
        )),
        EncryptionStatus::BitLocker => Some((
            "BitLocker".to_string(),
            "Unlock the BitLocker volume first and scan the decrypted volume.".to_string(),
        )),
        EncryptionStatus::FileVault => Some((
            "FileVault".to_string(),
            "Unlock the APFS FileVault volume before scanning.".to_string(),
        )),
        EncryptionStatus::Unencrypted | EncryptionStatus::DmCrypt | EncryptionStatus::Unknown => {
            None
        }
    }
}

fn detect_source_kind(source_path: &Path, inspection: &DriveInspection) -> RecoverySourceKind {
    if !inspection.drive.mount_points.is_empty() {
        return RecoverySourceKind::Volume;
    }
    let path_str = source_path.to_string_lossy();
    if path_str.starts_with(r"\\.\") || path_str.starts_with("/dev/") {
        return RecoverySourceKind::Volume;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if let Ok(meta) = std::fs::metadata(source_path)
            && meta.file_type().is_block_device()
        {
            return RecoverySourceKind::Volume;
        }
    }
    RecoverySourceKind::Image
}

fn default_disk_image_map_path(image_path: &Path) -> PathBuf {
    let mut os = image_path.as_os_str().to_os_string();
    os.push(".map");
    PathBuf::from(os)
}

fn next_recovery_session_id() -> String {
    let seq = RECOVERY_SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("rec-{}-{seq}", Utc::now().timestamp_millis())
}

pub(crate) fn session_record_to_summary(rec: RecoverySessionRecord) -> RecoverySessionSummary {
    let bad_ranges: Vec<Extent> = serde_json::from_str(&rec.bad_ranges_json).unwrap_or_default();
    RecoverySessionSummary {
        id: rec.id,
        source_path: rec.source_path,
        source_kind: rec.source_kind,
        filesystem: rec.filesystem,
        scan_mode: rec.scan_mode,
        tier_mask: rec.tier_mask,
        total_bytes: rec.total_bytes,
        scanned_bytes: rec.scanned_bytes,
        status: rec.status,
        bad_ranges,
        candidate_count: rec.candidate_count,
        created_at_ms: rec.created_at.timestamp_millis(),
        updated_at_ms: rec.updated_at.timestamp_millis(),
    }
}

pub(crate) fn candidate_to_record(
    session_id: &str,
    cand: &RecoveryCandidate,
) -> RecoveryCandidateRecord {
    let payload = StoredExtentsPayload {
        extents: cand.extents.clone(),
        resident_hex: cand.resident_data.as_deref().map(encode_hex),
        extension: if cand.extension.is_empty() {
            None
        } else {
            Some(cand.extension.clone())
        },
    };
    let extents_json = serde_json::to_string(&payload).unwrap_or_else(|_| "[]".to_string());
    let (recoverability, intact_pct) = recoverability_to_parts(cand.recoverability);
    let timestamps_json =
        serde_json::to_string(&cand.timestamps).unwrap_or_else(|_| "{}".to_string());

    RecoveryCandidateRecord {
        id: None,
        session_id: session_id.to_string(),
        tier: cand.tier.tier_number(),
        offset: cand.offset,
        extents_json,
        size_bytes: cand.size_bytes,
        kind: cand.kind.clone(),
        category: media_category_str(cand.category).to_string(),
        original_name: cand.original_name.clone(),
        virtual_path: cand.virtual_path.clone(),
        validation_level: validation_level_str(cand.validation).to_string(),
        recoverability: recoverability.to_string(),
        intact_pct,
        timestamps_json,
    }
}

pub(crate) fn record_to_candidate(rec: RecoveryCandidateRecord) -> RecoveryCandidate {
    let (extents, resident_data, stored_ext) = decode_extents_payload(&rec.extents_json);
    let extension = stored_ext
        .or_else(|| {
            rec.original_name
                .as_deref()
                .and_then(|name| Path::new(name).extension())
                .and_then(|ext| ext.to_str())
                .map(str::to_ascii_lowercase)
        })
        .unwrap_or_else(|| infer_extension_from_kind(&rec.kind));

    let timestamps: RecoveryTimestamps =
        serde_json::from_str(&rec.timestamps_json).unwrap_or_default();

    RecoveryCandidate {
        id: rec.id.and_then(|v| u64::try_from(v).ok()).unwrap_or(0),
        tier: tier_from_u8(rec.tier),
        kind: rec.kind,
        category: media_category_from_str(&rec.category),
        extension,
        original_name: rec.original_name,
        virtual_path: rec.virtual_path,
        offset: rec.offset,
        extents,
        size_bytes: rec.size_bytes,
        validation: validation_level_from_str(&rec.validation_level),
        recoverability: recoverability_from_parts(&rec.recoverability, rec.intact_pct),
        timestamps,
        resident_data,
    }
}

fn decode_extents_payload(raw: &str) -> (Vec<Extent>, Option<Vec<u8>>, Option<String>) {
    if let Ok(payload) = serde_json::from_str::<StoredExtentsPayload>(raw) {
        let resident_data = payload.resident_hex.as_deref().and_then(decode_hex);
        return (payload.extents, resident_data, payload.extension);
    }
    if let Ok(extents) = serde_json::from_str::<Vec<Extent>>(raw) {
        return (extents, None, None);
    }
    if let Ok(pairs) = serde_json::from_str::<Vec<[u64; 2]>>(raw) {
        let extents = pairs
            .into_iter()
            .map(|[offset, length]| Extent { offset, length })
            .collect();
        return (extents, None, None);
    }
    (Vec::new(), None, None)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[(b >> 4) as usize]));
        out.push(char::from(HEX[(b & 0x0f) as usize]));
    }
    out
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for &[hi_b, lo_b] in hex.as_bytes().as_chunks::<2>().0 {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn infer_extension_from_kind(kind: &str) -> String {
    let lower = kind.trim().to_ascii_lowercase();
    match lower.as_str() {
        "png" | "jpeg" | "jpg" | "gif" | "webp" | "bmp" | "pdf" | "zip" | "tar" | "7z" | "mp4"
        | "mov" | "wav" | "avi" | "mkv" | "ogg" | "sqlite" | "heic" | "tiff" => lower,
        "gzip" => "gz".to_string(),
        _ => "bin".to_string(),
    }
}

const fn source_kind_str(kind: RecoverySourceKind) -> &'static str {
    match kind {
        RecoverySourceKind::Volume => "Volume",
        RecoverySourceKind::Image => "Image",
    }
}

const fn scan_mode_str(mode: ScanMode) -> &'static str {
    match mode {
        ScanMode::UnusedOnly => "UnusedOnly",
        ScanMode::FullRaw => "FullRaw",
    }
}

const fn tier_from_u8(tier: u8) -> RecoveryTier {
    match tier {
        1 => RecoveryTier::TrashUndo,
        2 => RecoveryTier::Snapshot,
        3 => RecoveryTier::FilesystemMetadata,
        _ => RecoveryTier::RawCarving,
    }
}

const fn media_category_str(cat: MediaCategory) -> &'static str {
    match cat {
        MediaCategory::Image => "Image",
        MediaCategory::Document => "Document",
        MediaCategory::Archive => "Archive",
        MediaCategory::Audio => "Audio",
        MediaCategory::Video => "Video",
        MediaCategory::Database => "Database",
        MediaCategory::Other => "Other",
    }
}

fn media_category_from_str(s: &str) -> MediaCategory {
    match s {
        "Image" | "Images" => MediaCategory::Image,
        "Document" | "Documents" => MediaCategory::Document,
        "Archive" | "Archives" => MediaCategory::Archive,
        "Audio" => MediaCategory::Audio,
        "Video" => MediaCategory::Video,
        "Database" | "Databases" => MediaCategory::Database,
        _ => MediaCategory::Other,
    }
}

const fn validation_level_str(level: ValidationLevel) -> &'static str {
    match level {
        ValidationLevel::Validated => "Validated",
        ValidationLevel::Heuristic => "Heuristic",
        ValidationLevel::Unverified => "Unverified",
    }
}

fn validation_level_from_str(s: &str) -> ValidationLevel {
    match s {
        "Validated" | "ChecksumVerified" | "ParsedStructure" => ValidationLevel::Validated,
        "Heuristic" | "HeaderOnly" => ValidationLevel::Heuristic,
        _ => ValidationLevel::Unverified,
    }
}

const fn recoverability_to_parts(rec: Recoverability) -> (&'static str, Option<u8>) {
    match rec {
        Recoverability::High => ("High", None),
        Recoverability::Partial { intact_pct } => ("Partial", Some(intact_pct)),
        Recoverability::Overwritten => ("Overwritten", None),
        Recoverability::TrimSuspected => ("TrimSuspected", None),
        Recoverability::Unverified => ("Unverified", None),
    }
}

fn recoverability_from_parts(s: &str, intact_pct: Option<u8>) -> Recoverability {
    match s {
        "High" => Recoverability::High,
        "Partial" => Recoverability::Partial {
            intact_pct: intact_pct.unwrap_or(50).clamp(1, 99),
        },
        "Overwritten" => Recoverability::Overwritten,
        "TrimSuspected" => Recoverability::TrimSuspected,
        _ => Recoverability::Unverified,
    }
}

/// Executes recovery-domain [`CoreCommand`] variants with deterministic mock fixtures.
#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::too_many_lines)]
pub(crate) async fn execute_mock_recovery_command(
    cmd: CoreCommand,
    home: &Path,
    unlocked_volumes: Arc<Mutex<HashMap<String, UnlockedVolumeEntry>>>,
    events: &mpsc::Sender<CoreEvent>,
    cancel: &CancellationToken,
) -> Result<(), BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }

    match cmd {
        CoreCommand::ScanTrashAndAuditUndo => {
            let trash_dir = home.join(".local/share/Trash");
            let item = TrashItem {
                id: "mock-trash-1".to_string(),
                name: "report-draft.pdf".to_string(),
                trash_path: trash_dir.join("files/report-draft.pdf"),
                metadata_path: Some(trash_dir.join("info/report-draft.pdf.trashinfo")),
                original_path: Some(home.join("Documents/report-draft.pdf")),
                deleted_at: Some(Utc::now()),
                size_bytes: 48_120,
                is_dir: false,
                source_trash_dir: trash_dir,
            };
            let session = AuditUndoSession {
                session_id: "mock-clean-session-1".to_string(),
                cleaner_ids: vec!["system.downloads".to_string()],
                timestamp: Utc::now(),
                matched_items: vec![item.clone()],
                unmatched_paths: Vec::new(),
                total_bytes: item.size_bytes,
            };
            emit_event(
                events,
                CoreEvent::TrashUndoReady {
                    sessions: vec![session],
                    items: vec![item],
                    permission_notices: Vec::new(),
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::RestoreTrashItems {
            item_ids,
            dest_dir,
            conflict_policy: _,
            dry_run,
        } => {
            let base = dest_dir.unwrap_or_else(|| home.join("Documents"));
            let items: Vec<RecoveryExportItemResult> = item_ids
                .iter()
                .map(|id| RecoveryExportItemResult {
                    candidate_id: None,
                    label: format!("{id}.pdf"),
                    source_desc: format!("trash:{id}"),
                    destination: Some(base.join(format!("{id}.pdf"))),
                    bytes_written: 48_120,
                    skipped: false,
                    dry_run,
                    error: None,
                })
                .collect();
            let bytes_written = items.iter().map(|i| i.bytes_written).sum();
            emit_event(
                events,
                CoreEvent::RecoveryExportCompleted(RecoveryExportSummary {
                    total_requested: items.len(),
                    succeeded: items.len(),
                    skipped: 0,
                    failed: 0,
                    bytes_written,
                    dry_run,
                    items,
                }),
            )
            .await;
            Ok(())
        }

        CoreCommand::EmptyTrash { dry_run } => {
            emit_event(
                events,
                CoreEvent::TrashEmptied(EmptyTrashSummary {
                    dry_run,
                    items_removed: 1,
                    bytes_freed: 48_120,
                    failed_count: 0,
                    errors: Vec::new(),
                    permission_notices: Vec::new(),
                    trash_roots: vec![home.join(".local/share/Trash")],
                }),
            )
            .await;
            Ok(())
        }

        CoreCommand::ListSnapshots => {
            let snapshots = vec![SnapshotInfo {
                id: "snapper:42".to_string(),
                provider: SnapshotProvider::Snapper,
                name: "Snapper #42".to_string(),
                created_at: Some(Utc::now()),
                root_path: PathBuf::from("/.snapshots/42/snapshot"),
                volume: "/".to_string(),
                description: Some("Daily pre-update snapshot".to_string()),
                is_read_only: true,
            }];
            emit_event(events, CoreEvent::SnapshotsReady(snapshots)).await;
            Ok(())
        }

        CoreCommand::BrowseSnapshotDir {
            snapshot_id,
            rel_path,
        } => {
            let prefix = if rel_path.as_os_str().is_empty() {
                PathBuf::new()
            } else {
                rel_path.clone()
            };
            let entries = vec![
                SnapshotEntry {
                    name: "Documents".to_string(),
                    rel_path: prefix.join("Documents"),
                    is_dir: true,
                    size_bytes: 0,
                    modified_at: Some(Utc::now()),
                },
                SnapshotEntry {
                    name: "notes.txt".to_string(),
                    rel_path: prefix.join("notes.txt"),
                    is_dir: false,
                    size_bytes: 2_048,
                    modified_at: Some(Utc::now()),
                },
            ];
            emit_event(
                events,
                CoreEvent::SnapshotEntriesReady {
                    snapshot_id,
                    rel_path,
                    entries,
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::RestoreSnapshotItems {
            snapshot_id,
            rel_paths,
            dest_dir,
            conflict_policy: _,
            dry_run,
        } => {
            let items: Vec<RecoveryExportItemResult> = rel_paths
                .iter()
                .map(|rel| {
                    let name = rel
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "restored".to_string());
                    RecoveryExportItemResult {
                        candidate_id: None,
                        label: name.clone(),
                        source_desc: format!("{snapshot_id}:{}", rel.display()),
                        destination: Some(dest_dir.join(name)),
                        bytes_written: 2_048,
                        skipped: false,
                        dry_run,
                        error: None,
                    }
                })
                .collect();
            let bytes_written = items.iter().map(|i| i.bytes_written).sum();
            emit_event(
                events,
                CoreEvent::RecoveryExportCompleted(RecoveryExportSummary {
                    total_requested: items.len(),
                    succeeded: items.len(),
                    skipped: 0,
                    failed: 0,
                    bytes_written,
                    dry_run,
                    items,
                }),
            )
            .await;
            Ok(())
        }

        CoreCommand::ListRecoveryDrives => {
            let drives = mock_drive_entries();
            emit_event(events, CoreEvent::RecoveryDrivesReady(drives)).await;
            Ok(())
        }

        CoreCommand::InspectRecoverySource {
            source_path,
            unlocked_session_id,
        } => {
            if let Some(sid) = unlocked_session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| extract_synthetic_session_id(&source_path))
            {
                let _ = resolve_unlocked_volume(&unlocked_volumes, sid)?;
            }
            let mut drive = mock_drive_entries()
                .into_iter()
                .nth(1)
                .unwrap_or_else(|| DriveEntry {
                    id: "mock-img".to_string(),
                    name: source_path.display().to_string(),
                    device_path: source_path.clone(),
                    mount_points: Vec::new(),
                    total_bytes: 64 * 1024 * 1024,
                    sector_size: 512,
                    filesystem: Some("NTFS".to_string()),
                    removable: true,
                    is_ssd: Some(false),
                    is_system_volume: false,
                    encryption: EncryptionStatus::Unencrypted,
                    scheme: broomie_recovery::PartitionScheme::Gpt,
                });
            drive.device_path = source_path;
            let inspection = DriveInspection {
                drive,
                partitions: vec![broomie_recovery::PartitionEntry {
                    index: 1,
                    name: Some("RecoveryPart".to_string()),
                    type_name: "Microsoft Basic Data (NTFS/FAT/exFAT)".to_string(),
                    type_guid: Some("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7".to_string()),
                    start_offset: 1_048_576,
                    size_bytes: 60 * 1024 * 1024,
                    bootable: false,
                    filesystem_hint: Some("NTFS".to_string()),
                }],
                header_hex: Some(
                    "00000000  eb 52 90 4e 54 46 53 20  20 20 20 00 02 08 00 00  |.R.NTFS    .....|\n"
                        .to_string(),
                ),
                warnings: Vec::new(),
                free_bytes_estimate: Some(32 * 1024 * 1024),
                permission_notice: None,
            };
            emit_event(
                events,
                CoreEvent::DriveInspectionReady(Box::new(inspection)),
            )
            .await;
            Ok(())
        }

        CoreCommand::ReadRecoverySourceHex {
            source_path,
            offset,
            length,
        } => {
            let count = length.min(512);
            let mut bytes = vec![0u8; count];
            let header = b"\x89PNG\r\n\x1a\nMockRecoveryHeader";
            let copy_len = header.len().min(count);
            bytes[..copy_len].copy_from_slice(&header[..copy_len]);
            emit_event(
                events,
                CoreEvent::RecoverySourceHexReady {
                    source_path,
                    offset,
                    bytes,
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::CheckRecoveryDestination {
            source_path,
            dest_dir,
        } => {
            emit_event(
                events,
                CoreEvent::RecoveryDestinationChecked {
                    source_path,
                    dest_dir,
                    check: DestinationCheck::Separate,
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::StartRecoveryScan {
            source_path,
            mode,
            categories: _,
            resume_session_id,
            allow_failing_drive,
            unlocked_session_id,
            nsrl_skip_known_good,
        } => {
            if let Some(sid) = unlocked_session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| extract_synthetic_session_id(&source_path))
            {
                let _ = resolve_unlocked_volume(&unlocked_volumes, sid)?;
            }
            if !allow_failing_drive
                && source_path
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .contains("failing")
            {
                let msg = format!(
                    "S.M.A.R.T. safety gate blocked direct recovery scan on failing drive `{}` (predictive S.M.A.R.T. failure). Create a sector-by-sector .img disk image first (CreateDiskImage), or re-run with explicit override (`allow_failing_drive = true`).",
                    source_path.display()
                );
                emit_event(events, CoreEvent::Error(msg.clone())).await;
                return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
                    path: source_path,
                    reason: msg,
                }));
            }
            let session_id =
                resume_session_id.unwrap_or_else(|| "mock-recovery-session-1".to_string());
            let mut candidates = mock_candidates();

            emit_event(
                events,
                CoreEvent::RecoveryScanProgress {
                    session_id: session_id.clone(),
                    progress: RecoveryScanProgress {
                        phase: "metadata".to_string(),
                        bytes_scanned: 512 * 1024,
                        total_bytes: 4 * 1024 * 1024,
                        candidates_found: 1,
                        bad_sector_ranges: 0,
                    },
                },
            )
            .await;

            for cand in &candidates {
                emit_event(
                    events,
                    CoreEvent::RecoveryCandidateFound {
                        session_id: session_id.clone(),
                        candidate: Box::new(cand.clone()),
                    },
                )
                .await;
            }

            if nsrl_skip_known_good == Some(true) {
                emit_event(
                    events,
                    CoreEvent::NsrlKnownGoodFiltered(Box::new(NsrlFilterReport {
                        total_candidates: candidates.len(),
                        skipped_known_good: 0,
                        retained_candidates: candidates.len(),
                        bytes_hashed: 0,
                        skipped_oversize: 0,
                    })),
                )
                .await;
            }

            let tree = build_virtual_tree(&[], &mut candidates, &HashMap::new());
            let virtual_tree: Vec<VirtualTreeNode> = tree.clone().into_iter().collect();
            let summary = RecoveryScanSummary {
                source_path,
                source_kind: RecoverySourceKind::Image,
                filesystem: "NTFS".to_string(),
                mode,
                total_bytes: 4 * 1024 * 1024,
                bytes_scanned: 4 * 1024 * 1024,
                candidates,
                virtual_tree: tree,
                bad_ranges: Vec::new(),
                warnings: Vec::new(),
                cancelled: false,
            };

            emit_event(
                events,
                CoreEvent::RecoveryScanCompleted {
                    session_id,
                    summary: Box::new(summary),
                    virtual_tree,
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::CreateDiskImage {
            source_path,
            dest_img_path,
            resume_map_path,
            allow_unknown_destination: _,
        } => {
            let map_path =
                resume_map_path.unwrap_or_else(|| default_disk_image_map_path(&dest_img_path));
            let total = 4 * 1024 * 1024u64;
            emit_event(
                events,
                CoreEvent::DiskImageProgress(DiskImageProgress {
                    bytes_done: total,
                    bytes_unreadable: 0,
                    total_bytes: total,
                    current_offset: total,
                }),
            )
            .await;
            emit_event(
                events,
                CoreEvent::DiskImageCompleted(DiskImageSummary {
                    source_path,
                    image_path: dest_img_path,
                    map_path,
                    total_bytes: total,
                    bytes_written: total,
                    bytes_unreadable: 0,
                    bad_ranges: Vec::new(),
                    completed: true,
                    cancelled: false,
                }),
            )
            .await;
            Ok(())
        }

        CoreCommand::CreateDdrescueImage {
            source_path,
            image_path,
            mapfile_path,
            options: _,
        } => {
            let total = 4 * 1024 * 1024u64;
            let map = DdrescueMapfile {
                current_pos: total,
                current_phase: DdrescuePhase::Finished,
                current_pass: 0,
                total_bytes: total,
                sector_size: 512,
                ranges: vec![DdrescueMapRange {
                    offset: 0,
                    length: total,
                    status: DdrescueRangeStatus::Finished,
                }],
                comments: Vec::new(),
            };
            let heatmap = build_bad_sector_heatmap(&map, 64);
            emit_event(
                events,
                CoreEvent::DdrescueProgress(DdrescueProgress {
                    phase: DdrescuePhase::Finished,
                    pass: 0,
                    bytes_rescued: total,
                    bytes_non_tried: 0,
                    bytes_non_trimmed: 0,
                    bytes_non_scraped: 0,
                    bytes_bad: 0,
                    total_bytes: total,
                    current_offset: total,
                    thermal_paused: false,
                    temperature_c: None,
                }),
            )
            .await;
            emit_event(
                events,
                CoreEvent::DdrescueCompleted(Box::new(DdrescueSummary {
                    source_path,
                    image_path,
                    mapfile_path,
                    total_bytes: total,
                    bytes_rescued: total,
                    bytes_bad: 0,
                    bytes_non_trimmed: 0,
                    bytes_non_scraped: 0,
                    bytes_non_tried: 0,
                    phases_completed: vec![DdrescuePhase::Copy],
                    retries_performed: 0,
                    bad_ranges: Vec::new(),
                    heatmap,
                    completed: true,
                    cancelled: false,
                })),
            )
            .await;
            Ok(())
        }

        CoreCommand::SearchLostPartitions { source_path } => {
            let report = LostPartitionReport {
                source_path,
                total_bytes: 64 * 1024 * 1024,
                sector_size: 512,
                primary_scheme: PartitionScheme::Gpt,
                backup_gpt_valid: true,
                partitions: vec![
                    LostPartitionCandidate {
                        index: 1,
                        start_offset: 1_048_576,
                        size_bytes: 20 * 1024 * 1024,
                        filesystem: "NTFS".to_string(),
                        label: Some("PrimaryData".to_string()),
                        scheme_source: PartitionDiscoverySource::PrimaryGpt,
                        status: LostPartitionStatus::Existing,
                        confidence: PartitionConfidence::High,
                        notes: vec!["Present in active GPT".to_string()],
                    },
                    LostPartitionCandidate {
                        index: 2,
                        start_offset: 24 * 1024 * 1024,
                        size_bytes: 16 * 1024 * 1024,
                        filesystem: "FAT32".to_string(),
                        label: Some("LOST_USB".to_string()),
                        scheme_source: PartitionDiscoverySource::FilesystemSignatureScan,
                        status: LostPartitionStatus::DeletedOrLost,
                        confidence: PartitionConfidence::High,
                        notes: vec!["Found via FAT32 boot-sector signature scan".to_string()],
                    },
                ],
                warnings: Vec::new(),
                read_only_notice: "Strictly read-only virtual inspection: source media and MBR/GPT tables were never modified. Scan any candidate virtually via SliceReadAt.".to_string(),
            };
            emit_event(events, CoreEvent::LostPartitionsReady(Box::new(report))).await;
            Ok(())
        }

        CoreCommand::ScanLostPartition {
            source_path,
            partition_offset: _,
            partition_length,
            config,
            unlocked_session_id,
        } => {
            if let Some(sid) = unlocked_session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| extract_synthetic_session_id(&source_path))
            {
                let _ = resolve_unlocked_volume(&unlocked_volumes, sid)?;
            }
            let session_id = "mock-partition-scan-1".to_string();
            let mut candidates = mock_candidates();
            let total_bytes = partition_length.max(1024 * 1024);

            emit_event(
                events,
                CoreEvent::RecoveryScanProgress {
                    session_id: session_id.clone(),
                    progress: RecoveryScanProgress {
                        phase: "metadata".to_string(),
                        bytes_scanned: total_bytes / 2,
                        total_bytes,
                        candidates_found: candidates.len(),
                        bad_sector_ranges: 0,
                    },
                },
            )
            .await;

            for cand in &candidates {
                emit_event(
                    events,
                    CoreEvent::RecoveryCandidateFound {
                        session_id: session_id.clone(),
                        candidate: Box::new(cand.clone()),
                    },
                )
                .await;
            }

            let tree = build_virtual_tree(&[], &mut candidates, &HashMap::new());
            let virtual_tree: Vec<VirtualTreeNode> = tree.clone().into_iter().collect();
            let summary = RecoveryScanSummary {
                source_path,
                source_kind: config.source_kind,
                filesystem: "FAT32".to_string(),
                mode: config.mode,
                total_bytes,
                bytes_scanned: total_bytes,
                candidates,
                virtual_tree: tree,
                bad_ranges: Vec::new(),
                warnings: Vec::new(),
                cancelled: false,
            };
            emit_event(
                events,
                CoreEvent::RecoveryScanCompleted {
                    session_id,
                    summary: Box::new(summary),
                    virtual_tree,
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::PreviewRecoveryCandidate {
            session_id,
            candidate_id,
            unlocked_session_id,
        } => {
            if let Some(sid) = unlocked_session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let _ = resolve_unlocked_volume(&unlocked_volumes, sid)?;
            }
            let snippet = b"Recovered mock preview snippet".to_vec();
            let text = String::from_utf8_lossy(&snippet).into_owned();
            emit_event(
                events,
                CoreEvent::RecoveryPreviewReady {
                    session_id,
                    candidate_id,
                    preview: PreviewPayload {
                        candidate_id,
                        kind: PreviewKind::TextSnippet,
                        data: snippet,
                        text: Some(text),
                        width: None,
                        height: None,
                        truncated: false,
                        note: None,
                    },
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::ExportRecoveryCandidates {
            session_id,
            candidate_ids,
            dest_dir,
            conflict_policy: _,
            allow_unknown_destination: _,
            dry_run,
            unlocked_session_id,
        } => {
            if let Some(sid) = unlocked_session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let _ = resolve_unlocked_volume(&unlocked_volumes, sid)?;
            }
            let items: Vec<RecoveryExportItemResult> = candidate_ids
                .iter()
                .map(|&id| RecoveryExportItemResult {
                    candidate_id: Some(id),
                    label: format!("recovered_{id}.bin"),
                    source_desc: format!("{session_id}:candidate:{id}"),
                    destination: Some(dest_dir.join(format!("recovered_{id}.bin"))),
                    bytes_written: 1024,
                    skipped: false,
                    dry_run,
                    error: None,
                })
                .collect();
            let bytes_written = items.iter().map(|i| i.bytes_written).sum();
            emit_event(
                events,
                CoreEvent::RecoveryExportCompleted(RecoveryExportSummary {
                    total_requested: items.len(),
                    succeeded: items.len(),
                    skipped: 0,
                    failed: 0,
                    bytes_written,
                    dry_run,
                    items,
                }),
            )
            .await;
            Ok(())
        }

        CoreCommand::ListRecoverySessions { limit } => {
            let mut sessions = vec![mock_session_summary("mock-recovery-session-1")];
            sessions.truncate(limit);
            emit_event(events, CoreEvent::RecoverySessionsReady(sessions)).await;
            Ok(())
        }

        CoreCommand::LoadRecoverySession {
            session_id,
            category: _,
            recoverability: _,
            search: _,
            limit,
            offset,
        } => {
            let mut candidates: Vec<RecoveryCandidate> = mock_candidates()
                .into_iter()
                .skip(offset)
                .take(limit)
                .collect();
            let virtual_tree = build_virtual_tree(&[], &mut candidates, &HashMap::new())
                .into_iter()
                .collect();
            let session = mock_session_summary(&session_id);
            emit_event(
                events,
                CoreEvent::RecoverySessionLoaded {
                    session: Box::new(session),
                    candidates,
                    virtual_tree,
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::DeleteRecoverySession { session_id } => {
            emit_event(
                events,
                CoreEvent::RecoverySessionDeleted {
                    session_id,
                    deleted: true,
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::GenerateDdrescueDomainMapfile {
            output_mapfile_path,
            ..
        } => {
            emit_event(
                events,
                CoreEvent::DdrescueDomainMapfileReady {
                    output_mapfile_path,
                    range_count: 2,
                    domain_bytes: 2 * 1024 * 1024,
                    total_bytes: 4 * 1024 * 1024,
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::ApplyDdrescueFillMode {
            image_path, marker, ..
        } => {
            emit_event(
                events,
                CoreEvent::DdrescueFillModeCompleted(Box::new(FillModeReport {
                    image_path,
                    bad_ranges_filled: 1,
                    bytes_filled: 4096,
                    marker: marker.into_bytes(),
                })),
            )
            .await;
            Ok(())
        }

        CoreCommand::AnalyzeDdrescueBadSectorImpact { .. } => {
            emit_event(
                events,
                CoreEvent::DdrescueBadSectorImpactReady(Vec::<FileCorruptionReport>::new()),
            )
            .await;
            Ok(())
        }

        CoreCommand::RepairMp4Streaming {
            broken_path,
            reference_path,
            output_path,
            strategy,
            dry_run,
        } => {
            emit_event(
                events,
                CoreEvent::Mp4RepairCompleted(Box::new(Mp4RepairReport {
                    broken_path,
                    reference_path,
                    output_path,
                    reference_tracks: 2,
                    mdat_offset: 32,
                    mdat_size: 1_048_576,
                    reconstructed_video_samples: 180,
                    reconstructed_audio_samples: 240,
                    estimated_duration_secs: 6.0,
                    bytes_written: 1_052_672,
                    dry_run,
                    drift_compensated_ms: 0,
                    strategy_used: strategy,
                    notes: vec!["Mock streaming MP4 repair".to_string()],
                })),
            )
            .await;
            Ok(())
        }

        CoreCommand::BuildRecoveryMacbTimeline {
            cluster_window_secs,
            ..
        } => {
            let entry = MacbTimelineEntry {
                timestamp: Utc::now(),
                event_flags: "m.cb".to_string(),
                kinds: vec![MacbEventKind::Modified, MacbEventKind::Born],
                size_bytes: 4096,
                virtual_path: "<Deleted Root>/Docs/readme.txt".to_string(),
                candidate_id: Some(1),
                kind_label: "NTFS Deleted File".to_string(),
                offset: 1024,
            };
            let report = MacbTimelineReport {
                total_events: 1,
                cluster_window_secs: cluster_window_secs.max(1),
                entries: vec![entry.clone()],
                clusters: vec![MacbTimelineCluster {
                    window_start: entry.timestamp,
                    window_end: entry.timestamp,
                    event_count: 1,
                    summary: "1 event(s) across 1 path(s)".to_string(),
                    entries: vec![entry],
                }],
            };
            let csv = format_mactime_csv(&report);
            emit_event(
                events,
                CoreEvent::RecoveryMacbTimelineReady {
                    report: Box::new(report),
                    mactime_csv: csv,
                },
            )
            .await;
            Ok(())
        }

        CoreCommand::SearchUnallocatedKeywords {
            source_path,
            request,
            unlocked_session_id,
            ..
        } => {
            if let Some(sid) = unlocked_session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| extract_synthetic_session_id(&source_path))
            {
                let _ = resolve_unlocked_volume(&unlocked_volumes, sid)?;
            }
            let pat = request.patterns.first().cloned().unwrap_or_default();
            let hits = if pat.is_empty() {
                Vec::new()
            } else {
                vec![KeywordSearchHit {
                    offset: 4096,
                    pattern_index: 0,
                    pattern: pat.clone(),
                    matched_text: pat.clone(),
                    context_preview: pat,
                    is_unallocated: true,
                }]
            };
            emit_event(
                events,
                CoreEvent::UnallocatedKeywordSearchReady(Box::new(KeywordSearchReport {
                    bytes_searched: 4 * 1024 * 1024,
                    hits,
                    truncated: false,
                    cancelled: false,
                })),
            )
            .await;
            Ok(())
        }

        CoreCommand::DiffSnapperSnapshots {
            config_name,
            pre_id,
            post_id,
        } => {
            emit_event(
                events,
                CoreEvent::SnapperDiffReady(Box::new(SnapperDiffReport {
                    config_name,
                    pre_id,
                    post_id,
                    entries: vec![SnapperDiffEntry {
                        status_code: "c.....".to_string(),
                        kind: SnapperChangeKind::Modified,
                        rel_path: PathBuf::from("etc/hosts"),
                    }],
                    created_count: 0,
                    deleted_count: 0,
                    modified_count: 1,
                })),
            )
            .await;
            Ok(())
        }

        CoreCommand::RollbackSnapperSnapshot {
            config_name,
            snapshot_id,
            dry_run,
        } => {
            emit_event(
                events,
                CoreEvent::SnapperRollbackCompleted(Box::new(SnapperRollbackResult {
                    config_name: config_name.clone(),
                    snapshot_id,
                    dry_run,
                    command_preview: format!("snapper -c {config_name} rollback {snapshot_id}"),
                    succeeded: true,
                    detail: if dry_run {
                        "Mock dry-run snapper rollback preview".to_string()
                    } else {
                        "Mock snapper rollback completed".to_string()
                    },
                })),
            )
            .await;
            Ok(())
        }

        CoreCommand::ReloadExternalCarvingRules { .. } => {
            emit_event(events, CoreEvent::ExternalCarvingRulesReloaded { count: 4 }).await;
            Ok(())
        }

        CoreCommand::StitchCameraVideoAcr {
            source_path,
            output_dir,
            options,
            unlocked_session_id,
        } => {
            if let Some(sid) = unlocked_session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| extract_synthetic_session_id(&source_path))
            {
                let _ = resolve_unlocked_volume(&unlocked_volumes, sid)?;
            }
            emit_event(
                events,
                CoreEvent::AcrVideoStitchCompleted(Box::new(AcrStitchReport {
                    source_path,
                    output_dir: output_dir.clone(),
                    output_files: vec![output_dir.join("stitched_001.mp4")],
                    video_frames_stitched: 120,
                    audio_frames_stitched: 160,
                    telemetry_packets_found: 12,
                    gop_clusters_linked: 3,
                    lrv_proxies_skipped: 1,
                    bytes_written: 2_097_152,
                    dry_run: options.dry_run,
                    notes: vec!["Mock ACR camera video stitch".to_string()],
                })),
            )
            .await;
            Ok(())
        }

        CoreCommand::ScanVirtualRaid {
            config,
            unlocked_session_id,
            run_scan,
            mode,
            ..
        } => {
            let sid = if let Some(existing) = unlocked_session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                existing.to_string()
            } else {
                "mock-raid-1".to_string()
            };
            let mock_reader: Arc<dyn ReadAt> = Arc::new(MemorySource::new(vec![0u8; 64 * 1024]));
            insert_unlocked_volume_with_id(
                &unlocked_volumes,
                sid.clone(),
                UnlockedVolumeEntry {
                    reader: mock_reader,
                    sector_size: config.sector_size.max(512),
                    source_path: PathBuf::from(format!("raid://{sid}")),
                    created_at: Instant::now(),
                    ttl: DEFAULT_UNLOCK_SESSION_TTL,
                },
            )?;
            let missing: Vec<usize> = config
                .members
                .iter()
                .filter(|m| m.path.is_none())
                .map(|m| m.slot_index)
                .collect();
            let inspection = VirtualRaidInspection {
                level: config.level,
                layout: config.layout,
                chunk_size_bytes: config.chunk_size_bytes,
                total_members: config.members.len(),
                present_members: config.members.len().saturating_sub(missing.len()),
                degraded: !missing.is_empty(),
                reconstructable: true,
                missing_member_slots: missing,
                logical_size_bytes: 64 * 1024,
                mdadm_uuid: None,
                mdadm_name: None,
                is_synology_shr: false,
                shr_bands_count: 0,
                warnings: Vec::new(),
            };
            emit_event(
                events,
                CoreEvent::VirtualRaidReady {
                    session_id: sid.clone(),
                    inspection: Box::new(inspection),
                },
            )
            .await;
            if run_scan {
                let mut cands = mock_candidates();
                let tree = build_virtual_tree(&[], &mut cands, &HashMap::new());
                let virtual_tree = tree.clone().into_iter().collect();
                emit_event(
                    events,
                    CoreEvent::RecoveryScanCompleted {
                        session_id: "mock-raid-scan-1".to_string(),
                        summary: Box::new(RecoveryScanSummary {
                            source_path: PathBuf::from(format!("raid://{sid}")),
                            source_kind: RecoverySourceKind::Image,
                            filesystem: "NTFS".to_string(),
                            mode: mode.unwrap_or(ScanMode::UnusedOnly),
                            total_bytes: 64 * 1024,
                            bytes_scanned: 64 * 1024,
                            candidates: cands,
                            virtual_tree: tree,
                            bad_ranges: Vec::new(),
                            warnings: Vec::new(),
                            cancelled: false,
                        }),
                        virtual_tree,
                    },
                )
                .await;
            }
            Ok(())
        }

        _ => Err(BroomieError::Other(
            "non-recovery command dispatched to mock recovery bridge".to_string(),
        )),
    }
}

#[cfg(any(test, feature = "test-support"))]
fn mock_drive_entries() -> Vec<DriveEntry> {
    vec![
        DriveEntry {
            id: "nvme0n1p2".to_string(),
            name: "System NVMe".to_string(),
            device_path: PathBuf::from("/dev/nvme0n1p2"),
            mount_points: vec![PathBuf::from("/")],
            total_bytes: 512 * 1024 * 1024 * 1024,
            sector_size: 512,
            filesystem: Some("ext4".to_string()),
            removable: false,
            is_ssd: Some(true),
            is_system_volume: true,
            encryption: EncryptionStatus::Unencrypted,
            scheme: broomie_recovery::PartitionScheme::Gpt,
        },
        DriveEntry {
            id: "sdb1".to_string(),
            name: "External USB".to_string(),
            device_path: PathBuf::from("/dev/sdb1"),
            mount_points: vec![PathBuf::from("/mnt/usb")],
            total_bytes: 32 * 1024 * 1024 * 1024,
            sector_size: 512,
            filesystem: Some("exFAT".to_string()),
            removable: true,
            is_ssd: Some(false),
            is_system_volume: false,
            encryption: EncryptionStatus::Unencrypted,
            scheme: broomie_recovery::PartitionScheme::Gpt,
        },
    ]
}

#[cfg(any(test, feature = "test-support"))]
fn mock_candidates() -> Vec<RecoveryCandidate> {
    vec![
        RecoveryCandidate {
            id: 1,
            tier: RecoveryTier::FilesystemMetadata,
            kind: "NTFS Deleted File".to_string(),
            category: MediaCategory::Document,
            extension: "txt".to_string(),
            original_name: Some("readme.txt".to_string()),
            virtual_path: Some("<Deleted Root>/Docs/readme.txt".to_string()),
            offset: 0,
            extents: Vec::new(),
            size_bytes: 28,
            validation: ValidationLevel::Validated,
            recoverability: Recoverability::High,
            timestamps: RecoveryTimestamps::default(),
            resident_data: Some(b"Recovered mock resident text".to_vec()),
        },
        RecoveryCandidate {
            id: 2,
            tier: RecoveryTier::RawCarving,
            kind: "PNG".to_string(),
            category: MediaCategory::Image,
            extension: "png".to_string(),
            original_name: None,
            virtual_path: None,
            offset: 65_536,
            extents: vec![Extent {
                offset: 65_536,
                length: 4_096,
            }],
            size_bytes: 4_096,
            validation: ValidationLevel::Validated,
            recoverability: Recoverability::High,
            timestamps: RecoveryTimestamps::default(),
            resident_data: None,
        },
    ]
}

#[cfg(any(test, feature = "test-support"))]
fn mock_session_summary(session_id: &str) -> RecoverySessionSummary {
    let now_ms = Utc::now().timestamp_millis();
    RecoverySessionSummary {
        id: session_id.to_string(),
        source_path: "/tmp/mock-disk.img".to_string(),
        source_kind: "Image".to_string(),
        filesystem: "NTFS".to_string(),
        scan_mode: "UnusedOnly".to_string(),
        tier_mask: (1 << 2) | (1 << 3),
        total_bytes: 4 * 1024 * 1024,
        scanned_bytes: 4 * 1024 * 1024,
        status: "Completed".to_string(),
        bad_ranges: Vec::new(),
        candidate_count: 2,
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
    }
}

struct TrashUndoScanOutcome {
    sessions: Vec<AuditUndoSession>,
    items: Vec<TrashItem>,
    permission_notices: Vec<TrashPermissionNotice>,
}

fn scan_trash_and_audit_undo_with_scanner<F>(
    storage: Option<&StorageDb>,
    scanner: F,
) -> Result<TrashUndoScanOutcome, BroomieError>
where
    F: FnOnce() -> Result<TrashScanReport, RecoveryError>,
{
    let audit_refs: Vec<AuditDeletionRef> = if let Some(db) = storage {
        db.list_audit_logs(AUDIT_UNDO_QUERY_LIMIT)?
            .into_iter()
            .filter(|rec| {
                rec.deletion_mode.eq_ignore_ascii_case("Trash")
                    && rec.outcome.eq_ignore_ascii_case("Trashed")
            })
            .map(|rec| AuditDeletionRef {
                session_id: rec.session_id,
                timestamp: rec.timestamp,
                cleaner_id: rec.cleaner_id,
                path: rec.path,
                size_bytes: rec.size_bytes,
                deletion_mode: rec.deletion_mode,
                outcome: rec.outcome,
            })
            .collect()
    } else {
        Vec::new()
    };

    let report = scanner()?;
    let sessions = correlate_audit_undo_sessions(&audit_refs, &report.items);
    Ok(TrashUndoScanOutcome {
        sessions,
        items: report.items,
        permission_notices: report.permission_notices,
    })
}

fn restore_trash_items_with_scanner<F>(
    item_ids: &[String],
    dest_dir: Option<&Path>,
    conflict_policy: broomie_recovery::ConflictPolicy,
    dry_run: bool,
    guard: &SafetyGuard,
    scanner: F,
) -> Result<RecoveryExportSummary, BroomieError>
where
    F: FnOnce() -> Result<TrashScanReport, RecoveryError>,
{
    let report = scanner()?;
    let by_id: HashMap<&str, &TrashItem> = report
        .items
        .iter()
        .map(|item| (item.id.as_str(), item))
        .collect();

    let mut selected = Vec::with_capacity(item_ids.len());
    for id in item_ids {
        let found = by_id.get(id.as_str()).ok_or_else(|| {
            if let Some(notice) = report.permission_notices.first() {
                BroomieError::Recovery(RecoveryError::PermissionDenied {
                    path: notice.path.clone(),
                    hint: notice.hint.clone(),
                })
            } else {
                BroomieError::NotFound(format!("trash item `{id}` not found"))
            }
        })?;
        selected.push((*found).clone());
    }

    for item in &selected {
        if let Some(dir) = dest_dir {
            let target = dir.join(portable_name(&item.name));
            guard.validate_recovery_target(&target)?;
        } else if let Some(orig) = item.original_path.as_ref() {
            guard.validate_recovery_target(orig)?;
            if let Some(parent) = orig.parent() {
                let leaf = orig
                    .file_name()
                    .map(|n| portable_name(&n.to_string_lossy()))
                    .unwrap_or_else(|| portable_name(&item.name));
                guard.validate_recovery_target(&parent.join(leaf))?;
            }
        }
    }

    let forbidden = guard.recovery_forbidden_prefixes();
    Ok(restore_trash_items(
        &selected,
        dest_dir,
        conflict_policy,
        dry_run,
        &forbidden,
    )?)
}

async fn emit_event(events: &mpsc::Sender<CoreEvent>, event: CoreEvent) {
    if let Err(err) = events.send(event).await {
        tracing::debug!(%err, "core event receiver dropped");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use broomie_platform::{PrivilegeLevel, StandardPaths};
    use broomie_recovery::MACOS_TRASH_FDA_HINT;
    use broomie_storage::AuditRecord;
    use tempfile::TempDir;

    #[test]
    fn scan_trash_and_audit_undo_keeps_audit_sessions_when_trash_has_permission_notice()
    -> Result<(), Box<dyn std::error::Error>> {
        let db = StorageDb::open_in_memory()?;
        db.record_audit(&AuditRecord {
            id: None,
            session_id: "undo-sess-1".to_string(),
            timestamp: Utc::now(),
            cleaner_id: "system.downloads".to_string(),
            path: "/Users/alice/Downloads/installer.dmg".to_string(),
            size_bytes: 2048,
            deletion_mode: "Trash".to_string(),
            risk_level: "Safe".to_string(),
            outcome: "Trashed".to_string(),
            error_msg: None,
        })?;

        let notice = TrashPermissionNotice {
            path: PathBuf::from("/Users/alice/.Trash"),
            hint: MACOS_TRASH_FDA_HINT.to_string(),
        };
        let outcome = scan_trash_and_audit_undo_with_scanner(Some(&db), || {
            Ok(TrashScanReport {
                items: Vec::new(),
                permission_notices: vec![notice.clone()],
            })
        })?;

        assert!(outcome.items.is_empty());
        assert_eq!(outcome.permission_notices, vec![notice]);
        assert_eq!(outcome.sessions.len(), 1);
        assert_eq!(outcome.sessions[0].session_id, "undo-sess-1");
        assert_eq!(
            outcome.sessions[0].unmatched_paths,
            vec!["/Users/alice/Downloads/installer.dmg"]
        );
        Ok(())
    }

    #[test]
    fn restore_trash_items_surfaces_permission_denied_when_item_missing_under_notice()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);

        let err = restore_trash_items_with_scanner(
            &["macos:/Users/alice/.Trash/foo".to_string()],
            None,
            broomie_recovery::ConflictPolicy::Rename,
            true,
            &guard,
            || {
                Ok(TrashScanReport {
                    items: Vec::new(),
                    permission_notices: vec![TrashPermissionNotice {
                        path: PathBuf::from("/Users/alice/.Trash"),
                        hint: MACOS_TRASH_FDA_HINT.to_string(),
                    }],
                })
            },
        )
        .expect_err("missing item with FDA notice must surface PermissionDenied");

        assert!(matches!(
            err,
            BroomieError::Recovery(RecoveryError::PermissionDenied { ref hint, .. })
                if hint.contains("Full Disk Access")
        ));
        Ok(())
    }

    #[test]
    fn read_recovery_source_hex_gracefully_handles_raw_block_device_permission_denied()
    -> Result<(), Box<dyn std::error::Error>> {
        let raw_bytes =
            read_recovery_source_hex_with(Path::new("/dev/disk0"), 0, 512, |p, _, _| {
                Err(RecoveryError::PermissionDenied {
                    path: p.to_path_buf(),
                    hint: "requires root elevation (sudo)".to_string(),
                })
            })?;
        assert!(
            raw_bytes.is_empty(),
            "raw block device PermissionDenied must return empty bytes instead of error"
        );

        let img_err =
            read_recovery_source_hex_with(Path::new("/tmp/locked.img"), 0, 512, |p, _, _| {
                Err(RecoveryError::PermissionDenied {
                    path: p.to_path_buf(),
                    hint: "check file permissions".to_string(),
                })
            })
            .expect_err("regular image file PermissionDenied must still fail");
        assert!(matches!(
            img_err,
            BroomieError::Recovery(RecoveryError::PermissionDenied { .. })
        ));
        Ok(())
    }

    #[test]
    fn resolve_effective_ddrescue_options_honors_config_pause_threshold() {
        let none_opts = DdrescueOptions {
            thermal_pause_celsius: None,
            ..Default::default()
        };
        let resolved_none = resolve_effective_ddrescue_options(&none_opts, Some(42));
        assert_eq!(resolved_none.thermal_pause_celsius, Some(42));
        assert_eq!(resolved_none.thermal_resume_celsius, Some(35));

        let def_opts = DdrescueOptions::default();
        let resolved_def = resolve_effective_ddrescue_options(&def_opts, Some(43));
        assert_eq!(resolved_def.thermal_pause_celsius, Some(43));
        assert_eq!(resolved_def.thermal_resume_celsius, Some(36));

        let custom_opts = DdrescueOptions {
            thermal_pause_celsius: Some(62),
            thermal_resume_celsius: Some(50),
            ..Default::default()
        };
        let resolved_custom = resolve_effective_ddrescue_options(&custom_opts, Some(43));
        assert_eq!(resolved_custom.thermal_pause_celsius, Some(62));
        assert_eq!(resolved_custom.thermal_resume_celsius, Some(50));
    }

    fn build_unit_test_png() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let img: image::ImageBuffer<image::Rgb<u8>, Vec<u8>> =
            image::ImageBuffer::from_fn(24, 24, |x, y| {
                image::Rgb([(x * 9) as u8, (y * 9) as u8, 180])
            });
        let mut cur = std::io::Cursor::new(Vec::new());
        img.write_to(&mut cur, image::ImageFormat::Png)?;
        Ok(cur.into_inner())
    }

    fn make_smart_report(device_id: &str, temp_c: Option<i32>) -> SmartPredictiveReport {
        SmartPredictiveReport {
            device_id: device_id.to_string(),
            model: "Test Drive".to_string(),
            protocol: broomie_monitor::SmartProtocol::Sata,
            grade: broomie_monitor::SmartHealthGrade::Healthy,
            temperature_c: temp_c,
            wear_percent: None,
            reallocated_sectors: None,
            reported_uncorrect: None,
            command_timeouts: None,
            pending_sectors: None,
            uncorrectable_sectors: None,
            nvme_critical_warning: None,
            nvme_available_spare: None,
            nvme_media_errors: None,
            power_on_hours: Some(100),
            data_units_written_tb: None,
            reasons: Vec::new(),
            recommend_image_first: false,
        }
    }

    #[test]
    fn core36_smart_temperature_matching_avoids_prefix_collisions_and_cross_drive_fallback()
    -> Result<(), Box<dyn std::error::Error>> {
        let reports = vec![
            make_smart_report("/dev/sda", Some(38)),
            make_smart_report("/dev/nvme0", Some(74)),
            make_smart_report("/dev/nvme1", Some(45)),
            make_smart_report("PhysicalDrive1", Some(41)),
            make_smart_report("/dev/disk1", Some(39)),
            make_smart_report("/dev/mmcblk1", Some(44)),
        ];

        // Exact & partition-stripped matches succeed, including /dev/-less IDs.
        assert_eq!(
            probe_source_smart_temperature_c_with(Path::new("/dev/sda"), &reports),
            Some(38)
        );
        assert_eq!(
            probe_source_smart_temperature_c_with(Path::new("/dev/sda12"), &reports),
            Some(38)
        );
        assert_eq!(
            probe_source_smart_temperature_c_with(Path::new("sda"), &reports),
            Some(38)
        );
        assert_eq!(
            probe_source_smart_temperature_c_with(Path::new("/dev/nvme0n1p2"), &reports),
            Some(74)
        );
        assert_eq!(
            probe_source_smart_temperature_c_with(Path::new(r"\\.\PhysicalDrive1"), &reports),
            Some(41)
        );
        assert_eq!(
            probe_source_smart_temperature_c_with(Path::new("/dev/rdisk1s2"), &reports),
            Some(39)
        );
        assert_eq!(
            probe_source_smart_temperature_c_with(Path::new("/dev/mmcblk1p2"), &reports),
            Some(44)
        );

        // Prefix collisions MUST NOT match.
        assert_eq!(
            probe_source_smart_temperature_c_with(Path::new("/dev/sdaa"), &reports),
            None
        );
        assert_eq!(
            probe_source_smart_temperature_c_with(Path::new("/dev/sdaa1"), &reports),
            None
        );
        assert_eq!(
            probe_source_smart_temperature_c_with(Path::new(r"\\.\PhysicalDrive10"), &reports),
            None
        );
        assert_eq!(
            probe_source_smart_temperature_c_with(Path::new("/dev/nvme10n1"), &reports),
            None
        );
        assert_eq!(
            probe_source_smart_temperature_c_with(Path::new("/dev/disk10s1"), &reports),
            None
        );
        assert_eq!(
            probe_source_smart_temperature_c_with(Path::new("/dev/mmcblk10p1"), &reports),
            None
        );

        // Unmatched raw device MUST return None (no cross-drive max fallback to 74C NVMe).
        assert_eq!(
            probe_source_smart_temperature_c_with(Path::new("/dev/sdb"), &reports),
            None
        );

        // Non-device regular file path MUST return None even if named like a device.
        let tmp = TempDir::new()?;
        let fake_img = tmp.path().join("sda");
        std::fs::write(&fake_img, b"img")?;
        assert_eq!(
            probe_source_smart_temperature_c_with(&fake_img, &reports),
            None
        );
        assert_eq!(
            probe_source_smart_temperature_c_with(&tmp.path().join("nonexistent_sda"), &reports),
            None
        );

        Ok(())
    }

    #[test]
    fn core25_smart_gate_enforced_for_raw_block_device_and_volume_kind()
    -> Result<(), Box<dyn std::error::Error>> {
        let res = enforce_smart_gate_with_probe(
            Path::new("/dev/sda"),
            RecoverySourceKind::Image,
            false,
            |_| DriveSmartStatus::Failing {
                reasons: vec!["Reallocated sectors = 64".to_string()],
            },
        );
        assert!(matches!(
            res,
            Err(RecoveryError::FailingDriveBlocked { .. })
        ));

        let vol_res = enforce_smart_gate_with_probe(
            Path::new("/mnt/usb_vol"),
            RecoverySourceKind::Volume,
            false,
            |_| DriveSmartStatus::Failing {
                reasons: vec!["Pending sectors = 8".to_string()],
            },
        );
        assert!(matches!(
            vol_res,
            Err(RecoveryError::FailingDriveBlocked { .. })
        ));

        // Explicit override permits failing drive scan.
        enforce_smart_gate_with_probe(
            Path::new("/dev/sda"),
            RecoverySourceKind::Volume,
            true,
            |_| DriveSmartStatus::Failing {
                reasons: vec!["Pending sectors = 8".to_string()],
            },
        )?;

        Ok(())
    }

    #[test]
    fn core37_bounded_mapfile_reader_rejects_oversize_symlink_and_dir()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let small = tmp.path().join("ok.map");
        std::fs::write(&small, "0x00000000 0x00001000 +\n")?;
        let read_ok = read_bounded_mapfile_string(&small)?;
        assert!(read_ok.contains("0x00001000"));

        let oversize = tmp.path().join("huge.map");
        let f = std::fs::File::create(&oversize)?;
        f.set_len(MAX_DDRESCUE_MAPFILE_BYTES + 1)?;
        let oversize_err = read_bounded_mapfile_string(&oversize)
            .expect_err("mapfile larger than 64 MiB must be rejected");
        assert!(matches!(
            oversize_err,
            BroomieError::Recovery(RecoveryError::InvalidFormat(_))
        ));

        let dir_err = read_bounded_mapfile_string(tmp.path())
            .expect_err("directory mapfile path must be rejected");
        assert!(matches!(
            dir_err,
            BroomieError::Recovery(RecoveryError::UnsafeTargetPath { .. })
        ));

        #[cfg(unix)]
        {
            let link = tmp.path().join("link.map");
            std::os::unix::fs::symlink(&small, &link)?;
            let link_err =
                read_bounded_mapfile_string(&link).expect_err("symlink mapfile must be rejected");
            assert!(matches!(
                link_err,
                BroomieError::Recovery(RecoveryError::UnsafeTargetPath { .. })
            ));
        }
        Ok(())
    }

    struct CrashCheckReader {
        inner: MemorySource,
        db: Arc<StorageDb>,
        session_id: String,
        png_offsets: Vec<u64>,
        cancel_after_advance: Option<CancellationToken>,
        slept_once: std::sync::atomic::AtomicBool,
        saw_persisted_advance: std::sync::atomic::AtomicBool,
        violation: Mutex<Option<String>>,
    }

    impl ReadAt for CrashCheckReader {
        fn len(&self) -> std::io::Result<u64> {
            self.inner.len()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            // Delay prefetch of window 1 (> 8 MiB) by > 500ms once so the time-based
            // checkpoint fires on window 1's progress callback after buffering off0/off1.
            if offset >= 8 * 1024 * 1024
                && !self
                    .slept_once
                    .swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                std::thread::sleep(Duration::from_millis(600));
            }
            if let Ok(Some(sess)) = self.db.get_recovery_session(&self.session_id)
                && sess.last_scanned_offset > 0
            {
                self.saw_persisted_advance
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                if let Ok(cands) = load_all_session_candidates(&self.db, &self.session_id) {
                    for &expected_off in &self.png_offsets {
                        if expected_off + 1024 <= sess.last_scanned_offset
                            && !cands.iter().any(|c| c.offset == expected_off)
                            && let Ok(mut v) = self.violation.lock()
                        {
                            *v = Some(format!(
                                "last_scanned_offset={} advanced ahead of unflushed candidate at offset {}",
                                sess.last_scanned_offset, expected_off
                            ));
                        }
                    }
                }
                if let Some(ref cancel) = self.cancel_after_advance
                    && offset >= 24 * 1024 * 1024
                {
                    cancel.cancel();
                }
            }
            self.inner.read_at(offset, buf)
        }
    }

    #[test]
    fn core23_and_core24_checkpoint_flushes_pending_candidates_before_advancing_offset_and_resumes_cleanly()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let db = Arc::new(StorageDb::open(&tmp.path().join("core23.db"))?);
        let png = build_unit_test_png()?;

        let off0 = 4096u64;
        let off1 = 9 * 1024 * 1024u64;
        let off2 = 26 * 1024 * 1024u64;
        let mut disk = vec![0u8; 33 * 1024 * 1024];
        disk[off0 as usize..off0 as usize + png.len()].copy_from_slice(&png);
        disk[off1 as usize..off1 as usize + png.len()].copy_from_slice(&png);
        disk[off2 as usize..off2 as usize + png.len()].copy_from_slice(&png);

        let session_id = "core23-resume-sess".to_string();
        let cancel1 = CancellationToken::new();
        let reader = Arc::new(CrashCheckReader {
            inner: MemorySource::new(disk.clone()),
            db: Arc::clone(&db),
            session_id: session_id.clone(),
            png_offsets: vec![off0, off1, off2],
            cancel_after_advance: Some(cancel1.clone()),
            slept_once: std::sync::atomic::AtomicBool::new(false),
            saw_persisted_advance: std::sync::atomic::AtomicBool::new(false),
            violation: Mutex::new(None),
        });
        let reader_trait: Arc<dyn ReadAt> = reader.clone();

        let inspection = inspect_reader_source(
            Path::new("virtual://core23.img"),
            Arc::clone(&reader_trait),
            512,
        )?;
        let (tx1, _rx1) = mpsc::channel(256);
        let first_res = run_recovery_scan_blocking(
            Some(Arc::clone(&db)),
            false,
            session_id.clone(),
            false,
            PathBuf::from("virtual://core23.img"),
            RecoverySourceKind::Image,
            inspection.clone(),
            ScanMode::FullRaw,
            ScanCategories::all(),
            (1u32 << 2) | (1u32 << 3),
            false,
            Some((reader_trait, 512)),
            None,
            tx1,
            cancel1,
        );
        // Cancelled mid-scan or paused cleanly.
        assert!(
            matches!(first_res, Err(BroomieError::Cancelled))
                || matches!(first_res, Ok((ref s, _, _)) if s.cancelled)
        );
        if let Ok(guard) = reader.violation.lock()
            && let Some(ref msg) = *guard
        {
            return Err(msg.clone().into());
        }
        assert!(
            reader
                .saw_persisted_advance
                .load(std::sync::atomic::Ordering::SeqCst),
            "expected mid-scan checkpoint to advance last_scanned_offset after flush"
        );

        let paused_sess = db
            .get_recovery_session(&session_id)?
            .ok_or("missing paused session")?;
        let pre_resume_cands = load_all_session_candidates(&db, &session_id)?;
        for &expected_off in &[off0, off1] {
            if expected_off + 1024 <= paused_sess.last_scanned_offset {
                assert!(
                    pre_resume_cands.iter().any(|c| c.offset == expected_off),
                    "candidate at {expected_off} must be persisted before last_scanned_offset {}",
                    paused_sess.last_scanned_offset
                );
            }
        }

        // Resume from checkpoint without losing off0/off1 and picking up off2 with zero duplicates.
        let full_reader: Arc<dyn ReadAt> = Arc::new(MemorySource::new(disk));
        let (tx2, _rx2) = mpsc::channel(256);
        let (summary, _, _) = run_recovery_scan_blocking(
            Some(Arc::clone(&db)),
            false,
            session_id.clone(),
            true,
            PathBuf::from("virtual://core23.img"),
            RecoverySourceKind::Image,
            inspection,
            ScanMode::FullRaw,
            ScanCategories::all(),
            (1u32 << 2) | (1u32 << 3),
            false,
            Some((full_reader, 512)),
            None,
            tx2,
            CancellationToken::new(),
        )?;

        let final_db_cands = load_all_session_candidates(&db, &session_id)?;
        for &expected_off in &[off0, off1, off2] {
            assert_eq!(
                final_db_cands
                    .iter()
                    .filter(|c| c.offset == expected_off)
                    .count(),
                1,
                "expected exactly 1 persisted candidate at offset {expected_off}"
            );
            assert_eq!(
                summary
                    .candidates
                    .iter()
                    .filter(|c| c.offset == expected_off)
                    .count(),
                1,
                "expected exactly 1 summary candidate at offset {expected_off}"
            );
        }
        Ok(())
    }
}
