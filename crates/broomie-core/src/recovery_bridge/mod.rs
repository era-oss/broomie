pub(in crate::recovery_bridge) use std::cell::{Cell, RefCell};
pub(in crate::recovery_bridge) use std::collections::{HashMap, HashSet};
pub(in crate::recovery_bridge) use std::path::{Path, PathBuf};
pub(in crate::recovery_bridge) use std::sync::atomic::{AtomicU64, Ordering};
pub(in crate::recovery_bridge) use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
pub(in crate::recovery_bridge) use std::time::{Duration, Instant, SystemTime};

pub(in crate::recovery_bridge) use broomie_monitor::{
    SmartPredictiveReport, sample_smart_predictive_reports,
};
pub(in crate::recovery_bridge) use broomie_platform::{ProcessInspector, StandardPaths};
pub(in crate::recovery_bridge) use broomie_recovery::drives::partition::{parse_gpt, parse_mbr};
pub(in crate::recovery_bridge) use broomie_recovery::drives::{
    detect_encryption_from_header, detect_partition_scheme,
};
pub(in crate::recovery_bridge) use broomie_recovery::fs_meta::dir_tree::build_virtual_tree;
pub(in crate::recovery_bridge) use broomie_recovery::fs_meta::{
    FilesystemKind, FreeExtentMap, detect_filesystem, finalize_metadata_candidates,
    scan_filesystem_metadata,
};
pub(in crate::recovery_bridge) use broomie_recovery::snapshots::{
    browse_discovered_snapshot, restore_discovered_snapshot_items,
};
#[cfg(any(test, feature = "test-support"))]
pub(in crate::recovery_bridge) use broomie_recovery::{
    AcrStitchReport, DdrescueMapRange, DdrescueMapfile, DdrescueProgress, DiskImageProgress,
    FileCorruptionReport, KeywordSearchHit, KeywordSearchReport, LostPartitionCandidate,
    LostPartitionStatus, MacbEventKind, MacbTimelineCluster, MacbTimelineEntry, MacbTimelineReport,
    Mp4RepairReport, PartitionConfidence, PartitionDiscoverySource, PreviewKind,
    RecoveryExportItemResult, SnapperChangeKind, SnapperDiffEntry, SnapperDiffReport,
    SnapperRollbackResult, SnapshotFileVersion, SnapshotProvider, UnifiedSnapshotDiffEntry,
    VirtualRaidInspection, build_bad_sector_heatmap,
};
pub(in crate::recovery_bridge) use broomie_recovery::{
    AuditDeletionRef, AuditUndoSession, DdrescueOptions, DdrescuePhase, DdrescueRangeStatus,
    DdrescueSummary, DestinationCheck, DiskImageSummary, DriveEntry, DriveInspection,
    DriveSmartStatus, EMBEDDED_CARVING_RULES_TOML, EmptyTrashSummary, EncryptionStatus, Extent,
    ExternalCarvingMatcher, FillModeReport, LostPartitionReport, MediaCategory, MemorySource,
    NsrlBloomFilter, NsrlFilterReport, PartitionScheme, PreviewPayload, ReadAt, Recoverability,
    RecoveryCandidate, RecoveryError, RecoveryExportSummary, RecoveryScanConfig,
    RecoveryScanProgress, RecoveryScanSummary, RecoverySourceKind, RecoveryTier,
    RecoveryTimestamps, ScanCategories, ScanMode, SliceReadAt, SnapshotEntry,
    SnapshotHistoryReport, SnapshotInfo, SourceFile, TrashItem, TrashPermissionNotice,
    TrashScanReport, UnifiedSnapshotDiffReport, ValidationLevel, VirtualRaidReader,
    VirtualTreeNode, analyze_bad_sector_impact, build_macb_timeline,
    carve_source_with_external_matcher, check_destination, correlate_audit_undo_sessions,
    create_ddrescue_image_with_thermal, create_disk_image, diff_snapper_snapshots,
    diff_unified_snapshots, empty_linux_trash_roots, empty_macos_trash_roots, empty_trash,
    empty_windows_trash_roots, enforce_smart_recovery_gate, export_candidates,
    export_candidates_from_path, fill_bad_sectors_in_image, filter_known_good_candidates,
    format_gnu_mapfile, format_mactime_csv, generate_domain_mapfile_from_free_map, inspect_source,
    is_raw_block_device_path, list_drives, list_snapshots, load_external_carving_rules,
    parse_external_carving_rules, parse_gnu_mapfile, portable_name, preview_candidate,
    preview_candidate_from_path, probe_source_smart_status, repair_mp4_streaming,
    restore_trash_items, rollback_snapper_snapshot, scan_trash_items,
    search_lost_partitions_from_reader, search_snapshot_file_history, search_unallocated_keywords,
    stitch_camera_video_acr_from_reader,
};
pub(in crate::recovery_bridge) use broomie_storage::{
    AuditRecord, RecoveryCandidateFilter, RecoveryCandidateRecord, RecoverySessionRecord, StorageDb,
};
pub(in crate::recovery_bridge) use chrono::Utc;
pub(in crate::recovery_bridge) use serde::{Deserialize, Serialize};
pub(in crate::recovery_bridge) use tokio::sync::mpsc;
pub(in crate::recovery_bridge) use tokio_util::sync::CancellationToken;

pub(in crate::recovery_bridge) use crate::engine::v14::{
    DEFAULT_UNLOCK_SESSION_TTL, UnlockedVolumeEntry, insert_unlocked_volume,
    insert_unlocked_volume_with_id, resolve_unlocked_volume,
};
pub(in crate::recovery_bridge) use crate::error::{BroomieError, SafetyError};
pub(in crate::recovery_bridge) use crate::events::{
    CoreCommand, CoreEvent, RecoverySessionSummary,
};
pub(in crate::recovery_bridge) use crate::safety::SafetyGuard;

pub(in crate::recovery_bridge) const PROGRESS_THROTTLE: Duration = Duration::from_millis(60);
pub(in crate::recovery_bridge) const CANDIDATE_BATCH_SIZE: usize = 1024;
pub(in crate::recovery_bridge) const AUDIT_UNDO_QUERY_LIMIT: usize = 2_000;
pub(in crate::recovery_bridge) const MAX_SOURCE_HEX_BYTES: usize = 64 * 1024;
pub(in crate::recovery_bridge) const PROBE_CACHE_TTL: Duration = Duration::from_secs(5);
pub(in crate::recovery_bridge) const MAX_CACHED_INSPECTIONS: usize = 16;
pub(in crate::recovery_bridge) const DDRESCUE_THERMAL_PROBE_INTERVAL: Duration =
    Duration::from_secs(2);
pub(in crate::recovery_bridge) const DEFAULT_NSRL_MAX_HASH_BYTES: u64 = 64 * 1024 * 1024;
pub(in crate::recovery_bridge) const MAX_DDRESCUE_MAPFILE_BYTES: u64 = 64 * 1024 * 1024;

pub(in crate::recovery_bridge) static RECOVERY_SESSION_COUNTER: AtomicU64 = AtomicU64::new(1);

pub(in crate::recovery_bridge) type FileFingerprint = (u64, Option<SystemTime>);
pub(in crate::recovery_bridge) type SnapshotCacheSlot = Mutex<Option<(Instant, Vec<SnapshotInfo>)>>;
pub(in crate::recovery_bridge) type InspectionCacheSlot =
    Mutex<HashMap<PathBuf, CachedInspectionEntry>>;
pub(in crate::recovery_bridge) type RaidMemberBackingEntry = (Weak<dyn ReadAt>, Vec<PathBuf>);
pub(in crate::recovery_bridge) type RaidMemberBackingMap =
    Mutex<HashMap<String, RaidMemberBackingEntry>>;
pub(in crate::recovery_bridge) type ExternalMatcherSlot =
    RwLock<Option<Arc<ExternalCarvingMatcher>>>;

pub(in crate::recovery_bridge) struct CachedInspectionEntry {
    captured_at: Instant,
    fingerprint: Option<FileFingerprint>,
    inspection: DriveInspection,
}

pub(in crate::recovery_bridge) static SNAPSHOT_CACHE: OnceLock<SnapshotCacheSlot> = OnceLock::new();
pub(in crate::recovery_bridge) static INSPECTION_CACHE: OnceLock<InspectionCacheSlot> =
    OnceLock::new();
pub(in crate::recovery_bridge) static ACTIVE_EXTERNAL_MATCHER: OnceLock<ExternalMatcherSlot> =
    OnceLock::new();
pub(in crate::recovery_bridge) static RAID_MEMBER_BACKING_PATHS: OnceLock<RaidMemberBackingMap> =
    OnceLock::new();

mod forensics_raid;
mod scan_export;
mod source_inspect;
mod trash_snapshots;

#[cfg(test)]
mod tests;

#[allow(unused_imports)]
pub(in crate::recovery_bridge) use forensics_raid::*;
#[allow(unused_imports)]
pub(in crate::recovery_bridge) use scan_export::*;
#[allow(unused_imports)]
pub(in crate::recovery_bridge) use source_inspect::*;
#[allow(unused_imports)]
pub(in crate::recovery_bridge) use trash_snapshots::*;

pub(super) fn file_fingerprint(path: &Path) -> Option<(bool, FileFingerprint)> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.is_file(), (meta.len(), meta.modified().ok())))
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct StoredExtentsPayload {
    extents: Vec<Extent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resident_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    extension: Option<String>,
}

pub(super) fn extract_synthetic_session_id(source_path: &Path) -> Option<&str> {
    let raw = source_path.to_str()?;
    raw.strip_prefix("unlocked://")
        .or_else(|| raw.strip_prefix("raid://"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub(super) fn register_raid_member_paths(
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

pub(super) fn lookup_raid_member_paths(
    session_id: &str,
    reader: &Arc<dyn ReadAt>,
) -> Option<Vec<PathBuf>> {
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

pub(super) struct ResolvedRecoverySource {
    reader: Arc<dyn ReadAt>,
    sector_size: u32,
    backing_paths: Vec<PathBuf>,
}

pub(super) fn resolve_recovery_reader(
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

pub(super) fn enforce_destination_separate(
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

pub(super) fn check_destination_for_source(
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

pub(super) fn read_bounded_mapfile_string(path: &Path) -> Result<String, BroomieError> {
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

pub(super) fn load_all_session_candidates(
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

pub(super) fn shift_candidate_partition_offset(
    cand: &mut RecoveryCandidate,
    partition_offset: u64,
) {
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

pub(super) fn remap_virtual_tree_ids(node: &mut VirtualTreeNode, id_map: &HashMap<u64, u64>) {
    if let Some(cid) = node.candidate_id
        && let Some(&new_id) = id_map.get(&cid)
    {
        node.candidate_id = Some(new_id);
    }
    for child in &mut node.children {
        remap_virtual_tree_ids(child, id_map);
    }
}

pub(super) fn locked_encryption_details(status: EncryptionStatus) -> Option<(String, String)> {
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

pub(super) fn detect_source_kind(
    source_path: &Path,
    inspection: &DriveInspection,
) -> RecoverySourceKind {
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

pub(super) fn default_disk_image_map_path(image_path: &Path) -> PathBuf {
    let mut os = image_path.as_os_str().to_os_string();
    os.push(".map");
    PathBuf::from(os)
}

pub(super) fn next_recovery_session_id() -> String {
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

pub(super) fn decode_extents_payload(raw: &str) -> (Vec<Extent>, Option<Vec<u8>>, Option<String>) {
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

pub(super) fn infer_extension_from_kind(kind: &str) -> String {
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

#[cfg(any(test, feature = "test-support"))]
pub(super) fn mock_drive_entries() -> Vec<DriveEntry> {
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
pub(super) fn mock_candidates() -> Vec<RecoveryCandidate> {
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
pub(super) fn mock_session_summary(session_id: &str) -> RecoverySessionSummary {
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

pub(super) async fn emit_event(events: &mpsc::Sender<CoreEvent>, event: CoreEvent) {
    if let Err(err) = events.send(event).await {
        tracing::debug!(%err, "core event receiver dropped");
    }
}

/// Executes recovery-domain [`CoreCommand`] variants for [`crate::RealCoreBackend`].
#[allow(clippy::too_many_arguments)]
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

    match &cmd {
        CoreCommand::ScanTrashAndAuditUndo
        | CoreCommand::EmptyTrash { .. }
        | CoreCommand::RestoreTrashItems { .. }
        | CoreCommand::ListSnapshots
        | CoreCommand::BrowseSnapshotDir { .. }
        | CoreCommand::RestoreSnapshotItems { .. }
        | CoreCommand::SearchSnapshotHistory { .. }
        | CoreCommand::DiffUnifiedSnapshots { .. } => {
            trash_snapshots::execute_real_trash_snapshot_command(
                cmd,
                paths,
                storage,
                read_only,
                guard,
                inspector,
                helper_opt_in_enabled,
                config_nsrl_bloom_path,
                config_ddrescue_thermal_pause_celsius,
                unlocked_volumes,
                events,
                cancel,
            )
            .await
        }
        CoreCommand::ListRecoveryDrives
        | CoreCommand::InspectRecoverySource { .. }
        | CoreCommand::ReadRecoverySourceHex { .. }
        | CoreCommand::CheckRecoveryDestination { .. } => {
            source_inspect::execute_real_source_inspect_command(
                cmd,
                paths,
                storage,
                read_only,
                guard,
                inspector,
                helper_opt_in_enabled,
                config_nsrl_bloom_path,
                config_ddrescue_thermal_pause_celsius,
                unlocked_volumes,
                events,
                cancel,
            )
            .await
        }
        CoreCommand::StartRecoveryScan { .. }
        | CoreCommand::SearchLostPartitions { .. }
        | CoreCommand::ScanLostPartition { .. }
        | CoreCommand::PreviewRecoveryCandidate { .. }
        | CoreCommand::ExportRecoveryCandidates { .. }
        | CoreCommand::ListRecoverySessions { .. }
        | CoreCommand::LoadRecoverySession { .. }
        | CoreCommand::DeleteRecoverySession { .. } => {
            scan_export::execute_real_scan_export_command(
                cmd,
                paths,
                storage,
                read_only,
                guard,
                inspector,
                helper_opt_in_enabled,
                config_nsrl_bloom_path,
                config_ddrescue_thermal_pause_celsius,
                unlocked_volumes,
                events,
                cancel,
            )
            .await
        }
        CoreCommand::CreateDiskImage { .. }
        | CoreCommand::CreateDdrescueImage { .. }
        | CoreCommand::GenerateDdrescueDomainMapfile { .. }
        | CoreCommand::ApplyDdrescueFillMode { .. }
        | CoreCommand::AnalyzeDdrescueBadSectorImpact { .. }
        | CoreCommand::RepairMp4Streaming { .. }
        | CoreCommand::BuildRecoveryMacbTimeline { .. }
        | CoreCommand::SearchUnallocatedKeywords { .. }
        | CoreCommand::DiffSnapperSnapshots { .. }
        | CoreCommand::RollbackSnapperSnapshot { .. }
        | CoreCommand::ReloadExternalCarvingRules { .. }
        | CoreCommand::StitchCameraVideoAcr { .. }
        | CoreCommand::ScanVirtualRaid { .. } => {
            forensics_raid::execute_real_forensics_raid_command(
                cmd,
                paths,
                storage,
                read_only,
                guard,
                inspector,
                helper_opt_in_enabled,
                config_nsrl_bloom_path,
                config_ddrescue_thermal_pause_celsius,
                unlocked_volumes,
                events,
                cancel,
            )
            .await
        }
        _ => Err(BroomieError::Other(
            "non-recovery command dispatched to recovery bridge".to_string(),
        )),
    }
}

/// Executes recovery-domain [`CoreCommand`] variants with deterministic mock fixtures.
#[cfg(any(test, feature = "test-support"))]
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

    match &cmd {
        CoreCommand::ScanTrashAndAuditUndo
        | CoreCommand::EmptyTrash { .. }
        | CoreCommand::RestoreTrashItems { .. }
        | CoreCommand::ListSnapshots
        | CoreCommand::BrowseSnapshotDir { .. }
        | CoreCommand::RestoreSnapshotItems { .. }
        | CoreCommand::SearchSnapshotHistory { .. }
        | CoreCommand::DiffUnifiedSnapshots { .. } => {
            trash_snapshots::execute_mock_trash_snapshot_command(
                cmd,
                home,
                unlocked_volumes,
                events,
                cancel,
            )
            .await
        }
        CoreCommand::ListRecoveryDrives
        | CoreCommand::InspectRecoverySource { .. }
        | CoreCommand::ReadRecoverySourceHex { .. }
        | CoreCommand::CheckRecoveryDestination { .. } => {
            source_inspect::execute_mock_source_inspect_command(
                cmd,
                home,
                unlocked_volumes,
                events,
                cancel,
            )
            .await
        }
        CoreCommand::StartRecoveryScan { .. }
        | CoreCommand::SearchLostPartitions { .. }
        | CoreCommand::ScanLostPartition { .. }
        | CoreCommand::PreviewRecoveryCandidate { .. }
        | CoreCommand::ExportRecoveryCandidates { .. }
        | CoreCommand::ListRecoverySessions { .. }
        | CoreCommand::LoadRecoverySession { .. }
        | CoreCommand::DeleteRecoverySession { .. } => {
            scan_export::execute_mock_scan_export_command(
                cmd,
                home,
                unlocked_volumes,
                events,
                cancel,
            )
            .await
        }
        CoreCommand::CreateDiskImage { .. }
        | CoreCommand::CreateDdrescueImage { .. }
        | CoreCommand::GenerateDdrescueDomainMapfile { .. }
        | CoreCommand::ApplyDdrescueFillMode { .. }
        | CoreCommand::AnalyzeDdrescueBadSectorImpact { .. }
        | CoreCommand::RepairMp4Streaming { .. }
        | CoreCommand::BuildRecoveryMacbTimeline { .. }
        | CoreCommand::SearchUnallocatedKeywords { .. }
        | CoreCommand::DiffSnapperSnapshots { .. }
        | CoreCommand::RollbackSnapperSnapshot { .. }
        | CoreCommand::ReloadExternalCarvingRules { .. }
        | CoreCommand::StitchCameraVideoAcr { .. }
        | CoreCommand::ScanVirtualRaid { .. } => {
            forensics_raid::execute_mock_forensics_raid_command(
                cmd,
                home,
                unlocked_volumes,
                events,
                cancel,
            )
            .await
        }
        _ => Err(BroomieError::Other(
            "non-recovery command dispatched to mock recovery bridge".to_string(),
        )),
    }
}
