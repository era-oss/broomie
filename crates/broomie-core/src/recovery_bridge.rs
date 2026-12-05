use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use broomie_platform::StandardPaths;
use broomie_recovery::drives::{detect_encryption_from_header, detect_partition_scheme};
use broomie_recovery::fs_meta::dir_tree::build_virtual_tree;
use broomie_recovery::{
    AuditDeletionRef, AuditUndoSession, DdrescuePhase, DdrescueSummary, DiskImageSummary,
    DriveEntry, DriveInspection, EmptyTrashSummary, EncryptionStatus, Extent, LostPartitionReport,
    MediaCategory, PreviewPayload, ReadAt, Recoverability, RecoveryCandidate, RecoveryError,
    RecoveryExportSummary, RecoveryScanConfig, RecoveryScanSummary, RecoverySourceKind,
    RecoveryTier, RecoveryTimestamps, ScanCategories, ScanMode, SnapshotEntry, SnapshotInfo,
    SourceFile, TrashItem, TrashPermissionNotice, TrashScanReport, ValidationLevel,
    VirtualTreeNode, browse_snapshot_dir, check_destination, correlate_audit_undo_sessions,
    create_ddrescue_image, create_disk_image, empty_linux_trash_roots, empty_macos_trash_roots,
    empty_trash, empty_windows_trash_roots, enforce_smart_recovery_gate,
    export_candidates_from_path, inspect_source, is_raw_block_device_path, list_drives,
    list_snapshots, portable_name, preview_candidate_from_path, probe_source_smart_status,
    restore_snapshot_items, restore_trash_items, scan_partition_slice,
    scan_source_with_smart_override, scan_trash_items, search_lost_partitions,
};
#[cfg(any(test, feature = "test-support"))]
use broomie_recovery::{
    DdrescueMapRange, DdrescueMapfile, DdrescueProgress, DdrescueRangeStatus, DestinationCheck,
    DiskImageProgress, LostPartitionCandidate, LostPartitionStatus, PartitionConfidence,
    PartitionDiscoverySource, PartitionScheme, PreviewKind, RecoveryExportItemResult,
    RecoveryScanProgress, SnapshotProvider, build_bad_sector_heatmap,
};
use broomie_storage::{
    AuditRecord, RecoveryCandidateFilter, RecoveryCandidateRecord, RecoverySessionRecord, StorageDb,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::error::{BroomieError, SafetyError};
use crate::events::{CoreCommand, CoreEvent, RecoverySessionSummary};
use crate::safety::SafetyGuard;

const PROGRESS_THROTTLE: Duration = Duration::from_millis(60);
const CANDIDATE_BATCH_SIZE: usize = 64;
const AUDIT_UNDO_QUERY_LIMIT: usize = 2_000;
const MAX_SOURCE_HEX_BYTES: usize = 64 * 1024;
const PROBE_CACHE_TTL: Duration = Duration::from_secs(5);
const MAX_CACHED_INSPECTIONS: usize = 16;

static RECOVERY_SESSION_COUNTER: AtomicU64 = AtomicU64::new(1);

type FileFingerprint = (u64, Option<SystemTime>);
type SnapshotCacheSlot = Mutex<Option<(Instant, Vec<SnapshotInfo>)>>;
type InspectionCacheSlot = Mutex<HashMap<PathBuf, CachedInspectionEntry>>;

struct CachedInspectionEntry {
    captured_at: Instant,
    fingerprint: Option<FileFingerprint>,
    inspection: DriveInspection,
}

static SNAPSHOT_CACHE: OnceLock<SnapshotCacheSlot> = OnceLock::new();
static INSPECTION_CACHE: OnceLock<InspectionCacheSlot> = OnceLock::new();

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

fn inspect_source_and_cache(path: &Path) -> Result<DriveInspection, BroomieError> {
    let fp = file_fingerprint(path).map(|(_, fp)| fp);
    let inspection = inspect_source(path)?;
    if inspection.permission_notice.is_none() {
        store_cached_inspection(path, fp, &inspection);
    }
    Ok(inspection)
}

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
        // Regular image files never appear in `list_drives()`, so inspect header directly
        // without triggering a host-wide physical-drive probe.
        let source = SourceFile::open(path)?;
        let total_bytes = source.len()?;
        let sector_size = source.sector_size();
        let probe_len = usize::try_from(total_bytes.min(256 * 1024)).unwrap_or(256 * 1024);
        let mut buf = vec![0u8; probe_len];
        let n = source.read_at(0, &mut buf)?;
        let header = &buf[..n];
        let encryption = detect_encryption_from_header(header);
        let scheme = detect_partition_scheme(header, sector_size);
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
                filesystem: None,
                removable: false,
                is_ssd: None,
                is_system_volume: false,
                encryption,
                scheme,
            },
            partitions: Vec::new(),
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

/// Executes recovery-domain [`CoreCommand`] variants for [`crate::RealCoreBackend`].
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn execute_real_recovery_command(
    cmd: CoreCommand,
    paths: &StandardPaths,
    storage: Option<Arc<StorageDb>>,
    read_only: bool,
    guard: &SafetyGuard,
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

            let summary =
                tokio::task::spawn_blocking(move || -> Result<EmptyTrashSummary, BroomieError> {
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
                })
                .await
                .map_err(|e| BroomieError::Other(format!("empty trash join error: {e}")))??;

            emit_event(events, CoreEvent::TrashEmptied(summary)).await;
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
            let summary = tokio::task::spawn_blocking(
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
            .map_err(|e| BroomieError::Other(format!("restore trash join error: {e}")))??;

            emit_event(events, CoreEvent::RecoveryExportCompleted(summary)).await;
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

        CoreCommand::InspectRecoverySource { source_path } => {
            let inspection =
                tokio::task::spawn_blocking(move || inspect_source_and_cache(&source_path))
                    .await
                    .map_err(|e| {
                        BroomieError::Other(format!("inspect source join error: {e}"))
                    })??;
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
                read_recovery_source_hex_with(&src_bg, offset, length, |path, off, len| {
                    let source = SourceFile::open(path)?;
                    let clamped = len.min(MAX_SOURCE_HEX_BYTES);
                    if clamped == 0 {
                        return Ok(Vec::new());
                    }
                    let mut buf = vec![0u8; clamped];
                    let n = source.read_exact_or_eof(off, &mut buf)?;
                    buf.truncate(n);
                    Ok(buf)
                })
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
            let check = tokio::task::spawn_blocking(move || check_destination(&src_bg, &dst_bg))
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
        } => {
            let is_resume = resume_session_id.is_some();
            let session_id = resume_session_id.unwrap_or_else(next_recovery_session_id);
            let scan_categories = if categories.is_empty() {
                ScanCategories::all()
            } else {
                ScanCategories::from_slice(&categories)
            };
            let tier_mask = (1u32 << 2) | (1u32 << 3);

            let session_id_bg = session_id.clone();
            let events_bg = events.clone();
            let cancel_bg = cancel.clone();

            let outcome = tokio::task::spawn_blocking(
                move || -> Result<(RecoveryScanSummary, Vec<VirtualTreeNode>), BroomieError> {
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
                        events_bg,
                        cancel_bg,
                    )
                },
            )
            .await
            .map_err(|e| BroomieError::Other(format!("recovery scan join error: {e}")))?;

            let (summary, virtual_tree) = match outcome {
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
                    let detail = if reasons.is_empty() {
                        "predictive S.M.A.R.T. failure detected".to_string()
                    } else {
                        reasons.join("; ")
                    };
                    let msg = format!(
                        "S.M.A.R.T. safety gate blocked direct recovery scan on failing drive `{}` ({detail}). Create a sector-by-sector .img disk image first (CreateDiskImage), or re-run with explicit override (`allow_failing_drive = true`).",
                        source.display()
                    );
                    emit_event(events, CoreEvent::Error(msg.clone())).await;
                    return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
                        path: source,
                        reason: msg,
                    }));
                }
                Err(err) => return Err(err),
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

                    let mut last_emit = Instant::now() - PROGRESS_THROTTLE;
                    let summary = create_ddrescue_image(
                        &source_path,
                        &image_path,
                        &mapfile_path,
                        &options,
                        &cancel_bg,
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
                    Ok(search_lost_partitions(&source_path, &cancel_bg)?)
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
        } => {
            let session_id = next_recovery_session_id();
            let session_id_bg = session_id.clone();
            let events_bg = events.clone();
            let cancel_bg = cancel.clone();

            let outcome = tokio::task::spawn_blocking(
                move || -> Result<(RecoveryScanSummary, Vec<VirtualTreeNode>), BroomieError> {
                    let mut pending_candidates: Vec<RecoveryCandidate> =
                        Vec::with_capacity(CANDIDATE_BATCH_SIZE);
                    let mut id_map: HashMap<u64, u64> = HashMap::new();
                    let mut last_progress = Instant::now() - PROGRESS_THROTTLE;
                    let scan_cancel = cancel_bg.child_token();
                    let mut batch_err: Option<BroomieError> = None;

                    let scan_res = scan_partition_slice(
                        &source_path,
                        partition_offset,
                        partition_length,
                        &config,
                        &scan_cancel,
                        |progress| {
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
                            pending_candidates.push(candidate.clone());
                            if pending_candidates.len() >= CANDIDATE_BATCH_SIZE
                                && let Err(err) = flush_candidate_batch(
                                    None,
                                    &session_id_bg,
                                    &mut pending_candidates,
                                    &mut id_map,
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
                        && let Err(err) = flush_candidate_batch(
                            None,
                            &session_id_bg,
                            &mut pending_candidates,
                            &mut id_map,
                            &events_bg,
                            &cancel_bg,
                        )
                    {
                        batch_err = Some(err);
                    }

                    if let Some(err) = batch_err {
                        return Err(err);
                    }

                    let mut summary = scan_res?;
                    let virtual_tree = summary.virtual_tree.take().into_iter().collect();
                    Ok((summary, virtual_tree))
                },
            )
            .await
            .map_err(|e| BroomieError::Other(format!("scan lost partition join error: {e}")))?;

            let (summary, virtual_tree) = match outcome {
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
                Err(err) => return Err(err),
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
                    Ok(preview_candidate_from_path(
                        Path::new(&session.source_path),
                        &candidate,
                    )?)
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
                    Ok(export_candidates_from_path(
                        Path::new(&session.source_path),
                        &candidates,
                        &dest_dir,
                        conflict_policy,
                        allow_unknown_destination,
                        dry_run,
                        &forbidden,
                    )?)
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

        _ => Err(BroomieError::Other(
            "non-recovery command dispatched to recovery bridge".to_string(),
        )),
    }
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
enum ResumeCandidateKey {
    Offset {
        tier: u8,
        offset: u64,
    },
    Resident {
        kind: String,
        original_name: Option<String>,
        size_bytes: u64,
    },
}

fn candidate_resume_key(cand: &RecoveryCandidate) -> ResumeCandidateKey {
    if cand.offset > 0 {
        ResumeCandidateKey::Offset {
            tier: cand.tier.tier_number(),
            offset: cand.offset,
        }
    } else {
        ResumeCandidateKey::Resident {
            kind: cand.kind.clone(),
            original_name: cand.original_name.clone(),
            size_bytes: cand.size_bytes,
        }
    }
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
    events: mpsc::Sender<CoreEvent>,
    cancel: CancellationToken,
) -> Result<(RecoveryScanSummary, Vec<VirtualTreeNode>), BroomieError> {
    let persist_db = if read_only { None } else { storage.as_deref() };
    let now = Utc::now();

    let mut existing_candidates: Vec<RecoveryCandidate> = Vec::new();
    let mut seen_keys: HashSet<ResumeCandidateKey> = HashSet::new();
    let mut resume_offset: u64 = 0;

    let mut session_rec = if let (true, Some(db)) = (is_resume, persist_db)
        && let Some(existing) = db.get_recovery_session(&session_id)?
    {
        const PAGE_SIZE: usize = 1000;
        let mut page_offset = 0usize;
        loop {
            let page = db.list_recovery_candidates(
                &session_id,
                &RecoveryCandidateFilter::default(),
                PAGE_SIZE,
                page_offset,
            )?;
            let count = page.len();
            for rec in page {
                let cand = record_to_candidate(rec);
                seen_keys.insert(candidate_resume_key(&cand));
                existing_candidates.push(cand);
            }
            if count < PAGE_SIZE {
                break;
            }
            page_offset += count;
        }
        resume_offset = existing.last_scanned_offset.max(existing.scanned_bytes);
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
    let mut pending_candidates: Vec<RecoveryCandidate> = Vec::with_capacity(CANDIDATE_BATCH_SIZE);
    let mut id_map: HashMap<u64, u64> = HashMap::new();
    let mut kept_raw_ids: HashSet<u64> = HashSet::new();
    let mut db_error: Option<BroomieError> = None;
    let mut last_progress = Instant::now() - PROGRESS_THROTTLE;
    let highest_offset = Cell::new(resume_offset);
    let last_persisted_offset = Cell::new(resume_offset);
    let last_offset_persist_at = Cell::new(Instant::now());
    let new_candidates_count = Cell::new(0usize);

    let scan_res = scan_source_with_smart_override(
        &config,
        allow_failing_drive,
        &scan_cancel,
        |mut progress| {
            let new_highest = highest_offset.get().max(progress.bytes_scanned);
            highest_offset.set(new_highest);
            if progress.bytes_scanned < resume_offset {
                progress.bytes_scanned = resume_offset;
            }
            progress.candidates_found = existing_count.saturating_add(new_candidates_count.get());

            if let Some(db) = persist_db
                && new_highest > last_persisted_offset.get()
                && last_offset_persist_at.get().elapsed() >= Duration::from_millis(500)
                && db
                    .update_recovery_session_status(
                        &session_id,
                        "Running",
                        Some(new_highest),
                        Utc::now().timestamp_millis(),
                    )
                    .is_ok()
            {
                last_persisted_offset.set(new_highest);
                last_offset_persist_at.set(Instant::now());
            }

            if last_progress.elapsed() >= PROGRESS_THROTTLE {
                last_progress = Instant::now();
                drop(events.try_send(CoreEvent::RecoveryScanProgress {
                    session_id: session_id.clone(),
                    progress,
                }));
            }
        },
        |candidate| {
            if db_error.is_some() || cancel.is_cancelled() {
                return;
            }
            if !seen_keys.insert(candidate_resume_key(candidate)) {
                return;
            }
            kept_raw_ids.insert(candidate.id);
            new_candidates_count.set(new_candidates_count.get().saturating_add(1));
            pending_candidates.push(candidate.clone());
            if pending_candidates.len() >= CANDIDATE_BATCH_SIZE {
                if let Err(err) = flush_candidate_batch(
                    persist_db,
                    &session_id,
                    &mut pending_candidates,
                    &mut id_map,
                    &events,
                    &cancel,
                ) {
                    db_error = Some(err);
                    scan_cancel.cancel();
                } else if let Some(db) = persist_db
                    && highest_offset.get() > last_persisted_offset.get()
                    && db
                        .update_recovery_session_status(
                            &session_id,
                            "Running",
                            Some(highest_offset.get()),
                            Utc::now().timestamp_millis(),
                        )
                        .is_ok()
                {
                    last_persisted_offset.set(highest_offset.get());
                    last_offset_persist_at.set(Instant::now());
                }
            }
        },
    );

    if db_error.is_none()
        && let Err(err) = flush_candidate_batch(
            persist_db,
            &session_id,
            &mut pending_candidates,
            &mut id_map,
            &events,
            &cancel,
        )
    {
        db_error = Some(err);
    }

    if let Some(err) = db_error {
        if let Some(db) = persist_db {
            drop(db.update_recovery_session_status(
                &session_id,
                "Failed",
                Some(highest_offset.get()),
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
                    Some(highest_offset.get()),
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

    let final_highest_offset = highest_offset.get().max(summary.bytes_scanned);
    summary.bytes_scanned = final_highest_offset;

    if has_existing_candidates {
        existing_candidates.reserve(kept_raw_ids.len());
        for mut cand in summary.candidates.drain(..) {
            if kept_raw_ids.contains(&cand.id) {
                if let Some(&persisted_id) = id_map.get(&cand.id) {
                    cand.id = persisted_id;
                }
                existing_candidates.push(cand);
            }
        }
        summary.candidates = existing_candidates;
        summary.virtual_tree = build_virtual_tree(&[], &mut summary.candidates, &HashMap::new());
    } else {
        summary.candidates.retain_mut(|cand| {
            if !kept_raw_ids.contains(&cand.id) {
                return false;
            }
            if let Some(&persisted_id) = id_map.get(&cand.id) {
                cand.id = persisted_id;
            }
            true
        });
        if let Some(ref mut tree) = summary.virtual_tree {
            remap_virtual_tree_ids(tree, &id_map);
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
    Ok((summary, virtual_tree))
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

        CoreCommand::InspectRecoverySource { source_path } => {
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
        } => {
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
        } => {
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
        } => {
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
        } => {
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
}
