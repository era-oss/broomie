use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use broomie_analyzer::{
    BasketItem, BrokenFilesReport, BtrfsCompsizeReport, DedupeAction, DiskSnapshotDiff,
    DiskTreeNode, DuplicateReport, HygieneScanReport, LargeOldFilter, MediaDuplicateReport,
    VolumeSpaceBreakdown, ZeroLossDedupeItemResult, ZeroLossDedupeReport,
    collect_hidden_space_insights, decode_media_thumbnail, deduplicate_group_zero_loss,
    diff_disk_snapshots, export_ncdu_binary, export_ncdu_json, find_broken_and_mismatched_files,
    find_duplicates, find_empty_and_broken, find_large_old_files, find_media_duplicates,
    inspect_volume_space_breakdown, probe_btrfs_compsize, reconcile_volume_space, scan_disk_tree,
    scan_disk_tree_full,
};
use broomie_storage::{AuditRecord, DiskSnapshotRecord, DiskSnapshotSummary};
use chrono::Utc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::config::DeletionMode;
use crate::error::{BroomieError, SafetyError};
use crate::events::CoreEvent;
use crate::hidden_insights::{HiddenSpaceInsightAction, execute_hidden_space_insight_action};
use crate::media_cache::StorageMediaHashCache;
use crate::pre_mutation::PreMutationPlan;
use crate::safety::{SafetyGuard, clean_item_from_duplicate_path};

use super::RealCoreBackend;

static DISK_SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(1);

impl RealCoreBackend {
    pub(super) fn invalidate_disk_scan_metrics(&self) {
        let mut guard = self
            .last_disk_scan_metrics
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }

    pub(super) async fn cmd_scan_disk(
        &self,
        root: PathBuf,
        max_depth: Option<usize>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let cancel_bg = cancel.clone();
        let progress_tx = super::CoalescingProgressSender::spawn(events.clone());
        let progress_handle = progress_tx.handle();
        let root_bg = root.clone();
        let scan_res = tokio::task::spawn_blocking(move || {
            let progress_cb = |progress: broomie_analyzer::DiskScanProgress| {
                progress_handle.update(CoreEvent::ScanProgress {
                    module_id: "disk_tree".to_string(),
                    scanned_files: progress.scanned_files,
                    found_bytes: progress.found_bytes,
                });
            };
            scan_disk_tree_full(&root_bg, max_depth, &cancel_bg, Some(&progress_cb))
        })
        .await
        .map_err(|e| BroomieError::Other(format!("disk scan join error: {e}")))?;
        progress_tx.finish().await;
        let (mut tree, mut extras) = scan_res?;

        let before_nodes = broomie_analyzer::count_disk_tree_nodes(&tree);
        if broomie_analyzer::compact_disk_tree_for_ipc_within_bytes(
            &mut tree,
            broomie_analyzer::MAX_IPC_DISK_TREE_NODES,
            broomie_analyzer::MAX_IPC_DISK_TREE_BYTES,
        ) {
            let after_nodes = broomie_analyzer::count_disk_tree_nodes(&tree);
            tracing::debug!(
                root = %root.display(),
                before_nodes,
                after_nodes,
                "compacted disk tree to stay within IPC frame budget"
            );
        }

        let before_provenance = extras.provenance_by_path.len();
        if broomie_analyzer::compact_disk_extras_for_ipc(
            &tree,
            &mut extras,
            broomie_analyzer::MAX_IPC_PROVENANCE_ENTRIES,
            broomie_analyzer::MAX_IPC_EXTENSION_ENTRIES,
            broomie_analyzer::MAX_IPC_DISK_EXTRAS_BYTES,
        ) {
            tracing::debug!(
                root = %root.display(),
                before_provenance,
                after_provenance = extras.provenance_by_path.len(),
                extensions = extras.precompacted_extensions.len(),
                apparent_extensions = extras.precompacted_apparent_extensions.len(),
                "compacted disk scan extras to stay within IPC frame budget"
            );
        }

        {
            let mut guard = self
                .last_disk_scan_metrics
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *guard = Some(super::CachedDiskScanMetrics {
                root,
                captured_at: Instant::now(),
                scanned_bytes: tree.size_bytes,
                cloud_apparent_bytes: extras.cloud_stats.placeholder_apparent_bytes,
                permission_denied_count: extras.permission_denied_count,
            });
        }

        {
            let mut tree_guard = self
                .last_disk_tree
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *tree_guard = Some(std::sync::Arc::new(tree.clone()));
        }

        Self::emit(&events, CoreEvent::DiskTreeReady(tree)).await;
        Self::emit(&events, CoreEvent::DiskTreeExtrasReady(extras)).await;
        Ok(())
    }

    pub(super) async fn cmd_list_hidden_space_insights(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let paths = self.paths.clone();
        let insights = tokio::task::spawn_blocking(move || collect_hidden_space_insights(&paths))
            .await
            .map_err(|e| BroomieError::Other(format!("hidden space insights join error: {e}")))?;
        Self::emit(&events, CoreEvent::HiddenSpaceInsightsReady(insights)).await;
        Ok(())
    }

    pub(super) async fn cmd_run_hidden_space_insight_cleanup(
        &self,
        insight_id: String,
        action: HiddenSpaceInsightAction,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let paths = self.paths.clone();
        let guard = self.guard.clone();
        let inspector = self.inspector.clone();
        let storage = self.storage.clone();
        let cancel_bg = cancel.clone();

        let result = tokio::task::spawn_blocking(move || {
            execute_hidden_space_insight_action(
                insight_id,
                action,
                &paths,
                &guard,
                inspector.as_ref(),
                storage.as_deref(),
                &cancel_bg,
            )
        })
        .await
        .map_err(|e| {
            BroomieError::Other(format!("hidden space insight cleanup join error: {e}"))
        })??;

        if result.succeeded {
            self.invalidate_disk_scan_metrics();
        }
        Self::emit(&events, CoreEvent::HiddenSpaceInsightCleaned(result)).await;
        Ok(())
    }

    pub(super) async fn cmd_find_large_old(
        &self,
        root: PathBuf,
        filter: LargeOldFilter,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let cancel_bg = cancel.clone();
        let entries =
            tokio::task::spawn_blocking(move || find_large_old_files(&root, &filter, &cancel_bg))
                .await
                .map_err(|e| BroomieError::Other(format!("large/old join error: {e}")))??;
        Self::emit(&events, CoreEvent::LargeOldReady(entries)).await;
        Ok(())
    }

    pub(super) async fn cmd_find_duplicates(
        &self,
        root: PathBuf,
        min_size_bytes: u64,
        include_empty_broken: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let cancel_bg = cancel.clone();
        let (duplicates, hygiene) = tokio::task::spawn_blocking(
            move || -> Result<(DuplicateReport, HygieneScanReport), BroomieError> {
                let dupes = find_duplicates(&root, min_size_bytes, &cancel_bg)?;
                let hyg = if include_empty_broken {
                    find_empty_and_broken(&root, &cancel_bg)?
                } else {
                    HygieneScanReport::default()
                };
                Ok((dupes, hyg))
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("duplicates join error: {e}")))??;

        Self::emit(
            &events,
            CoreEvent::DuplicatesReady {
                duplicates,
                hygiene,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_find_media_duplicates(
        &self,
        root: PathBuf,
        max_hamming_distance: u32,
        include_video: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let existing_storage = self.storage.clone();
        let read_only = self.read_only;
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();
        let cancel_bg = cancel.clone();
        let report =
            tokio::task::spawn_blocking(move || -> Result<MediaDuplicateReport, BroomieError> {
                let storage = if let Some(db) = existing_storage {
                    Some(db)
                } else if read_only {
                    super::open_storage_ro_graceful(&db_path, Some(&blocked))?.map(Arc::new)
                } else {
                    super::open_storage_rw_graceful(&db_path, Some(&blocked))?.map(Arc::new)
                };
                let cache = StorageMediaHashCache::new(storage, read_only);
                Ok(find_media_duplicates(
                    &root,
                    max_hamming_distance,
                    include_video,
                    Some(&cache),
                    &cancel_bg,
                )?)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("media duplicates join error: {e}")))??;

        Self::emit(&events, CoreEvent::MediaDuplicatesReady(report)).await;
        Ok(())
    }

    pub(super) async fn cmd_scan_broken_files(
        &self,
        root: PathBuf,
        check_bad_extensions: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let cancel_bg = cancel.clone();
        let report =
            tokio::task::spawn_blocking(move || -> Result<BrokenFilesReport, BroomieError> {
                Ok(find_broken_and_mismatched_files(
                    &root,
                    check_bad_extensions,
                    &cancel_bg,
                )?)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("broken files join error: {e}")))??;

        Self::emit(&events, CoreEvent::BrokenFilesReady(report)).await;
        Ok(())
    }

    pub(super) async fn cmd_scan_hygiene(
        &self,
        root: PathBuf,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let cancel_bg = cancel.clone();
        let report =
            tokio::task::spawn_blocking(move || -> Result<HygieneScanReport, BroomieError> {
                Ok(find_empty_and_broken(&root, &cancel_bg)?)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("scan hygiene join error: {e}")))??;

        Self::emit(&events, CoreEvent::HygieneReady(report)).await;
        Ok(())
    }

    pub(super) async fn cmd_deduplicate_group_zero_loss(
        &self,
        keep: PathBuf,
        targets: Vec<PathBuf>,
        action: DedupeAction,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let guard = self.guard.clone();
        let pre_mutation_guard = self.pre_mutation_guard();
        let inspector = self.inspector.clone();
        let storage = self.storage.clone();
        let cancel_bg = cancel.clone();

        let report =
            tokio::task::spawn_blocking(move || -> Result<ZeroLossDedupeReport, BroomieError> {
                validate_zero_loss_target(&guard, &keep)?;
                for target in &targets {
                    validate_zero_loss_target(&guard, target)?;
                }

                let snap_outcome = pre_mutation_guard
                    .protect(&PreMutationPlan::for_deduplicate(&targets, action, dry_run))?;
                let snapshot_ref_json = snap_outcome.snapshot_ref_json;

                if action == DedupeAction::Trash && !dry_run {
                    let verified =
                        deduplicate_group_zero_loss(&keep, &targets, DedupeAction::Trash, true);
                    let mut results = Vec::with_capacity(verified.results.len());
                    let mut total_reclaimed_bytes = 0u64;
                    let mut succeeded_count = 0usize;
                    let mut skipped_unsupported_count = 0usize;
                    let mut failed_count = 0usize;

                    for entry in verified.results {
                        if cancel_bg.is_cancelled() {
                            return Err(BroomieError::Cancelled);
                        }
                        if !entry.succeeded {
                            if entry.skipped_unsupported {
                                skipped_unsupported_count += 1;
                            } else {
                                failed_count += 1;
                            }
                            results.push(ZeroLossDedupeItemResult {
                                dry_run: false,
                                ..entry
                            });
                            continue;
                        }

                        let clean_item = clean_item_from_duplicate_path(
                            &entry.target,
                            entry.reclaimed_bytes,
                            "zero-loss-verified",
                        );
                        let summary = guard.execute_clean_with_progress_and_snapshot(
                            &[clean_item],
                            DeletionMode::Trash,
                            false,
                            inspector.as_ref(),
                            storage.as_deref(),
                            &cancel_bg,
                            None,
                            snapshot_ref_json.as_deref(),
                        )?;
                        if summary.succeeded_count == 1 {
                            succeeded_count += 1;
                            total_reclaimed_bytes =
                                total_reclaimed_bytes.saturating_add(summary.freed_bytes);
                            results.push(ZeroLossDedupeItemResult {
                                target: entry.target,
                                action: DedupeAction::Trash,
                                succeeded: true,
                                skipped_unsupported: false,
                                dry_run: false,
                                reclaimed_bytes: summary.freed_bytes,
                                error: None,
                            });
                        } else {
                            failed_count += 1;
                            let err_msg = summary
                                .outcomes
                                .into_iter()
                                .find_map(|o| o.error)
                                .or_else(|| Some("failed to move duplicate to Trash".to_string()));
                            results.push(ZeroLossDedupeItemResult {
                                target: entry.target,
                                action: DedupeAction::Trash,
                                succeeded: false,
                                skipped_unsupported: false,
                                dry_run: false,
                                reclaimed_bytes: 0,
                                error: err_msg,
                            });
                        }
                    }

                    return Ok(ZeroLossDedupeReport {
                        keep,
                        action: DedupeAction::Trash,
                        dry_run: false,
                        results,
                        total_reclaimed_bytes,
                        succeeded_count,
                        skipped_unsupported_count,
                        failed_count,
                    });
                }

                let report = deduplicate_group_zero_loss(&keep, &targets, action, dry_run);
                if !dry_run
                    && let Some(db) = storage.as_deref()
                    && !report.results.is_empty()
                {
                    let session_id = format!("dedupe-{}", Utc::now().timestamp_millis());
                    let mode_label = match action {
                        DedupeAction::Reflink => "Reflink",
                        DedupeAction::Hardlink => "Hardlink",
                        DedupeAction::Trash => "Trash",
                        DedupeAction::ExtentDedupe => "ExtentDedupe",
                    };
                    let audits: Vec<AuditRecord> = report
                        .results
                        .iter()
                        .map(|r| AuditRecord {
                            id: None,
                            session_id: session_id.clone(),
                            timestamp: Utc::now(),
                            cleaner_id: "analyzer.dedupe_zero_loss".to_string(),
                            path: r.target.to_string_lossy().into_owned(),
                            size_bytes: r.reclaimed_bytes,
                            deletion_mode: mode_label.to_string(),
                            risk_level: "Safe".to_string(),
                            outcome: if r.succeeded {
                                "Deduplicated".to_string()
                            } else if r.skipped_unsupported {
                                "Skipped".to_string()
                            } else {
                                "Failed".to_string()
                            },
                            error_msg: r.error.clone(),
                        })
                        .collect();
                    if snapshot_ref_json.is_some() {
                        let pairs: Vec<(&AuditRecord, Option<&str>)> = audits
                            .iter()
                            .map(|rec| (rec, snapshot_ref_json.as_deref()))
                            .collect();
                        db.record_audits_batch_with_snapshots(&pairs)?;
                    } else {
                        db.record_audits_batch(&audits)?;
                    }
                }

                Ok(report)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("zero-loss dedupe join error: {e}")))??;

        if !report.dry_run && report.succeeded_count > 0 {
            self.invalidate_disk_scan_metrics();
        }
        Self::emit(
            &events,
            CoreEvent::ZeroLossDedupeCompleted(Box::new(report)),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_save_disk_snapshot(
        &self,
        root: PathBuf,
        label: Option<String>,
        max_depth: Option<usize>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let db = self.storage.clone().ok_or_else(|| {
            BroomieError::Other("storage database is unavailable for disk snapshots".to_string())
        })?;
        let cancel_bg = cancel.clone();

        let summary =
            tokio::task::spawn_blocking(move || -> Result<DiskSnapshotSummary, BroomieError> {
                let tree = scan_disk_tree(&root, max_depth, &cancel_bg)?;
                let payload_json = serde_json::to_string(&tree).map_err(|e| {
                    BroomieError::Other(format!("failed to serialize disk snapshot: {e}"))
                })?;
                let seq = DISK_SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
                let captured_at_ms = Utc::now().timestamp_millis();
                let id = format!("disksnap-{captured_at_ms}-{seq}");
                let root_path = tree.path.to_string_lossy().into_owned();
                let rec = DiskSnapshotRecord {
                    id: id.clone(),
                    root_path: root_path.clone(),
                    label: label.clone(),
                    captured_at_ms,
                    total_bytes: tree.size_bytes,
                    file_count: tree.file_count,
                    dir_count: tree.dir_count,
                    payload_json,
                };
                db.insert_disk_snapshot_with_encoding(
                    &rec,
                    broomie_storage::DiskSnapshotEncoding::Gzip,
                )?;
                Ok(DiskSnapshotSummary {
                    id,
                    root_path,
                    label,
                    captured_at_ms,
                    total_bytes: tree.size_bytes,
                    file_count: tree.file_count,
                    dir_count: tree.dir_count,
                })
            })
            .await
            .map_err(|e| BroomieError::Other(format!("save disk snapshot join error: {e}")))??;

        Self::emit(&events, CoreEvent::DiskSnapshotSaved(summary)).await;
        Ok(())
    }

    pub(super) async fn cmd_list_disk_snapshots(
        &self,
        root: Option<PathBuf>,
        limit: usize,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let existing_storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();
        let snapshots = tokio::task::spawn_blocking(
            move || -> Result<Vec<DiskSnapshotSummary>, BroomieError> {
                let storage =
                    super::open_storage_or_read_only(existing_storage, &db_path, &blocked)?;
                let Some(db) = storage else {
                    return Ok(Vec::new());
                };
                let root_str = root.as_deref().map(|p| p.to_string_lossy().into_owned());
                Ok(db.list_disk_snapshots(root_str.as_deref(), limit)?)
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("list disk snapshots join error: {e}")))??;

        Self::emit(&events, CoreEvent::DiskSnapshotsReady(snapshots)).await;
        Ok(())
    }

    pub(super) async fn cmd_diff_disk_snapshots(
        &self,
        before_id: String,
        after_id: Option<String>,
        root: Option<PathBuf>,
        max_entries: usize,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let existing_storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();
        let cancel_bg = cancel.clone();

        let diff =
            tokio::task::spawn_blocking(move || -> Result<DiskSnapshotDiff, BroomieError> {
                let storage =
                    super::open_storage_or_read_only(existing_storage, &db_path, &blocked)?;
                let db = storage.ok_or_else(|| {
                    BroomieError::NotFound(format!("disk snapshot `{before_id}` not found"))
                })?;
                let before_rec = db.load_disk_snapshot(&before_id)?.ok_or_else(|| {
                    BroomieError::NotFound(format!("disk snapshot `{before_id}` not found"))
                })?;
                let before_tree: DiskTreeNode = serde_json::from_str(&before_rec.payload_json)
                    .map_err(|e| {
                        BroomieError::Other(format!(
                            "corrupt disk snapshot payload `{before_id}`: {e}"
                        ))
                    })?;

                let after_tree = if let Some(aid) = after_id {
                    let after_rec = db.load_disk_snapshot(&aid)?.ok_or_else(|| {
                        BroomieError::NotFound(format!("disk snapshot `{aid}` not found"))
                    })?;
                    serde_json::from_str(&after_rec.payload_json).map_err(|e| {
                        BroomieError::Other(format!("corrupt disk snapshot payload `{aid}`: {e}"))
                    })?
                } else {
                    let scan_root = root.unwrap_or_else(|| PathBuf::from(&before_rec.root_path));
                    scan_disk_tree(&scan_root, None, &cancel_bg)?
                };

                Ok(diff_disk_snapshots(&before_tree, &after_tree, max_entries))
            })
            .await
            .map_err(|e| BroomieError::Other(format!("diff disk snapshots join error: {e}")))??;

        Self::emit(&events, CoreEvent::DiskSnapshotDiffReady(Box::new(diff))).await;
        Ok(())
    }

    pub(super) async fn cmd_delete_disk_snapshot(
        &self,
        id: String,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let storage = self.storage.clone();
        let id_bg = id.clone();
        let deleted = tokio::task::spawn_blocking(move || -> Result<bool, BroomieError> {
            let Some(db) = storage else {
                return Ok(false);
            };
            Ok(db.delete_disk_snapshot(&id_bg)?)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("delete disk snapshot join error: {e}")))??;

        Self::emit(&events, CoreEvent::DiskSnapshotDeleted { id, deleted }).await;
        Ok(())
    }

    pub(super) async fn cmd_export_disk_snapshot_ncdu(
        &self,
        snapshot_id: Option<String>,
        root: Option<PathBuf>,
        out_path: PathBuf,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let guard = self.guard.clone();
        let existing_storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();
        let cancel_bg = cancel.clone();
        let out_bg = out_path.clone();

        let bytes_written = tokio::task::spawn_blocking(move || -> Result<u64, BroomieError> {
            guard.validate_recovery_target(&out_bg)?;
            if let Ok(meta) = std::fs::symlink_metadata(&out_bg)
                && meta.file_type().is_symlink()
            {
                return Err(BroomieError::SafetyViolation(SafetyError::SymlinkEscape {
                    path: out_bg.clone(),
                    target: std::fs::read_link(&out_bg).unwrap_or_else(|_| out_bg.clone()),
                    allowed_root: out_bg.parent().unwrap_or(&out_bg).to_path_buf(),
                }));
            }

            let tree = if let Some(sid) = snapshot_id {
                let storage =
                    super::open_storage_or_read_only(existing_storage, &db_path, &blocked)?;
                let db = storage.ok_or_else(|| {
                    BroomieError::NotFound(format!("disk snapshot `{sid}` not found"))
                })?;
                let rec = db.load_disk_snapshot(&sid)?.ok_or_else(|| {
                    BroomieError::NotFound(format!("disk snapshot `{sid}` not found"))
                })?;
                serde_json::from_str(&rec.payload_json).map_err(|e| {
                    BroomieError::Other(format!("corrupt disk snapshot payload `{sid}`: {e}"))
                })?
            } else if let Some(scan_root) = root {
                scan_disk_tree(&scan_root, None, &cancel_bg)?
            } else {
                return Err(BroomieError::Other(
                    "ExportDiskSnapshotNcdu requires either snapshot_id or root".to_string(),
                ));
            };

            let parent = out_bg
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            std::fs::create_dir_all(parent)?;

            let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
            let mut counter = CountingWriter {
                inner: std::io::BufWriter::new(tmp.as_file_mut()),
                bytes: 0,
            };
            export_ncdu_json(&tree, &mut counter)?;
            counter.flush()?;
            let written = counter.bytes;
            drop(counter);
            tmp.persist(&out_bg).map_err(|e| e.error)?;
            Ok(written)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("export disk snapshot join error: {e}")))??;

        Self::emit(
            &events,
            CoreEvent::DiskSnapshotExported {
                out_path,
                bytes_written,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_inspect_volume_space_breakdown(
        &self,
        root: PathBuf,
        scanned_bytes: u64,
        cloud_apparent_bytes: u64,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let (eff_scanned, eff_cloud, perm_denied_count) = {
            let guard = self
                .last_disk_scan_metrics
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.as_ref()
                && cached.root == root
                && cached.captured_at.elapsed() < Duration::from_secs(120)
            {
                if scanned_bytes == 0 && cloud_apparent_bytes == 0 {
                    (
                        cached.scanned_bytes,
                        cached.cloud_apparent_bytes,
                        cached.permission_denied_count,
                    )
                } else {
                    (
                        scanned_bytes,
                        cloud_apparent_bytes,
                        cached.permission_denied_count,
                    )
                }
            } else {
                (scanned_bytes, cloud_apparent_bytes, 0)
            }
        };
        let mut breakdown: VolumeSpaceBreakdown = tokio::task::spawn_blocking(move || {
            inspect_volume_space_breakdown(&root, eff_scanned, eff_cloud)
        })
        .await
        .map_err(|e| {
            BroomieError::Other(format!("inspect volume space breakdown join error: {e}"))
        })?;
        breakdown.reconciliation = Some(reconcile_volume_space(
            breakdown.used_bytes,
            eff_scanned,
            eff_scanned.saturating_add(eff_cloud),
            breakdown.apfs_local_snapshots_bytes,
            breakdown.purgeable_bytes,
            breakdown.container_other_volumes_bytes,
            perm_denied_count,
            0,
            eff_cloud,
        ));
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(
            &events,
            CoreEvent::VolumeSpaceBreakdownReady(Box::new(breakdown)),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_inspect_collector_basket_risks(
        &self,
        items: Vec<BasketItem>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let guard = self.guard.clone();
        let cancel_bg = cancel.clone();
        let reports = tokio::task::spawn_blocking(move || {
            guard.inspect_basket_item_risks(&items, &cancel_bg)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("inspect basket risks join error: {e}")))??;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::CollectorBasketRisksReady(reports)).await;
        Ok(())
    }

    pub(super) async fn cmd_clean_collector_basket(
        &self,
        items: Vec<BasketItem>,
        mode: DeletionMode,
        allow_nested_project_markers: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let guard = self.guard.clone();
        let inspector = self.inspector.clone();
        let storage = self.storage.clone();
        let cancel_bg = cancel.clone();

        let item_paths: Vec<PathBuf> = items.iter().map(|i| i.path.clone()).collect();
        let helper_opt_in = self.read_config().helper_opt_in_enabled;

        let progress_tx = super::CoalescingProgressSender::spawn(events.clone());
        let progress_handle = progress_tx.handle();
        let clean_join = tokio::task::spawn_blocking(move || {
            guard.execute_user_basket_clean_with_progress(
                &items,
                mode,
                allow_nested_project_markers,
                inspector.as_ref(),
                storage.as_deref(),
                &cancel_bg,
                Some(&|completed, total, freed_bytes| {
                    progress_handle.update(CoreEvent::CleanProgress {
                        completed,
                        total,
                        freed_bytes,
                    });
                }),
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("clean collector basket join error: {e}")))?;
        progress_tx.finish().await;

        let summary = match clean_join {
            Ok(summary) => summary,
            Err(err) => {
                let err_str = err.to_string();
                super::v13::maybe_emit_failure_locks(
                    "CleanCollectorBasket",
                    item_paths,
                    &[err_str.as_str()],
                    &events,
                    self.inspector.clone(),
                    helper_opt_in,
                    self.read_only,
                )
                .await;
                return Err(err);
            }
        };

        let lock_err_paths: Vec<PathBuf> = summary
            .outcomes
            .iter()
            .filter(|o| {
                o.error
                    .as_deref()
                    .is_some_and(super::v13::is_lock_related_error_message)
            })
            .map(|o| o.path.clone())
            .collect();
        let lock_err_msgs: Vec<String> = summary
            .outcomes
            .iter()
            .filter_map(|o| o.error.clone())
            .collect();

        if mode != DeletionMode::DryRun && summary.succeeded_count > 0 {
            self.invalidate_disk_scan_metrics();
        }
        Self::emit(&events, CoreEvent::CleanCompleted(summary)).await;
        if !lock_err_paths.is_empty() {
            let lock_err_refs: Vec<&str> = lock_err_msgs.iter().map(String::as_str).collect();
            super::v13::maybe_emit_failure_locks(
                "CleanCollectorBasket",
                lock_err_paths,
                &lock_err_refs,
                &events,
                self.inspector.clone(),
                helper_opt_in,
                self.read_only,
            )
            .await;
        }
        Ok(())
    }

    pub(super) async fn cmd_run_custom_disk_hook(
        &self,
        hook_id: String,
        command_template: String,
        target_path: PathBuf,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if hook_id.trim().is_empty() {
            return Err(BroomieError::NotFound(
                "custom disk hook id must not be empty".to_string(),
            ));
        }

        let cfg = self.read_config();
        let registered = cfg
            .custom_disk_hooks
            .iter()
            .find(|h| h.id == hook_id)
            .ok_or_else(|| {
                BroomieError::NotFound(format!(
                    "custom disk hook '{hook_id}' is not registered in config.custom_disk_hooks"
                ))
            })?;
        if registered.command_template != command_template {
            return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
                path: target_path,
                reason: format!(
                    "custom disk hook '{hook_id}' command_template does not match persisted configuration"
                ),
            }));
        }
        let resolved_template = registered.command_template.clone();

        let guard = self.guard.clone();
        let cancel_bg = cancel.clone();
        let target_bg = target_path.clone();
        let output = tokio::task::spawn_blocking(move || {
            crate::safety::execute_custom_disk_hook(
                &guard,
                &resolved_template,
                &target_bg,
                crate::safety::CUSTOM_DISK_HOOK_TIMEOUT,
                &cancel_bg,
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("custom disk hook join error: {e}")))??;

        Self::emit(
            &events,
            CoreEvent::CustomDiskHookCompleted {
                hook_id,
                target_path,
                exit_code: output.exit_code,
                stdout: output.stdout,
                stderr: output.stderr,
                truncated: output.truncated,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_load_media_thumbnail(
        &self,
        path: PathBuf,
        max_dim: u32,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let path_bg = path.clone();
        let png_bytes =
            tokio::task::spawn_blocking(move || decode_media_thumbnail(&path_bg, max_dim))
                .await
                .map_err(|e| BroomieError::Other(format!("media thumbnail join error: {e}")))??;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::MediaThumbnailReady { path, png_bytes }).await;
        Ok(())
    }

    pub(super) async fn cmd_export_disk_snapshot_ncdu2(
        &self,
        root: PathBuf,
        out_path: PathBuf,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let guard = self.guard.clone();
        let cancel_bg = cancel.clone();
        let out_bg = out_path.clone();

        let bytes_written = tokio::task::spawn_blocking(move || -> Result<u64, BroomieError> {
            guard.validate_recovery_target(&out_bg)?;
            if let Ok(meta) = std::fs::symlink_metadata(&out_bg)
                && meta.file_type().is_symlink()
            {
                return Err(BroomieError::SafetyViolation(SafetyError::SymlinkEscape {
                    path: out_bg.clone(),
                    target: std::fs::read_link(&out_bg).unwrap_or_else(|_| out_bg.clone()),
                    allowed_root: out_bg.parent().unwrap_or(&out_bg).to_path_buf(),
                }));
            }

            let tree = scan_disk_tree(&root, None, &cancel_bg)?;
            let parent = out_bg
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            std::fs::create_dir_all(parent)?;

            let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
            let mut counter = CountingWriter {
                inner: std::io::BufWriter::new(tmp.as_file_mut()),
                bytes: 0,
            };
            export_ncdu_binary(&tree, &mut counter)?;
            counter.flush()?;
            let written = counter.bytes;
            drop(counter);
            tmp.persist(&out_bg).map_err(|e| e.error)?;
            Ok(written)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("export ncdu2 snapshot join error: {e}")))??;

        Self::emit(
            &events,
            CoreEvent::DiskSnapshotExported {
                out_path,
                bytes_written,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_inspect_btrfs_compsize(
        &self,
        path: PathBuf,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let path_bg = path.clone();
        let report =
            tokio::task::spawn_blocking(move || -> Result<BtrfsCompsizeReport, BroomieError> {
                if !path_bg.exists() {
                    return Err(BroomieError::NotFound(format!(
                        "path '{}' does not exist",
                        path_bg.display()
                    )));
                }
                Ok(
                    probe_btrfs_compsize(&path_bg).unwrap_or_else(|| BtrfsCompsizeReport {
                        target_path: path_bg,
                        uncompressed_bytes: 0,
                        disk_compressed_bytes: 0,
                        referenced_bytes: 0,
                        compression_ratio: 1.0,
                        codec_breakdown: Vec::new(),
                        source: "unavailable".to_string(),
                    }),
                )
            })
            .await
            .map_err(|e| BroomieError::Other(format!("btrfs compsize join error: {e}")))??;

        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::BtrfsCompsizeReady(report)).await;
        Ok(())
    }
}

struct CountingWriter<W: Write> {
    inner: W,
    bytes: u64,
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.bytes = self.bytes.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn validate_zero_loss_target(guard: &SafetyGuard, path: &Path) -> Result<(), BroomieError> {
    match guard.validate_path(path, None) {
        Ok(()) => {}
        Err(err @ (SafetyError::ProtectedPath { .. } | SafetyError::SymlinkEscape { .. })) => {
            return Err(BroomieError::SafetyViolation(err));
        }
        Err(SafetyError::Io { ref source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(());
        }
        Err(err) => return Err(BroomieError::SafetyViolation(err)),
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(BroomieError::SafetyViolation(SafetyError::SymlinkEscape {
            path: path.to_path_buf(),
            target: std::fs::read_link(path).unwrap_or_else(|_| path.to_path_buf()),
            allowed_root: path.parent().unwrap_or(path).to_path_buf(),
        }));
    }
    Ok(())
}
