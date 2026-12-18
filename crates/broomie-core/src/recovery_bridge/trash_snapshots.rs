use super::*;

pub(super) fn empty_isolated_test_trash_dirs(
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

pub(super) fn merge_empty_trash_summary(dst: &mut EmptyTrashSummary, src: EmptyTrashSummary) {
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

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_real_trash_snapshot_command(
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
    let _ = (
        paths,
        &storage,
        &inspector,
        helper_opt_in_enabled,
        &config_nsrl_bloom_path,
        config_ddrescue_thermal_pause_celsius,
        &unlocked_volumes,
        events,
        cancel,
    );
    match cmd {
        CoreCommand::ScanTrashAndAuditUndo => {
            let storage_bg = storage.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                scan_trash_and_audit_undo_with_scanner(storage_bg.as_deref(), scan_trash_items)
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
                return Err(BroomieError::ReadOnly(
                    "Read-only mode blocks CoreCommand::EmptyTrash".to_string(),
                ));
            }
            let is_real_home = paths.is_real_home();
            let trash_dirs = paths.trash_dirs.clone();
            let storage_for_audit = storage.clone();

            let (summary, ops_audit) = match tokio::task::spawn_blocking(
                move || -> Result<(EmptyTrashSummary, Option<AuditRecord>), BroomieError> {
                    let mut summary = if is_real_home {
                        #[cfg_attr(not(target_os = "windows"), allow(unused_mut))]
                        let mut direct = empty_trash(dry_run)?;
                        #[cfg(all(target_os = "windows", feature = "mutating-engine"))]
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

                    let ops_audit = if !dry_run {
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
                        if let Some(db) = storage_for_audit.as_deref()
                            && let Err(err) = db.record_audit(&record)
                        {
                            tracing::warn!(%err, "failed to record empty trash audit entry");
                        }
                        Some(record)
                    } else {
                        None
                    };

                    // Keep response compact yet deterministic.
                    summary.errors.shrink_to_fit();
                    Ok((summary, ops_audit))
                },
            )
            .await
            .map_err(|e| BroomieError::Other(format!("empty trash join error: {e}")))?
            {
                Ok(pair) => pair,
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

            if let Some(record) = ops_audit {
                guard.record_operations_log(std::slice::from_ref(&record));
            }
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
                    match browse_discovered_snapshot(&snap, &rel_bg) {
                        Ok(entries) => Ok(entries),
                        Err(RecoveryError::NotFound(msg)) => {
                            invalidate_snapshot_cache();
                            if rel_bg.as_os_str().is_empty()
                                && lookup_snapshot(list_snapshots_cached(true)?, &snap_id_bg)
                                    .is_none()
                            {
                                return Err(BroomieError::NotFound(format!(
                                    "snapshot `{snap_id_bg}` not found. Refresh Snapshots."
                                )));
                            }
                            Err(RecoveryError::NotFound(msg).into())
                        }
                        Err(err) => Err(err.into()),
                    }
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
                    match restore_discovered_snapshot_items(
                        &snap,
                        &rel_paths,
                        &dest_dir,
                        conflict_policy,
                        dry_run,
                        &forbidden,
                    ) {
                        Ok(summary) => Ok(summary),
                        Err(err @ RecoveryError::NotFound(_)) => {
                            invalidate_snapshot_cache();
                            Err(err.into())
                        }
                        Err(err) => Err(err.into()),
                    }
                },
            )
            .await
            .map_err(|e| BroomieError::Other(format!("restore snapshot join error: {e}")))??;

            emit_event(events, CoreEvent::RecoveryExportCompleted(summary)).await;
            Ok(())
        }

        CoreCommand::SearchSnapshotHistory { query } => {
            let cancel_bg = cancel.clone();
            let report = tokio::task::spawn_blocking(
                move || -> Result<SnapshotHistoryReport, BroomieError> {
                    let snapshots = list_snapshots_cached(true)?;
                    Ok(search_snapshot_file_history(
                        &snapshots, &query, &cancel_bg,
                    )?)
                },
            )
            .await
            .map_err(|e| BroomieError::Other(format!("snapshot history join error: {e}")))??;
            emit_event(events, CoreEvent::SnapshotHistoryReady(Box::new(report))).await;
            Ok(())
        }

        CoreCommand::DiffUnifiedSnapshots {
            base_snapshot_id,
            target_snapshot_id,
            max_entries,
        } => {
            let cancel_bg = cancel.clone();
            let report = tokio::task::spawn_blocking(
                move || -> Result<UnifiedSnapshotDiffReport, BroomieError> {
                    let base = find_snapshot_by_id(&base_snapshot_id)?;
                    let target = find_snapshot_by_id(&target_snapshot_id)?;
                    let effective_max = if max_entries == 0 { 1_000 } else { max_entries };
                    Ok(diff_unified_snapshots(
                        &base,
                        &target,
                        effective_max,
                        16,
                        &cancel_bg,
                    )?)
                },
            )
            .await
            .map_err(|e| BroomieError::Other(format!("unified snapshot diff join error: {e}")))??;
            emit_event(
                events,
                CoreEvent::UnifiedSnapshotDiffReady(Box::new(report)),
            )
            .await;
            Ok(())
        }

        other => Err(BroomieError::Other(format!(
            "execute_real_trash_snapshot_command received unhandled command: {other:?}"
        ))),
    }
}
#[cfg(any(test, feature = "test-support"))]
pub(super) async fn execute_mock_trash_snapshot_command(
    cmd: CoreCommand,
    home: &Path,
    unlocked_volumes: Arc<Mutex<HashMap<String, UnlockedVolumeEntry>>>,
    events: &mpsc::Sender<CoreEvent>,
    cancel: &CancellationToken,
) -> Result<(), BroomieError> {
    let _ = (home, &unlocked_volumes, events, cancel);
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

        CoreCommand::SearchSnapshotHistory { query } => {
            let report = SnapshotHistoryReport {
                pattern: query.pattern,
                is_regex: query.is_regex,
                snapshots_searched: 2,
                truncated: false,
                versions: vec![
                    SnapshotFileVersion {
                        snapshot_id: "snapper:42".to_string(),
                        snapshot_name: "Snapper #42".to_string(),
                        provider: SnapshotProvider::Snapper,
                        volume: "/".to_string(),
                        created_at: Some(Utc::now()),
                        rel_path: PathBuf::from("Documents/notes.txt"),
                        size_bytes: 2_048,
                        modified_at: Some(Utc::now()),
                        blake3_hex: Some(
                            "4242424242424242424242424242424242424242424242424242424242424242"
                                .to_string(),
                        ),
                    },
                    SnapshotFileVersion {
                        snapshot_id: "snapper:41".to_string(),
                        snapshot_name: "Snapper #41".to_string(),
                        provider: SnapshotProvider::Snapper,
                        volume: "/".to_string(),
                        created_at: Some(Utc::now() - chrono::Duration::hours(24)),
                        rel_path: PathBuf::from("Documents/notes.txt"),
                        size_bytes: 1_536,
                        modified_at: Some(Utc::now() - chrono::Duration::hours(24)),
                        blake3_hex: Some(
                            "4141414141414141414141414141414141414141414141414141414141414141"
                                .to_string(),
                        ),
                    },
                ],
            };
            emit_event(events, CoreEvent::SnapshotHistoryReady(Box::new(report))).await;
            Ok(())
        }

        CoreCommand::DiffUnifiedSnapshots {
            base_snapshot_id,
            target_snapshot_id,
            ..
        } => {
            let report = UnifiedSnapshotDiffReport {
                base_snapshot_id,
                base_provider: SnapshotProvider::Snapper,
                target_snapshot_id,
                target_provider: SnapshotProvider::Snapper,
                created_count: 1,
                modified_count: 1,
                deleted_count: 0,
                truncated: false,
                entries: vec![
                    UnifiedSnapshotDiffEntry {
                        rel_path: PathBuf::from("Documents/notes.txt"),
                        kind: SnapperChangeKind::Modified,
                        size_before: Some(1_536),
                        size_after: Some(2_048),
                    },
                    UnifiedSnapshotDiffEntry {
                        rel_path: PathBuf::from("src/main.rs"),
                        kind: SnapperChangeKind::Created,
                        size_before: None,
                        size_after: Some(4_096),
                    },
                ],
            };
            emit_event(
                events,
                CoreEvent::UnifiedSnapshotDiffReady(Box::new(report)),
            )
            .await;
            Ok(())
        }

        other => Err(BroomieError::Other(format!(
            "execute_mock_trash_snapshot_command received unhandled command: {other:?}"
        ))),
    }
}
pub(super) struct TrashUndoScanOutcome {
    pub(super) sessions: Vec<AuditUndoSession>,
    pub(super) items: Vec<TrashItem>,
    pub(super) permission_notices: Vec<TrashPermissionNotice>,
}

pub(super) fn scan_trash_and_audit_undo_with_scanner<F>(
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

pub(super) fn restore_trash_items_with_scanner<F>(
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
