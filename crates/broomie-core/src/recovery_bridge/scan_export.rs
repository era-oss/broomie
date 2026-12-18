use super::*;

pub(super) fn is_volume_or_raw_block_device(path: &Path, source_kind: RecoverySourceKind) -> bool {
    let direct = source_kind == RecoverySourceKind::Volume || is_raw_block_device_path(path);
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        direct || std::fs::metadata(path).is_ok_and(|meta| meta.file_type().is_block_device())
    }
    #[cfg(not(unix))]
    {
        direct
    }
}

pub(super) fn enforce_smart_gate_with_probe<F>(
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

pub(super) fn map_failing_drive_error(
    source: PathBuf,
    reasons: &[String],
) -> (String, BroomieError) {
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
pub(super) fn run_recovery_scan_blocking(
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
            // Flush early batches promptly so Live On-the-Fly Preview can inspect newly discovered
            // candidates over cursor-independent `ReadAt` handles while the scan is still running.
            let should_live_flush = st.pending_candidates.len() >= CANDIDATE_BATCH_SIZE
                || st.new_candidates_count <= 16
                || st.last_offset_persist_at.elapsed() >= Duration::from_millis(250);
            if should_live_flush {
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

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_real_scan_export_command(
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
        read_only,
        guard,
        &inspector,
        helper_opt_in_enabled,
        &config_nsrl_bloom_path,
        config_ddrescue_thermal_pause_celsius,
        &unlocked_volumes,
        events,
        cancel,
    );
    match cmd {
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

        other => Err(BroomieError::Other(format!(
            "execute_real_scan_export_command received unhandled command: {other:?}"
        ))),
    }
}
#[cfg(any(test, feature = "test-support"))]
pub(super) async fn execute_mock_scan_export_command(
    cmd: CoreCommand,
    home: &Path,
    unlocked_volumes: Arc<Mutex<HashMap<String, UnlockedVolumeEntry>>>,
    events: &mpsc::Sender<CoreEvent>,
    cancel: &CancellationToken,
) -> Result<(), BroomieError> {
    let _ = (home, &unlocked_volumes, events, cancel);
    match cmd {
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

        other => Err(BroomieError::Other(format!(
            "execute_mock_scan_export_command received unhandled command: {other:?}"
        ))),
    }
}
