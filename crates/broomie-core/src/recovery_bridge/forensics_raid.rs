use super::*;

pub(super) fn reload_active_external_matcher(
    user_path: Option<&Path>,
) -> Result<usize, BroomieError> {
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

pub(super) fn current_external_matcher() -> Result<Arc<ExternalCarvingMatcher>, BroomieError> {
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

pub(super) fn ensure_unencrypted_header(
    reader: &dyn ReadAt,
    is_partition: bool,
) -> Result<(), RecoveryError> {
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
pub(super) fn scan_reader_with_external_matcher<P, C>(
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

pub(super) fn probe_source_smart_temperature_c_with(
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

pub(super) fn probe_source_smart_temperature_c(source_path: &Path) -> Option<i32> {
    let reports = sample_smart_predictive_reports();
    probe_source_smart_temperature_c_with(source_path, &reports)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_real_forensics_raid_command(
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
        CoreCommand::CreateDiskImage {
            source_path,
            dest_img_path,
            resume_map_path,
            allow_unknown_destination,
        } => {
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

        CoreCommand::GenerateDdrescueDomainMapfile {
            source_path,
            output_mapfile_path,
            rescue_allocated_only,
            unlocked_session_id,
        } => {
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

        other => Err(BroomieError::Other(format!(
            "execute_real_forensics_raid_command received unhandled command: {other:?}"
        ))),
    }
}
#[cfg(any(test, feature = "test-support"))]
pub(super) async fn execute_mock_forensics_raid_command(
    cmd: CoreCommand,
    home: &Path,
    unlocked_volumes: Arc<Mutex<HashMap<String, UnlockedVolumeEntry>>>,
    events: &mpsc::Sender<CoreEvent>,
    cancel: &CancellationToken,
) -> Result<(), BroomieError> {
    let _ = (home, &unlocked_volumes, events, cancel);
    match cmd {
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

        other => Err(BroomieError::Other(format!(
            "execute_mock_forensics_raid_command received unhandled command: {other:?}"
        ))),
    }
}
