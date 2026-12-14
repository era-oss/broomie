use super::*;

pub(super) fn list_snapshots_cached(
    force_refresh: bool,
) -> Result<Vec<SnapshotInfo>, BroomieError> {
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

pub(super) fn invalidate_snapshot_cache() {
    if let Some(cache) = SNAPSHOT_CACHE.get()
        && let Ok(mut guard) = cache.lock()
    {
        *guard = None;
    }
}

pub(super) fn find_snapshot_by_id(snapshot_id: &str) -> Result<SnapshotInfo, BroomieError> {
    let cached = list_snapshots_cached(false)?;
    if let Some(found) = lookup_snapshot(cached, snapshot_id) {
        return Ok(found);
    }
    lookup_snapshot(list_snapshots_cached(true)?, snapshot_id).ok_or_else(|| {
        BroomieError::NotFound(format!(
            "snapshot `{snapshot_id}` not found. Refresh Snapshots."
        ))
    })
}

pub(super) fn lookup_snapshot(mut snapshots: Vec<SnapshotInfo>, id: &str) -> Option<SnapshotInfo> {
    let index = snapshots.iter().position(|s| s.id == id).or_else(|| {
        // Old tmutil lists exposed a second, unqualified ID for the boot Data snapshot.
        let name = id.strip_prefix("apfs:")?;
        snapshots.iter().position(|s| {
            s.provider == broomie_recovery::SnapshotProvider::ApfsTimeMachine
                && s.volume == "/System/Volumes/Data"
                && s.name == name
        })
    })?;
    Some(snapshots.swap_remove(index))
}

pub(super) fn store_cached_inspection(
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

pub(super) fn enrich_regular_image_fs_probes(path: &Path, inspection: &mut DriveInspection) {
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

pub(super) fn inspect_source_and_cache(path: &Path) -> Result<DriveInspection, BroomieError> {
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
pub(super) fn read_recovery_source_hex_with<F>(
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

pub(super) fn inspect_for_recovery_scan(path: &Path) -> Result<DriveInspection, BroomieError> {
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

pub(super) fn inspect_reader_source(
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

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_real_source_inspect_command(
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

        other => Err(BroomieError::Other(format!(
            "execute_real_source_inspect_command received unhandled command: {other:?}"
        ))),
    }
}
#[cfg(any(test, feature = "test-support"))]
pub(super) async fn execute_mock_source_inspect_command(
    cmd: CoreCommand,
    home: &Path,
    unlocked_volumes: Arc<Mutex<HashMap<String, UnlockedVolumeEntry>>>,
    events: &mpsc::Sender<CoreEvent>,
    cancel: &CancellationToken,
) -> Result<(), BroomieError> {
    let _ = (home, &unlocked_volumes, events, cancel);
    match cmd {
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

        other => Err(BroomieError::Other(format!(
            "execute_mock_source_inspect_command received unhandled command: {other:?}"
        ))),
    }
}
