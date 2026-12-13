use super::*;
use broomie_platform::{PrivilegeLevel, StandardPaths};
use broomie_recovery::MACOS_TRASH_FDA_HINT;
use broomie_storage::AuditRecord;
use tempfile::TempDir;

#[test]
fn legacy_apfs_snapshot_id_resolves_to_data_not_external_volume() {
    use broomie_recovery::snapshots::parse_tmutil_output_for_volume;

    let name = "com.apple.TimeMachine.2026-12-03-140000.local";
    let old_id = format!("apfs:{name}");
    let external = parse_tmutil_output_for_volume(name, "/Volumes/External");
    assert!(source_inspect::lookup_snapshot(external.clone(), &old_id).is_none());
    let mut discovered = external;
    discovered.extend(parse_tmutil_output_for_volume(name, "/System/Volumes/Data"));
    let snapshot =
        source_inspect::lookup_snapshot(discovered, &old_id).expect("boot Data snapshot");
    assert_eq!(snapshot.volume, "/System/Volumes/Data");
}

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
    let raw_bytes = read_recovery_source_hex_with(Path::new("/dev/disk0"), 0, 512, |p, _, _| {
        Err(RecoveryError::PermissionDenied {
            path: p.to_path_buf(),
            hint: "requires root elevation (sudo)".to_string(),
        })
    })?;
    assert!(
        raw_bytes.is_empty(),
        "raw block device PermissionDenied must return empty bytes instead of error"
    );

    let img_err = read_recovery_source_hex_with(Path::new("/tmp/locked.img"), 0, 512, |p, _, _| {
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

#[test]
fn invalidate_snapshot_cache_clears_cached_snapshot_list() {
    let cache = SNAPSHOT_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((Instant::now(), Vec::new()));
    }
    source_inspect::invalidate_snapshot_cache();
    let guard = cache.lock().expect("snapshot cache lock");
    assert!(guard.is_none(), "expected snapshot cache to be cleared");
}
