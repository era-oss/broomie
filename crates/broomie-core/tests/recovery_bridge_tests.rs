use std::io::Cursor;
use std::path::{Path, PathBuf};

use broomie_core::daemon::server::is_background_job_allowed;
use broomie_core::recovery::{
    AuditDeletionRef, AuditUndoSession, ConflictPolicy, DestinationCheck, DiskImageProgress,
    DiskImageSummary, DriveEntry, DriveInspection, EmptyTrashSummary, EncryptionStatus, Extent,
    MediaCategory, PartitionScheme, PreviewKind, PreviewPayload, Recoverability, RecoveryCandidate,
    RecoveryError, RecoveryExportItemResult, RecoveryExportSummary, RecoveryScanProgress,
    RecoveryScanSummary, RecoverySourceKind, RecoveryTier, RecoveryTimestamps, ScanMode,
    SnapshotEntry, SnapshotInfo, SnapshotProvider, TrashItem, TrashPermissionNotice,
    ValidationLevel, VirtualTreeNode,
};
use broomie_core::storage::StorageDb;
use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, MockCoreBackend,
    RealCoreBackend, RecoverySessionSummary, SafetyError, SafetyGuard,
};
use broomie_platform::{LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths};
use chrono::Utc;
use image::{ImageBuffer, ImageFormat, Rgb};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn test_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "recovery-unit".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    }
}

async fn dispatch(
    backend: &dyn CoreBackend,
    cmd: CoreCommand,
) -> Result<Vec<CoreEvent>, BroomieError> {
    let (tx, mut rx) = mpsc::channel(256);
    let cancel = CancellationToken::new();
    let res = backend.execute(cmd, tx, cancel).await;
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    res?;
    Ok(events)
}

fn build_test_png_bytes() -> TestResult<Vec<u8>> {
    let img: ImageBuffer<Rgb<u8>, Vec<u8>> =
        ImageBuffer::from_fn(32, 32, |x, y| Rgb([(x * 7) as u8, (y * 7) as u8, 200]));
    let mut buf = Cursor::new(Vec::new());
    img.write_to(&mut buf, ImageFormat::Png)?;
    Ok(buf.into_inner())
}

fn build_synthetic_ntfs_with_png(resident_payload: &[u8], png_bytes: &[u8]) -> Vec<u8> {
    // 128 KiB NTFS image, 512B/sector, 4096B/cluster, MFT at cluster 4 (offset 16384).
    let mut disk = vec![0u8; 128 * 1024];
    disk[3..11].copy_from_slice(b"NTFS    ");
    disk[11..13].copy_from_slice(&512u16.to_le_bytes());
    disk[13] = 8;
    disk[40..48].copy_from_slice(&256u64.to_le_bytes());
    disk[48..56].copy_from_slice(&4u64.to_le_bytes());
    disk[64] = (-10i8) as u8;

    let mft_off = 4 * 4096usize;
    let mft_bytes_len = 16 * 1024usize;
    let mut rec0 =
        build_ntfs_mft_record(true, false, None, None, Some((4, 4, mft_bytes_len as u64)));
    apply_usa_encode(&mut rec0);
    disk[mft_off..mft_off + 1024].copy_from_slice(&rec0);

    // Record 6 ($Bitmap): clusters 0..=8 marked used; clusters 9.. free.
    let mut rec6 = build_ntfs_mft_record(true, false, None, Some(&[0xFF, 0x01, 0x00, 0x00]), None);
    apply_usa_encode(&mut rec6);
    disk[mft_off + 6 * 1024..mft_off + 7 * 1024].copy_from_slice(&rec6);

    // Record 10: Directory "Projects" under root FRN 5.
    let mut rec10 = build_ntfs_mft_record(true, true, Some(("Projects", 5)), None, None);
    apply_usa_encode(&mut rec10);
    disk[mft_off + 10 * 1024..mft_off + 11 * 1024].copy_from_slice(&rec10);

    // Record 11: Deleted resident file "secret.txt" under "Projects" (FRN 10).
    let mut rec11 = build_ntfs_mft_record(
        false,
        false,
        Some(("secret.txt", 10)),
        Some(resident_payload),
        None,
    );
    apply_usa_encode(&mut rec11);
    disk[mft_off + 11 * 1024..mft_off + 12 * 1024].copy_from_slice(&rec11);

    // Embed a PNG in unallocated cluster 12 (offset 49152).
    let png_off = 12 * 4096usize;
    disk[png_off..png_off + png_bytes.len()].copy_from_slice(png_bytes);
    disk
}

fn build_ntfs_mft_record(
    in_use: bool,
    is_dir: bool,
    name_and_parent: Option<(&str, u64)>,
    resident_data: Option<&[u8]>,
    nonresident_run: Option<(u64, u64, u64)>,
) -> Vec<u8> {
    let mut rec = vec![0u8; 1024];
    rec[0..4].copy_from_slice(b"FILE");
    rec[4..6].copy_from_slice(&48u16.to_le_bytes());
    rec[6..8].copy_from_slice(&3u16.to_le_bytes());
    let first_attr = 56usize;
    rec[20..22].copy_from_slice(&(first_attr as u16).to_le_bytes());
    let mut flags = 0u16;
    if in_use {
        flags |= 0x0001;
    }
    if is_dir {
        flags |= 0x0002;
    }
    rec[22..24].copy_from_slice(&flags.to_le_bytes());

    let mut pos = first_attr;
    let std_len = 24 + 48;
    rec[pos..pos + 4].copy_from_slice(&0x10u32.to_le_bytes());
    rec[pos + 4..pos + 8].copy_from_slice(&(std_len as u32).to_le_bytes());
    rec[pos + 16..pos + 20].copy_from_slice(&48u32.to_le_bytes());
    rec[pos + 20..pos + 22].copy_from_slice(&24u16.to_le_bytes());
    pos += std_len;

    if let Some((name, parent_frn)) = name_and_parent {
        let units: Vec<u16> = name.encode_utf16().collect();
        let val_len = 66 + units.len() * 2;
        let attr_len = (24 + val_len + 7) & !7;
        rec[pos..pos + 4].copy_from_slice(&0x30u32.to_le_bytes());
        rec[pos + 4..pos + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        rec[pos + 16..pos + 20].copy_from_slice(&(val_len as u32).to_le_bytes());
        rec[pos + 20..pos + 22].copy_from_slice(&24u16.to_le_bytes());
        rec[pos + 24..pos + 32].copy_from_slice(&parent_frn.to_le_bytes());
        rec[pos + 24 + 64] = u8::try_from(units.len()).unwrap_or(0);
        rec[pos + 24 + 65] = 1;
        for (i, u) in units.iter().enumerate() {
            rec[pos + 24 + 66 + i * 2..pos + 24 + 66 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        pos += attr_len;
    }

    if let Some(payload) = resident_data {
        let attr_len = (24 + payload.len() + 7) & !7;
        rec[pos..pos + 4].copy_from_slice(&0x80u32.to_le_bytes());
        rec[pos + 4..pos + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        rec[pos + 16..pos + 20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        rec[pos + 20..pos + 22].copy_from_slice(&24u16.to_le_bytes());
        rec[pos + 24..pos + 24 + payload.len()].copy_from_slice(payload);
        pos += attr_len;
    }

    if let Some((lcn, cluster_len, real_size)) = nonresident_run {
        let attr_len = 72usize;
        rec[pos..pos + 4].copy_from_slice(&0x80u32.to_le_bytes());
        rec[pos + 4..pos + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        rec[pos + 8] = 1;
        rec[pos + 32..pos + 34].copy_from_slice(&64u16.to_le_bytes());
        rec[pos + 48..pos + 56].copy_from_slice(&real_size.to_le_bytes());
        rec[pos + 64] = 0x11;
        rec[pos + 65] = u8::try_from(cluster_len).unwrap_or(1);
        rec[pos + 66] = u8::try_from(lcn).unwrap_or(1);
        rec[pos + 67] = 0x00;
        pos += attr_len;
    }

    rec[pos..pos + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    rec
}

fn apply_usa_encode(rec: &mut [u8]) {
    let usa_off = 48usize;
    let usn = [0x01u8, 0x00];
    rec[usa_off] = usn[0];
    rec[usa_off + 1] = usn[1];
    rec[usa_off + 2] = rec[510];
    rec[usa_off + 3] = rec[511];
    rec[510] = usn[0];
    rec[511] = usn[1];
    rec[usa_off + 4] = rec[1022];
    rec[usa_off + 5] = rec[1023];
    rec[1022] = usn[0];
    rec[1023] = usn[1];
}

#[cfg(unix)]
fn find_separate_fs_tempdir(source_path: &Path) -> Option<TempDir> {
    use std::os::unix::fs::MetadataExt;
    let src_dev = std::fs::metadata(source_path).ok()?.dev();
    let mut candidates = vec![
        std::path::PathBuf::from("/var/tmp"),
        std::path::PathBuf::from("/tmp"),
    ];
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        candidates.insert(0, std::path::PathBuf::from(runtime_dir));
    }
    for root in candidates {
        if let Ok(meta) = std::fs::metadata(&root)
            && meta.dev() != src_dev
            && !matches!(
                broomie_core::recovery::check_destination(source_path, &root),
                broomie_core::recovery::DestinationCheck::SameDrive { .. }
            )
            && let Ok(td) = TempDir::new_in(&root)
        {
            let probe = td.path().join(".fs_write_probe");
            if std::fs::write(&probe, b"ok").is_ok() && std::fs::remove_file(&probe).is_ok() {
                return Some(td);
            }
        }
    }
    None
}

#[test]
fn recovery_core_commands_and_events_serde_roundtrip() -> TestResult {
    let commands = vec![
        CoreCommand::ScanTrashAndAuditUndo,
        CoreCommand::RestoreTrashItems {
            item_ids: vec!["fd:1".to_string()],
            dest_dir: Some(PathBuf::from("/tmp/out")),
            conflict_policy: ConflictPolicy::Rename,
            dry_run: true,
        },
        CoreCommand::ListSnapshots,
        CoreCommand::BrowseSnapshotDir {
            snapshot_id: "snapper:1".to_string(),
            rel_path: PathBuf::from("home"),
        },
        CoreCommand::RestoreSnapshotItems {
            snapshot_id: "snapper:1".to_string(),
            rel_paths: vec![PathBuf::from("home/notes.txt")],
            dest_dir: PathBuf::from("/tmp/restore"),
            conflict_policy: ConflictPolicy::Skip,
            dry_run: false,
        },
        CoreCommand::ListRecoveryDrives,
        CoreCommand::InspectRecoverySource {
            source_path: PathBuf::from("/tmp/disk.img"),
            unlocked_session_id: None,
        },
        CoreCommand::ReadRecoverySourceHex {
            source_path: PathBuf::from("/tmp/disk.img"),
            offset: 512,
            length: 256,
        },
        CoreCommand::CheckRecoveryDestination {
            source_path: PathBuf::from("/tmp/disk.img"),
            dest_dir: PathBuf::from("/mnt/usb"),
        },
        CoreCommand::StartRecoveryScan {
            source_path: PathBuf::from("/tmp/disk.img"),
            mode: ScanMode::UnusedOnly,
            categories: vec![MediaCategory::Image, MediaCategory::Document],
            resume_session_id: Some("sess-1".to_string()),
            allow_failing_drive: false,
            unlocked_session_id: None,
            nsrl_skip_known_good: None,
        },
        CoreCommand::CreateDiskImage {
            source_path: PathBuf::from("/dev/sdb1"),
            dest_img_path: PathBuf::from("/mnt/usb/disk.img"),
            resume_map_path: Some(PathBuf::from("/mnt/usb/disk.img.map")),
            allow_unknown_destination: false,
        },
        CoreCommand::PreviewRecoveryCandidate {
            session_id: "sess-1".to_string(),
            candidate_id: 42,
            unlocked_session_id: None,
        },
        CoreCommand::ExportRecoveryCandidates {
            session_id: "sess-1".to_string(),
            candidate_ids: vec![42, 43],
            dest_dir: PathBuf::from("/mnt/usb/export"),
            conflict_policy: ConflictPolicy::Rename,
            allow_unknown_destination: true,
            dry_run: false,
            unlocked_session_id: None,
        },
        CoreCommand::ListRecoverySessions { limit: 25 },
        CoreCommand::LoadRecoverySession {
            session_id: "sess-1".to_string(),
            category: Some(MediaCategory::Image),
            recoverability: Some("High".to_string()),
            search: Some("photo".to_string()),
            limit: 100,
            offset: 0,
        },
        CoreCommand::DeleteRecoverySession {
            session_id: "sess-1".to_string(),
        },
    ];

    for cmd in &commands {
        let json = serde_json::to_string(cmd)?;
        let decoded: CoreCommand = serde_json::from_str(&json)?;
        assert_eq!(serde_json::to_string(&decoded)?, json);
    }

    let now = Utc::now();
    let sample_cand = RecoveryCandidate {
        id: 7,
        tier: RecoveryTier::FilesystemMetadata,
        kind: "NTFS Deleted File".to_string(),
        category: MediaCategory::Document,
        extension: "txt".to_string(),
        original_name: Some("doc.txt".to_string()),
        virtual_path: Some("<Deleted Root>/doc.txt".to_string()),
        offset: 0,
        extents: vec![Extent {
            offset: 4096,
            length: 128,
        }],
        size_bytes: 128,
        validation: ValidationLevel::Validated,
        recoverability: Recoverability::Partial { intact_pct: 80 },
        timestamps: RecoveryTimestamps::default(),
        resident_data: Some(b"hello".to_vec()),
    };
    let sample_session = RecoverySessionSummary {
        id: "sess-1".to_string(),
        source_path: "/tmp/disk.img".to_string(),
        source_kind: "Image".to_string(),
        filesystem: "NTFS".to_string(),
        scan_mode: "UnusedOnly".to_string(),
        tier_mask: 12,
        total_bytes: 1024,
        scanned_bytes: 1024,
        status: "Completed".to_string(),
        bad_ranges: vec![Extent {
            offset: 512,
            length: 512,
        }],
        candidate_count: 1,
        created_at_ms: now.timestamp_millis(),
        updated_at_ms: now.timestamp_millis(),
    };

    let events = vec![
        CoreEvent::TrashUndoReady {
            sessions: vec![AuditUndoSession {
                session_id: "s1".to_string(),
                cleaner_ids: vec!["c1".to_string()],
                timestamp: now,
                matched_items: Vec::new(),
                unmatched_paths: vec!["/a".to_string()],
                total_bytes: 0,
            }],
            items: vec![TrashItem {
                id: "fd:1".to_string(),
                name: "a.txt".to_string(),
                trash_path: PathBuf::from("/tmp/files/a.txt"),
                metadata_path: None,
                original_path: Some(PathBuf::from("/home/u/a.txt")),
                deleted_at: Some(now),
                size_bytes: 10,
                is_dir: false,
                source_trash_dir: PathBuf::from("/tmp/Trash"),
            }],
            permission_notices: vec![TrashPermissionNotice {
                path: PathBuf::from("/Users/alice/.Trash"),
                hint: "Enable Full Disk Access".to_string(),
            }],
        },
        CoreEvent::SnapshotsReady(vec![SnapshotInfo {
            id: "apfs:/System/Volumes/Data:com.apple.TimeMachine.2026-12-03-140000.local"
                .to_string(),
            provider: SnapshotProvider::ApfsTimeMachine,
            name: "com.apple.TimeMachine.2026-12-03-140000.local".to_string(),
            created_at: Some(now),
            root_path: PathBuf::new(),
            volume: "/System/Volumes/Data".to_string(),
            description: None,
            is_read_only: true,
        }]),
        CoreEvent::SnapshotEntriesReady {
            snapshot_id: "snap:1".to_string(),
            rel_path: PathBuf::from("etc"),
            entries: vec![SnapshotEntry {
                name: "hosts".to_string(),
                rel_path: PathBuf::from("etc/hosts"),
                is_dir: false,
                size_bytes: 12,
                modified_at: Some(now),
            }],
        },
        CoreEvent::RecoveryDrivesReady(vec![DriveEntry {
            id: "sda1".to_string(),
            name: "Disk".to_string(),
            device_path: PathBuf::from("/dev/sda1"),
            mount_points: Vec::new(),
            total_bytes: 4096,
            sector_size: 512,
            filesystem: Some("ext4".to_string()),
            removable: false,
            is_ssd: Some(true),
            is_system_volume: false,
            encryption: EncryptionStatus::Unencrypted,
            scheme: PartitionScheme::Gpt,
        }]),
        CoreEvent::DriveInspectionReady(Box::new(DriveInspection {
            drive: DriveEntry {
                id: "sda1".to_string(),
                name: "Disk".to_string(),
                device_path: PathBuf::from("/dev/sda1"),
                mount_points: Vec::new(),
                total_bytes: 4096,
                sector_size: 512,
                filesystem: None,
                removable: false,
                is_ssd: None,
                is_system_volume: false,
                encryption: EncryptionStatus::Unknown,
                scheme: PartitionScheme::Unknown,
            },
            partitions: Vec::new(),
            header_hex: Some("0000".to_string()),
            warnings: Vec::new(),
            free_bytes_estimate: None,
            permission_notice: None,
        })),
        CoreEvent::RecoverySourceHexReady {
            source_path: PathBuf::from("/tmp/disk.img"),
            offset: 0,
            bytes: vec![0x55, 0xAA],
        },
        CoreEvent::RecoveryDestinationChecked {
            source_path: PathBuf::from("/tmp/disk.img"),
            dest_dir: PathBuf::from("/mnt/usb"),
            check: DestinationCheck::Separate,
        },
        CoreEvent::RecoveryScanProgress {
            session_id: "sess-1".to_string(),
            progress: RecoveryScanProgress {
                phase: "carving".to_string(),
                bytes_scanned: 512,
                total_bytes: 1024,
                candidates_found: 1,
                bad_sector_ranges: 0,
            },
        },
        CoreEvent::RecoveryCandidateFound {
            session_id: "sess-1".to_string(),
            candidate: Box::new(sample_cand.clone()),
        },
        CoreEvent::RecoveryScanCompleted {
            session_id: "sess-1".to_string(),
            summary: Box::new(RecoveryScanSummary {
                source_path: PathBuf::from("/tmp/disk.img"),
                source_kind: RecoverySourceKind::Image,
                filesystem: "NTFS".to_string(),
                mode: ScanMode::UnusedOnly,
                total_bytes: 1024,
                bytes_scanned: 1024,
                candidates: vec![sample_cand.clone()],
                virtual_tree: None,
                bad_ranges: Vec::new(),
                warnings: Vec::new(),
                cancelled: false,
            }),
            virtual_tree: vec![VirtualTreeNode {
                name: "<Deleted Root>".to_string(),
                virtual_path: "<Deleted Root>".to_string(),
                is_dir: true,
                candidate_id: None,
                size_bytes: 128,
                children: Vec::new(),
            }],
        },
        CoreEvent::DiskImageProgress(DiskImageProgress {
            bytes_done: 512,
            bytes_unreadable: 0,
            total_bytes: 1024,
            current_offset: 512,
        }),
        CoreEvent::DiskImageCompleted(DiskImageSummary {
            source_path: PathBuf::from("/dev/sdb1"),
            image_path: PathBuf::from("/mnt/usb/disk.img"),
            map_path: PathBuf::from("/mnt/usb/disk.img.map"),
            total_bytes: 1024,
            bytes_written: 1024,
            bytes_unreadable: 0,
            bad_ranges: Vec::new(),
            completed: true,
            cancelled: false,
        }),
        CoreEvent::RecoveryPreviewReady {
            session_id: "sess-1".to_string(),
            candidate_id: 7,
            preview: PreviewPayload {
                candidate_id: 7,
                kind: PreviewKind::TextSnippet,
                data: b"hello".to_vec(),
                text: Some("hello".to_string()),
                width: None,
                height: None,
                truncated: false,
                note: None,
            },
        },
        CoreEvent::RecoveryExportCompleted(RecoveryExportSummary {
            total_requested: 1,
            succeeded: 1,
            skipped: 0,
            failed: 0,
            bytes_written: 5,
            dry_run: false,
            items: vec![RecoveryExportItemResult {
                candidate_id: Some(7),
                label: "doc.txt".to_string(),
                source_desc: "offset:0x0".to_string(),
                destination: Some(PathBuf::from("/mnt/usb/doc.txt")),
                bytes_written: 5,
                skipped: false,
                dry_run: false,
                error: None,
            }],
        }),
        CoreEvent::RecoverySessionsReady(vec![sample_session.clone()]),
        CoreEvent::RecoverySessionLoaded {
            session: Box::new(sample_session),
            candidates: vec![sample_cand],
            virtual_tree: Vec::new(),
        },
        CoreEvent::RecoverySessionDeleted {
            session_id: "sess-1".to_string(),
            deleted: true,
        },
    ];

    for ev in &events {
        let json = serde_json::to_string(ev)?;
        let decoded: CoreEvent = serde_json::from_str(&json)?;
        assert_eq!(serde_json::to_string(&decoded)?, json);
    }

    let _unused = AuditDeletionRef {
        session_id: "s".to_string(),
        timestamp: now,
        cleaner_id: "c".to_string(),
        path: "/a".to_string(),
        size_bytes: 1,
        deletion_mode: "Trash".to_string(),
        outcome: "Trashed".to_string(),
    };
    Ok(())
}

#[tokio::test]
async fn real_backend_end_to_end_scan_persist_load_preview_export_delete() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home);
    let storage = StorageDb::open(&paths.broomie_telemetry_db())?;
    let backend = RealCoreBackend::with_context(
        test_profile(),
        paths,
        BroomieConfig::default(),
        Some(storage),
    )?;

    let resident_payload = b"Top secret resident NTFS payload";
    let png_bytes = build_test_png_bytes()?;
    let disk = build_synthetic_ntfs_with_png(resident_payload, &png_bytes);
    let img_path = tmp.path().join("synthetic_ntfs.img");
    std::fs::write(&img_path, &disk)?;

    // 1. Inspect source & read hex bytes
    let inspect_evs = dispatch(
        &backend,
        CoreCommand::InspectRecoverySource {
            source_path: img_path.clone(),
            unlocked_session_id: None,
        },
    )
    .await?;
    assert!(matches!(
        inspect_evs.as_slice(),
        [CoreEvent::DriveInspectionReady(insp)] if insp.drive.total_bytes == disk.len() as u64
    ));

    let hex_evs = dispatch(
        &backend,
        CoreCommand::ReadRecoverySourceHex {
            source_path: img_path.clone(),
            offset: 3,
            length: 8,
        },
    )
    .await?;
    match hex_evs.as_slice() {
        [CoreEvent::RecoverySourceHexReady { bytes, .. }] => {
            assert_eq!(bytes, b"NTFS    ");
        }
        other => return Err(format!("unexpected hex events: {other:?}").into()),
    }

    // 2. StartRecoveryScan -> persists session + candidates with synced DB IDs
    let scan_evs = dispatch(
        &backend,
        CoreCommand::StartRecoveryScan {
            source_path: img_path.clone(),
            mode: ScanMode::UnusedOnly,
            categories: Vec::new(),
            resume_session_id: None,
            allow_failing_drive: false,
            unlocked_session_id: None,
            nsrl_skip_known_good: None,
        },
    )
    .await?;

    let mut found_candidates = Vec::new();
    let mut completed_session_id: Option<String> = None;
    let mut completed_summary: Option<RecoveryScanSummary> = None;
    let mut completed_tree: Option<Vec<VirtualTreeNode>> = None;

    for ev in scan_evs {
        match ev {
            CoreEvent::RecoveryCandidateFound { candidate, .. } => {
                found_candidates.push(*candidate);
            }
            CoreEvent::RecoveryScanCompleted {
                session_id,
                summary,
                virtual_tree,
            } => {
                completed_session_id = Some(session_id);
                completed_summary = Some(*summary);
                completed_tree = Some(virtual_tree);
            }
            _ => {}
        }
    }

    let session_id = completed_session_id.ok_or("missing RecoveryScanCompleted")?;
    let summary = completed_summary.ok_or("missing summary")?;
    let tree = completed_tree.ok_or("missing virtual_tree")?;
    assert_eq!(summary.filesystem, "NTFS");
    assert!(!tree.is_empty());
    assert!(summary.candidates.len() >= 2);
    assert_eq!(found_candidates.len(), summary.candidates.len());

    // 3. ListRecoverySessions & LoadRecoverySession
    let list_evs = dispatch(&backend, CoreCommand::ListRecoverySessions { limit: 10 }).await?;
    match list_evs.as_slice() {
        [CoreEvent::RecoverySessionsReady(sessions)] => {
            assert_eq!(sessions.len(), 1);
            assert_eq!(sessions[0].id, session_id);
            assert_eq!(sessions[0].status, "Completed");
            assert_eq!(sessions[0].candidate_count, summary.candidates.len() as u64);
        }
        other => return Err(format!("unexpected session list events: {other:?}").into()),
    }

    let loaded_evs = dispatch(
        &backend,
        CoreCommand::LoadRecoverySession {
            session_id: session_id.clone(),
            category: None,
            recoverability: None,
            search: None,
            limit: 100,
            offset: 0,
        },
    )
    .await?;
    let loaded_candidates = match loaded_evs.as_slice() {
        [
            CoreEvent::RecoverySessionLoaded {
                session,
                candidates,
                virtual_tree,
            },
        ] => {
            assert_eq!(session.id, session_id);
            assert_eq!(candidates.len(), summary.candidates.len());
            assert!(!virtual_tree.is_empty());
            candidates.clone()
        }
        other => return Err(format!("unexpected load events: {other:?}").into()),
    };

    let resident_cand = loaded_candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("secret.txt"))
        .ok_or("missing reloaded resident NTFS candidate")?;
    assert_eq!(
        resident_cand.resident_data.as_deref(),
        Some(resident_payload.as_slice())
    );
    let png_cand = loaded_candidates
        .iter()
        .find(|c| c.extension == "png" || c.kind == "PNG")
        .ok_or("missing reloaded carved PNG candidate")?;

    // 4. PreviewRecoveryCandidate for both resident NTFS text and carved PNG thumbnail
    let prev_text_evs = dispatch(
        &backend,
        CoreCommand::PreviewRecoveryCandidate {
            session_id: session_id.clone(),
            candidate_id: resident_cand.id,
            unlocked_session_id: None,
        },
    )
    .await?;
    match prev_text_evs.as_slice() {
        [CoreEvent::RecoveryPreviewReady { preview, .. }] => {
            assert_eq!(preview.kind, PreviewKind::TextSnippet);
            assert_eq!(
                preview.text.as_deref(),
                Some("Top secret resident NTFS payload")
            );
        }
        other => return Err(format!("unexpected resident preview events: {other:?}").into()),
    }

    let prev_png_evs = dispatch(
        &backend,
        CoreCommand::PreviewRecoveryCandidate {
            session_id: session_id.clone(),
            candidate_id: png_cand.id,
            unlocked_session_id: None,
        },
    )
    .await?;
    match prev_png_evs.as_slice() {
        [CoreEvent::RecoveryPreviewReady { preview, .. }] => {
            assert_eq!(preview.kind, PreviewKind::ImageThumbnailPng);
            assert_eq!(preview.width, Some(32));
            assert_eq!(preview.height, Some(32));
        }
        other => return Err(format!("unexpected PNG preview events: {other:?}").into()),
    }

    // 5. ExportRecoveryCandidates SameDrive rejection
    //    Windows cannot express this with a temp dir: every drive letter here is `C:`, so the
    //    destination is genuinely on the same volume and the guard is right to allow it.
    #[cfg(not(windows))]
    {
        let same_drive_dest = tmp.path().join("same_drive_out");
        let same_err = dispatch(
            &backend,
            CoreCommand::ExportRecoveryCandidates {
                session_id: session_id.clone(),
                candidate_ids: vec![resident_cand.id, png_cand.id],
                dest_dir: same_drive_dest,
                conflict_policy: ConflictPolicy::Rename,
                allow_unknown_destination: true,
                dry_run: false,
                unlocked_session_id: None,
            },
        )
        .await;
        assert!(matches!(
            same_err,
            Err(BroomieError::Recovery(
                RecoveryError::SameDriveDestination { .. }
            ))
        ));
    }

    // 6. ExportRecoveryCandidates on separate filesystem directory (allow_unknown_destination: true)
    #[cfg(unix)]
    if let Some(sep_tmp) = find_separate_fs_tempdir(&img_path) {
        let sep_dest = sep_tmp.path().join("exported");
        let export_evs = dispatch(
            &backend,
            CoreCommand::ExportRecoveryCandidates {
                session_id: session_id.clone(),
                candidate_ids: vec![resident_cand.id, png_cand.id],
                dest_dir: sep_dest.clone(),
                conflict_policy: ConflictPolicy::Rename,
                allow_unknown_destination: true,
                dry_run: false,
                unlocked_session_id: None,
            },
        )
        .await?;
        match export_evs.as_slice() {
            [CoreEvent::RecoveryExportCompleted(exp)] => {
                assert_eq!(exp.succeeded, 2);
                assert_eq!(exp.failed, 0);
                let txt_dest = exp.items[0]
                    .destination
                    .as_ref()
                    .ok_or("missing txt dest")?;
                assert_eq!(std::fs::read(txt_dest)?, resident_payload);
                let png_dest = exp.items[1]
                    .destination
                    .as_ref()
                    .ok_or("missing png dest")?;
                assert_eq!(std::fs::read(png_dest)?, png_bytes);
            }
            other => return Err(format!("unexpected export events: {other:?}").into()),
        }
    }

    // 7. DeleteRecoverySession -> verifies cascade cleanup
    let del_evs = dispatch(
        &backend,
        CoreCommand::DeleteRecoverySession {
            session_id: session_id.clone(),
        },
    )
    .await?;
    assert!(matches!(
        del_evs.as_slice(),
        [CoreEvent::RecoverySessionDeleted { deleted: true, .. }]
    ));

    let load_after_del = dispatch(
        &backend,
        CoreCommand::LoadRecoverySession {
            session_id,
            category: None,
            recoverability: None,
            search: None,
            limit: 10,
            offset: 0,
        },
    )
    .await;
    assert!(matches!(load_after_del, Err(BroomieError::NotFound(_))));
    Ok(())
}

#[tokio::test]
async fn start_recovery_scan_rejects_locked_encryption_and_emits_error() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home);
    let backend =
        RealCoreBackend::with_context(test_profile(), paths, BroomieConfig::default(), None)?;

    let mut luks_img = vec![0u8; 16 * 1024];
    luks_img[0..6].copy_from_slice(b"LUKS\xba\xbe");
    luks_img[6..8].copy_from_slice(&2u16.to_be_bytes());
    let luks_path = tmp.path().join("luks.img");
    std::fs::write(&luks_path, &luks_img)?;

    let (tx, mut rx) = mpsc::channel(16);
    let res = backend
        .execute(
            CoreCommand::StartRecoveryScan {
                source_path: luks_path,
                mode: ScanMode::UnusedOnly,
                categories: Vec::new(),
                resume_session_id: None,
                allow_failing_drive: false,
                unlocked_session_id: None,
                nsrl_skip_known_good: None,
            },
            tx,
            CancellationToken::new(),
        )
        .await;
    assert!(matches!(
        res,
        Err(BroomieError::Recovery(
            RecoveryError::EncryptedVolume { .. }
        ))
    ));

    let mut saw_error_event = false;
    while let Ok(ev) = rx.try_recv() {
        if let CoreEvent::Error(msg) = ev
            && msg.contains("LUKS2")
        {
            saw_error_event = true;
        }
    }
    assert!(saw_error_event, "expected CoreEvent::Error for LUKS volume");
    Ok(())
}

#[tokio::test]
async fn restore_trash_items_and_safety_guard_reject_protected_target_paths() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home.clone());
    let backend = RealCoreBackend::with_context(
        test_profile(),
        paths.clone(),
        BroomieConfig::default(),
        None,
    )?;

    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    #[cfg(unix)]
    let os_protected_target = Path::new("/etc/broomie_restore_test");
    #[cfg(windows)]
    let os_protected_target = Path::new(r"C:\Windows\System32\broomie_restore_test");
    assert!(matches!(
        guard.validate_recovery_target(os_protected_target),
        Err(SafetyError::ProtectedPath { .. })
    ));
    assert!(matches!(
        guard.validate_recovery_target(&home.join(".ssh/id_ed25519")),
        Err(SafetyError::ProtectedPath { .. })
    ));
    assert!(matches!(
        guard.validate_recovery_target(&tmp.path().join("repo/.git/config")),
        Err(SafetyError::ProtectedPath { .. })
    ));
    assert!(matches!(
        guard.validate_recovery_target(&tmp.path().join("app/.env")),
        Err(SafetyError::ProtectedPath { .. })
    ));
    assert!(matches!(
        guard.validate_recovery_target(Path::new("/tmp/../etc/passwd")),
        Err(SafetyError::InvalidPath { .. })
    ));

    #[cfg(unix)]
    {
        let link_to_etc = tmp.path().join("etc_link");
        std::os::unix::fs::symlink("/etc", &link_to_etc)?;
        assert!(matches!(
            guard.validate_recovery_target(&link_to_etc.join("sub")),
            Err(SafetyError::ProtectedPath { .. })
        ));
    }

    // RestoreTrashItems via CoreCommand must reject protected dest_dir with SafetyViolation.
    #[cfg(unix)]
    let os_protected_restore_dir = PathBuf::from("/etc/broomie_protected_restore");
    #[cfg(windows)]
    let os_protected_restore_dir = PathBuf::from(r"C:\Windows\System32\broomie_protected_restore");
    let res = dispatch(
        &backend,
        CoreCommand::RestoreTrashItems {
            item_ids: vec!["nonexistent-id".to_string()],
            dest_dir: Some(os_protected_restore_dir),
            conflict_policy: ConflictPolicy::Rename,
            dry_run: false,
        },
    )
    .await;
    assert!(matches!(
        res,
        Err(BroomieError::SafetyViolation(
            SafetyError::ProtectedPath { .. }
        ))
    ));

    // Also test credential path rejection via RestoreTrashItems.
    let cred_res = dispatch(
        &backend,
        CoreCommand::RestoreTrashItems {
            item_ids: vec!["nonexistent-id".to_string()],
            dest_dir: Some(home.join(".ssh/restored")),
            conflict_policy: ConflictPolicy::Rename,
            dry_run: false,
        },
    )
    .await;
    assert!(matches!(
        cred_res,
        Err(BroomieError::SafetyViolation(
            SafetyError::ProtectedPath { .. }
        ))
    ));

    Ok(())
}

#[tokio::test]
async fn mock_core_backend_handles_all_recovery_commands() -> TestResult {
    let mock = MockCoreBackend::new();

    assert!(matches!(
        dispatch(&mock, CoreCommand::ScanTrashAndAuditUndo)
            .await?
            .as_slice(),
        [
            CoreEvent::TrashUndoReady {
                sessions, items, ..
            },
        ] if !sessions.is_empty() && !items.is_empty()
    ));
    assert!(matches!(
        dispatch(
            &mock,
            CoreCommand::RestoreTrashItems {
                item_ids: vec!["mock-trash-1".to_string()],
                dest_dir: None,
                conflict_policy: ConflictPolicy::Rename,
                dry_run: true,
            }
        )
        .await?
        .as_slice(),
        [CoreEvent::RecoveryExportCompleted(s)] if s.succeeded == 1 && s.dry_run
    ));
    assert!(matches!(
        dispatch(&mock, CoreCommand::ListSnapshots).await?.as_slice(),
        [CoreEvent::SnapshotsReady(snaps)] if !snaps.is_empty()
    ));
    assert!(matches!(
        dispatch(
            &mock,
            CoreCommand::BrowseSnapshotDir {
                snapshot_id: "snapper:42".to_string(),
                rel_path: PathBuf::new(),
            }
        )
        .await?
        .as_slice(),
        [CoreEvent::SnapshotEntriesReady { entries, .. }] if !entries.is_empty()
    ));
    assert!(matches!(
        dispatch(
            &mock,
            CoreCommand::RestoreSnapshotItems {
                snapshot_id: "snapper:42".to_string(),
                rel_paths: vec![PathBuf::from("notes.txt")],
                dest_dir: PathBuf::from("/tmp/restore"),
                conflict_policy: ConflictPolicy::Rename,
                dry_run: false,
            }
        )
        .await?
        .as_slice(),
        [CoreEvent::RecoveryExportCompleted(s)] if s.succeeded == 1
    ));
    assert!(matches!(
        dispatch(&mock, CoreCommand::ListRecoveryDrives)
            .await?
            .as_slice(),
        [CoreEvent::RecoveryDrivesReady(d)] if !d.is_empty()
    ));
    assert!(matches!(
        dispatch(
            &mock,
            CoreCommand::InspectRecoverySource {
                source_path: PathBuf::from("/tmp/mock.img"),
                unlocked_session_id: None,
            }
        )
        .await?
        .as_slice(),
        [CoreEvent::DriveInspectionReady(_)]
    ));
    assert!(matches!(
        dispatch(
            &mock,
            CoreCommand::ReadRecoverySourceHex {
                source_path: PathBuf::from("/tmp/mock.img"),
                offset: 0,
                length: 64,
            }
        )
        .await?
        .as_slice(),
        [CoreEvent::RecoverySourceHexReady { bytes, .. }] if bytes.len() == 64
    ));
    assert!(matches!(
        dispatch(
            &mock,
            CoreCommand::CheckRecoveryDestination {
                source_path: PathBuf::from("/tmp/mock.img"),
                dest_dir: PathBuf::from("/mnt/usb"),
            }
        )
        .await?
        .as_slice(),
        [CoreEvent::RecoveryDestinationChecked {
            check: DestinationCheck::Separate,
            ..
        }]
    ));

    let scan_evs = dispatch(
        &mock,
        CoreCommand::StartRecoveryScan {
            source_path: PathBuf::from("/tmp/mock.img"),
            mode: ScanMode::UnusedOnly,
            categories: Vec::new(),
            resume_session_id: None,
            allow_failing_drive: false,
            unlocked_session_id: None,
            nsrl_skip_known_good: None,
        },
    )
    .await?;
    assert!(
        scan_evs
            .iter()
            .any(|e| matches!(e, CoreEvent::RecoveryScanProgress { .. }))
    );
    assert!(
        scan_evs
            .iter()
            .any(|e| matches!(e, CoreEvent::RecoveryCandidateFound { .. }))
    );
    assert!(
        scan_evs
            .iter()
            .any(|e| matches!(e, CoreEvent::RecoveryScanCompleted { .. }))
    );

    let img_evs = dispatch(
        &mock,
        CoreCommand::CreateDiskImage {
            source_path: PathBuf::from("/dev/sdb1"),
            dest_img_path: PathBuf::from("/mnt/usb/disk.img"),
            resume_map_path: None,
            allow_unknown_destination: false,
        },
    )
    .await?;
    assert!(
        img_evs
            .iter()
            .any(|e| matches!(e, CoreEvent::DiskImageProgress(_)))
    );
    assert!(
        img_evs
            .iter()
            .any(|e| matches!(e, CoreEvent::DiskImageCompleted(_)))
    );

    assert!(matches!(
        dispatch(
            &mock,
            CoreCommand::PreviewRecoveryCandidate {
                session_id: "mock-recovery-session-1".to_string(),
                candidate_id: 1,
                unlocked_session_id: None,
            }
        )
        .await?
        .as_slice(),
        [CoreEvent::RecoveryPreviewReady { .. }]
    ));
    assert!(matches!(
        dispatch(
            &mock,
            CoreCommand::ExportRecoveryCandidates {
                session_id: "mock-recovery-session-1".to_string(),
                candidate_ids: vec![1, 2],
                dest_dir: PathBuf::from("/mnt/usb/export"),
                conflict_policy: ConflictPolicy::Rename,
                allow_unknown_destination: false,
                dry_run: true,
                unlocked_session_id: None,
            }
        )
        .await?
        .as_slice(),
        [CoreEvent::RecoveryExportCompleted(s)] if s.succeeded == 2 && s.dry_run
    ));
    assert!(matches!(
        dispatch(&mock, CoreCommand::ListRecoverySessions { limit: 5 })
            .await?
            .as_slice(),
        [CoreEvent::RecoverySessionsReady(s)] if s.len() == 1
    ));
    assert!(matches!(
        dispatch(
            &mock,
            CoreCommand::LoadRecoverySession {
                session_id: "mock-recovery-session-1".to_string(),
                category: None,
                recoverability: None,
                search: None,
                limit: 10,
                offset: 0,
            }
        )
        .await?
        .as_slice(),
        [CoreEvent::RecoverySessionLoaded { candidates, .. }] if candidates.len() == 2
    ));
    assert!(matches!(
        dispatch(
            &mock,
            CoreCommand::DeleteRecoverySession {
                session_id: "mock-recovery-session-1".to_string(),
            }
        )
        .await?
        .as_slice(),
        [CoreEvent::RecoverySessionDeleted { deleted: true, .. }]
    ));

    Ok(())
}

#[test]
fn daemon_background_job_allowlist_covers_recovery_commands() {
    let allowed = [
        CoreCommand::ScanTrashAndAuditUndo,
        CoreCommand::ListSnapshots,
        CoreCommand::BrowseSnapshotDir {
            snapshot_id: "snap:1".to_string(),
            rel_path: PathBuf::new(),
        },
        CoreCommand::ListRecoveryDrives,
        CoreCommand::InspectRecoverySource {
            source_path: PathBuf::from("/tmp/a.img"),
            unlocked_session_id: None,
        },
        CoreCommand::ReadRecoverySourceHex {
            source_path: PathBuf::from("/tmp/a.img"),
            offset: 0,
            length: 512,
        },
        CoreCommand::CheckRecoveryDestination {
            source_path: PathBuf::from("/tmp/a.img"),
            dest_dir: PathBuf::from("/mnt/usb"),
        },
        CoreCommand::ListRecoverySessions { limit: 10 },
        CoreCommand::LoadRecoverySession {
            session_id: "s1".to_string(),
            category: None,
            recoverability: None,
            search: None,
            limit: 50,
            offset: 0,
        },
        CoreCommand::StartRecoveryScan {
            source_path: PathBuf::from("/tmp/a.img"),
            mode: ScanMode::UnusedOnly,
            categories: Vec::new(),
            resume_session_id: None,
            allow_failing_drive: false,
            unlocked_session_id: None,
            nsrl_skip_known_good: None,
        },
        CoreCommand::PreviewRecoveryCandidate {
            session_id: "s1".to_string(),
            candidate_id: 1,
            unlocked_session_id: None,
        },
    ];
    for cmd in &allowed {
        assert!(
            is_background_job_allowed(cmd),
            "expected background job allowlist to permit {cmd:?}"
        );
    }

    let disallowed = [
        CoreCommand::CreateDiskImage {
            source_path: PathBuf::from("/dev/sdb1"),
            dest_img_path: PathBuf::from("/mnt/usb/a.img"),
            resume_map_path: None,
            allow_unknown_destination: false,
        },
        CoreCommand::RestoreTrashItems {
            item_ids: Vec::new(),
            dest_dir: None,
            conflict_policy: ConflictPolicy::Rename,
            dry_run: true,
        },
        CoreCommand::RestoreSnapshotItems {
            snapshot_id: "snap:1".to_string(),
            rel_paths: Vec::new(),
            dest_dir: PathBuf::from("/tmp/out"),
            conflict_policy: ConflictPolicy::Rename,
            dry_run: true,
        },
        CoreCommand::ExportRecoveryCandidates {
            session_id: "s1".to_string(),
            candidate_ids: Vec::new(),
            dest_dir: PathBuf::from("/tmp/out"),
            conflict_policy: ConflictPolicy::Rename,
            allow_unknown_destination: false,
            dry_run: true,
            unlocked_session_id: None,
        },
        CoreCommand::DeleteRecoverySession {
            session_id: "s1".to_string(),
        },
    ];
    for cmd in &disallowed {
        assert!(
            !is_background_job_allowed(cmd),
            "expected mutating command to be disallowed as background job: {cmd:?}"
        );
    }
}

#[tokio::test]
async fn recovery_scan_cancel_preserves_candidate_count_and_resume_adds_new_without_duplicates()
-> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home);

    let png_bytes = build_test_png_bytes()?;
    let mut disk = build_synthetic_ntfs_with_png(b"Initial resident payload", &png_bytes);
    let img_path = tmp.path().join("resumable.img");
    std::fs::write(&img_path, &disk)?;

    let db = StorageDb::open(&paths.broomie_telemetry_db())?;
    let backend = RealCoreBackend::with_context(
        test_profile(),
        paths.clone(),
        BroomieConfig::default(),
        Some(db),
    )?;

    // 1. Run an initial scan and persist its session + candidates.
    let evs1 = dispatch(
        &backend,
        CoreCommand::StartRecoveryScan {
            source_path: img_path.clone(),
            mode: ScanMode::UnusedOnly,
            categories: Vec::new(),
            resume_session_id: None,
            allow_failing_drive: false,
            unlocked_session_id: None,
            nsrl_skip_known_good: None,
        },
    )
    .await?;
    let (session_id, initial_summary) = evs1
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryScanCompleted {
                session_id,
                summary,
                ..
            } => Some((session_id.clone(), summary.clone())),
            _ => None,
        })
        .ok_or("missing RecoveryScanCompleted on initial scan")?;
    let initial_count = initial_summary.candidates.len() as u64;
    assert!(initial_count >= 2);

    // Simulate a paused session with persisted candidates & offset > 0.
    let db_check = StorageDb::open(&paths.broomie_telemetry_db())?;
    db_check.update_recovery_session_status(
        &session_id,
        "Paused",
        Some(32_768),
        Utc::now().timestamp_millis(),
    )?;
    let paused_rec = db_check
        .get_recovery_session(&session_id)?
        .ok_or("missing paused session")?;
    assert_eq!(paused_rec.status, "Paused");
    assert_eq!(paused_rec.candidate_count, initial_count);
    assert_eq!(paused_rec.last_scanned_offset, 32_768);

    // 2. Append a second carved PNG into unallocated cluster 16 (offset 65536) before resuming.
    let extra_off = 16 * 4096usize;
    disk[extra_off..extra_off + png_bytes.len()].copy_from_slice(&png_bytes);
    std::fs::write(&img_path, &disk)?;

    // 3. Resume the paused session -> existing candidates preserved (no wipe/duplication),
    //    new candidate at cluster 16 added cleanly!
    let evs2 = dispatch(
        &backend,
        CoreCommand::StartRecoveryScan {
            source_path: img_path.clone(),
            mode: ScanMode::UnusedOnly,
            categories: Vec::new(),
            resume_session_id: Some(session_id.clone()),
            allow_failing_drive: false,
            unlocked_session_id: None,
            nsrl_skip_known_good: None,
        },
    )
    .await?;
    let resumed_summary = evs2
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryScanCompleted { summary, .. } => Some(summary.clone()),
            _ => None,
        })
        .ok_or("missing RecoveryScanCompleted on resumed scan")?;
    assert_eq!(resumed_summary.candidates.len() as u64, initial_count + 1);

    let after_resume = db_check
        .get_recovery_session(&session_id)?
        .ok_or("missing resumed session")?;
    assert_eq!(after_resume.status, "Completed");
    assert_eq!(after_resume.candidate_count, initial_count + 1);
    assert!(after_resume.last_scanned_offset >= 32_768);

    // 4. Verify cancelling a scan with a full/small event channel stops promptly and never clobbers candidate_count.
    let (small_tx, _small_rx) = mpsc::channel(1);
    let cancel = CancellationToken::new();
    cancel.cancel();
    let cancel_res = backend
        .execute(
            CoreCommand::StartRecoveryScan {
                source_path: img_path,
                mode: ScanMode::UnusedOnly,
                categories: Vec::new(),
                resume_session_id: Some(session_id.clone()),
                allow_failing_drive: false,
                unlocked_session_id: None,
                nsrl_skip_known_good: None,
            },
            small_tx,
            cancel,
        )
        .await;
    assert!(matches!(cancel_res, Err(BroomieError::Cancelled)));
    let after_cancel = db_check
        .get_recovery_session(&session_id)?
        .ok_or("missing session after cancel")?;
    assert_eq!(after_cancel.candidate_count, initial_count + 1);

    Ok(())
}

#[tokio::test]
async fn inspect_then_scan_and_modified_image_handle_cache_freshness_cleanly() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home);
    let backend =
        RealCoreBackend::with_context(test_profile(), paths, BroomieConfig::default(), None)?;

    let png_bytes = build_test_png_bytes()?;
    let disk = build_synthetic_ntfs_with_png(b"cached inspection payload", &png_bytes);
    let img_path = tmp.path().join("cached_scan.img");
    std::fs::write(&img_path, &disk)?;

    // Inspect first (populates cache), then StartRecoveryScan immediately (reuses inspection).
    let inspect_evs = dispatch(
        &backend,
        CoreCommand::InspectRecoverySource {
            source_path: img_path.clone(),
            unlocked_session_id: None,
        },
    )
    .await?;
    assert!(matches!(
        inspect_evs.as_slice(),
        [CoreEvent::DriveInspectionReady(_)]
    ));

    let scan1_evs = dispatch(
        &backend,
        CoreCommand::StartRecoveryScan {
            source_path: img_path.clone(),
            mode: ScanMode::UnusedOnly,
            categories: Vec::new(),
            resume_session_id: None,
            allow_failing_drive: false,
            unlocked_session_id: None,
            nsrl_skip_known_good: None,
        },
    )
    .await?;
    let summary1 = scan1_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryScanCompleted {
                summary,
                virtual_tree,
                ..
            } => {
                assert!(!virtual_tree.is_empty());
                Some(summary)
            }
            _ => None,
        })
        .ok_or("missing RecoveryScanCompleted")?;
    assert_eq!(summary1.filesystem, "NTFS");

    // Replace the file at the exact same path with a larger LUKS header -> size/mtime changes,
    // so scan must detect LUKS instead of reusing stale unencrypted inspection cache!
    let mut luks_img = vec![0u8; disk.len() + 4096];
    luks_img[0..6].copy_from_slice(b"LUKS\xba\xbe");
    luks_img[6..8].copy_from_slice(&2u16.to_be_bytes());
    std::fs::write(&img_path, &luks_img)?;

    let res = dispatch(
        &backend,
        CoreCommand::StartRecoveryScan {
            source_path: img_path,
            mode: ScanMode::UnusedOnly,
            categories: Vec::new(),
            resume_session_id: None,
            allow_failing_drive: false,
            unlocked_session_id: None,
            nsrl_skip_known_good: None,
        },
    )
    .await;
    assert!(matches!(
        res,
        Err(BroomieError::Recovery(
            RecoveryError::EncryptedVolume { .. }
        ))
    ));

    Ok(())
}

#[test]
fn drive_inspection_permission_notice_roundtrips_with_serde_backward_compatibility()
-> Result<(), Box<dyn std::error::Error>> {
    use broomie_recovery::{
        DriveEntry, DriveInspection, DrivePermissionNotice, EncryptionStatus, PartitionScheme,
    };

    let notice = DrivePermissionNotice {
        path: PathBuf::from("/dev/disk0"),
        hint: "Raw disk nodes on macOS (/dev/disk* and /dev/rdisk*) require root elevation (sudo), and System Integrity Protection (SIP) restricts direct raw access to the active boot disk.".to_string(),
        requires_elevation: true,
        access_denied_reason: Some("permission denied opening raw block device /dev/disk0".to_string()),
    };
    let inspection = DriveInspection {
        drive: DriveEntry {
            id: "disk0".to_string(),
            name: "disk0".to_string(),
            device_path: PathBuf::from("/dev/disk0"),
            mount_points: Vec::new(),
            total_bytes: 0,
            sector_size: 512,
            filesystem: None,
            removable: false,
            is_ssd: None,
            is_system_volume: false,
            encryption: EncryptionStatus::Unknown,
            scheme: PartitionScheme::Unknown,
        },
        partitions: Vec::new(),
        header_hex: None,
        warnings: Vec::new(),
        free_bytes_estimate: None,
        permission_notice: Some(notice.clone()),
    };
    let ev = CoreEvent::DriveInspectionReady(Box::new(inspection.clone()));
    let json = serde_json::to_string(&ev)?;
    let decoded: CoreEvent = serde_json::from_str(&json)?;
    match decoded {
        CoreEvent::DriveInspectionReady(insp) => {
            assert_eq!(*insp, inspection);
            assert!(insp.requires_elevation());
            assert_eq!(insp.permission_notice.as_ref(), Some(&notice));
        }
        other => return Err(format!("unexpected event: {other:?}").into()),
    }
    Ok(())
}

#[tokio::test]
async fn real_core_backend_empty_trash_isolated_dry_run_live_audit_and_read_only() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home);
    assert!(!paths.is_real_home());

    let trash_dir = paths
        .trash_dirs
        .first()
        .cloned()
        .ok_or("expected synthetic trash_dirs entry")?;
    let files_dir = trash_dir.join("files");
    let info_dir = trash_dir.join("info");
    std::fs::create_dir_all(&files_dir)?;
    std::fs::create_dir_all(&info_dir)?;
    std::fs::write(files_dir.join("secret.bin"), vec![0x42u8; 1024])?;
    std::fs::write(
        info_dir.join("secret.bin.trashinfo"),
        "[Trash Info]\nPath=/tmp/secret.bin\n",
    )?;

    if let Some(parent) = paths.broomie_telemetry_db().parent() {
        std::fs::create_dir_all(parent)?;
    }
    let db = StorageDb::open(&paths.broomie_telemetry_db())?;

    // 1. Read-only backend must reject live EmptyTrash while allowing dry-run.
    let ro_backend = RealCoreBackend::with_context(
        test_profile(),
        paths.clone(),
        BroomieConfig::default(),
        None,
    )?
    .with_read_only(true);
    let ro_err = dispatch(&ro_backend, CoreCommand::EmptyTrash { dry_run: false }).await;
    assert!(ro_err.is_err());
    assert!(files_dir.join("secret.bin").exists());

    let ro_dry = dispatch(&ro_backend, CoreCommand::EmptyTrash { dry_run: true }).await?;
    assert!(matches!(
        ro_dry.as_slice(),
        [CoreEvent::TrashEmptied(EmptyTrashSummary {
            dry_run: true,
            items_removed: 1,
            bytes_freed: 1024,
            failed_count: 0,
            ..
        })]
    ));
    assert!(files_dir.join("secret.bin").exists());

    // 2. Mutable backend dry-run keeps payload and writes no Emptied audit log.
    let backend = RealCoreBackend::with_context(
        test_profile(),
        paths.clone(),
        BroomieConfig::default(),
        Some(db),
    )?;
    let dry = dispatch(&backend, CoreCommand::EmptyTrash { dry_run: true }).await?;
    assert!(matches!(
        dry.as_slice(),
        [CoreEvent::TrashEmptied(EmptyTrashSummary {
            dry_run: true,
            items_removed: 1,
            bytes_freed: 1024,
            failed_count: 0,
            ..
        })]
    ));
    assert!(files_dir.join("secret.bin").exists());
    let ops_log = paths.state_dir.join("operations.log");
    assert!(
        !ops_log.exists(),
        "dry-run EmptyTrash must not write operations.log"
    );

    // 3. Live EmptyTrash clears isolated trash contents, preserves root dirs, and logs AuditRecord + operations.log.
    let live = dispatch(&backend, CoreCommand::EmptyTrash { dry_run: false }).await?;
    assert!(matches!(
        live.as_slice(),
        [CoreEvent::TrashEmptied(EmptyTrashSummary {
            dry_run: false,
            items_removed: 1,
            bytes_freed: 1024,
            failed_count: 0,
            ..
        })]
    ));
    assert!(trash_dir.is_dir());
    assert!(files_dir.is_dir());
    assert!(info_dir.is_dir());
    assert!(!files_dir.join("secret.bin").exists());
    assert!(!info_dir.join("secret.bin.trashinfo").exists());

    let verify_db = StorageDb::open(&paths.broomie_telemetry_db())?;
    let audits = verify_db.list_audit_logs(10)?;
    assert!(audits.iter().any(|rec| {
        rec.cleaner_id == "recovery.empty_trash"
            && rec.deletion_mode == "Permanent"
            && rec.outcome == "Emptied"
            && rec.size_bytes == 1024
    }));
    let ops_content = std::fs::read_to_string(&ops_log)?;
    assert!(ops_content.contains("cleaner=recovery.empty_trash"));
    assert!(ops_content.contains("mode=Permanent"));
    assert!(ops_content.contains("outcome=Emptied"));
    assert!(ops_content.contains("size=1024"));

    Ok(())
}

#[tokio::test]
async fn mock_core_backend_empty_trash_clears_trash_state_and_enforces_read_only() -> TestResult {
    let ro_mock = MockCoreBackend::new().with_read_only(true);
    assert!(
        dispatch(&ro_mock, CoreCommand::EmptyTrash { dry_run: false })
            .await
            .is_err()
    );
    assert!(matches!(
        dispatch(&ro_mock, CoreCommand::EmptyTrash { dry_run: true })
            .await?
            .as_slice(),
        [CoreEvent::TrashEmptied(EmptyTrashSummary {
            dry_run: true,
            items_removed: 1,
            bytes_freed: 48_120,
            failed_count: 0,
            ..
        })]
    ));

    let mock = MockCoreBackend::new();
    // Dry-run does not clear mock trash.
    assert!(matches!(
        dispatch(&mock, CoreCommand::EmptyTrash { dry_run: true })
            .await?
            .as_slice(),
        [CoreEvent::TrashEmptied(EmptyTrashSummary {
            dry_run: true,
            items_removed: 1,
            bytes_freed: 48_120,
            ..
        })]
    ));
    assert!(matches!(
        dispatch(&mock, CoreCommand::ScanTrashAndAuditUndo)
            .await?
            .as_slice(),
        [CoreEvent::TrashUndoReady { sessions, items, .. }] if !sessions.is_empty() && !items.is_empty()
    ));

    // Live EmptyTrash removes mock trash item, logs AuditRecord, and empties subsequent ScanTrashAndAuditUndo.
    assert!(matches!(
        dispatch(&mock, CoreCommand::EmptyTrash { dry_run: false })
            .await?
            .as_slice(),
        [CoreEvent::TrashEmptied(EmptyTrashSummary {
            dry_run: false,
            items_removed: 1,
            bytes_freed: 48_120,
            failed_count: 0,
            ..
        })]
    ));
    assert!(matches!(
        dispatch(&mock, CoreCommand::EmptyTrash { dry_run: false })
            .await?
            .as_slice(),
        [CoreEvent::TrashEmptied(EmptyTrashSummary {
            dry_run: false,
            items_removed: 0,
            bytes_freed: 0,
            ..
        })]
    ));
    assert!(matches!(
        dispatch(&mock, CoreCommand::ScanTrashAndAuditUndo)
            .await?
            .as_slice(),
        [CoreEvent::TrashUndoReady { sessions, items, .. }] if sessions.is_empty() && items.is_empty()
    ));
    assert!(matches!(
        dispatch(&mock, CoreCommand::ListAuditLogs { limit: 10 })
            .await?
            .as_slice(),
        [CoreEvent::AuditLogsReady(logs)] if logs.iter().any(|r| {
            r.cleaner_id == "recovery.empty_trash"
                && r.outcome == "Emptied"
                && r.size_bytes == 48_120
        })
    ));

    Ok(())
}

#[tokio::test]
async fn inspect_img_populates_partitions_and_fs_and_scan_lost_partition_persists_preview_export()
-> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home);
    let storage = StorageDb::open(&paths.broomie_telemetry_db())?;
    let backend = RealCoreBackend::with_context(
        test_profile(),
        paths,
        BroomieConfig::default(),
        Some(storage),
    )?;

    // Build an MBR-partitioned .img file with a FAT32 partition starting at LBA 2048 (1 MiB)
    // containing a deleted 8.3 file whose payload can be previewed and exported.
    let part_start = 1_048_576usize; // 2048 * 512
    let part_len = 2 * 1024 * 1024usize;
    let mut disk = vec![0u8; part_start + part_len];

    // MBR partition entry 1: type 0x0C (FAT32 LBA), start LBA 2048, sector count = part_len / 512
    let mbr_ent = &mut disk[446..462];
    mbr_ent[0] = 0x80;
    mbr_ent[4] = 0x0C;
    mbr_ent[8..12].copy_from_slice(&2048u32.to_le_bytes());
    mbr_ent[12..16].copy_from_slice(&((part_len / 512) as u32).to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;

    // FAT32 volume inside partition slice
    let p = &mut disk[part_start..part_start + part_len];
    p[11..13].copy_from_slice(&512u16.to_le_bytes()); // bytes_per_sector = 512
    p[13] = 1; // sectors_per_cluster = 1
    p[14..16].copy_from_slice(&32u16.to_le_bytes()); // reserved_sectors = 32
    p[16] = 2; // num_fats = 2
    let total_sectors = (part_len / 512) as u32;
    p[32..36].copy_from_slice(&total_sectors.to_le_bytes());
    p[36..40].copy_from_slice(&32u32.to_le_bytes()); // fat_size_32 = 32
    p[44..48].copy_from_slice(&2u32.to_le_bytes()); // root_cluster = 2
    p[82..90].copy_from_slice(b"FAT32   ");
    p[510] = 0x55;
    p[511] = 0xAA;

    let fat_off = 32 * 512usize;
    p[fat_off..fat_off + 12].copy_from_slice(&[
        0xF8, 0xFF, 0xFF, 0x0F, 0xFF, 0xFF, 0xFF, 0x0F, 0xFF, 0xFF, 0xFF, 0x0F,
    ]);
    let data_off = (32 + 2 * 32) * 512usize;
    let root_off = data_off;
    let payload = b"Lost partition persisted text preview payload";
    let file_off = root_off + 512; // cluster 3
    p[file_off..file_off + payload.len()].copy_from_slice(payload);
    let mut ent = [0u8; 32];
    ent[0..11].copy_from_slice(b"\xE5OST    TXT");
    ent[11] = 0x20;
    ent[26..28].copy_from_slice(&3u16.to_le_bytes());
    ent[28..32].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    p[root_off..root_off + 32].copy_from_slice(&ent);

    let img_path = tmp.path().join("mbr_fat32.img");
    std::fs::write(&img_path, &disk)?;

    // 1. InspectRecoverySource on regular .img populates partitions & drive.filesystem
    let inspect_evs = dispatch(
        &backend,
        CoreCommand::InspectRecoverySource {
            source_path: img_path.clone(),
            unlocked_session_id: None,
        },
    )
    .await?;
    let insp = match inspect_evs.as_slice() {
        [CoreEvent::DriveInspectionReady(insp)] => insp,
        other => return Err(format!("unexpected inspect events: {other:?}").into()),
    };
    assert_eq!(insp.drive.scheme, PartitionScheme::Mbr);
    assert_eq!(insp.partitions.len(), 1);
    assert_eq!(insp.partitions[0].start_offset, part_start as u64);
    assert_eq!(insp.partitions[0].filesystem_hint.as_deref(), Some("FAT32"));
    assert_eq!(insp.drive.filesystem.as_deref(), Some("FAT32"));

    // 2. ScanLostPartition persists session + candidates so Preview & Export work
    let scan_evs = dispatch(
        &backend,
        CoreCommand::ScanLostPartition {
            source_path: img_path.clone(),
            partition_offset: part_start as u64,
            partition_length: part_len as u64,
            config: Box::new(broomie_core::recovery::RecoveryScanConfig {
                source_path: img_path.clone(),
                source_kind: RecoverySourceKind::Image,
                mode: ScanMode::UnusedOnly,
                categories: broomie_core::recovery::ScanCategories::all(),
                max_candidates: None,
                max_file_size: None,
                include_resident_data: true,
            }),
            unlocked_session_id: None,
        },
    )
    .await?;

    let (session_id, summary) = scan_evs
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryScanCompleted {
                session_id,
                summary,
                ..
            } => Some((session_id, summary)),
            _ => None,
        })
        .ok_or("missing RecoveryScanCompleted")?;
    assert_eq!(summary.filesystem, "FAT32");
    let lost_txt = summary
        .candidates
        .iter()
        .find(|c| {
            c.original_name
                .as_deref()
                .is_some_and(|n| n.ends_with("OST.TXT"))
        })
        .ok_or("missing lost FAT32 candidate")?;

    // Verify PreviewRecoveryCandidate works against the persisted ScanLostPartition session!
    let prev_evs = dispatch(
        &backend,
        CoreCommand::PreviewRecoveryCandidate {
            session_id: session_id.clone(),
            candidate_id: lost_txt.id,
            unlocked_session_id: None,
        },
    )
    .await?;
    match prev_evs.as_slice() {
        [CoreEvent::RecoveryPreviewReady { preview, .. }] => {
            assert_eq!(preview.kind, PreviewKind::TextSnippet);
            assert_eq!(
                preview.text.as_deref(),
                Some("Lost partition persisted text preview payload")
            );
        }
        other => return Err(format!("unexpected preview events: {other:?}").into()),
    }

    // Verify ListRecoverySessions includes the ScanLostPartition session
    let list_evs = dispatch(&backend, CoreCommand::ListRecoverySessions { limit: 10 }).await?;
    match list_evs.as_slice() {
        [CoreEvent::RecoverySessionsReady(sessions)] => {
            assert!(
                sessions
                    .iter()
                    .any(|s| s.id == session_id && s.status == "Completed")
            );
        }
        other => return Err(format!("unexpected list events: {other:?}").into()),
    }

    Ok(())
}
