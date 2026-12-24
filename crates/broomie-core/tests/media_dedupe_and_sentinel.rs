#![allow(clippy::expect_used)]

use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use broomie_core::analyzer::{CachedMediaHash, MediaHashCache, MediaKind};
use broomie_core::monitor::{SentinelCandidate, SentinelTriggerKind};
use broomie_core::platform::{LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths};
use broomie_core::storage::StorageDb;
use broomie_core::{
    BroomieConfig, CoreBackend, CoreCommand, CoreEvent, MockCoreBackend, RealCoreBackend,
    StorageMediaHashCache, handle_sentinel_candidate,
};
use image::{DynamicImage, ImageFormat, Rgb, RgbImage};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn linux_x86_64_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "test-host".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    }
}

async fn dispatch(backend: &dyn CoreBackend, cmd: CoreCommand) -> Vec<CoreEvent> {
    let (tx, mut rx) = mpsc::channel(32);
    let cancel = CancellationToken::new();
    backend
        .execute(cmd, tx, cancel)
        .await
        .expect("backend command should succeed");
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    events
}

fn make_gradient_image(width: u32, height: u32) -> DynamicImage {
    let mut img = RgbImage::new(width, height);
    for y in 0..height {
        for x in 0..width {
            let r = ((x * 255) / width.max(1)) as u8;
            let g = ((y * 255) / height.max(1)) as u8;
            let b = (((x + y) * 127) / (width + height).max(1)) as u8;
            img.put_pixel(x, y, Rgb([r, g, b]));
        }
    }
    DynamicImage::ImageRgb8(img)
}

fn encode_image(img: &DynamicImage, fmt: ImageFormat) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    img.write_to(&mut buf, fmt).expect("encode test image");
    buf.into_inner()
}

fn write_bytes(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent dirs");
    }
    std::fs::write(path, data).expect("write test bytes");
}

#[tokio::test]
async fn real_backend_find_media_duplicates_populates_and_hits_sqlite_cache() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let media_dir = tmp.path().join("media");

    let hi_res = make_gradient_image(128, 128);
    let lo_res = make_gradient_image(64, 64);
    let png_path = media_dir.join("master.png");
    let jpg_path = media_dir.join("copy.jpg");
    write_bytes(&png_path, &encode_image(&hi_res, ImageFormat::Png));
    write_bytes(&jpg_path, &encode_image(&lo_res, ImageFormat::Jpeg));

    let backend = RealCoreBackend::with_context(
        linux_x86_64_profile(),
        paths.clone(),
        BroomieConfig::default(),
        None,
    )
    .expect("real backend");

    // First run scans images, finds the perceptual duplicate pair, and writes to SQLite cache.
    let evs1 = dispatch(
        &backend,
        CoreCommand::FindMediaDuplicates {
            root: media_dir.clone(),
            max_hamming_distance: 6,
            include_video: false,
        },
    )
    .await;

    let report1 = match evs1.as_slice() {
        [CoreEvent::MediaDuplicatesReady(report)] => report.clone(),
        other => panic!("unexpected events on first run: {other:?}"),
    };
    assert_eq!(report1.scanned_images, 2);
    assert_eq!(report1.cache_hits, 0);
    assert_eq!(report1.groups.len(), 1);
    let group = &report1.groups[0];
    assert_eq!(group.kind, MediaKind::Image);
    assert_eq!(group.items.len(), 2);
    assert_eq!(group.items[0].path, png_path);
    assert!(group.items[0].is_recommended_keep);
    assert!(!group.items[1].is_recommended_keep);
    assert_eq!(group.wasted_bytes, group.items[1].size_bytes);
    assert!(paths.broomie_telemetry_db().exists());

    // Second run must hit SQLite cache.
    let evs2 = dispatch(
        &backend,
        CoreCommand::FindMediaDuplicates {
            root: media_dir,
            max_hamming_distance: 6,
            include_video: false,
        },
    )
    .await;
    let report2 = match evs2.as_slice() {
        [CoreEvent::MediaDuplicatesReady(report)] => report.clone(),
        other => panic!("unexpected events on second run: {other:?}"),
    };
    assert_eq!(report2.scanned_images, 2);
    assert_eq!(report2.cache_hits, 2);
    assert_eq!(report2.groups, report1.groups);
}

#[test]
fn storage_media_hash_cache_respects_read_only_flag() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("telemetry.db");
    let db = Arc::new(StorageDb::open(&db_path).expect("open db"));

    let ro_cache = StorageMediaHashCache::new(Some(Arc::clone(&db)), true);
    assert!(ro_cache.is_read_only());

    let sample = CachedMediaHash {
        path: PathBuf::from("/tmp/sample.mp4"),
        mtime_secs: 1_700_000_000,
        size_bytes: 1024,
        kind: MediaKind::Video,
        dhash: Some(0xDEAD_BEEF),
        audio_key: None,
        width: Some(1920),
        height: Some(1080),
        bitrate: None,
        duration_ms: Some(5000),
        is_lossless: true,
        exif_taken_at: chrono::DateTime::from_timestamp_millis(1_700_000_123_000),
        exif_checked: true,
    };

    // Read-only cache must strictly ignore put_batch.
    ro_cache.put_batch(std::slice::from_ref(&sample));
    assert!(
        ro_cache
            .get(&sample.path, sample.mtime_secs, sample.size_bytes)
            .is_none()
    );

    // Read-write cache writes and reads back.
    let rw_cache = StorageMediaHashCache::new(Some(db), false);
    rw_cache.put_batch(std::slice::from_ref(&sample));
    let loaded = rw_cache
        .get(&sample.path, sample.mtime_secs, sample.size_bytes)
        .expect("cached record should exist");
    assert_eq!(loaded, sample);
    assert!(loaded.is_lossless);
    assert!(loaded.exif_checked);
    assert_eq!(loaded.exif_taken_at, sample.exif_taken_at);

    let lossy = CachedMediaHash {
        path: PathBuf::from("/tmp/lossy.m4a"),
        mtime_secs: 1_700_000_001,
        size_bytes: 512,
        kind: MediaKind::Audio,
        dhash: None,
        audio_key: Some("artist|title".to_string()),
        width: None,
        height: None,
        bitrate: Some(256),
        duration_ms: Some(3000),
        is_lossless: false,
        exif_taken_at: None,
        exif_checked: true,
    };
    rw_cache.put_batch(std::slice::from_ref(&lossy));
    let loaded_lossy = rw_cache
        .get(&lossy.path, lossy.mtime_secs, lossy.size_bytes)
        .expect("lossy cached record should exist");
    assert_eq!(loaded_lossy, lossy);
    assert!(!loaded_lossy.is_lossless);
}

#[tokio::test]
async fn read_only_mode_creates_zero_files_for_media_and_sentinel_commands() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("empty_home");
    std::fs::create_dir_all(&home).expect("create empty home");
    let scan_root = tmp.path().join("photos");
    let img = make_gradient_image(48, 48);
    write_bytes(
        &scan_root.join("a.png"),
        &encode_image(&img, ImageFormat::Png),
    );
    write_bytes(
        &scan_root.join("b.jpg"),
        &encode_image(&img, ImageFormat::Jpeg),
    );

    let paths = StandardPaths::for_home(home.clone());
    let ro_backend = RealCoreBackend::with_context(
        linux_x86_64_profile(),
        paths.clone(),
        BroomieConfig::default(),
        None,
    )
    .expect("ro backend")
    .with_read_only(true);

    let media_evs = dispatch(
        &ro_backend,
        CoreCommand::FindMediaDuplicates {
            root: scan_root,
            max_hamming_distance: 6,
            include_video: false,
        },
    )
    .await;
    match media_evs.as_slice() {
        [CoreEvent::MediaDuplicatesReady(report)] => {
            assert_eq!(report.scanned_images, 2);
            assert_eq!(report.cache_hits, 0);
            assert_eq!(report.groups.len(), 1);
        }
        other => panic!("unexpected media events: {other:?}"),
    }

    let sentinel_evs = dispatch(&ro_backend, CoreCommand::ListSentinelEvents { limit: 25 }).await;
    match sentinel_evs.as_slice() {
        [CoreEvent::SentinelEventsReady(events)] => assert!(events.is_empty()),
        other => panic!("unexpected sentinel events: {other:?}"),
    }

    // Empty home must contain ZERO files or directories created by Broomie.
    let entries: Vec<_> = std::fs::read_dir(&home)
        .expect("read home")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect dir entries");
    assert!(
        entries.is_empty(),
        "read-only mode created unexpected entries in home: {entries:?}"
    );
    assert!(!paths.broomie_telemetry_db().exists());

    // Mutating sentinel service commands must fail in read-only mode.
    let (tx, _rx) = mpsc::channel(8);
    let cancel = CancellationToken::new();
    assert!(
        ro_backend
            .execute(
                CoreCommand::InstallSentinelService,
                tx.clone(),
                cancel.clone()
            )
            .await
            .is_err()
    );
    assert!(
        ro_backend
            .execute(CoreCommand::UninstallSentinelService, tx, cancel)
            .await
            .is_err()
    );

    // SentinelStatus works in read-only mode.
    let status_evs = dispatch(&ro_backend, CoreCommand::SentinelStatus).await;
    assert!(matches!(
        status_evs.as_slice(),
        [CoreEvent::SentinelStatusReady(_)]
    ));
}

#[tokio::test]
async fn real_backend_scan_broken_files_detects_broken_and_bad_extension() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path().join("files");
    let paths = StandardPaths::for_home(tmp.path().join("home"));

    let img = make_gradient_image(32, 32);
    let valid_png = encode_image(&img, ImageFormat::Png);

    // Valid PNG
    write_bytes(&root.join("ok.png"), &valid_png);
    // Bad extension: PNG bytes saved as .jpg
    let bad_ext = root.join("misnamed.jpg");
    write_bytes(&bad_ext, &valid_png);
    // Structurally broken PNG (truncated)
    let broken_png = root.join("broken.png");
    write_bytes(&broken_png, &valid_png[..valid_png.len() - 12]);
    // Structurally broken PDF (missing %%EOF)
    let broken_pdf = root.join("broken.pdf");
    write_bytes(&broken_pdf, b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n");

    let backend = RealCoreBackend::with_context(
        linux_x86_64_profile(),
        paths,
        BroomieConfig::default(),
        None,
    )
    .expect("real backend")
    .with_read_only(true);

    let evs = dispatch(
        &backend,
        CoreCommand::ScanBrokenFiles {
            root: root.clone(),
            check_bad_extensions: true,
        },
    )
    .await;

    let report = match evs.as_slice() {
        [CoreEvent::BrokenFilesReady(r)] => r.clone(),
        other => panic!("unexpected broken files events: {other:?}"),
    };
    assert_eq!(report.scanned_files, 4);
    assert_eq!(report.bad_extensions.len(), 1);
    assert_eq!(report.bad_extensions[0].path, bad_ext);
    assert_eq!(report.bad_extensions[0].current_extension, "jpg");
    assert_eq!(report.bad_extensions[0].detected_extension, "png");

    let broken_paths: Vec<&PathBuf> = report.broken_files.iter().map(|b| &b.path).collect();
    assert_eq!(report.broken_files.len(), 2);
    assert!(broken_paths.contains(&&broken_png));
    assert!(broken_paths.contains(&&broken_pdf));

    // Disabling bad-extension checking still reports structural corruption.
    let evs_no_ext = dispatch(
        &backend,
        CoreCommand::ScanBrokenFiles {
            root,
            check_bad_extensions: false,
        },
    )
    .await;
    match evs_no_ext.as_slice() {
        [CoreEvent::BrokenFilesReady(r)] => {
            assert!(r.bad_extensions.is_empty());
            assert_eq!(r.broken_files.len(), 2);
        }
        other => panic!("unexpected events: {other:?}"),
    }
}

#[tokio::test]
async fn handle_sentinel_candidate_records_remnants_and_list_sentinel_events_returns_it() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let paths = StandardPaths::for_home(home.clone());

    // Create leftover config and cache remnants for "DemoNotes" after its .desktop was removed.
    let cfg_remnant = home.join(".config/DemoNotes/settings.json");
    let cache_remnant = home.join(".cache/DemoNotes/thumb.bin");
    write_bytes(&cfg_remnant, b"{\"theme\":\"dark\"}");
    write_bytes(&cache_remnant, &[7u8; 256]);

    let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open telemetry db");
    let candidate = SentinelCandidate {
        app_name: "DemoNotes".to_string(),
        trigger_path: home.join(".local/share/applications/DemoNotes.desktop"),
        trigger_kind: SentinelTriggerKind::DesktopEntryRemoved,
    };

    let record = handle_sentinel_candidate(&paths, Some(&db), &candidate, false)
        .expect("handle_sentinel_candidate should succeed");

    assert!(record.id.is_some());
    assert_eq!(record.app_name, "DemoNotes");
    assert_eq!(record.event_kind, "desktop_entry_removed");
    assert_eq!(record.remnant_count, 2);
    assert!(record.remnant_bytes >= 256);
    assert!(!record.acknowledged);

    let parsed_detail: serde_json::Value =
        serde_json::from_str(&record.detail_json).expect("valid detail_json");
    let remnants_arr = parsed_detail["remnants"]
        .as_array()
        .expect("remnants array in detail_json");
    assert_eq!(remnants_arr.len(), 2);

    // Strictly read-only against user files: remnants must remain untouched on disk!
    assert!(cfg_remnant.exists());
    assert!(cache_remnant.exists());

    // ListSentinelEvents via RealCoreBackend returns the persisted record.
    let backend = RealCoreBackend::with_context(
        linux_x86_64_profile(),
        paths,
        BroomieConfig::default(),
        Some(db),
    )
    .expect("real backend");

    let evs = dispatch(&backend, CoreCommand::ListSentinelEvents { limit: 10 }).await;
    match evs.as_slice() {
        [CoreEvent::SentinelEventsReady(events)] => {
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].id, record.id);
            assert_eq!(events[0].app_name, "DemoNotes");
            assert_eq!(events[0].remnant_count, 2);
            assert_eq!(events[0].remnant_bytes, record.remnant_bytes);
        }
        other => panic!("unexpected sentinel events: {other:?}"),
    }
}

#[tokio::test]
async fn mock_backend_emits_media_broken_files_and_sentinel_events() {
    let mock = MockCoreBackend::new();
    let root = PathBuf::from("/home/mock-user/Pictures");

    let media_evs = dispatch(
        &mock,
        CoreCommand::FindMediaDuplicates {
            root: root.clone(),
            max_hamming_distance: 4,
            include_video: true,
        },
    )
    .await;
    match media_evs.as_slice() {
        [CoreEvent::MediaDuplicatesReady(report)] => {
            assert_eq!(report.groups.len(), 1);
            assert_eq!(report.groups[0].kind, MediaKind::Image);
            assert!(report.groups[0].items.len() >= 2);
            assert!(report.groups[0].items[0].is_recommended_keep);
            assert!(!report.groups[0].items[1].is_recommended_keep);
        }
        other => panic!("unexpected mock media events: {other:?}"),
    }

    let broken_evs = dispatch(
        &mock,
        CoreCommand::ScanBrokenFiles {
            root: root.clone(),
            check_bad_extensions: true,
        },
    )
    .await;
    match broken_evs.as_slice() {
        [CoreEvent::BrokenFilesReady(report)] => {
            assert_eq!(report.broken_files.len(), 1);
            assert_eq!(report.bad_extensions.len(), 1);
        }
        other => panic!("unexpected mock broken events: {other:?}"),
    }

    let hygiene_evs = dispatch(&mock, CoreCommand::ScanHygiene { root }).await;
    match hygiene_evs.as_slice() {
        [CoreEvent::HygieneReady(report)] => {
            assert_eq!(report.empty_dirs.len(), 1);
            assert_eq!(report.broken_symlinks.len(), 1);
        }
        other => panic!("unexpected mock hygiene events: {other:?}"),
    }

    let sentinel_evs = dispatch(&mock, CoreCommand::ListSentinelEvents { limit: 10 }).await;
    match sentinel_evs.as_slice() {
        [CoreEvent::SentinelEventsReady(events)] => {
            assert_eq!(events.len(), 1);
        }
        other => panic!("unexpected mock sentinel events: {other:?}"),
    }

    let status_evs = dispatch(&mock, CoreCommand::SentinelStatus).await;
    match status_evs.as_slice() {
        [CoreEvent::SentinelStatusReady(status)] => {
            assert!(!status.service_installed);
        }
        other => panic!("unexpected mock sentinel status: {other:?}"),
    }

    let install_evs = dispatch(&mock, CoreCommand::InstallSentinelService).await;
    match install_evs.as_slice() {
        [CoreEvent::SentinelStatusReady(status)] => {
            assert!(status.service_installed);
        }
        other => panic!("unexpected mock install sentinel status: {other:?}"),
    }

    let uninstall_evs = dispatch(&mock, CoreCommand::UninstallSentinelService).await;
    match uninstall_evs.as_slice() {
        [CoreEvent::SentinelStatusReady(status)] => {
            assert!(!status.service_installed);
        }
        other => panic!("unexpected mock uninstall sentinel status: {other:?}"),
    }
}
