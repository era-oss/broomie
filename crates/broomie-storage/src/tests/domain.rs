use chrono::{Duration, Utc};
use rusqlite::Connection;
use tempfile::TempDir;

use super::fixtures::{
    make_candidate, make_disk_snapshot, make_privacy_rollback, make_session, make_smart_sample,
    utc_ms,
};
use crate::connection::WAL_AUTOCHECKPOINT_PAGES;
use crate::retention::prune_retention_all_conn;
use crate::{
    AuditRecord, DirSnapshot, DiskSnapshotEncoding, DiskSnapshotRecord, MediaHashRecord,
    PrivacyRollbackRecord, ProcessWriteSample, ProcessWriteSummary, RecoveryCandidateFilter,
    SentinelEventRecord, StorageDb, StorageError,
};

#[test]
fn open_file_db_and_migrations_are_idempotent() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("nested").join("telemetry.db");

    let db1 = StorageDb::open(&db_path).expect("open first time");
    db1.record_audit(&AuditRecord {
        id: None,
        session_id: "s1".to_string(),
        timestamp: Utc::now(),
        cleaner_id: "system.temp".to_string(),
        path: "/tmp/foo".to_string(),
        size_bytes: 4096,
        deletion_mode: "Trash".to_string(),
        risk_level: "Safe".to_string(),
        outcome: "Trashed".to_string(),
        error_msg: None,
    })
    .expect("insert audit");
    drop(db1);

    let db2 = StorageDb::open(&db_path).expect("reopen existing db");
    let logs = db2.list_audit_logs(10).expect("list logs");
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].cleaner_id, "system.temp");
    assert_eq!(logs[0].size_bytes, 4096);
}

#[test]
fn audit_log_ordering_and_limit() {
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let base = Utc::now();

    for i in 0..5_i64 {
        db.record_audit(&AuditRecord {
            id: None,
            session_id: format!("sess-{i}"),
            timestamp: base + Duration::seconds(i),
            cleaner_id: format!("cleaner.{i}"),
            path: format!("/tmp/item-{i}"),
            size_bytes: (i as u64 + 1) * 100,
            deletion_mode: "DryRun".to_string(),
            risk_level: "Safe".to_string(),
            outcome: "DryRun".to_string(),
            error_msg: if i == 2 {
                Some("warn".to_string())
            } else {
                None
            },
        })
        .expect("record audit");
    }

    let top3 = db.list_audit_logs(3).expect("list top 3");
    assert_eq!(top3.len(), 3);
    assert_eq!(top3[0].session_id, "sess-4");
    assert_eq!(top3[1].session_id, "sess-3");
    assert_eq!(top3[2].session_id, "sess-2");
    assert_eq!(top3[2].error_msg.as_deref(), Some("warn"));
}

#[test]
fn dir_snapshots_and_cross_session_growth() {
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let now = Utc::now();
    let t_old = now - Duration::hours(48);
    let t_mid = now - Duration::hours(6);
    let t_new = now;

    db.record_dir_snapshots(
        "s0",
        t_old,
        &[DirSnapshot {
            dir_path: "/home/u/.cache".to_string(),
            category: "Cache".to_string(),
            size_bytes: 1000,
            file_count: 10,
        }],
    )
    .expect("snap 0");

    db.record_dir_snapshots(
        "s1",
        t_mid,
        &[
            DirSnapshot {
                dir_path: "/home/u/.cache".to_string(),
                category: "Cache".to_string(),
                size_bytes: 2500,
                file_count: 20,
            },
            DirSnapshot {
                dir_path: "/tmp".to_string(),
                category: "Temp".to_string(),
                size_bytes: 500,
                file_count: 5,
            },
        ],
    )
    .expect("snap 1");

    db.record_dir_snapshots(
        "s2",
        t_new,
        &[
            DirSnapshot {
                dir_path: "/home/u/.cache".to_string(),
                category: "Cache".to_string(),
                size_bytes: 5000,
                file_count: 40,
            },
            DirSnapshot {
                dir_path: "/tmp".to_string(),
                category: "Temp".to_string(),
                size_bytes: 400,
                file_count: 4,
            },
        ],
    )
    .expect("snap 2");

    // Window starting 24h ago uses t_old (<= since) as baseline for .cache, t_mid for /tmp.
    let growth = db
        .query_dir_growth(now - Duration::hours(24))
        .expect("query growth");
    assert_eq!(growth.len(), 2);
    assert_eq!(growth[0].dir_path, "/home/u/.cache");
    assert_eq!(growth[0].baseline_bytes, 1000);
    assert_eq!(growth[0].current_bytes, 5000);
    assert_eq!(growth[0].delta_bytes, 4000);

    assert_eq!(growth[1].dir_path, "/tmp");
    assert_eq!(growth[1].baseline_bytes, 500);
    assert_eq!(growth[1].current_bytes, 400);
    assert_eq!(growth[1].delta_bytes, -100);
}

#[test]
fn process_write_samples_and_top_writers() {
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let now = Utc::now();

    let samples = vec![
        ProcessWriteSample {
            captured_at: now - Duration::hours(48),
            pid: 10,
            process_name: "cargo".to_string(),
            app_group: "rust".to_string(),
            bytes_written_delta: 9_999_999,
            rate_bytes_per_sec: 5000.0,
        },
        ProcessWriteSample {
            captured_at: now - Duration::minutes(30),
            pid: 20,
            process_name: "cargo".to_string(),
            app_group: "rust".to_string(),
            bytes_written_delta: 2000,
            rate_bytes_per_sec: 100.0,
        },
        ProcessWriteSample {
            captured_at: now - Duration::minutes(10),
            pid: 20,
            process_name: "cargo".to_string(),
            app_group: "rust".to_string(),
            bytes_written_delta: 3000,
            rate_bytes_per_sec: 450.0,
        },
        ProcessWriteSample {
            captured_at: now - Duration::minutes(5),
            pid: 30,
            process_name: "chrome".to_string(),
            app_group: "browser".to_string(),
            bytes_written_delta: 1500,
            rate_bytes_per_sec: 300.0,
        },
    ];
    db.record_process_write_samples(&samples)
        .expect("record samples");

    let top = db
        .query_top_writers_since(now - Duration::hours(24), 5)
        .expect("query top writers");
    assert_eq!(top.len(), 2);
    assert_eq!(top[0].app_group, "rust");
    assert_eq!(top[0].total_written_bytes, 5000);
    assert!((top[0].peak_rate_bytes_per_sec - 450.0).abs() < f64::EPSILON);
    assert_eq!(top[0].sample_count, 2);

    assert_eq!(top[1].app_group, "browser");
    assert_eq!(top[1].total_written_bytes, 1500);

    let json = serde_json::to_string(&top).expect("serialize ProcessWriteSummary");
    let decoded: Vec<ProcessWriteSummary> =
        serde_json::from_str(&json).expect("deserialize ProcessWriteSummary");
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[0].total_written_bytes, 5000);
}

#[test]
fn open_read_only_returns_none_when_missing_and_blocks_writes() {
    let tmp = TempDir::new().expect("tempdir");
    let missing = tmp.path().join("does-not-exist.db");
    assert!(
        StorageDb::open_read_only(&missing)
            .expect("missing db should not error")
            .is_none()
    );
    assert!(!missing.exists());

    let db_path = tmp.path().join("telemetry.db");
    let rw = StorageDb::open(&db_path).expect("open rw");
    rw.record_audit(&AuditRecord {
        id: None,
        session_id: "s1".to_string(),
        timestamp: Utc::now(),
        cleaner_id: "c1".to_string(),
        path: "/tmp/x".to_string(),
        size_bytes: 123,
        deletion_mode: "DryRun".to_string(),
        risk_level: "Safe".to_string(),
        outcome: "DryRun".to_string(),
        error_msg: None,
    })
    .expect("insert");
    drop(rw);

    let ro = StorageDb::open_read_only(&db_path)
        .expect("open ro")
        .expect("db exists");
    let logs = ro.list_audit_logs(10).expect("read logs");
    assert_eq!(logs.len(), 1);
    assert!(
        ro.record_audit(&AuditRecord {
            id: None,
            session_id: "s2".to_string(),
            timestamp: Utc::now(),
            cleaner_id: "c2".to_string(),
            path: "/tmp/y".to_string(),
            size_bytes: 1,
            deletion_mode: "DryRun".to_string(),
            risk_level: "Safe".to_string(),
            outcome: "DryRun".to_string(),
            error_msg: None,
        })
        .is_err(),
        "read-only handle must reject writes"
    );
}

#[test]
fn concurrent_open_and_retention_pruning_work() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("concurrent.db");
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let p = db_path.clone();
            std::thread::spawn(move || StorageDb::open(&p))
        })
        .collect();
    for t in threads {
        t.join().expect("thread join").expect("concurrent open");
    }

    let db = StorageDb::open(&db_path).expect("reopen");
    let now = Utc::now();
    db.record_dir_snapshots(
        "old",
        now - Duration::days(45),
        &[DirSnapshot {
            dir_path: "/tmp/old".to_string(),
            category: "Temp".to_string(),
            size_bytes: 100,
            file_count: 1,
        }],
    )
    .expect("insert old snap");
    db.record_dir_snapshots(
        "new",
        now,
        &[DirSnapshot {
            dir_path: "/tmp/new".to_string(),
            category: "Temp".to_string(),
            size_bytes: 200,
            file_count: 2,
        }],
    )
    .expect("insert new snap");

    let (del_dirs, _) = db
        .prune_telemetry_before(now - Duration::days(30))
        .expect("prune");
    assert_eq!(del_dirs, 1);

    let growth = db
        .query_dir_growth(now - Duration::days(60))
        .expect("growth");
    assert_eq!(growth.len(), 1);
    assert_eq!(growth[0].dir_path, "/tmp/new");
}

#[test]
fn media_hashes_upsert_lookup_dhash_batch_and_prune() {
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let t0 = utc_ms(Utc::now() - Duration::hours(2));
    let t1 = utc_ms(Utc::now());

    // Full 64-bit u64::MAX dhash preserves high bit across signed SQLite INTEGER roundtrip.
    let img = MediaHashRecord {
        path: "/photos/a.png".to_string(),
        mtime_secs: 1_700_000_000,
        size_bytes: 123_456,
        kind: "image".to_string(),
        dhash: Some(u64::MAX),
        audio_key: None,
        width: Some(1920),
        height: Some(1080),
        bitrate: None,
        duration_ms: None,
        updated_at: t0,
        is_lossless: true,
        exif_taken_at_ms: Some(1_699_999_000_000),
        exif_checked: true,
    };
    db.upsert_media_hash(&img).expect("upsert image");

    // Cache hit on exact path + mtime + size.
    let hit = db
        .get_media_hash("/photos/a.png", 1_700_000_000, 123_456)
        .expect("lookup hit")
        .expect("record present");
    assert_eq!(hit, img);
    assert_eq!(hit.dhash, Some(u64::MAX));

    // Cache misses on mtime or size mismatch.
    assert!(
        db.get_media_hash("/photos/a.png", 1_700_000_001, 123_456)
            .expect("lookup mtime miss")
            .is_none()
    );
    assert!(
        db.get_media_hash("/photos/a.png", 1_700_000_000, 123_457)
            .expect("lookup size miss")
            .is_none()
    );

    // Upserting the same path overwrites metadata and preserves high-bit dhash.
    let updated_img = MediaHashRecord {
        mtime_secs: 1_700_000_010,
        size_bytes: 200_000,
        dhash: Some(0x8000_0000_0000_0001),
        updated_at: t1,
        ..img
    };
    db.upsert_media_hash(&updated_img).expect("upsert update");
    let updated_hit = db
        .get_media_hash("/photos/a.png", 1_700_000_010, 200_000)
        .expect("lookup updated")
        .expect("updated record present");
    assert_eq!(updated_hit, updated_img);

    // Empty batch is a no-op; non-empty batch writes multiple records in one transaction.
    db.upsert_media_hashes_batch(&[]).expect("empty batch");
    let batch = vec![
        MediaHashRecord {
            path: "/music/old.flac".to_string(),
            mtime_secs: 100,
            size_bytes: 5_000_000,
            kind: "audio".to_string(),
            dhash: None,
            audio_key: Some("artist|title".to_string()),
            width: None,
            height: None,
            bitrate: Some(950),
            duration_ms: Some(245_123),
            updated_at: t0,
            is_lossless: true,
            exif_taken_at_ms: None,
            exif_checked: false,
        },
        MediaHashRecord {
            path: "/music/new.mp3".to_string(),
            mtime_secs: 200,
            size_bytes: 3_000_000,
            kind: "audio".to_string(),
            dhash: None,
            audio_key: Some("artist|track2".to_string()),
            width: None,
            height: None,
            bitrate: Some(320),
            duration_ms: Some(180_000),
            updated_at: t1,
            is_lossless: false,
            exif_taken_at_ms: None,
            exif_checked: true,
        },
    ];
    db.upsert_media_hashes_batch(&batch).expect("batch upsert");

    let audio_hit = db
        .get_media_hash("/music/old.flac", 100, 5_000_000)
        .expect("lookup audio")
        .expect("audio record present");
    assert_eq!(audio_hit, batch[0]);

    // Prune entries older than t1 - 1 hour removes old.flac (at t0) and leaves a.png + new.mp3 (at t1).
    let pruned = db
        .prune_media_hashes_older_than(t1 - Duration::hours(1))
        .expect("prune old hashes");
    assert_eq!(pruned, 1);
    assert!(
        db.get_media_hash("/music/old.flac", 100, 5_000_000)
            .expect("pruned check")
            .is_none()
    );
    assert!(
        db.get_media_hash("/music/new.mp3", 200, 3_000_000)
            .expect("kept check")
            .is_some()
    );
}

#[test]
fn sentinel_events_insert_order_limit_and_acknowledge() {
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let base = utc_ms(Utc::now());

    let mut ids = Vec::new();
    for i in 0..4_i64 {
        let id = db
            .record_sentinel_event(&SentinelEventRecord {
                id: None,
                captured_at: base + Duration::seconds(i),
                app_name: format!("app-{i}"),
                trigger_path: format!("/opt/app-{i}"),
                event_kind: "uninstall_remnants".to_string(),
                remnant_count: (i as u64) + 1,
                remnant_bytes: ((i as u64) + 1) * 1024,
                detail_json: format!(r#"{{"idx":{i}}}"#),
                acknowledged: false,
            })
            .expect("insert sentinel event");
        ids.push(id);
    }

    let top2 = db.list_sentinel_events(2).expect("list top 2");
    assert_eq!(top2.len(), 2);
    assert_eq!(top2[0].id, Some(ids[3]));
    assert_eq!(top2[0].app_name, "app-3");
    assert!(!top2[0].acknowledged);
    assert_eq!(top2[1].id, Some(ids[2]));
    assert_eq!(top2[1].app_name, "app-2");

    assert!(
        db.acknowledge_sentinel_event(ids[2])
            .expect("ack existing event")
    );
    assert!(
        !db.acknowledge_sentinel_event(999_999)
            .expect("ack missing event")
    );

    let all = db.list_sentinel_events(10).expect("list all");
    assert_eq!(all.len(), 4);
    let acked = all
        .iter()
        .find(|e| e.id == Some(ids[2]))
        .expect("acknowledged event present");
    assert!(acked.acknowledged);
    assert!(!all[0].acknowledged);
}

#[test]
fn recovery_sessions_upsert_list_and_delete_cascade() {
    let db = StorageDb::open_in_memory().unwrap_or_else(|e| panic!("in-memory db: {e}"));
    let t0 = utc_ms(Utc::now() - Duration::minutes(10));
    let t1 = utc_ms(Utc::now() - Duration::minutes(5));
    let t2 = utc_ms(Utc::now());

    let mut s1 = make_session("sess-1", "Running", t0, t0);
    let s2 = make_session("sess-2", "Paused", t1, t2);
    db.upsert_recovery_session(&s1)
        .unwrap_or_else(|e| panic!("upsert s1: {e}"));
    db.upsert_recovery_session(&s2)
        .unwrap_or_else(|e| panic!("upsert s2: {e}"));

    // Foreign key enforcement rejects candidates for unknown sessions.
    let mut orphan = make_candidate("missing-sess", 3, 1024, 512, "png", "Images", "High");
    orphan.original_name = Some("orphan.png".to_string());
    assert!(
        db.insert_recovery_candidates("missing-sess", &[orphan])
            .is_err()
    );

    let mut c1 = make_candidate("sess-1", 3, 4096, 1024, "jpg", "Images", "High");
    c1.original_name = Some("photo.jpg".to_string());
    c1.virtual_path = Some("/Users/a/photo.jpg".to_string());
    let mut c2 = make_candidate("sess-2", 4, 8192, 2048, "pdf", "Documents", "Partial");
    c2.original_name = Some("report.pdf".to_string());
    c2.virtual_path = Some("/Users/a/report.pdf".to_string());
    db.insert_recovery_candidates("sess-1", &[c1])
        .unwrap_or_else(|e| panic!("insert s1 candidate: {e}"));
    db.insert_recovery_candidates("sess-2", &[c2])
        .unwrap_or_else(|e| panic!("insert s2 candidate: {e}"));

    // Upserting s1 in-place must preserve its child candidates (no CASCADE delete).
    s1.status = "Paused".to_string();
    s1.scanned_bytes = 500_000_000;
    s1.candidate_count = 1;
    s1.updated_at = t1;
    db.upsert_recovery_session(&s1)
        .unwrap_or_else(|e| panic!("update s1: {e}"));

    let loaded_s1 = db
        .get_recovery_session("sess-1")
        .unwrap_or_else(|e| panic!("get s1: {e}"))
        .unwrap_or_else(|| panic!("s1 should exist"));
    assert_eq!(loaded_s1, s1);
    assert_eq!(
        db.list_recovery_candidates("sess-1", &RecoveryCandidateFilter::default(), 10, 0)
            .unwrap_or_else(|e| panic!("list s1 candidates: {e}"))
            .len(),
        1
    );

    let listed_top1 = db
        .list_recovery_sessions(1)
        .unwrap_or_else(|e| panic!("list top 1: {e}"));
    assert_eq!(listed_top1.len(), 1);
    assert_eq!(listed_top1[0].id, "sess-2");

    let listed_all = db
        .list_recovery_sessions(10)
        .unwrap_or_else(|e| panic!("list all: {e}"));
    assert_eq!(listed_all.len(), 2);
    assert_eq!(listed_all[0].id, "sess-2");
    assert_eq!(listed_all[1].id, "sess-1");

    // Deleting s1 cascades to s1 candidates, leaves s2 + s2 candidates intact.
    assert!(
        db.delete_recovery_session("sess-1")
            .unwrap_or_else(|e| panic!("delete s1: {e}"))
    );
    assert!(
        !db.delete_recovery_session("sess-1")
            .unwrap_or_else(|e| panic!("delete s1 again: {e}"))
    );
    assert!(
        db.get_recovery_session("sess-1")
            .unwrap_or_else(|e| panic!("get deleted s1: {e}"))
            .is_none()
    );
    assert!(
        db.list_recovery_candidates("sess-1", &RecoveryCandidateFilter::default(), 10, 0)
            .unwrap_or_else(|e| panic!("list deleted s1 candidates: {e}"))
            .is_empty()
    );
    assert_eq!(
        db.list_recovery_candidates("sess-2", &RecoveryCandidateFilter::default(), 10, 0)
            .unwrap_or_else(|e| panic!("list s2 candidates: {e}"))
            .len(),
        1
    );
}

#[test]
fn recovery_candidates_batch_insert_filter_pagination_and_by_ids() {
    let db = StorageDb::open_in_memory().unwrap_or_else(|e| panic!("in-memory db: {e}"));
    let t0 = utc_ms(Utc::now() - Duration::hours(1));

    db.upsert_recovery_session(&make_session("s-main", "Running", t0, t0))
        .unwrap_or_else(|e| panic!("upsert s-main: {e}"));
    db.upsert_recovery_session(&make_session("s-other", "Running", t0, t0))
        .unwrap_or_else(|e| panic!("upsert s-other: {e}"));

    // Empty batch is a no-op.
    let empty_ids = db
        .insert_recovery_candidates("s-main", &[])
        .unwrap_or_else(|e| panic!("empty insert: {e}"));
    assert!(empty_ids.is_empty());

    let mut b0 = make_candidate("s-main", 3, 1000, 500, "jpg", "Images", "High");
    b0.original_name = Some("Vacation_100%.JPG".to_string());
    b0.virtual_path = Some("/Pictures/Vacation_100%.JPG".to_string());
    let mut b1 = make_candidate("s-main", 4, 2000, 4096, "pdf", "Documents", "Partial");
    b1.original_name = Some("tax_2025.pdf".to_string());
    b1.virtual_path = Some("/Docs/tax_2025.pdf".to_string());
    let mut b2 = make_candidate("s-main", 4, 3000, 8192, "zip", "Archives", "TrimSuspected");
    b2.original_name = Some("backup.zip".to_string());
    b2.virtual_path = Some("/Backups/backup.zip".to_string());
    let mut b3 = make_candidate("s-main", 2, 4000, 128_000, "jpg", "Images", "Unverified");
    b3.virtual_path = Some("/Recovered/carved_001.jpg".to_string());
    let batch = vec![b0, b1, b2, b3];
    let ids = db
        .insert_recovery_candidates("s-main", &batch)
        .unwrap_or_else(|e| panic!("batch insert: {e}"));
    assert_eq!(ids.len(), 4);

    let mut other_cand = make_candidate("s-other", 3, 9000, 256, "txt", "Documents", "High");
    other_cand.original_name = Some("other.txt".to_string());
    let other_ids = db
        .insert_recovery_candidates("s-other", &[other_cand])
        .unwrap_or_else(|e| panic!("insert s-other: {e}"));
    assert_eq!(other_ids.len(), 1);

    let updated_session = db
        .get_recovery_session("s-main")
        .unwrap_or_else(|e| panic!("get s-main: {e}"))
        .unwrap_or_else(|| panic!("s-main present"));
    assert_eq!(updated_session.candidate_count, 4);
    assert!(updated_session.updated_at >= t0);

    // Pagination
    let page1 = db
        .list_recovery_candidates("s-main", &RecoveryCandidateFilter::default(), 2, 0)
        .unwrap_or_else(|e| panic!("page 1: {e}"));
    let page2 = db
        .list_recovery_candidates("s-main", &RecoveryCandidateFilter::default(), 2, 2)
        .unwrap_or_else(|e| panic!("page 2: {e}"));
    assert_eq!(page1.len(), 2);
    assert_eq!(page2.len(), 2);
    assert_eq!(page1[0].id, Some(ids[0]));
    assert_eq!(page1[1].id, Some(ids[1]));
    assert_eq!(page2[0].id, Some(ids[2]));
    assert_eq!(page2[1].id, Some(ids[3]));

    // Filters: category + min_size_bytes
    let large_images = db
        .list_recovery_candidates(
            "s-main",
            &RecoveryCandidateFilter {
                category: Some("Images".to_string()),
                min_size_bytes: Some(10_000),
                ..Default::default()
            },
            10,
            0,
        )
        .unwrap_or_else(|e| panic!("filter large images: {e}"));
    assert_eq!(large_images.len(), 1);
    assert_eq!(large_images[0].id, Some(ids[3]));

    // Filter: LIKE escaping for literal `%` and `_`
    let escaped_search = db
        .list_recovery_candidates(
            "s-main",
            &RecoveryCandidateFilter {
                search: Some("100%".to_string()),
                ..Default::default()
            },
            10,
            0,
        )
        .unwrap_or_else(|e| panic!("filter search 100%: {e}"));
    assert_eq!(escaped_search.len(), 1);
    assert_eq!(escaped_search[0].id, Some(ids[0]));

    // Filter: tier + recoverability
    let tier4_partial = db
        .list_recovery_candidates(
            "s-main",
            &RecoveryCandidateFilter {
                tier: Some(4),
                recoverability: Some("Partial".to_string()),
                ..Default::default()
            },
            10,
            0,
        )
        .unwrap_or_else(|e| panic!("filter tier4 partial: {e}"));
    assert_eq!(tier4_partial.len(), 1);
    assert_eq!(tier4_partial[0].id, Some(ids[1]));

    // get_recovery_candidates_by_ids enforces session_id scope & handles empty input.
    assert!(
        db.get_recovery_candidates_by_ids("s-main", &[])
            .unwrap_or_else(|e| panic!("empty by ids: {e}"))
            .is_empty()
    );
    let fetched = db
        .get_recovery_candidates_by_ids("s-main", &[ids[2], ids[0], other_ids[0]])
        .unwrap_or_else(|e| panic!("by ids: {e}"));
    assert_eq!(fetched.len(), 2);
    assert_eq!(fetched[0].id, Some(ids[0]));
    assert_eq!(fetched[1].id, Some(ids[2]));
}

#[test]
fn recovery_retention_pruning_keeps_running_and_paused_sessions() {
    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let db_path = tmp.path().join("recovery_retention.db");
    let now = utc_ms(Utc::now());
    let old = now - Duration::days(45);
    let recent = now - Duration::days(2);

    {
        let db = StorageDb::open(&db_path).unwrap_or_else(|e| panic!("open db: {e}"));
        let sessions = [
            ("old-completed", "Completed", old),
            ("old-cancelled", "Cancelled", old),
            ("old-failed", "Failed", old),
            ("old-paused", "Paused", old),
            ("old-running", "Running", old),
            ("recent-completed", "Completed", recent),
        ];
        for (id, status, ts) in sessions {
            db.upsert_recovery_session(&make_session(id, status, ts, ts))
                .unwrap_or_else(|e| panic!("upsert {id}: {e}"));
            let mut c = make_candidate(id, 3, 1024, 512, "png", "Images", "High");
            c.original_name = Some("file.png".to_string());
            db.insert_recovery_candidates(id, &[c])
                .unwrap_or_else(|e| panic!("insert candidate {id}: {e}"));
            // Re-stamp updated_at back to `ts` because insert_recovery_candidates bumps updated_at_ms.
            let mut s = make_session(id, status, ts, ts);
            s.candidate_count = 1;
            db.upsert_recovery_session(&s)
                .unwrap_or_else(|e| panic!("restamp {id}: {e}"));
        }
    }

    // Reopening does NOT synchronously block on retention pruning; background prune_retention_all
    // handles expired finished sessions while keeping active Running/Paused sessions.
    let reopened = StorageDb::open(&db_path).unwrap_or_else(|e| panic!("reopen db: {e}"));
    assert!(
        reopened
            .get_recovery_session("old-completed")
            .unwrap_or_else(|e| panic!("check unpruned on open: {e}"))
            .is_some(),
        "StorageDb::open must not synchronously prune retention"
    );
    let pruned_count = reopened
        .prune_retention_all(now - Duration::days(30))
        .unwrap_or_else(|e| panic!("prune_retention_all: {e}"));
    assert_eq!(pruned_count, 3);
    for deleted_id in ["old-completed", "old-cancelled", "old-failed"] {
        assert!(
            reopened
                .get_recovery_session(deleted_id)
                .unwrap_or_else(|e| panic!("check {deleted_id}: {e}"))
                .is_none(),
            "{deleted_id} must be pruned"
        );
        assert!(
            reopened
                .list_recovery_candidates(deleted_id, &RecoveryCandidateFilter::default(), 10, 0,)
                .unwrap_or_else(|e| panic!("check candidates {deleted_id}: {e}"))
                .is_empty(),
            "candidates of {deleted_id} must be pruned"
        );
    }

    for kept_id in ["old-paused", "old-running", "recent-completed"] {
        assert!(
            reopened
                .get_recovery_session(kept_id)
                .unwrap_or_else(|e| panic!("check {kept_id}: {e}"))
                .is_some(),
            "{kept_id} must be preserved"
        );
        assert_eq!(
            reopened
                .list_recovery_candidates(kept_id, &RecoveryCandidateFilter::default(), 10, 0,)
                .unwrap_or_else(|e| panic!("check candidates {kept_id}: {e}"))
                .len(),
            1,
            "candidates of {kept_id} must be preserved"
        );
    }

    // Explicit prune_telemetry_before with a tighter cutoff prunes recent-completed too,
    // while still keeping old-paused and old-running.
    let _ = reopened
        .prune_telemetry_before(now - Duration::days(1))
        .unwrap_or_else(|e| panic!("prune_telemetry_before: {e}"));
    assert!(
        reopened
            .get_recovery_session("recent-completed")
            .unwrap_or_else(|e| panic!("check recent-completed: {e}"))
            .is_none()
    );
    assert!(
        reopened
            .get_recovery_session("old-paused")
            .unwrap_or_else(|e| panic!("check old-paused: {e}"))
            .is_some()
    );
    assert!(
        reopened
            .get_recovery_session("old-running")
            .unwrap_or_else(|e| panic!("check old-running: {e}"))
            .is_some()
    );
}

#[test]
fn audits_batch_wal_checkpoint_and_prune_retention_all() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("batch_prune.db");
    let db = StorageDb::open(&db_path).expect("open db");
    let now = utc_ms(Utc::now());
    let old = now - Duration::days(60);

    let entries = vec![
        AuditRecord {
            id: None,
            session_id: "batch-1".to_string(),
            timestamp: now,
            cleaner_id: "c.1".to_string(),
            path: "/tmp/1".to_string(),
            size_bytes: 100,
            deletion_mode: "DryRun".to_string(),
            risk_level: "Safe".to_string(),
            outcome: "DryRun".to_string(),
            error_msg: None,
        },
        AuditRecord {
            id: None,
            session_id: "batch-1".to_string(),
            timestamp: now,
            cleaner_id: "c.2".to_string(),
            path: "/tmp/2".to_string(),
            size_bytes: 200,
            deletion_mode: "Trash".to_string(),
            risk_level: "Moderate".to_string(),
            outcome: "Trashed".to_string(),
            error_msg: None,
        },
    ];
    let ids = db.record_audits_batch(&entries).expect("batch audit");
    assert_eq!(ids.len(), 2);
    assert_eq!(db.list_audit_logs(10).expect("list").len(), 2);

    db.record_dir_snapshots(
        "old-snap",
        old,
        &[DirSnapshot {
            dir_path: "/tmp/a".to_string(),
            category: "Temp".to_string(),
            size_bytes: 10,
            file_count: 1,
        }],
    )
    .expect("old snap");
    db.upsert_media_hash(&MediaHashRecord {
        path: "/tmp/old.png".to_string(),
        mtime_secs: 1,
        size_bytes: 10,
        kind: "image".to_string(),
        dhash: Some(1),
        audio_key: None,
        width: Some(10),
        height: Some(10),
        bitrate: None,
        duration_ms: None,
        updated_at: old,
        is_lossless: true,
        exif_taken_at_ms: None,
        exif_checked: false,
    })
    .expect("old media");

    let total_pruned = db
        .prune_retention_all(now - Duration::days(30))
        .expect("prune all");
    assert_eq!(total_pruned, 2);
    db.wal_checkpoint_passive().expect("wal checkpoint passive");
}

#[test]
fn disk_snapshots_crud_filtering_ordering_and_pruning() {
    let db = StorageDb::open_in_memory().expect("in-memory db");

    let s1 = make_disk_snapshot("snap-1", "/Users/alice", Some("baseline"), 1_000, 10_000);
    let s2 = make_disk_snapshot("snap-2", "/Users/alice", None, 3_000, 14_000);
    let s3 = make_disk_snapshot("snap-3", "/var/log", Some("logs"), 2_000, 2_500);

    db.insert_disk_snapshot(&s1).expect("insert s1");
    db.insert_disk_snapshot(&s2).expect("insert s2");
    db.insert_disk_snapshot(&s3).expect("insert s3");

    // Upsert updates existing snapshot by ID.
    let mut s1_updated = s1.clone();
    s1_updated.label = Some("updated-baseline".to_string());
    s1_updated.total_bytes = 11_000;
    db.insert_disk_snapshot(&s1_updated).expect("upsert s1");

    let loaded = db
        .load_disk_snapshot("snap-1")
        .expect("load s1")
        .expect("s1 present");
    assert_eq!(loaded, s1_updated);
    assert!(
        db.load_disk_snapshot("no-such-id")
            .expect("missing")
            .is_none()
    );

    // List all newest first with limit.
    let all = db.list_disk_snapshots(None, 10).expect("list all");
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].id, "snap-2");
    assert_eq!(all[1].id, "snap-3");
    assert_eq!(all[2].id, "snap-1");
    assert_eq!(all[2].label.as_deref(), Some("updated-baseline"));
    assert_eq!(all[2].total_bytes, 11_000);

    let top1 = db.list_disk_snapshots(None, 1).expect("list top 1");
    assert_eq!(top1.len(), 1);
    assert_eq!(top1[0].id, "snap-2");
    assert!(db.list_disk_snapshots(None, 0).expect("limit 0").is_empty());

    // Filter by root_path.
    let alice_snaps = db
        .list_disk_snapshots(Some("/Users/alice"), 10)
        .expect("list alice");
    assert_eq!(alice_snaps.len(), 2);
    assert_eq!(alice_snaps[0].id, "snap-2");
    assert_eq!(alice_snaps[1].id, "snap-1");

    // Delete one snapshot.
    assert!(db.delete_disk_snapshot("snap-3").expect("delete s3"));
    assert!(!db.delete_disk_snapshot("snap-3").expect("delete s3 again"));
    assert!(db.load_disk_snapshot("snap-3").expect("load s3").is_none());

    // Prune strictly older than cutoff_ms (2_000 removes snap-1 at 1_000, keeps snap-2 at 3_000).
    let pruned = db
        .prune_disk_snapshots_older_than(2_000)
        .expect("prune old snapshots");
    assert_eq!(pruned, 1);
    let remaining = db.list_disk_snapshots(None, 10).expect("remaining");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, "snap-2");
}

#[test]
fn smart_samples_crud_latest_per_device_and_pruning() {
    let db = StorageDb::open_in_memory().expect("in-memory db");

    let mut nvme_old = make_smart_sample("/dev/nvme0n1", "nvme", 1_000, "healthy");
    nvme_old.wear_percent = Some(5);
    let mut nvme_new = make_smart_sample("/dev/nvme0n1", "nvme", 5_000, "warning");
    nvme_new.temperature_c = Some(68);
    nvme_new.reasons_json = r#"["Temperature >= 65C"]"#.to_string();

    // Two SATA samples with identical sampled_at_ms: tie-break by id DESC picks second insert.
    let mut sda_1 = make_smart_sample("/dev/sda", "sata", 3_000, "warning");
    sda_1.reallocated_sectors = Some(2);
    let mut sda_2 = make_smart_sample("/dev/sda", "sata", 3_000, "failing");
    sda_2.reallocated_sectors = Some(12);
    sda_2.pending_sectors = Some(3);
    sda_2.reasons_json = r#"["Reallocated >= 10","Pending > 0"]"#.to_string();

    let id_nvme_old = db.insert_smart_sample(&nvme_old).expect("insert nvme old");
    let id_nvme_new = db.insert_smart_sample(&nvme_new).expect("insert nvme new");
    let id_sda_1 = db.insert_smart_sample(&sda_1).expect("insert sda 1");
    let id_sda_2 = db.insert_smart_sample(&sda_2).expect("insert sda 2");

    let nvme_hist = db
        .list_smart_samples("/dev/nvme0n1", 10)
        .expect("list nvme");
    assert_eq!(nvme_hist.len(), 2);
    assert_eq!(nvme_hist[0].id, Some(id_nvme_new));
    assert_eq!(nvme_hist[0].grade, "warning");
    assert_eq!(nvme_hist[0].temperature_c, Some(68));
    assert_eq!(nvme_hist[1].id, Some(id_nvme_old));

    let sda_top1 = db.list_smart_samples("/dev/sda", 1).expect("list sda top1");
    assert_eq!(sda_top1.len(), 1);
    assert_eq!(sda_top1[0].id, Some(id_sda_2));
    assert_eq!(sda_top1[0].grade, "failing");
    assert_eq!(sda_top1[0].reallocated_sectors, Some(12));
    assert_eq!(sda_top1[0].pending_sectors, Some(3));
    assert_ne!(id_sda_1, id_sda_2);

    // Latest per device returns exactly 2 rows ordered by device_id ASC.
    let latest = db.latest_smart_samples().expect("latest smart samples");
    assert_eq!(latest.len(), 2);
    assert_eq!(latest[0].device_id, "/dev/nvme0n1");
    assert_eq!(latest[0].id, Some(id_nvme_new));
    assert_eq!(latest[1].device_id, "/dev/sda");
    assert_eq!(latest[1].id, Some(id_sda_2));

    // Prune strictly older than 3_000 removes nvme_old (1_000) and keeps the rest.
    let pruned = db
        .prune_smart_samples_older_than(3_000)
        .expect("prune old smart");
    assert_eq!(pruned, 1);
    assert_eq!(
        db.list_smart_samples("/dev/nvme0n1", 10)
            .expect("nvme after prune")
            .len(),
        1
    );
    assert_eq!(
        db.list_smart_samples("/dev/sda", 10)
            .expect("sda after prune")
            .len(),
        2
    );
}

#[test]
fn prune_retention_all_preserves_90d_snapshots_and_180d_smart_samples() {
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let now = utc_ms(Utc::now());

    let snap_keep_60d = make_disk_snapshot(
        "snap-60d",
        "/home",
        None,
        (now - Duration::days(60)).timestamp_millis(),
        500,
    );
    let snap_old_95d = make_disk_snapshot(
        "snap-95d",
        "/home",
        None,
        (now - Duration::days(95)).timestamp_millis(),
        400,
    );
    db.insert_disk_snapshot(&snap_keep_60d).expect("snap 60d");
    db.insert_disk_snapshot(&snap_old_95d).expect("snap 95d");

    let smart_keep_120d = make_smart_sample(
        "/dev/nvme0n1",
        "nvme",
        (now - Duration::days(120)).timestamp_millis(),
        "healthy",
    );
    let smart_old_185d = make_smart_sample(
        "/dev/nvme0n1",
        "nvme",
        (now - Duration::days(185)).timestamp_millis(),
        "healthy",
    );
    db.insert_smart_sample(&smart_keep_120d)
        .expect("smart 120d");
    db.insert_smart_sample(&smart_old_185d).expect("smart 185d");

    let pruned = db
        .prune_retention_all(now - Duration::days(30))
        .expect("prune retention all");
    assert_eq!(pruned, 2);

    let snaps = db.list_disk_snapshots(None, 10).expect("list snaps");
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].id, "snap-60d");

    let smarts = db
        .list_smart_samples("/dev/nvme0n1", 10)
        .expect("list smart");
    assert_eq!(smarts.len(), 1);
    assert_eq!(
        smarts[0].sampled_at_ms,
        (now - Duration::days(120)).timestamp_millis()
    );

    // Read-only DB handles V5 tables cleanly and rejects writes.
    let tmp = TempDir::new().expect("tempdir");
    let v5_path = tmp.path().join("v5_ro.db");
    {
        let rw = StorageDb::open(&v5_path).expect("open v5 rw");
        rw.insert_disk_snapshot(&snap_keep_60d).expect("seed snap");
        rw.insert_smart_sample(&smart_keep_120d)
            .expect("seed smart");
    }
    let ro = StorageDb::open_read_only(&v5_path)
        .expect("open v5 ro")
        .expect("exists");
    assert_eq!(ro.list_disk_snapshots(None, 10).expect("ro snaps").len(), 1);
    assert!(
        ro.load_disk_snapshot("snap-60d")
            .expect("ro load")
            .is_some()
    );
    assert_eq!(ro.latest_smart_samples().expect("ro smart").len(), 1);
    assert!(ro.insert_disk_snapshot(&snap_old_95d).is_err());
    assert!(ro.delete_disk_snapshot("snap-60d").is_err());
    assert!(ro.insert_smart_sample(&smart_old_185d).is_err());
}

#[test]
fn privacy_rollbacks_crud_filtering_ordering_and_revert() {
    let db = StorageDb::open_in_memory().expect("in-memory db");

    let r1 = make_privacy_rollback(
        "privacy.telemetry",
        "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection\\AllowTelemetry",
        "3",
        "0",
        1_000,
    );
    let r2 = make_privacy_rollback(
        "privacy.ssh_perms",
        "/home/alice/.ssh/id_ed25519",
        "0644",
        "0600",
        3_000,
    );
    // Same timestamp as r2: tie-break by id DESC puts r3 first.
    let r3 = make_privacy_rollback(
        "privacy.telemetry",
        "com.apple.assistant.support Assistant Enabled",
        "1",
        "0",
        3_000,
    );

    let id1 = db.record_privacy_rollback(&r1).expect("insert r1");
    let id2 = db.record_privacy_rollback(&r2).expect("insert r2");
    let id3 = db.record_privacy_rollback(&r3).expect("insert r3");

    let all = db.list_privacy_rollbacks(None, 10).expect("list all");
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].id, Some(id3));
    assert_eq!(all[1].id, Some(id2));
    assert_eq!(all[2].id, Some(id1));
    assert!(all.iter().all(|r| r.reverted_at_ms.is_none()));

    let top1 = db.list_privacy_rollbacks(None, 1).expect("list top 1");
    assert_eq!(top1.len(), 1);
    assert_eq!(top1[0].id, Some(id3));
    assert!(
        db.list_privacy_rollbacks(None, 0)
            .expect("limit 0")
            .is_empty()
    );

    let tele = db
        .list_privacy_rollbacks(Some("privacy.telemetry"), 10)
        .expect("filter by rule_id");
    assert_eq!(tele.len(), 2);
    assert_eq!(tele[0].id, Some(id3));
    assert_eq!(tele[1].id, Some(id1));

    assert!(
        db.mark_privacy_rollback_reverted(id2, 9_500)
            .expect("mark id2 reverted")
    );
    assert!(
        !db.mark_privacy_rollback_reverted(999_999, 9_500)
            .expect("mark missing id")
    );

    let ssh_after = db
        .list_privacy_rollbacks(Some("privacy.ssh_perms"), 10)
        .expect("list ssh");
    assert_eq!(ssh_after.len(), 1);
    assert_eq!(ssh_after[0].reverted_at_ms, Some(9_500));

    let tele_after = db
        .list_privacy_rollbacks(Some("privacy.telemetry"), 10)
        .expect("list tele");
    assert!(tele_after.iter().all(|r| r.reverted_at_ms.is_none()));

    let json = serde_json::to_string(&ssh_after[0]).expect("serialize PrivacyRollbackRecord");
    let decoded: PrivacyRollbackRecord =
        serde_json::from_str(&json).expect("deserialize PrivacyRollbackRecord");
    assert_eq!(decoded, ssh_after[0]);
}

#[test]
fn disk_snapshots_zlib_compression_roundtrip_and_encoding_handling() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("zlib_snaps.db");
    let db = StorageDb::open(&db_path).expect("open db");

    let large_payload = format!(
        "{{\"name\":\"/\",\"children\":[{}]}}",
        vec![r#"{"name":"node","size_bytes":4096}"#; 200].join(",")
    );
    let rec = DiskSnapshotRecord {
        id: "snap-zlib".to_string(),
        root_path: "/".to_string(),
        label: Some("compressed".to_string()),
        captured_at_ms: 123_456,
        total_bytes: 819_200,
        file_count: 200,
        dir_count: 1,
        payload_json: large_payload.clone(),
    };
    db.insert_disk_snapshot(&rec)
        .expect("insert compressed snap");

    // Verify stored row uses payload_encoding = "zstd", empty payload_json, Zstd magic, and smaller payload_blob.
    {
        let guard = db
            .writer
            .as_ref()
            .expect("writer")
            .lock()
            .expect("lock writer");
        let (stored_json, encoding, blob): (String, String, Vec<u8>) = guard
            .query_row(
                "SELECT payload_json, payload_encoding, payload_blob FROM disk_snapshots WHERE id = 'snap-zlib'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("inspect raw row");
        assert!(stored_json.is_empty());
        assert_eq!(encoding, "zstd");
        assert!(blob.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]));
        assert!(blob.len() < large_payload.len() / 2);
    }

    let loaded = db
        .load_disk_snapshot("snap-zlib")
        .expect("load compressed")
        .expect("present");
    assert_eq!(loaded, rec);

    // Explicit legacy Zlib encoding continues to round-trip cleanly.
    let explicit_zlib = DiskSnapshotRecord {
        id: "snap-explicit-zlib".to_string(),
        ..rec.clone()
    };
    db.insert_disk_snapshot_with_encoding(&explicit_zlib, DiskSnapshotEncoding::Zlib)
        .expect("insert explicit zlib snap");
    {
        let guard = db
            .writer
            .as_ref()
            .expect("writer")
            .lock()
            .expect("lock writer");
        let (encoding, blob): (String, Vec<u8>) = guard
            .query_row(
                "SELECT payload_encoding, payload_blob FROM disk_snapshots WHERE id = 'snap-explicit-zlib'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("inspect explicit zlib row");
        assert_eq!(encoding, "zlib");
        assert!(blob.len() < large_payload.len() / 4);
    }
    assert_eq!(
        db.load_disk_snapshot("snap-explicit-zlib")
            .expect("load explicit zlib")
            .expect("present"),
        explicit_zlib
    );

    // Truncated 4-byte "zstd" frame (magic only) returns a clear DataCorruption error rather than panicking.
    {
        let guard = db
            .writer
            .as_ref()
            .expect("writer")
            .lock()
            .expect("lock writer");
        guard
            .execute(
                "INSERT INTO disk_snapshots (
                    id, root_path, label, captured_at_ms, total_bytes, file_count, dir_count,
                    payload_json, payload_encoding, payload_blob
                 ) VALUES ('snap-zstd', '/', NULL, 999, 10, 1, 1, '', 'zstd', X'28B52FFD')",
                [],
            )
            .expect("seed zstd row");
    }
    let zstd_err = db
        .load_disk_snapshot("snap-zstd")
        .expect_err("truncated zstd frame must return DataCorruption");
    assert!(matches!(zstd_err, StorageError::DataCorruption(_)));

    // Valid Zstd-encoded snapshot round-trips cleanly via broomie_platform::zstd_frame.
    let zstd_rec = DiskSnapshotRecord {
        id: "snap-zstd-valid".to_string(),
        root_path: "/".to_string(),
        label: Some("zstd-compressed".to_string()),
        captured_at_ms: 234_567,
        total_bytes: 819_200,
        file_count: 200,
        dir_count: 1,
        payload_json: large_payload.clone(),
    };
    db.insert_disk_snapshot_with_encoding(&zstd_rec, DiskSnapshotEncoding::Zstd)
        .expect("insert zstd snap");
    {
        let guard = db
            .writer
            .as_ref()
            .expect("writer")
            .lock()
            .expect("lock writer");
        let (stored_json, encoding, blob): (String, String, Vec<u8>) = guard
            .query_row(
                "SELECT payload_json, payload_encoding, payload_blob FROM disk_snapshots WHERE id = 'snap-zstd-valid'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("inspect raw zstd row");
        assert!(stored_json.is_empty());
        assert_eq!(encoding, "zstd");
        assert!(blob.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]));
        assert!(blob.len() < large_payload.len() / 2);
    }
    let loaded_zstd = db
        .load_disk_snapshot("snap-zstd-valid")
        .expect("load zstd")
        .expect("zstd snapshot present");
    assert_eq!(loaded_zstd, zstd_rec);
}

#[test]
fn recovery_candidates_keyset_pagination_and_fts5_search_semantics() {
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let now = utc_ms(Utc::now());
    db.upsert_recovery_session(&make_session("k-sess", "Running", now, now))
        .expect("upsert session");

    let mut c1 = make_candidate("k-sess", 3, 100, 100, "pdf", "Documents", "High");
    c1.original_name = Some("And_Or_Not_Report.pdf".to_string());
    c1.virtual_path = Some("/Docs/And_Or_Not_Report.pdf".to_string());

    let mut c2 = make_candidate("k-sess", 3, 200, 200, "jpg", "Images", "High");
    c2.original_name = Some("Über_Holiday_100%.jpg".to_string());
    c2.virtual_path = Some("/Photos/Über_Holiday_100%.jpg".to_string());

    let mut c3 = make_candidate("k-sess", 3, 300, 300, "txt", "Documents", "High");
    c3.original_name = Some("ab_short.txt".to_string());
    c3.virtual_path = Some("/Memos/ab_short.txt".to_string());

    let mut c4 = make_candidate("k-sess", 3, 400, 400, "docx", "Documents", "High");
    c4.original_name = Some("Tài_Liệu_Mới.docx".to_string());
    c4.virtual_path = Some("/Văn_Bản/Tài_Liệu_Mới.docx".to_string());

    let ids = db
        .insert_recovery_candidates("k-sess", &[c1, c2, c3, c4])
        .expect("insert");
    assert_eq!(ids.len(), 4);

    let page1 = db
        .list_recovery_candidates_keyset("k-sess", &RecoveryCandidateFilter::default(), None, 2)
        .expect("keyset page 1");
    let page2 = db
        .list_recovery_candidates_keyset(
            "k-sess",
            &RecoveryCandidateFilter::default(),
            page1.last().and_then(|c| c.id),
            2,
        )
        .expect("keyset page 2");
    let page3 = db
        .list_recovery_candidates_keyset(
            "k-sess",
            &RecoveryCandidateFilter::default(),
            page2.last().and_then(|c| c.id),
            2,
        )
        .expect("keyset page 3");
    assert_eq!(
        page1.iter().filter_map(|c| c.id).collect::<Vec<_>>(),
        ids[..2]
    );
    assert_eq!(
        page2.iter().filter_map(|c| c.id).collect::<Vec<_>>(),
        ids[2..]
    );
    assert!(page3.is_empty());
    assert!(
        db.list_recovery_candidates_keyset("k-sess", &RecoveryCandidateFilter::default(), None, 0)
            .expect("limit 0")
            .is_empty()
    );

    // Test FTS5 trigram (prefix + mid-word + FTS5 keywords), Unicode LIKE, <3 char, punctuation, and %.
    for (query, expected_idx) in [
        ("report", 0),
        ("port", 0),
        ("and", 0),
        ("not", 0),
        ("holiday", 1),
        ("day", 1),
        ("über", 1),
        ("100%", 1),
        ("ab", 2),
        ("ab_short.txt", 2),
        ("tài", 3),
        ("văn", 3),
    ] {
        let hits = db
            .list_recovery_candidates_keyset(
                "k-sess",
                &RecoveryCandidateFilter {
                    search: Some(query.to_string()),
                    ..Default::default()
                },
                None,
                10,
            )
            .expect("search");
        assert_eq!(hits.len(), 1, "expected 1 hit for query `{query}`");
        assert_eq!(hits[0].id, Some(ids[expected_idx]), "query `{query}`");
    }
}

#[test]
fn concurrent_wal_readers_and_writer_do_not_block_or_lose_visibility() {
    use std::sync::Arc;

    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("wal_pool.db");
    let db = Arc::new(StorageDb::open(&db_path).expect("open wal db"));
    let now = utc_ms(Utc::now());

    let writer_db = Arc::clone(&db);
    let writer_handle = std::thread::spawn(move || {
        for i in 0..40_i64 {
            writer_db
                .record_audit(&AuditRecord {
                    id: None,
                    session_id: "wal-sess".to_string(),
                    timestamp: now + Duration::seconds(i),
                    cleaner_id: format!("cleaner.{}", i % 3),
                    path: format!("/tmp/wal-{i}"),
                    size_bytes: 1024,
                    deletion_mode: "Trash".to_string(),
                    risk_level: "Safe".to_string(),
                    outcome: "Trashed".to_string(),
                    error_msg: None,
                })
                .expect("concurrent writer insert");
        }
    });

    let reader_handles: Vec<_> = (0..6)
        .map(|_| {
            let rdb = Arc::clone(&db);
            std::thread::spawn(move || {
                for _ in 0..25 {
                    let _logs = rdb.list_audit_logs(10).expect("concurrent reader logs");
                    let _analytics = rdb
                        .reclaimed_space_analytics(7)
                        .expect("concurrent reader analytics");
                    let _vault = rdb.sum_vault_bytes().expect("concurrent reader vault sum");
                }
            })
        })
        .collect();

    writer_handle.join().expect("writer join");
    for rh in reader_handles {
        rh.join().expect("reader join");
    }

    let all_logs = db.list_audit_logs(100).expect("final audit logs");
    assert_eq!(all_logs.len(), 40);
    let analytics = db.reclaimed_space_analytics(7).expect("final analytics");
    assert_eq!(analytics.total_items, 40);
    assert_eq!(analytics.total_bytes, 40 * 1024);

    // Verify WAL autocheckpoint pragma is configured on writer.
    let autocheckpoint: i64 = db
        .writer
        .as_ref()
        .expect("writer")
        .lock()
        .expect("lock writer")
        .query_row("PRAGMA wal_autocheckpoint", [], |r| r.get(0))
        .expect("query wal_autocheckpoint");
    assert_eq!(autocheckpoint, WAL_AUTOCHECKPOINT_PAGES);
}

#[test]
fn upsert_recovery_session_preserves_created_at_and_max_candidate_count() {
    let db = StorageDb::open_in_memory().expect("open in-memory");
    let created = utc_ms(Utc::now() - Duration::minutes(30));
    let updated = utc_ms(Utc::now());
    let mut s = make_session("sess-preserve", "Running", created, created);
    s.candidate_count = 10;
    db.upsert_recovery_session(&s).expect("initial upsert");

    let mut clobber = make_session("sess-preserve", "Paused", updated, updated);
    clobber.candidate_count = 2;
    db.upsert_recovery_session(&clobber).expect("second upsert");

    let loaded = db
        .get_recovery_session("sess-preserve")
        .expect("query")
        .expect("exists");
    assert_eq!(loaded.created_at, created);
    assert_eq!(loaded.candidate_count, 10);
    assert_eq!(loaded.status, "Paused");
}

#[test]
fn network_rollups_query_uses_composite_indexes_and_innocuous_lower() {
    let db = StorageDb::open_in_memory().expect("open in-memory");
    let guard = db.writer.as_ref().expect("writer").lock().expect("lock");
    guard
        .pragma_update(None, "trusted_schema", "OFF")
        .expect("trusted_schema OFF");
    let lower_out: String = guard
        .query_row("SELECT lower('İSTANBUL')", [], |r| r.get(0))
        .expect("unicode lower must work when SQLITE_INNOCUOUS is set");
    assert!(!lower_out.is_empty());

    let explain = |sql: &str| -> String {
        let mut stmt = guard
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .expect("prep");
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(3))
            .expect("query plan");
        rows.map(|r| r.expect("detail"))
            .collect::<Vec<_>>()
            .join(" | ")
    };

    let proc_plan = explain(
        "SELECT id FROM network_flow_rollups
         WHERE bucket_start_ms >= 0 AND bucket_start_ms <= 10000
           AND process_name = 'firefox' COLLATE NOCASE
         ORDER BY bucket_start_ms DESC, id DESC LIMIT 10",
    );
    assert!(
        proc_plan.contains("idx_net_rollups_proc_ts"),
        "expected idx_net_rollups_proc_ts, got: {proc_plan}"
    );

    let country_plan = explain(
        "SELECT id FROM network_flow_rollups
         WHERE bucket_start_ms >= 0 AND bucket_start_ms <= 10000
           AND country_code = 'US' COLLATE NOCASE
         ORDER BY bucket_start_ms DESC, id DESC LIMIT 10",
    );
    assert!(
        country_plan.contains("idx_net_rollups_country_asn"),
        "expected idx_net_rollups_country_asn, got: {country_plan}"
    );
}

#[test]
fn reader_pool_checkout_times_out_and_handles_missing_tables_on_prune() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("pool.db");
    let db = StorageDb::open(&db_path).expect("open db");
    let pool = db.readers.as_ref().expect("reader pool");
    let pool_len = pool.max_conns;
    let mut guards = Vec::with_capacity(pool_len);
    for _ in 0..pool_len {
        guards.push(
            pool.checkout_with_timeout(std::time::Duration::from_millis(50))
                .expect("checkout available reader"),
        );
    }
    let timeout_err = pool
        .checkout_with_timeout(std::time::Duration::from_millis(25))
        .err()
        .expect("exhausted pool must time out instead of deadlocking");
    assert!(matches!(timeout_err, StorageError::Lock(_)));
    drop(guards);

    // Dropping dir_snapshots / process_write_samples must still allow atomic prune without error.
    {
        let mut raw = Connection::open_in_memory().expect("in-memory");
        let deleted = prune_retention_all_conn(&mut raw, Utc::now())
            .expect("prune across empty schema with missing tables must succeed");
        assert_eq!(deleted, 0);
    }

    drop(db);
    let ro = StorageDb::open_read_only(&db_path)
        .expect("open ro")
        .expect("exists");
    assert!(ro.writer.is_none());
    assert!(ro.is_read_only());
    assert!(
        ro.record_audit(&AuditRecord {
            id: None,
            session_id: "s".to_string(),
            timestamp: Utc::now(),
            cleaner_id: "c".to_string(),
            path: "/tmp/x".to_string(),
            size_bytes: 1,
            deletion_mode: "DryRun".to_string(),
            risk_level: "Safe".to_string(),
            outcome: "DryRun".to_string(),
            error_msg: None,
        })
        .is_err()
    );
}

#[test]
fn core4_retention_offset_prune_guards_against_concurrent_refresh() {
    let tmp = TempDir::new().expect("tempdir");
    let db = StorageDb::open(&tmp.path().join("core4.db")).expect("open db");
    let now = Utc::now();
    let stale_ts = now - Duration::days(45);
    let fresh_ts = now - Duration::days(1);
    let missing_path = tmp
        .path()
        .join("vanished_agent.jsonl")
        .to_string_lossy()
        .into_owned();

    db.upsert_agent_usage_offsets_batch(&[crate::AgentUsageOffsetRecord {
        file_path: missing_path.clone(),
        harness_id: "codex".to_string(),
        inode: 1,
        byte_offset: 100,
        mtime_ms: 1,
        file_size_bytes: 100,
        aggregated_json: "{}".to_string(),
        updated_at: stale_ts,
    }])
    .expect("upsert stale offset");

    // Simulate lock-free candidate selection + symlink_metadata probe outside the write lock,
    // followed by a concurrent refresh of the same offset before the write transaction commits.
    let policy = crate::RetentionPolicy::default();
    let cutoffs = crate::retention::RetentionCutoffs::from_policy(now, &policy);
    let candidates = db
        .with_reader(|conn| {
            crate::retention::select_agent_usage_offset_candidates_before(
                conn,
                cutoffs.agent_usage_offset.timestamp_millis(),
            )
        })
        .expect("select candidates");
    let stale = crate::retention::filter_missing_agent_usage_offset_paths(candidates);
    assert_eq!(stale, vec![missing_path.clone()]);

    // Concurrent writer updates `updated_at_ms` to a fresh timestamp before prune commits.
    db.upsert_agent_usage_offsets_batch(&[crate::AgentUsageOffsetRecord {
        file_path: missing_path.clone(),
        harness_id: "codex".to_string(),
        inode: 1,
        byte_offset: 256,
        mtime_ms: 2,
        file_size_bytes: 256,
        aggregated_json: "{}".to_string(),
        updated_at: fresh_ts,
    }])
    .expect("concurrent refresh");

    let report = db
        .with_writer_mut(|conn| {
            crate::retention::prune_with_cutoffs_and_stale_offsets_conn(conn, cutoffs, &stale)
        })
        .expect("prune with race guard");
    assert_eq!(
        report.deleted_agent_usage_offsets, 0,
        "freshly updated offset row must not be deleted by stale candidate list"
    );
    assert!(
        db.get_agent_usage_offset(&missing_path)
            .expect("get offset")
            .is_some(),
        "refreshed offset row must remain present"
    );
}

#[test]
fn core9_select_dir_growth_uses_covering_index_and_matches_exact_window_semantics() {
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let t0 = chrono::DateTime::from_timestamp_millis(1_700_000_000_000).expect("t0");
    let t1 = t0 + Duration::hours(1);
    let t2 = t0 + Duration::hours(2);
    let t3 = t0 + Duration::hours(3);

    // Dir A: has snapshots before and after `since = t2`.
    // Dir B: only appears after `since = t2` (falls back to earliest snapshot >= since).
    // Dir C: only exists strictly before `since = t2` (must be excluded).
    db.record_dir_snapshots(
        "s0",
        t0,
        &[
            DirSnapshot {
                dir_path: "/var/cache/a".to_string(),
                category: "Cache".to_string(),
                size_bytes: 100,
                file_count: 1,
            },
            DirSnapshot {
                dir_path: "/var/cache/c".to_string(),
                category: "Cache".to_string(),
                size_bytes: 999,
                file_count: 9,
            },
        ],
    )
    .expect("s0");
    db.record_dir_snapshots(
        "s1",
        t1,
        &[DirSnapshot {
            dir_path: "/var/cache/a".to_string(),
            category: "Cache".to_string(),
            size_bytes: 250,
            file_count: 2,
        }],
    )
    .expect("s1");
    db.record_dir_snapshots(
        "s2",
        t2,
        &[DirSnapshot {
            dir_path: "/var/cache/b".to_string(),
            category: "Logs".to_string(),
            size_bytes: 400,
            file_count: 4,
        }],
    )
    .expect("s2");
    db.record_dir_snapshots(
        "s3",
        t3,
        &[
            DirSnapshot {
                dir_path: "/var/cache/a".to_string(),
                category: "Cache".to_string(),
                size_bytes: 700,
                file_count: 7,
            },
            DirSnapshot {
                dir_path: "/var/cache/b".to_string(),
                category: "Logs".to_string(),
                size_bytes: 550,
                file_count: 5,
            },
        ],
    )
    .expect("s3");

    let growth = db.query_dir_growth(t2).expect("query_dir_growth");
    assert_eq!(growth.len(), 2);
    assert_eq!(growth[0].dir_path, "/var/cache/a");
    assert_eq!(growth[0].baseline_bytes, 250);
    assert_eq!(growth[0].current_bytes, 700);
    assert_eq!(growth[0].delta_bytes, 450);
    assert_eq!(growth[0].baseline_at, t1);
    assert_eq!(growth[0].current_at, t3);

    assert_eq!(growth[1].dir_path, "/var/cache/b");
    assert_eq!(growth[1].baseline_bytes, 400);
    assert_eq!(growth[1].current_bytes, 550);
    assert_eq!(growth[1].delta_bytes, 150);
    assert_eq!(growth[1].baseline_at, t2);
    assert_eq!(growth[1].current_at, t3);

    // Verify EXPLAIN QUERY PLAN uses `idx_dir_snapshots_path_ts` without window sorts.
    let plan: Vec<String> = db
        .with_reader(|conn| {
            let mut stmt = conn.prepare(
                "EXPLAIN QUERY PLAN
                 WITH active_dirs AS (
                     SELECT DISTINCT dir_path FROM dir_snapshots WHERE captured_at_ms >= ?1
                 ),
                 ids AS (
                     SELECT d.dir_path,
                            (SELECT id FROM dir_snapshots
                             WHERE dir_path = d.dir_path AND captured_at_ms >= ?1
                             ORDER BY captured_at_ms DESC, id DESC LIMIT 1) AS latest_id,
                            COALESCE(
                                (SELECT id FROM dir_snapshots
                                 WHERE dir_path = d.dir_path AND captured_at_ms <= ?1
                                 ORDER BY captured_at_ms DESC, id DESC LIMIT 1),
                                (SELECT id FROM dir_snapshots
                                 WHERE dir_path = d.dir_path AND captured_at_ms >= ?1
                                 ORDER BY captured_at_ms ASC, id ASC LIMIT 1)
                            ) AS baseline_id
                     FROM active_dirs d
                 )
                 SELECT l.dir_path FROM ids
                 JOIN dir_snapshots l ON l.id = ids.latest_id
                 JOIN dir_snapshots b ON b.id = ids.baseline_id",
            )?;
            let rows = stmt.query_map([t2.timestamp_millis()], |r| r.get::<_, String>(3))?;
            let mut lines = Vec::new();
            for row in rows {
                lines.push(row?);
            }
            Ok(lines)
        })
        .expect("explain query plan");
    let joined = plan.join("\n");
    assert!(
        joined.contains("idx_dir_snapshots_path_ts"),
        "expected covering index idx_dir_snapshots_path_ts in plan:\n{joined}"
    );
    assert!(
        !joined.contains("WINDOW"),
        "expected zero window functions in plan:\n{joined}"
    );
}

#[test]
fn core13_single_statement_audit_batch_and_unicode_lower_fast_path() {
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let old_ts = Utc::now() - Duration::days(120);
    let new_ts = Utc::now();

    let old_batch: Vec<AuditRecord> = (0..3)
        .map(|i| AuditRecord {
            id: None,
            session_id: "s-old".to_string(),
            timestamp: old_ts,
            cleaner_id: "cache".to_string(),
            path: format!("/tmp/old-{i}"),
            size_bytes: 100 + i,
            deletion_mode: "Trash".to_string(),
            risk_level: "Safe".to_string(),
            outcome: "Trashed".to_string(),
            error_msg: None,
        })
        .collect();
    let old_ids = db.record_audits_batch(&old_batch).expect("insert old");
    assert_eq!(old_ids, vec![1, 2, 3]);

    // Prune all old audit rows and insert a new batch; IDs must continue monotonically past 3
    // and the BLAKE3 chain must verify cleanly against the retention anchor.
    db.prune_retention_all(Utc::now() - Duration::days(30))
        .expect("prune old audits");
    let new_batch: Vec<AuditRecord> = (0..2)
        .map(|i| AuditRecord {
            id: None,
            session_id: "s-new".to_string(),
            timestamp: new_ts,
            cleaner_id: "cache".to_string(),
            path: format!("/tmp/new-{i}"),
            size_bytes: 200 + i,
            deletion_mode: "Trash".to_string(),
            risk_level: "Safe".to_string(),
            outcome: "Trashed".to_string(),
            error_msg: None,
        })
        .collect();
    let new_ids = db.record_audits_batch(&new_batch).expect("insert new");
    assert_eq!(new_ids, vec![4, 5]);
    let report = db.verify_audit_log_chain().expect("verify chain");
    assert!(report.valid, "chain must stay valid: {report:?}");
    assert_eq!(report.verified_entries, 2);

    // Verify ASCII fast path + Unicode + invalid UTF-8 fallback in registered `lower`/`unicode_lower`.
    db.with_reader(|conn| {
        let ascii_low: String =
            conn.query_row("SELECT lower('already/lower/path')", [], |r| r.get(0))?;
        let ascii_mix: String =
            conn.query_row("SELECT lower('C:\\Users\\Alice\\Temp')", [], |r| r.get(0))?;
        let unicode_mix: String =
            conn.query_row("SELECT unicode_lower('CAFÉ_ĐƯỜNG')", [], |r| r.get(0))?;
        let bad_utf8: String =
            conn.query_row("SELECT unicode_lower(CAST(X'41FF42' AS BLOB))", [], |r| {
                r.get(0)
            })?;
        assert_eq!(ascii_low, "already/lower/path");
        assert_eq!(ascii_mix, "c:\\users\\alice\\temp");
        assert_eq!(unicode_mix, "café_đường");
        assert_eq!(bad_utf8, "a\u{fffd}b");
        Ok(())
    })
    .expect("unicode_lower_fn checks");
}

#[test]
fn retention_enforces_max_process_write_samples_row_cap_keeping_newest_rows() {
    let tmp = TempDir::new().expect("tempdir");
    let db = StorageDb::open(&tmp.path().join("row_cap.db")).expect("open db");
    let now = utc_ms(Utc::now());

    // Insert 25 recent samples (all well within the 30-day retention window).
    let samples: Vec<ProcessWriteSample> = (0..25i64)
        .map(|idx| ProcessWriteSample {
            captured_at: now - Duration::seconds(25 - idx),
            pid: 1000 + idx as u32,
            process_name: format!("writer-{idx:02}"),
            app_group: "rust".to_string(),
            bytes_written_delta: 4096 + idx as u64,
            rate_bytes_per_sec: 4096.0,
        })
        .collect();
    db.record_process_write_samples(&samples)
        .expect("insert recent samples");

    let policy = crate::RetentionPolicy {
        telemetry_days: 30,
        max_process_write_samples_rows: 10,
        ..crate::RetentionPolicy::default()
    };
    let report = db
        .prune_retention_with_policy_at(now, &policy)
        .expect("prune with row cap");
    assert_eq!(report.deleted_process_write_samples, 15);
    assert_eq!(report.total_deleted, 15);

    let remaining_names: Vec<String> = db
        .with_reader(|conn| {
            let mut stmt =
                conn.prepare("SELECT process_name FROM process_write_samples ORDER BY id ASC")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        })
        .expect("query remaining process_write_samples");
    assert_eq!(remaining_names.len(), 10);
    assert_eq!(
        remaining_names.first().map(String::as_str),
        Some("writer-15")
    );
    assert_eq!(
        remaining_names.last().map(String::as_str),
        Some("writer-24")
    );

    // Subsequent prune under the cap deletes nothing.
    let second = db
        .prune_retention_with_policy_at(now, &policy)
        .expect("second prune under cap");
    assert_eq!(second.deleted_process_write_samples, 0);
}
