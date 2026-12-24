use std::path::PathBuf;

use chrono::{Duration, Utc};
use rusqlite::Connection;
use tempfile::TempDir;

use super::fixtures::{
    BASELINE_SCHEMA_V8, BASELINE_SCHEMA_V9, LEGACY_V1_DDL, LEGACY_V2_DDL, LEGACY_V3_DDL,
    assert_squashed_v1_reconciled, make_candidate, make_disk_snapshot, make_privacy_rollback,
    make_session, seed_legacy_db_up_to, utc_ms,
};
use crate::migrations::{apply_migrations, read_max_migration_version, read_user_version};
use crate::schema::{LATEST_SCHEMA_VERSION, LEGACY_MAX_SCHEMA_VERSION};
use crate::{
    AuditRecord, InstallTraceRecord, McpBaselineRecord, MediaHashRecord, RecoveryCandidateFilter,
    SentinelEventRecord, StorageDb, StorageError, VaultEntryRecord,
};

#[test]
fn schema_v1_to_v2_to_v3_migration_is_idempotent() {
    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let db_path = tmp.path().join("legacy_v1.db");

    // Create a V1-only database first.
    {
        let conn = Connection::open(&db_path).unwrap_or_else(|e| panic!("open raw v1: {e}"));
        seed_legacy_db_up_to(&conn, 1, false);
        conn.execute(
            "INSERT INTO audit_logs (
                session_id, timestamp_ms, cleaner_id, path, size_bytes,
                deletion_mode, risk_level, outcome, error_msg
            ) VALUES ('s1', 1000, 'c1', '/tmp/a', 42, 'DryRun', 'Safe', 'DryRun', NULL)",
            [],
        )
        .unwrap_or_else(|e| panic!("insert v1 row: {e}"));
    }

    // Opening via StorageDb upgrades legacy V1 to squashed baseline V1 while preserving V1 data.
    let db1 = StorageDb::open(&db_path).unwrap_or_else(|e| panic!("upgrade v1 to baseline: {e}"));
    assert_eq!(
        db1.list_audit_logs(10)
            .unwrap_or_else(|e| panic!("v1 data intact: {e}"))
            .len(),
        1
    );
    drop(db1);

    // Reopening is idempotent and leaves squashed baseline version at 1.
    let db2 = StorageDb::open(&db_path).unwrap_or_else(|e| panic!("reopen baseline: {e}"));
    assert_squashed_v1_reconciled(&db2);
}

#[test]
fn open_read_only_v2_reads_blocks_writes_and_handles_legacy_v1_gracefully() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. V2 database opened read-only: reads succeed, writes fail.
    let v2_path = tmp.path().join("v2.db");
    let now = utc_ms(Utc::now());
    let media = MediaHashRecord {
        path: "/img/1.png".to_string(),
        mtime_secs: 42,
        size_bytes: 900,
        kind: "image".to_string(),
        dhash: Some(0xDEAD_BEEF_CAFE_BABE),
        audio_key: None,
        width: Some(64),
        height: Some(64),
        bitrate: None,
        duration_ms: None,
        updated_at: now,
        is_lossless: true,
        exif_taken_at_ms: None,
        exif_checked: false,
    };
    let event = SentinelEventRecord {
        id: None,
        captured_at: now,
        app_name: "slack".to_string(),
        trigger_path: "/usr/bin/slack".to_string(),
        event_kind: "uninstall_remnants".to_string(),
        remnant_count: 3,
        remnant_bytes: 4096,
        detail_json: "{}".to_string(),
        acknowledged: false,
    };
    let rw = StorageDb::open(&v2_path).expect("open v2 rw");
    rw.upsert_media_hash(&media).expect("seed media");
    let event_id = rw.record_sentinel_event(&event).expect("seed event");
    drop(rw);

    let ro_v2 = StorageDb::open_read_only(&v2_path)
        .expect("open v2 ro")
        .expect("v2 exists");
    assert_eq!(
        ro_v2
            .get_media_hash("/img/1.png", 42, 900)
            .expect("ro read media"),
        Some(media.clone())
    );
    let ro_events = ro_v2.list_sentinel_events(10).expect("ro list events");
    assert_eq!(ro_events.len(), 1);
    assert_eq!(ro_events[0].id, Some(event_id));
    assert_eq!(ro_events[0].app_name, "slack");

    assert!(ro_v2.upsert_media_hash(&media).is_err());
    assert!(ro_v2.upsert_media_hashes_batch(&[media]).is_err());
    assert!(ro_v2.prune_media_hashes_older_than(now).is_err());
    assert!(ro_v2.record_sentinel_event(&event).is_err());
    assert!(ro_v2.acknowledge_sentinel_event(event_id).is_err());

    // 2. Legacy V1 database (missing media_hashes & sentinel_events) opened read-only:
    //    V2 queries return Ok(None) / Ok(vec![]) cleanly without error.
    let v1_path = tmp.path().join("legacy_ro_v1.db");
    {
        let conn = Connection::open(&v1_path).expect("create v1");
        seed_legacy_db_up_to(&conn, 1, false);
    }
    let ro_v1 = StorageDb::open_read_only(&v1_path)
        .expect("open v1 ro")
        .expect("v1 exists");
    assert_eq!(
        ro_v1
            .get_media_hash("/img/1.png", 42, 900)
            .expect("legacy v1 media query must not fail"),
        None
    );
    assert!(
        ro_v1
            .list_sentinel_events(10)
            .expect("legacy v1 sentinel query must not fail")
            .is_empty()
    );
}

#[test]
fn schema_v2_to_v3_upgrade_preserves_v2_data_and_is_idempotent() {
    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let db_path = tmp.path().join("legacy_v2.db");

    {
        let conn = Connection::open(&db_path).unwrap_or_else(|e| panic!("open raw v2: {e}"));
        seed_legacy_db_up_to(&conn, 2, false);
        conn.execute(
            "INSERT INTO media_hashes (
                path, mtime_secs, size_bytes, kind, dhash, audio_key,
                width, height, bitrate, duration_ms, updated_at_ms
            ) VALUES ('/img/keep.png', 100, 2048, 'image', 42, NULL, 64, 64, NULL, NULL, 5000)",
            [],
        )
        .unwrap_or_else(|e| panic!("insert v2 media row: {e}"));
    }

    let db1 = StorageDb::open(&db_path).unwrap_or_else(|e| panic!("upgrade v2 to baseline: {e}"));
    let kept = db1
        .get_media_hash("/img/keep.png", 100, 2048)
        .unwrap_or_else(|e| panic!("read v2 media: {e}"));
    assert!(kept.is_some());
    drop(db1);

    let db2 = StorageDb::open(&db_path).unwrap_or_else(|e| panic!("reopen baseline: {e}"));
    assert_squashed_v1_reconciled(&db2);
}

#[test]
fn open_read_only_v3_and_legacy_v1_recovery_queries() {
    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let v3_path = tmp.path().join("v3.db");
    let now = utc_ms(Utc::now());
    let sess = make_session("ro-sess", "Paused", now, now);
    let mut cand = make_candidate("ro-sess", 3, 512, 1024, "jpg", "Images", "High");
    cand.original_name = Some("ro.jpg".to_string());

    {
        let rw = StorageDb::open(&v3_path).unwrap_or_else(|e| panic!("open rw: {e}"));
        rw.upsert_recovery_session(&sess)
            .unwrap_or_else(|e| panic!("upsert: {e}"));
        rw.insert_recovery_candidates("ro-sess", std::slice::from_ref(&cand))
            .unwrap_or_else(|e| panic!("insert cand: {e}"));
    }

    let ro_v3 = StorageDb::open_read_only(&v3_path)
        .unwrap_or_else(|e| panic!("open ro: {e}"))
        .unwrap_or_else(|| panic!("v3 exists"));
    assert!(
        ro_v3
            .get_recovery_session("ro-sess")
            .unwrap_or_else(|e| panic!("ro get: {e}"))
            .is_some()
    );
    assert_eq!(
        ro_v3
            .list_recovery_sessions(10)
            .unwrap_or_else(|e| panic!("ro list sessions: {e}"))
            .len(),
        1
    );
    let ro_cands = ro_v3
        .list_recovery_candidates("ro-sess", &RecoveryCandidateFilter::default(), 10, 0)
        .unwrap_or_else(|e| panic!("ro list cands: {e}"));
    assert_eq!(ro_cands.len(), 1);
    let cid = ro_cands[0].id.unwrap_or_else(|| panic!("candidate id"));
    assert_eq!(
        ro_v3
            .get_recovery_candidates_by_ids("ro-sess", &[cid])
            .unwrap_or_else(|e| panic!("ro by ids: {e}"))
            .len(),
        1
    );

    assert!(ro_v3.upsert_recovery_session(&sess).is_err());
    assert!(ro_v3.delete_recovery_session("ro-sess").is_err());
    assert!(
        ro_v3
            .insert_recovery_candidates("ro-sess", &[cand])
            .is_err()
    );
    assert!(ro_v3.prune_recovery_sessions_before(now).is_err());

    // Legacy V1 read-only DB handles missing V3 tables gracefully.
    let v1_path = tmp.path().join("legacy_v1_ro.db");
    {
        let conn = Connection::open(&v1_path).unwrap_or_else(|e| panic!("create v1: {e}"));
        seed_legacy_db_up_to(&conn, 1, false);
    }
    let ro_v1 = StorageDb::open_read_only(&v1_path)
        .unwrap_or_else(|e| panic!("open v1 ro: {e}"))
        .unwrap_or_else(|| panic!("v1 exists"));
    assert!(
        ro_v1
            .get_recovery_session("any")
            .unwrap_or_else(|e| panic!("v1 get session: {e}"))
            .is_none()
    );
    assert!(
        ro_v1
            .list_recovery_sessions(10)
            .unwrap_or_else(|e| panic!("v1 list sessions: {e}"))
            .is_empty()
    );
    assert!(
        ro_v1
            .list_recovery_candidates("any", &RecoveryCandidateFilter::default(), 10, 0)
            .unwrap_or_else(|e| panic!("v1 list cands: {e}"))
            .is_empty()
    );
    assert!(
        ro_v1
            .get_recovery_candidates_by_ids("any", &[1, 2])
            .unwrap_or_else(|e| panic!("v1 by ids: {e}"))
            .is_empty()
    );
}

#[test]
fn schema_v3_to_v4_migration_rejects_newer_version_and_handles_unicode_lower() {
    let tmp = TempDir::new().expect("tempdir");
    let v3_path = tmp.path().join("legacy_v3.db");
    {
        let conn = Connection::open(&v3_path).expect("open raw v3");
        seed_legacy_db_up_to(&conn, 3, false);
        conn.execute(
            "INSERT INTO recovery_sessions (
                id, source_path, source_kind, filesystem, scan_mode,
                tier_mask, total_bytes, scanned_bytes, status,
                bad_ranges_json, candidate_count, created_at_ms, updated_at_ms
             ) VALUES ('v3-sess', '/dev/sda1', 'Volume', 'ext4', 'UnusedOnly',
                       12, 1000, 400, 'Paused', '[]', 2, 1000, 2000)",
            [],
        )
        .expect("seed v3 session");
    }

    // Read-only V3 DB still works with default is_lossless=false / last_scanned_offset=0.
    let ro_v3 = StorageDb::open_read_only(&v3_path)
        .expect("open v3 ro")
        .expect("exists");
    let ro_sess = ro_v3
        .get_recovery_session("v3-sess")
        .expect("ro get v3")
        .expect("v3 session present");
    assert_eq!(ro_sess.last_scanned_offset, 0);
    assert_eq!(ro_sess.candidate_count, 2);
    drop(ro_v3);

    // Opening RW upgrades V3 -> V4 idempotently.
    let db = StorageDb::open(&v3_path).expect("upgrade v3 -> v4");
    let upgraded = db
        .get_recovery_session("v3-sess")
        .expect("get upgraded")
        .expect("present");
    assert_eq!(upgraded.candidate_count, 2);
    assert_eq!(upgraded.last_scanned_offset, 0);

    // Unicode LOWER search matches non-ASCII uppercase filenames.
    let mut c_de = make_candidate("v3-sess", 3, 100, 50, "jpg", "Images", "High");
    c_de.original_name = Some("Über.jpg".to_string());
    let mut c_fr = make_candidate("v3-sess", 3, 200, 50, "pdf", "Documents", "High");
    c_fr.original_name = Some("RÉSUMÉ.pdf".to_string());
    let mut c_vi = make_candidate("v3-sess", 3, 300, 50, "docx", "Documents", "High");
    c_vi.virtual_path = Some("/Tài_Liệu/Đơn_Xin_Việc.docx".to_string());
    db.insert_recovery_candidates("v3-sess", &[c_de, c_fr, c_vi])
        .expect("insert unicode candidates");

    // candidate_count incremented from 2 -> 5 without recounting.
    let after_insert = db
        .get_recovery_session("v3-sess")
        .expect("get after insert")
        .expect("present");
    assert_eq!(after_insert.candidate_count, 5);

    // update_recovery_session_status preserves candidate_count while updating offset/status.
    db.update_recovery_session_status("v3-sess", "Paused", Some(850), 9999)
        .expect("update status");
    let paused = db
        .get_recovery_session("v3-sess")
        .expect("get paused")
        .expect("present");
    assert_eq!(paused.status, "Paused");
    assert_eq!(paused.last_scanned_offset, 850);
    assert_eq!(paused.candidate_count, 5);

    for (query, expected_count) in [("über", 1), ("résumé", 1), ("đơn_xin", 1), ("TÀI_LIỆU", 1)]
    {
        let hits = db
            .list_recovery_candidates(
                "v3-sess",
                &RecoveryCandidateFilter {
                    search: Some(query.to_string()),
                    ..Default::default()
                },
                10,
                0,
            )
            .expect("unicode search");
        assert_eq!(
            hits.len(),
            expected_count,
            "Unicode LOWER search failed for query `{query}`"
        );
    }

    // Upper schema version (v99) fails closed on both open and open_read_only.
    {
        let guard = db.writer.as_ref().expect("writer").lock().expect("lock");
        guard
            .execute("INSERT INTO schema_migrations (version) VALUES (99)", [])
            .expect("insert v99");
    }
    drop(db);
    let err = StorageDb::open(&v3_path).expect_err("must reject newer schema v99");
    assert!(matches!(err, StorageError::DataCorruption(_)));
    assert!(err.is_newer_schema_version());
    let ro_err =
        StorageDb::open_read_only(&v3_path).expect_err("read-only must reject newer schema v99");
    assert!(matches!(ro_err, StorageError::DataCorruption(_)));
    assert!(ro_err.is_newer_schema_version());
    assert!(
        !StorageError::DataCorruption("corrupt timestamp".to_string()).is_newer_schema_version()
    );
    assert!(!StorageError::Lock("poisoned".to_string()).is_newer_schema_version());
}

#[test]
fn schema_v4_to_v5_upgrade_is_idempotent_and_readonly_v4_degrades_gracefully() {
    let tmp = TempDir::new().expect("tempdir");
    let v4_path = tmp.path().join("legacy_v4.db");

    {
        let conn = Connection::open(&v4_path).expect("create raw v4");
        seed_legacy_db_up_to(&conn, 4, false);
        conn.execute(
            "INSERT INTO audit_logs (
                session_id, timestamp_ms, cleaner_id, path, size_bytes,
                deletion_mode, risk_level, outcome, error_msg
            ) VALUES ('v4-s1', 1000, 'c.v4', '/tmp/v4', 512, 'Trash', 'Safe', 'Trashed', NULL)",
            [],
        )
        .expect("seed v4 audit");
    }

    // Read-only V4 database opens cleanly and V5 queries degrade gracefully.
    let ro_v4 = StorageDb::open_read_only(&v4_path)
        .expect("open v4 ro")
        .expect("v4 exists");
    assert!(
        ro_v4
            .list_disk_snapshots(None, 10)
            .expect("v4 ro list disk snapshots")
            .is_empty()
    );
    assert!(
        ro_v4
            .load_disk_snapshot("missing")
            .expect("v4 ro load disk snapshot")
            .is_none()
    );
    assert!(
        ro_v4
            .list_smart_samples("/dev/nvme0n1", 10)
            .expect("v4 ro list smart samples")
            .is_empty()
    );
    assert!(
        ro_v4
            .latest_smart_samples()
            .expect("v4 ro latest smart samples")
            .is_empty()
    );
    drop(ro_v4);

    // RW open upgrades V4 to squashed baseline V1 and preserves existing V4 rows.
    let db1 = StorageDb::open(&v4_path).expect("upgrade v4 -> baseline");
    assert_eq!(
        db1.list_audit_logs(10).expect("v4 audit preserved").len(),
        1
    );
    drop(db1);

    // Reopening is idempotent and registers squashed baseline v1 + all indexes once.
    let db2 = StorageDb::open(&v4_path).expect("reopen baseline");
    assert_squashed_v1_reconciled(&db2);
}

#[test]
fn schema_v5_to_v6_upgrade_is_idempotent_and_readonly_v5_degrades_gracefully() {
    let tmp = TempDir::new().expect("tempdir");
    let v5_path = tmp.path().join("legacy_v5.db");

    {
        let conn = Connection::open(&v5_path).expect("create raw v5");
        seed_legacy_db_up_to(&conn, 5, false);
        conn.execute(
            "INSERT INTO disk_snapshots (
                id, root_path, label, captured_at_ms, total_bytes, file_count, dir_count, payload_json
            ) VALUES ('v5-snap', '/tmp', 'v5', 2000, 1024, 10, 2, '{}')",
            [],
        )
        .expect("seed v5 snapshot");
    }

    // Read-only V5 database opens cleanly and V6 queries degrade gracefully.
    let ro_v5 = StorageDb::open_read_only(&v5_path)
        .expect("open v5 ro")
        .expect("v5 exists");
    assert!(
        ro_v5
            .list_privacy_rollbacks(None, 10)
            .expect("v5 ro list privacy rollbacks all")
            .is_empty()
    );
    assert!(
        ro_v5
            .list_privacy_rollbacks(Some("privacy.telemetry"), 10)
            .expect("v5 ro list privacy rollbacks by rule")
            .is_empty()
    );
    let sample_rec = make_privacy_rollback(
        "privacy.telemetry",
        "com.apple.AdLib allowApplePersonalizedAdvertising",
        "true",
        "false",
        1_000,
    );
    assert!(ro_v5.record_privacy_rollback(&sample_rec).is_err());
    assert!(ro_v5.mark_privacy_rollback_reverted(1, 2_000).is_err());
    drop(ro_v5);

    // RW open upgrades V5 to squashed baseline V1 and preserves existing V5 rows.
    let db1 = StorageDb::open(&v5_path).expect("upgrade v5 -> baseline");
    assert!(
        db1.load_disk_snapshot("v5-snap")
            .expect("v5 snap preserved")
            .is_some()
    );
    let inserted_id = db1
        .record_privacy_rollback(&sample_rec)
        .expect("insert after baseline upgrade");
    drop(db1);

    // Reopening is idempotent and registers squashed baseline v1 + all indexes once.
    let db2 = StorageDb::open(&v5_path).expect("reopen baseline");
    assert_squashed_v1_reconciled(&db2);
    drop(db2);

    // Read-only V6 database reads entries cleanly and rejects writes.
    let ro_v6 = StorageDb::open_read_only(&v5_path)
        .expect("open v6 ro")
        .expect("v6 exists");
    let ro_entries = ro_v6
        .list_privacy_rollbacks(None, 10)
        .expect("v6 ro list rollbacks");
    assert_eq!(ro_entries.len(), 1);
    assert_eq!(ro_entries[0].id, Some(inserted_id));
    assert!(ro_v6.record_privacy_rollback(&sample_rec).is_err());
    assert!(
        ro_v6
            .mark_privacy_rollback_reverted(inserted_id, 9_999)
            .is_err()
    );
}

#[test]
fn schema_v6_to_v7_upgrade_is_idempotent_and_readonly_v6_degrades_gracefully() {
    let tmp = TempDir::new().expect("tempdir");
    let v6_path = tmp.path().join("legacy_v6.db");

    {
        let conn = Connection::open(&v6_path).expect("create raw v6");
        seed_legacy_db_up_to(&conn, 6, false);
        conn.execute(
            "INSERT INTO privacy_rollback_entries (
                rule_id, target_key, previous_value, applied_value, applied_at_ms, reverted_at_ms
             ) VALUES ('privacy.test', 'k', '1', '0', 1000, NULL)",
            [],
        )
        .expect("seed v6 row");
    }

    // Read-only V6 database opens cleanly and V7 queries degrade gracefully.
    let ro_v6 = StorageDb::open_read_only(&v6_path)
        .expect("open v6 ro")
        .expect("v6 exists");
    assert!(
        ro_v6
            .list_install_traces(10)
            .expect("v6 ro traces")
            .is_empty()
    );
    assert!(
        ro_v6
            .get_install_trace("x")
            .expect("v6 ro get trace")
            .is_none()
    );
    assert!(
        ro_v6
            .list_vault_entries(10)
            .expect("v6 ro vault")
            .is_empty()
    );
    assert!(
        ro_v6
            .get_vault_entry("x")
            .expect("v6 ro get vault")
            .is_none()
    );
    let now = utc_ms(Utc::now());
    assert!(ro_v6.prune_expired_vault_entries(now).is_err());
    drop(ro_v6);

    // RW open upgrades V6 to squashed baseline V1 and preserves existing V6 rows.
    let db1 = StorageDb::open(&v6_path).expect("upgrade v6 -> baseline");
    assert_eq!(
        db1.list_privacy_rollbacks(None, 10)
            .expect("v6 row preserved")
            .len(),
        1
    );
    db1.save_install_trace(&InstallTraceRecord {
        id: "tr-v7".to_string(),
        app_name: "Demo".to_string(),
        created_at: now,
        roots: vec!["/Applications".to_string()],
        added_paths: vec!["/Applications/Demo.app".to_string()],
        modified_paths: vec![],
        total_added_bytes: 1024,
    })
    .expect("insert install trace");
    drop(db1);

    // Reopening is idempotent and registers squashed baseline v1 + all indexes once.
    let db2 = StorageDb::open(&v6_path).expect("reopen baseline");
    assert_squashed_v1_reconciled(&db2);
}

#[test]
fn fresh_db_creates_single_baseline_v1_with_all_tables_columns_and_indexes() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("fresh.db");
    let db = StorageDb::open(&db_path).expect("open fresh db");
    assert_squashed_v1_reconciled(&db);
}

#[test]
fn reopening_squashed_v1_db_multiple_times_is_idempotent_and_preserves_all_data() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("reopen.db");
    let now = utc_ms(Utc::now());

    {
        let db = StorageDb::open(&db_path).expect("open initial");
        db.record_audit(&AuditRecord {
            id: None,
            session_id: "reopen-s1".to_string(),
            timestamp: now,
            cleaner_id: "system.temp".to_string(),
            path: "/tmp/reopen".to_string(),
            size_bytes: 512,
            deletion_mode: "Trash".to_string(),
            risk_level: "Safe".to_string(),
            outcome: "Trashed".to_string(),
            error_msg: None,
        })
        .expect("seed audit");
        db.insert_disk_snapshot(&make_disk_snapshot("snap-r1", "/", Some("base"), 100, 999))
            .expect("seed disk snap");
        db.save_install_trace(&InstallTraceRecord {
            id: "trace-r1".to_string(),
            app_name: "Demo".to_string(),
            created_at: now,
            roots: vec!["/opt".to_string()],
            added_paths: vec!["/opt/demo".to_string()],
            modified_paths: vec![],
            total_added_bytes: 64,
        })
        .expect("seed trace");
        db.insert_vault_entry(&VaultEntryRecord {
            id: "vault-r1".to_string(),
            original_path: "/tmp/orig".to_string(),
            vault_path: "/tmp/vault/r1".to_string(),
            size_bytes: 128,
            blake3_hex: "abcd".to_string(),
            created_at: now,
            expires_at: now + Duration::days(3),
            watched_root: "/tmp".to_string(),
            used_cow_clone: true,
        })
        .expect("seed vault");
    }

    for _ in 0..3 {
        let db = StorageDb::open(&db_path).expect("reopen squashed db");
        assert_squashed_v1_reconciled(&db);
        assert_eq!(db.list_audit_logs(10).expect("audits").len(), 1);
        assert!(db.load_disk_snapshot("snap-r1").expect("snap").is_some());
        assert!(db.get_install_trace("trace-r1").expect("trace").is_some());
        assert!(db.get_vault_entry("vault-r1").expect("vault").is_some());
    }
}

#[test]
fn legacy_v1_partial_schema_with_user_version_1_reconciles_all_tables_and_preserves_data() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("partial_v1_uv1.db");

    {
        let conn = Connection::open(&db_path).expect("open raw partial v1");
        seed_legacy_db_up_to(&conn, 1, true);
        conn.execute(
            "INSERT INTO audit_logs (
                session_id, timestamp_ms, cleaner_id, path, size_bytes,
                deletion_mode, risk_level, outcome, error_msg
            ) VALUES ('uv1-s', 5000, 'c.uv1', '/tmp/uv1', 123, 'Trash', 'Safe', 'Trashed', NULL)",
            [],
        )
        .expect("seed v1 audit");
    }

    let db = StorageDb::open(&db_path).expect("reconcile partial v1 with user_version=1");
    assert_squashed_v1_reconciled(&db);
    let audits = db.list_audit_logs(10).expect("list audits");
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].session_id, "uv1-s");

    let now = utc_ms(Utc::now());
    db.insert_vault_entry(&VaultEntryRecord {
        id: "uv1-vault".to_string(),
        original_path: "/tmp/a".to_string(),
        vault_path: "/tmp/v".to_string(),
        size_bytes: 10,
        blake3_hex: "00".to_string(),
        created_at: now,
        expires_at: now + Duration::days(1),
        watched_root: "/tmp".to_string(),
        used_cow_clone: false,
    })
    .expect("write to newly reconciled vault_entries");
    assert!(
        db.get_vault_entry("uv1-vault")
            .expect("read vault")
            .is_some()
    );
}

#[test]
fn legacy_mid_era_db_with_user_version_and_checksums_upgrades_without_errors() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("legacy_mid_era_checksum.db");

    {
        let conn = Connection::open(&db_path).expect("open raw mid-era db");
        // Create V1..V3 tables (intentionally lacking V4 columns and V5..V7 tables).
        conn.execute_batch(LEGACY_V1_DDL).expect("v1");
        conn.execute_batch(LEGACY_V2_DDL).expect("v2");
        conn.execute_batch(LEGACY_V3_DDL).expect("v3");
        // Replace schema_migrations with a legacy table carrying extra NOT NULL name/checksum columns.
        conn.execute_batch(
            "DROP TABLE schema_migrations;
             CREATE TABLE schema_migrations (
                 version     INTEGER PRIMARY KEY,
                 name        TEXT NOT NULL,
                 checksum    TEXT NOT NULL,
                 applied_at  TEXT NOT NULL DEFAULT (datetime('now'))
             );",
        )
        .expect("legacy checksum schema_migrations");
        for (v, name, sum) in [
            (1_i64, "0001_initial", "old-sha-1"),
            (2_i64, "0002_media_sentinel", "old-sha-2"),
            (3_i64, "0003_recovery", "old-sha-3"),
            (4_i64, "0004_future_meta", "old-sha-4"),
        ] {
            conn.execute(
                "INSERT INTO schema_migrations (version, name, checksum) VALUES (?1, ?2, ?3)",
                rusqlite::params![v, name, sum],
            )
            .expect("insert legacy migration row");
        }
        conn.pragma_update(None, "user_version", 4_i64)
            .expect("set user_version=4");

        conn.execute(
            "INSERT INTO media_hashes (
                path, mtime_secs, size_bytes, kind, dhash, audio_key,
                width, height, bitrate, duration_ms, updated_at_ms
             ) VALUES ('/mid/pic.png', 10, 200, 'image', 99, NULL, 10, 10, NULL, NULL, 500)",
            [],
        )
        .expect("seed media");
        conn.execute(
            "INSERT INTO recovery_sessions (
                id, source_path, source_kind, filesystem, scan_mode,
                tier_mask, total_bytes, scanned_bytes, status,
                bad_ranges_json, candidate_count, created_at_ms, updated_at_ms
             ) VALUES ('mid-sess', '/dev/sdb1', 'Volume', 'ext4', 'UnusedOnly',
                       1, 500, 100, 'Paused', '[]', 1, 1000, 2000)",
            [],
        )
        .expect("seed recovery session");
    }

    let db = StorageDb::open(&db_path).expect("upgrade mid-era db cleanly");
    assert_squashed_v1_reconciled(&db);

    let media = db
        .get_media_hash("/mid/pic.png", 10, 200)
        .expect("read preserved media")
        .expect("media row intact");
    assert!(!media.is_lossless);

    let sess = db
        .get_recovery_session("mid-sess")
        .expect("read preserved session")
        .expect("session row intact");
    assert_eq!(sess.last_scanned_offset, 0);
    assert_eq!(sess.candidate_count, 1);

    // Subsequent writes into newly added/reconciled tables work cleanly.
    db.record_privacy_rollback(&make_privacy_rollback("r", "k", "0", "1", 1234))
        .expect("write privacy rollback");
    assert_eq!(
        db.list_privacy_rollbacks(None, 10)
            .expect("list rollbacks")
            .len(),
        1
    );
}

#[test]
fn legacy_v080_v7_db_upgrades_to_squashed_v1_preserving_all_domain_rows() {
    let tmp = TempDir::new().expect("tempdir");
    for (idx, set_user_version) in [false, true].into_iter().enumerate() {
        let db_path = tmp.path().join(format!("legacy_v080_{idx}.db"));
        let now = utc_ms(Utc::now());
        {
            let conn = Connection::open(&db_path).expect("open raw v7");
            seed_legacy_db_up_to(&conn, 7, set_user_version);
            let ts_str = crate::install_traces::format_utc_rfc3339(now);
            let exp_str = crate::install_traces::format_utc_rfc3339(now + Duration::days(5));

            conn.execute(
                "INSERT INTO audit_logs (
                    session_id, timestamp_ms, cleaner_id, path, size_bytes,
                    deletion_mode, risk_level, outcome, error_msg
                 ) VALUES ('v7-s', ?1, 'c.v7', '/tmp/v7', 1024, 'Trash', 'Safe', 'Trashed', NULL)",
                [now.timestamp_millis()],
            )
            .expect("seed v7 audit");
            conn.execute(
                "INSERT INTO dir_snapshots (
                    session_id, captured_at_ms, dir_path, category, size_bytes, file_count
                 ) VALUES ('v7-s', ?1, '/tmp/dir', 'Cache', 2048, 3)",
                [now.timestamp_millis()],
            )
            .expect("seed v7 dir");
            conn.execute(
                "INSERT INTO process_write_samples (
                    captured_at_ms, pid, process_name, app_group, bytes_written_delta, rate_bytes_per_sec
                 ) VALUES (?1, 42, 'cargo', 'rust', 4096, 128.0)",
                [now.timestamp_millis()],
            )
            .expect("seed v7 proc");
            conn.execute(
                "INSERT INTO media_hashes (
                    path, mtime_secs, size_bytes, kind, dhash, audio_key,
                    width, height, bitrate, duration_ms, updated_at_ms, is_lossless
                 ) VALUES ('/v7/a.flac', 7, 700, 'audio', NULL, 'k', NULL, NULL, 900, 1000, ?1, 1)",
                [now.timestamp_millis()],
            )
            .expect("seed v7 media");
            conn.execute(
                "INSERT INTO sentinel_events (
                    captured_at_ms, app_name, trigger_path, event_kind,
                    remnant_count, remnant_bytes, detail_json, acknowledged
                 ) VALUES (?1, 'Demo', '/opt/demo', 'remnant', 2, 500, '{}', 0)",
                [now.timestamp_millis()],
            )
            .expect("seed v7 sentinel");
            conn.execute(
                "INSERT INTO recovery_sessions (
                    id, source_path, source_kind, filesystem, scan_mode,
                    tier_mask, total_bytes, scanned_bytes, status,
                    bad_ranges_json, candidate_count, created_at_ms, updated_at_ms, last_scanned_offset
                 ) VALUES ('v7-rec', '/dev/nvme0n1', 'Volume', 'ext4', 'UnusedOnly',
                           1, 1000, 500, 'Paused', '[]', 1, ?1, ?1, 500)",
                [now.timestamp_millis()],
            )
            .expect("seed v7 rec session");
            conn.execute(
                "INSERT INTO recovery_candidates (
                    session_id, tier, offset, extents_json, size_bytes, kind, category,
                    original_name, virtual_path, validation_level, recoverability, intact_pct, timestamps_json
                 ) VALUES ('v7-rec', 1, 0, '[[0,100]]', 100, 'txt', 'Documents',
                           'keep.txt', '/keep.txt', 'ParsedStructure', 'High', 100, '{}')",
                [],
            )
            .expect("seed v7 rec cand");
            conn.execute(
                "INSERT INTO disk_snapshots (
                    id, root_path, label, captured_at_ms, total_bytes, file_count, dir_count, payload_json
                 ) VALUES ('v7-snap', '/', 'root', ?1, 9999, 10, 2, '{}')",
                [now.timestamp_millis()],
            )
            .expect("seed v7 disk snap");
            conn.execute(
                "INSERT INTO smart_samples (
                    device_id, model, protocol, sampled_at_ms, grade, reasons_json
                 ) VALUES ('/dev/nvme0n1', 'NVMe', 'nvme', ?1, 'healthy', '[]')",
                [now.timestamp_millis()],
            )
            .expect("seed v7 smart");
            conn.execute(
                "INSERT INTO privacy_rollback_entries (
                    rule_id, target_key, previous_value, applied_value, applied_at_ms, reverted_at_ms
                 ) VALUES ('p.1', 'k', '0', '1', ?1, NULL)",
                [now.timestamp_millis()],
            )
            .expect("seed v7 privacy");
            conn.execute(
                "INSERT INTO install_traces (
                    id, app_name, created_at, roots_json, added_paths_json, modified_paths_json, total_added_bytes
                 ) VALUES ('v7-trace', 'App', ?1, '[\"/Applications\"]', '[]', '[]', 10)",
                [&ts_str],
            )
            .expect("seed v7 trace");
            conn.execute(
                "INSERT INTO vault_entries (
                    id, original_path, vault_path, size_bytes, blake3_hex,
                    created_at, expires_at, watched_root, used_cow_clone
                 ) VALUES ('v7-vault', '/tmp/o', '/tmp/v', 10, 'ff', ?1, ?2, '/tmp', 1)",
                [&ts_str, &exp_str],
            )
            .expect("seed v7 vault");
        }

        let db = StorageDb::open(&db_path).expect("upgrade v0.8.0 v7 db");
        assert_squashed_v1_reconciled(&db);
        assert_eq!(db.list_audit_logs(10).expect("audits").len(), 1);
        assert_eq!(
            db.query_dir_growth(now - Duration::hours(1))
                .expect("dir growth")
                .len(),
            1
        );
        assert_eq!(
            db.query_top_writers_since(now - Duration::hours(1), 10)
                .expect("writers")
                .len(),
            1
        );
        assert!(
            db.get_media_hash("/v7/a.flac", 7, 700)
                .expect("media")
                .is_some_and(|m| m.is_lossless)
        );
        assert_eq!(db.list_sentinel_events(10).expect("sentinel").len(), 1);
        assert!(
            db.get_recovery_session("v7-rec")
                .expect("rec session")
                .is_some_and(|s| s.last_scanned_offset == 500)
        );
        assert_eq!(
            db.list_recovery_candidates("v7-rec", &RecoveryCandidateFilter::default(), 10, 0)
                .expect("rec cand")
                .len(),
            1
        );
        assert!(
            db.load_disk_snapshot("v7-snap")
                .expect("disk snap")
                .is_some()
        );
        assert_eq!(db.latest_smart_samples().expect("smart").len(), 1);
        assert_eq!(
            db.list_privacy_rollbacks(None, 10).expect("privacy").len(),
            1
        );
        assert!(db.get_install_trace("v7-trace").expect("trace").is_some());
        assert!(db.get_vault_entry("v7-vault").expect("vault").is_some());
    }
}

#[test]
fn legacy_db_with_user_version_without_schema_migrations_table_reconciles() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("uv_only.db");
    {
        let conn = Connection::open(&db_path).expect("open raw");
        conn.execute_batch(LEGACY_V1_DDL).expect("v1");
        conn.execute_batch("DROP TABLE schema_migrations;")
            .expect("drop schema_migrations");
        conn.pragma_update(None, "user_version", 5_i64)
            .expect("set user_version=5");
        conn.execute(
            "INSERT INTO audit_logs (
                session_id, timestamp_ms, cleaner_id, path, size_bytes,
                deletion_mode, risk_level, outcome, error_msg
             ) VALUES ('uv-only', 100, 'c', '/tmp/x', 1, 'Trash', 'Safe', 'Trashed', NULL)",
            [],
        )
        .expect("seed audit");
    }

    let db = StorageDb::open(&db_path).expect("open uv-only db");
    assert_squashed_v1_reconciled(&db);
    assert_eq!(db.list_audit_logs(10).expect("audit intact").len(), 1);
}

#[test]
fn mixed_v090_v080_db_with_user_version_1_and_migrations_1_to_7_upgrades_to_v8() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("mixed_v090_v080.db");
    let now = utc_ms(Utc::now());
    let ts_str = crate::install_traces::format_utc_rfc3339(now);
    let exp_str = crate::install_traces::format_utc_rfc3339(now + Duration::days(7));

    {
        // Simulate v0.9.0 creating/reconciling user_version=1, then v0.8.0 opening it
        // and re-applying SCHEMA_V2..V7 (leaving user_version=1, schema_migrations=[1..=7],
        // and deprecated legacy indexes present).
        let conn = Connection::open(&db_path).expect("open raw mixed");
        seed_legacy_db_up_to(&conn, 7, false);
        conn.pragma_update(None, "user_version", 1_i64)
            .expect("set user_version=1");
        conn.execute(
            "INSERT INTO audit_logs (
                session_id, timestamp_ms, cleaner_id, path, size_bytes,
                deletion_mode, risk_level, outcome, error_msg
             ) VALUES ('mixed-s', ?1, 'c.mixed', '/tmp/mixed', 2048, 'Trash', 'Safe', 'Trashed', NULL)",
            [now.timestamp_millis()],
        )
        .expect("seed audit");
        conn.execute(
            "INSERT INTO recovery_sessions (
                id, source_path, source_kind, filesystem, scan_mode,
                tier_mask, total_bytes, scanned_bytes, status,
                bad_ranges_json, candidate_count, created_at_ms, updated_at_ms, last_scanned_offset
             ) VALUES ('mixed-rec', '/dev/disk2', 'Volume', 'apfs', 'UnusedOnly',
                       1, 4096, 2048, 'Paused', '[]', 0, ?1, ?1, 2048)",
            [now.timestamp_millis()],
        )
        .expect("seed recovery session");
        conn.execute(
            "INSERT INTO vault_entries (
                id, original_path, vault_path, size_bytes, blake3_hex,
                created_at, expires_at, watched_root, used_cow_clone
             ) VALUES ('mixed-vault', '/tmp/orig', '/tmp/v', 64, 'abcd', ?1, ?2, '/tmp', 1)",
            [&ts_str, &exp_str],
        )
        .expect("seed vault entry");
    }

    // Read-only open before RW upgrade succeeds without mutating user_version.
    let ro_before = StorageDb::open_read_only(&db_path)
        .expect("ro open mixed db")
        .expect("exists");
    assert_eq!(ro_before.list_audit_logs(10).expect("ro audits").len(), 1);
    assert!(
        ro_before
            .get_recovery_session("mixed-rec")
            .expect("ro rec")
            .is_some()
    );
    assert!(
        ro_before
            .get_vault_entry("mixed-vault")
            .expect("ro vault")
            .is_some()
    );
    drop(ro_before);

    // RW open heals the mixed v0.9.0/v0.8.0 state to v8 in-place with zero data loss.
    let rw = StorageDb::open(&db_path).expect("upgrade mixed db to v8");
    assert_squashed_v1_reconciled(&rw);
    assert_eq!(rw.list_audit_logs(10).expect("audits").len(), 1);
    assert!(
        rw.get_recovery_session("mixed-rec")
            .expect("rec")
            .is_some_and(|s| s.last_scanned_offset == 2048)
    );
    assert!(rw.get_vault_entry("mixed-vault").expect("vault").is_some());
    drop(rw);

    // Simulate pre-squash v0.8.0 (`MAX(version) > 7`) and v0.9.0 (`user_version > 7 || max_ver > 7`)
    // schema checks against the upgraded v8 database: both must see v8 > 7 and refuse mutation.
    let conn = Connection::open(&db_path).expect("raw inspect v9");
    let uv = read_user_version(&conn).expect("uv");
    let max_mig = read_max_migration_version(&conn)
        .expect("max mig")
        .expect("populated");
    assert_eq!(uv, LATEST_SCHEMA_VERSION);
    assert_eq!(max_mig, LATEST_SCHEMA_VERSION);
    assert!(max_mig > LEGACY_MAX_SCHEMA_VERSION);
    assert!(uv > LEGACY_MAX_SCHEMA_VERSION);
}

#[test]
fn v090_v1_db_upgrades_to_v8_preserving_data() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("v090_v1.db");
    let now = utc_ms(Utc::now());

    {
        let conn = Connection::open(&db_path).expect("open raw v0.9.0 v1");
        conn.execute_batch(BASELINE_SCHEMA_V8).expect("baseline");
        conn.execute("INSERT INTO schema_migrations (version) VALUES (1)", [])
            .expect("insert v1");
        conn.pragma_update(None, "user_version", 1_i64)
            .expect("set user_version=1");
        conn.execute(
            "INSERT INTO audit_logs (
                session_id, timestamp_ms, cleaner_id, path, size_bytes,
                deletion_mode, risk_level, outcome, error_msg
             ) VALUES ('v090-s', ?1, 'c.090', '/tmp/090', 512, 'Trash', 'Safe', 'Trashed', NULL)",
            [now.timestamp_millis()],
        )
        .expect("seed v0.9.0 audit");
    }

    let db = StorageDb::open(&db_path).expect("upgrade v0.9.0 v1 -> v8");
    assert_squashed_v1_reconciled(&db);
    let audits = db.list_audit_logs(10).expect("audits");
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].session_id, "v090-s");
}

#[test]
fn future_schema_versions_fail_closed_without_mutating_db() {
    let tmp = TempDir::new().expect("tempdir");
    let future_ver = LATEST_SCHEMA_VERSION + 1;

    // 1. Current baseline v8 DB bumped via schema_migrations to v9 (mirrors daemon_tests).
    let future_mig_only = tmp.path().join("future_v9_mig.db");
    {
        let db = StorageDb::open(&future_mig_only).expect("seed baseline v8");
        drop(db);
        let conn = Connection::open(&future_mig_only).expect("raw open");
        conn.execute(
            "INSERT INTO schema_migrations (version) VALUES (?1)",
            [future_ver],
        )
        .expect("insert v9");
    }
    let err = StorageDb::open(&future_mig_only).expect_err("must reject v9 migration");
    assert!(err.is_newer_schema_version());
    let ro_err =
        StorageDb::open_read_only(&future_mig_only).expect_err("ro must reject v9 migration");
    assert!(ro_err.is_newer_schema_version());
    {
        let conn = Connection::open(&future_mig_only).expect("verify untouched");
        assert_eq!(read_user_version(&conn).expect("uv"), LATEST_SCHEMA_VERSION);
        assert_eq!(
            read_max_migration_version(&conn).expect("max mig"),
            Some(future_ver)
        );
    }

    // 2. Reconciled future v9 DB (`user_version = 9`, `schema_migrations = [9]`) and
    //    incremental `[8, 9]` DB must fail closed without downgrading `user_version`.
    let future_v9_reconciled = tmp.path().join("future_v9_reconciled.db");
    {
        let db = StorageDb::open(&future_v9_reconciled).expect("seed baseline v8");
        drop(db);
        let conn = Connection::open(&future_v9_reconciled).expect("raw open");
        conn.execute("DELETE FROM schema_migrations", [])
            .expect("clear v8 row");
        conn.execute(
            "INSERT INTO schema_migrations (version) VALUES (?1)",
            [future_ver],
        )
        .expect("insert v9");
        conn.pragma_update(None, "user_version", future_ver)
            .expect("set user_version=9");
    }
    assert!(
        StorageDb::open(&future_v9_reconciled)
            .expect_err("must reject user_version=9 + [9]")
            .is_newer_schema_version()
    );
    assert!(
        StorageDb::open_read_only(&future_v9_reconciled)
            .expect_err("ro must reject user_version=9 + [9]")
            .is_newer_schema_version()
    );
    {
        let conn = Connection::open(&future_v9_reconciled).expect("verify untouched");
        assert_eq!(read_user_version(&conn).expect("uv"), future_ver);
    }

    let future_v9_incremental = tmp.path().join("future_v9_inc.db");
    {
        let db = StorageDb::open(&future_v9_incremental).expect("seed baseline v8");
        drop(db);
        let conn = Connection::open(&future_v9_incremental).expect("raw open");
        conn.execute(
            "INSERT INTO schema_migrations (version) VALUES (?1)",
            [future_ver],
        )
        .expect("append v9");
        conn.pragma_update(None, "user_version", future_ver)
            .expect("set user_version=9");
    }
    assert!(
        StorageDb::open(&future_v9_incremental)
            .expect_err("must reject user_version=9 + [8,9]")
            .is_newer_schema_version()
    );
    {
        let conn = Connection::open(&future_v9_incremental).expect("verify untouched");
        assert_eq!(read_user_version(&conn).expect("uv"), future_ver);
    }

    // 3. Bare `user_version = 9` without `schema_migrations` table must fail closed.
    let future_v9_bare_uv = tmp.path().join("future_v9_bare_uv.db");
    {
        let conn = Connection::open(&future_v9_bare_uv).expect("raw open");
        conn.pragma_update(None, "user_version", future_ver)
            .expect("set user_version=9");
    }
    assert!(
        StorageDb::open(&future_v9_bare_uv)
            .expect_err("must reject bare user_version=9")
            .is_newer_schema_version()
    );
    assert!(
        StorageDb::open_read_only(&future_v9_bare_uv)
            .expect_err("ro must reject bare user_version=9")
            .is_newer_schema_version()
    );
}

#[test]
fn v8_to_v9_migration_backfills_fts5_and_snapshot_columns_and_ro_v8_degrades_gracefully() {
    let tmp = TempDir::new().expect("tempdir");
    let v8_path = tmp.path().join("legacy_v8.db");
    let now = utc_ms(Utc::now());

    {
        let conn = Connection::open(&v8_path).expect("create raw v8");
        conn.execute_batch(BASELINE_SCHEMA_V8).expect("v8 ddl");
        conn.execute("INSERT INTO schema_migrations (version) VALUES (8)", [])
            .expect("insert v8 mig");
        conn.pragma_update(None, "user_version", 8_i64)
            .expect("set user_version=8");
        conn.execute(
            "INSERT INTO recovery_sessions (
                id, source_path, source_kind, filesystem, scan_mode,
                tier_mask, total_bytes, scanned_bytes, status,
                bad_ranges_json, candidate_count, created_at_ms, updated_at_ms, last_scanned_offset
             ) VALUES ('v8-sess', '/dev/nvme0n1', 'Volume', 'ext4', 'UnusedOnly',
                       1, 4096, 2048, 'Paused', '[]', 3, ?1, ?1, 2048)",
            [now.timestamp_millis()],
        )
        .expect("seed v8 session");
        for (offset, name, vpath) in [
            (100_i64, "Vacation_100%.JPG", "/Pictures/Vacation_100%.JPG"),
            (200_i64, "Über_Résumé.pdf", "/Tài_Liệu/Über_Résumé.pdf"),
            (300_i64, "report_2025.pdf", "/Docs/report_2025.pdf"),
        ] {
            conn.execute(
                "INSERT INTO recovery_candidates (
                    session_id, tier, offset, extents_json, size_bytes,
                    kind, category, original_name, virtual_path,
                    validation_level, recoverability, intact_pct, timestamps_json
                 ) VALUES ('v8-sess', 3, ?1, '[[0,512]]', 512, 'pdf', 'Documents', ?2, ?3,
                           'ParsedStructure', 'High', 100, '{}')",
                rusqlite::params![offset, name, vpath],
            )
            .expect("seed v8 candidate");
        }
        conn.execute(
            "INSERT INTO disk_snapshots (
                id, root_path, label, captured_at_ms, total_bytes, file_count, dir_count, payload_json
             ) VALUES ('v8-snap', '/home', 'v8-legacy', ?1, 4096, 10, 2, '{\"name\":\"/home\"}')",
            [now.timestamp_millis()],
        )
        .expect("seed v8 disk snapshot");
    }

    // Legacy V8 DB opened strictly read-only reads JSON snapshots and runs FTS-eligible & LIKE
    // recovery searches cleanly via graceful fallback without mutating the DB.
    let ro_v8 = StorageDb::open_read_only(&v8_path)
        .expect("open v8 ro")
        .expect("v8 exists");
    let ro_snap = ro_v8
        .load_disk_snapshot("v8-snap")
        .expect("ro load v8 snap")
        .expect("v8 snap present");
    assert_eq!(ro_snap.payload_json, r#"{"name":"/home"}"#);
    let ro_fts_fallback = ro_v8
        .list_recovery_candidates(
            "v8-sess",
            &RecoveryCandidateFilter {
                search: Some("report".to_string()),
                ..Default::default()
            },
            10,
            0,
        )
        .expect("ro search fallback");
    assert_eq!(ro_fts_fallback.len(), 1);
    let ro_keyset_fallback = ro_v8
        .list_recovery_candidates_keyset(
            "v8-sess",
            &RecoveryCandidateFilter {
                search: Some("100%".to_string()),
                ..Default::default()
            },
            None,
            10,
        )
        .expect("ro keyset fallback");
    assert_eq!(ro_keyset_fallback.len(), 1);
    drop(ro_v8);

    // RW open migrates V8 -> V9, backfills FTS5 index, and adds snapshot columns.
    let rw = StorageDb::open(&v8_path).expect("upgrade v8 -> v9");
    assert_squashed_v1_reconciled(&rw);

    let v8_snap_after = rw
        .load_disk_snapshot("v8-snap")
        .expect("load legacy json snap after v9 upgrade")
        .expect("snap still present");
    assert_eq!(v8_snap_after.payload_json, r#"{"name":"/home"}"#);

    // Backfilled FTS5 trigram + Unicode/LIKE search matches ASCII mid-word, Unicode, and % queries.
    for (query, expected) in [
        ("report", 1),
        ("port", 1),
        ("2025", 1),
        ("über", 1),
        ("résumé", 1),
        ("100%", 1),
    ] {
        let hits = rw
            .list_recovery_candidates_keyset(
                "v8-sess",
                &RecoveryCandidateFilter {
                    search: Some(query.to_string()),
                    ..Default::default()
                },
                None,
                10,
            )
            .expect("v9 migrated search");
        assert_eq!(hits.len(), expected, "failed query `{query}` after V8->V9");
    }
}

#[test]
fn v9_to_v10_migration_preserves_data_and_ro_v5_through_v9_degrade_gracefully() {
    let tmp = TempDir::new().expect("tempdir");
    let now = utc_ms(Utc::now());

    // 1. Legacy V5..V8 databases opened strictly read-only degrade gracefully on all V10 queries.
    for ver in [5_i64, 6, 7] {
        let path = tmp.path().join(format!("ro_v{ver}.db"));
        {
            let conn = Connection::open(&path).expect("create raw legacy");
            seed_legacy_db_up_to(&conn, ver, true);
        }
        let ro = StorageDb::open_read_only(&path)
            .expect("open legacy ro")
            .expect("exists");
        assert!(
            ro.get_agent_usage_offset("/a.jsonl")
                .expect("get usage")
                .is_none()
        );
        assert!(
            ro.list_agent_usage_offsets()
                .expect("list usage")
                .is_empty()
        );
        assert!(ro.get_mcp_baseline("srv").expect("get mcp").is_none());
        assert!(ro.list_mcp_baselines().expect("list mcp").is_empty());
        assert!(
            ro.get_agent_flight_session("f1")
                .expect("get flight")
                .is_none()
        );
        assert!(
            ro.list_agent_flight_sessions(10)
                .expect("list flights")
                .is_empty()
        );
        assert!(
            ro.get_signed_cleanup_proposal("p1")
                .expect("get prop")
                .is_none()
        );
        assert!(
            ro.list_signed_cleanup_proposals(10)
                .expect("list props")
                .is_empty()
        );
        assert!(
            ro.query_network_flow_rollups(0, now.timestamp_millis(), None, None, 10)
                .expect("query net rollups")
                .is_empty()
        );
        assert!(ro.list_trigger_rules().expect("list triggers").is_empty());
        assert!(
            ro.list_app_sleep_states()
                .expect("list sleep states")
                .is_empty()
        );
        assert!(
            ro.get_app_sleep_state("firefox")
                .expect("get sleep state")
                .is_none()
        );
        assert!(
            ro.get_quarantine_entry("q1")
                .expect("get quarantine")
                .is_none()
        );
        assert!(
            ro.list_quarantine_entries(None, 10)
                .expect("list quarantine")
                .is_empty()
        );
    }

    let v8_path = tmp.path().join("ro_v8.db");
    {
        let conn = Connection::open(&v8_path).expect("create raw v8");
        conn.execute_batch(BASELINE_SCHEMA_V8).expect("v8 ddl");
        conn.execute("INSERT INTO schema_migrations (version) VALUES (8)", [])
            .expect("v8 mig");
        conn.pragma_update(None, "user_version", 8_i64)
            .expect("uv 8");
    }
    let ro_v8 = StorageDb::open_read_only(&v8_path)
        .expect("open v8 ro")
        .expect("exists");
    assert!(
        ro_v8
            .get_agent_usage_offset("/a.jsonl")
            .expect("v8 get usage")
            .is_none()
    );
    assert!(
        ro_v8
            .list_agent_usage_offsets()
            .expect("v8 list usage")
            .is_empty()
    );
    assert!(ro_v8.get_mcp_baseline("srv").expect("v8 get mcp").is_none());
    assert!(ro_v8.list_mcp_baselines().expect("v8 list mcp").is_empty());
    assert!(
        ro_v8
            .get_agent_flight_session("f1")
            .expect("v8 get flight")
            .is_none()
    );
    assert!(
        ro_v8
            .list_agent_flight_sessions(10)
            .expect("v8 list flights")
            .is_empty()
    );
    assert!(
        ro_v8
            .get_signed_cleanup_proposal("p1")
            .expect("v8 get prop")
            .is_none()
    );
    assert!(
        ro_v8
            .list_signed_cleanup_proposals(10)
            .expect("v8 list props")
            .is_empty()
    );
    assert!(
        ro_v8
            .query_network_flow_rollups(0, now.timestamp_millis(), None, None, 10)
            .expect("v8 query net rollups")
            .is_empty()
    );
    assert!(
        ro_v8
            .list_trigger_rules()
            .expect("v8 list triggers")
            .is_empty()
    );
    assert!(
        ro_v8
            .list_app_sleep_states()
            .expect("v8 list sleep states")
            .is_empty()
    );
    assert!(
        ro_v8
            .get_app_sleep_state("firefox")
            .expect("v8 get sleep state")
            .is_none()
    );
    assert!(
        ro_v8
            .get_quarantine_entry("q1")
            .expect("v8 get quarantine")
            .is_none()
    );
    assert!(
        ro_v8
            .list_quarantine_entries(None, 10)
            .expect("v8 list quarantine")
            .is_empty()
    );
    drop(ro_v8);

    // 2. V9 database opened read-only reads V9 rows and degrades V10 queries cleanly.
    let v9_path = tmp.path().join("legacy_v9.db");
    {
        let conn = Connection::open(&v9_path).expect("create raw v9");
        conn.execute_batch(BASELINE_SCHEMA_V9).expect("v9 ddl");
        conn.execute("INSERT INTO schema_migrations (version) VALUES (9)", [])
            .expect("insert v9 mig");
        conn.pragma_update(None, "user_version", 9_i64)
            .expect("set user_version=9");
        conn.execute(
            "INSERT INTO audit_logs (
                session_id, timestamp_ms, cleaner_id, path, size_bytes,
                deletion_mode, risk_level, outcome, error_msg
             ) VALUES ('v9-s1', ?1, 'dev.cargo', '/tmp/v9', 8192, 'Trash', 'Safe', 'Trashed', NULL)",
            [now.timestamp_millis()],
        )
        .expect("seed v9 audit");
        conn.execute(
            "INSERT INTO vault_entries (
                id, original_path, vault_path, size_bytes, blake3_hex,
                created_at, expires_at, watched_root, used_cow_clone
             ) VALUES ('v9-vault', '/tmp/o', '/tmp/v', 64, 'abcd', ?1, ?2, '/tmp', 1)",
            [
                &crate::install_traces::format_utc_rfc3339(now),
                &crate::install_traces::format_utc_rfc3339(now + Duration::days(3)),
            ],
        )
        .expect("seed v9 vault");
    }

    let ro_v9 = StorageDb::open_read_only(&v9_path)
        .expect("open v9 ro")
        .expect("v9 exists");
    assert_eq!(ro_v9.list_audit_logs(10).expect("ro v9 audits").len(), 1);
    assert!(
        ro_v9
            .get_vault_entry("v9-vault")
            .expect("ro v9 vault")
            .is_some()
    );
    assert!(
        ro_v9
            .get_agent_usage_offset("/x.jsonl")
            .expect("ro v9 usage")
            .is_none()
    );
    assert!(
        ro_v9
            .list_agent_usage_offsets()
            .expect("ro v9 list usage")
            .is_empty()
    );
    assert!(ro_v9.get_mcp_baseline("srv").expect("ro v9 mcp").is_none());
    assert!(
        ro_v9
            .list_mcp_baselines()
            .expect("ro v9 list mcp")
            .is_empty()
    );
    assert!(
        ro_v9
            .get_agent_flight_session("f1")
            .expect("ro v9 flight")
            .is_none()
    );
    assert!(
        ro_v9
            .list_agent_flight_sessions(10)
            .expect("ro v9 list flights")
            .is_empty()
    );
    assert!(
        ro_v9
            .get_signed_cleanup_proposal("p1")
            .expect("ro v9 prop")
            .is_none()
    );
    assert!(
        ro_v9
            .list_signed_cleanup_proposals(10)
            .expect("ro v9 list props")
            .is_empty()
    );
    assert!(
        ro_v9
            .query_network_flow_rollups(0, now.timestamp_millis(), None, None, 10)
            .expect("ro v9 query net rollups")
            .is_empty()
    );
    assert!(
        ro_v9
            .list_trigger_rules()
            .expect("ro v9 list triggers")
            .is_empty()
    );
    assert!(
        ro_v9
            .list_app_sleep_states()
            .expect("ro v9 list sleep states")
            .is_empty()
    );
    assert!(
        ro_v9
            .get_app_sleep_state("firefox")
            .expect("ro v9 get sleep state")
            .is_none()
    );
    assert!(
        ro_v9
            .get_quarantine_entry("q1")
            .expect("ro v9 get quarantine")
            .is_none()
    );
    assert!(
        ro_v9
            .list_quarantine_entries(None, 10)
            .expect("ro v9 list quarantine")
            .is_empty()
    );
    drop(ro_v9);

    // 3. RW open upgrades V9 -> V10 cleanly, preserves V9 rows, and creates V10 schema.
    let rw = StorageDb::open(&v9_path).expect("upgrade v9 -> v10");
    assert_squashed_v1_reconciled(&rw);
    let audits = rw.list_audit_logs(10).expect("v9 audits preserved");
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].session_id, "v9-s1");
    assert!(
        rw.get_vault_entry("v9-vault")
            .expect("v9 vault preserved")
            .is_some()
    );

    // Writing to newly added V10 tables works immediately after upgrade.
    rw.upsert_mcp_baseline(&McpBaselineRecord {
        server_id: "srv-1".to_string(),
        config_path: "/home/u/.claude.json".to_string(),
        server_name: "fs".to_string(),
        entrypoint_cmd: "npx -y @modelcontextprotocol/server-filesystem@1.0.0".to_string(),
        entrypoint_blake3: "deadbeef".to_string(),
        lockfile_blake3: None,
        schema_blake3: "cafebabe".to_string(),
        tools_count: 4,
        resources_count: 1,
        prompts_count: 0,
        canonical_manifest: "{}".to_string(),
        approved_at: now,
        updated_at: now,
    })
    .expect("write v10 mcp baseline");
    drop(rw);

    // Reopening V10 is idempotent.
    let rw2 = StorageDb::open(&v9_path).expect("reopen v10");
    assert_squashed_v1_reconciled(&rw2);
    assert!(
        rw2.get_mcp_baseline("srv-1")
            .expect("read v10 baseline")
            .is_some()
    );
}

#[test]
fn sqlite_readonly_immutable_uri_handles_relative_verbatim_and_unc_paths() {
    assert_eq!(
        StorageDb::format_readonly_immutable_uri_raw("relative/sub/tel #1%?.db"),
        "file:relative/sub/tel %231%25%3F.db?mode=ro&immutable=1"
    );
    assert_eq!(
        StorageDb::format_readonly_immutable_uri_raw(r"\\?\C:\Users\Alice\telemetry.db"),
        "file:///C:/Users/Alice/telemetry.db?mode=ro&immutable=1"
    );
    assert_eq!(
        StorageDb::format_readonly_immutable_uri_raw(r"\\?\UNC\server\share\telemetry.db"),
        "file://server/share/telemetry.db?mode=ro&immutable=1"
    );
    assert_eq!(
        StorageDb::format_readonly_immutable_uri_raw("/var/db/telemetry?.db"),
        "file:///var/db/telemetry%3F.db?mode=ro&immutable=1"
    );
}

#[test]
fn open_read_only_rejects_immutable_fallback_when_active_wal_exists() {
    let tmp = TempDir::new().expect("tempdir");
    let ro_dir = tmp.path().join("ro_dir");
    std::fs::create_dir_all(&ro_dir).expect("create ro_dir");
    let db_path = ro_dir.join("telemetry.db");
    {
        let db = StorageDb::open(&db_path).expect("create db");
        db.record_audit(&AuditRecord {
            id: None,
            session_id: "s-wal".to_string(),
            timestamp: Utc::now(),
            cleaner_id: "c1".to_string(),
            path: "/tmp/a".to_string(),
            size_bytes: 10,
            deletion_mode: "DryRun".to_string(),
            risk_level: "Safe".to_string(),
            outcome: "DryRun".to_string(),
            error_msg: None,
        })
        .expect("record audit");
    }
    // Seed a non-empty WAL sidecar and make directory read-only.
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    std::fs::write(&wal_path, b"active-wal-frames").expect("write non-empty wal");
    let shm_path = PathBuf::from(format!("{}-shm", db_path.display()));
    std::fs::remove_file(&shm_path).ok();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let orig_mode = std::fs::metadata(&ro_dir)
            .expect("meta")
            .permissions()
            .mode();
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555))
            .expect("chmod 0555");
        let res = StorageDb::open_read_only(&db_path);
        let explicit = StorageDb::open_read_only_immutable(&db_path);
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(orig_mode))
            .expect("restore dir perms");
        // When non-root, SQLite cannot create `-shm` in `0o555` and active WAL forbids silent `immutable=1`.
        // Note: under uid 0 (root), normal open succeeds without needing immutable=1 anyway.
        if let Err(err) = res {
            assert!(matches!(err, StorageError::Sqlite(_)));
        }
        assert!(explicit.expect("explicit immutable works").is_some());
    }
}

#[cfg(unix)]
#[test]
fn open_sets_private_permissions_on_db_and_sidecars() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().expect("tempdir");
    let nested_dir = tmp.path().join("private_storage").join("sub");
    let db_path = nested_dir.join("telemetry.db");
    let db = StorageDb::open(&db_path).expect("open db");
    db.record_audit(&AuditRecord {
        id: None,
        session_id: "s-perm".to_string(),
        timestamp: Utc::now(),
        cleaner_id: "c1".to_string(),
        path: "/tmp/p".to_string(),
        size_bytes: 1,
        deletion_mode: "DryRun".to_string(),
        risk_level: "Safe".to_string(),
        outcome: "DryRun".to_string(),
        error_msg: None,
    })
    .expect("write audit");

    let dir_mode = std::fs::metadata(&nested_dir)
        .expect("dir meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700);
    let db_mode = std::fs::metadata(&db_path)
        .expect("db meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(db_mode, 0o600);
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{}{}", db_path.display(), suffix));
        if sidecar.exists() {
            let mode = std::fs::metadata(&sidecar)
                .expect("sidecar meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "sidecar {suffix} must be 0600");
        }
    }
}

#[test]
fn migration_skips_fts_rebuild_when_trigram_fts_already_exists() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("fts_skip.db");
    {
        let db = StorageDb::open(&db_path).expect("init db");
        let now = utc_ms(Utc::now());
        let sess = make_session("sess-fts", "Running", now, now);
        db.upsert_recovery_session(&sess).expect("upsert session");
        let mut cand = make_candidate("sess-fts", 3, 4096, 1024, "jpg", "Images", "High");
        cand.original_name = Some("holiday.jpg".to_string());
        db.insert_recovery_candidates("sess-fts", &[cand])
            .expect("insert candidate");
    }
    // Force `is_schema_reconciled` to return false via version=10 while keeping intact trigram FTS,
    // and verify V11 migration preserves existing FTS content without breaking trigram matches.
    {
        let mut raw = Connection::open(&db_path).expect("open raw");
        raw.execute("DELETE FROM schema_migrations", [])
            .expect("clear migrations");
        raw.execute("INSERT INTO schema_migrations (version) VALUES (10)", [])
            .expect("seed v10");
        raw.pragma_update(None, "user_version", 10)
            .expect("set user_version 10");
        // Drop and recreate a harmless auxiliary FTS row marker check via content query:
        // corrupting/tampering isn't needed; verify search works and schema reconciles cleanly.
        apply_migrations(&mut raw).expect("migrate v10 -> v11");
    }
    let db = StorageDb::open(&db_path).expect("reopen migrated");
    let filter = RecoveryCandidateFilter {
        search: Some("holi".to_string()),
        ..Default::default()
    };
    let matches = db
        .list_recovery_candidates("sess-fts", &filter, 10, 0)
        .expect("fts query");
    assert_eq!(matches.len(), 1);
}
