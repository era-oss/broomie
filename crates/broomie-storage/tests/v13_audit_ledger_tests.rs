use std::sync::{Arc, Barrier};

use broomie_storage::{
    AUDIT_CHAIN_GENESIS_HASH, AuditLogFilter, AuditRecord, LATEST_SCHEMA_VERSION, RetentionPolicy,
    StorageDb, compute_audit_entry_hash,
};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, params};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BASELINE_SCHEMA_V12_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version     INTEGER PRIMARY KEY,
    applied_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS audit_logs (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id     TEXT NOT NULL,
    timestamp_ms   INTEGER NOT NULL,
    cleaner_id     TEXT NOT NULL,
    path           TEXT NOT NULL,
    size_bytes     INTEGER NOT NULL,
    deletion_mode  TEXT NOT NULL,
    risk_level     TEXT NOT NULL,
    outcome        TEXT NOT NULL,
    error_msg      TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs (timestamp_ms DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp_outcome ON audit_logs (outcome, timestamp_ms DESC, id DESC);
"#;

fn utc_ms(dt: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(dt.timestamp_millis()).unwrap_or(DateTime::UNIX_EPOCH)
}

fn make_record(
    session_id: &str,
    ts: DateTime<Utc>,
    cleaner_id: &str,
    path: &str,
    size_bytes: u64,
    outcome: &str,
) -> AuditRecord {
    AuditRecord {
        id: None,
        session_id: session_id.to_string(),
        timestamp: ts,
        cleaner_id: cleaner_id.to_string(),
        path: path.to_string(),
        size_bytes,
        deletion_mode: "Trash".to_string(),
        risk_level: "Safe".to_string(),
        outcome: outcome.to_string(),
        error_msg: None,
    }
}

fn flip_one_ascii_byte(raw: &str) -> String {
    let mut bytes = raw.as_bytes().to_vec();
    if let Some(first) = bytes.first_mut() {
        *first = if *first == b'x' { b'y' } else { b'x' };
    } else {
        bytes.push(b'x');
    }
    String::from_utf8(bytes).unwrap_or_else(|_| "x".to_string())
}

#[test]
fn v12_to_v13_migration_preserves_legacy_rows_and_anchors_hash_chain() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("legacy_v12.db");
    let now = utc_ms(Utc::now());
    let old_ms = (now - Duration::days(10)).timestamp_millis();

    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(BASELINE_SCHEMA_V12_DDL)?;
        conn.execute("INSERT INTO schema_migrations (version) VALUES (12)", [])?;
        conn.pragma_update(None, "user_version", 12_i64)?;
        for idx in 1..=2 {
            conn.execute(
                "INSERT INTO audit_logs (
                    session_id, timestamp_ms, cleaner_id, path, size_bytes,
                    deletion_mode, risk_level, outcome, error_msg
                 ) VALUES (?1, ?2, 'dev.cargo', ?3, 4096, 'Trash', 'Safe', 'Trashed', NULL)",
                params![format!("v12-s{idx}"), old_ms, format!("/tmp/v12_{idx}")],
            )?;
        }
    }

    // Read-only v12 database must stay readable and report legacy unhashed rows cleanly.
    let ro_v12 = StorageDb::open_read_only(&db_path)?.ok_or("v12 db missing")?;
    let ro_report = ro_v12.verify_audit_log_chain()?;
    assert!(ro_report.valid);
    assert_eq!(ro_report.verified_entries, 0);
    assert_eq!(ro_report.legacy_unhashed_entries, 2);
    assert_eq!(ro_report.first_broken_id, None);
    assert_eq!(ro_v12.get_audit_snapshot_ref(1)?, None);
    assert_eq!(ro_v12.list_audit_ledger_entries(10)?.len(), 2);
    drop(ro_v12);

    // RW open migrates v12 -> v13 cleanly without altering legacy rows.
    assert_eq!(LATEST_SCHEMA_VERSION, 13);
    let rw = StorageDb::open(&db_path)?;
    let post_mig_report = rw.verify_audit_log_chain()?;
    assert!(post_mig_report.valid);
    assert_eq!(post_mig_report.verified_entries, 0);
    assert_eq!(post_mig_report.legacy_unhashed_entries, 2);

    // New inserts start hash chain cleanly from genesis anchor.
    let snap_json = r#"{"provider":"BtrfsSnapper","id":"snapper:root:7","created_at_ms":1700000000000,"label":"pre-clean","target_root":"/tmp/v13","rollback_supported":true}"#;
    let id3 = rw.record_audit_with_snapshot(
        &make_record("v13-s3", now, "cache.npm", "/tmp/v13_a", 8192, "Trashed"),
        Some(snap_json),
    )?;
    let id4 = rw.record_audit(&make_record(
        "v13-s4",
        now,
        "cache.pip",
        "/tmp/v13_b",
        1024,
        "Deleted",
    ))?;

    assert_eq!(rw.get_audit_snapshot_ref(id3)?.as_deref(), Some(snap_json));
    assert_eq!(rw.get_audit_snapshot_ref(id4)?, None);

    let ledger = rw.list_audit_ledger_entries(10)?;
    assert_eq!(ledger.len(), 4);
    let row3 = ledger
        .iter()
        .find(|e| e.record.id == Some(id3))
        .ok_or("missing row3")?;
    let row4 = ledger
        .iter()
        .find(|e| e.record.id == Some(id4))
        .ok_or("missing row4")?;
    assert_eq!(row3.prev_hash.as_deref(), Some(AUDIT_CHAIN_GENESIS_HASH));
    assert_eq!(row4.prev_hash.as_deref(), row3.entry_hash.as_deref());
    assert_eq!(row3.snapshot_ref.as_deref(), Some(snap_json));

    let verified = rw.verify_audit_log_chain()?;
    assert!(verified.valid);
    assert_eq!(verified.verified_entries, 2);
    assert_eq!(verified.legacy_unhashed_entries, 2);
    assert_eq!(verified.first_broken_id, None);
    drop(rw);

    // Reopening v13 is idempotent.
    let rw2 = StorageDb::open(&db_path)?;
    assert!(rw2.verify_audit_log_chain()?.valid);
    Ok(())
}

fn seed_three_hashed_entries(
    db_path: &std::path::Path,
) -> Result<[i64; 3], Box<dyn std::error::Error>> {
    let db = StorageDb::open(db_path)?;
    let base = utc_ms(Utc::now());
    let snap = r#"{"provider":"CowVault","id":"vault:pmv-1@/tmp/v","created_at_ms":1700000000000,"label":"clean","target_root":"/tmp/t","rollback_supported":true}"#;
    let mut rec1 = make_record("s1", base, "c1", "/tmp/path_1", 1024, "Trashed");
    rec1.error_msg = Some("ok-note".to_string());
    let rec2 = make_record("s2", base, "c2", "/tmp/path_2", 2048, "Deleted");
    let rec3 = make_record("s3", base, "c3", "/tmp/path_3", 4096, "Trashed");

    let id1 = db.record_audit_with_snapshot(&rec1, Some(snap))?;
    let id2 = db.record_audit_with_snapshot(&rec2, Some(snap))?;
    let id3 = db.record_audit(&rec3)?;
    assert!(db.verify_audit_log_chain()?.valid);
    Ok([id1, id2, id3])
}

#[test]
fn tamper_detection_pinpoints_one_byte_mutation_in_any_column_and_row_deletion() -> TestResult {
    let tmp = TempDir::new()?;

    // 1. Mutate 1 byte of size_bytes (`bytes_freed`).
    {
        let p = tmp.path().join("tamper_size.db");
        let [_, id2, _] = seed_three_hashed_entries(&p)?;
        let raw = Connection::open(&p)?;
        raw.execute(
            "UPDATE audit_logs SET size_bytes = size_bytes + 1 WHERE id = ?1",
            [id2],
        )?;
        drop(raw);

        let db = StorageDb::open(&p)?;
        let report = db.verify_audit_log_chain()?;
        assert!(!report.valid);
        assert_eq!(report.first_broken_id, Some(id2));
        assert!(report.reason.is_some());
    }

    // 2. Mutate 1 byte of path (`target_path`).
    {
        let p = tmp.path().join("tamper_path.db");
        let [_, id2, _] = seed_three_hashed_entries(&p)?;
        let raw = Connection::open(&p)?;
        let orig: String =
            raw.query_row("SELECT path FROM audit_logs WHERE id = ?1", [id2], |r| {
                r.get(0)
            })?;
        raw.execute(
            "UPDATE audit_logs SET path = ?1 WHERE id = ?2",
            params![flip_one_ascii_byte(&orig), id2],
        )?;
        drop(raw);

        let db = StorageDb::open(&p)?;
        let report = db.verify_audit_log_chain()?;
        assert!(!report.valid);
        assert_eq!(report.first_broken_id, Some(id2));
    }

    // 3. Mutate 1 byte of outcome.
    {
        let p = tmp.path().join("tamper_outcome.db");
        let [id1, _, _] = seed_three_hashed_entries(&p)?;
        let raw = Connection::open(&p)?;
        raw.execute(
            "UPDATE audit_logs SET outcome = 'Failed' WHERE id = ?1",
            [id1],
        )?;
        drop(raw);

        let db = StorageDb::open(&p)?;
        let report = db.verify_audit_log_chain()?;
        assert!(!report.valid);
        assert_eq!(report.first_broken_id, Some(id1));
    }

    // 4. Mutate 1 byte of snapshot_ref.
    {
        let p = tmp.path().join("tamper_snapshot_ref.db");
        let [_, id2, _] = seed_three_hashed_entries(&p)?;
        let raw = Connection::open(&p)?;
        let orig: String = raw.query_row(
            "SELECT snapshot_ref FROM audit_logs WHERE id = ?1",
            [id2],
            |r| r.get(0),
        )?;
        raw.execute(
            "UPDATE audit_logs SET snapshot_ref = ?1 WHERE id = ?2",
            params![flip_one_ascii_byte(&orig), id2],
        )?;
        drop(raw);

        let db = StorageDb::open(&p)?;
        let report = db.verify_audit_log_chain()?;
        assert!(!report.valid);
        assert_eq!(report.first_broken_id, Some(id2));
    }

    // 5. Mutate 1 byte in remaining columns (`cleaner_id`, `deletion_mode`, `risk_level`, `session_id`, `timestamp_ms`, `error_msg`).
    for (col_sql, target_idx) in [
        ("cleaner_id = 'cX'", 0usize),
        ("deletion_mode = 'Shred'", 1usize),
        ("risk_level = 'Caution'", 1usize),
        ("session_id = 'sX'", 2usize),
        ("timestamp_ms = timestamp_ms + 1", 0usize),
        ("error_msg = 'ok-notX'", 0usize),
    ] {
        let p = tmp
            .path()
            .join(format!("tamper_col_{}.db", col_sql.replace(' ', "_")));
        let ids = seed_three_hashed_entries(&p)?;
        let target_id = ids[target_idx];
        let raw = Connection::open(&p)?;
        raw.execute(
            &format!("UPDATE audit_logs SET {col_sql} WHERE id = ?1"),
            [target_id],
        )?;
        drop(raw);

        let db = StorageDb::open(&p)?;
        let report = db.verify_audit_log_chain()?;
        assert!(!report.valid, "tampering `{col_sql}` must fail chain check");
        assert_eq!(report.first_broken_id, Some(target_id));
    }

    // 6. Delete middle row -> chain link breaks at successor `id3`.
    {
        let p = tmp.path().join("delete_middle.db");
        let [_, id2, id3] = seed_three_hashed_entries(&p)?;
        let raw = Connection::open(&p)?;
        raw.execute("DELETE FROM audit_logs WHERE id = ?1", [id2])?;
        drop(raw);

        let db = StorageDb::open(&p)?;
        let report = db.verify_audit_log_chain()?;
        assert!(!report.valid);
        assert_eq!(report.first_broken_id, Some(id3));
    }

    // 7. Delete first row -> chain link breaks at `id2` (`prev_hash` != genesis anchor).
    {
        let p = tmp.path().join("delete_first.db");
        let [id1, id2, _] = seed_three_hashed_entries(&p)?;
        let raw = Connection::open(&p)?;
        raw.execute("DELETE FROM audit_logs WHERE id = ?1", [id1])?;
        drop(raw);

        let db = StorageDb::open(&p)?;
        let report = db.verify_audit_log_chain()?;
        assert!(!report.valid);
        assert_eq!(report.first_broken_id, Some(id2));
    }

    // 8. Delete tail row -> head checkpoint detects truncation at `id3`.
    {
        let p = tmp.path().join("delete_tail.db");
        let [_, _, id3] = seed_three_hashed_entries(&p)?;
        let raw = Connection::open(&p)?;
        raw.execute("DELETE FROM audit_logs WHERE id = ?1", [id3])?;
        drop(raw);

        let db = StorageDb::open(&p)?;
        let report = db.verify_audit_log_chain()?;
        assert!(!report.valid);
        assert_eq!(report.first_broken_id, Some(id3));
    }

    // 9. Inject an unhashed row after hashed rows -> rejected.
    {
        let p = tmp.path().join("inject_unhashed.db");
        let _ = seed_three_hashed_entries(&p)?;
        let raw = Connection::open(&p)?;
        raw.execute(
            "INSERT INTO audit_logs (
                session_id, timestamp_ms, cleaner_id, path, size_bytes,
                deletion_mode, risk_level, outcome, error_msg
             ) VALUES ('forge', 1700000000000, 'c', '/tmp/forged', 1, 'Trash', 'Safe', 'Deleted', NULL)",
            [],
        )?;
        let forged_id = raw.last_insert_rowid();
        drop(raw);

        let db = StorageDb::open(&p)?;
        let report = db.verify_audit_log_chain()?;
        assert!(!report.valid);
        assert_eq!(report.first_broken_id, Some(forged_id));
    }

    Ok(())
}

#[test]
fn retention_pruning_preserves_chain_continuity_across_partial_and_full_prunes() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("retention_chain.db");
    let db = StorageDb::open(&db_path)?;
    let now = utc_ms(Utc::now());

    // Insert 2 old (120d), 1 medium (60d), and 1 recent (1d) entries.
    let id1 = db.record_audit(&make_record(
        "s-120a",
        now - Duration::days(120),
        "c.old1",
        "/tmp/old1",
        100,
        "Trashed",
    ))?;
    let _id2 = db.record_audit(&make_record(
        "s-120b",
        now - Duration::days(119),
        "c.old2",
        "/tmp/old2",
        200,
        "Trashed",
    ))?;
    let id3 = db.record_audit(&make_record(
        "s-60",
        now - Duration::days(60),
        "c.mid",
        "/tmp/mid",
        300,
        "Deleted",
    ))?;
    let id4 = db.record_audit(&make_record(
        "s-1",
        now - Duration::days(1),
        "c.new",
        "/tmp/new",
        400,
        "Trashed",
    ))?;
    assert_eq!(id1, 1);
    assert!(db.verify_audit_log_chain()?.valid);

    // Partial retention prune removes the 2 oldest hashed entries and anchors at row 2's hash.
    let report = db.prune_retention_with_policy_at(
        now,
        &RetentionPolicy {
            audit_log_days: 90,
            ..RetentionPolicy::default()
        },
    )?;
    assert_eq!(report.deleted_audit_logs, 2);

    let after_partial = db.verify_audit_log_chain()?;
    assert!(after_partial.valid, "reason: {:?}", after_partial.reason);
    assert_eq!(after_partial.verified_entries, 2);
    assert_eq!(after_partial.first_broken_id, None);

    // Appending a new entry after pruning chains cleanly.
    let id5 = db.record_audit(&make_record(
        "s-0",
        now,
        "c.post",
        "/tmp/post",
        500,
        "Deleted",
    ))?;
    assert_eq!(id5, 5);
    let after_append = db.verify_audit_log_chain()?;
    assert!(after_append.valid);
    assert_eq!(after_append.verified_entries, 3);

    // Tampering with id3 after partial prune must still be caught cleanly!
    {
        let raw = Connection::open(&db_path)?;
        raw.execute(
            "UPDATE audit_logs SET size_bytes = 999999 WHERE id = ?1",
            [id3],
        )?;
    }
    let tampered_after_prune = db.verify_audit_log_chain()?;
    assert!(!tampered_after_prune.valid);
    assert_eq!(tampered_after_prune.first_broken_id, Some(id3));

    // Fresh DB for testing full prune -> re-append continuity.
    let db2_path = tmp.path().join("retention_full_prune.db");
    let db2 = StorageDb::open(&db2_path)?;
    db2.record_audit(&make_record(
        "s-a",
        now - Duration::days(200),
        "c.a",
        "/tmp/a",
        10,
        "Deleted",
    ))?;
    db2.record_audit(&make_record(
        "s-b",
        now - Duration::days(150),
        "c.b",
        "/tmp/b",
        20,
        "Deleted",
    ))?;
    let full_prune = db2.prune_retention_with_policy_at(
        now,
        &RetentionPolicy {
            audit_log_days: 30,
            ..RetentionPolicy::default()
        },
    )?;
    assert_eq!(full_prune.deleted_audit_logs, 2);

    let empty_report = db2.verify_audit_log_chain()?;
    assert!(empty_report.valid);
    assert_eq!(empty_report.verified_entries, 0);

    // Next insert chains from pruned checkpoint anchor hash (not genesis).
    let id_next = db2.record_audit(&make_record("s-c", now, "c.c", "/tmp/c", 30, "Trashed"))?;
    let ledger = db2.list_audit_ledger_entries(10)?;
    assert_eq!(ledger.len(), 1);
    assert_eq!(ledger[0].record.id, Some(id_next));
    assert_ne!(
        ledger[0].prev_hash.as_deref(),
        Some(AUDIT_CHAIN_GENESIS_HASH)
    );
    let final_check = db2.verify_audit_log_chain()?;
    assert!(final_check.valid);
    assert_eq!(final_check.verified_entries, 1);
    let _ = id4;
    Ok(())
}

#[test]
fn concurrent_writers_serialize_audit_hash_chain_deterministically() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("concurrent_chain.db");
    let _init = StorageDb::open(&db_path)?;

    let threads = 4usize;
    let per_thread = 20usize;
    let barrier = Arc::new(Barrier::new(threads));

    let mut handles = Vec::with_capacity(threads);
    for t in 0..threads {
        let path = db_path.clone();
        let bar = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || -> Result<(), String> {
            let db = StorageDb::open(&path).map_err(|e| e.to_string())?;
            bar.wait();
            for i in 0..per_thread {
                let rec = make_record(
                    &format!("t{t}-s{i}"),
                    Utc::now(),
                    "concurrent.cleaner",
                    &format!("/tmp/c_{t}_{i}"),
                    (i as u64 + 1) * 512,
                    "Trashed",
                );
                let snap = if i % 2 == 0 {
                    Some(format!(r#"{{"id":"snap-{t}-{i}"}}"#))
                } else {
                    None
                };
                db.record_audit_with_snapshot(&rec, snap.as_deref())
                    .map_err(|e| e.to_string())?;
            }
            Ok(())
        }));
    }

    for h in handles {
        let thread_res = h.join().map_err(|_| "writer thread panicked")?;
        thread_res.map_err(std::io::Error::other)?;
    }

    let verifier = StorageDb::open_read_only(&db_path)?.ok_or("concurrent db missing")?;
    let report = verifier.verify_audit_log_chain()?;
    assert!(report.valid, "concurrent chain broke: {:?}", report.reason);
    assert_eq!(report.verified_entries, threads * per_thread);
    assert_eq!(report.legacy_unhashed_entries, 0);
    assert_eq!(report.first_broken_id, None);

    let filtered = verifier.list_audit_ledger_entries_filtered(
        &AuditLogFilter {
            cleaner_id: Some("concurrent.cleaner".to_string()),
            ..Default::default()
        },
        200,
        0,
    )?;
    assert_eq!(filtered.len(), threads * per_thread);
    Ok(())
}

#[test]
fn canonical_hash_distinguishes_optional_fields_and_field_boundaries() {
    let h1 = compute_audit_entry_hash(
        AUDIT_CHAIN_GENESIS_HASH,
        1,
        "s",
        100,
        "c",
        "/ab",
        50,
        "Trash",
        "Safe",
        "c",
        None,
        None,
    );
    let h2 = compute_audit_entry_hash(
        AUDIT_CHAIN_GENESIS_HASH,
        1,
        "s",
        100,
        "c",
        "/a",
        50,
        "Trash",
        "Safe",
        "bc",
        None,
        None,
    );
    let h3 = compute_audit_entry_hash(
        AUDIT_CHAIN_GENESIS_HASH,
        1,
        "s",
        100,
        "c",
        "/ab",
        50,
        "Trash",
        "Safe",
        "c",
        Some(""),
        None,
    );
    let h4 = compute_audit_entry_hash(
        AUDIT_CHAIN_GENESIS_HASH,
        1,
        "s",
        100,
        "c",
        "/ab",
        50,
        "Trash",
        "Safe",
        "c",
        None,
        Some(""),
    );
    assert_eq!(h1.len(), 64);
    assert_ne!(h1, h2);
    assert_ne!(h1, h3);
    assert_ne!(h1, h4);
    assert_ne!(h3, h4);
}
