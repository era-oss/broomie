use broomie_storage::{
    AUDIT_CHAIN_GENESIS_HASH, AuditRecord, BackupDrillRunRecord, LATEST_SCHEMA_VERSION,
    RetentionPolicy, SmartHistorySampleRecord, StorageDb, compute_audit_entry_hash,
};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, params};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Minimal authentic v14 DDL covering audit ledger + v14 tables for v14 -> v15 upgrade testing.
const BASELINE_SCHEMA_V14_DDL: &str = r#"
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
    error_msg      TEXT,
    prev_hash      TEXT,
    entry_hash     TEXT,
    snapshot_ref   TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs (timestamp_ms DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp_outcome ON audit_logs (outcome, timestamp_ms DESC, id DESC);
CREATE TABLE IF NOT EXISTS audit_chain_state (
    id                 INTEGER PRIMARY KEY CHECK (id = 1),
    anchor_after_id    INTEGER NOT NULL DEFAULT 0,
    anchor_hash        TEXT NOT NULL,
    pruned_hashed_rows INTEGER NOT NULL DEFAULT 0,
    head_id            INTEGER NOT NULL DEFAULT 0,
    head_hash          TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_ingest_sessions (
    session_id     TEXT PRIMARY KEY,
    harness_id     TEXT NOT NULL,
    source         TEXT NOT NULL,
    started_at_ms  INTEGER NOT NULL,
    ended_at_ms    INTEGER,
    total_tokens   INTEGER NOT NULL DEFAULT 0,
    estimated_usd  REAL NOT NULL DEFAULT 0.0,
    span_count     INTEGER NOT NULL DEFAULT 0,
    status         TEXT NOT NULL DEFAULT 'active',
    updated_at_ms  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_ingest_sessions_started
    ON agent_ingest_sessions (started_at_ms DESC, session_id DESC);
CREATE TABLE IF NOT EXISTS app_sleep_units (
    unit_id        TEXT PRIMARY KEY,
    app_id         TEXT NOT NULL,
    platform       TEXT NOT NULL,
    unit_kind      TEXT NOT NULL,
    prior_state    TEXT NOT NULL,
    slept_at_ms    INTEGER NOT NULL,
    restored_at_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_app_sleep_units_app ON app_sleep_units (app_id, slept_at_ms DESC);
"#;

fn utc_ms(dt: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(dt.timestamp_millis()).unwrap_or(DateTime::UNIX_EPOCH)
}

#[test]
fn v14_to_v15_migration_is_lossless_preserves_audit_chain_and_v16_fails_closed() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("v14.db");
    let now = utc_ms(Utc::now());

    let ts_ms = (now - Duration::hours(1)).timestamp_millis();
    let hash_1 = compute_audit_entry_hash(
        AUDIT_CHAIN_GENESIS_HASH,
        1,
        "v14-s1",
        ts_ms,
        "cache.cargo",
        "/tmp/v14_target",
        2048,
        "Trash",
        "Safe",
        "Trashed",
        None,
        None,
    );

    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(BASELINE_SCHEMA_V14_DDL)?;
        conn.execute("INSERT INTO schema_migrations (version) VALUES (14)", [])?;
        conn.pragma_update(None, "user_version", 14)?;
        conn.execute(
            "INSERT INTO audit_logs (
                id, session_id, timestamp_ms, cleaner_id, path, size_bytes,
                deletion_mode, risk_level, outcome, error_msg, prev_hash, entry_hash, snapshot_ref
             ) VALUES (1, 'v14-s1', ?1, 'cache.cargo', '/tmp/v14_target', 2048,
                       'Trash', 'Safe', 'Trashed', NULL, ?2, ?3, NULL)",
            params![ts_ms, AUDIT_CHAIN_GENESIS_HASH, hash_1],
        )?;
        conn.execute(
            "INSERT INTO audit_chain_state (
                id, anchor_after_id, anchor_hash, pruned_hashed_rows, head_id, head_hash
             ) VALUES (1, 0, ?1, 0, 1, ?2)",
            params![AUDIT_CHAIN_GENESIS_HASH, hash_1],
        )?;
        conn.execute(
            "INSERT INTO agent_ingest_sessions (
                session_id, harness_id, source, started_at_ms, status, updated_at_ms
             ) VALUES ('ing-v14', 'codex', 'otlp', ?1, 'active', ?1)",
            params![ts_ms],
        )?;
        conn.execute(
            "INSERT INTO app_sleep_units (
                unit_id, app_id, platform, unit_kind, prior_state, slept_at_ms
             ) VALUES ('unit-v14', 'docker', 'linux', 'systemd', 'active', ?1)",
            params![ts_ms],
        )?;
    }

    // Read-only open on pre-upgrade v14 DB handles missing v15 tables gracefully.
    {
        let ro_v14 = StorageDb::open_read_only(&db_path)?.ok_or("ro_v14 missing")?;
        assert!(ro_v14.verify_audit_log_chain()?.valid);
        assert!(ro_v14.list_smart_history_samples(None, 10)?.is_empty());
        assert!(ro_v14.latest_smart_history_samples()?.is_empty());
        assert!(ro_v14.list_backup_drill_runs(None, 10)?.is_empty());
        assert!(ro_v14.get_backup_drill_run("drill-none")?.is_none());
    }

    // RW upgrade v14 -> v15 preserves rows and BLAKE3 audit chain.
    assert_eq!(LATEST_SCHEMA_VERSION, 15);
    {
        let rw = StorageDb::open(&db_path)?;
        let chain = rw.verify_audit_log_chain()?;
        assert!(chain.valid, "chain broken: {:?}", chain.reason);
        assert_eq!(chain.verified_entries, 1);

        let id2 = rw.record_audit(&AuditRecord {
            id: None,
            session_id: "v15-s2".to_string(),
            timestamp: now,
            cleaner_id: "cache.npm".to_string(),
            path: "/tmp/v15_target".to_string(),
            size_bytes: 4096,
            deletion_mode: "Trash".to_string(),
            risk_level: "Safe".to_string(),
            outcome: "Trashed".to_string(),
            error_msg: None,
        })?;
        assert_eq!(id2, 2);
        assert!(rw.verify_audit_log_chain()?.valid);
        assert!(rw.get_agent_ingest_session("ing-v14")?.is_some());
        assert_eq!(rw.list_app_sleep_units(None, true)?.len(), 1);
    }

    {
        let raw = Connection::open(&db_path)?;
        let uv: i64 = raw.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let max_mig: i64 =
            raw.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
                r.get(0)
            })?;
        assert_eq!(uv, 15);
        assert_eq!(max_mig, 15);
    }

    // v16+ fails closed on both RW and RO opens without mutating the DB.
    {
        let raw = Connection::open(&db_path)?;
        raw.pragma_update(None, "user_version", 16)?;
        raw.execute(
            "INSERT OR REPLACE INTO schema_migrations (version) VALUES (16)",
            [],
        )?;
    }
    let rw_v16 = StorageDb::open(&db_path)
        .err()
        .ok_or("v16 RW open must fail closed")?;
    assert!(rw_v16.is_newer_schema_version());
    let ro_v16 = StorageDb::open_read_only(&db_path)
        .err()
        .ok_or("v16 RO open must fail closed")?;
    assert!(ro_v16.is_newer_schema_version());

    Ok(())
}

#[test]
fn smart_history_and_backup_drill_crud_and_retention_pruning() -> TestResult {
    let db = StorageDb::open_in_memory()?;
    let now = utc_ms(Utc::now());
    let old_ms = (now - Duration::days(400)).timestamp_millis();
    let recent_ms = (now - Duration::days(10)).timestamp_millis();

    let id_old = db.insert_smart_history_sample(&SmartHistorySampleRecord {
        id: None,
        device_id: "/dev/nvme0n1".to_string(),
        model: "Samsung 990 Pro".to_string(),
        serial: "S6Z2NX0T123456".to_string(),
        sampled_at_ms: old_ms,
        temp_c: Some(41),
        wear_pct: Some(2),
        tbw_bytes: Some(10_000_000_000_000),
        reallocated_sectors: Some(0),
        pending_sectors: Some(0),
        health_grade: "Healthy".to_string(),
        metrics_json: r#"{"power_on_hours":1200}"#.to_string(),
    })?;
    assert!(id_old > 0);

    let id_recent = db.insert_smart_history_sample(&SmartHistorySampleRecord {
        id: None,
        device_id: "/dev/nvme0n1".to_string(),
        model: "Samsung 990 Pro".to_string(),
        serial: "S6Z2NX0T123456".to_string(),
        sampled_at_ms: recent_ms,
        temp_c: Some(46),
        wear_pct: Some(6),
        tbw_bytes: Some(45_000_000_000_000),
        reallocated_sectors: Some(0),
        pending_sectors: Some(0),
        health_grade: "Healthy".to_string(),
        metrics_json: r#"{"power_on_hours":8400}"#.to_string(),
    })?;
    assert!(id_recent > id_old);

    let dev_samples = db.list_smart_history_samples(Some("/dev/nvme0n1"), 10)?;
    assert_eq!(dev_samples.len(), 2);
    assert_eq!(dev_samples[0].wear_pct, Some(6));
    assert_eq!(dev_samples[1].wear_pct, Some(2));

    let since = db.list_smart_history_samples_since("/dev/nvme0n1", recent_ms - 1, 10)?;
    assert_eq!(since.len(), 1);
    assert_eq!(since[0].temp_c, Some(46));

    let latest = db.latest_smart_history_samples()?;
    assert_eq!(latest.len(), 1);
    assert_eq!(latest[0].serial, "S6Z2NX0T123456");

    db.upsert_backup_drill_run(&BackupDrillRunRecord {
        drill_id: "drill-old".to_string(),
        tool_kind: "restic".to_string(),
        repo_label: "/mnt/backups/restic".to_string(),
        started_at_ms: old_ms,
        duration_ms: 920,
        status: "passed".to_string(),
        files_verified: 3,
        blake3_matched: 3,
        decryption_ready: true,
        rto_ms: 810,
        gaps_json: "[]".to_string(),
    })?;
    db.upsert_backup_drill_run(&BackupDrillRunRecord {
        drill_id: "drill-recent".to_string(),
        tool_kind: "borg".to_string(),
        repo_label: "/mnt/backups/borg".to_string(),
        started_at_ms: recent_ms,
        duration_ms: 1450,
        status: "partial".to_string(),
        files_verified: 2,
        blake3_matched: 2,
        decryption_ready: false,
        rto_ms: 1300,
        gaps_json: r#"["missing passphrase env"]"#.to_string(),
    })?;

    assert_eq!(db.list_backup_drill_runs(None, 10)?.len(), 2);
    assert_eq!(db.list_backup_drill_runs(Some("borg"), 10)?.len(), 1);
    let fetched = db
        .get_backup_drill_run("drill-recent")?
        .ok_or("drill-recent missing")?;
    assert!(!fetched.decryption_ready);
    assert_eq!(fetched.rto_ms, 1300);

    let policy = RetentionPolicy::default();
    let report = db.prune_retention_with_policy_at(now, &policy)?;
    assert_eq!(report.deleted_smart_history_samples, 1);
    assert_eq!(report.deleted_backup_drill_runs, 1);
    assert_eq!(
        db.list_smart_history_samples(Some("/dev/nvme0n1"), 10)?
            .len(),
        1
    );
    assert_eq!(db.list_backup_drill_runs(None, 10)?.len(), 1);

    Ok(())
}
