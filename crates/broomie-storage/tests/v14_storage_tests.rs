use std::collections::BTreeMap;

use broomie_storage::{
    AgentFlightSessionRecord, AgentIngestSessionRecord, AgentIngestSpanRecord, AppSleepUnitRecord,
    AuditRecord, LATEST_SCHEMA_VERSION, MAX_FLIGHT_CHECKPOINT_JSON_BYTES,
    MAX_FLIGHT_TIMELINE_JSON_BYTES, NetworkFlowRollupRecord, RetentionPolicy, RetentionPruneReport,
    StorageDb, cap_json_array_keep_newest,
};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, params};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Minimal authentic v13 DDL covering the tables exercised in v13 -> v14 upgrade tests
/// (notably `audit_logs` + `audit_chain_state`, `agent_flight_sessions` without v14
/// encoding/blob columns, `network_flow_rollups`, and `app_sleep_state`).
const BASELINE_SCHEMA_V13_DDL: &str = r#"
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
CREATE TABLE IF NOT EXISTS agent_flight_sessions (
    session_id          TEXT PRIMARY KEY,
    pid                 INTEGER NOT NULL,
    harness_id          TEXT NOT NULL,
    autonomy_flags_json TEXT NOT NULL DEFAULT '[]',
    cwd                 TEXT,
    started_at_ms       INTEGER NOT NULL,
    ended_at_ms         INTEGER,
    status              TEXT NOT NULL,
    checkpoint_json     TEXT NOT NULL DEFAULT '[]',
    total_tokens        INTEGER NOT NULL DEFAULT 0,
    estimated_usd       REAL NOT NULL DEFAULT 0.0,
    disk_written_bytes  INTEGER NOT NULL DEFAULT 0,
    outbound_sockets    INTEGER NOT NULL DEFAULT 0,
    files_mutated       INTEGER NOT NULL DEFAULT 0,
    timeline_json       TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_agent_flight_sessions_started
    ON agent_flight_sessions (started_at_ms DESC, session_id DESC);
CREATE TABLE IF NOT EXISTS network_flow_rollups (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    bucket_start_ms INTEGER NOT NULL,
    bucket_secs     INTEGER NOT NULL DEFAULT 60,
    pid             INTEGER NOT NULL,
    process_name    TEXT NOT NULL,
    app_group       TEXT NOT NULL DEFAULT '',
    remote_ip       TEXT NOT NULL,
    remote_port     INTEGER NOT NULL DEFAULT 0,
    protocol        TEXT NOT NULL DEFAULT 'tcp',
    asn             INTEGER,
    asn_org         TEXT,
    country_code    TEXT,
    service_name    TEXT,
    rx_bytes        INTEGER NOT NULL DEFAULT 0,
    tx_bytes        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_net_rollups_ts ON network_flow_rollups (bucket_start_ms DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_net_rollups_proc_ts ON network_flow_rollups (process_name COLLATE NOCASE, bucket_start_ms DESC);
CREATE INDEX IF NOT EXISTS idx_net_rollups_country_asn ON network_flow_rollups (country_code COLLATE NOCASE, asn, bucket_start_ms DESC);
CREATE TABLE IF NOT EXISTS app_sleep_state (
    app_id              TEXT PRIMARY KEY,
    display_name        TEXT NOT NULL,
    platform            TEXT NOT NULL,
    state               TEXT NOT NULL,
    suspended_pids_json TEXT NOT NULL DEFAULT '[]',
    disabled_units_json TEXT NOT NULL DEFAULT '[]',
    estimated_ram_bytes INTEGER NOT NULL DEFAULT 0,
    slept_at_ms         INTEGER NOT NULL,
    woken_at_ms         INTEGER
);
CREATE INDEX IF NOT EXISTS idx_app_sleep_state_status ON app_sleep_state (state, slept_at_ms DESC);
"#;

fn utc_ms(dt: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(dt.timestamp_millis()).unwrap_or(DateTime::UNIX_EPOCH)
}

fn make_audit(session_id: &str, ts: DateTime<Utc>, path: &str) -> AuditRecord {
    AuditRecord {
        id: None,
        session_id: session_id.to_string(),
        timestamp: ts,
        cleaner_id: "cache.rust".to_string(),
        path: path.to_string(),
        size_bytes: 4096,
        deletion_mode: "Trash".to_string(),
        risk_level: "Safe".to_string(),
        outcome: "Trashed".to_string(),
        error_msg: None,
    }
}

fn make_rollup(
    bucket_start_ms: i64,
    bucket_secs: u32,
    pid: u32,
    asn: Option<u32>,
    country_code: Option<&str>,
    service_name: Option<&str>,
    rx_bytes: u64,
    tx_bytes: u64,
) -> NetworkFlowRollupRecord {
    NetworkFlowRollupRecord {
        id: 0,
        bucket_start_ms,
        bucket_secs,
        pid,
        process_name: "curl".to_string(),
        app_group: "dev-tools".to_string(),
        remote_ip: "1.1.1.1".to_string(),
        remote_port: 443,
        protocol: "tcp".to_string(),
        asn,
        asn_org: asn.map(|n| format!("AS{n}")),
        country_code: country_code.map(str::to_string),
        service_name: service_name.map(str::to_string),
        rx_bytes,
        tx_bytes,
    }
}

#[test]
fn v13_to_v14_migration_is_lossless_preserves_audit_chain_and_v15_fails_closed() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("v13.db");
    let now = utc_ms(Utc::now());

    // 1. Seed a genuine v13 database with a valid BLAKE3 audit chain + flight session + rollup.
    let audit_a = make_audit("v13-s1", now - Duration::hours(2), "/tmp/v13_alpha");
    let audit_b = make_audit("v13-s2", now - Duration::hours(1), "/tmp/v13_beta");
    let hash_a = broomie_storage::compute_audit_entry_hash(
        broomie_storage::AUDIT_CHAIN_GENESIS_HASH,
        1,
        &audit_a.session_id,
        audit_a.timestamp.timestamp_millis(),
        &audit_a.cleaner_id,
        &audit_a.path,
        4096,
        &audit_a.deletion_mode,
        &audit_a.risk_level,
        &audit_a.outcome,
        audit_a.error_msg.as_deref(),
        None,
    );
    let hash_b = broomie_storage::compute_audit_entry_hash(
        &hash_a,
        2,
        &audit_b.session_id,
        audit_b.timestamp.timestamp_millis(),
        &audit_b.cleaner_id,
        &audit_b.path,
        4096,
        &audit_b.deletion_mode,
        &audit_b.risk_level,
        &audit_b.outcome,
        audit_b.error_msg.as_deref(),
        None,
    );
    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(BASELINE_SCHEMA_V13_DDL)?;
        conn.execute("INSERT INTO schema_migrations (version) VALUES (13)", [])?;
        conn.pragma_update(None, "user_version", 13)?;
        conn.execute(
            "INSERT INTO audit_logs (
                id, session_id, timestamp_ms, cleaner_id, path, size_bytes,
                deletion_mode, risk_level, outcome, error_msg, prev_hash, entry_hash, snapshot_ref
             ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, ?10, NULL)",
            params![
                audit_a.session_id,
                audit_a.timestamp.timestamp_millis(),
                audit_a.cleaner_id,
                audit_a.path,
                4096i64,
                audit_a.deletion_mode,
                audit_a.risk_level,
                audit_a.outcome,
                broomie_storage::AUDIT_CHAIN_GENESIS_HASH,
                hash_a,
            ],
        )?;
        conn.execute(
            "INSERT INTO audit_logs (
                id, session_id, timestamp_ms, cleaner_id, path, size_bytes,
                deletion_mode, risk_level, outcome, error_msg, prev_hash, entry_hash, snapshot_ref
             ) VALUES (2, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, ?10, NULL)",
            params![
                audit_b.session_id,
                audit_b.timestamp.timestamp_millis(),
                audit_b.cleaner_id,
                audit_b.path,
                4096i64,
                audit_b.deletion_mode,
                audit_b.risk_level,
                audit_b.outcome,
                hash_a,
                hash_b,
            ],
        )?;
        conn.execute(
            "INSERT INTO audit_chain_state (
                id, anchor_after_id, anchor_hash, pruned_hashed_rows, head_id, head_hash
             ) VALUES (1, 0, ?1, 0, 2, ?2)",
            params![broomie_storage::AUDIT_CHAIN_GENESIS_HASH, hash_b],
        )?;
        conn.execute(
            "INSERT INTO agent_flight_sessions (
                session_id, pid, harness_id, autonomy_flags_json, cwd,
                started_at_ms, ended_at_ms, status, checkpoint_json,
                total_tokens, estimated_usd, disk_written_bytes,
                outbound_sockets, files_mutated, timeline_json
             ) VALUES ('flight-v13', 4242, 'codex', '[\"--full-auto\"]', '/tmp/proj',
                       ?1, NULL, 'active', '[{\"id\":\"cp-1\"}]',
                       1200, 0.04, 512, 1, 2, '[{\"kind\":\"write\"}]')",
            params![now.timestamp_millis()],
        )?;
        conn.execute(
            "INSERT INTO network_flow_rollups (
                bucket_start_ms, bucket_secs, pid, process_name, app_group,
                remote_ip, remote_port, protocol, rx_bytes, tx_bytes
             ) VALUES (?1, 60, 100, 'cargo', 'rust', '1.1.1.1', 443, 'tcp', 500, 250)",
            params![now.timestamp_millis()],
        )?;
    }

    // 2. Read-only open on pre-upgrade v13 DB succeeds without migrating and handles missing v14 tables/cols.
    {
        let ro_v13 = StorageDb::open_read_only(&db_path)?.ok_or("ro_v13 missing")?;
        assert!(ro_v13.verify_audit_log_chain()?.valid);
        let legacy_flight = ro_v13
            .get_agent_flight_session("flight-v13")?
            .ok_or("legacy flight missing")?;
        assert_eq!(legacy_flight.checkpoint_json, r#"[{"id":"cp-1"}]"#);
        assert_eq!(legacy_flight.timeline_json, r#"[{"kind":"write"}]"#);
        assert!(ro_v13.list_agent_ingest_sessions(10)?.is_empty());
        assert!(ro_v13.list_app_sleep_units(None, false)?.is_empty());
    }

    // 3. Open RW to upgrade v13 -> latest; rows and BLAKE3 chain stay intact.
    assert_eq!(LATEST_SCHEMA_VERSION, 15);
    {
        let rw = StorageDb::open(&db_path)?;
        let chain = rw.verify_audit_log_chain()?;
        assert!(chain.valid, "chain broken: {:?}", chain.reason);
        assert_eq!(chain.verified_entries, 2);
        assert_eq!(chain.legacy_unhashed_entries, 0);

        let id3 = rw.record_audit(&make_audit("v14-s3", now, "/tmp/v14_gamma"))?;
        assert_eq!(id3, 3);
        let chain_after_append = rw.verify_audit_log_chain()?;
        assert!(chain_after_append.valid);
        assert_eq!(chain_after_append.verified_entries, 3);

        let flight = rw
            .get_agent_flight_session("flight-v13")?
            .ok_or("flight after v14 upgrade")?;
        assert_eq!(flight.checkpoint_json, r#"[{"id":"cp-1"}]"#);
        assert_eq!(flight.timeline_json, r#"[{"kind":"write"}]"#);

        let rollups = rw.query_network_flow_rollups(0, now.timestamp_millis(), None, None, 10)?;
        assert_eq!(rollups.len(), 1);
        assert_eq!(rollups[0].rx_bytes, 500);
    }

    // 4. Reopening v14 is idempotent and schema metadata records version 14.
    {
        let rw2 = StorageDb::open(&db_path)?;
        assert_eq!(rw2.list_audit_logs(10)?.len(), 3);
        assert!(rw2.verify_audit_log_chain()?.valid);
    }
    {
        let raw = Connection::open(&db_path)?;
        let uv: i64 = raw.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let max_mig: i64 =
            raw.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
                r.get(0)
            })?;
        assert_eq!(uv, LATEST_SCHEMA_VERSION);
        assert_eq!(max_mig, LATEST_SCHEMA_VERSION);
    }

    // 5. Future (> LATEST_SCHEMA_VERSION) schema fails closed on both RW and RO opens without mutating the DB.
    let future_ver = LATEST_SCHEMA_VERSION + 1;
    {
        let raw = Connection::open(&db_path)?;
        raw.pragma_update(None, "user_version", future_ver)?;
        raw.execute(
            "INSERT OR REPLACE INTO schema_migrations (version) VALUES (?1)",
            [future_ver],
        )?;
    }
    let rw_v15_err = StorageDb::open(&db_path)
        .err()
        .ok_or("v15 RW open must fail closed")?;
    assert!(
        rw_v15_err.is_newer_schema_version(),
        "unexpected error: {rw_v15_err}"
    );
    let ro_v15_err = StorageDb::open_read_only(&db_path)
        .err()
        .ok_or("v15 RO open must fail closed")?;
    assert!(
        ro_v15_err.is_newer_schema_version(),
        "unexpected error: {ro_v15_err}"
    );

    Ok(())
}

#[test]
fn network_rollups_downsample_tiers_are_idempotent_and_avoid_double_counting() -> TestResult {
    let db = StorageDb::open_in_memory()?;
    // Align `now` cleanly to a day boundary so 24h / 30d / 365d bucket expectations are exact.
    let now = DateTime::from_timestamp(1_760_054_400, 0).ok_or("valid timestamp")?;
    let hour_ms = 3_600_000i64;
    let day_ms = 86_400_000i64;

    // Window 1: < 24h ago -> kept as raw 60s buckets.
    let recent_ts = (now - Duration::hours(2)).timestamp_millis();
    // Window 2: 2 days ago (24h..30d), two samples in the same hour with different PIDs -> 3600s.
    let h2d_base = ((now - Duration::days(2)).timestamp_millis() / hour_ms) * hour_ms;
    // Different group key (`service_name = Some("dns")`, `asn = None`, `country_code = None`).
    let h2d_other = h2d_base + 120_000;
    // Window 3: 45 days ago (30d..365d), raw 60s + pre-existing 3600s -> merged into one 86400s bucket.
    let d45_base = ((now - Duration::days(45)).timestamp_millis() / day_ms) * day_ms;
    // Window 4: 400 days ago (> 365d) -> deleted completely.
    let d400_ts = (now - Duration::days(400)).timestamp_millis();

    db.insert_network_flow_rollups_batch(&[
        make_rollup(
            recent_ts,
            60,
            101,
            Some(13335),
            Some("US"),
            Some("https"),
            100,
            50,
        ),
        make_rollup(
            h2d_base + 60_000,
            60,
            201,
            Some(13335),
            Some("US"),
            Some("https"),
            300,
            120,
        ),
        make_rollup(
            h2d_base + 180_000,
            60,
            202,
            Some(13335),
            Some("US"),
            Some("https"),
            700,
            280,
        ),
        make_rollup(h2d_other, 60, 203, None, None, Some("dns"), 40, 10),
        make_rollup(
            d45_base + 60_000,
            60,
            301,
            Some(13335),
            Some("US"),
            Some("https"),
            1000,
            500,
        ),
        make_rollup(
            d45_base + 3_600_000,
            3600,
            302,
            Some(13335),
            Some("US"),
            Some("https"),
            2000,
            800,
        ),
        make_rollup(
            d400_ts,
            86400,
            401,
            Some(13335),
            Some("US"),
            Some("https"),
            9999,
            9999,
        ),
    ])?;

    let policy = RetentionPolicy::default();
    let r1 = db.prune_retention_with_policy_at(now, &policy)?;
    assert_eq!(r1.deleted_network_flow_rollups, 1);
    assert_eq!(r1.downsampled_network_flow_rollups_86400s, 2);
    assert_eq!(r1.downsampled_network_flow_rollups_3600s, 3);
    assert_eq!(r1.total_deleted, 1);

    let rows1 = db.query_network_flow_rollups(0, now.timestamp_millis(), None, None, 100)?;
    assert_eq!(rows1.len(), 4);

    let mut by_secs: BTreeMap<u32, Vec<&NetworkFlowRollupRecord>> = BTreeMap::new();
    for r in &rows1 {
        by_secs.entry(r.bucket_secs).or_default().push(r);
    }
    assert_eq!(by_secs[&60].len(), 1);
    assert_eq!(
        (by_secs[&60][0].rx_bytes, by_secs[&60][0].tx_bytes),
        (100, 50)
    );

    assert_eq!(by_secs[&3600].len(), 2);
    let hourly_https = by_secs[&3600]
        .iter()
        .find(|r| r.service_name.as_deref() == Some("https"))
        .ok_or("missing hourly https")?;
    assert_eq!(hourly_https.bucket_start_ms, h2d_base);
    assert_eq!(hourly_https.pid, 0); // merged across PIDs 201 and 202
    assert_eq!((hourly_https.rx_bytes, hourly_https.tx_bytes), (1000, 400));

    let hourly_dns = by_secs[&3600]
        .iter()
        .find(|r| r.service_name.as_deref() == Some("dns"))
        .ok_or("missing hourly dns")?;
    assert_eq!((hourly_dns.rx_bytes, hourly_dns.tx_bytes), (40, 10));

    assert_eq!(by_secs[&86400].len(), 1);
    assert_eq!(by_secs[&86400][0].bucket_start_ms, d45_base);
    assert_eq!(
        (by_secs[&86400][0].rx_bytes, by_secs[&86400][0].tx_bytes),
        (3000, 1300)
    );

    // Second run is strictly idempotent: 0 rows touched and identical bytes.
    let r2 = db.prune_retention_with_policy_at(now, &policy)?;
    assert_eq!(r2.deleted_network_flow_rollups, 0);
    assert_eq!(r2.downsampled_network_flow_rollups_3600s, 0);
    assert_eq!(r2.downsampled_network_flow_rollups_86400s, 0);

    // Late/boundary raw 60s sample in the same `h2d_base` hour merges cleanly without double counting.
    db.insert_network_flow_rollups_batch(&[make_rollup(
        h2d_base + 240_000,
        60,
        201,
        Some(13335),
        Some("US"),
        Some("https"),
        55,
        25,
    )])?;
    let r3 = db.prune_retention_with_policy_at(now, &policy)?;
    assert_eq!(r3.downsampled_network_flow_rollups_3600s, 1);
    let rows3 = db.query_network_flow_rollups(0, now.timestamp_millis(), None, None, 100)?;
    assert_eq!(rows3.len(), 4);
    let merged_https = rows3
        .iter()
        .find(|r| r.bucket_secs == 3600 && r.service_name.as_deref() == Some("https"))
        .ok_or("merged hourly https")?;
    assert_eq!((merged_https.rx_bytes, merged_https.tx_bytes), (1055, 425));

    // Legacy JSON without v14 RetentionPruneReport fields deserializes via `#[serde(default)]`.
    let legacy_report: RetentionPruneReport = serde_json::from_str(
        r#"{
            "deleted_dir_snapshots": 1,
            "deleted_process_write_samples": 0,
            "deleted_recovery_sessions": 0,
            "deleted_media_hashes": 0,
            "deleted_disk_snapshots": 0,
            "deleted_smart_samples": 0,
            "deleted_signed_cleanup_proposals": 0,
            "deleted_agent_flight_sessions": 0,
            "deleted_network_flow_rollups": 2,
            "deleted_app_sleep_states": 0,
            "deleted_quarantine_entries": 0,
            "deleted_audit_logs": 0,
            "deleted_sentinel_events": 0,
            "deleted_privacy_rollback_entries": 0,
            "deleted_install_traces": 0,
            "deleted_agent_usage_offsets": 0,
            "total_deleted": 3,
            "wal_checkpoint_busy": false,
            "wal_pages_checkpointed": 0,
            "incremental_vacuum_ran": false
        }"#,
    )?;
    assert_eq!(legacy_report.downsampled_network_flow_rollups_3600s, 0);
    assert_eq!(legacy_report.downsampled_network_flow_rollups_86400s, 0);
    assert_eq!(legacy_report.deleted_agent_ingest_sessions, 0);
    assert_eq!(legacy_report.deleted_agent_ingest_spans, 0);
    assert_eq!(legacy_report.deleted_app_sleep_units, 0);

    Ok(())
}

#[test]
fn agent_flight_sessions_compress_and_cap_checkpoint_and_timeline_json() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("flights_v14.db");
    let now = utc_ms(Utc::now());

    // Build an array exceeding 256 KiB so capping + zlib compression are both exercised.
    let total_items = 5_000usize;
    let items: Vec<serde_json::Value> = (0..total_items)
        .map(|i| {
            serde_json::json!({
                "seq": i,
                "path": format!("/tmp/workspace/very_long_directory_prefix/file_{i:05}.rs"),
                "bytes": 4096
            })
        })
        .collect();
    let oversized_json = serde_json::to_string(&items)?;
    assert!(oversized_json.len() > MAX_FLIGHT_CHECKPOINT_JSON_BYTES);

    let expected_checkpoint =
        cap_json_array_keep_newest(&oversized_json, MAX_FLIGHT_CHECKPOINT_JSON_BYTES);
    let expected_timeline =
        cap_json_array_keep_newest(&oversized_json, MAX_FLIGHT_TIMELINE_JSON_BYTES);
    assert!(expected_checkpoint.len() <= MAX_FLIGHT_CHECKPOINT_JSON_BYTES);
    assert!(expected_timeline.len() <= MAX_FLIGHT_TIMELINE_JSON_BYTES);

    {
        let db = StorageDb::open(&db_path)?;
        db.upsert_agent_flight_session(&AgentFlightSessionRecord {
            session_id: "flight-big".to_string(),
            pid: 9001,
            harness_id: "claude".to_string(),
            autonomy_flags_json: r#"["--dangerously-skip-permissions"]"#.to_string(),
            cwd: Some("/tmp/proj".to_string()),
            started_at: now,
            ended_at: None,
            status: "active".to_string(),
            checkpoint_json: oversized_json.clone(),
            total_tokens: 42_000,
            estimated_usd: 1.25,
            disk_written_bytes: 65_536,
            outbound_sockets: 3,
            files_mutated: 12,
            timeline_json: oversized_json,
        })?;

        let got = db
            .get_agent_flight_session("flight-big")?
            .ok_or("flight-big missing")?;
        assert_eq!(got.checkpoint_json, expected_checkpoint);
        assert_eq!(got.timeline_json, expected_timeline);
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&got.checkpoint_json)?;
        assert_eq!(
            parsed.last().and_then(|v| v["seq"].as_u64()),
            Some((total_items - 1) as u64)
        );
        assert!(parsed.len() < total_items);

        let listed = db.list_agent_flight_sessions(10)?;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].checkpoint_json, expected_checkpoint);
    }

    // Inspect raw SQLite columns to verify zlib blob storage and empty plain-text column.
    type RawFlightCols = (
        String,
        String,
        Option<Vec<u8>>,
        String,
        String,
        Option<Vec<u8>>,
    );
    let raw = Connection::open(&db_path)?;
    let (cp_txt, cp_enc, cp_blob, tl_txt, tl_enc, tl_blob): RawFlightCols = raw.query_row(
        "SELECT checkpoint_json, checkpoint_encoding, checkpoint_blob,
                timeline_json, timeline_encoding, timeline_blob
         FROM agent_flight_sessions WHERE session_id = 'flight-big'",
        [],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        },
    )?;
    assert!(cp_txt.is_empty());
    assert!(tl_txt.is_empty());
    assert_eq!(cp_enc, "zlib");
    assert_eq!(tl_enc, "zlib");
    let cp_blob_len = cp_blob.as_ref().map_or(0, Vec::len);
    let tl_blob_len = tl_blob.as_ref().map_or(0, Vec::len);
    assert!(cp_blob_len > 0 && cp_blob_len < expected_checkpoint.len() / 2);
    assert!(tl_blob_len > 0 && tl_blob_len < expected_timeline.len() / 2);

    Ok(())
}

#[test]
fn agent_ingest_sessions_spans_and_app_sleep_units_crud_cascade_and_retention() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("ingest_sleep.db");
    let now = utc_ms(Utc::now());
    let now_ms = now.timestamp_millis();
    let old_ms = (now - Duration::days(45)).timestamp_millis();
    let recent_ms = (now - Duration::days(2)).timestamp_millis();

    {
        let db = StorageDb::open(&db_path)?;

        // 1. Agent ingest sessions & spans CRUD + cascade delete.
        db.upsert_agent_ingest_session(&AgentIngestSessionRecord {
            session_id: "ing-active-old".to_string(),
            harness_id: "claude".to_string(),
            source: "otlp_http".to_string(),
            started_at_ms: old_ms,
            ended_at_ms: None,
            total_tokens: 500,
            estimated_usd: 0.02,
            span_count: 2,
            status: "active".to_string(),
            updated_at_ms: old_ms,
        })?;
        db.upsert_agent_ingest_session(&AgentIngestSessionRecord {
            session_id: "ing-done-old".to_string(),
            harness_id: "codex".to_string(),
            source: "jsonl".to_string(),
            started_at_ms: old_ms,
            ended_at_ms: Some(old_ms + 5000),
            total_tokens: 1500,
            estimated_usd: 0.08,
            span_count: 1,
            status: "completed".to_string(),
            updated_at_ms: old_ms + 5000,
        })?;
        db.upsert_agent_ingest_session(&AgentIngestSessionRecord {
            session_id: "ing-cascade".to_string(),
            harness_id: "gemini".to_string(),
            source: "otlp_http".to_string(),
            started_at_ms: recent_ms,
            ended_at_ms: Some(recent_ms + 1000),
            total_tokens: 100,
            estimated_usd: 0.01,
            span_count: 1,
            status: "completed".to_string(),
            updated_at_ms: recent_ms + 1000,
        })?;

        let span_ids = db.insert_agent_ingest_spans(&[
            AgentIngestSpanRecord {
                id: 0,
                session_id: "ing-active-old".to_string(),
                span_kind: "llm_call".to_string(),
                name: "messages.create".to_string(),
                started_at_ms: old_ms,
                duration_ms: 420,
                tokens_in: 300,
                tokens_out: 100,
                usd: 0.01,
                attrs_json: r#"{"model":"sonnet"}"#.to_string(),
            },
            AgentIngestSpanRecord {
                id: 0,
                session_id: "ing-active-old".to_string(),
                span_kind: "tool_use".to_string(),
                name: "cargo_test".to_string(),
                started_at_ms: recent_ms,
                duration_ms: 1200,
                tokens_in: 50,
                tokens_out: 50,
                usd: 0.01,
                attrs_json: r#"{"ok":true}"#.to_string(),
            },
            AgentIngestSpanRecord {
                id: 0,
                session_id: "ing-done-old".to_string(),
                span_kind: "llm_call".to_string(),
                name: "responses.create".to_string(),
                started_at_ms: recent_ms,
                duration_ms: 900,
                tokens_in: 1000,
                tokens_out: 500,
                usd: 0.08,
                attrs_json: "{}".to_string(),
            },
            AgentIngestSpanRecord {
                id: 0,
                session_id: "ing-cascade".to_string(),
                span_kind: "tool_use".to_string(),
                name: "read_file".to_string(),
                started_at_ms: recent_ms,
                duration_ms: 10,
                tokens_in: 80,
                tokens_out: 20,
                usd: 0.01,
                attrs_json: "{}".to_string(),
            },
        ])?;
        assert_eq!(span_ids.len(), 4);

        // Delete `ing-cascade` and confirm ON DELETE CASCADE wipes its span too.
        assert!(db.delete_agent_ingest_session("ing-cascade")?);
        assert!(db.get_agent_ingest_session("ing-cascade")?.is_none());
        assert!(db.list_agent_ingest_spans("ing-cascade", 10)?.is_empty());

        // 2. App sleep units CRUD.
        db.upsert_app_sleep_unit(&AppSleepUnitRecord {
            unit_id: "systemd:user:docker-desktop.service".to_string(),
            app_id: "docker-desktop".to_string(),
            platform: "linux".to_string(),
            unit_kind: "systemd_user".to_string(),
            prior_state: "active".to_string(),
            slept_at_ms: old_ms,
            restored_at_ms: None,
        })?;
        db.upsert_app_sleep_unit(&AppSleepUnitRecord {
            unit_id: "launchd:com.spotify.webhelper".to_string(),
            app_id: "spotify".to_string(),
            platform: "macos".to_string(),
            unit_kind: "launchd_agent".to_string(),
            prior_state: "loaded".to_string(),
            slept_at_ms: old_ms,
            restored_at_ms: Some(old_ms + 10_000),
        })?;
        db.upsert_app_sleep_unit(&AppSleepUnitRecord {
            unit_id: "systemd:user:slack-helper.service".to_string(),
            app_id: "slack".to_string(),
            platform: "linux".to_string(),
            unit_kind: "systemd_user".to_string(),
            prior_state: "active".to_string(),
            slept_at_ms: recent_ms,
            restored_at_ms: None,
        })?;

        // 3. Retention pruning at default 30d:
        //    - `ing-done-old` (finished >30d) + its recent span deleted
        //    - `ing-active-old` kept, while its >30d span is deleted and recent span is kept
        //    - `launchd:com.spotify.webhelper` (restored >30d) deleted
        //    - unrestored units (`docker-desktop`, `slack`) kept indefinitely!
        let report = db.prune_retention_with_policy_at(now, &RetentionPolicy::default())?;
        assert_eq!(report.deleted_agent_ingest_sessions, 1);
        assert_eq!(report.deleted_agent_ingest_spans, 2);
        assert_eq!(report.deleted_app_sleep_units, 1);

        assert!(db.get_agent_ingest_session("ing-done-old")?.is_none());
        assert!(db.get_agent_ingest_session("ing-active-old")?.is_some());
        let remaining_spans = db.list_agent_ingest_spans("ing-active-old", 10)?;
        assert_eq!(remaining_spans.len(), 1);
        assert_eq!(remaining_spans[0].name, "cargo_test");

        assert!(
            db.get_app_sleep_unit("launchd:com.spotify.webhelper")?
                .is_none()
        );
        assert_eq!(db.list_app_sleep_units(None, true)?.len(), 2);
        assert!(db.mark_app_sleep_unit_restored("systemd:user:slack-helper.service", now_ms)?);
        assert_eq!(
            db.list_app_sleep_units(Some("slack"), true)?.len(),
            0,
            "slack unit is now restored"
        );
        assert_eq!(db.list_app_sleep_units(Some("slack"), false)?.len(), 1);
    }

    // 4. Persist across reopen (restart simulation).
    let reopened = StorageDb::open(&db_path)?;
    let persisted = reopened
        .get_app_sleep_unit("systemd:user:docker-desktop.service")?
        .ok_or("slept unit must survive reopen")?;
    assert_eq!(persisted.prior_state, "active");
    assert_eq!(persisted.restored_at_ms, None);
    assert!(reopened.delete_app_sleep_unit("systemd:user:slack-helper.service")?);
    assert!(!reopened.delete_app_sleep_unit("systemd:user:slack-helper.service")?);
    assert_eq!(reopened.list_agent_ingest_sessions(10)?.len(), 1);

    Ok(())
}
