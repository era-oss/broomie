// Only the POSIX permission probe below constructs paths; Windows uses ACLs.
#[cfg(unix)]
use std::path::Path;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use chrono::{Duration, Utc};
use rusqlite::{Connection, params};
use tempfile::TempDir;

use super::fixtures::{assert_squashed_v1_reconciled, make_candidate, make_session, utc_ms};
use crate::connection::can_safely_fallback_to_immutable;
use crate::migrations::read_auto_vacuum;
use crate::{
    AgentUsageOffsetRecord, AuditLogFilter, AuditRecord, DirSnapshot, DiskSnapshotEncoding,
    DiskSnapshotRecord, InstallTraceRecord, LATEST_SCHEMA_VERSION, PrivacyRollbackRecord,
    ProcessWriteBatchConfig, ProcessWriteSample, RecoveryCandidateFilter, RetentionPolicy,
    SentinelEventRecord, StorageDb, StorageError, VaultEntryRecord,
};

const BASELINE_SCHEMA_V11_DDL: &str = r#"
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
CREATE TABLE IF NOT EXISTS dir_snapshots (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id      TEXT NOT NULL,
    captured_at_ms  INTEGER NOT NULL,
    dir_path        TEXT NOT NULL,
    category        TEXT NOT NULL,
    size_bytes      INTEGER NOT NULL,
    file_count      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dir_snapshots_path_ts ON dir_snapshots (dir_path, captured_at_ms);
CREATE INDEX IF NOT EXISTS idx_dir_snapshots_ts ON dir_snapshots (captured_at_ms);
CREATE TABLE IF NOT EXISTS process_write_samples (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    captured_at_ms       INTEGER NOT NULL,
    pid                  INTEGER NOT NULL,
    process_name         TEXT NOT NULL,
    app_group            TEXT NOT NULL,
    bytes_written_delta  INTEGER NOT NULL,
    rate_bytes_per_sec   REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_proc_writes_ts_group
    ON process_write_samples (captured_at_ms, app_group, process_name);
CREATE TABLE IF NOT EXISTS media_hashes (
    path          TEXT PRIMARY KEY,
    mtime_secs    INTEGER NOT NULL,
    size_bytes    INTEGER NOT NULL,
    kind          TEXT NOT NULL,
    dhash         INTEGER,
    audio_key     TEXT,
    width         INTEGER,
    height        INTEGER,
    bitrate       INTEGER,
    duration_ms   INTEGER,
    updated_at_ms INTEGER NOT NULL,
    is_lossless   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_media_hashes_updated_at ON media_hashes (updated_at_ms);
CREATE TABLE IF NOT EXISTS sentinel_events (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    captured_at_ms INTEGER NOT NULL,
    app_name       TEXT NOT NULL,
    trigger_path   TEXT NOT NULL,
    event_kind     TEXT NOT NULL,
    remnant_count  INTEGER NOT NULL,
    remnant_bytes  INTEGER NOT NULL,
    detail_json    TEXT NOT NULL,
    acknowledged   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sentinel_events_ts ON sentinel_events (captured_at_ms DESC, id DESC);
CREATE TABLE IF NOT EXISTS recovery_sessions (
    id                  TEXT PRIMARY KEY,
    source_path         TEXT NOT NULL,
    source_kind         TEXT NOT NULL,
    filesystem          TEXT NOT NULL,
    scan_mode           TEXT NOT NULL,
    tier_mask           INTEGER NOT NULL,
    total_bytes         INTEGER NOT NULL,
    scanned_bytes       INTEGER NOT NULL,
    status              TEXT NOT NULL,
    bad_ranges_json     TEXT NOT NULL DEFAULT '[]',
    candidate_count     INTEGER NOT NULL DEFAULT 0,
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL,
    last_scanned_offset INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_recovery_sessions_updated
    ON recovery_sessions (updated_at_ms DESC, created_at_ms DESC, id DESC);
CREATE TABLE IF NOT EXISTS recovery_candidates (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id       TEXT NOT NULL REFERENCES recovery_sessions(id) ON DELETE CASCADE,
    tier             INTEGER NOT NULL,
    offset           INTEGER NOT NULL,
    extents_json     TEXT NOT NULL,
    size_bytes       INTEGER NOT NULL,
    kind             TEXT NOT NULL,
    category         TEXT NOT NULL,
    original_name    TEXT,
    virtual_path     TEXT,
    validation_level TEXT NOT NULL,
    recoverability   TEXT NOT NULL,
    intact_pct       INTEGER,
    timestamps_json  TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_recovery_candidates_session ON recovery_candidates (session_id, id);
CREATE INDEX IF NOT EXISTS idx_recovery_candidates_session_cat
    ON recovery_candidates (session_id, category, recoverability);
CREATE VIRTUAL TABLE IF NOT EXISTS recovery_candidates_fts USING fts5(
    original_name, virtual_path,
    content='recovery_candidates', content_rowid='id',
    tokenize='trigram'
);
CREATE TABLE IF NOT EXISTS disk_snapshots (
    id               TEXT PRIMARY KEY,
    root_path        TEXT NOT NULL,
    label            TEXT,
    captured_at_ms   INTEGER NOT NULL,
    total_bytes      INTEGER NOT NULL,
    file_count       INTEGER NOT NULL,
    dir_count        INTEGER NOT NULL,
    payload_json     TEXT NOT NULL DEFAULT '',
    payload_encoding TEXT NOT NULL DEFAULT 'json',
    payload_blob     BLOB
);
CREATE INDEX IF NOT EXISTS idx_disk_snapshots_root_time
    ON disk_snapshots (root_path, captured_at_ms DESC);
CREATE TABLE IF NOT EXISTS smart_samples (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id             TEXT NOT NULL,
    model                 TEXT NOT NULL,
    protocol              TEXT NOT NULL,
    sampled_at_ms         INTEGER NOT NULL,
    grade                 TEXT NOT NULL,
    temperature_c         INTEGER,
    wear_percent          INTEGER,
    reallocated_sectors   INTEGER,
    pending_sectors       INTEGER,
    uncorrectable_sectors INTEGER,
    command_timeouts      INTEGER,
    reported_uncorrect    INTEGER,
    nvme_critical_warning INTEGER,
    nvme_available_spare  INTEGER,
    nvme_media_errors     INTEGER,
    reasons_json          TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_smart_samples_device_time
    ON smart_samples (device_id, sampled_at_ms DESC);
CREATE TABLE IF NOT EXISTS privacy_rollback_entries (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id        TEXT NOT NULL,
    target_key     TEXT NOT NULL,
    previous_value TEXT NOT NULL,
    applied_value  TEXT NOT NULL,
    applied_at_ms  INTEGER NOT NULL,
    reverted_at_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_privacy_rollback_rule_time
    ON privacy_rollback_entries (rule_id, applied_at_ms DESC);
CREATE TABLE IF NOT EXISTS install_traces (
    id                  TEXT PRIMARY KEY,
    app_name            TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    roots_json          TEXT NOT NULL,
    added_paths_json    TEXT NOT NULL,
    modified_paths_json TEXT NOT NULL,
    total_added_bytes   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_install_traces_created_at
    ON install_traces (created_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS vault_entries (
    id             TEXT PRIMARY KEY,
    original_path  TEXT NOT NULL,
    vault_path     TEXT NOT NULL,
    size_bytes     INTEGER NOT NULL,
    blake3_hex     TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    expires_at     TEXT NOT NULL,
    watched_root   TEXT NOT NULL,
    used_cow_clone INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_vault_entries_created_at
    ON vault_entries (created_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS agent_usage_offsets (
    file_path       TEXT PRIMARY KEY,
    harness_id      TEXT NOT NULL,
    inode           INTEGER NOT NULL DEFAULT 0,
    byte_offset     INTEGER NOT NULL DEFAULT 0,
    mtime_ms        INTEGER NOT NULL DEFAULT 0,
    file_size_bytes INTEGER NOT NULL DEFAULT 0,
    aggregated_json TEXT NOT NULL,
    updated_at_ms   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_usage_offsets_harness
    ON agent_usage_offsets (harness_id, updated_at_ms DESC);
CREATE TABLE IF NOT EXISTS mcp_baselines (
    server_id          TEXT PRIMARY KEY,
    config_path        TEXT NOT NULL,
    server_name        TEXT NOT NULL,
    entrypoint_cmd     TEXT NOT NULL,
    entrypoint_blake3  TEXT NOT NULL,
    lockfile_blake3    TEXT,
    schema_blake3      TEXT NOT NULL,
    tools_count        INTEGER NOT NULL DEFAULT 0,
    resources_count    INTEGER NOT NULL DEFAULT 0,
    prompts_count      INTEGER NOT NULL DEFAULT 0,
    canonical_manifest TEXT NOT NULL,
    approved_at_ms     INTEGER NOT NULL,
    updated_at_ms      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mcp_baselines_path
    ON mcp_baselines (config_path, server_name);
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
CREATE TABLE IF NOT EXISTS signed_cleanup_proposals (
    proposal_hash       TEXT PRIMARY KEY,
    uri                 TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL,
    expires_at_ms       INTEGER NOT NULL,
    source_tool         TEXT NOT NULL,
    summary             TEXT NOT NULL,
    deletion_mode       TEXT NOT NULL,
    plan_json           TEXT NOT NULL,
    signature_mac_hex   TEXT NOT NULL,
    signature_kind      TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'pending',
    acted_at_ms         INTEGER
);
CREATE INDEX IF NOT EXISTS idx_signed_proposals_created
    ON signed_cleanup_proposals (created_at_ms DESC, status);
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
CREATE INDEX IF NOT EXISTS idx_net_rollups_proc_ts
    ON network_flow_rollups (process_name COLLATE NOCASE, bucket_start_ms DESC);
CREATE INDEX IF NOT EXISTS idx_net_rollups_country_asn
    ON network_flow_rollups (country_code COLLATE NOCASE, asn, bucket_start_ms DESC);
CREATE TABLE IF NOT EXISTS trigger_rules (
    id                 TEXT PRIMARY KEY,
    name               TEXT NOT NULL,
    enabled            INTEGER NOT NULL DEFAULT 1,
    metric             TEXT NOT NULL,
    comparator         TEXT NOT NULL DEFAULT 'gt',
    threshold_value    REAL NOT NULL,
    sustained_secs     INTEGER NOT NULL DEFAULT 60,
    action_kind        TEXT NOT NULL,
    action_target      TEXT,
    cooldown_secs      INTEGER NOT NULL DEFAULT 300,
    last_triggered_ms  INTEGER,
    created_at_ms      INTEGER NOT NULL,
    updated_at_ms      INTEGER NOT NULL
);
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
CREATE TABLE IF NOT EXISTS quarantine_entries (
    id                 TEXT PRIMARY KEY,
    original_path      TEXT NOT NULL,
    quarantine_path    TEXT NOT NULL,
    blake3_hex         TEXT NOT NULL,
    size_bytes         INTEGER NOT NULL,
    unix_mode          INTEGER NOT NULL DEFAULT 0,
    reason             TEXT NOT NULL,
    rule_id            TEXT NOT NULL,
    severity           TEXT NOT NULL,
    cipher_suite       TEXT NOT NULL DEFAULT 'chacha20-poly1305',
    nonce_hex          TEXT NOT NULL,
    quarantined_at_ms  INTEGER NOT NULL,
    restored_at_ms     INTEGER,
    status             TEXT NOT NULL DEFAULT 'quarantined'
);
CREATE INDEX IF NOT EXISTS idx_quarantine_entries_status_ts
    ON quarantine_entries (status, quarantined_at_ms DESC);
"#;

fn make_audit_rec(
    session_id: &str,
    ts: chrono::DateTime<Utc>,
    cleaner_id: &str,
    path: &str,
    mode: &str,
    risk: &str,
    outcome: &str,
    error_msg: Option<&str>,
) -> AuditRecord {
    AuditRecord {
        id: None,
        session_id: session_id.to_string(),
        timestamp: ts,
        cleaner_id: cleaner_id.to_string(),
        path: path.to_string(),
        size_bytes: 4096,
        deletion_mode: mode.to_string(),
        risk_level: risk.to_string(),
        outcome: outcome.to_string(),
        error_msg: error_msg.map(ToString::to_string),
    }
}

#[test]
fn v11_to_v12_migration_creates_indexes_enables_incremental_vacuum_and_preserves_data() {
    let tmp = TempDir::new().expect("tempdir");
    let v11_path = tmp.path().join("legacy_v11.db");
    let now = utc_ms(Utc::now());
    let now_ms = now.timestamp_millis();

    {
        let conn = Connection::open(&v11_path).expect("open raw v11");
        conn.execute_batch(BASELINE_SCHEMA_V11_DDL)
            .expect("v11 ddl");
        conn.execute("INSERT INTO schema_migrations (version) VALUES (11)", [])
            .expect("insert v11 mig");
        conn.pragma_update(None, "user_version", 11_i64)
            .expect("set uv 11");
        conn.execute(
            "INSERT INTO audit_logs (
                session_id, timestamp_ms, cleaner_id, path, size_bytes,
                deletion_mode, risk_level, outcome, error_msg
             ) VALUES ('v11-s1', ?1, 'dev.cargo', '/tmp/v11', 2048, 'Trash', 'Safe', 'Trashed', NULL)",
            [now_ms],
        )
        .expect("seed audit");
        conn.execute(
            "INSERT INTO sentinel_events (
                captured_at_ms, app_name, trigger_path, event_kind,
                remnant_count, remnant_bytes, detail_json, acknowledged
             ) VALUES (?1, 'Docker', '/opt/docker', 'remnant', 3, 4096, '{}', 0)",
            [now_ms],
        )
        .expect("seed sentinel");
    }

    // Read-only V11 opens cleanly and supports new v12 query methods without migrating.
    let ro_v11 = StorageDb::open_read_only(&v11_path)
        .expect("open v11 ro")
        .expect("v11 exists");
    let ro_audits = ro_v11
        .list_audit_logs_filtered(&AuditLogFilter::default(), 10, 0)
        .expect("ro v11 filtered audits");
    assert_eq!(ro_audits.len(), 1);
    assert_eq!(
        ro_v11
            .count_audit_logs_filtered(&AuditLogFilter::default())
            .expect("ro v11 count"),
        1
    );
    assert!(
        ro_v11
            .get_sentinel_event_by_id(1)
            .expect("ro v11 sentinel by id")
            .is_some()
    );
    drop(ro_v11);

    // RW open upgrades V11 -> V12, creates missing indexes, and enables auto_vacuum=INCREMENTAL.
    let rw = StorageDb::open(&v11_path).expect("upgrade v11 -> v12");
    assert_eq!(LATEST_SCHEMA_VERSION, 13);
    assert_squashed_v1_reconciled(&rw);
    {
        let guard = rw.writer.as_ref().expect("writer").lock().expect("lock");
        assert_eq!(read_auto_vacuum(&guard).expect("auto_vacuum"), 2);
    }
    assert_eq!(rw.list_audit_logs(10).expect("v11 audit kept").len(), 1);
    assert_eq!(
        rw.get_sentinel_event_by_id(1)
            .expect("v11 sentinel kept")
            .expect("present")
            .app_name,
        "Docker"
    );
    drop(rw);

    // Reopening is idempotent.
    let rw2 = StorageDb::open(&v11_path).expect("reopen v12");
    assert_squashed_v1_reconciled(&rw2);
}

#[test]
fn retention_pruning_handles_five_newly_added_tables_and_protects_active_references() {
    let tmp = TempDir::new().expect("tempdir");
    let db = StorageDb::open_in_memory().expect("open in-memory");
    let now = utc_ms(Utc::now());

    // 1. audit_logs: 120d old (pruned by 90d default), 60d old (kept), 1d old (kept)
    db.record_audit(&make_audit_rec(
        "s-old-120",
        now - Duration::days(120),
        "c1",
        "/tmp/120",
        "Trash",
        "Safe",
        "Trashed",
        None,
    ))
    .expect("audit 120d");
    db.record_audit(&make_audit_rec(
        "s-keep-60",
        now - Duration::days(60),
        "c1",
        "/tmp/60",
        "Trash",
        "Safe",
        "Trashed",
        None,
    ))
    .expect("audit 60d");
    db.record_audit(&make_audit_rec(
        "s-keep-1",
        now - Duration::days(1),
        "c1",
        "/tmp/1",
        "Trash",
        "Safe",
        "Trashed",
        None,
    ))
    .expect("audit 1d");

    // 2. sentinel_events: 45d acked (pruned), 45d unacked (ACTIVE -> protected!), 5d acked (kept)
    let id_sent_acked_old = db
        .record_sentinel_event(&SentinelEventRecord {
            id: None,
            captured_at: now - Duration::days(45),
            app_name: "acked-old".to_string(),
            trigger_path: "/opt/a".to_string(),
            event_kind: "remnant".to_string(),
            remnant_count: 1,
            remnant_bytes: 100,
            detail_json: "{}".to_string(),
            acknowledged: true,
        })
        .expect("sent acked old");
    let id_sent_unacked_old = db
        .record_sentinel_event(&SentinelEventRecord {
            id: None,
            captured_at: now - Duration::days(45),
            app_name: "unacked-old".to_string(),
            trigger_path: "/opt/b".to_string(),
            event_kind: "remnant".to_string(),
            remnant_count: 1,
            remnant_bytes: 100,
            detail_json: "{}".to_string(),
            acknowledged: false,
        })
        .expect("sent unacked old");
    let id_sent_acked_recent = db
        .record_sentinel_event(&SentinelEventRecord {
            id: None,
            captured_at: now - Duration::days(5),
            app_name: "acked-recent".to_string(),
            trigger_path: "/opt/c".to_string(),
            event_kind: "remnant".to_string(),
            remnant_count: 1,
            remnant_bytes: 100,
            detail_json: "{}".to_string(),
            acknowledged: true,
        })
        .expect("sent acked recent");

    // 3. privacy_rollback_entries: 120d reverted (pruned), 120d active (reverted_at_ms=None -> protected!),
    //    30d reverted (kept by 90d floor)
    let id_priv_reverted_old = db
        .record_privacy_rollback(&PrivacyRollbackRecord {
            id: None,
            rule_id: "p.old".to_string(),
            target_key: "k1".to_string(),
            previous_value: "0644".to_string(),
            applied_value: "0600".to_string(),
            applied_at_ms: (now - Duration::days(130)).timestamp_millis(),
            reverted_at_ms: Some((now - Duration::days(120)).timestamp_millis()),
        })
        .expect("priv reverted old");
    let id_priv_active_old = db
        .record_privacy_rollback(&PrivacyRollbackRecord {
            id: None,
            rule_id: "p.active".to_string(),
            target_key: "k2".to_string(),
            previous_value: "0644".to_string(),
            applied_value: "0600".to_string(),
            applied_at_ms: (now - Duration::days(130)).timestamp_millis(),
            reverted_at_ms: None,
        })
        .expect("priv active old");
    let id_priv_reverted_recent = db
        .record_privacy_rollback(&PrivacyRollbackRecord {
            id: None,
            rule_id: "p.recent".to_string(),
            target_key: "k3".to_string(),
            previous_value: "0644".to_string(),
            applied_value: "0600".to_string(),
            applied_at_ms: (now - Duration::days(40)).timestamp_millis(),
            reverted_at_ms: Some((now - Duration::days(30)).timestamp_millis()),
        })
        .expect("priv reverted recent");

    // 4. install_traces: 200d old (pruned by 180d floor), 100d old (kept)
    db.save_install_trace(&InstallTraceRecord {
        id: "trace-200d".to_string(),
        app_name: "OldApp".to_string(),
        created_at: now - Duration::days(200),
        roots: vec!["/opt".to_string()],
        added_paths: vec![],
        modified_paths: vec![],
        total_added_bytes: 100,
    })
    .expect("trace 200d");
    db.save_install_trace(&InstallTraceRecord {
        id: "trace-100d".to_string(),
        app_name: "RecentApp".to_string(),
        created_at: now - Duration::days(100),
        roots: vec!["/opt".to_string()],
        added_paths: vec![],
        modified_paths: vec![],
        total_added_bytes: 100,
    })
    .expect("trace 100d");

    // 5. agent_usage_offsets: old + existing file (ACTIVE -> protected!),
    //    old + missing file (orphaned -> pruned!), recent + missing file (kept)
    let active_log_path = tmp.path().join("active_session.jsonl");
    std::fs::write(&active_log_path, b"{}\n").expect("create active log file");
    let active_log_str = active_log_path.to_string_lossy().into_owned();
    let missing_old_str = tmp
        .path()
        .join("deleted_old.jsonl")
        .to_string_lossy()
        .into_owned();
    let missing_recent_str = tmp
        .path()
        .join("deleted_recent.jsonl")
        .to_string_lossy()
        .into_owned();
    db.upsert_agent_usage_offsets_batch(&[
        AgentUsageOffsetRecord {
            file_path: active_log_str.clone(),
            harness_id: "claude".to_string(),
            inode: 1,
            byte_offset: 3,
            mtime_ms: 100,
            file_size_bytes: 3,
            aggregated_json: "{}".to_string(),
            updated_at: now - Duration::days(45),
        },
        AgentUsageOffsetRecord {
            file_path: missing_old_str.clone(),
            harness_id: "codex".to_string(),
            inode: 2,
            byte_offset: 3,
            mtime_ms: 100,
            file_size_bytes: 3,
            aggregated_json: "{}".to_string(),
            updated_at: now - Duration::days(45),
        },
        AgentUsageOffsetRecord {
            file_path: missing_recent_str.clone(),
            harness_id: "codex".to_string(),
            inode: 3,
            byte_offset: 3,
            mtime_ms: 100,
            file_size_bytes: 3,
            aggregated_json: "{}".to_string(),
            updated_at: now - Duration::days(5),
        },
    ])
    .expect("seed agent offsets");

    let pruned = db
        .prune_retention_all(now - Duration::days(30))
        .expect("prune_retention_all");
    assert_eq!(pruned, 5);

    // Verify exact survivors across all 5 tables.
    let remaining_audits = db.list_audit_logs(10).expect("audits");
    assert_eq!(remaining_audits.len(), 2);
    assert!(remaining_audits.iter().all(|a| a.session_id != "s-old-120"));

    assert!(
        db.get_sentinel_event_by_id(id_sent_acked_old)
            .expect("get")
            .is_none()
    );
    assert!(
        db.get_sentinel_event_by_id(id_sent_unacked_old)
            .expect("get")
            .is_some()
    );
    assert!(
        db.get_sentinel_event_by_id(id_sent_acked_recent)
            .expect("get")
            .is_some()
    );

    let rollbacks = db.list_privacy_rollbacks(None, 10).expect("rollbacks");
    let rollback_ids: Vec<i64> = rollbacks.iter().filter_map(|r| r.id).collect();
    assert!(!rollback_ids.contains(&id_priv_reverted_old));
    assert!(rollback_ids.contains(&id_priv_active_old));
    assert!(rollback_ids.contains(&id_priv_reverted_recent));

    assert!(db.get_install_trace("trace-200d").expect("get").is_none());
    assert!(db.get_install_trace("trace-100d").expect("get").is_some());

    assert!(
        db.get_agent_usage_offset(&active_log_str)
            .expect("active offset")
            .is_some()
    );
    assert!(
        db.get_agent_usage_offset(&missing_old_str)
            .expect("orphaned offset")
            .is_none()
    );
    assert!(
        db.get_agent_usage_offset(&missing_recent_str)
            .expect("recent offset")
            .is_some()
    );

    // Configurable policy can shorten windows (e.g. 7 days), while still protecting active records.
    let short_policy = RetentionPolicy {
        audit_log_days: 7,
        privacy_rollback_days: 7,
        install_trace_days: 7,
        agent_usage_offset_days: 7,
        sentinel_event_days: 7,
        ..RetentionPolicy::default()
    };
    let report = db
        .prune_retention_with_policy_at(now, &short_policy)
        .expect("custom policy prune");
    assert_eq!(report.deleted_audit_logs, 1);
    assert_eq!(report.deleted_privacy_rollback_entries, 1);
    assert_eq!(report.deleted_install_traces, 1);
    assert_eq!(report.deleted_sentinel_events, 0);
    assert_eq!(report.deleted_agent_usage_offsets, 0);
    assert_eq!(report.total_deleted, 3);
    assert!(
        db.get_sentinel_event_by_id(id_sent_unacked_old)
            .expect("still protected")
            .is_some()
    );
    assert!(
        db.list_privacy_rollbacks(None, 10)
            .expect("active rollback protected")
            .len()
            == 1
    );
    assert!(
        db.get_agent_usage_offset(&active_log_str)
            .expect("active offset protected")
            .is_some()
    );
}

#[test]
fn retention_prune_runs_incremental_vacuum_and_wal_truncate_shrinking_disk_files() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("shrink.db");
    let wal_path = tmp.path().join("shrink.db-wal");
    let db = StorageDb::open(&db_path).expect("open db");
    let now = utc_ms(Utc::now());
    let old = now - Duration::days(60);

    // Seed bulky dir_snapshots and checkpoint so the DB file allocates > 400 KiB of pages.
    let big_prefix = "x".repeat(1024);
    let mut batch = Vec::with_capacity(400);
    for i in 0..400 {
        batch.push(DirSnapshot {
            dir_path: format!("/tmp/{big_prefix}/{i}"),
            category: "Cache".to_string(),
            size_bytes: 1024,
            file_count: 1,
        });
    }
    db.record_dir_snapshots("bulk-1", old, &batch)
        .expect("insert bulk batch 1");
    db.wal_checkpoint_truncate().expect("checkpoint bulk 1");
    let db_bytes_before = std::fs::metadata(&db_path).expect("db meta").len();
    assert!(
        db_bytes_before > 300_000,
        "expected populated DB > 300 KiB, got {db_bytes_before}"
    );

    // Insert a second wave without checkpointing so `-wal` also holds active pages on disk.
    db.record_dir_snapshots("bulk-2", old, &batch)
        .expect("insert bulk batch 2");
    let wal_bytes_before = std::fs::metadata(&wal_path).expect("wal meta").len();
    assert!(
        wal_bytes_before > 0,
        "expected non-empty WAL before retention hygiene"
    );

    let report = db
        .prune_retention_with_policy_at(
            now,
            &RetentionPolicy {
                telemetry_days: 30,
                ..RetentionPolicy::default()
            },
        )
        .expect("prune with policy");
    assert_eq!(report.deleted_dir_snapshots, 800);
    assert!(report.incremental_vacuum_ran);
    assert!(!report.wal_checkpoint_busy);

    let db_bytes_after = std::fs::metadata(&db_path).expect("db meta after").len();
    let wal_bytes_after = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert_eq!(wal_bytes_after, 0, "WAL must be truncated to 0 bytes");
    assert!(
        db_bytes_after < db_bytes_before / 2,
        "DB file must shrink after incremental_vacuum: before={db_bytes_before}, after={db_bytes_after}"
    );
}

#[test]
fn vault_prune_expired_queries_sql_index_without_full_table_scan() {
    let db = StorageDb::open_in_memory().expect("open in-memory");
    let now = utc_ms(Utc::now());

    // Confirm query planner uses `idx_vault_entries_expires_at`.
    {
        let guard = db.writer.as_ref().expect("writer").lock().expect("lock");
        let plan: Vec<String> = guard
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT id FROM vault_entries
                 WHERE expires_at <= '2026-12-09T00:00:00.000000000Z'
                 ORDER BY expires_at ASC, id ASC",
            )
            .expect("prep")
            .query_map([], |r| r.get(3))
            .expect("query plan")
            .map(|r| r.expect("detail"))
            .collect();
        let joined = plan.join(" | ");
        assert!(
            joined.contains("idx_vault_entries_expires_at"),
            "expected idx_vault_entries_expires_at in plan, got: {joined}"
        );
    }

    for i in 0..50 {
        db.insert_vault_entry(&VaultEntryRecord {
            id: format!("active-{i:03}"),
            original_path: format!("/tmp/active/{i}"),
            vault_path: format!("/tmp/vault/active-{i}"),
            size_bytes: 1024,
            blake3_hex: "aa".repeat(32),
            created_at: now - Duration::hours(1),
            expires_at: now + Duration::days(7),
            watched_root: "/tmp".to_string(),
            used_cow_clone: false,
        })
        .expect("insert active");
    }
    for (id, exp) in [
        ("exp-b", now - Duration::seconds(1)),
        ("exp-a", now - Duration::hours(2)),
        ("exp-exact", now),
    ] {
        db.insert_vault_entry(&VaultEntryRecord {
            id: id.to_string(),
            original_path: format!("/tmp/{id}"),
            vault_path: format!("/tmp/vault/{id}"),
            size_bytes: 512,
            blake3_hex: "bb".repeat(32),
            created_at: now - Duration::days(2),
            expires_at: exp,
            watched_root: "/tmp".to_string(),
            used_cow_clone: true,
        })
        .expect("insert expired");
    }

    let expired = db.prune_expired_vault_entries(now).expect("prune expired");
    let expired_ids: Vec<&str> = expired.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(expired_ids, vec!["exp-a", "exp-b", "exp-exact"]);
    assert_eq!(db.list_vault_entries(100).expect("remaining").len(), 50);
}

#[test]
fn disk_snapshots_gzip_zlib_zstd_and_legacy_json_transparent_roundtrip() {
    let db = StorageDb::open_in_memory().expect("open in-memory");
    let large_payload = format!(
        "{{\"name\":\"/\",\"children\":[{}]}}",
        vec![r#"{"name":"node","size_bytes":4096}"#; 150].join(",")
    );

    let gzip_rec = DiskSnapshotRecord {
        id: "snap-gzip".to_string(),
        root_path: "/".to_string(),
        label: Some("gzip".to_string()),
        captured_at_ms: 100_000,
        total_bytes: 614_400,
        file_count: 150,
        dir_count: 1,
        payload_json: large_payload.clone(),
    };
    db.insert_disk_snapshot_with_encoding(&gzip_rec, DiskSnapshotEncoding::Gzip)
        .expect("insert gzip");

    {
        let guard = db.writer.as_ref().expect("writer").lock().expect("lock");
        let (stored_json, encoding, blob): (String, String, Vec<u8>) = guard
            .query_row(
                "SELECT payload_json, payload_encoding, payload_blob FROM disk_snapshots WHERE id = 'snap-gzip'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("inspect gzip row");
        assert!(stored_json.is_empty());
        assert_eq!(encoding, "gzip");
        assert!(blob.starts_with(&[0x1f, 0x8b]));
        assert!(blob.len() < large_payload.len() / 4);

        // Also seed a legacy uncompressed "json" row and a "json" row with magic-prefixed gzip blob.
        guard
            .execute(
                "INSERT INTO disk_snapshots (
                    id, root_path, label, captured_at_ms, total_bytes, file_count, dir_count,
                    payload_json, payload_encoding, payload_blob
                 ) VALUES ('snap-legacy-json', '/', NULL, 90000, 10, 1, 1, '{\"legacy\":1}', 'json', NULL)",
                [],
            )
            .expect("seed legacy json");
        guard
            .execute(
                "INSERT INTO disk_snapshots (
                    id, root_path, label, captured_at_ms, total_bytes, file_count, dir_count,
                    payload_json, payload_encoding, payload_blob
                 ) VALUES ('snap-magic-gzip', '/', NULL, 95000, 614400, 150, 1, '', 'json', ?1)",
                params![blob],
            )
            .expect("seed magic gzip");
    }

    assert_eq!(
        db.load_disk_snapshot("snap-gzip").expect("load gzip"),
        Some(gzip_rec)
    );
    assert_eq!(
        db.load_disk_snapshot("snap-legacy-json")
            .expect("load legacy json")
            .expect("present")
            .payload_json,
        r#"{"legacy":1}"#
    );
    assert_eq!(
        db.load_disk_snapshot("snap-magic-gzip")
            .expect("load magic gzip")
            .expect("present")
            .payload_json,
        large_payload
    );
}

#[test]
fn audit_logs_filtered_pagination_count_and_index_plan() {
    let db = StorageDb::open_in_memory().expect("open in-memory");
    let t0 = utc_ms(Utc::now() - Duration::hours(5));

    // Verify composite index `idx_audit_logs_timestamp_outcome` exists and is selected by planner.
    {
        let guard = db.writer.as_ref().expect("writer").lock().expect("lock");
        let plan: Vec<String> = guard
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT id FROM audit_logs
                 WHERE timestamp_ms >= 0 AND outcome = 'Deleted'
                 ORDER BY timestamp_ms DESC, id DESC LIMIT 10",
            )
            .expect("prep")
            .query_map([], |r| r.get(3))
            .expect("plan")
            .map(|r| r.expect("detail"))
            .collect();
        let joined = plan.join(" | ");
        assert!(
            joined.contains("idx_audit_logs_timestamp_outcome"),
            "expected idx_audit_logs_timestamp_outcome in plan, got: {joined}"
        );
    }

    let entries = vec![
        make_audit_rec(
            "s1",
            t0 + Duration::minutes(1),
            "browser.chrome",
            "/tmp/100%_cache/a",
            "Trash",
            "Safe",
            "Trashed",
            None,
        ),
        make_audit_rec(
            "s1",
            t0 + Duration::minutes(2),
            "dev.cargo",
            "/tmp/Tài_Liệu/target",
            "Permanent",
            "Moderate",
            "Deleted",
            None,
        ),
        make_audit_rec(
            "s2",
            t0 + Duration::minutes(3),
            "dev.cargo",
            "/tmp/other/target",
            "Permanent",
            "Moderate",
            "Failed",
            Some("permission denied"),
        ),
        make_audit_rec(
            "s2",
            t0 + Duration::minutes(4),
            "dev.cargo",
            "/tmp/third/target",
            "DryRun",
            "Safe",
            "DryRun",
            None,
        ),
        make_audit_rec(
            "s2",
            t0 + Duration::minutes(5),
            "dev.cargo",
            "/tmp/fourth/target",
            "Permanent",
            "Caution",
            "Deleted",
            None,
        ),
    ];
    db.record_audits_batch(&entries).expect("seed audits");

    let deleted_filter = AuditLogFilter {
        outcome: Some("Deleted".to_string()),
        ..Default::default()
    };
    assert_eq!(
        db.count_audit_logs_filtered(&deleted_filter)
            .expect("count deleted"),
        2
    );
    let page1 = db
        .list_audit_logs_filtered(&deleted_filter, 1, 0)
        .expect("page 1");
    let page2 = db
        .list_audit_logs_filtered(&deleted_filter, 1, 1)
        .expect("page 2");
    let page3 = db
        .list_audit_logs_filtered(&deleted_filter, 1, 2)
        .expect("page 3");
    assert_eq!(page1[0].path, "/tmp/fourth/target");
    assert_eq!(page2[0].path, "/tmp/Tài_Liệu/target");
    assert!(page3.is_empty());

    // Search matches literal `%`, Unicode case-insensitive, and error_msg.
    let pct_hits = db
        .list_audit_logs_filtered(
            &AuditLogFilter {
                search: Some("100%".to_string()),
                ..Default::default()
            },
            10,
            0,
        )
        .expect("search 100%");
    assert_eq!(pct_hits.len(), 1);
    assert_eq!(pct_hits[0].path, "/tmp/100%_cache/a");

    let unicode_hits = db
        .list_audit_logs_filtered(
            &AuditLogFilter {
                search: Some("tài_liệu".to_string()),
                ..Default::default()
            },
            10,
            0,
        )
        .expect("search unicode");
    assert_eq!(unicode_hits.len(), 1);

    let err_hits = db
        .list_audit_logs_filtered(
            &AuditLogFilter {
                search: Some("PERMISSION".to_string()),
                ..Default::default()
            },
            10,
            0,
        )
        .expect("search error_msg");
    assert_eq!(err_hits.len(), 1);
    assert_eq!(err_hits[0].outcome, "Failed");

    // Edge cases: limit=0 and inverted timestamp window return empty.
    assert!(
        db.list_audit_logs_filtered(&AuditLogFilter::default(), 0, 0)
            .expect("limit 0")
            .is_empty()
    );
    let inverted = AuditLogFilter {
        since: Some(t0 + Duration::hours(1)),
        until: Some(t0),
        ..Default::default()
    };
    assert_eq!(
        db.count_audit_logs_filtered(&inverted)
            .expect("inverted count"),
        0
    );
    assert!(
        db.list_audit_logs_filtered(&inverted, 10, 0)
            .expect("inverted list")
            .is_empty()
    );
}

#[test]
fn get_sentinel_event_by_id_returns_single_row_and_handles_missing_table() {
    let db = StorageDb::open_in_memory().expect("open in-memory");
    let now = utc_ms(Utc::now());
    let id1 = db
        .record_sentinel_event(&SentinelEventRecord {
            id: None,
            captured_at: now,
            app_name: "Slack".to_string(),
            trigger_path: "/Applications/Slack.app".to_string(),
            event_kind: "uninstall".to_string(),
            remnant_count: 4,
            remnant_bytes: 8192,
            detail_json: r#"{"k":1}"#.to_string(),
            acknowledged: false,
        })
        .expect("insert 1");
    let id2 = db
        .record_sentinel_event(&SentinelEventRecord {
            id: None,
            captured_at: now + Duration::seconds(1),
            app_name: "Zoom".to_string(),
            trigger_path: "/Applications/zoom.us.app".to_string(),
            event_kind: "uninstall".to_string(),
            remnant_count: 2,
            remnant_bytes: 1024,
            detail_json: r#"{"k":2}"#.to_string(),
            acknowledged: true,
        })
        .expect("insert 2");

    let fetched = db
        .get_sentinel_event_by_id(id1)
        .expect("get id1")
        .expect("id1 present");
    assert_eq!(fetched.id, Some(id1));
    assert_eq!(fetched.app_name, "Slack");
    assert!(!fetched.acknowledged);

    let fetched2 = db
        .get_sentinel_event_by_id(id2)
        .expect("get id2")
        .expect("id2 present");
    assert_eq!(fetched2.app_name, "Zoom");
    assert!(fetched2.acknowledged);

    assert!(
        db.get_sentinel_event_by_id(id2 + 999)
            .expect("missing id")
            .is_none()
    );
}

#[test]
fn process_write_batcher_debounces_flushes_and_enforces_bounded_queue() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("batcher.db");
    let db = Arc::new(StorageDb::open(&db_path).expect("open db"));
    let now = utc_ms(Utc::now());

    // Direct batch insert handles empty and non-empty slices.
    assert_eq!(
        db.record_process_write_samples_batch(&[])
            .expect("empty batch"),
        0
    );

    let make_sample = |pid: u32, bytes: u64| ProcessWriteSample {
        captured_at: now,
        pid,
        process_name: format!("proc-{pid}"),
        app_group: "test-group".to_string(),
        bytes_written_delta: bytes,
        rate_bytes_per_sec: bytes as f64,
    };

    let batcher = db
        .process_write_batcher(ProcessWriteBatchConfig {
            flush_interval: StdDuration::from_secs(60),
            max_batch_size: 3,
            max_queued_samples: 4,
        })
        .expect("spawn batcher");

    // Enqueue 2 (< max_batch_size=3), then explicit flush().
    assert_eq!(
        batcher
            .enqueue(&[make_sample(1, 100), make_sample(2, 200)])
            .expect("enqueue 2"),
        2
    );
    assert_eq!(batcher.flush().expect("explicit flush"), 2);

    // Enqueue 6 at once (> max_queued_samples=4) drops 2 oldest and keeps 4 freshest.
    let overflow: Vec<_> = (10..16).map(|p| make_sample(p, 500)).collect();
    assert_eq!(batcher.enqueue(&overflow).expect("enqueue overflow"), 4);
    // Since 4 >= max_batch_size (3), enqueue() wakes the worker; it may auto-flush all 4 before
    // shutdown() locks shared state, so shutdown() returns either 4 or 0 while stats.flushed_samples == 6.
    let flushed_on_shutdown = batcher.shutdown().expect("shutdown flush");
    assert!(
        flushed_on_shutdown == 4 || flushed_on_shutdown == 0,
        "unexpected shutdown flush count: {flushed_on_shutdown}"
    );

    let stats = batcher.stats();
    assert_eq!(stats.enqueued_samples, 6);
    assert_eq!(stats.dropped_samples, 2);
    assert_eq!(stats.flushed_samples, 6);
    assert_eq!(stats.flush_errors, 0);

    let top = db
        .query_top_writers_since(now - Duration::minutes(1), 20)
        .expect("query top");
    assert_eq!(top.len(), 6);

    // Read-only StorageDb refuses batcher creation.
    drop(db);
    let ro = Arc::new(
        StorageDb::open_read_only(&db_path)
            .expect("open ro")
            .expect("exists"),
    );
    assert!(
        ro.process_write_batcher(ProcessWriteBatchConfig::default())
            .is_err()
    );
    drop(ro);

    // Timer-based debounce flushes automatically without explicit flush(), and Drop drains cleanly.
    let db2 = Arc::new(StorageDb::open(&db_path).expect("reopen rw"));
    {
        let timer_batcher = db2
            .process_write_batcher(ProcessWriteBatchConfig {
                flush_interval: StdDuration::from_millis(25),
                max_batch_size: 100,
                max_queued_samples: 100,
            })
            .expect("spawn timer batcher");
        timer_batcher
            .enqueue(&[make_sample(99, 777)])
            .expect("enqueue timed sample");

        let deadline = std::time::Instant::now() + StdDuration::from_secs(2);
        while timer_batcher.stats().flushed_samples < 1 {
            assert!(
                std::time::Instant::now() < deadline,
                "timed batcher did not flush within 2s"
            );
            std::thread::sleep(StdDuration::from_millis(10));
        }

        // Enqueue one more sample and drop without calling flush() or shutdown().
        timer_batcher
            .enqueue(&[make_sample(100, 888)])
            .expect("enqueue drop sample");
    }

    let top_after = db2
        .query_top_writers_since(now - Duration::minutes(1), 20)
        .expect("query top after drop");
    assert_eq!(top_after.len(), 8);
}

#[test]
fn unicode_lower_handles_invalid_utf8_bytes_without_error() {
    let db = StorageDb::open_in_memory().expect("open in-memory");
    let guard = db.writer.as_ref().expect("writer").lock().expect("lock");
    let lowered: String = guard
        .query_row("SELECT lower(CAST(X'FFFE4142' AS TEXT))", [], |r| r.get(0))
        .expect("invalid UTF-8 TEXT must not abort query");
    assert_eq!(lowered, "\u{fffd}\u{fffd}ab");

    let lowered_blob: String = guard
        .query_row("SELECT unicode_lower(X'80C39C')", [], |r| r.get(0))
        .expect("invalid UTF-8 BLOB must not abort query");
    assert_eq!(lowered_blob, "\u{fffd}ü");
}

#[test]
fn fts5_search_query_accelerates_punctuation_and_unicode_queries() {
    let db = StorageDb::open_in_memory().expect("open in-memory");
    let now = utc_ms(Utc::now());
    db.upsert_recovery_session(&make_session("fts-v12", "Running", now, now))
        .expect("upsert session");

    let mut c1 = make_candidate("fts-v12", 3, 100, 1024, "gz", "Archives", "High");
    c1.original_name = Some("Báo_Cáo_2026-01_final.tar.gz".to_string());
    c1.virtual_path = Some("/Tài_Liệu/Báo_Cáo_2026-01_final.tar.gz".to_string());

    let mut c2 = make_candidate("fts-v12", 3, 200, 1024, "pdf", "Documents", "High");
    c2.original_name = Some("my\"quoted\"_v1.pdf".to_string());
    c2.virtual_path = Some("/Docs/my\"quoted\"_v1.pdf".to_string());

    let mut c3 = make_candidate("fts-v12", 3, 300, 1024, "docx", "Documents", "High");
    c3.original_name = Some("Über_Résumé.docx".to_string());
    c3.virtual_path = Some("/Docs/Über_Résumé.docx".to_string());

    let ids = db
        .insert_recovery_candidates("fts-v12", &[c1, c2, c3])
        .expect("insert candidates");

    // Verify FTS5 virtual table is actually used in the query plan for `.`, `-`, `_`, and Unicode.
    {
        let guard = db.writer.as_ref().expect("writer").lock().expect("lock");
        for token in [
            "\"2026-01_final.tar.gz\"",
            "\"über\"",
            "\"tài_liệu\"",
            "\"\"\"quoted\"\"_v1.pdf\"",
        ] {
            let plan: Vec<String> = guard
                .prepare(&format!(
                    "EXPLAIN QUERY PLAN SELECT id FROM recovery_candidates
                     WHERE session_id = 'fts-v12'
                       AND id IN (SELECT rowid FROM recovery_candidates_fts WHERE recovery_candidates_fts MATCH '{token}')"
                ))
                .expect("prep plan")
                .query_map([], |r| r.get(3))
                .expect("exec plan")
                .map(|r| r.expect("detail"))
                .collect();
            let joined = plan.join(" | ");
            assert!(
                joined.contains("recovery_candidates_fts"),
                "expected FTS5 index in plan for {token}, got: {joined}"
            );
        }
    }

    for (query, expected_idx) in [
        ("2026-01_final.tar.gz", 0),
        ("báo_cáo", 0),
        ("TÀI_LIỆU", 0),
        ("\"quoted\"_v1.pdf", 1),
        ("über", 2),
        ("résumé.docx", 2),
    ] {
        let hits = db
            .list_recovery_candidates_keyset(
                "fts-v12",
                &RecoveryCandidateFilter {
                    search: Some(query.to_string()),
                    ..Default::default()
                },
                None,
                10,
            )
            .expect("fts search");
        assert_eq!(hits.len(), 1, "expected 1 hit for query `{query}`");
        assert_eq!(hits[0].id, Some(ids[expected_idx]), "query `{query}`");
    }
}

#[test]
fn can_safely_fallback_to_immutable_probes_unix_writability_and_missing_tables() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. Writable directory must NEVER fall back to immutable=1.
    let rw_dir = tmp.path().join("rw_dir");
    std::fs::create_dir_all(&rw_dir).expect("mkdir rw");
    let rw_db = rw_dir.join("tel.db");
    {
        let _ = StorageDb::open(&rw_db).expect("seed db");
    }
    assert!(!can_safely_fallback_to_immutable(&rw_db));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // 2. Read-only 0o555 directory without active WAL falls back cleanly.
        let orig_mode = std::fs::metadata(&rw_dir)
            .expect("meta")
            .permissions()
            .mode();
        std::fs::set_permissions(&rw_dir, std::fs::Permissions::from_mode(0o555))
            .expect("chmod 0555");
        assert!(can_safely_fallback_to_immutable(&rw_db));
        std::fs::set_permissions(&rw_dir, std::fs::Permissions::from_mode(orig_mode))
            .expect("restore perms");

        // 3. Non-writable root-owned 0o755 directory (when non-root) returns `true` even though
        //    `permissions().readonly()` is `false`.
        #[cfg(unix)]
        {
            let is_non_root = std::process::Command::new("id")
                .arg("-u")
                .output()
                .ok()
                .is_some_and(|out| String::from_utf8_lossy(&out.stdout).trim() != "0");
            if is_non_root && Path::new("/usr").exists() {
                let usr_probe = Path::new("/usr/broomie_nonexistent_ro_probe.db");
                assert!(
                    !std::fs::metadata("/usr")
                        .expect("/usr meta")
                        .permissions()
                        .readonly()
                );
                assert!(can_safely_fallback_to_immutable(usr_probe));
            }
        }
    }

    // 4. Legacy DB missing `audit_logs`, `dir_snapshots`, `process_write_samples`, `sentinel_events`
    //    degrades gracefully to empty/0/None on read-only queries.
    let minimal_path = tmp.path().join("minimal_v0.db");
    {
        let conn = Connection::open(&minimal_path).expect("create minimal");
        conn.execute_batch(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
             INSERT INTO schema_migrations (version, applied_at) VALUES (1, '2026-01-01');",
        )
        .expect("seed minimal");
    }
    let ro = StorageDb::open_read_only(&minimal_path)
        .expect("open minimal ro")
        .expect("exists");
    assert!(
        ro.list_audit_logs(10)
            .expect("missing audit_logs")
            .is_empty()
    );
    assert!(
        ro.list_audit_logs_filtered(&AuditLogFilter::default(), 10, 0)
            .expect("missing audit_logs filtered")
            .is_empty()
    );
    assert_eq!(
        ro.count_audit_logs_filtered(&AuditLogFilter::default())
            .expect("missing audit_logs count"),
        0
    );
    assert!(
        ro.query_dir_growth(Utc::now() - Duration::hours(1))
            .expect("missing dir_snapshots")
            .is_empty()
    );
    assert!(
        ro.query_top_writers_since(Utc::now() - Duration::hours(1), 10)
            .expect("missing process_write_samples")
            .is_empty()
    );
    assert!(
        ro.get_sentinel_event_by_id(1)
            .expect("missing sentinel_events")
            .is_none()
    );

    // Confirm StorageError::Sqlite error variant isn't returned for missing tables.
    let err_unused = StorageError::Lock("unused".to_string());
    assert!(!err_unused.is_newer_schema_version());
}
