use chrono::{DateTime, Utc};
use rusqlite::Connection;

use crate::migrations::{
    existing_index_names, existing_master_names, read_user_version, table_columns,
};
use crate::schema::{
    BASELINE_INDEXES, BASELINE_TABLES, BASELINE_TRIGGERS, BASELINE_VIRTUAL_TABLES,
    LATEST_SCHEMA_VERSION, LEGACY_DEPRECATED_INDEXES,
};
use crate::{
    DiskSnapshotRecord, PrivacyRollbackRecord, RecoveryCandidateRecord, RecoverySessionRecord,
    SmartSampleRecord, StorageDb,
};

pub(super) const BASELINE_SCHEMA_V9: &str = r#"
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
CREATE INDEX IF NOT EXISTS idx_audit_logs_ts
    ON audit_logs (timestamp_ms DESC, id DESC);
CREATE TABLE IF NOT EXISTS dir_snapshots (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id      TEXT NOT NULL,
    captured_at_ms  INTEGER NOT NULL,
    dir_path        TEXT NOT NULL,
    category        TEXT NOT NULL,
    size_bytes      INTEGER NOT NULL,
    file_count      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dir_snapshots_path_ts
    ON dir_snapshots (dir_path, captured_at_ms);
CREATE INDEX IF NOT EXISTS idx_dir_snapshots_ts
    ON dir_snapshots (captured_at_ms);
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
CREATE INDEX IF NOT EXISTS idx_media_hashes_updated_at
    ON media_hashes (updated_at_ms);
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
CREATE INDEX IF NOT EXISTS idx_sentinel_events_ts
    ON sentinel_events (captured_at_ms DESC, id DESC);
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
CREATE INDEX IF NOT EXISTS idx_recovery_candidates_session
    ON recovery_candidates (session_id, id);
CREATE INDEX IF NOT EXISTS idx_recovery_candidates_session_cat
    ON recovery_candidates (session_id, category, recoverability);
CREATE VIRTUAL TABLE IF NOT EXISTS recovery_candidates_fts USING fts5(
    original_name, virtual_path,
    content='recovery_candidates', content_rowid='id',
    tokenize='trigram'
);
CREATE TRIGGER IF NOT EXISTS trg_recovery_candidates_ai
AFTER INSERT ON recovery_candidates BEGIN
    INSERT INTO recovery_candidates_fts(rowid, original_name, virtual_path)
    VALUES (new.id, new.original_name, new.virtual_path);
END;
CREATE TRIGGER IF NOT EXISTS trg_recovery_candidates_ad
AFTER DELETE ON recovery_candidates BEGIN
    INSERT INTO recovery_candidates_fts(recovery_candidates_fts, rowid, original_name, virtual_path)
    VALUES ('delete', old.id, old.original_name, old.virtual_path);
END;
CREATE TRIGGER IF NOT EXISTS trg_recovery_candidates_au
AFTER UPDATE ON recovery_candidates BEGIN
    INSERT INTO recovery_candidates_fts(recovery_candidates_fts, rowid, original_name, virtual_path)
    VALUES ('delete', old.id, old.original_name, old.virtual_path);
    INSERT INTO recovery_candidates_fts(rowid, original_name, virtual_path)
    VALUES (new.id, new.original_name, new.virtual_path);
END;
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
CREATE INDEX IF NOT EXISTS idx_vault_entries_expires_at
    ON vault_entries (expires_at ASC);
CREATE INDEX IF NOT EXISTS idx_vault_entries_created_at
    ON vault_entries (created_at DESC, id DESC);
"#;

pub(super) const BASELINE_SCHEMA_V8: &str = r#"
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
CREATE INDEX IF NOT EXISTS idx_audit_logs_ts
    ON audit_logs (timestamp_ms DESC, id DESC);
CREATE TABLE IF NOT EXISTS dir_snapshots (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id      TEXT NOT NULL,
    captured_at_ms  INTEGER NOT NULL,
    dir_path        TEXT NOT NULL,
    category        TEXT NOT NULL,
    size_bytes      INTEGER NOT NULL,
    file_count      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dir_snapshots_path_ts
    ON dir_snapshots (dir_path, captured_at_ms);
CREATE INDEX IF NOT EXISTS idx_dir_snapshots_ts
    ON dir_snapshots (captured_at_ms);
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
CREATE INDEX IF NOT EXISTS idx_media_hashes_updated_at
    ON media_hashes (updated_at_ms);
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
CREATE INDEX IF NOT EXISTS idx_sentinel_events_ts
    ON sentinel_events (captured_at_ms DESC, id DESC);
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
CREATE INDEX IF NOT EXISTS idx_recovery_candidates_session
    ON recovery_candidates (session_id, id);
CREATE INDEX IF NOT EXISTS idx_recovery_candidates_session_cat
    ON recovery_candidates (session_id, category, recoverability);
CREATE TABLE IF NOT EXISTS disk_snapshots (
    id             TEXT PRIMARY KEY,
    root_path      TEXT NOT NULL,
    label          TEXT,
    captured_at_ms INTEGER NOT NULL,
    total_bytes    INTEGER NOT NULL,
    file_count     INTEGER NOT NULL,
    dir_count      INTEGER NOT NULL,
    payload_json   TEXT NOT NULL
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
CREATE INDEX IF NOT EXISTS idx_vault_entries_expires_at
    ON vault_entries (expires_at ASC);
CREATE INDEX IF NOT EXISTS idx_vault_entries_created_at
    ON vault_entries (created_at DESC, id DESC);
"#;

pub(super) const LEGACY_V1_DDL: &str = r#"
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
CREATE INDEX IF NOT EXISTS idx_audit_logs_session ON audit_logs (session_id);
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
"#;

pub(super) const LEGACY_V2_DDL: &str = r#"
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
    updated_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_media_hashes_kind ON media_hashes (kind);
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
"#;

pub(super) const LEGACY_V3_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS recovery_sessions (
    id              TEXT PRIMARY KEY,
    source_path     TEXT NOT NULL,
    source_kind     TEXT NOT NULL,
    filesystem      TEXT NOT NULL,
    scan_mode       TEXT NOT NULL,
    tier_mask       INTEGER NOT NULL,
    total_bytes     INTEGER NOT NULL,
    scanned_bytes   INTEGER NOT NULL,
    status          TEXT NOT NULL,
    bad_ranges_json TEXT NOT NULL DEFAULT '[]',
    candidate_count INTEGER NOT NULL DEFAULT 0,
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL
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
CREATE INDEX IF NOT EXISTS idx_recovery_candidates_session
    ON recovery_candidates (session_id, id);
CREATE INDEX IF NOT EXISTS idx_recovery_candidates_session_cat
    ON recovery_candidates (session_id, category, recoverability);
"#;

const LEGACY_V4_INDEXES_DDL: &str = r#"
CREATE INDEX IF NOT EXISTS idx_media_hashes_updated_at ON media_hashes (updated_at_ms);
DROP INDEX IF EXISTS idx_audit_logs_session;
DROP INDEX IF EXISTS idx_media_hashes_kind;
"#;

const LEGACY_V5_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS disk_snapshots (
    id             TEXT PRIMARY KEY,
    root_path      TEXT NOT NULL,
    label          TEXT,
    captured_at_ms INTEGER NOT NULL,
    total_bytes    INTEGER NOT NULL,
    file_count     INTEGER NOT NULL,
    dir_count      INTEGER NOT NULL,
    payload_json   TEXT NOT NULL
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
"#;

const LEGACY_V6_DDL: &str = r#"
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
"#;

const LEGACY_V7_DDL: &str = r#"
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
CREATE INDEX IF NOT EXISTS idx_vault_entries_expires_at
    ON vault_entries (expires_at ASC);
CREATE INDEX IF NOT EXISTS idx_vault_entries_created_at
    ON vault_entries (created_at DESC, id DESC);
"#;

pub(super) fn seed_legacy_db_up_to(conn: &Connection, version: i64, set_user_version: bool) {
    if version >= 1 {
        conn.execute_batch(LEGACY_V1_DDL).expect("legacy v1");
    }
    if version >= 2 {
        conn.execute_batch(LEGACY_V2_DDL).expect("legacy v2");
    }
    if version >= 3 {
        conn.execute_batch(LEGACY_V3_DDL).expect("legacy v3");
    }
    if version >= 4 {
        conn.execute(
            "ALTER TABLE recovery_sessions ADD COLUMN last_scanned_offset INTEGER NOT NULL DEFAULT 0",
            [],
        )
        .expect("legacy v4 col 1");
        conn.execute(
            "ALTER TABLE media_hashes ADD COLUMN is_lossless INTEGER NOT NULL DEFAULT 0",
            [],
        )
        .expect("legacy v4 col 2");
        conn.execute_batch(LEGACY_V4_INDEXES_DDL)
            .expect("legacy v4 indexes");
    }
    if version >= 5 {
        conn.execute_batch(LEGACY_V5_DDL).expect("legacy v5");
    }
    if version >= 6 {
        conn.execute_batch(LEGACY_V6_DDL).expect("legacy v6");
    }
    if version >= 7 {
        conn.execute_batch(LEGACY_V7_DDL).expect("legacy v7");
    }
    for v in 1..=version {
        conn.execute("INSERT INTO schema_migrations (version) VALUES (?1)", [v])
            .expect("record legacy migration");
    }
    if set_user_version {
        conn.pragma_update(None, "user_version", version)
            .expect("set legacy user_version");
    }
}

pub(super) fn assert_squashed_v1_reconciled(db: &StorageDb) {
    let guard = db
        .writer
        .as_ref()
        .expect("rw handle must hold writer")
        .lock()
        .expect("lock db");
    assert_eq!(LATEST_SCHEMA_VERSION, 12);
    assert_eq!(
        read_user_version(&guard).expect("read user_version"),
        LATEST_SCHEMA_VERSION
    );
    let (count, max_ver): (i64, i64) = guard
        .query_row(
            "SELECT COUNT(*), COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("query schema_migrations");
    assert_eq!(count, 1, "reconciled schema_migrations must hold 1 row");
    assert_eq!(max_ver, LATEST_SCHEMA_VERSION);
    let mig_cols = table_columns(&guard, "schema_migrations").expect("mig cols");
    assert_eq!(mig_cols.len(), 2);
    assert!(mig_cols.contains("version"));
    assert!(mig_cols.contains("applied_at"));

    for table in BASELINE_TABLES {
        let cols = table_columns(&guard, table.name).expect("table cols");
        assert!(!cols.is_empty(), "expected table `{}` to exist", table.name);
        for col in table.columns {
            assert!(
                cols.contains(col.name),
                "expected column `{}.{}` to exist",
                table.name,
                col.name
            );
        }
    }

    let tables = existing_master_names(&guard, "table").expect("table names");
    for vt in BASELINE_VIRTUAL_TABLES {
        assert!(
            tables.contains(*vt),
            "expected virtual table `{vt}` to exist"
        );
    }
    let triggers = existing_master_names(&guard, "trigger").expect("trigger names");
    for trg in BASELINE_TRIGGERS {
        assert!(triggers.contains(*trg), "expected trigger `{trg}` to exist");
    }

    let indexes = existing_index_names(&guard).expect("index names");
    for idx_name in BASELINE_INDEXES {
        assert!(
            indexes.contains(*idx_name),
            "expected baseline index `{idx_name}` to exist"
        );
    }
    for dropped_idx in LEGACY_DEPRECATED_INDEXES {
        assert!(
            !indexes.contains(*dropped_idx),
            "deprecated index `{dropped_idx}` must not exist"
        );
    }
}

pub(super) fn utc_ms(ts: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(ts.timestamp_millis()).expect("valid timestamp millis")
}

pub(super) fn make_session(
    id: &str,
    status: &str,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
) -> RecoverySessionRecord {
    RecoverySessionRecord {
        id: id.to_string(),
        source_path: "/dev/nvme0n1p2".to_string(),
        source_kind: "Volume".to_string(),
        filesystem: "ext4".to_string(),
        scan_mode: "UnusedOnly".to_string(),
        tier_mask: 0b1111,
        total_bytes: 1_000_000_000,
        scanned_bytes: 250_000_000,
        status: status.to_string(),
        bad_ranges_json: "[[4096, 512]]".to_string(),
        candidate_count: 0,
        created_at,
        updated_at,
        last_scanned_offset: 0,
    }
}

pub(super) fn make_candidate(
    session_id: &str,
    tier: u8,
    offset: u64,
    size_bytes: u64,
    kind: &str,
    category: &str,
    recoverability: &str,
) -> RecoveryCandidateRecord {
    RecoveryCandidateRecord {
        id: None,
        session_id: session_id.to_string(),
        tier,
        offset,
        extents_json: format!("[[{offset},{size_bytes}]]"),
        size_bytes,
        kind: kind.to_string(),
        category: category.to_string(),
        original_name: None,
        virtual_path: None,
        validation_level: "ParsedStructure".to_string(),
        recoverability: recoverability.to_string(),
        intact_pct: Some(100),
        timestamps_json: r#"{"modified":1700000000}"#.to_string(),
    }
}

pub(super) fn make_disk_snapshot(
    id: &str,
    root_path: &str,
    label: Option<&str>,
    captured_at_ms: i64,
    total_bytes: u64,
) -> DiskSnapshotRecord {
    DiskSnapshotRecord {
        id: id.to_string(),
        root_path: root_path.to_string(),
        label: label.map(ToString::to_string),
        captured_at_ms,
        total_bytes,
        file_count: 120,
        dir_count: 14,
        payload_json: format!(r#"{{"name":"{root_path}","size_bytes":{total_bytes}}}"#),
    }
}

pub(super) fn make_smart_sample(
    device_id: &str,
    protocol: &str,
    sampled_at_ms: i64,
    grade: &str,
) -> SmartSampleRecord {
    SmartSampleRecord {
        id: None,
        device_id: device_id.to_string(),
        model: format!("Model-{device_id}"),
        protocol: protocol.to_string(),
        sampled_at_ms,
        grade: grade.to_string(),
        temperature_c: Some(41),
        wear_percent: Some(7),
        reallocated_sectors: Some(0),
        pending_sectors: Some(0),
        uncorrectable_sectors: Some(0),
        command_timeouts: Some(0),
        reported_uncorrect: Some(0),
        nvme_critical_warning: if protocol == "nvme" { Some(0) } else { None },
        nvme_available_spare: if protocol == "nvme" { Some(100) } else { None },
        nvme_media_errors: if protocol == "nvme" { Some(0) } else { None },
        reasons_json: "[]".to_string(),
    }
}

pub(super) fn make_privacy_rollback(
    rule_id: &str,
    target_key: &str,
    previous_value: &str,
    applied_value: &str,
    applied_at_ms: i64,
) -> PrivacyRollbackRecord {
    PrivacyRollbackRecord {
        id: None,
        rule_id: rule_id.to_string(),
        target_key: target_key.to_string(),
        previous_value: previous_value.to_string(),
        applied_value: applied_value.to_string(),
        applied_at_ms,
        reverted_at_ms: None,
    }
}
