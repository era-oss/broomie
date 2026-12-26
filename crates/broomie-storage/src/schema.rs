/// Consolidated baseline SQLite schema (v15, upgraded losslessly from v14 `BASELINE_SCHEMA_V14`)
/// covering all Broomie storage tables, FTS5 recovery candidate index + triggers, and indexes.
///
/// v15 adds Scrutiny-class `smart_history_samples` time-series telemetry and `backup_drill_runs`
/// sandbox restore-drill persistence.
pub(crate) const BASELINE_SCHEMA_V15: &str = r#"
-- Migration metadata
CREATE TABLE IF NOT EXISTS schema_migrations (
    version     INTEGER PRIMARY KEY,
    applied_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Audit logs and reclaimed-space analytics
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
CREATE INDEX IF NOT EXISTS idx_audit_logs_ts
    ON audit_logs (timestamp_ms DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp_outcome
    ON audit_logs (outcome, timestamp_ms DESC, id DESC);

-- Tamper-evident audit ledger chain anchor and head state
CREATE TABLE IF NOT EXISTS audit_chain_state (
    id                 INTEGER PRIMARY KEY CHECK (id = 1),
    anchor_after_id    INTEGER NOT NULL DEFAULT 0,
    anchor_hash        TEXT NOT NULL,
    pruned_hashed_rows INTEGER NOT NULL DEFAULT 0,
    head_id            INTEGER NOT NULL DEFAULT 0,
    head_hash          TEXT NOT NULL
);

-- Junk Radar directory growth and process write telemetry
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
CREATE INDEX IF NOT EXISTS idx_proc_writes_ts_id
    ON process_write_samples (captured_at_ms ASC, id ASC);

-- Perceptual media deduplication cache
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
    updated_at_ms    INTEGER NOT NULL,
    is_lossless      INTEGER NOT NULL DEFAULT 0,
    exif_taken_at_ms INTEGER,
    exif_checked     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_media_hashes_updated_at
    ON media_hashes (updated_at_ms);

-- Background sentinel remnant events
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

-- File recovery sessions and discovered candidates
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

-- Exportable disk tree snapshots and predictive S.M.A.R.T. health samples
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
CREATE INDEX IF NOT EXISTS idx_disk_snapshots_captured_at
    ON disk_snapshots (captured_at_ms DESC, id DESC);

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
    ON smart_samples (device_id, sampled_at_ms DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_smart_samples_sampled_at
    ON smart_samples (sampled_at_ms);

-- OS privacy hardening rollback log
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
CREATE INDEX IF NOT EXISTS idx_privacy_rollback_reverted_at
    ON privacy_rollback_entries (reverted_at_ms);

-- Application install traces and CoW recovery vault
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

-- AI coding agent token/USD incremental log offsets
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
CREATE INDEX IF NOT EXISTS idx_agent_usage_offsets_updated_at
    ON agent_usage_offsets (updated_at_ms);

-- MCP supply-chain security BLAKE3 pinned baselines (never auto-expired)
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

-- Agent flight recorder sessions and blast-radius checkpoints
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
    timeline_json       TEXT NOT NULL DEFAULT '[]',
    checkpoint_encoding TEXT NOT NULL DEFAULT 'json',
    checkpoint_blob     BLOB,
    timeline_encoding   TEXT NOT NULL DEFAULT 'json',
    timeline_blob       BLOB
);
CREATE INDEX IF NOT EXISTS idx_agent_flight_sessions_started
    ON agent_flight_sessions (started_at_ms DESC, session_id DESC);

-- Signed read-only MCP cleanup proposal handoffs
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

-- Network Time Machine flow rollups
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
CREATE INDEX IF NOT EXISTS idx_net_rollups_ts
    ON network_flow_rollups (bucket_start_ms DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_net_rollups_proc_ts
    ON network_flow_rollups (process_name COLLATE NOCASE, bucket_start_ms DESC);
CREATE INDEX IF NOT EXISTS idx_net_rollups_country_asn
    ON network_flow_rollups (country_code COLLATE NOCASE, asn, bucket_start_ms DESC);
CREATE INDEX IF NOT EXISTS idx_net_rollups_bucket_secs_ts
    ON network_flow_rollups (bucket_secs, bucket_start_ms ASC, id ASC);

-- Declarative trigger rules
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

-- Reversible app sleep state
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
CREATE INDEX IF NOT EXISTS idx_app_sleep_state_status
    ON app_sleep_state (state, slept_at_ms DESC);

-- Encrypted quarantine vault entries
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

-- Agent telemetry ingest sessions and spans (OTLP / harness log ingest)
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

CREATE TABLE IF NOT EXISTS agent_ingest_spans (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id     TEXT NOT NULL REFERENCES agent_ingest_sessions(session_id) ON DELETE CASCADE,
    span_kind      TEXT NOT NULL,
    name           TEXT NOT NULL,
    started_at_ms  INTEGER NOT NULL,
    duration_ms    INTEGER NOT NULL DEFAULT 0,
    tokens_in      INTEGER NOT NULL DEFAULT 0,
    tokens_out     INTEGER NOT NULL DEFAULT 0,
    usd            REAL NOT NULL DEFAULT 0.0,
    attrs_json     TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_agent_ingest_spans_session_started
    ON agent_ingest_spans (session_id, started_at_ms);
CREATE INDEX IF NOT EXISTS idx_agent_ingest_spans_started
    ON agent_ingest_spans (started_at_ms);

-- Slept OS service/agent units (persisted so restores survive daemon restarts)
CREATE TABLE IF NOT EXISTS app_sleep_units (
    unit_id        TEXT PRIMARY KEY,
    app_id         TEXT NOT NULL,
    platform       TEXT NOT NULL,
    unit_kind      TEXT NOT NULL,
    prior_state    TEXT NOT NULL,
    slept_at_ms    INTEGER NOT NULL,
    restored_at_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_app_sleep_units_app
    ON app_sleep_units (app_id, slept_at_ms DESC);

-- Scrutiny-class SMART & NVMe 2.0 time-series history (v15)
CREATE TABLE IF NOT EXISTS smart_history_samples (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id           TEXT NOT NULL,
    model               TEXT NOT NULL DEFAULT '',
    serial              TEXT NOT NULL DEFAULT '',
    sampled_at_ms       INTEGER NOT NULL,
    temp_c              INTEGER,
    wear_pct            INTEGER,
    tbw_bytes           INTEGER,
    reallocated_sectors INTEGER,
    pending_sectors     INTEGER,
    health_grade        TEXT NOT NULL DEFAULT 'Unknown',
    metrics_json        TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_smart_history_device_time
    ON smart_history_samples (device_id, sampled_at_ms DESC, id DESC);

-- Opt-in sandboxed backup restore-drill runs (v15)
CREATE TABLE IF NOT EXISTS backup_drill_runs (
    drill_id         TEXT PRIMARY KEY,
    tool_kind        TEXT NOT NULL,
    repo_label       TEXT NOT NULL,
    started_at_ms    INTEGER NOT NULL,
    duration_ms      INTEGER NOT NULL,
    status           TEXT NOT NULL,
    files_verified   INTEGER NOT NULL DEFAULT 0,
    blake3_matched   INTEGER NOT NULL DEFAULT 0,
    decryption_ready INTEGER NOT NULL DEFAULT 0,
    rto_ms           INTEGER NOT NULL DEFAULT 0,
    gaps_json        TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_backup_drill_runs_started
    ON backup_drill_runs (started_at_ms DESC, drill_id DESC);
"#;

/// Current SQLite schema version supported by this build.
///
/// Uses strictly monotonic numbering (`15`), above pre-squash `v0.1.0`..`v0.8.0` (`1..=7`),
/// `v0.9.0` (`1`), `v0.9.x` (`8`), `v0.11.0` (`9`), `v0.12.0` (`10`), `v1.0.0` (`11`),
/// `v1.1.0` (`12`), `v1.2.0`..`v1.7.x` (`13`), and `v1.8.0` (`14`), so older builds fail closed
/// rather than re-applying legacy migrations onto a newer database.
pub const LATEST_SCHEMA_VERSION: i64 = 15;

/// Highest pre-squash incremental schema version (`v0.1.0`..`v0.8.0`) recognized during upgrades.
pub const LEGACY_MAX_SCHEMA_VERSION: i64 = 7;

pub(crate) struct ColumnSpec {
    pub(crate) name: &'static str,
    pub(crate) alter_definition: Option<&'static str>,
}

pub(crate) struct TableSpec {
    pub(crate) name: &'static str,
    pub(crate) columns: &'static [ColumnSpec],
}

pub(crate) const BASELINE_TABLES: &[TableSpec] = &[
    TableSpec {
        name: "audit_logs",
        columns: &[
            ColumnSpec {
                name: "id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "session_id",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "timestamp_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "cleaner_id",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "path",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "size_bytes",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "deletion_mode",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "risk_level",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "outcome",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "error_msg",
                alter_definition: Some("TEXT"),
            },
            ColumnSpec {
                name: "prev_hash",
                alter_definition: Some("TEXT"),
            },
            ColumnSpec {
                name: "entry_hash",
                alter_definition: Some("TEXT"),
            },
            ColumnSpec {
                name: "snapshot_ref",
                alter_definition: Some("TEXT"),
            },
        ],
    },
    TableSpec {
        name: "audit_chain_state",
        columns: &[
            ColumnSpec {
                name: "id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "anchor_after_id",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "anchor_hash",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "pruned_hashed_rows",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "head_id",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "head_hash",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
        ],
    },
    TableSpec {
        name: "dir_snapshots",
        columns: &[
            ColumnSpec {
                name: "id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "session_id",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "captured_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "dir_path",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "category",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "size_bytes",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "file_count",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
        ],
    },
    TableSpec {
        name: "process_write_samples",
        columns: &[
            ColumnSpec {
                name: "id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "captured_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "pid",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "process_name",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "app_group",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "bytes_written_delta",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "rate_bytes_per_sec",
                alter_definition: Some("REAL NOT NULL DEFAULT 0.0"),
            },
        ],
    },
    TableSpec {
        name: "media_hashes",
        columns: &[
            ColumnSpec {
                name: "path",
                alter_definition: None,
            },
            ColumnSpec {
                name: "mtime_secs",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "size_bytes",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "kind",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "dhash",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "audio_key",
                alter_definition: Some("TEXT"),
            },
            ColumnSpec {
                name: "width",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "height",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "bitrate",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "duration_ms",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "updated_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "is_lossless",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "exif_taken_at_ms",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "exif_checked",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
        ],
    },
    TableSpec {
        name: "sentinel_events",
        columns: &[
            ColumnSpec {
                name: "id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "captured_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "app_name",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "trigger_path",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "event_kind",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "remnant_count",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "remnant_bytes",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "detail_json",
                alter_definition: Some("TEXT NOT NULL DEFAULT '{}'"),
            },
            ColumnSpec {
                name: "acknowledged",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
        ],
    },
    TableSpec {
        name: "recovery_sessions",
        columns: &[
            ColumnSpec {
                name: "id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "source_path",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "source_kind",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "filesystem",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "scan_mode",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "tier_mask",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "total_bytes",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "scanned_bytes",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "status",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "bad_ranges_json",
                alter_definition: Some("TEXT NOT NULL DEFAULT '[]'"),
            },
            ColumnSpec {
                name: "candidate_count",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "created_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "updated_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "last_scanned_offset",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
        ],
    },
    TableSpec {
        name: "recovery_candidates",
        columns: &[
            ColumnSpec {
                name: "id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "session_id",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "tier",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "offset",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "extents_json",
                alter_definition: Some("TEXT NOT NULL DEFAULT '[]'"),
            },
            ColumnSpec {
                name: "size_bytes",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "kind",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "category",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "original_name",
                alter_definition: Some("TEXT"),
            },
            ColumnSpec {
                name: "virtual_path",
                alter_definition: Some("TEXT"),
            },
            ColumnSpec {
                name: "validation_level",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "recoverability",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "intact_pct",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "timestamps_json",
                alter_definition: Some("TEXT NOT NULL DEFAULT '{}'"),
            },
        ],
    },
    TableSpec {
        name: "disk_snapshots",
        columns: &[
            ColumnSpec {
                name: "id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "root_path",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "label",
                alter_definition: Some("TEXT"),
            },
            ColumnSpec {
                name: "captured_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "total_bytes",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "file_count",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "dir_count",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "payload_json",
                alter_definition: Some("TEXT NOT NULL DEFAULT '{}'"),
            },
            ColumnSpec {
                name: "payload_encoding",
                alter_definition: Some("TEXT NOT NULL DEFAULT 'json'"),
            },
            ColumnSpec {
                name: "payload_blob",
                alter_definition: Some("BLOB"),
            },
        ],
    },
    TableSpec {
        name: "smart_samples",
        columns: &[
            ColumnSpec {
                name: "id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "device_id",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "model",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "protocol",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "sampled_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "grade",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "temperature_c",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "wear_percent",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "reallocated_sectors",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "pending_sectors",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "uncorrectable_sectors",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "command_timeouts",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "reported_uncorrect",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "nvme_critical_warning",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "nvme_available_spare",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "nvme_media_errors",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "reasons_json",
                alter_definition: Some("TEXT NOT NULL DEFAULT '[]'"),
            },
        ],
    },
    TableSpec {
        name: "privacy_rollback_entries",
        columns: &[
            ColumnSpec {
                name: "id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "rule_id",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "target_key",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "previous_value",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "applied_value",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "applied_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "reverted_at_ms",
                alter_definition: Some("INTEGER"),
            },
        ],
    },
    TableSpec {
        name: "install_traces",
        columns: &[
            ColumnSpec {
                name: "id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "app_name",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "created_at",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "roots_json",
                alter_definition: Some("TEXT NOT NULL DEFAULT '[]'"),
            },
            ColumnSpec {
                name: "added_paths_json",
                alter_definition: Some("TEXT NOT NULL DEFAULT '[]'"),
            },
            ColumnSpec {
                name: "modified_paths_json",
                alter_definition: Some("TEXT NOT NULL DEFAULT '[]'"),
            },
            ColumnSpec {
                name: "total_added_bytes",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
        ],
    },
    TableSpec {
        name: "vault_entries",
        columns: &[
            ColumnSpec {
                name: "id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "original_path",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "vault_path",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "size_bytes",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "blake3_hex",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "created_at",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "expires_at",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "watched_root",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "used_cow_clone",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
        ],
    },
    TableSpec {
        name: "agent_usage_offsets",
        columns: &[
            ColumnSpec {
                name: "file_path",
                alter_definition: None,
            },
            ColumnSpec {
                name: "harness_id",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "inode",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "byte_offset",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "mtime_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "file_size_bytes",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "aggregated_json",
                alter_definition: Some("TEXT NOT NULL DEFAULT '{}'"),
            },
            ColumnSpec {
                name: "updated_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
        ],
    },
    TableSpec {
        name: "mcp_baselines",
        columns: &[
            ColumnSpec {
                name: "server_id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "config_path",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "server_name",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "entrypoint_cmd",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "entrypoint_blake3",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "lockfile_blake3",
                alter_definition: Some("TEXT"),
            },
            ColumnSpec {
                name: "schema_blake3",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "tools_count",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "resources_count",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "prompts_count",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "canonical_manifest",
                alter_definition: Some("TEXT NOT NULL DEFAULT '{}'"),
            },
            ColumnSpec {
                name: "approved_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "updated_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
        ],
    },
    TableSpec {
        name: "agent_flight_sessions",
        columns: &[
            ColumnSpec {
                name: "session_id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "pid",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "harness_id",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "autonomy_flags_json",
                alter_definition: Some("TEXT NOT NULL DEFAULT '[]'"),
            },
            ColumnSpec {
                name: "cwd",
                alter_definition: Some("TEXT"),
            },
            ColumnSpec {
                name: "started_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "ended_at_ms",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "status",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "checkpoint_json",
                alter_definition: Some("TEXT NOT NULL DEFAULT '[]'"),
            },
            ColumnSpec {
                name: "total_tokens",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "estimated_usd",
                alter_definition: Some("REAL NOT NULL DEFAULT 0.0"),
            },
            ColumnSpec {
                name: "disk_written_bytes",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "outbound_sockets",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "files_mutated",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "timeline_json",
                alter_definition: Some("TEXT NOT NULL DEFAULT '[]'"),
            },
            ColumnSpec {
                name: "checkpoint_encoding",
                alter_definition: Some("TEXT NOT NULL DEFAULT 'json'"),
            },
            ColumnSpec {
                name: "checkpoint_blob",
                alter_definition: Some("BLOB"),
            },
            ColumnSpec {
                name: "timeline_encoding",
                alter_definition: Some("TEXT NOT NULL DEFAULT 'json'"),
            },
            ColumnSpec {
                name: "timeline_blob",
                alter_definition: Some("BLOB"),
            },
        ],
    },
    TableSpec {
        name: "signed_cleanup_proposals",
        columns: &[
            ColumnSpec {
                name: "proposal_hash",
                alter_definition: None,
            },
            ColumnSpec {
                name: "uri",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "created_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "expires_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "source_tool",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "summary",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "deletion_mode",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "plan_json",
                alter_definition: Some("TEXT NOT NULL DEFAULT '{}'"),
            },
            ColumnSpec {
                name: "signature_mac_hex",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "signature_kind",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "status",
                alter_definition: Some("TEXT NOT NULL DEFAULT 'pending'"),
            },
            ColumnSpec {
                name: "acted_at_ms",
                alter_definition: Some("INTEGER"),
            },
        ],
    },
    TableSpec {
        name: "network_flow_rollups",
        columns: &[
            ColumnSpec {
                name: "id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "bucket_start_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "bucket_secs",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 60"),
            },
            ColumnSpec {
                name: "pid",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "process_name",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "app_group",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "remote_ip",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "remote_port",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "protocol",
                alter_definition: Some("TEXT NOT NULL DEFAULT 'tcp'"),
            },
            ColumnSpec {
                name: "asn",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "asn_org",
                alter_definition: Some("TEXT"),
            },
            ColumnSpec {
                name: "country_code",
                alter_definition: Some("TEXT"),
            },
            ColumnSpec {
                name: "service_name",
                alter_definition: Some("TEXT"),
            },
            ColumnSpec {
                name: "rx_bytes",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "tx_bytes",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
        ],
    },
    TableSpec {
        name: "trigger_rules",
        columns: &[
            ColumnSpec {
                name: "id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "name",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "enabled",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 1"),
            },
            ColumnSpec {
                name: "metric",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "comparator",
                alter_definition: Some("TEXT NOT NULL DEFAULT 'gt'"),
            },
            ColumnSpec {
                name: "threshold_value",
                alter_definition: Some("REAL NOT NULL DEFAULT 0.0"),
            },
            ColumnSpec {
                name: "sustained_secs",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 60"),
            },
            ColumnSpec {
                name: "action_kind",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "action_target",
                alter_definition: Some("TEXT"),
            },
            ColumnSpec {
                name: "cooldown_secs",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 300"),
            },
            ColumnSpec {
                name: "last_triggered_ms",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "created_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "updated_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
        ],
    },
    TableSpec {
        name: "app_sleep_state",
        columns: &[
            ColumnSpec {
                name: "app_id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "display_name",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "platform",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "state",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "suspended_pids_json",
                alter_definition: Some("TEXT NOT NULL DEFAULT '[]'"),
            },
            ColumnSpec {
                name: "disabled_units_json",
                alter_definition: Some("TEXT NOT NULL DEFAULT '[]'"),
            },
            ColumnSpec {
                name: "estimated_ram_bytes",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "slept_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "woken_at_ms",
                alter_definition: Some("INTEGER"),
            },
        ],
    },
    TableSpec {
        name: "quarantine_entries",
        columns: &[
            ColumnSpec {
                name: "id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "original_path",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "quarantine_path",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "blake3_hex",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "size_bytes",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "unix_mode",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "reason",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "rule_id",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "severity",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "cipher_suite",
                alter_definition: Some("TEXT NOT NULL DEFAULT 'chacha20-poly1305'"),
            },
            ColumnSpec {
                name: "nonce_hex",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "quarantined_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "restored_at_ms",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "status",
                alter_definition: Some("TEXT NOT NULL DEFAULT 'quarantined'"),
            },
        ],
    },
    TableSpec {
        name: "agent_ingest_sessions",
        columns: &[
            ColumnSpec {
                name: "session_id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "harness_id",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "source",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "started_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "ended_at_ms",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "total_tokens",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "estimated_usd",
                alter_definition: Some("REAL NOT NULL DEFAULT 0.0"),
            },
            ColumnSpec {
                name: "span_count",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "status",
                alter_definition: Some("TEXT NOT NULL DEFAULT 'active'"),
            },
            ColumnSpec {
                name: "updated_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
        ],
    },
    TableSpec {
        name: "agent_ingest_spans",
        columns: &[
            ColumnSpec {
                name: "id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "session_id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "span_kind",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "name",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "started_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "duration_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "tokens_in",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "tokens_out",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "usd",
                alter_definition: Some("REAL NOT NULL DEFAULT 0.0"),
            },
            ColumnSpec {
                name: "attrs_json",
                alter_definition: Some("TEXT NOT NULL DEFAULT '{}'"),
            },
        ],
    },
    TableSpec {
        name: "app_sleep_units",
        columns: &[
            ColumnSpec {
                name: "unit_id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "app_id",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "platform",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "unit_kind",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "prior_state",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "slept_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "restored_at_ms",
                alter_definition: Some("INTEGER"),
            },
        ],
    },
    TableSpec {
        name: "smart_history_samples",
        columns: &[
            ColumnSpec {
                name: "id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "device_id",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "model",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "serial",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "sampled_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "temp_c",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "wear_pct",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "tbw_bytes",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "reallocated_sectors",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "pending_sectors",
                alter_definition: Some("INTEGER"),
            },
            ColumnSpec {
                name: "health_grade",
                alter_definition: Some("TEXT NOT NULL DEFAULT 'Unknown'"),
            },
            ColumnSpec {
                name: "metrics_json",
                alter_definition: Some("TEXT NOT NULL DEFAULT '{}'"),
            },
        ],
    },
    TableSpec {
        name: "backup_drill_runs",
        columns: &[
            ColumnSpec {
                name: "drill_id",
                alter_definition: None,
            },
            ColumnSpec {
                name: "tool_kind",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "repo_label",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "started_at_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "duration_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "status",
                alter_definition: Some("TEXT NOT NULL DEFAULT ''"),
            },
            ColumnSpec {
                name: "files_verified",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "blake3_matched",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "decryption_ready",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "rto_ms",
                alter_definition: Some("INTEGER NOT NULL DEFAULT 0"),
            },
            ColumnSpec {
                name: "gaps_json",
                alter_definition: Some("TEXT NOT NULL DEFAULT '[]'"),
            },
        ],
    },
];

pub(crate) const BASELINE_INDEXES: &[&str] = &[
    "idx_audit_logs_ts",
    "idx_audit_logs_timestamp_outcome",
    "idx_dir_snapshots_path_ts",
    "idx_dir_snapshots_ts",
    "idx_proc_writes_ts_group",
    "idx_proc_writes_ts_id",
    "idx_media_hashes_updated_at",
    "idx_sentinel_events_ts",
    "idx_recovery_sessions_updated",
    "idx_recovery_candidates_session",
    "idx_recovery_candidates_session_cat",
    "idx_disk_snapshots_root_time",
    "idx_disk_snapshots_captured_at",
    "idx_smart_samples_device_time",
    "idx_smart_samples_sampled_at",
    "idx_privacy_rollback_rule_time",
    "idx_privacy_rollback_reverted_at",
    "idx_install_traces_created_at",
    "idx_vault_entries_expires_at",
    "idx_vault_entries_created_at",
    "idx_agent_usage_offsets_harness",
    "idx_agent_usage_offsets_updated_at",
    "idx_mcp_baselines_path",
    "idx_agent_flight_sessions_started",
    "idx_signed_proposals_created",
    "idx_net_rollups_ts",
    "idx_net_rollups_proc_ts",
    "idx_net_rollups_country_asn",
    "idx_net_rollups_bucket_secs_ts",
    "idx_app_sleep_state_status",
    "idx_quarantine_entries_status_ts",
    "idx_agent_ingest_sessions_started",
    "idx_agent_ingest_spans_session_started",
    "idx_agent_ingest_spans_started",
    "idx_app_sleep_units_app",
    "idx_smart_history_device_time",
    "idx_backup_drill_runs_started",
];

pub(crate) const BASELINE_VIRTUAL_TABLES: &[&str] = &["recovery_candidates_fts"];

pub(crate) const BASELINE_TRIGGERS: &[&str] = &[
    "trg_recovery_candidates_ai",
    "trg_recovery_candidates_ad",
    "trg_recovery_candidates_au",
];

pub(crate) const LEGACY_DEPRECATED_INDEXES: &[&str] =
    &["idx_audit_logs_session", "idx_media_hashes_kind"];
