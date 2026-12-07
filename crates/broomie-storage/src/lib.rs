//! Bundled SQLite persistence layer (`rusqlite`) for `broomie`.
//!
//! //! Stores clean audit logs ([`AuditRecord`]), directory size snapshots ([`DirSnapshot`]),
//! process disk-write telemetry ([`ProcessWriteSample`]), media hash cache entries
//! ([`MediaHashRecord`]), sentinel events ([`SentinelEventRecord`]), file recovery
//! sessions/candidates ([`RecoverySessionRecord`], [`RecoveryCandidateRecord`]),
//! exportable disk tree snapshots ([`DiskSnapshotRecord`]), predictive S.M.A.R.T.
//! health samples ([`SmartSampleRecord`]), privacy hardening rollback entries
//! ([`PrivacyRollbackRecord`]), install trace snapshots ([`InstallTraceRecord`]),
//! CoW recovery vault entries ([`VaultEntryRecord`]), AI coding agent usage offset
//! records ([`AgentUsageOffsetRecord`]), MCP server baselines ([`McpBaselineRecord`]),
//! agent flight recorder sessions ([`AgentFlightSessionRecord`]), signed
//! cleanup proposals ([`SignedCleanupProposalRecord`]), network flow rollups
//! ([`NetworkFlowRollupRecord`]), trigger rules ([`TriggerRuleRecord`]),
//! reversible app sleep states ([`AppSleepStateRecord`]), and encrypted
//! quarantine vault metadata ([`QuarantineEntryRecord`]) in `telemetry.db`.

pub mod agent_flights;
pub mod agent_usage;
pub mod analytics;
pub mod app_sleep;
pub mod audit;
pub mod cleanup_proposals;
pub mod disk_snapshots;
pub mod error;
pub mod install_traces;
pub mod mcp_baselines;
pub mod media_cache;
pub mod network_rollups;
pub mod privacy_rollback;
pub mod quarantine;
pub mod recovery;
pub mod sentinel;
pub mod smart_samples;
pub mod snapshots;
pub mod trigger_rules;
pub mod vault;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, PoisonError};

use chrono::{DateTime, Duration, Utc};
use rusqlite::functions::FunctionFlags;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, ErrorCode, OpenFlags, TransactionBehavior};

pub use agent_flights::AgentFlightSessionRecord;
pub use agent_usage::AgentUsageOffsetRecord;
pub use analytics::{CleanerReclaimedBucket, DailyReclaimedBucket, SpaceReclaimedAnalytics};
pub use app_sleep::AppSleepStateRecord;
pub use audit::AuditRecord;
/// Alias for [`AuditRecord`].
pub type AuditEntry = AuditRecord;
pub use cleanup_proposals::SignedCleanupProposalRecord;
pub use disk_snapshots::{DiskSnapshotEncoding, DiskSnapshotRecord, DiskSnapshotSummary};
pub use error::StorageError;
pub use install_traces::InstallTraceRecord;
pub use mcp_baselines::McpBaselineRecord;
pub use media_cache::MediaHashRecord;
pub use network_rollups::NetworkFlowRollupRecord;
pub use privacy_rollback::PrivacyRollbackRecord;
pub use quarantine::QuarantineEntryRecord;
pub use recovery::{RecoveryCandidateFilter, RecoveryCandidateRecord, RecoverySessionRecord};
pub use sentinel::SentinelEventRecord;
pub use smart_samples::SmartSampleRecord;
pub use snapshots::{DirGrowthRecord, DirSnapshot, ProcessWriteSample, ProcessWriteSummary};
pub use trigger_rules::TriggerRuleRecord;
pub use vault::VaultEntryRecord;

/// Consolidated baseline SQLite schema (v11, upgraded from v10 `BASELINE_SCHEMA_V10`) covering
/// all Broomie storage tables, FTS5 recovery candidate index + triggers, and indexes.
const BASELINE_SCHEMA_V11: &str = r#"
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
    error_msg      TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_ts
    ON audit_logs (timestamp_ms DESC, id DESC);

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
    updated_at_ms INTEGER NOT NULL,
    is_lossless   INTEGER NOT NULL DEFAULT 0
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
    timeline_json       TEXT NOT NULL DEFAULT '[]'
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
"#;

/// Current SQLite schema version supported by this build.
///
/// Uses strictly monotonic numbering (`11`), above pre-squash `v0.1.0`..`v0.8.0` (`1..=7`),
/// `v0.9.0` (`1`), `v0.9.x` (`8`), `v0.11.0` (`9`), and `v0.12.0` (`10`), so older builds fail
/// closed rather than re-applying legacy migrations onto a newer database.
pub const LATEST_SCHEMA_VERSION: i64 = 11;

/// Highest pre-squash incremental schema version (`v0.1.0`..`v0.8.0`) recognized during upgrades.
pub const LEGACY_MAX_SCHEMA_VERSION: i64 = 7;

struct ColumnSpec {
    name: &'static str,
    alter_definition: Option<&'static str>,
}

struct TableSpec {
    name: &'static str,
    columns: &'static [ColumnSpec],
}

const BASELINE_TABLES: &[TableSpec] = &[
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
];

const BASELINE_INDEXES: &[&str] = &[
    "idx_audit_logs_ts",
    "idx_dir_snapshots_path_ts",
    "idx_dir_snapshots_ts",
    "idx_proc_writes_ts_group",
    "idx_media_hashes_updated_at",
    "idx_sentinel_events_ts",
    "idx_recovery_sessions_updated",
    "idx_recovery_candidates_session",
    "idx_recovery_candidates_session_cat",
    "idx_disk_snapshots_root_time",
    "idx_smart_samples_device_time",
    "idx_privacy_rollback_rule_time",
    "idx_install_traces_created_at",
    "idx_vault_entries_expires_at",
    "idx_vault_entries_created_at",
    "idx_agent_usage_offsets_harness",
    "idx_mcp_baselines_path",
    "idx_agent_flight_sessions_started",
    "idx_signed_proposals_created",
    "idx_net_rollups_ts",
    "idx_net_rollups_proc_ts",
    "idx_net_rollups_country_asn",
    "idx_app_sleep_state_status",
    "idx_quarantine_entries_status_ts",
];

const BASELINE_VIRTUAL_TABLES: &[&str] = &["recovery_candidates_fts"];

const BASELINE_TRIGGERS: &[&str] = &[
    "trg_recovery_candidates_ai",
    "trg_recovery_candidates_ad",
    "trg_recovery_candidates_au",
];

const LEGACY_DEPRECATED_INDEXES: &[&str] = &["idx_audit_logs_session", "idx_media_hashes_kind"];

const DISK_SNAPSHOT_RETENTION_DAYS: i64 = 90;
const SMART_SAMPLE_RETENTION_DAYS: i64 = 180;
const READER_POOL_MIN: usize = 2;
const READER_POOL_MAX: usize = 4;
const READER_CHECKOUT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const WAL_AUTOCHECKPOINT_PAGES: i64 = 1000;
static OPEN_MUTEX: Mutex<()> = Mutex::new(());

#[derive(Debug)]
struct ReaderPool {
    conns: Mutex<Vec<Connection>>,
    available: Condvar,
}

struct ReaderGuard<'a> {
    pool: &'a ReaderPool,
    conn: Option<Connection>,
}

impl std::ops::Deref for ReaderGuard<'_> {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        // SAFETY/INVARIANT: `conn` is always `Some` until `Drop`.
        #[allow(clippy::expect_used)]
        self.conn
            .as_ref()
            .expect("reader guard connection must be present before drop")
    }
}

impl Drop for ReaderGuard<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            let mut guard = self
                .pool
                .conns
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.push(conn);
            self.pool.available.notify_one();
        }
    }
}

impl ReaderPool {
    fn open(path: &Path, force_immutable: bool) -> Result<Self, StorageError> {
        Self::open_with_initial(path, None, force_immutable)
    }

    fn open_with_initial(
        path: &Path,
        initial: Option<Connection>,
        force_immutable: bool,
    ) -> Result<Self, StorageError> {
        let count = std::thread::available_parallelism()
            .map(|n| n.get().clamp(READER_POOL_MIN, READER_POOL_MAX))
            .unwrap_or(READER_POOL_MAX);
        let mut conns = Vec::with_capacity(count);
        if let Some(conn) = initial {
            conns.push(conn);
        }
        while conns.len() < count {
            // Once the pool's open mode is chosen, never silently flip to immutable=1 mid-pool.
            let (conn, _) = open_read_only_connection(path, false, force_immutable)?;
            conns.push(conn);
        }
        Ok(Self {
            conns: Mutex::new(conns),
            available: Condvar::new(),
        })
    }

    fn checkout(&self) -> Result<ReaderGuard<'_>, StorageError> {
        self.checkout_with_timeout(READER_CHECKOUT_TIMEOUT)
    }

    fn checkout_with_timeout(
        &self,
        timeout: std::time::Duration,
    ) -> Result<ReaderGuard<'_>, StorageError> {
        let deadline = std::time::Instant::now() + timeout;
        let mut guard = self.conns.lock().unwrap_or_else(PoisonError::into_inner);
        let conn = loop {
            if let Some(conn) = guard.pop() {
                break conn;
            }
            let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
                return Err(StorageError::Lock(
                    "timed out waiting for storage reader pool connection".to_string(),
                ));
            };
            let (next_guard, wait_res) = self
                .available
                .wait_timeout(guard, remaining)
                .unwrap_or_else(PoisonError::into_inner);
            guard = next_guard;
            if wait_res.timed_out() && guard.is_empty() {
                return Err(StorageError::Lock(
                    "timed out waiting for storage reader pool connection".to_string(),
                ));
            }
        };
        Ok(ReaderGuard {
            pool: self,
            conn: Some(conn),
        })
    }
}

fn configure_read_only_connection(conn: &Connection) -> Result<(), StorageError> {
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    conn.pragma_update(None, "query_only", "ON")?;
    register_unicode_lower(conn)?;
    Ok(())
}

fn can_safely_fallback_to_immutable(path: &Path) -> bool {
    let mut wal_os = path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = PathBuf::from(wal_os);
    match std::fs::metadata(&wal_path) {
        Ok(meta) if meta.len() > 0 => return false,
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return false,
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::metadata(parent)
        .map(|meta| meta.permissions().readonly())
        .unwrap_or(false)
}

fn open_read_only_connection(
    path: &Path,
    allow_immutable_fallback: bool,
    force_immutable: bool,
) -> Result<(Connection, bool), StorageError> {
    if !force_immutable {
        let normal_err = match Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            Ok(conn) => match configure_read_only_connection(&conn) {
                Ok(()) => return Ok((conn, false)),
                Err(StorageError::Sqlite(rusqlite::Error::SqliteFailure(err, msg)))
                    if matches!(err.code, ErrorCode::ReadOnly | ErrorCode::CannotOpen) =>
                {
                    StorageError::Sqlite(rusqlite::Error::SqliteFailure(err, msg))
                }
                Err(err) => return Err(err),
            },
            Err(rusqlite::Error::SqliteFailure(err, msg))
                if matches!(err.code, ErrorCode::ReadOnly | ErrorCode::CannotOpen) =>
            {
                StorageError::Sqlite(rusqlite::Error::SqliteFailure(err, msg))
            }
            Err(err) => return Err(StorageError::Sqlite(err)),
        };

        if !allow_immutable_fallback || !can_safely_fallback_to_immutable(path) {
            return Err(normal_err);
        }

        tracing::warn!(
            path = %path.display(),
            "falling back to SQLite immutable=1 read-only mode in read-only directory without active WAL"
        );
    }

    let uri = StorageDb::sqlite_readonly_immutable_uri(path);
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    configure_read_only_connection(&conn)?;
    Ok((conn, true))
}

#[cfg(unix)]
fn create_dir_private_unix(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    if path.exists() {
        return Ok(());
    }
    let mut missing = Vec::new();
    let mut cur = path;
    while !cur.exists() {
        missing.push(cur.to_path_buf());
        match cur.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => cur = parent,
            _ => break,
        }
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(path)?;
    for dir in missing {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).ok();
    }
    Ok(())
}

#[cfg(unix)]
fn precreate_private_db_file_unix(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).ok();
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(unix)]
fn harden_sqlite_files_0600_unix(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    for suffix in ["", "-wal", "-shm"] {
        let target = if suffix.is_empty() {
            path.to_path_buf()
        } else {
            let mut os = path.as_os_str().to_os_string();
            os.push(suffix);
            PathBuf::from(os)
        };
        if let Err(err) = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(
                path = %target.display(),
                error = %err,
                "failed to set restrictive permissions on SQLite file"
            );
        }
    }
}

/// Thread-safe bundled SQLite database handle for audit logs and Junk Radar telemetry.
#[derive(Debug)]
pub struct StorageDb {
    writer: Option<Mutex<Connection>>,
    readers: Option<ReaderPool>,
    db_path: Option<PathBuf>,
    read_only: bool,
}

impl StorageDb {
    /// Opens (or creates) the SQLite database at `path`, configures WAL + busy timeout,
    /// applies schema migrations, and initializes the concurrent WAL reader pool.
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        let _open_guard = OPEN_MUTEX
            .lock()
            .map_err(|_| StorageError::Lock("storage open mutex poisoned".to_string()))?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            #[cfg(unix)]
            create_dir_private_unix(parent)?;
            #[cfg(not(unix))]
            std::fs::create_dir_all(parent)?;
        }
        #[cfg(unix)]
        precreate_private_db_file_unix(path)?;
        let mut conn = Connection::open(path)?;
        // Set busy_timeout before WAL/migrations so concurrent processes wait instead of failing immediately.
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        register_unicode_lower(&conn)?;
        retry_on_busy(|| {
            let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
            if !mode.eq_ignore_ascii_case("wal") {
                conn.pragma_update(None, "journal_mode", "WAL")?;
            }
            conn.pragma_update(None, "wal_autocheckpoint", WAL_AUTOCHECKPOINT_PAGES)?;
            conn.pragma_update(None, "synchronous", "NORMAL")?;
            conn.pragma_update(None, "foreign_keys", "ON")?;
            apply_migrations(&mut conn)
        })?;
        let readers = ReaderPool::open(path, false)?;
        #[cfg(unix)]
        harden_sqlite_files_0600_unix(path);
        tracing::debug!(path = %path.display(), "opened broomie storage database");
        Ok(Self {
            writer: Some(Mutex::new(conn)),
            readers: Some(readers),
            db_path: Some(path.to_path_buf()),
            read_only: false,
        })
    }

    /// Opens an existing SQLite database in strict read-only mode without creating or mutating files.
    ///
    /// Returns `Ok(None)` if `path` does not exist.
    pub fn open_read_only(path: &Path) -> Result<Option<Self>, StorageError> {
        Self::open_read_only_with_mode(path, false)
    }

    /// Opens an existing SQLite database in explicit SQLite `immutable=1` read-only mode.
    ///
    /// Returns `Ok(None)` if `path` does not exist.
    pub fn open_read_only_immutable(path: &Path) -> Result<Option<Self>, StorageError> {
        Self::open_read_only_with_mode(path, true)
    }

    fn open_read_only_with_mode(
        path: &Path,
        force_immutable: bool,
    ) -> Result<Option<Self>, StorageError> {
        match std::fs::metadata(path) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(StorageError::Io(err)),
        }
        let (conn, used_immutable) = open_read_only_connection(path, true, force_immutable)?;
        check_not_newer_schema(&conn)?;
        let readers = ReaderPool::open_with_initial(path, Some(conn), used_immutable)?;
        tracing::debug!(
            path = %path.display(),
            used_immutable,
            "opened broomie storage database read-only"
        );
        Ok(Some(Self {
            writer: None,
            readers: Some(readers),
            db_path: Some(path.to_path_buf()),
            read_only: true,
        }))
    }

    /// Opens an isolated in-memory SQLite database with all schema migrations applied.
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let mut conn = Connection::open_in_memory()?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        register_unicode_lower(&conn)?;
        apply_migrations(&mut conn)?;
        Ok(Self {
            writer: Some(Mutex::new(conn)),
            readers: None,
            db_path: None,
            read_only: false,
        })
    }

    /// Returns the filesystem path of the opened database, or `None` for in-memory handles.
    pub fn db_path(&self) -> Option<&Path> {
        self.db_path.as_deref()
    }

    /// Returns `true` if this database handle was opened strictly read-only.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn with_reader<T, F>(&self, op: F) -> Result<T, StorageError>
    where
        F: FnOnce(&Connection) -> Result<T, StorageError>,
    {
        if let Some(ref pool) = self.readers {
            let guard = pool.checkout()?;
            op(&guard)
        } else {
            let Some(ref writer) = self.writer else {
                return Err(StorageError::Lock(
                    "storage handle has neither reader pool nor writer connection".to_string(),
                ));
            };
            let guard = writer
                .lock()
                .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
            op(&guard)
        }
    }

    fn read_only_write_err() -> StorageError {
        StorageError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_READONLY),
            Some("attempt to write a readonly database".to_string()),
        ))
    }

    fn with_writer<T, F>(&self, op: F) -> Result<T, StorageError>
    where
        F: FnOnce(&Connection) -> Result<T, StorageError>,
    {
        if self.read_only {
            return Err(Self::read_only_write_err());
        }
        let Some(ref writer) = self.writer else {
            return Err(Self::read_only_write_err());
        };
        let guard = writer
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        op(&guard)
    }

    fn with_writer_mut<T, F>(&self, op: F) -> Result<T, StorageError>
    where
        F: FnOnce(&mut Connection) -> Result<T, StorageError>,
    {
        if self.read_only {
            return Err(Self::read_only_write_err());
        }
        let Some(ref writer) = self.writer else {
            return Err(Self::read_only_write_err());
        };
        let mut guard = writer
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        op(&mut guard)
    }

    fn sqlite_readonly_immutable_uri(path: &Path) -> String {
        let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        Self::format_readonly_immutable_uri_raw(&resolved.to_string_lossy())
    }

    fn format_readonly_immutable_uri_raw(raw: &str) -> String {
        let (is_unc, body): (bool, String) = if let Some(rest) = raw
            .strip_prefix(r"\\?\UNC\")
            .or_else(|| raw.strip_prefix("//?/UNC/"))
        {
            (true, rest.replace('\\', "/"))
        } else if let Some(rest) = raw
            .strip_prefix(r"\\?\")
            .or_else(|| raw.strip_prefix("//?/"))
        {
            (false, rest.replace('\\', "/"))
        } else if let Some(rest) = raw.strip_prefix(r"\\").or_else(|| raw.strip_prefix("//")) {
            (true, rest.replace('\\', "/"))
        } else {
            (false, raw.replace('\\', "/"))
        };

        let mut encoded = String::with_capacity(body.len() + 32);
        encoded.push_str("file:");
        if is_unc || body.starts_with('/') {
            encoded.push_str("//");
        } else {
            let bytes = body.as_bytes();
            let is_win_drive = bytes.len() >= 2
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && (bytes.len() == 2 || bytes[2] == b'/');
            if is_win_drive {
                encoded.push_str("///");
            }
        }
        for ch in body.chars() {
            match ch {
                '%' => encoded.push_str("%25"),
                '?' => encoded.push_str("%3F"),
                '#' => encoded.push_str("%23"),
                _ => encoded.push(ch),
            }
        }
        encoded.push_str("?mode=ro&immutable=1");
        encoded
    }

    /// Deletes telemetry rows (`dir_snapshots`, `process_write_samples`) and finished
    /// recovery sessions older than `cutoff`.
    /// Returns `(deleted_dir_snapshots, deleted_process_write_samples)`.
    pub fn prune_telemetry_before(
        &self,
        cutoff: DateTime<Utc>,
    ) -> Result<(usize, usize), StorageError> {
        self.with_writer_mut(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let telemetry_deleted = snapshots::delete_telemetry_before(&tx, cutoff)?;
            let _ = recovery::delete_finished_sessions_before_conn(&tx, cutoff)?;
            tx.commit()?;
            Ok(telemetry_deleted)
        })
    }

    /// Deletes finished recovery sessions (`Completed`, `Cancelled`, `Failed`) whose
    /// `updated_at` timestamp is older than `cutoff`, along with their candidates.
    /// Active (`Running`, `Paused`) sessions are never deleted.
    pub fn prune_recovery_sessions_before(
        &self,
        cutoff: DateTime<Utc>,
    ) -> Result<usize, StorageError> {
        self.with_writer_mut(|conn| recovery::delete_finished_sessions_before(conn, cutoff))
    }

    /// Runs a passive WAL checkpoint (`PRAGMA wal_checkpoint(PASSIVE)`).
    pub fn wal_checkpoint_passive(&self) -> Result<(), StorageError> {
        self.with_writer(|conn| {
            conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()))?;
            Ok(())
        })
    }

    /// Prunes expired rows across `dir_snapshots`, `process_write_samples`, finished
    /// `recovery_sessions` (plus their candidates), `media_hashes` older than `cutoff`,
    /// `disk_snapshots` (keeping at least 90 days), `smart_samples` (keeping at least 180 days),
    /// non-pending `signed_cleanup_proposals` older than `cutoff`, finished (`rewound`/`closed`)
    /// `agent_flight_sessions` older than `cutoff`, `network_flow_rollups` older than `cutoff`,
    /// woken `app_sleep_state` (`state != 'sleeping'`) older than `cutoff`, and non-quarantined
    /// `quarantine_entries` (`status != 'quarantined'`) older than `cutoff`.
    /// Pinned `mcp_baselines`, `trigger_rules`, sleeping `app_sleep_state`, and quarantined
    /// `quarantine_entries` never auto-expire.
    /// Returns the total number of deleted rows across those tables.
    pub fn prune_retention_all(&self, cutoff: DateTime<Utc>) -> Result<usize, StorageError> {
        self.with_writer_mut(|conn| prune_retention_all_conn(conn, cutoff))
    }

    /// Inserts an [`AuditRecord`] and returns its assigned row ID.
    pub fn record_audit(&self, record: &AuditRecord) -> Result<i64, StorageError> {
        self.with_writer(|conn| audit::insert_audit(conn, record))
    }

    /// Inserts a batch of [`AuditRecord`] entries in a single transaction and returns their row IDs.
    pub fn record_audits_batch(&self, entries: &[AuditRecord]) -> Result<Vec<i64>, StorageError> {
        self.with_writer_mut(|conn| audit::insert_audits_batch(conn, entries))
    }

    /// Returns up to `limit` most recent [`AuditRecord`] entries.
    pub fn list_audit_logs(&self, limit: usize) -> Result<Vec<AuditRecord>, StorageError> {
        self.with_reader(|conn| audit::query_audit_logs(conn, limit))
    }

    /// Records a batch of directory size snapshots for a Junk Radar session.
    pub fn record_dir_snapshots(
        &self,
        session_id: &str,
        captured_at: DateTime<Utc>,
        snapshots: &[DirSnapshot],
    ) -> Result<(), StorageError> {
        self.with_writer_mut(|conn| {
            snapshots::insert_dir_snapshots(conn, session_id, captured_at, snapshots)
        })
    }

    /// Computes directory growth between baseline and latest snapshots since `since`.
    pub fn query_dir_growth(
        &self,
        since: DateTime<Utc>,
    ) -> Result<Vec<DirGrowthRecord>, StorageError> {
        self.with_reader(|conn| snapshots::select_dir_growth(conn, since))
    }

    /// Inserts a batch of live process write velocity samples.
    pub fn record_process_write_samples(
        &self,
        samples: &[ProcessWriteSample],
    ) -> Result<(), StorageError> {
        self.with_writer_mut(|conn| snapshots::insert_process_write_samples(conn, samples))
    }

    /// Aggregates top disk-writing process groups since `since`.
    pub fn query_top_writers_since(
        &self,
        since: DateTime<Utc>,
        limit: usize,
    ) -> Result<Vec<ProcessWriteSummary>, StorageError> {
        self.with_reader(|conn| snapshots::select_top_writers_since(conn, since, limit))
    }

    /// Looks up a cached [`MediaHashRecord`] matching `path`, `mtime_secs`, and `size_bytes`.
    ///
    /// Returns `Ok(None)` on a cache miss or if the `media_hashes` table does not exist yet
    /// in a legacy read-only V1 database.
    pub fn get_media_hash(
        &self,
        path: &str,
        mtime_secs: i64,
        size_bytes: u64,
    ) -> Result<Option<MediaHashRecord>, StorageError> {
        self.with_reader(|conn| media_cache::select_media_hash(conn, path, mtime_secs, size_bytes))
    }

    /// Inserts or replaces a single [`MediaHashRecord`] keyed by `path`.
    pub fn upsert_media_hash(&self, record: &MediaHashRecord) -> Result<(), StorageError> {
        self.with_writer(|conn| media_cache::upsert_media_hash(conn, record))
    }

    /// Inserts or replaces a batch of [`MediaHashRecord`] entries in a single transaction.
    pub fn upsert_media_hashes_batch(
        &self,
        records: &[MediaHashRecord],
    ) -> Result<(), StorageError> {
        self.with_writer_mut(|conn| media_cache::upsert_media_hashes_batch(conn, records))
    }

    /// Deletes `media_hashes` entries whose `updated_at` timestamp is older than `cutoff`.
    pub fn prune_media_hashes_older_than(
        &self,
        cutoff: DateTime<Utc>,
    ) -> Result<usize, StorageError> {
        self.with_writer(|conn| media_cache::delete_media_hashes_older_than(conn, cutoff))
    }

    /// Inserts a [`SentinelEventRecord`] and returns its assigned row ID.
    pub fn record_sentinel_event(&self, event: &SentinelEventRecord) -> Result<i64, StorageError> {
        self.with_writer(|conn| sentinel::insert_sentinel_event(conn, event))
    }

    /// Returns up to `limit` most recent [`SentinelEventRecord`] entries, ordered newest first.
    ///
    /// Returns `Ok(Vec::new())` if the `sentinel_events` table does not exist yet
    /// in a legacy read-only V1 database.
    pub fn list_sentinel_events(
        &self,
        limit: usize,
    ) -> Result<Vec<SentinelEventRecord>, StorageError> {
        self.with_reader(|conn| sentinel::select_sentinel_events(conn, limit))
    }

    /// Marks the sentinel event with `id` as acknowledged.
    ///
    /// Returns `Ok(true)` if a matching row was updated, or `Ok(false)` if `id` was not found.
    pub fn acknowledge_sentinel_event(&self, id: i64) -> Result<bool, StorageError> {
        self.with_writer(|conn| sentinel::mark_sentinel_event_acknowledged(conn, id))
    }

    /// Inserts or updates a [`RecoverySessionRecord`] in-place without cascading child deletion.
    pub fn upsert_recovery_session(
        &self,
        session: &RecoverySessionRecord,
    ) -> Result<(), StorageError> {
        self.with_writer(|conn| recovery::upsert_recovery_session(conn, session))
    }

    /// Updates `status`, optional `last_scanned_offset`, and `updated_at_ms` on an existing
    /// recovery session without overwriting `candidate_count`.
    pub fn update_recovery_session_status(
        &self,
        session_id: &str,
        status: &str,
        last_scanned_offset: Option<u64>,
        updated_at_ms: i64,
    ) -> Result<(), StorageError> {
        self.with_writer(|conn| {
            recovery::update_recovery_session_status(
                conn,
                session_id,
                status,
                last_scanned_offset,
                updated_at_ms,
            )
        })
    }

    /// Fetches a [`RecoverySessionRecord`] by `id`.
    ///
    /// Returns `Ok(None)` if not found or if `recovery_sessions` is absent in a legacy read-only DB.
    pub fn get_recovery_session(
        &self,
        id: &str,
    ) -> Result<Option<RecoverySessionRecord>, StorageError> {
        self.with_reader(|conn| recovery::select_recovery_session(conn, id))
    }

    /// Lists up to `limit` most recently updated [`RecoverySessionRecord`] entries.
    ///
    /// Returns `Ok(Vec::new())` if `recovery_sessions` is absent in a legacy read-only DB.
    pub fn list_recovery_sessions(
        &self,
        limit: usize,
    ) -> Result<Vec<RecoverySessionRecord>, StorageError> {
        self.with_reader(|conn| recovery::select_recovery_sessions(conn, limit))
    }

    /// Atomically deletes a recovery session and all of its persisted candidates.
    ///
    /// Returns `Ok(true)` if the session existed and was deleted, or `Ok(false)` otherwise.
    pub fn delete_recovery_session(&self, id: &str) -> Result<bool, StorageError> {
        self.with_writer_mut(|conn| recovery::delete_recovery_session(conn, id))
    }

    /// Inserts a batch of [`RecoveryCandidateRecord`] rows for `session_id` in one transaction,
    /// updates `candidate_count` and `updated_at_ms` on the session, and returns inserted row IDs.
    pub fn insert_recovery_candidates(
        &self,
        session_id: &str,
        candidates: &[RecoveryCandidateRecord],
    ) -> Result<Vec<i64>, StorageError> {
        self.with_writer_mut(|conn| {
            recovery::insert_recovery_candidates(conn, session_id, candidates)
        })
    }

    /// Lists recovery candidates for `session_id` matching `filter`, ordered by row ID ascending.
    pub fn list_recovery_candidates(
        &self,
        session_id: &str,
        filter: &RecoveryCandidateFilter,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<RecoveryCandidateRecord>, StorageError> {
        self.with_reader(|conn| {
            recovery::select_recovery_candidates(conn, session_id, filter, limit, offset)
        })
    }

    /// Lists recovery candidates for `session_id` matching `filter` via keyset pagination
    /// (`id > after_id`), ordered by row ID ascending.
    pub fn list_recovery_candidates_keyset(
        &self,
        session_id: &str,
        filter: &RecoveryCandidateFilter,
        after_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<RecoveryCandidateRecord>, StorageError> {
        self.with_reader(|conn| {
            recovery::select_recovery_candidates_keyset(conn, session_id, filter, after_id, limit)
        })
    }

    /// Fetches specific recovery candidates by `ids` belonging to `session_id`.
    pub fn get_recovery_candidates_by_ids(
        &self,
        session_id: &str,
        ids: &[i64],
    ) -> Result<Vec<RecoveryCandidateRecord>, StorageError> {
        self.with_reader(|conn| recovery::select_recovery_candidates_by_ids(conn, session_id, ids))
    }

    /// Inserts or updates a persisted [`DiskSnapshotRecord`] keyed by `id`.
    pub fn insert_disk_snapshot(&self, rec: &DiskSnapshotRecord) -> Result<(), StorageError> {
        self.with_writer(|conn| disk_snapshots::insert_disk_snapshot(conn, rec))
    }

    /// Inserts or updates a persisted [`DiskSnapshotRecord`] using the requested compression encoding.
    pub fn insert_disk_snapshot_with_encoding(
        &self,
        rec: &DiskSnapshotRecord,
        encoding: DiskSnapshotEncoding,
    ) -> Result<(), StorageError> {
        self.with_writer(|conn| {
            disk_snapshots::insert_disk_snapshot_with_encoding(conn, rec, encoding)
        })
    }

    /// Lists up to `limit` [`DiskSnapshotSummary`] entries ordered newest first, optionally
    /// filtered by `root_path`.
    ///
    /// Returns `Ok(Vec::new())` if `disk_snapshots` is absent in a legacy read-only DB.
    pub fn list_disk_snapshots(
        &self,
        root_path: Option<&str>,
        limit: usize,
    ) -> Result<Vec<DiskSnapshotSummary>, StorageError> {
        self.with_reader(|conn| disk_snapshots::list_disk_snapshots(conn, root_path, limit))
    }

    /// Loads a full [`DiskSnapshotRecord`] (including `payload_json`) by `id`.
    ///
    /// Returns `Ok(None)` if not found or if `disk_snapshots` is absent in a legacy read-only DB.
    pub fn load_disk_snapshot(&self, id: &str) -> Result<Option<DiskSnapshotRecord>, StorageError> {
        self.with_reader(|conn| disk_snapshots::load_disk_snapshot(conn, id))
    }

    /// Deletes a persisted disk snapshot by `id`.
    ///
    /// Returns `Ok(true)` if a matching row was deleted, or `Ok(false)` otherwise.
    pub fn delete_disk_snapshot(&self, id: &str) -> Result<bool, StorageError> {
        self.with_writer(|conn| disk_snapshots::delete_disk_snapshot(conn, id))
    }

    /// Deletes `disk_snapshots` rows whose `captured_at_ms` is strictly older than `cutoff_ms`.
    pub fn prune_disk_snapshots_older_than(&self, cutoff_ms: i64) -> Result<usize, StorageError> {
        self.with_writer(|conn| disk_snapshots::prune_disk_snapshots_older_than(conn, cutoff_ms))
    }

    /// Inserts a [`SmartSampleRecord`] and returns its assigned row ID.
    pub fn insert_smart_sample(&self, rec: &SmartSampleRecord) -> Result<i64, StorageError> {
        self.with_writer(|conn| smart_samples::insert_smart_sample(conn, rec))
    }

    /// Lists up to `limit` most recent [`SmartSampleRecord`] entries for `device_id`.
    ///
    /// Returns `Ok(Vec::new())` if `smart_samples` is absent in a legacy read-only DB.
    pub fn list_smart_samples(
        &self,
        device_id: &str,
        limit: usize,
    ) -> Result<Vec<SmartSampleRecord>, StorageError> {
        self.with_reader(|conn| smart_samples::list_smart_samples(conn, device_id, limit))
    }

    /// Returns the most recent [`SmartSampleRecord`] for each distinct `device_id`.
    ///
    /// Returns `Ok(Vec::new())` if `smart_samples` is absent in a legacy read-only DB.
    pub fn latest_smart_samples(&self) -> Result<Vec<SmartSampleRecord>, StorageError> {
        self.with_reader(smart_samples::latest_smart_samples)
    }

    /// Deletes `smart_samples` rows whose `sampled_at_ms` is strictly older than `cutoff_ms`.
    pub fn prune_smart_samples_older_than(&self, cutoff_ms: i64) -> Result<usize, StorageError> {
        self.with_writer(|conn| smart_samples::prune_smart_samples_older_than(conn, cutoff_ms))
    }

    /// Inserts a [`PrivacyRollbackRecord`] and returns its assigned row ID.
    pub fn record_privacy_rollback(
        &self,
        rec: &PrivacyRollbackRecord,
    ) -> Result<i64, StorageError> {
        self.with_writer(|conn| privacy_rollback::insert_privacy_rollback(conn, rec))
    }

    /// Lists up to `limit` [`PrivacyRollbackRecord`] entries ordered newest first, optionally
    /// filtered by `rule_id`.
    ///
    /// Returns `Ok(Vec::new())` if `privacy_rollback_entries` is absent in a legacy read-only DB.
    pub fn list_privacy_rollbacks(
        &self,
        rule_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<PrivacyRollbackRecord>, StorageError> {
        self.with_reader(|conn| privacy_rollback::list_privacy_rollbacks(conn, rule_id, limit))
    }

    /// Marks the privacy rollback entry with `id` as reverted at `reverted_at_ms`.
    ///
    /// Returns `Ok(true)` if a matching row was updated, or `Ok(false)` if `id` was not found.
    pub fn mark_privacy_rollback_reverted(
        &self,
        id: i64,
        reverted_at_ms: i64,
    ) -> Result<bool, StorageError> {
        self.with_writer(|conn| {
            privacy_rollback::mark_privacy_rollback_reverted(conn, id, reverted_at_ms)
        })
    }

    /// Inserts or updates an [`InstallTraceRecord`] keyed by `id`.
    pub fn save_install_trace(&self, rec: &InstallTraceRecord) -> Result<(), StorageError> {
        self.with_writer(|conn| install_traces::save_install_trace(conn, rec))
    }

    /// Lists up to `limit` [`InstallTraceRecord`] entries ordered newest first.
    ///
    /// Returns `Ok(Vec::new())` if `install_traces` is absent in a legacy read-only DB.
    pub fn list_install_traces(
        &self,
        limit: usize,
    ) -> Result<Vec<InstallTraceRecord>, StorageError> {
        self.with_reader(|conn| install_traces::list_install_traces(conn, limit))
    }

    /// Fetches a single [`InstallTraceRecord`] by `id`.
    ///
    /// Returns `Ok(None)` if not found or if `install_traces` is absent in a legacy read-only DB.
    pub fn get_install_trace(&self, id: &str) -> Result<Option<InstallTraceRecord>, StorageError> {
        self.with_reader(|conn| install_traces::get_install_trace(conn, id))
    }

    /// Deletes an install trace by `id`.
    ///
    /// Returns `Ok(true)` if a matching row was deleted, or `Ok(false)` otherwise.
    pub fn delete_install_trace(&self, id: &str) -> Result<bool, StorageError> {
        self.with_writer(|conn| install_traces::delete_install_trace(conn, id))
    }

    /// Inserts or updates a [`VaultEntryRecord`] keyed by `id`.
    pub fn insert_vault_entry(&self, rec: &VaultEntryRecord) -> Result<(), StorageError> {
        self.with_writer(|conn| vault::insert_vault_entry(conn, rec))
    }

    /// Lists up to `limit` [`VaultEntryRecord`] entries ordered newest first.
    ///
    /// Returns `Ok(Vec::new())` if `vault_entries` is absent in a legacy read-only DB.
    pub fn list_vault_entries(&self, limit: usize) -> Result<Vec<VaultEntryRecord>, StorageError> {
        self.with_reader(|conn| vault::list_vault_entries(conn, limit))
    }

    /// Returns the total byte size across all persisted [`VaultEntryRecord`] entries.
    pub fn sum_vault_bytes(&self) -> Result<u64, StorageError> {
        self.with_reader(vault::sum_vault_bytes)
    }

    /// Lists up to `limit` oldest [`VaultEntryRecord`] entries ordered by `created_at ASC, id ASC`
    /// for quota eviction checks.
    pub fn list_vault_eviction_candidates(
        &self,
        limit: usize,
    ) -> Result<Vec<VaultEntryRecord>, StorageError> {
        self.with_reader(|conn| vault::list_vault_eviction_candidates(conn, limit))
    }

    /// Fetches a single [`VaultEntryRecord`] by `id`.
    ///
    /// Returns `Ok(None)` if not found or if `vault_entries` is absent in a legacy read-only DB.
    pub fn get_vault_entry(&self, id: &str) -> Result<Option<VaultEntryRecord>, StorageError> {
        self.with_reader(|conn| vault::get_vault_entry(conn, id))
    }

    /// Deletes a recovery vault entry by `id`.
    ///
    /// Returns `Ok(true)` if a matching row was deleted, or `Ok(false)` otherwise.
    pub fn delete_vault_entry(&self, id: &str) -> Result<bool, StorageError> {
        self.with_writer(|conn| vault::delete_vault_entry(conn, id))
    }

    /// Atomically removes all recovery vault entries whose `expires_at <= now` and returns them.
    pub fn prune_expired_vault_entries(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Vec<VaultEntryRecord>, StorageError> {
        self.with_writer_mut(|conn| vault::prune_expired_vault_entries(conn, now))
    }

    /// Aggregates actual non-dry-run reclaimed space from `audit_logs` within the last `days` days.
    pub fn reclaimed_space_analytics(
        &self,
        days: i64,
    ) -> Result<SpaceReclaimedAnalytics, StorageError> {
        self.with_reader(|conn| analytics::query_reclaimed_space_analytics(conn, days))
    }

    /// Fetches a persisted [`AgentUsageOffsetRecord`] by `file_path`.
    ///
    /// Returns `Ok(None)` if not found or if `agent_usage_offsets` is absent in a legacy read-only DB.
    pub fn get_agent_usage_offset(
        &self,
        file_path: &str,
    ) -> Result<Option<AgentUsageOffsetRecord>, StorageError> {
        self.with_reader(|conn| agent_usage::select_agent_usage_offset(conn, file_path))
    }

    /// Lists all persisted [`AgentUsageOffsetRecord`] entries ordered newest updated first.
    ///
    /// Returns `Ok(Vec::new())` if `agent_usage_offsets` is absent in a legacy read-only DB.
    pub fn list_agent_usage_offsets(&self) -> Result<Vec<AgentUsageOffsetRecord>, StorageError> {
        self.with_reader(agent_usage::list_agent_usage_offsets)
    }

    /// Inserts or updates a batch of [`AgentUsageOffsetRecord`] entries in a single transaction.
    pub fn upsert_agent_usage_offsets_batch(
        &self,
        records: &[AgentUsageOffsetRecord],
    ) -> Result<(), StorageError> {
        self.with_writer_mut(|conn| agent_usage::upsert_agent_usage_offsets_batch(conn, records))
    }

    /// Fetches a pinned [`McpBaselineRecord`] by `server_id`.
    ///
    /// Returns `Ok(None)` if not found or if `mcp_baselines` is absent in a legacy read-only DB.
    pub fn get_mcp_baseline(
        &self,
        server_id: &str,
    ) -> Result<Option<McpBaselineRecord>, StorageError> {
        self.with_reader(|conn| mcp_baselines::select_mcp_baseline(conn, server_id))
    }

    /// Lists all pinned [`McpBaselineRecord`] entries.
    ///
    /// Returns `Ok(Vec::new())` if `mcp_baselines` is absent in a legacy read-only DB.
    pub fn list_mcp_baselines(&self) -> Result<Vec<McpBaselineRecord>, StorageError> {
        self.with_reader(mcp_baselines::list_mcp_baselines)
    }

    /// Inserts or updates a pinned [`McpBaselineRecord`] keyed by `server_id`.
    pub fn upsert_mcp_baseline(&self, rec: &McpBaselineRecord) -> Result<(), StorageError> {
        self.with_writer(|conn| mcp_baselines::upsert_mcp_baseline(conn, rec))
    }

    /// Deletes a pinned [`McpBaselineRecord`] by `server_id`.
    ///
    /// Returns `Ok(true)` if a matching row was deleted, or `Ok(false)` otherwise.
    pub fn delete_mcp_baseline(&self, server_id: &str) -> Result<bool, StorageError> {
        self.with_writer(|conn| mcp_baselines::delete_mcp_baseline(conn, server_id))
    }

    /// Inserts or updates an [`AgentFlightSessionRecord`] keyed by `session_id`.
    pub fn upsert_agent_flight_session(
        &self,
        rec: &AgentFlightSessionRecord,
    ) -> Result<(), StorageError> {
        self.with_writer(|conn| agent_flights::upsert_agent_flight_session(conn, rec))
    }

    /// Fetches a single [`AgentFlightSessionRecord`] by `session_id`.
    ///
    /// Returns `Ok(None)` if not found or if `agent_flight_sessions` is absent in a legacy read-only DB.
    pub fn get_agent_flight_session(
        &self,
        session_id: &str,
    ) -> Result<Option<AgentFlightSessionRecord>, StorageError> {
        self.with_reader(|conn| agent_flights::select_agent_flight_session(conn, session_id))
    }

    /// Lists up to `limit` most recent [`AgentFlightSessionRecord`] entries ordered newest first.
    ///
    /// Returns `Ok(Vec::new())` if `agent_flight_sessions` is absent in a legacy read-only DB.
    pub fn list_agent_flight_sessions(
        &self,
        limit: usize,
    ) -> Result<Vec<AgentFlightSessionRecord>, StorageError> {
        self.with_reader(|conn| agent_flights::list_agent_flight_sessions(conn, limit))
    }

    /// Updates the `status` and optional `ended_at` timestamp on an [`AgentFlightSessionRecord`].
    ///
    /// Returns `Ok(true)` if a matching row was updated, or `Ok(false)` if `session_id` was not found.
    pub fn update_agent_flight_status(
        &self,
        session_id: &str,
        status: &str,
        ended_at: Option<DateTime<Utc>>,
    ) -> Result<bool, StorageError> {
        self.with_writer(|conn| {
            agent_flights::update_agent_flight_status(conn, session_id, status, ended_at)
        })
    }

    /// Inserts or updates a [`SignedCleanupProposalRecord`] keyed by `proposal_hash`.
    pub fn upsert_signed_cleanup_proposal(
        &self,
        rec: &SignedCleanupProposalRecord,
    ) -> Result<(), StorageError> {
        self.with_writer(|conn| cleanup_proposals::upsert_signed_cleanup_proposal(conn, rec))
    }

    /// Fetches a [`SignedCleanupProposalRecord`] by `proposal_hash`.
    ///
    /// Returns `Ok(None)` if not found or if `signed_cleanup_proposals` is absent in a legacy read-only DB.
    pub fn get_signed_cleanup_proposal(
        &self,
        proposal_hash: &str,
    ) -> Result<Option<SignedCleanupProposalRecord>, StorageError> {
        self.with_reader(|conn| {
            cleanup_proposals::select_signed_cleanup_proposal(conn, proposal_hash)
        })
    }

    /// Lists up to `limit` most recent [`SignedCleanupProposalRecord`] entries ordered newest first.
    ///
    /// Returns `Ok(Vec::new())` if `signed_cleanup_proposals` is absent in a legacy read-only DB.
    pub fn list_signed_cleanup_proposals(
        &self,
        limit: usize,
    ) -> Result<Vec<SignedCleanupProposalRecord>, StorageError> {
        self.with_reader(|conn| cleanup_proposals::list_signed_cleanup_proposals(conn, limit))
    }

    /// Updates the `status` and `acted_at` timestamp on a [`SignedCleanupProposalRecord`].
    ///
    /// Returns `Ok(true)` if a matching row was updated, or `Ok(false)` if `proposal_hash` was not found.
    pub fn mark_signed_cleanup_proposal_status(
        &self,
        proposal_hash: &str,
        status: &str,
        acted_at: DateTime<Utc>,
    ) -> Result<bool, StorageError> {
        self.with_writer(|conn| {
            cleanup_proposals::mark_signed_cleanup_proposal_status(
                conn,
                proposal_hash,
                status,
                acted_at,
            )
        })
    }

    /// Inserts a batch of [`NetworkFlowRollupRecord`] rows in a single transaction and returns
    /// the number of inserted rows.
    pub fn insert_network_flow_rollups_batch(
        &self,
        records: &[NetworkFlowRollupRecord],
    ) -> Result<usize, StorageError> {
        self.with_writer_mut(|conn| {
            network_rollups::insert_network_flow_rollups_batch(conn, records)
        })
    }

    /// Queries [`NetworkFlowRollupRecord`] rows within `[since_ms, until_ms]` ordered newest
    /// first, optionally filtered by `process_filter` and/or `country_filter`.
    ///
    /// Returns `Ok(Vec::new())` if `network_flow_rollups` is absent in a legacy read-only DB.
    pub fn query_network_flow_rollups(
        &self,
        since_ms: i64,
        until_ms: i64,
        process_filter: Option<&str>,
        country_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<NetworkFlowRollupRecord>, StorageError> {
        self.with_reader(|conn| {
            network_rollups::query_network_flow_rollups(
                conn,
                since_ms,
                until_ms,
                process_filter,
                country_filter,
                limit,
            )
        })
    }

    /// Inserts or updates a [`TriggerRuleRecord`] keyed by `id`.
    pub fn upsert_trigger_rule(&self, rec: &TriggerRuleRecord) -> Result<(), StorageError> {
        self.with_writer(|conn| trigger_rules::upsert_trigger_rule(conn, rec))
    }

    /// Lists all persisted [`TriggerRuleRecord`] entries ordered by creation timestamp.
    ///
    /// Returns `Ok(Vec::new())` if `trigger_rules` is absent in a legacy read-only DB.
    pub fn list_trigger_rules(&self) -> Result<Vec<TriggerRuleRecord>, StorageError> {
        self.with_reader(trigger_rules::list_trigger_rules)
    }

    /// Deletes a trigger rule by `id`.
    ///
    /// Returns `Ok(true)` if a matching row was deleted, or `Ok(false)` otherwise.
    pub fn delete_trigger_rule(&self, id: &str) -> Result<bool, StorageError> {
        self.with_writer(|conn| trigger_rules::delete_trigger_rule(conn, id))
    }

    /// Records `last_triggered_ms = fired_at_ms` on a trigger rule by `id`.
    ///
    /// Returns `Ok(true)` if a matching row was updated, or `Ok(false)` otherwise.
    pub fn mark_trigger_rule_fired(
        &self,
        id: &str,
        fired_at_ms: i64,
    ) -> Result<bool, StorageError> {
        self.with_writer(|conn| trigger_rules::mark_trigger_rule_fired(conn, id, fired_at_ms))
    }

    /// Inserts or updates an [`AppSleepStateRecord`] keyed by `app_id`.
    pub fn upsert_app_sleep_state(&self, rec: &AppSleepStateRecord) -> Result<(), StorageError> {
        self.with_writer(|conn| app_sleep::upsert_app_sleep_state(conn, rec))
    }

    /// Lists all persisted [`AppSleepStateRecord`] entries ordered most recently slept first.
    ///
    /// Returns `Ok(Vec::new())` if `app_sleep_state` is absent in a legacy read-only DB.
    pub fn list_app_sleep_states(&self) -> Result<Vec<AppSleepStateRecord>, StorageError> {
        self.with_reader(app_sleep::list_app_sleep_states)
    }

    /// Fetches a single [`AppSleepStateRecord`] by `app_id`.
    ///
    /// Returns `Ok(None)` if not found or if `app_sleep_state` is absent in a legacy read-only DB.
    pub fn get_app_sleep_state(
        &self,
        app_id: &str,
    ) -> Result<Option<AppSleepStateRecord>, StorageError> {
        self.with_reader(|conn| app_sleep::get_app_sleep_state(conn, app_id))
    }

    /// Inserts or updates a [`QuarantineEntryRecord`] keyed by `id`.
    pub fn upsert_quarantine_entry(&self, rec: &QuarantineEntryRecord) -> Result<(), StorageError> {
        self.with_writer(|conn| quarantine::upsert_quarantine_entry(conn, rec))
    }

    /// Fetches a single [`QuarantineEntryRecord`] by `id`.
    ///
    /// Returns `Ok(None)` if not found or if `quarantine_entries` is absent in a legacy read-only DB.
    pub fn get_quarantine_entry(
        &self,
        id: &str,
    ) -> Result<Option<QuarantineEntryRecord>, StorageError> {
        self.with_reader(|conn| quarantine::get_quarantine_entry(conn, id))
    }

    /// Lists up to `limit` [`QuarantineEntryRecord`] entries ordered newest first, optionally
    /// filtered by `status_filter`.
    ///
    /// Returns `Ok(Vec::new())` if `quarantine_entries` is absent in a legacy read-only DB.
    pub fn list_quarantine_entries(
        &self,
        status_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<QuarantineEntryRecord>, StorageError> {
        self.with_reader(|conn| quarantine::list_quarantine_entries(conn, status_filter, limit))
    }

    /// Updates `status` and optional `restored_at_ms` on a [`QuarantineEntryRecord`] by `id`.
    ///
    /// Returns `Ok(true)` if a matching row was updated, or `Ok(false)` otherwise.
    pub fn mark_quarantine_status(
        &self,
        id: &str,
        status: &str,
        restored_at_ms: Option<i64>,
    ) -> Result<bool, StorageError> {
        self.with_writer(|conn| {
            quarantine::mark_quarantine_status(conn, id, status, restored_at_ms)
        })
    }
}

pub(crate) fn is_missing_table_error(err: &rusqlite::Error) -> bool {
    match err {
        rusqlite::Error::SqliteFailure(_, Some(msg))
        | rusqlite::Error::SqlInputError { msg, .. } => msg.contains("no such table"),
        _ => false,
    }
}

pub(crate) fn is_missing_column_error(err: &rusqlite::Error) -> bool {
    match err {
        rusqlite::Error::SqliteFailure(_, Some(msg))
        | rusqlite::Error::SqlInputError { msg, .. } => msg.contains("no such column"),
        _ => false,
    }
}

fn unicode_lower_fn(
    ctx: &mut rusqlite::functions::Context<'_>,
) -> rusqlite::Result<Option<String>> {
    match ctx.get_raw(0) {
        ValueRef::Null => Ok(None),
        ValueRef::Text(bytes) => {
            let s = std::str::from_utf8(bytes)
                .map_err(|e| rusqlite::Error::UserFunctionError(Box::new(e)))?;
            Ok(Some(s.to_lowercase()))
        }
        ValueRef::Integer(i) => Ok(Some(i.to_string())),
        ValueRef::Real(f) => Ok(Some(f.to_string())),
        ValueRef::Blob(b) => Ok(Some(String::from_utf8_lossy(b).to_lowercase())),
    }
}

fn register_unicode_lower(conn: &Connection) -> Result<(), StorageError> {
    let flags = FunctionFlags::SQLITE_UTF8
        | FunctionFlags::SQLITE_DETERMINISTIC
        | FunctionFlags::SQLITE_INNOCUOUS;
    conn.create_scalar_function("lower", 1, flags, unicode_lower_fn)?;
    conn.create_scalar_function("unicode_lower", 1, flags, unicode_lower_fn)?;
    Ok(())
}

fn prune_retention_all_conn(
    conn: &mut Connection,
    cutoff: DateTime<Utc>,
) -> Result<usize, StorageError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (del_dirs, del_writes) = snapshots::delete_telemetry_before(&tx, cutoff)?;
    let del_sessions = recovery::delete_finished_sessions_before_conn(&tx, cutoff)?;
    let del_media = match media_cache::delete_media_hashes_older_than(&tx, cutoff) {
        Ok(n) => n,
        Err(StorageError::Sqlite(err)) if is_missing_table_error(&err) => 0,
        Err(err) => return Err(err),
    };
    let now = Utc::now();
    let disk_snapshot_cutoff_ms = cutoff
        .min(now - Duration::days(DISK_SNAPSHOT_RETENTION_DAYS))
        .timestamp_millis();
    let del_disk_snapshots =
        match disk_snapshots::prune_disk_snapshots_older_than(&tx, disk_snapshot_cutoff_ms) {
            Ok(n) => n,
            Err(StorageError::Sqlite(err)) if is_missing_table_error(&err) => 0,
            Err(err) => return Err(err),
        };
    let smart_cutoff_ms = cutoff
        .min(now - Duration::days(SMART_SAMPLE_RETENTION_DAYS))
        .timestamp_millis();
    let del_smart_samples =
        match smart_samples::prune_smart_samples_older_than(&tx, smart_cutoff_ms) {
            Ok(n) => n,
            Err(StorageError::Sqlite(err)) if is_missing_table_error(&err) => 0,
            Err(err) => return Err(err),
        };
    // `mcp_baselines` and `trigger_rules` are user-configured/pinned and must never auto-expire.
    let del_proposals = cleanup_proposals::prune_non_pending_proposals_before(&tx, cutoff)?;
    let del_flights = agent_flights::prune_finished_flight_sessions_before(&tx, cutoff)?;
    let cutoff_ms = cutoff.timestamp_millis();
    let del_net_rollups = network_rollups::prune_network_rollups_before(&tx, cutoff_ms)?;
    let del_app_sleep = app_sleep::prune_woken_app_sleep_before(&tx, cutoff_ms)?;
    let del_quarantine = quarantine::prune_non_quarantined_entries_before(&tx, cutoff_ms)?;
    tx.commit()?;
    Ok(del_dirs
        + del_writes
        + del_sessions
        + del_media
        + del_disk_snapshots
        + del_smart_samples
        + del_proposals
        + del_flights
        + del_net_rollups
        + del_app_sleep
        + del_quarantine)
}

fn read_user_version(conn: &Connection) -> Result<i64, StorageError> {
    Ok(conn.query_row("PRAGMA user_version", [], |row| row.get(0))?)
}

fn read_max_migration_version(conn: &Connection) -> Result<Option<i64>, StorageError> {
    let cols = table_columns(conn, "schema_migrations")?;
    if cols.is_empty() || !cols.contains("version") {
        return Ok(None);
    }
    let max_ver: Option<i64> =
        conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
            row.get(0)
        })?;
    Ok(max_ver)
}

/// Detects whether a database on disk was written by a schema version newer than supported.
///
/// With monotonic versioning (`LATEST_SCHEMA_VERSION = 11`), pre-squash releases (`v0.1.0`..`v0.8.0`,
/// `1..=7`), `v0.9.0` (`1`), mixed `v0.9.0`/`v0.8.0` databases, `v0.9.x` (`8`), `v0.11.0` (`9`),
/// and `v0.12.0` (`10`) all upgrade cleanly, while any genuinely newer schema
/// (`> LATEST_SCHEMA_VERSION`, i.e., `>= 12`) fails closed without mutating the DB.
fn detect_newer_schema_version(conn: &Connection) -> Result<Option<i64>, StorageError> {
    let user_ver = read_user_version(conn)?;
    let mig_max = read_max_migration_version(conn)?;
    let found_max = mig_max.map_or(user_ver, |m| user_ver.max(m));
    if found_max > LATEST_SCHEMA_VERSION {
        return Ok(Some(found_max));
    }
    Ok(None)
}

fn newer_schema_version_error(found_version: i64) -> StorageError {
    StorageError::DataCorruption(format!(
        "database schema version {found_version} is newer than supported version {LATEST_SCHEMA_VERSION}"
    ))
}

fn check_not_newer_schema(conn: &Connection) -> Result<(), StorageError> {
    if let Some(ver) = detect_newer_schema_version(conn)? {
        return Err(newer_schema_version_error(ver));
    }
    Ok(())
}

fn table_columns(conn: &Connection, table: &str) -> Result<HashSet<String>, StorageError> {
    let sql = format!("PRAGMA table_info({table})");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    let mut cols = HashSet::new();
    for col in rows {
        cols.insert(col?.to_ascii_lowercase());
    }
    Ok(cols)
}

fn existing_master_names(
    conn: &Connection,
    object_type: &str,
) -> Result<HashSet<String>, StorageError> {
    let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type = ?1")?;
    let rows = stmt.query_map([object_type], |row| row.get::<_, String>(0))?;
    let mut names = HashSet::new();
    for name in rows {
        names.insert(name?.to_ascii_lowercase());
    }
    Ok(names)
}

fn existing_index_names(conn: &Connection) -> Result<HashSet<String>, StorageError> {
    existing_master_names(conn, "index")
}

fn is_schema_reconciled(conn: &Connection) -> Result<bool, StorageError> {
    if read_user_version(conn)? != LATEST_SCHEMA_VERSION {
        return Ok(false);
    }

    let mig_cols = table_columns(conn, "schema_migrations")?;
    if mig_cols.len() != 2 || !mig_cols.contains("version") || !mig_cols.contains("applied_at") {
        return Ok(false);
    }

    let (count, max_ver): (i64, i64) = conn.query_row(
        "SELECT COUNT(*), COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if count != 1 || max_ver != LATEST_SCHEMA_VERSION {
        return Ok(false);
    }

    for table in BASELINE_TABLES {
        let cols = table_columns(conn, table.name)?;
        if cols.is_empty() || !table.columns.iter().all(|col| cols.contains(col.name)) {
            return Ok(false);
        }
    }

    let tables = existing_master_names(conn, "table")?;
    if !BASELINE_VIRTUAL_TABLES
        .iter()
        .all(|vt| tables.contains(*vt))
    {
        return Ok(false);
    }
    let fts_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'recovery_candidates_fts'",
            [],
            |row| row.get(0),
        )
        .ok();
    if !fts_sql
        .as_deref()
        .is_some_and(|sql| sql.to_ascii_lowercase().contains("trigram"))
    {
        return Ok(false);
    }

    let triggers = existing_master_names(conn, "trigger")?;
    if !BASELINE_TRIGGERS.iter().all(|trg| triggers.contains(*trg)) {
        return Ok(false);
    }

    let indexes = existing_index_names(conn)?;
    if !BASELINE_INDEXES.iter().all(|idx| indexes.contains(*idx)) {
        return Ok(false);
    }
    if LEGACY_DEPRECATED_INDEXES
        .iter()
        .any(|idx| indexes.contains(*idx))
    {
        return Ok(false);
    }
    for idx in ["idx_net_rollups_proc_ts", "idx_net_rollups_country_asn"] {
        let idx_sql: Option<String> = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?1",
                [idx],
                |row| row.get(0),
            )
            .ok();
        if !idx_sql
            .as_deref()
            .is_some_and(|s| s.to_ascii_lowercase().contains("nocase"))
        {
            return Ok(false);
        }
    }

    Ok(true)
}

fn reconcile_missing_columns(conn: &Connection) -> Result<(), StorageError> {
    for table in BASELINE_TABLES {
        let existing = table_columns(conn, table.name)?;
        if existing.is_empty() {
            // Table does not exist yet; BASELINE_SCHEMA_V11 creates it with all columns.
            continue;
        }
        for col in table.columns {
            let Some(alter_def) = col.alter_definition else {
                continue;
            };
            if !existing.contains(col.name) {
                let sql = format!(
                    "ALTER TABLE {} ADD COLUMN {} {}",
                    table.name, col.name, alter_def
                );
                conn.execute(&sql, [])?;
            }
        }
    }
    Ok(())
}

fn drop_legacy_deprecated_indexes(conn: &Connection) -> Result<(), StorageError> {
    for idx_name in LEGACY_DEPRECATED_INDEXES {
        let sql = format!("DROP INDEX IF EXISTS {idx_name}");
        conn.execute(&sql, [])?;
    }
    Ok(())
}

fn reconcile_schema_migrations(conn: &Connection) -> Result<(), StorageError> {
    let cols = table_columns(conn, "schema_migrations")?;
    let is_canonical = cols.len() == 2 && cols.contains("version") && cols.contains("applied_at");
    if is_canonical {
        conn.execute(
            "DELETE FROM schema_migrations WHERE version != ?1",
            [LATEST_SCHEMA_VERSION],
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations (version) VALUES (?1)",
            [LATEST_SCHEMA_VERSION],
        )?;
    } else {
        conn.execute_batch(
            "DROP TABLE IF EXISTS schema_migrations;
             CREATE TABLE schema_migrations (
                 version     INTEGER PRIMARY KEY,
                 applied_at  TEXT NOT NULL DEFAULT (datetime('now'))
             );",
        )?;
        conn.execute(
            "INSERT INTO schema_migrations (version) VALUES (?1)",
            [LATEST_SCHEMA_VERSION],
        )?;
    }
    Ok(())
}

fn retry_on_busy<T, F>(mut op: F) -> Result<T, StorageError>
where
    F: FnMut() -> Result<T, StorageError>,
{
    let mut backoff_ms = 5_u64;
    for attempt in 0..25 {
        match op() {
            Ok(v) => return Ok(v),
            Err(StorageError::Sqlite(err))
                if attempt < 24
                    && matches!(
                        err.sqlite_error_code(),
                        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
                    ) =>
            {
                std::thread::sleep(std::time::Duration::from_millis(backoff_ms));
                backoff_ms = (backoff_ms * 2).min(50);
            }
            Err(err) => return Err(err),
        }
    }
    op()
}

fn apply_migrations(conn: &mut Connection) -> Result<(), StorageError> {
    check_not_newer_schema(conn)?;
    if is_schema_reconciled(conn)? {
        return Ok(());
    }

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    check_not_newer_schema(&tx)?;
    reconcile_missing_columns(&tx)?;
    let fts_existing_sql: Option<String> = tx
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'recovery_candidates_fts'",
            [],
            |row| row.get(0),
        )
        .ok();
    let fts_existed = fts_existing_sql.is_some();
    let fts_needs_recreate = fts_existing_sql
        .as_deref()
        .is_some_and(|sql| !sql.to_ascii_lowercase().contains("trigram"));
    if fts_needs_recreate {
        tx.execute("DROP TABLE IF EXISTS recovery_candidates_fts", [])?;
    }
    for idx in ["idx_net_rollups_proc_ts", "idx_net_rollups_country_asn"] {
        let idx_sql: Option<String> = tx
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?1",
                [idx],
                |row| row.get(0),
            )
            .ok();
        if idx_sql
            .as_deref()
            .is_some_and(|s| !s.to_ascii_lowercase().contains("nocase"))
        {
            tx.execute(&format!("DROP INDEX IF EXISTS {idx}"), [])?;
        }
    }
    tx.execute_batch(BASELINE_SCHEMA_V11)?;
    if !fts_existed || fts_needs_recreate {
        tx.execute(
            "INSERT INTO recovery_candidates_fts(recovery_candidates_fts) VALUES('rebuild')",
            [],
        )?;
    }
    drop_legacy_deprecated_indexes(&tx)?;
    reconcile_schema_migrations(&tx)?;
    tx.pragma_update(None, "user_version", LATEST_SCHEMA_VERSION)?;
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use chrono::Duration;
    use tempfile::TempDir;

    use super::*;

    const BASELINE_SCHEMA_V9: &str = r#"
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

    const BASELINE_SCHEMA_V8: &str = r#"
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

    const LEGACY_V1_DDL: &str = r#"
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

    const LEGACY_V2_DDL: &str = r#"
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

    const LEGACY_V3_DDL: &str = r#"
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

    fn seed_legacy_db_up_to(conn: &Connection, version: i64, set_user_version: bool) {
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

    fn assert_squashed_v1_reconciled(db: &StorageDb) {
        let guard = db
            .writer
            .as_ref()
            .expect("rw handle must hold writer")
            .lock()
            .expect("lock db");
        assert_eq!(LATEST_SCHEMA_VERSION, 11);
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

    fn utc_ms(ts: DateTime<Utc>) -> DateTime<Utc> {
        DateTime::from_timestamp_millis(ts.timestamp_millis()).expect("valid timestamp millis")
    }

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
        let db1 =
            StorageDb::open(&db_path).unwrap_or_else(|e| panic!("upgrade v1 to baseline: {e}"));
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

    fn make_session(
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

    fn make_candidate(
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

        let db1 =
            StorageDb::open(&db_path).unwrap_or_else(|e| panic!("upgrade v2 to baseline: {e}"));
        let kept = db1
            .get_media_hash("/img/keep.png", 100, 2048)
            .unwrap_or_else(|e| panic!("read v2 media: {e}"));
        assert!(kept.is_some());
        drop(db1);

        let db2 = StorageDb::open(&db_path).unwrap_or_else(|e| panic!("reopen baseline: {e}"));
        assert_squashed_v1_reconciled(&db2);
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
                    .list_recovery_candidates(
                        deleted_id,
                        &RecoveryCandidateFilter::default(),
                        10,
                        0,
                    )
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
        let ro_err = StorageDb::open_read_only(&v3_path)
            .expect_err("read-only must reject newer schema v99");
        assert!(matches!(ro_err, StorageError::DataCorruption(_)));
        assert!(ro_err.is_newer_schema_version());
        assert!(
            !StorageError::DataCorruption("corrupt timestamp".to_string())
                .is_newer_schema_version()
        );
        assert!(!StorageError::Lock("poisoned".to_string()).is_newer_schema_version());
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
        })
        .expect("old media");

        let total_pruned = db
            .prune_retention_all(now - Duration::days(30))
            .expect("prune all");
        assert_eq!(total_pruned, 2);
        db.wal_checkpoint_passive().expect("wal checkpoint passive");
    }

    fn make_disk_snapshot(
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

    fn make_smart_sample(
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

    fn make_privacy_rollback(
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

        // Verify stored row uses payload_encoding = "zlib", empty payload_json, and smaller payload_blob.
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
            assert_eq!(encoding, "zlib");
            assert!(blob.len() < large_payload.len() / 4);
        }

        let loaded = db
            .load_disk_snapshot("snap-zlib")
            .expect("load compressed")
            .expect("present");
        assert_eq!(loaded, rec);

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
            db.list_recovery_candidates_keyset(
                "k-sess",
                &RecoveryCandidateFilter::default(),
                None,
                0
            )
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
        let pool_len = pool
            .conns
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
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
}
