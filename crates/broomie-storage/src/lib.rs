//! Bundled SQLite persistence layer (`rusqlite`) for `broomie`.
//!
//! Stores clean audit logs ([`AuditRecord`]), directory size snapshots ([`DirSnapshot`]),
//! process disk-write telemetry ([`ProcessWriteSample`]), media hash cache entries
//! ([`MediaHashRecord`]), sentinel events ([`SentinelEventRecord`]), file recovery
//! sessions/candidates ([`RecoverySessionRecord`], [`RecoveryCandidateRecord`]),
//! exportable disk tree snapshots ([`DiskSnapshotRecord`]), predictive S.M.A.R.T.
//! health samples ([`SmartSampleRecord`]), privacy hardening rollback entries
//! ([`PrivacyRollbackRecord`]), install trace snapshots ([`InstallTraceRecord`]),
//! and CoW recovery vault entries ([`VaultEntryRecord`]) in `telemetry.db`.

pub mod analytics;
pub mod audit;
pub mod disk_snapshots;
pub mod error;
pub mod install_traces;
pub mod media_cache;
pub mod privacy_rollback;
pub mod recovery;
pub mod sentinel;
pub mod smart_samples;
pub mod snapshots;
pub mod vault;

use std::collections::HashSet;
use std::path::Path;
use std::sync::Mutex;

use chrono::{DateTime, Duration, Utc};
use rusqlite::functions::FunctionFlags;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, ErrorCode, OpenFlags, TransactionBehavior};

pub use analytics::{CleanerReclaimedBucket, DailyReclaimedBucket, SpaceReclaimedAnalytics};
pub use audit::AuditRecord;
/// Alias for [`AuditRecord`].
pub type AuditEntry = AuditRecord;
pub use disk_snapshots::{DiskSnapshotRecord, DiskSnapshotSummary};
pub use error::StorageError;
pub use install_traces::InstallTraceRecord;
pub use media_cache::MediaHashRecord;
pub use privacy_rollback::PrivacyRollbackRecord;
pub use recovery::{RecoveryCandidateFilter, RecoveryCandidateRecord, RecoverySessionRecord};
pub use sentinel::SentinelEventRecord;
pub use smart_samples::SmartSampleRecord;
pub use snapshots::{DirGrowthRecord, DirSnapshot, ProcessWriteSample, ProcessWriteSummary};
pub use vault::VaultEntryRecord;

/// Consolidated baseline SQLite schema (v8, squashed from `v0.1.0`..`v0.8.0` `v1..=v7` and
/// `v0.9.0` `v1`) covering all Broomie storage tables and indexes.
const BASELINE_SCHEMA_V8: &str = r#"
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

-- Exportable disk tree snapshots and predictive S.M.A.R.T. health samples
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
"#;

/// Current SQLite schema version supported by this build.
///
/// Uses strictly monotonic numbering (`8`), above pre-squash `v0.1.0`..`v0.8.0` (`1..=7`)
/// and `v0.9.0` (`1`), so older builds (`<= 7`) fail closed rather than re-applying legacy
/// incremental migrations onto a newer database.
pub const LATEST_SCHEMA_VERSION: i64 = 8;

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
];

const LEGACY_DEPRECATED_INDEXES: &[&str] = &["idx_audit_logs_session", "idx_media_hashes_kind"];

const DEFAULT_TELEMETRY_RETENTION_DAYS: i64 = 30;
const DISK_SNAPSHOT_RETENTION_DAYS: i64 = 90;
const SMART_SAMPLE_RETENTION_DAYS: i64 = 180;
static OPEN_MUTEX: Mutex<()> = Mutex::new(());

/// Thread-safe bundled SQLite database handle for audit logs and Junk Radar telemetry.
#[derive(Debug)]
pub struct StorageDb {
    conn: Mutex<Connection>,
}

impl StorageDb {
    /// Opens (or creates) the SQLite database at `path`, configures WAL + busy timeout,
    /// applies schema migrations, and prunes telemetry older than the default retention window.
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        let _open_guard = OPEN_MUTEX
            .lock()
            .map_err(|_| StorageError::Lock("storage open mutex poisoned".to_string()))?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let mut conn = Connection::open(path)?;
        // Set busy_timeout before WAL/migrations so concurrent processes wait instead of failing immediately.
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        register_unicode_lower(&conn)?;
        retry_on_busy(|| {
            let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
            if !mode.eq_ignore_ascii_case("wal") {
                conn.pragma_update(None, "journal_mode", "WAL")?;
            }
            conn.pragma_update(None, "synchronous", "NORMAL")?;
            conn.pragma_update(None, "foreign_keys", "ON")?;
            apply_migrations(&mut conn)
        })?;
        let cutoff = Utc::now() - Duration::days(DEFAULT_TELEMETRY_RETENTION_DAYS);
        let _ = retry_on_busy(|| snapshots::delete_telemetry_before(&conn, cutoff))?;
        let _ = retry_on_busy(|| recovery::delete_finished_sessions_before(&mut conn, cutoff))?;
        tracing::debug!(path = %path.display(), "opened broomie storage database");
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Opens an existing SQLite database in strict read-only mode without creating or mutating files.
    ///
    /// Returns `Ok(None)` if `path` does not exist.
    pub fn open_read_only(path: &Path) -> Result<Option<Self>, StorageError> {
        match std::fs::metadata(path) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(StorageError::Io(err)),
        }
        let open_and_validate = |conn: Connection| -> Result<Self, StorageError> {
            conn.busy_timeout(std::time::Duration::from_secs(5))?;
            conn.pragma_update(None, "query_only", "ON")?;
            register_unicode_lower(&conn)?;
            check_not_newer_schema(&conn)?;
            Ok(Self {
                conn: Mutex::new(conn),
            })
        };

        let first = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(StorageError::from)
        .and_then(&open_and_validate);

        match first {
            Ok(db) => {
                tracing::debug!(path = %path.display(), "opened broomie storage database read-only");
                Ok(Some(db))
            }
            Err(StorageError::Sqlite(rusqlite::Error::SqliteFailure(err, _)))
                if matches!(
                    err.code,
                    rusqlite::ErrorCode::ReadOnly | rusqlite::ErrorCode::CannotOpen
                ) =>
            {
                // WAL-mode databases opened strictly read-only fail with SQLITE_READONLY_DIRECTORY
                // (extended code 776) if SQLite tries to create or recover the `-shm` index file.
                // Retry with `immutable=1` so read-only MCP/sandbox readers never attempt writes.
                let uri = Self::sqlite_readonly_immutable_uri(path);
                let conn = Connection::open_with_flags(
                    uri,
                    OpenFlags::SQLITE_OPEN_READ_ONLY
                        | OpenFlags::SQLITE_OPEN_URI
                        | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?;
                let db = open_and_validate(conn)?;
                tracing::debug!(
                    path = %path.display(),
                    "opened broomie storage database read-only via immutable URI fallback"
                );
                Ok(Some(db))
            }
            Err(err) => Err(err),
        }
    }

    /// Opens an isolated in-memory SQLite database with all schema migrations applied.
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let mut conn = Connection::open_in_memory()?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        register_unicode_lower(&conn)?;
        apply_migrations(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn sqlite_readonly_immutable_uri(path: &Path) -> String {
        let raw = path.to_string_lossy();
        let normalized = raw.replace('\\', "/");
        let mut encoded = String::with_capacity(normalized.len() + 32);
        encoded.push_str("file:");
        if !normalized.starts_with('/') {
            encoded.push('/');
        }
        for ch in normalized.chars() {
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
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        let telemetry_deleted = snapshots::delete_telemetry_before(&guard, cutoff)?;
        let _ = recovery::delete_finished_sessions_before(&mut guard, cutoff)?;
        Ok(telemetry_deleted)
    }

    /// Deletes finished recovery sessions (`Completed`, `Cancelled`, `Failed`) whose
    /// `updated_at` timestamp is older than `cutoff`, along with their candidates.
    /// Active (`Running`, `Paused`) sessions are never deleted.
    pub fn prune_recovery_sessions_before(
        &self,
        cutoff: DateTime<Utc>,
    ) -> Result<usize, StorageError> {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        recovery::delete_finished_sessions_before(&mut guard, cutoff)
    }

    /// Runs a passive WAL checkpoint (`PRAGMA wal_checkpoint(PASSIVE)`).
    pub fn wal_checkpoint_passive(&self) -> Result<(), StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        guard.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()))?;
        Ok(())
    }

    /// Prunes expired rows across `dir_snapshots`, `process_write_samples`, finished
    /// `recovery_sessions` (plus their candidates), `media_hashes` older than `cutoff`,
    /// `disk_snapshots` (keeping at least 90 days), and `smart_samples` (keeping at least 180 days).
    /// Returns the total number of deleted rows across those tables.
    pub fn prune_retention_all(&self, cutoff: DateTime<Utc>) -> Result<usize, StorageError> {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        prune_retention_all_conn(&mut guard, cutoff)
    }

    /// Inserts an [`AuditRecord`] and returns its assigned row ID.
    pub fn record_audit(&self, record: &AuditRecord) -> Result<i64, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        audit::insert_audit(&guard, record)
    }

    /// Inserts a batch of [`AuditRecord`] entries in a single transaction and returns their row IDs.
    pub fn record_audits_batch(&self, entries: &[AuditRecord]) -> Result<Vec<i64>, StorageError> {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        audit::insert_audits_batch(&mut guard, entries)
    }

    /// Returns up to `limit` most recent [`AuditRecord`] entries.
    pub fn list_audit_logs(&self, limit: usize) -> Result<Vec<AuditRecord>, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        audit::query_audit_logs(&guard, limit)
    }

    /// Records a batch of directory size snapshots for a Junk Radar session.
    pub fn record_dir_snapshots(
        &self,
        session_id: &str,
        captured_at: DateTime<Utc>,
        snapshots: &[DirSnapshot],
    ) -> Result<(), StorageError> {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        snapshots::insert_dir_snapshots(&mut guard, session_id, captured_at, snapshots)
    }

    /// Computes directory growth between baseline and latest snapshots since `since`.
    pub fn query_dir_growth(
        &self,
        since: DateTime<Utc>,
    ) -> Result<Vec<DirGrowthRecord>, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        snapshots::select_dir_growth(&guard, since)
    }

    /// Inserts a batch of live process write velocity samples.
    pub fn record_process_write_samples(
        &self,
        samples: &[ProcessWriteSample],
    ) -> Result<(), StorageError> {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        snapshots::insert_process_write_samples(&mut guard, samples)
    }

    /// Aggregates top disk-writing process groups since `since`.
    pub fn query_top_writers_since(
        &self,
        since: DateTime<Utc>,
        limit: usize,
    ) -> Result<Vec<ProcessWriteSummary>, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        snapshots::select_top_writers_since(&guard, since, limit)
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
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        media_cache::select_media_hash(&guard, path, mtime_secs, size_bytes)
    }

    /// Inserts or replaces a single [`MediaHashRecord`] keyed by `path`.
    pub fn upsert_media_hash(&self, record: &MediaHashRecord) -> Result<(), StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        media_cache::upsert_media_hash(&guard, record)
    }

    /// Inserts or replaces a batch of [`MediaHashRecord`] entries in a single transaction.
    pub fn upsert_media_hashes_batch(
        &self,
        records: &[MediaHashRecord],
    ) -> Result<(), StorageError> {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        media_cache::upsert_media_hashes_batch(&mut guard, records)
    }

    /// Deletes `media_hashes` entries whose `updated_at` timestamp is older than `cutoff`.
    pub fn prune_media_hashes_older_than(
        &self,
        cutoff: DateTime<Utc>,
    ) -> Result<usize, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        media_cache::delete_media_hashes_older_than(&guard, cutoff)
    }

    /// Inserts a [`SentinelEventRecord`] and returns its assigned row ID.
    pub fn record_sentinel_event(&self, event: &SentinelEventRecord) -> Result<i64, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        sentinel::insert_sentinel_event(&guard, event)
    }

    /// Returns up to `limit` most recent [`SentinelEventRecord`] entries, ordered newest first.
    ///
    /// Returns `Ok(Vec::new())` if the `sentinel_events` table does not exist yet
    /// in a legacy read-only V1 database.
    pub fn list_sentinel_events(
        &self,
        limit: usize,
    ) -> Result<Vec<SentinelEventRecord>, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        sentinel::select_sentinel_events(&guard, limit)
    }

    /// Marks the sentinel event with `id` as acknowledged.
    ///
    /// Returns `Ok(true)` if a matching row was updated, or `Ok(false)` if `id` was not found.
    pub fn acknowledge_sentinel_event(&self, id: i64) -> Result<bool, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        sentinel::mark_sentinel_event_acknowledged(&guard, id)
    }

    /// Inserts or updates a [`RecoverySessionRecord`] in-place without cascading child deletion.
    pub fn upsert_recovery_session(
        &self,
        session: &RecoverySessionRecord,
    ) -> Result<(), StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        recovery::upsert_recovery_session(&guard, session)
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
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        recovery::update_recovery_session_status(
            &guard,
            session_id,
            status,
            last_scanned_offset,
            updated_at_ms,
        )
    }

    /// Fetches a [`RecoverySessionRecord`] by `id`.
    ///
    /// Returns `Ok(None)` if not found or if `recovery_sessions` is absent in a legacy read-only DB.
    pub fn get_recovery_session(
        &self,
        id: &str,
    ) -> Result<Option<RecoverySessionRecord>, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        recovery::select_recovery_session(&guard, id)
    }

    /// Lists up to `limit` most recently updated [`RecoverySessionRecord`] entries.
    ///
    /// Returns `Ok(Vec::new())` if `recovery_sessions` is absent in a legacy read-only DB.
    pub fn list_recovery_sessions(
        &self,
        limit: usize,
    ) -> Result<Vec<RecoverySessionRecord>, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        recovery::select_recovery_sessions(&guard, limit)
    }

    /// Atomically deletes a recovery session and all of its persisted candidates.
    ///
    /// Returns `Ok(true)` if the session existed and was deleted, or `Ok(false)` otherwise.
    pub fn delete_recovery_session(&self, id: &str) -> Result<bool, StorageError> {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        recovery::delete_recovery_session(&mut guard, id)
    }

    /// Inserts a batch of [`RecoveryCandidateRecord`] rows for `session_id` in one transaction,
    /// updates `candidate_count` and `updated_at_ms` on the session, and returns inserted row IDs.
    pub fn insert_recovery_candidates(
        &self,
        session_id: &str,
        candidates: &[RecoveryCandidateRecord],
    ) -> Result<Vec<i64>, StorageError> {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        recovery::insert_recovery_candidates(&mut guard, session_id, candidates)
    }

    /// Lists recovery candidates for `session_id` matching `filter`, ordered by row ID ascending.
    pub fn list_recovery_candidates(
        &self,
        session_id: &str,
        filter: &RecoveryCandidateFilter,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<RecoveryCandidateRecord>, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        recovery::select_recovery_candidates(&guard, session_id, filter, limit, offset)
    }

    /// Fetches specific recovery candidates by `ids` belonging to `session_id`.
    pub fn get_recovery_candidates_by_ids(
        &self,
        session_id: &str,
        ids: &[i64],
    ) -> Result<Vec<RecoveryCandidateRecord>, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        recovery::select_recovery_candidates_by_ids(&guard, session_id, ids)
    }

    /// Inserts or updates a persisted [`DiskSnapshotRecord`] keyed by `id`.
    pub fn insert_disk_snapshot(&self, rec: &DiskSnapshotRecord) -> Result<(), StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        disk_snapshots::insert_disk_snapshot(&guard, rec)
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
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        disk_snapshots::list_disk_snapshots(&guard, root_path, limit)
    }

    /// Loads a full [`DiskSnapshotRecord`] (including `payload_json`) by `id`.
    ///
    /// Returns `Ok(None)` if not found or if `disk_snapshots` is absent in a legacy read-only DB.
    pub fn load_disk_snapshot(&self, id: &str) -> Result<Option<DiskSnapshotRecord>, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        disk_snapshots::load_disk_snapshot(&guard, id)
    }

    /// Deletes a persisted disk snapshot by `id`.
    ///
    /// Returns `Ok(true)` if a matching row was deleted, or `Ok(false)` otherwise.
    pub fn delete_disk_snapshot(&self, id: &str) -> Result<bool, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        disk_snapshots::delete_disk_snapshot(&guard, id)
    }

    /// Deletes `disk_snapshots` rows whose `captured_at_ms` is strictly older than `cutoff_ms`.
    pub fn prune_disk_snapshots_older_than(&self, cutoff_ms: i64) -> Result<usize, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        disk_snapshots::prune_disk_snapshots_older_than(&guard, cutoff_ms)
    }

    /// Inserts a [`SmartSampleRecord`] and returns its assigned row ID.
    pub fn insert_smart_sample(&self, rec: &SmartSampleRecord) -> Result<i64, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        smart_samples::insert_smart_sample(&guard, rec)
    }

    /// Lists up to `limit` most recent [`SmartSampleRecord`] entries for `device_id`.
    ///
    /// Returns `Ok(Vec::new())` if `smart_samples` is absent in a legacy read-only DB.
    pub fn list_smart_samples(
        &self,
        device_id: &str,
        limit: usize,
    ) -> Result<Vec<SmartSampleRecord>, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        smart_samples::list_smart_samples(&guard, device_id, limit)
    }

    /// Returns the most recent [`SmartSampleRecord`] for each distinct `device_id`.
    ///
    /// Returns `Ok(Vec::new())` if `smart_samples` is absent in a legacy read-only DB.
    pub fn latest_smart_samples(&self) -> Result<Vec<SmartSampleRecord>, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        smart_samples::latest_smart_samples(&guard)
    }

    /// Deletes `smart_samples` rows whose `sampled_at_ms` is strictly older than `cutoff_ms`.
    pub fn prune_smart_samples_older_than(&self, cutoff_ms: i64) -> Result<usize, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        smart_samples::prune_smart_samples_older_than(&guard, cutoff_ms)
    }

    /// Inserts a [`PrivacyRollbackRecord`] and returns its assigned row ID.
    pub fn record_privacy_rollback(
        &self,
        rec: &PrivacyRollbackRecord,
    ) -> Result<i64, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        privacy_rollback::insert_privacy_rollback(&guard, rec)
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
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        privacy_rollback::list_privacy_rollbacks(&guard, rule_id, limit)
    }

    /// Marks the privacy rollback entry with `id` as reverted at `reverted_at_ms`.
    ///
    /// Returns `Ok(true)` if a matching row was updated, or `Ok(false)` if `id` was not found.
    pub fn mark_privacy_rollback_reverted(
        &self,
        id: i64,
        reverted_at_ms: i64,
    ) -> Result<bool, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        privacy_rollback::mark_privacy_rollback_reverted(&guard, id, reverted_at_ms)
    }

    /// Inserts or updates an [`InstallTraceRecord`] keyed by `id`.
    pub fn save_install_trace(&self, rec: &InstallTraceRecord) -> Result<(), StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        install_traces::save_install_trace(&guard, rec)
    }

    /// Lists up to `limit` [`InstallTraceRecord`] entries ordered newest first.
    ///
    /// Returns `Ok(Vec::new())` if `install_traces` is absent in a legacy read-only DB.
    pub fn list_install_traces(
        &self,
        limit: usize,
    ) -> Result<Vec<InstallTraceRecord>, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        install_traces::list_install_traces(&guard, limit)
    }

    /// Fetches a single [`InstallTraceRecord`] by `id`.
    ///
    /// Returns `Ok(None)` if not found or if `install_traces` is absent in a legacy read-only DB.
    pub fn get_install_trace(&self, id: &str) -> Result<Option<InstallTraceRecord>, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        install_traces::get_install_trace(&guard, id)
    }

    /// Deletes an install trace by `id`.
    ///
    /// Returns `Ok(true)` if a matching row was deleted, or `Ok(false)` otherwise.
    pub fn delete_install_trace(&self, id: &str) -> Result<bool, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        install_traces::delete_install_trace(&guard, id)
    }

    /// Inserts or updates a [`VaultEntryRecord`] keyed by `id`.
    pub fn insert_vault_entry(&self, rec: &VaultEntryRecord) -> Result<(), StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        vault::insert_vault_entry(&guard, rec)
    }

    /// Lists up to `limit` [`VaultEntryRecord`] entries ordered newest first.
    ///
    /// Returns `Ok(Vec::new())` if `vault_entries` is absent in a legacy read-only DB.
    pub fn list_vault_entries(&self, limit: usize) -> Result<Vec<VaultEntryRecord>, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        vault::list_vault_entries(&guard, limit)
    }

    /// Fetches a single [`VaultEntryRecord`] by `id`.
    ///
    /// Returns `Ok(None)` if not found or if `vault_entries` is absent in a legacy read-only DB.
    pub fn get_vault_entry(&self, id: &str) -> Result<Option<VaultEntryRecord>, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        vault::get_vault_entry(&guard, id)
    }

    /// Deletes a recovery vault entry by `id`.
    ///
    /// Returns `Ok(true)` if a matching row was deleted, or `Ok(false)` otherwise.
    pub fn delete_vault_entry(&self, id: &str) -> Result<bool, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        vault::delete_vault_entry(&guard, id)
    }

    /// Atomically removes all recovery vault entries whose `expires_at <= now` and returns them.
    pub fn prune_expired_vault_entries(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Vec<VaultEntryRecord>, StorageError> {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        vault::prune_expired_vault_entries(&mut guard, now)
    }

    /// Aggregates actual non-dry-run reclaimed space from `audit_logs` within the last `days` days.
    pub fn reclaimed_space_analytics(
        &self,
        days: i64,
    ) -> Result<SpaceReclaimedAnalytics, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        analytics::query_reclaimed_space_analytics(&guard, days)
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
    let flags = FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC;
    conn.create_scalar_function("lower", 1, flags, unicode_lower_fn)?;
    conn.create_scalar_function("unicode_lower", 1, flags, unicode_lower_fn)?;
    Ok(())
}

fn prune_retention_all_conn(
    conn: &mut Connection,
    cutoff: DateTime<Utc>,
) -> Result<usize, StorageError> {
    let (del_dirs, del_writes) = snapshots::delete_telemetry_before(conn, cutoff)?;
    let del_sessions = recovery::delete_finished_sessions_before(conn, cutoff)?;
    let del_media = match media_cache::delete_media_hashes_older_than(conn, cutoff) {
        Ok(n) => n,
        Err(StorageError::Sqlite(err)) if is_missing_table_error(&err) => 0,
        Err(err) => return Err(err),
    };
    let now = Utc::now();
    let disk_snapshot_cutoff_ms = cutoff
        .min(now - Duration::days(DISK_SNAPSHOT_RETENTION_DAYS))
        .timestamp_millis();
    let del_disk_snapshots =
        match disk_snapshots::prune_disk_snapshots_older_than(conn, disk_snapshot_cutoff_ms) {
            Ok(n) => n,
            Err(StorageError::Sqlite(err)) if is_missing_table_error(&err) => 0,
            Err(err) => return Err(err),
        };
    let smart_cutoff_ms = cutoff
        .min(now - Duration::days(SMART_SAMPLE_RETENTION_DAYS))
        .timestamp_millis();
    let del_smart_samples =
        match smart_samples::prune_smart_samples_older_than(conn, smart_cutoff_ms) {
            Ok(n) => n,
            Err(StorageError::Sqlite(err)) if is_missing_table_error(&err) => 0,
            Err(err) => return Err(err),
        };
    Ok(del_dirs + del_writes + del_sessions + del_media + del_disk_snapshots + del_smart_samples)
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
/// With monotonic versioning (`LATEST_SCHEMA_VERSION = 8`), pre-squash releases (`v0.1.0`..`v0.8.0`,
/// `1..=7`), `v0.9.0` (`1`), and mixed `v0.9.0`/`v0.8.0` databases (`PRAGMA user_version = 1` with
/// `schema_migrations` up to `7`) are all `<= 7 < 8` and upgrade cleanly, while any genuinely
/// newer schema (`> LATEST_SCHEMA_VERSION`, i.e., `>= 9`) fails closed without mutating the DB.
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

fn existing_index_names(conn: &Connection) -> Result<HashSet<String>, StorageError> {
    let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'index'")?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    let mut names = HashSet::new();
    for name in rows {
        names.insert(name?.to_ascii_lowercase());
    }
    Ok(names)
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

    Ok(true)
}

fn reconcile_missing_columns(conn: &Connection) -> Result<(), StorageError> {
    for table in BASELINE_TABLES {
        let existing = table_columns(conn, table.name)?;
        if existing.is_empty() {
            // Table does not exist yet; BASELINE_SCHEMA_V8 creates it with all columns.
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
    tx.execute_batch(BASELINE_SCHEMA_V8)?;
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
        let guard = db.conn.lock().expect("lock db");
        assert_eq!(LATEST_SCHEMA_VERSION, 8);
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

        // Reopening runs default 30-day retention pruning automatically.
        let reopened = StorageDb::open(&db_path).unwrap_or_else(|e| panic!("reopen db: {e}"));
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
            let guard = db.conn.lock().expect("lock");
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
        let conn = Connection::open(&db_path).expect("raw inspect v8");
        let uv = read_user_version(&conn).expect("uv");
        let max_mig = read_max_migration_version(&conn)
            .expect("max mig")
            .expect("populated");
        assert_eq!(uv, 8);
        assert_eq!(max_mig, 8);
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
}
