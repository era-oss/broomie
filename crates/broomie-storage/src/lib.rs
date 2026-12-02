//! Bundled SQLite persistence layer (`rusqlite`) for `broomie`.
//!
//! Stores clean audit logs ([`AuditRecord`]), directory size snapshots ([`DirSnapshot`]),
//! process disk-write telemetry ([`ProcessWriteSample`]), media hash cache entries
//! ([`MediaHashRecord`]), and sentinel events ([`SentinelEventRecord`]) in `telemetry.db`.

pub mod audit;
pub mod error;
pub mod media_cache;
pub mod sentinel;
pub mod snapshots;

use std::path::Path;
use std::sync::Mutex;

use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, ErrorCode, OpenFlags, TransactionBehavior};

pub use audit::AuditRecord;
pub use error::StorageError;
pub use media_cache::MediaHashRecord;
pub use sentinel::SentinelEventRecord;
pub use snapshots::{DirGrowthRecord, DirSnapshot, ProcessWriteSample, ProcessWriteSummary};

const SCHEMA_V1: &str = r#"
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
"#;

const SCHEMA_V2: &str = r#"
CREATE TABLE IF NOT EXISTS media_hashes (
    path        TEXT PRIMARY KEY,
    mtime_secs  INTEGER NOT NULL,
    size_bytes  INTEGER NOT NULL,
    kind        TEXT NOT NULL,
    dhash       INTEGER,
    audio_key   TEXT,
    width       INTEGER,
    height      INTEGER,
    bitrate     INTEGER,
    duration_ms INTEGER,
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

const DEFAULT_TELEMETRY_RETENTION_DAYS: i64 = 30;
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
        retry_on_busy(|| {
            let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
            if !mode.eq_ignore_ascii_case("wal") {
                conn.pragma_update(None, "journal_mode", "WAL")?;
            }
            conn.pragma_update(None, "synchronous", "NORMAL")?;
            apply_migrations(&mut conn)
        })?;
        let cutoff = Utc::now() - Duration::days(DEFAULT_TELEMETRY_RETENTION_DAYS);
        let _ = retry_on_busy(|| snapshots::delete_telemetry_before(&conn, cutoff))?;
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
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "query_only", "ON")?;
        tracing::debug!(path = %path.display(), "opened broomie storage database read-only");
        Ok(Some(Self {
            conn: Mutex::new(conn),
        }))
    }

    /// Opens an isolated in-memory SQLite database with all schema migrations applied.
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let mut conn = Connection::open_in_memory()?;
        apply_migrations(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Deletes telemetry rows (`dir_snapshots` and `process_write_samples`) older than `cutoff`.
    /// Returns `(deleted_dir_snapshots, deleted_process_write_samples)`.
    pub fn prune_telemetry_before(
        &self,
        cutoff: DateTime<Utc>,
    ) -> Result<(usize, usize), StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        snapshots::delete_telemetry_before(&guard, cutoff)
    }

    /// Inserts an [`AuditRecord`] and returns its assigned row ID.
    pub fn record_audit(&self, record: &AuditRecord) -> Result<i64, StorageError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        audit::insert_audit(&guard, record)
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
}

pub(crate) fn is_missing_table_error(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(_, Some(msg)) if msg.contains("no such table")
    )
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
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(SCHEMA_V1)?;
    let current_version: i64 = tx.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |row| row.get(0),
    )?;
    if current_version < 1 {
        tx.execute("INSERT INTO schema_migrations (version) VALUES (1)", [])?;
    }
    if current_version < 2 {
        tx.execute_batch(SCHEMA_V2)?;
        tx.execute("INSERT INTO schema_migrations (version) VALUES (2)", [])?;
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use chrono::Duration;
    use tempfile::TempDir;

    use super::*;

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
    fn schema_v1_to_v2_migration_is_idempotent() {
        let tmp = TempDir::new().expect("tempdir");
        let db_path = tmp.path().join("legacy_v1.db");

        // Create a V1-only database first.
        {
            let conn = Connection::open(&db_path).expect("open raw v1");
            conn.execute_batch(SCHEMA_V1).expect("apply v1");
            conn.execute("INSERT INTO schema_migrations (version) VALUES (1)", [])
                .expect("record v1");
            conn.execute(
                "INSERT INTO audit_logs (
                    session_id, timestamp_ms, cleaner_id, path, size_bytes,
                    deletion_mode, risk_level, outcome, error_msg
                ) VALUES ('s1', 1000, 'c1', '/tmp/a', 42, 'DryRun', 'Safe', 'DryRun', NULL)",
                [],
            )
            .expect("insert v1 row");
        }

        // Opening via StorageDb upgrades V1 -> V2 while preserving V1 data.
        let db1 = StorageDb::open(&db_path).expect("upgrade v1 to v2");
        assert_eq!(db1.list_audit_logs(10).expect("v1 data intact").len(), 1);
        drop(db1);

        // Reopening is idempotent and leaves schema version at 2.
        let db2 = StorageDb::open(&db_path).expect("reopen v2");
        {
            let guard = db2.conn.lock().expect("lock");
            let max_ver: i64 = guard
                .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
                    r.get(0)
                })
                .expect("query max version");
            assert_eq!(max_ver, 2);
            let count_v2: i64 = guard
                .query_row(
                    "SELECT COUNT(*) FROM schema_migrations WHERE version = 2",
                    [],
                    |r| r.get(0),
                )
                .expect("count v2 migration rows");
            assert_eq!(count_v2, 1);
        }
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
            conn.execute_batch(SCHEMA_V1).expect("apply v1");
            conn.execute("INSERT INTO schema_migrations (version) VALUES (1)", [])
                .expect("insert v1 version");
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
}
