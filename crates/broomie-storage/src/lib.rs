//! Bundled SQLite persistence layer (`rusqlite`) for `broomie`.
//!
//! Stores clean audit logs ([`AuditRecord`]), directory size snapshots ([`DirSnapshot`]),
//! and process disk-write telemetry ([`ProcessWriteSample`]) in `telemetry.db`.

pub mod audit;
pub mod error;
pub mod snapshots;

use std::path::Path;
use std::sync::Mutex;

use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, ErrorCode, OpenFlags, TransactionBehavior};

pub use audit::AuditRecord;
pub use error::StorageError;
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
}
