use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Utc};
use rusqlite::{Connection, TransactionBehavior, params, types::ValueRef};
use serde::{Deserialize, Serialize};

use crate::StorageDb;
use crate::error::StorageError;
use crate::is_missing_table_error;

/// Point-in-time directory size measurement for Junk Radar.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirSnapshot {
    /// Directory path.
    pub dir_path: String,
    /// Logical category (e.g. `"Cache"`, `"Logs"`, `"Temp"`, `"AI Agents"`).
    pub category: String,
    /// Total directory size in bytes.
    pub size_bytes: u64,
    /// Number of files counted inside the directory.
    pub file_count: u64,
}

/// Computed cross-session growth for a monitored hot directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirGrowthRecord {
    /// Directory path.
    pub dir_path: String,
    /// Logical category.
    pub category: String,
    /// Baseline size in bytes at the start of the query window.
    pub baseline_bytes: u64,
    /// Most recent recorded size in bytes.
    pub current_bytes: u64,
    /// Signed size delta (`current_bytes - baseline_bytes`).
    pub delta_bytes: i64,
    /// Timestamp of baseline snapshot.
    pub baseline_at: DateTime<Utc>,
    /// Timestamp of latest snapshot.
    pub current_at: DateTime<Utc>,
}

/// Single delta write measurement for a live process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessWriteSample {
    /// UTC capture timestamp.
    pub captured_at: DateTime<Utc>,
    /// Process ID.
    pub pid: u32,
    /// Process name.
    pub process_name: String,
    /// Normalized application group (e.g. `"cargo"`, `"chrome"`, `"docker"`).
    pub app_group: String,
    /// Bytes written during the sample interval.
    pub bytes_written_delta: u64,
    /// Instantaneous write rate in bytes per second.
    pub rate_bytes_per_sec: f64,
}

/// Aggregated write telemetry for a process / app group over a time window.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessWriteSummary {
    /// Normalized application group.
    pub app_group: String,
    /// Process name.
    pub process_name: String,
    /// Total bytes written across all samples in the window.
    pub total_written_bytes: u64,
    /// Peak write velocity observed in bytes per second.
    pub peak_rate_bytes_per_sec: f64,
    /// Number of samples aggregated.
    pub sample_count: u64,
}

pub(crate) fn insert_dir_snapshots(
    conn: &mut Connection,
    session_id: &str,
    captured_at: DateTime<Utc>,
    snapshots: &[DirSnapshot],
) -> Result<(), StorageError> {
    if snapshots.is_empty() {
        return Ok(());
    }
    let ts_ms = captured_at.timestamp_millis();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO dir_snapshots (session_id, captured_at_ms, dir_path, category, size_bytes, file_count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for snap in snapshots {
            let size_i64 = i64::try_from(snap.size_bytes).unwrap_or(i64::MAX);
            let count_i64 = i64::try_from(snap.file_count).unwrap_or(i64::MAX);
            stmt.execute(params![
                session_id,
                ts_ms,
                snap.dir_path,
                snap.category,
                size_i64,
                count_i64,
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

pub(crate) fn select_dir_growth(
    conn: &Connection,
    since: DateTime<Utc>,
) -> Result<Vec<DirGrowthRecord>, StorageError> {
    let since_ms = since.timestamp_millis();

    let mut stmt = match conn.prepare_cached(
        "WITH active_dirs AS (
            SELECT DISTINCT dir_path
            FROM dir_snapshots
            WHERE captured_at_ms >= ?1
        ),
        ids AS (
            SELECT
                d.dir_path,
                (SELECT id
                 FROM dir_snapshots
                 WHERE dir_path = d.dir_path AND captured_at_ms >= ?1
                 ORDER BY captured_at_ms DESC, id DESC
                 LIMIT 1) AS latest_id,
                COALESCE(
                    (SELECT id
                     FROM dir_snapshots
                     WHERE dir_path = d.dir_path AND captured_at_ms <= ?1
                     ORDER BY captured_at_ms DESC, id DESC
                     LIMIT 1),
                    (SELECT id
                     FROM dir_snapshots
                     WHERE dir_path = d.dir_path AND captured_at_ms >= ?1
                     ORDER BY captured_at_ms ASC, id ASC
                     LIMIT 1)
                ) AS baseline_id
            FROM active_dirs d
        )
        SELECT l.dir_path,
               l.category,
               b.size_bytes AS baseline_bytes,
               l.size_bytes AS current_bytes,
               b.captured_at_ms AS baseline_at_ms,
               l.captured_at_ms AS current_at_ms
        FROM ids
        JOIN dir_snapshots l ON l.id = ids.latest_id
        JOIN dir_snapshots b ON b.id = ids.baseline_id",
    ) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };

    let rows = stmt.query_map(params![since_ms], |row| {
        let dir_path: String = row.get(0)?;
        let category: String = row.get(1)?;
        let baseline_i64: i64 = row.get(2)?;
        let current_i64: i64 = row.get(3)?;
        let baseline_at_ms: i64 = row.get(4)?;
        let current_at_ms: i64 = row.get(5)?;

        let baseline_bytes = u64::try_from(baseline_i64).unwrap_or(0);
        let current_bytes = u64::try_from(current_i64).unwrap_or(0);
        let delta_i128 = i128::from(current_bytes) - i128::from(baseline_bytes);
        let delta_bytes =
            i64::try_from(delta_i128).unwrap_or(if delta_i128 < 0 { i64::MIN } else { i64::MAX });

        Ok(DirGrowthRecord {
            dir_path,
            category,
            baseline_bytes,
            current_bytes,
            delta_bytes,
            baseline_at: DateTime::from_timestamp_millis(baseline_at_ms)
                .unwrap_or(DateTime::UNIX_EPOCH),
            current_at: DateTime::from_timestamp_millis(current_at_ms)
                .unwrap_or(DateTime::UNIX_EPOCH),
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }

    out.sort_by(|a, b| {
        b.delta_bytes
            .cmp(&a.delta_bytes)
            .then_with(|| b.current_bytes.cmp(&a.current_bytes))
            .then_with(|| a.dir_path.cmp(&b.dir_path))
    });
    Ok(out)
}

pub(crate) fn delete_telemetry_before(
    conn: &Connection,
    cutoff: DateTime<Utc>,
) -> Result<(usize, usize), StorageError> {
    let cutoff_ms = cutoff.timestamp_millis();
    let del_dirs = match conn.execute(
        "DELETE FROM dir_snapshots WHERE captured_at_ms < ?1",
        params![cutoff_ms],
    ) {
        Ok(n) => n,
        Err(err) if is_missing_table_error(&err) => 0,
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let del_writes = match conn.execute(
        "DELETE FROM process_write_samples WHERE captured_at_ms < ?1",
        params![cutoff_ms],
    ) {
        Ok(n) => n,
        Err(err) if is_missing_table_error(&err) => 0,
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    Ok((del_dirs, del_writes))
}

pub(crate) fn insert_process_write_samples(
    conn: &mut Connection,
    samples: &[ProcessWriteSample],
) -> Result<(), StorageError> {
    insert_process_write_samples_batch(conn, samples).map(|_| ())
}

pub(crate) fn insert_process_write_samples_batch(
    conn: &mut Connection,
    samples: &[ProcessWriteSample],
) -> Result<usize, StorageError> {
    if samples.is_empty() {
        return Ok(0);
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO process_write_samples (
                captured_at_ms, pid, process_name, app_group, bytes_written_delta, rate_bytes_per_sec
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for s in samples {
            let ts_ms = s.captured_at.timestamp_millis();
            let pid_i64 = i64::from(s.pid);
            let delta_i64 = i64::try_from(s.bytes_written_delta).unwrap_or(i64::MAX);
            stmt.execute(params![
                ts_ms,
                pid_i64,
                s.process_name,
                s.app_group,
                delta_i64,
                s.rate_bytes_per_sec,
            ])?;
        }
    }
    tx.commit()?;
    Ok(samples.len())
}

pub(crate) fn select_top_writers_since(
    conn: &Connection,
    since: DateTime<Utc>,
    limit: usize,
) -> Result<Vec<ProcessWriteSummary>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let since_ms = since.timestamp_millis();
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);

    let mut stmt = match conn.prepare_cached(
        "SELECT app_group, process_name,
                TOTAL(bytes_written_delta) AS total_written,
                COALESCE(MAX(rate_bytes_per_sec), 0.0) AS peak_rate,
                COUNT(*) AS sample_count
         FROM process_write_samples
         WHERE captured_at_ms >= ?1
         GROUP BY app_group, process_name
         ORDER BY total_written DESC, peak_rate DESC
         LIMIT ?2",
    ) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };

    let rows = stmt.query_map(params![since_ms, limit_i64], |row| {
        let app_group: String = row.get(0)?;
        let process_name: String = row.get(1)?;
        let total_written_bytes = value_ref_to_u64(row.get_ref(2)?, 2, "total_written")?;
        let peak_rate_bytes_per_sec: f64 = row.get(3)?;
        let count_i64: i64 = row.get(4)?;

        Ok(ProcessWriteSummary {
            app_group,
            process_name,
            total_written_bytes,
            peak_rate_bytes_per_sec,
            sample_count: u64::try_from(count_i64).unwrap_or(0),
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn value_ref_to_u64(
    val: ValueRef<'_>,
    col_idx: usize,
    col_name: &str,
) -> rusqlite::Result<u64> {
    match val {
        ValueRef::Integer(v) => Ok(v.max(0) as u64),
        ValueRef::Real(v) => Ok(v.max(0.0).min(u64::MAX as f64) as u64),
        ValueRef::Null => Ok(0),
        other => Err(rusqlite::Error::InvalidColumnType(
            col_idx,
            col_name.to_string(),
            other.data_type(),
        )),
    }
}

/// Configuration for [`ProcessWriteBatcher`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessWriteBatchConfig {
    /// Maximum debounce delay before flushing buffered samples to SQLite.
    pub flush_interval: StdDuration,
    /// Sample count threshold that triggers an immediate background flush.
    pub max_batch_size: usize,
    /// Upper bound on in-memory queued samples; oldest samples are evicted if exceeded.
    pub max_queued_samples: usize,
}

impl Default for ProcessWriteBatchConfig {
    fn default() -> Self {
        Self {
            flush_interval: StdDuration::from_secs(5),
            max_batch_size: 256,
            max_queued_samples: 8_192,
        }
    }
}

/// Diagnostic counters for [`ProcessWriteBatcher`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessWriteBatchStats {
    /// Total samples accepted into the memory queue.
    pub enqueued_samples: u64,
    /// Total samples successfully committed to SQLite.
    pub flushed_samples: u64,
    /// Total samples evicted due to `max_queued_samples` backpressure.
    pub dropped_samples: u64,
    /// Total SQLite batch transactions committed.
    pub flush_batches: u64,
    /// Total failed background flush attempts.
    pub flush_errors: u64,
    /// Number of samples currently waiting in memory.
    pub pending_samples: usize,
}

#[derive(Debug, Clone)]
enum FlushErrorSnapshot {
    Io {
        kind: std::io::ErrorKind,
        message: String,
    },
    Sqlite {
        ffi: rusqlite::ffi::Error,
        message: String,
    },
    Lock(String),
    DataCorruption(String),
}

impl FlushErrorSnapshot {
    fn from_storage_error(err: &StorageError) -> Self {
        match err {
            StorageError::Io(io_err) => Self::Io {
                kind: io_err.kind(),
                message: io_err.to_string(),
            },
            StorageError::Sqlite(sql_err) => {
                let ffi = match sql_err {
                    rusqlite::Error::SqliteFailure(ffi_err, _) => *ffi_err,
                    _ => rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
                };
                Self::Sqlite {
                    ffi,
                    message: sql_err.to_string(),
                }
            }
            StorageError::Lock(msg) => Self::Lock(msg.clone()),
            StorageError::DataCorruption(msg) => Self::DataCorruption(msg.clone()),
        }
    }

    fn to_storage_error(&self) -> StorageError {
        match self {
            Self::Io { kind, message } => {
                StorageError::Io(std::io::Error::new(*kind, message.clone()))
            }
            Self::Sqlite { ffi, message } => {
                StorageError::Sqlite(rusqlite::Error::SqliteFailure(*ffi, Some(message.clone())))
            }
            Self::Lock(msg) => StorageError::Lock(msg.clone()),
            Self::DataCorruption(msg) => StorageError::DataCorruption(msg.clone()),
        }
    }
}

#[derive(Debug)]
struct BatchState {
    queue: VecDeque<ProcessWriteSample>,
    flush_seq: u64,
    completed_seq: u64,
    last_flush_count: usize,
    last_flush_error: Option<FlushErrorSnapshot>,
    stopped: bool,
    worker_exited: bool,
    stats: ProcessWriteBatchStats,
}

#[derive(Debug)]
struct BatchShared {
    state: Mutex<BatchState>,
    wake_cv: Condvar,
    done_cv: Condvar,
}

/// Async-friendly debounced background writer that batches [`ProcessWriteSample`] writes off hot ticks.
///
/// [`Self::enqueue`] only touches a short in-memory mutex and never performs SQLite I/O on the
/// caller thread, making it safe to invoke directly from async tasks or 1-second monitor loops.
#[derive(Debug)]
pub struct ProcessWriteBatcher {
    shared: Arc<BatchShared>,
    max_batch_size: usize,
    max_queued_samples: usize,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl ProcessWriteBatcher {
    /// Spawns a background flusher thread writing debounced batches into `db`.
    pub fn new(db: Arc<StorageDb>, config: ProcessWriteBatchConfig) -> Result<Self, StorageError> {
        if db.is_read_only() {
            return Err(StorageDb::read_only_write_err());
        }
        let flush_interval = if config.flush_interval.is_zero() {
            StdDuration::from_millis(50)
        } else {
            config.flush_interval
        };
        let max_batch_size = config.max_batch_size.max(1);
        let max_queued_samples = config.max_queued_samples.max(max_batch_size);

        let shared = Arc::new(BatchShared {
            state: Mutex::new(BatchState {
                queue: VecDeque::new(),
                flush_seq: 0,
                completed_seq: 0,
                last_flush_count: 0,
                last_flush_error: None,
                stopped: false,
                worker_exited: false,
                stats: ProcessWriteBatchStats::default(),
            }),
            wake_cv: Condvar::new(),
            done_cv: Condvar::new(),
        });

        let worker_shared = Arc::clone(&shared);
        let handle = std::thread::Builder::new()
            .name("broomie-telemetry-batcher".to_string())
            .spawn(move || {
                batcher_worker_loop(&db, &worker_shared, flush_interval, max_batch_size);
            })?;

        Ok(Self {
            shared,
            max_batch_size,
            max_queued_samples,
            handle: Mutex::new(Some(handle)),
        })
    }

    /// Enqueues `samples` in memory without performing blocking SQLite I/O.
    ///
    /// Returns the number of samples accepted into the queue.
    pub fn enqueue(&self, samples: &[ProcessWriteSample]) -> Result<usize, StorageError> {
        if samples.is_empty() {
            return Ok(0);
        }
        let mut guard = self
            .shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.stopped {
            return Err(StorageError::Lock(
                "process write batcher has already shut down".to_string(),
            ));
        }

        let to_push = if samples.len() > self.max_queued_samples {
            let skipped = samples.len() - self.max_queued_samples;
            let cleared = guard.queue.len();
            guard.queue.clear();
            guard.stats.dropped_samples = guard
                .stats
                .dropped_samples
                .saturating_add((skipped + cleared) as u64);
            &samples[skipped..]
        } else {
            let overflow = guard
                .queue
                .len()
                .saturating_add(samples.len())
                .saturating_sub(self.max_queued_samples);
            for _ in 0..overflow {
                if guard.queue.pop_front().is_some() {
                    guard.stats.dropped_samples = guard.stats.dropped_samples.saturating_add(1);
                }
            }
            samples
        };

        guard.queue.extend(to_push.iter().cloned());
        guard.stats.enqueued_samples = guard
            .stats
            .enqueued_samples
            .saturating_add(to_push.len() as u64);
        guard.stats.pending_samples = guard.queue.len();

        if guard.queue.len() >= self.max_batch_size {
            self.shared.wake_cv.notify_one();
        }
        Ok(to_push.len())
    }

    /// Forces an immediate flush of all queued samples to SQLite and waits for completion.
    pub fn flush(&self) -> Result<usize, StorageError> {
        let mut guard = self
            .shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.stopped {
            return Err(StorageError::Lock(
                "process write batcher has already shut down".to_string(),
            ));
        }
        guard.flush_seq = guard.flush_seq.saturating_add(1);
        let target = guard.flush_seq;
        self.shared.wake_cv.notify_all();

        while !guard.worker_exited && guard.completed_seq < target {
            guard = self
                .shared
                .done_cv
                .wait(guard)
                .unwrap_or_else(PoisonError::into_inner);
        }

        if let Some(ref err) = guard.last_flush_error {
            return Err(err.to_storage_error());
        }
        Ok(guard.last_flush_count)
    }

    /// Returns a snapshot of batcher queue and commit counters.
    pub fn stats(&self) -> ProcessWriteBatchStats {
        let mut guard = self
            .shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.stats.pending_samples = guard.queue.len();
        guard.stats
    }

    /// Flushes all remaining buffered samples, stops the background worker, and joins its thread.
    pub fn shutdown(&self) -> Result<usize, StorageError> {
        let before_flushed = {
            let mut guard = self
                .shared
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let prev = guard.stats.flushed_samples;
            if !guard.stopped {
                guard.flush_seq = guard.flush_seq.saturating_add(1);
                guard.stopped = true;
                self.shared.wake_cv.notify_all();
            }
            prev
        };

        let join = self
            .handle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(thread) = join
            && thread.join().is_err()
        {
            return Err(StorageError::Lock(
                "process write batcher worker thread panicked".to_string(),
            ));
        }

        let guard = self
            .shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(ref err) = guard.last_flush_error {
            return Err(err.to_storage_error());
        }
        let delta = guard.stats.flushed_samples.saturating_sub(before_flushed);
        Ok(usize::try_from(delta).unwrap_or(usize::MAX))
    }
}

impl Drop for ProcessWriteBatcher {
    fn drop(&mut self) {
        {
            let mut guard = self
                .shared
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !guard.stopped {
                guard.flush_seq = guard.flush_seq.saturating_add(1);
                guard.stopped = true;
                self.shared.wake_cv.notify_all();
            }
        }
        if let Some(thread) = self
            .handle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            thread.join().ok();
        }
    }
}

fn batcher_worker_loop(
    db: &StorageDb,
    shared: &BatchShared,
    flush_interval: StdDuration,
    max_batch_size: usize,
) {
    loop {
        let (batch, target_seq, exit_after) = {
            let mut guard = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            while !guard.stopped
                && guard.queue.len() < max_batch_size
                && guard.flush_seq == guard.completed_seq
            {
                let (next_guard, wait_res) = shared
                    .wake_cv
                    .wait_timeout(guard, flush_interval)
                    .unwrap_or_else(PoisonError::into_inner);
                guard = next_guard;
                if wait_res.timed_out() && !guard.queue.is_empty() {
                    break;
                }
            }

            let target_seq = guard.flush_seq;
            let drain_len = guard.queue.len();
            let batch: Vec<ProcessWriteSample> = guard.queue.drain(..drain_len).collect();
            guard.stats.pending_samples = guard.queue.len();
            let exit_after = guard.stopped && guard.queue.is_empty();
            (batch, target_seq, exit_after)
        };

        let result = if batch.is_empty() {
            Ok(0)
        } else {
            db.record_process_write_samples_batch(&batch)
        };

        {
            let mut guard = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            match result {
                Ok(written) => {
                    if written > 0 {
                        guard.stats.flushed_samples =
                            guard.stats.flushed_samples.saturating_add(written as u64);
                        guard.stats.flush_batches = guard.stats.flush_batches.saturating_add(1);
                    }
                    guard.last_flush_count = written;
                    guard.last_flush_error = None;
                }
                Err(err) => {
                    guard.stats.flush_errors = guard.stats.flush_errors.saturating_add(1);
                    guard.last_flush_count = 0;
                    guard.last_flush_error = Some(FlushErrorSnapshot::from_storage_error(&err));
                    tracing::warn!(%err, batch_len = batch.len(), "failed to flush process write batch");
                }
            }
            guard.completed_seq = target_seq;
            guard.stats.pending_samples = guard.queue.len();
            let should_break = exit_after && guard.queue.is_empty();
            if should_break {
                guard.worker_exited = true;
            }
            shared.done_cv.notify_all();
            if should_break {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use rusqlite::types::Type;

    #[test]
    fn value_ref_to_u64_handles_integer_real_and_null() {
        assert_eq!(
            value_ref_to_u64(ValueRef::Integer(-42), 2, "total_written").ok(),
            Some(0)
        );
        assert_eq!(
            value_ref_to_u64(ValueRef::Integer(12345), 2, "total_written").ok(),
            Some(12345)
        );
        assert_eq!(
            value_ref_to_u64(ValueRef::Real(9.5e18), 2, "total_written").ok(),
            Some(9.5e18_f64 as u64)
        );
        assert_eq!(
            value_ref_to_u64(ValueRef::Real(-10.0), 2, "total_written").ok(),
            Some(0)
        );
        assert_eq!(
            value_ref_to_u64(ValueRef::Real(f64::NAN), 2, "total_written").ok(),
            Some(0)
        );
        assert_eq!(
            value_ref_to_u64(ValueRef::Real(f64::INFINITY), 2, "total_written").ok(),
            Some(u64::MAX)
        );
        assert_eq!(
            value_ref_to_u64(ValueRef::Null, 2, "total_written").ok(),
            Some(0)
        );
        assert!(matches!(
            value_ref_to_u64(ValueRef::Text(b"bad"), 2, "total_written"),
            Err(rusqlite::Error::InvalidColumnType(2, _, Type::Text))
        ));
    }

    #[test]
    fn select_top_writers_handles_sum_promoted_to_real() {
        let mut conn = Connection::open_in_memory().unwrap_or_else(|e| panic!("open db: {e}"));
        conn.execute_batch(
            "CREATE TABLE process_write_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                captured_at_ms INTEGER NOT NULL,
                pid INTEGER NOT NULL,
                process_name TEXT NOT NULL,
                app_group TEXT NOT NULL,
                bytes_written_delta INTEGER NOT NULL,
                rate_bytes_per_sec REAL NOT NULL
            );",
        )
        .unwrap_or_else(|e| panic!("create schema: {e}"));

        let now = Utc::now();
        // Two samples each > i64::MAX / 2 so SUM(bytes_written_delta) exceeds i64::MAX
        // and SQLite promotes the SUM result to REAL.
        let half_plus = (i64::MAX as u64) / 2 + 1000;
        let samples = vec![
            ProcessWriteSample {
                captured_at: now - Duration::minutes(5),
                pid: 100,
                process_name: "writer".to_string(),
                app_group: "heavy".to_string(),
                bytes_written_delta: half_plus,
                rate_bytes_per_sec: 1000.0,
            },
            ProcessWriteSample {
                captured_at: now - Duration::minutes(1),
                pid: 100,
                process_name: "writer".to_string(),
                app_group: "heavy".to_string(),
                bytes_written_delta: half_plus,
                rate_bytes_per_sec: 2000.0,
            },
        ];
        insert_process_write_samples(&mut conn, &samples)
            .unwrap_or_else(|e| panic!("insert samples: {e}"));

        let top = select_top_writers_since(&conn, now - Duration::hours(1), 5)
            .unwrap_or_else(|e| panic!("select top writers: {e}"));
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].app_group, "heavy");
        assert_eq!(top[0].sample_count, 2);
        assert!(top[0].total_written_bytes > i64::MAX as u64);
    }

    #[test]
    fn flush_error_snapshot_preserves_storage_error_classification() {
        let busy = StorageError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
            Some("database is locked".to_string()),
        ));
        let snap = FlushErrorSnapshot::from_storage_error(&busy);
        match snap.to_storage_error() {
            StorageError::Sqlite(err) => {
                assert_eq!(
                    err.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::DatabaseBusy)
                );
            }
            other => panic!("expected Sqlite error, got {other:?}"),
        }

        let io_err = StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            "disk full",
        ));
        let io_snap = FlushErrorSnapshot::from_storage_error(&io_err);
        match io_snap.to_storage_error() {
            StorageError::Io(err) => assert_eq!(err.kind(), std::io::ErrorKind::StorageFull),
            other => panic!("expected Io error, got {other:?}"),
        }
    }
}
