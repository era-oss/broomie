use chrono::{DateTime, Utc};
use rusqlite::{Connection, TransactionBehavior, params, types::ValueRef};
use serde::{Deserialize, Serialize};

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

    let mut stmt = conn.prepare_cached(
        "WITH latest AS (
            SELECT dir_path, category, size_bytes, captured_at_ms,
                   ROW_NUMBER() OVER (PARTITION BY dir_path ORDER BY captured_at_ms DESC, id DESC) AS rn
            FROM dir_snapshots
            WHERE captured_at_ms >= ?1
        ),
        baseline_before AS (
            SELECT dir_path, size_bytes, captured_at_ms,
                   ROW_NUMBER() OVER (PARTITION BY dir_path ORDER BY captured_at_ms DESC, id DESC) AS rn
            FROM dir_snapshots
            WHERE captured_at_ms <= ?1
        ),
        baseline_after AS (
            SELECT dir_path, size_bytes, captured_at_ms,
                   ROW_NUMBER() OVER (PARTITION BY dir_path ORDER BY captured_at_ms ASC, id ASC) AS rn
            FROM dir_snapshots
            WHERE captured_at_ms >= ?1
        )
        SELECT l.dir_path,
               l.category,
               COALESCE(before.size_bytes, after.size_bytes) AS baseline_bytes,
               l.size_bytes AS current_bytes,
               COALESCE(before.captured_at_ms, after.captured_at_ms) AS baseline_at_ms,
               l.captured_at_ms AS current_at_ms
        FROM latest l
        LEFT JOIN baseline_before before ON before.dir_path = l.dir_path AND before.rn = 1
        LEFT JOIN baseline_after after ON after.dir_path = l.dir_path AND after.rn = 1
        WHERE l.rn = 1",
    )?;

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
    if samples.is_empty() {
        return Ok(());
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
    Ok(())
}

pub(crate) fn select_top_writers_since(
    conn: &Connection,
    since: DateTime<Utc>,
    limit: usize,
) -> Result<Vec<ProcessWriteSummary>, StorageError> {
    let since_ms = since.timestamp_millis();
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);

    let mut stmt = conn.prepare_cached(
        "SELECT app_group, process_name,
                TOTAL(bytes_written_delta) AS total_written,
                COALESCE(MAX(rate_bytes_per_sec), 0.0) AS peak_rate,
                COUNT(*) AS sample_count
         FROM process_write_samples
         WHERE captured_at_ms >= ?1
         GROUP BY app_group, process_name
         ORDER BY total_written DESC, peak_rate DESC
         LIMIT ?2",
    )?;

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
}
