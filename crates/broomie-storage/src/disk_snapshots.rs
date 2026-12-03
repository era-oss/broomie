use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::is_missing_table_error;

const UPSERT_DISK_SNAPSHOT_SQL: &str = "INSERT INTO disk_snapshots (
        id, root_path, label, captured_at_ms, total_bytes, file_count, dir_count, payload_json
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
    ON CONFLICT(id) DO UPDATE SET
        root_path      = excluded.root_path,
        label          = excluded.label,
        captured_at_ms = excluded.captured_at_ms,
        total_bytes    = excluded.total_bytes,
        file_count     = excluded.file_count,
        dir_count      = excluded.dir_count,
        payload_json   = excluded.payload_json";

/// Full persisted disk tree snapshot including compact JSON tree payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskSnapshotRecord {
    /// Unique snapshot identifier (primary key).
    pub id: String,
    /// Root filesystem path that was scanned.
    pub root_path: String,
    /// Optional user-assigned label for the snapshot.
    pub label: Option<String>,
    /// Capture timestamp in Unix epoch milliseconds.
    pub captured_at_ms: i64,
    /// Total allocated bytes captured in the snapshot.
    pub total_bytes: u64,
    /// Total regular/non-directory file count in the snapshot.
    pub file_count: u64,
    /// Total directory count in the snapshot.
    pub dir_count: u64,
    /// Compact JSON serialization of the `DiskTreeNode` tree.
    pub payload_json: String,
}

/// Lightweight metadata summary for a persisted disk tree snapshot (omits `payload_json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskSnapshotSummary {
    /// Unique snapshot identifier (primary key).
    pub id: String,
    /// Root filesystem path that was scanned.
    pub root_path: String,
    /// Optional user-assigned label for the snapshot.
    pub label: Option<String>,
    /// Capture timestamp in Unix epoch milliseconds.
    pub captured_at_ms: i64,
    /// Total allocated bytes captured in the snapshot.
    pub total_bytes: u64,
    /// Total regular/non-directory file count in the snapshot.
    pub file_count: u64,
    /// Total directory count in the snapshot.
    pub dir_count: u64,
}

pub(crate) fn insert_disk_snapshot(
    conn: &Connection,
    rec: &DiskSnapshotRecord,
) -> Result<(), StorageError> {
    let total_bytes_i64 = i64::try_from(rec.total_bytes).unwrap_or(i64::MAX);
    let file_count_i64 = i64::try_from(rec.file_count).unwrap_or(i64::MAX);
    let dir_count_i64 = i64::try_from(rec.dir_count).unwrap_or(i64::MAX);

    let mut stmt = conn.prepare_cached(UPSERT_DISK_SNAPSHOT_SQL)?;
    stmt.execute(params![
        rec.id,
        rec.root_path,
        rec.label,
        rec.captured_at_ms,
        total_bytes_i64,
        file_count_i64,
        dir_count_i64,
        rec.payload_json,
    ])?;
    Ok(())
}

pub(crate) fn list_disk_snapshots(
    conn: &Connection,
    root_path: Option<&str>,
    limit: usize,
) -> Result<Vec<DiskSnapshotSummary>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);

    let mut out = Vec::new();
    match root_path {
        Some(root) => {
            let mut stmt = match conn.prepare_cached(
                "SELECT id, root_path, label, captured_at_ms, total_bytes, file_count, dir_count
                 FROM disk_snapshots
                 WHERE root_path = ?1
                 ORDER BY captured_at_ms DESC, id DESC
                 LIMIT ?2",
            ) {
                Ok(stmt) => stmt,
                Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
                Err(err) => return Err(StorageError::Sqlite(err)),
            };
            let rows = stmt.query_map(params![root, limit_i64], map_summary_row)?;
            for row in rows {
                out.push(row?);
            }
        }
        None => {
            let mut stmt = match conn.prepare_cached(
                "SELECT id, root_path, label, captured_at_ms, total_bytes, file_count, dir_count
                 FROM disk_snapshots
                 ORDER BY captured_at_ms DESC, id DESC
                 LIMIT ?1",
            ) {
                Ok(stmt) => stmt,
                Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
                Err(err) => return Err(StorageError::Sqlite(err)),
            };
            let rows = stmt.query_map(params![limit_i64], map_summary_row)?;
            for row in rows {
                out.push(row?);
            }
        }
    }
    Ok(out)
}

pub(crate) fn load_disk_snapshot(
    conn: &Connection,
    id: &str,
) -> Result<Option<DiskSnapshotRecord>, StorageError> {
    let mut stmt = match conn.prepare_cached(
        "SELECT id, root_path, label, captured_at_ms, total_bytes, file_count, dir_count, payload_json
         FROM disk_snapshots
         WHERE id = ?1",
    ) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(None),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };

    let record = stmt
        .query_row(params![id], |row| {
            let total_bytes_i64: i64 = row.get(4)?;
            let file_count_i64: i64 = row.get(5)?;
            let dir_count_i64: i64 = row.get(6)?;
            Ok(DiskSnapshotRecord {
                id: row.get(0)?,
                root_path: row.get(1)?,
                label: row.get(2)?,
                captured_at_ms: row.get(3)?,
                total_bytes: u64::try_from(total_bytes_i64).unwrap_or(0),
                file_count: u64::try_from(file_count_i64).unwrap_or(0),
                dir_count: u64::try_from(dir_count_i64).unwrap_or(0),
                payload_json: row.get(7)?,
            })
        })
        .optional()?;

    Ok(record)
}

pub(crate) fn delete_disk_snapshot(conn: &Connection, id: &str) -> Result<bool, StorageError> {
    let mut stmt = conn.prepare_cached("DELETE FROM disk_snapshots WHERE id = ?1")?;
    let deleted = stmt.execute(params![id])?;
    Ok(deleted > 0)
}

pub(crate) fn prune_disk_snapshots_older_than(
    conn: &Connection,
    cutoff_ms: i64,
) -> Result<usize, StorageError> {
    let mut stmt = conn.prepare_cached("DELETE FROM disk_snapshots WHERE captured_at_ms < ?1")?;
    let deleted = stmt.execute(params![cutoff_ms])?;
    Ok(deleted)
}

fn map_summary_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DiskSnapshotSummary> {
    let total_bytes_i64: i64 = row.get(4)?;
    let file_count_i64: i64 = row.get(5)?;
    let dir_count_i64: i64 = row.get(6)?;
    Ok(DiskSnapshotSummary {
        id: row.get(0)?,
        root_path: row.get(1)?,
        label: row.get(2)?,
        captured_at_ms: row.get(3)?,
        total_bytes: u64::try_from(total_bytes_i64).unwrap_or(0),
        file_count: u64::try_from(file_count_i64).unwrap_or(0),
        dir_count: u64::try_from(dir_count_i64).unwrap_or(0),
    })
}
