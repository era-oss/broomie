use chrono::{DateTime, Utc};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::is_missing_table_error;

/// Persisted background sentinel detection event for remnant/uninstall monitoring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentinelEventRecord {
    /// Database row ID (`None` before insertion).
    pub id: Option<i64>,
    /// UTC timestamp when the sentinel captured the event.
    pub captured_at: DateTime<Utc>,
    /// Normalized application name associated with the trigger.
    pub app_name: String,
    /// Filesystem path that triggered the sentinel event.
    pub trigger_path: String,
    /// Event classification string.
    pub event_kind: String,
    /// Number of remnant files or directories discovered.
    pub remnant_count: u64,
    /// Total size in bytes of discovered remnants.
    pub remnant_bytes: u64,
    /// Structured JSON payload describing event details.
    pub detail_json: String,
    /// Whether the event has been acknowledged by the user.
    pub acknowledged: bool,
}

pub(crate) fn insert_sentinel_event(
    conn: &Connection,
    event: &SentinelEventRecord,
) -> Result<i64, StorageError> {
    let captured_at_ms = event.captured_at.timestamp_millis();
    let count_i64 = i64::try_from(event.remnant_count).unwrap_or(i64::MAX);
    let bytes_i64 = i64::try_from(event.remnant_bytes).unwrap_or(i64::MAX);
    let acknowledged_i64 = i64::from(event.acknowledged);

    let mut stmt = conn.prepare_cached(
        "INSERT INTO sentinel_events (
            captured_at_ms, app_name, trigger_path, event_kind,
            remnant_count, remnant_bytes, detail_json, acknowledged
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?;
    stmt.execute(params![
        captured_at_ms,
        event.app_name,
        event.trigger_path,
        event.event_kind,
        count_i64,
        bytes_i64,
        event.detail_json,
        acknowledged_i64,
    ])?;
    Ok(conn.last_insert_rowid())
}

pub(crate) fn select_sentinel_events(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<SentinelEventRecord>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = match conn.prepare_cached(
        "SELECT id, captured_at_ms, app_name, trigger_path, event_kind,
                remnant_count, remnant_bytes, detail_json, acknowledged
         FROM sentinel_events
         ORDER BY captured_at_ms DESC, id DESC
         LIMIT ?1",
    ) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };

    let rows = stmt.query_map(params![limit_i64], map_sentinel_event_row)?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn select_sentinel_event_by_id(
    conn: &Connection,
    id: i64,
) -> Result<Option<SentinelEventRecord>, StorageError> {
    use rusqlite::OptionalExtension;

    let mut stmt = match conn.prepare_cached(
        "SELECT id, captured_at_ms, app_name, trigger_path, event_kind,
                remnant_count, remnant_bytes, detail_json, acknowledged
         FROM sentinel_events
         WHERE id = ?1",
    ) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(None),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };

    stmt.query_row(params![id], map_sentinel_event_row)
        .optional()
        .map_err(StorageError::from)
}

fn map_sentinel_event_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SentinelEventRecord> {
    let id: i64 = row.get(0)?;
    let captured_at_ms: i64 = row.get(1)?;
    let app_name: String = row.get(2)?;
    let trigger_path: String = row.get(3)?;
    let event_kind: String = row.get(4)?;
    let count_i64: i64 = row.get(5)?;
    let bytes_i64: i64 = row.get(6)?;
    let detail_json: String = row.get(7)?;
    let ack_i64: i64 = row.get(8)?;

    Ok(SentinelEventRecord {
        id: Some(id),
        captured_at: DateTime::from_timestamp_millis(captured_at_ms)
            .unwrap_or(DateTime::UNIX_EPOCH),
        app_name,
        trigger_path,
        event_kind,
        remnant_count: u64::try_from(count_i64).unwrap_or(0),
        remnant_bytes: u64::try_from(bytes_i64).unwrap_or(0),
        detail_json,
        acknowledged: ack_i64 != 0,
    })
}

pub(crate) fn mark_sentinel_event_acknowledged(
    conn: &Connection,
    id: i64,
) -> Result<bool, StorageError> {
    let mut stmt =
        conn.prepare_cached("UPDATE sentinel_events SET acknowledged = 1 WHERE id = ?1")?;
    let updated = stmt.execute(params![id])?;
    Ok(updated > 0)
}
