use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, Row, Statement, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::is_missing_table_error;

const UPSERT_AGENT_USAGE_OFFSET_SQL: &str = "INSERT INTO agent_usage_offsets (
        file_path, harness_id, inode, byte_offset, mtime_ms,
        file_size_bytes, aggregated_json, updated_at_ms
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
    ON CONFLICT(file_path) DO UPDATE SET
        harness_id      = excluded.harness_id,
        inode           = excluded.inode,
        byte_offset     = excluded.byte_offset,
        mtime_ms        = excluded.mtime_ms,
        file_size_bytes = excluded.file_size_bytes,
        aggregated_json = excluded.aggregated_json,
        updated_at_ms   = excluded.updated_at_ms";

const AGENT_USAGE_OFFSET_COLUMNS: &str = "file_path, harness_id, inode, byte_offset, mtime_ms,
    file_size_bytes, aggregated_json, updated_at_ms";

/// Persisted incremental byte-offset and cached usage aggregation for an agent log file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentUsageOffsetRecord {
    /// Log file path (primary key).
    pub file_path: String,
    /// Agent harness identifier (e.g. `"claude"`, `"codex"`, `"opencode"`).
    pub harness_id: String,
    /// Filesystem inode number (`0` on platforms without stable inodes).
    pub inode: u64,
    /// Last parsed byte offset landed on a complete line boundary.
    pub byte_offset: u64,
    /// Last observed file modification timestamp in Unix epoch milliseconds.
    pub mtime_ms: i64,
    /// Last observed file size in bytes.
    pub file_size_bytes: u64,
    /// Compact JSON payload holding cached totals and rolling-window buckets.
    pub aggregated_json: String,
    /// UTC timestamp when this offset record was last updated.
    pub updated_at: DateTime<Utc>,
}

pub(crate) fn select_agent_usage_offset(
    conn: &Connection,
    file_path: &str,
) -> Result<Option<AgentUsageOffsetRecord>, StorageError> {
    let sql = format!(
        "SELECT {AGENT_USAGE_OFFSET_COLUMNS}
         FROM agent_usage_offsets
         WHERE file_path = ?1"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(None),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let record = stmt
        .query_row(params![file_path], map_agent_usage_offset_row)
        .optional()?;
    Ok(record)
}

pub(crate) fn list_agent_usage_offsets(
    conn: &Connection,
) -> Result<Vec<AgentUsageOffsetRecord>, StorageError> {
    let sql = format!(
        "SELECT {AGENT_USAGE_OFFSET_COLUMNS}
         FROM agent_usage_offsets
         ORDER BY updated_at_ms DESC, file_path ASC"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let rows = stmt.query_map([], map_agent_usage_offset_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn list_agent_usage_offsets_limited(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<AgentUsageOffsetRecord>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let sql = format!(
        "SELECT {AGENT_USAGE_OFFSET_COLUMNS}
         FROM agent_usage_offsets
         ORDER BY updated_at_ms DESC, file_path ASC
         LIMIT ?1"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let rows = stmt.query_map(params![limit_i64], map_agent_usage_offset_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn upsert_agent_usage_offsets_batch(
    conn: &mut Connection,
    records: &[AgentUsageOffsetRecord],
) -> Result<(), StorageError> {
    if records.is_empty() {
        return Ok(());
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    {
        let mut stmt = tx.prepare_cached(UPSERT_AGENT_USAGE_OFFSET_SQL)?;
        for record in records {
            execute_upsert(&mut stmt, record)?;
        }
    }
    tx.commit()?;
    Ok(())
}

fn execute_upsert(
    stmt: &mut Statement<'_>,
    record: &AgentUsageOffsetRecord,
) -> Result<(), StorageError> {
    let inode_i64 = i64::try_from(record.inode).unwrap_or(i64::MAX);
    let byte_offset_i64 = i64::try_from(record.byte_offset).unwrap_or(i64::MAX);
    let file_size_i64 = i64::try_from(record.file_size_bytes).unwrap_or(i64::MAX);
    let updated_at_ms = record.updated_at.timestamp_millis();

    stmt.execute(params![
        record.file_path,
        record.harness_id,
        inode_i64,
        byte_offset_i64,
        record.mtime_ms,
        file_size_i64,
        record.aggregated_json,
        updated_at_ms,
    ])?;
    Ok(())
}

fn map_agent_usage_offset_row(row: &Row<'_>) -> rusqlite::Result<AgentUsageOffsetRecord> {
    let file_path: String = row.get(0)?;
    let harness_id: String = row.get(1)?;
    let inode_i64: i64 = row.get(2)?;
    let byte_offset_i64: i64 = row.get(3)?;
    let mtime_ms: i64 = row.get(4)?;
    let file_size_i64: i64 = row.get(5)?;
    let aggregated_json: String = row.get(6)?;
    let updated_at_ms: i64 = row.get(7)?;

    Ok(AgentUsageOffsetRecord {
        file_path,
        harness_id,
        inode: u64::try_from(inode_i64).unwrap_or(0),
        byte_offset: u64::try_from(byte_offset_i64).unwrap_or(0),
        mtime_ms,
        file_size_bytes: u64::try_from(file_size_i64).unwrap_or(0),
        aggregated_json,
        updated_at: DateTime::from_timestamp_millis(updated_at_ms).unwrap_or(DateTime::UNIX_EPOCH),
    })
}
