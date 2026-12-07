use chrono::{DateTime, Utc};
use rusqlite::{Connection, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;

/// A single audited clean/dry-run/skipped entry recorded in SQLite.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    /// Database row ID (`None` before insertion).
    pub id: Option<i64>,
    /// Cleaning session UUID / identifier.
    pub session_id: String,
    /// UTC timestamp when the action occurred.
    pub timestamp: DateTime<Utc>,
    /// Module or rule ID that produced the item.
    pub cleaner_id: String,
    /// Target path or command label.
    pub path: String,
    /// Target size in bytes.
    pub size_bytes: u64,
    /// `"DryRun" | "Trash" | "Permanent" | "Shred"`.
    pub deletion_mode: String,
    /// `"Safe" | "Moderate" | "Caution"`.
    pub risk_level: String,
    /// `"Deleted" | "Trashed" | "Skipped" | "DryRun" | "Failed"`.
    pub outcome: String,
    /// Optional error or skip reason.
    pub error_msg: Option<String>,
}

const INSERT_AUDIT_SQL: &str = "INSERT INTO audit_logs (
            session_id, timestamp_ms, cleaner_id, path, size_bytes,
            deletion_mode, risk_level, outcome, error_msg
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)";

pub(crate) fn insert_audit(conn: &Connection, record: &AuditRecord) -> Result<i64, StorageError> {
    let mut stmt = conn.prepare_cached(INSERT_AUDIT_SQL)?;
    execute_insert_audit(&mut stmt, record)?;
    Ok(conn.last_insert_rowid())
}

pub(crate) fn insert_audits_batch(
    conn: &mut Connection,
    records: &[AuditRecord],
) -> Result<Vec<i64>, StorageError> {
    if records.is_empty() {
        return Ok(Vec::new());
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut ids = Vec::with_capacity(records.len());
    {
        let mut stmt = tx.prepare_cached(INSERT_AUDIT_SQL)?;
        for record in records {
            execute_insert_audit(&mut stmt, record)?;
            ids.push(tx.last_insert_rowid());
        }
    }
    tx.commit()?;
    Ok(ids)
}

fn execute_insert_audit(
    stmt: &mut rusqlite::CachedStatement<'_>,
    record: &AuditRecord,
) -> Result<(), StorageError> {
    let ts_ms = record.timestamp.timestamp_millis();
    let size_i64 = i64::try_from(record.size_bytes).unwrap_or(i64::MAX);
    stmt.execute(params![
        record.session_id,
        ts_ms,
        record.cleaner_id,
        record.path,
        size_i64,
        record.deletion_mode,
        record.risk_level,
        record.outcome,
        record.error_msg,
    ])?;
    Ok(())
}

pub(crate) fn query_audit_logs(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<AuditRecord>, StorageError> {
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare_cached(
        "SELECT id, session_id, timestamp_ms, cleaner_id, path, size_bytes,
                deletion_mode, risk_level, outcome, error_msg
         FROM audit_logs
         ORDER BY timestamp_ms DESC, id DESC
         LIMIT ?1",
    )?;

    let rows = stmt.query_map(params![limit_i64], |row| {
        let id: i64 = row.get(0)?;
        let session_id: String = row.get(1)?;
        let ts_ms: i64 = row.get(2)?;
        let cleaner_id: String = row.get(3)?;
        let path: String = row.get(4)?;
        let size_i64: i64 = row.get(5)?;
        let deletion_mode: String = row.get(6)?;
        let risk_level: String = row.get(7)?;
        let outcome: String = row.get(8)?;
        let error_msg: Option<String> = row.get(9)?;

        let timestamp = DateTime::from_timestamp_millis(ts_ms).unwrap_or(DateTime::UNIX_EPOCH);
        let size_bytes = u64::try_from(size_i64).unwrap_or(0);

        Ok(AuditRecord {
            id: Some(id),
            session_id,
            timestamp,
            cleaner_id,
            path,
            size_bytes,
            deletion_mode,
            risk_level,
            outcome,
            error_msg,
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}
