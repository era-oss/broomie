use rusqlite::{Connection, Row, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::is_missing_table_error;

const INSERT_PRIVACY_ROLLBACK_SQL: &str = "INSERT INTO privacy_rollback_entries (
        rule_id, target_key, previous_value, applied_value, applied_at_ms, reverted_at_ms
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)";

const PRIVACY_ROLLBACK_COLUMNS: &str =
    "id, rule_id, target_key, previous_value, applied_value, applied_at_ms, reverted_at_ms";

/// Persisted rollback record for an OS privacy hardening modification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyRollbackRecord {
    /// Database row ID (`None` before insertion).
    pub id: Option<i64>,
    /// Identifier of the privacy rule that applied the modification.
    pub rule_id: String,
    /// Platform setting path, defaults key, registry value, or config target.
    pub target_key: String,
    /// Original serialized value prior to hardening (used for rollback).
    pub previous_value: String,
    /// Value applied by the hardening operation.
    pub applied_value: String,
    /// Timestamp when the hardening change was applied (Unix epoch milliseconds).
    pub applied_at_ms: i64,
    /// Timestamp when the change was reverted (`None` if still active).
    pub reverted_at_ms: Option<i64>,
}

pub(crate) fn insert_privacy_rollback(
    conn: &Connection,
    rec: &PrivacyRollbackRecord,
) -> Result<i64, StorageError> {
    let mut stmt = conn.prepare_cached(INSERT_PRIVACY_ROLLBACK_SQL)?;
    stmt.execute(params![
        rec.rule_id,
        rec.target_key,
        rec.previous_value,
        rec.applied_value,
        rec.applied_at_ms,
        rec.reverted_at_ms,
    ])?;
    Ok(conn.last_insert_rowid())
}

pub(crate) fn list_privacy_rollbacks(
    conn: &Connection,
    rule_id: Option<&str>,
    limit: usize,
) -> Result<Vec<PrivacyRollbackRecord>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut out = Vec::new();
    match rule_id {
        Some(rule) => {
            let sql = format!(
                "SELECT {PRIVACY_ROLLBACK_COLUMNS}
                 FROM privacy_rollback_entries
                 WHERE rule_id = ?1
                 ORDER BY applied_at_ms DESC, id DESC
                 LIMIT ?2"
            );
            let mut stmt = match conn.prepare_cached(&sql) {
                Ok(stmt) => stmt,
                Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
                Err(err) => return Err(StorageError::Sqlite(err)),
            };
            let rows = stmt.query_map(params![rule, limit_i64], map_privacy_rollback_row)?;
            for row in rows {
                out.push(row?);
            }
        }
        None => {
            let sql = format!(
                "SELECT {PRIVACY_ROLLBACK_COLUMNS}
                 FROM privacy_rollback_entries
                 ORDER BY applied_at_ms DESC, id DESC
                 LIMIT ?1"
            );
            let mut stmt = match conn.prepare_cached(&sql) {
                Ok(stmt) => stmt,
                Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
                Err(err) => return Err(StorageError::Sqlite(err)),
            };
            let rows = stmt.query_map(params![limit_i64], map_privacy_rollback_row)?;
            for row in rows {
                out.push(row?);
            }
        }
    }
    Ok(out)
}

pub(crate) fn mark_privacy_rollback_reverted(
    conn: &Connection,
    id: i64,
    reverted_at_ms: i64,
) -> Result<bool, StorageError> {
    let mut stmt = conn
        .prepare_cached("UPDATE privacy_rollback_entries SET reverted_at_ms = ?2 WHERE id = ?1")?;
    let updated = stmt.execute(params![id, reverted_at_ms])?;
    Ok(updated > 0)
}

fn map_privacy_rollback_row(row: &Row<'_>) -> rusqlite::Result<PrivacyRollbackRecord> {
    Ok(PrivacyRollbackRecord {
        id: Some(row.get(0)?),
        rule_id: row.get(1)?,
        target_key: row.get(2)?,
        previous_value: row.get(3)?,
        applied_value: row.get(4)?,
        applied_at_ms: row.get(5)?,
        reverted_at_ms: row.get(6)?,
    })
}
