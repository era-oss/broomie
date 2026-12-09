use chrono::{DateTime, Utc};
use rusqlite::{Connection, Row, TransactionBehavior, params, params_from_iter, types::Value};
use serde::{Deserialize, Serialize};

use crate::connection::{escape_like, push_filter_clause};
use crate::error::StorageError;
use crate::is_missing_table_error;

/// A single audited clean/dry-run/skipped entry recorded in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// Query filter parameters for paginated [`AuditRecord`] listings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogFilter {
    /// Filter by exact cleaning session identifier.
    pub session_id: Option<String>,
    /// Filter by exact cleaner or rule identifier.
    pub cleaner_id: Option<String>,
    /// Filter by exact outcome (e.g. `"Deleted"`, `"Trashed"`, `"Skipped"`, `"DryRun"`, `"Failed"`).
    pub outcome: Option<String>,
    /// Filter by exact deletion mode (e.g. `"DryRun"`, `"Trash"`, `"Permanent"`, `"Shred"`).
    pub deletion_mode: Option<String>,
    /// Filter by exact risk level (e.g. `"Safe"`, `"Moderate"`, `"Caution"`).
    pub risk_level: Option<String>,
    /// Lower bound timestamp (inclusive).
    pub since: Option<DateTime<Utc>>,
    /// Upper bound timestamp (inclusive).
    pub until: Option<DateTime<Utc>>,
    /// Case-insensitive substring matched against `path`, `cleaner_id`, or `error_msg`.
    pub search: Option<String>,
}

const AUDIT_LOG_COLUMNS: &str = "id, session_id, timestamp_ms, cleaner_id, path, size_bytes,
    deletion_mode, risk_level, outcome, error_msg";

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
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let sql = format!(
        "SELECT {AUDIT_LOG_COLUMNS}
         FROM audit_logs
         ORDER BY timestamp_ms DESC, id DESC
         LIMIT ?1"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };

    let rows = stmt.query_map(params![limit_i64], map_audit_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn query_audit_logs_filtered(
    conn: &Connection,
    filter: &AuditLogFilter,
    limit: usize,
    offset: usize,
) -> Result<Vec<AuditRecord>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    if let (Some(since), Some(until)) = (filter.since, filter.until)
        && since > until
    {
        return Ok(Vec::new());
    }

    let mut sql = format!("SELECT {AUDIT_LOG_COLUMNS} FROM audit_logs WHERE 1=1");
    let mut bind_values = Vec::new();
    append_audit_filter_clauses(&mut sql, &mut bind_values, filter);

    let limit_idx = bind_values.len() + 1;
    let offset_idx = bind_values.len() + 2;
    sql.push_str(&format!(
        " ORDER BY timestamp_ms DESC, id DESC LIMIT ?{limit_idx} OFFSET ?{offset_idx}"
    ));
    bind_values.push(Value::Integer(i64::try_from(limit).unwrap_or(i64::MAX)));
    bind_values.push(Value::Integer(i64::try_from(offset).unwrap_or(i64::MAX)));

    let mut stmt = match conn.prepare(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };

    let rows = stmt.query_map(params_from_iter(bind_values.iter()), map_audit_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn count_audit_logs_filtered(
    conn: &Connection,
    filter: &AuditLogFilter,
) -> Result<u64, StorageError> {
    if let (Some(since), Some(until)) = (filter.since, filter.until)
        && since > until
    {
        return Ok(0);
    }

    let mut sql = "SELECT COUNT(*) FROM audit_logs WHERE 1=1".to_string();
    let mut bind_values = Vec::new();
    append_audit_filter_clauses(&mut sql, &mut bind_values, filter);

    let mut stmt = match conn.prepare(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(0),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };

    let count_i64: i64 = stmt.query_row(params_from_iter(bind_values.iter()), |row| row.get(0))?;
    Ok(u64::try_from(count_i64).unwrap_or(0))
}

fn append_audit_filter_clauses(
    sql: &mut String,
    bind_values: &mut Vec<Value>,
    filter: &AuditLogFilter,
) {
    if let Some(ref session_id) = filter.session_id {
        push_filter_clause(
            sql,
            bind_values,
            "session_id =",
            Value::Text(session_id.clone()),
        );
    }
    if let Some(ref cleaner_id) = filter.cleaner_id {
        push_filter_clause(
            sql,
            bind_values,
            "cleaner_id =",
            Value::Text(cleaner_id.clone()),
        );
    }
    if let Some(ref outcome) = filter.outcome {
        push_filter_clause(sql, bind_values, "outcome =", Value::Text(outcome.clone()));
    }
    if let Some(ref deletion_mode) = filter.deletion_mode {
        push_filter_clause(
            sql,
            bind_values,
            "deletion_mode =",
            Value::Text(deletion_mode.clone()),
        );
    }
    if let Some(ref risk_level) = filter.risk_level {
        push_filter_clause(
            sql,
            bind_values,
            "risk_level =",
            Value::Text(risk_level.clone()),
        );
    }
    if let Some(since) = filter.since {
        push_filter_clause(
            sql,
            bind_values,
            "timestamp_ms >=",
            Value::Integer(since.timestamp_millis()),
        );
    }
    if let Some(until) = filter.until {
        push_filter_clause(
            sql,
            bind_values,
            "timestamp_ms <=",
            Value::Integer(until.timestamp_millis()),
        );
    }
    if let Some(ref search) = filter.search
        && !search.is_empty()
    {
        let idx = bind_values.len() + 1;
        let pattern = format!("%{}%", escape_like(&search.to_lowercase()));
        sql.push_str(&format!(
            " AND (LOWER(path) LIKE ?{idx} ESCAPE '\\' \
              OR LOWER(cleaner_id) LIKE ?{idx} ESCAPE '\\' \
              OR LOWER(COALESCE(error_msg, '')) LIKE ?{idx} ESCAPE '\\')"
        ));
        bind_values.push(Value::Text(pattern));
    }
}

fn map_audit_row(row: &Row<'_>) -> rusqlite::Result<AuditRecord> {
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
}
