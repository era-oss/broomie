use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::is_missing_table_error;

const UPSERT_AGENT_INGEST_SESSION_SQL: &str = "INSERT INTO agent_ingest_sessions (
        session_id, harness_id, source, started_at_ms, ended_at_ms,
        total_tokens, estimated_usd, span_count, status, updated_at_ms
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
    ON CONFLICT(session_id) DO UPDATE SET
        harness_id    = excluded.harness_id,
        source        = excluded.source,
        started_at_ms = excluded.started_at_ms,
        ended_at_ms   = excluded.ended_at_ms,
        total_tokens  = excluded.total_tokens,
        estimated_usd = excluded.estimated_usd,
        span_count    = excluded.span_count,
        status        = excluded.status,
        updated_at_ms = excluded.updated_at_ms";

const AGENT_INGEST_SESSION_COLUMNS: &str = "session_id, harness_id, source, started_at_ms,
    ended_at_ms, total_tokens, estimated_usd, span_count, status, updated_at_ms";

const INSERT_AGENT_INGEST_SPAN_SQL: &str = "INSERT INTO agent_ingest_spans (
        session_id, span_kind, name, started_at_ms, duration_ms,
        tokens_in, tokens_out, usd, attrs_json
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)";

const AGENT_INGEST_SPAN_COLUMNS: &str = "id, session_id, span_kind, name, started_at_ms,
    duration_ms, tokens_in, tokens_out, usd, attrs_json";

/// Persisted AI agent telemetry ingest session summary (from OTLP or harness logs).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentIngestSessionRecord {
    /// Unique ingest session identifier (primary key).
    pub session_id: String,
    /// Agent harness identifier (e.g. `"claude"`, `"codex"`, `"gemini"`).
    pub harness_id: String,
    /// Ingest source tag (e.g. `"otlp_http"`, `"jsonl"`).
    pub source: String,
    /// Session start timestamp in Unix epoch milliseconds.
    pub started_at_ms: i64,
    /// Session end timestamp in Unix epoch milliseconds, if finished.
    pub ended_at_ms: Option<i64>,
    /// Cumulative tokens observed in the session.
    pub total_tokens: u64,
    /// Estimated cost in USD across the session.
    pub estimated_usd: f64,
    /// Number of spans ingested for the session.
    pub span_count: u64,
    /// Lifecycle status (`"active"`, `"completed"`, `"failed"`, etc.).
    pub status: String,
    /// Last update timestamp in Unix epoch milliseconds.
    pub updated_at_ms: i64,
}

/// Persisted individual telemetry span belonging to an [`AgentIngestSessionRecord`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentIngestSpanRecord {
    /// Auto-assigned database row ID (`0` before insertion).
    pub id: i64,
    /// Owning [`AgentIngestSessionRecord::session_id`] (foreign key with `ON DELETE CASCADE`).
    pub session_id: String,
    /// Span classification (e.g. `"llm_call"`, `"tool_use"`, `"subagent"`).
    pub span_kind: String,
    /// Span or tool/model name.
    pub name: String,
    /// Span start timestamp in Unix epoch milliseconds.
    pub started_at_ms: i64,
    /// Span duration in milliseconds.
    pub duration_ms: u64,
    /// Prompt/input token count.
    pub tokens_in: u64,
    /// Completion/output token count.
    pub tokens_out: u64,
    /// Estimated cost in USD for this span.
    pub usd: f64,
    /// Arbitrary span attributes serialized as a JSON object string.
    pub attrs_json: String,
}

pub(crate) fn upsert_agent_ingest_session(
    conn: &Connection,
    rec: &AgentIngestSessionRecord,
) -> Result<(), StorageError> {
    let total_tokens_i64 = i64::try_from(rec.total_tokens).unwrap_or(i64::MAX);
    let span_count_i64 = i64::try_from(rec.span_count).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare_cached(UPSERT_AGENT_INGEST_SESSION_SQL)?;
    stmt.execute(params![
        rec.session_id,
        rec.harness_id,
        rec.source,
        rec.started_at_ms,
        rec.ended_at_ms,
        total_tokens_i64,
        rec.estimated_usd,
        span_count_i64,
        rec.status,
        rec.updated_at_ms,
    ])?;
    Ok(())
}

pub(crate) fn get_agent_ingest_session(
    conn: &Connection,
    session_id: &str,
) -> Result<Option<AgentIngestSessionRecord>, StorageError> {
    let sql = format!(
        "SELECT {AGENT_INGEST_SESSION_COLUMNS}
         FROM agent_ingest_sessions
         WHERE session_id = ?1"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(None),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let record = stmt
        .query_row(params![session_id], map_agent_ingest_session_row)
        .optional()?;
    Ok(record)
}

pub(crate) fn list_agent_ingest_sessions(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<AgentIngestSessionRecord>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let sql = format!(
        "SELECT {AGENT_INGEST_SESSION_COLUMNS}
         FROM agent_ingest_sessions
         ORDER BY started_at_ms DESC, session_id DESC
         LIMIT ?1"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let rows = stmt.query_map(params![limit_i64], map_agent_ingest_session_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn delete_agent_ingest_session(
    conn: &Connection,
    session_id: &str,
) -> Result<bool, StorageError> {
    let mut stmt =
        match conn.prepare_cached("DELETE FROM agent_ingest_sessions WHERE session_id = ?1") {
            Ok(stmt) => stmt,
            Err(err) if is_missing_table_error(&err) => return Ok(false),
            Err(err) => return Err(StorageError::Sqlite(err)),
        };
    let deleted = stmt.execute(params![session_id])?;
    Ok(deleted > 0)
}

pub(crate) fn insert_agent_ingest_spans(
    conn: &mut Connection,
    spans: &[AgentIngestSpanRecord],
) -> Result<Vec<i64>, StorageError> {
    if spans.is_empty() {
        return Ok(Vec::new());
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut ids = Vec::with_capacity(spans.len());
    {
        let mut stmt = tx.prepare_cached(INSERT_AGENT_INGEST_SPAN_SQL)?;
        for span in spans {
            let duration_i64 = i64::try_from(span.duration_ms).unwrap_or(i64::MAX);
            let tokens_in_i64 = i64::try_from(span.tokens_in).unwrap_or(i64::MAX);
            let tokens_out_i64 = i64::try_from(span.tokens_out).unwrap_or(i64::MAX);
            stmt.execute(params![
                span.session_id,
                span.span_kind,
                span.name,
                span.started_at_ms,
                duration_i64,
                tokens_in_i64,
                tokens_out_i64,
                span.usd,
                span.attrs_json,
            ])?;
            ids.push(tx.last_insert_rowid());
        }
    }
    tx.commit()?;
    Ok(ids)
}

pub(crate) fn list_agent_ingest_spans(
    conn: &Connection,
    session_id: &str,
    limit: usize,
) -> Result<Vec<AgentIngestSpanRecord>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let sql = format!(
        "SELECT {AGENT_INGEST_SPAN_COLUMNS}
         FROM agent_ingest_spans
         WHERE session_id = ?1
         ORDER BY started_at_ms ASC, id ASC
         LIMIT ?2"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let rows = stmt.query_map(params![session_id, limit_i64], map_agent_ingest_span_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// Prunes `agent_ingest_spans` older than `cutoff_ms` (and any spans owned by expired finished
/// sessions) plus finished `agent_ingest_sessions` older than `cutoff_ms`.
///
/// Active sessions (`status IN ('active', 'running')`) are never deleted even if old, though
/// their individual spans older than `cutoff_ms` are still trimmed.
/// Returns `(deleted_sessions, deleted_spans)`.
pub(crate) fn prune_agent_ingest_before(
    conn: &Connection,
    cutoff_ms: i64,
) -> Result<(usize, usize), StorageError> {
    let deleted_spans = match conn.prepare_cached(
        "DELETE FROM agent_ingest_spans
         WHERE started_at_ms < ?1
            OR session_id IN (
                SELECT session_id FROM agent_ingest_sessions
                WHERE status NOT IN ('active', 'running')
                  AND COALESCE(ended_at_ms, updated_at_ms) < ?1
            )",
    ) {
        Ok(mut stmt) => stmt.execute(params![cutoff_ms])?,
        Err(err) if is_missing_table_error(&err) => 0,
        Err(err) => return Err(StorageError::Sqlite(err)),
    };

    let deleted_sessions = match conn.prepare_cached(
        "DELETE FROM agent_ingest_sessions
         WHERE status NOT IN ('active', 'running')
           AND COALESCE(ended_at_ms, updated_at_ms) < ?1",
    ) {
        Ok(mut stmt) => stmt.execute(params![cutoff_ms])?,
        Err(err) if is_missing_table_error(&err) => 0,
        Err(err) => return Err(StorageError::Sqlite(err)),
    };

    Ok((deleted_sessions, deleted_spans))
}

fn map_agent_ingest_session_row(row: &Row<'_>) -> rusqlite::Result<AgentIngestSessionRecord> {
    let total_tokens_i64: i64 = row.get(5)?;
    let span_count_i64: i64 = row.get(7)?;
    Ok(AgentIngestSessionRecord {
        session_id: row.get(0)?,
        harness_id: row.get(1)?,
        source: row.get(2)?,
        started_at_ms: row.get(3)?,
        ended_at_ms: row.get(4)?,
        total_tokens: u64::try_from(total_tokens_i64).unwrap_or(0),
        estimated_usd: row.get(6)?,
        span_count: u64::try_from(span_count_i64).unwrap_or(0),
        status: row.get(8)?,
        updated_at_ms: row.get(9)?,
    })
}

fn map_agent_ingest_span_row(row: &Row<'_>) -> rusqlite::Result<AgentIngestSpanRecord> {
    let duration_i64: i64 = row.get(5)?;
    let tokens_in_i64: i64 = row.get(6)?;
    let tokens_out_i64: i64 = row.get(7)?;
    Ok(AgentIngestSpanRecord {
        id: row.get(0)?,
        session_id: row.get(1)?,
        span_kind: row.get(2)?,
        name: row.get(3)?,
        started_at_ms: row.get(4)?,
        duration_ms: u64::try_from(duration_i64).unwrap_or(0),
        tokens_in: u64::try_from(tokens_in_i64).unwrap_or(0),
        tokens_out: u64::try_from(tokens_out_i64).unwrap_or(0),
        usd: row.get(8)?,
        attrs_json: row.get(9)?,
    })
}
