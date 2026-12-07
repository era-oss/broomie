use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::is_missing_table_error;

const UPSERT_AGENT_FLIGHT_SESSION_SQL: &str = "INSERT INTO agent_flight_sessions (
        session_id, pid, harness_id, autonomy_flags_json, cwd,
        started_at_ms, ended_at_ms, status, checkpoint_json,
        total_tokens, estimated_usd, disk_written_bytes,
        outbound_sockets, files_mutated, timeline_json
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
    ON CONFLICT(session_id) DO UPDATE SET
        pid                 = excluded.pid,
        harness_id          = excluded.harness_id,
        autonomy_flags_json = excluded.autonomy_flags_json,
        cwd                 = excluded.cwd,
        started_at_ms       = excluded.started_at_ms,
        ended_at_ms         = excluded.ended_at_ms,
        status              = excluded.status,
        checkpoint_json     = excluded.checkpoint_json,
        total_tokens        = excluded.total_tokens,
        estimated_usd       = excluded.estimated_usd,
        disk_written_bytes  = excluded.disk_written_bytes,
        outbound_sockets    = excluded.outbound_sockets,
        files_mutated       = excluded.files_mutated,
        timeline_json       = excluded.timeline_json";

const AGENT_FLIGHT_SESSION_COLUMNS: &str = "session_id, pid, harness_id, autonomy_flags_json, cwd,
    started_at_ms, ended_at_ms, status, checkpoint_json,
    total_tokens, estimated_usd, disk_written_bytes,
    outbound_sockets, files_mutated, timeline_json";

/// Persisted flight recorder session and blast-radius checkpoint metadata for an AI coding agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentFlightSessionRecord {
    /// Unique flight session identifier (primary key).
    pub session_id: String,
    /// OS process ID of the agent root process.
    pub pid: u32,
    /// Agent harness identifier (e.g. `"claude"`, `"codex"`).
    pub harness_id: String,
    /// JSON array of detected high-autonomy CLI flags.
    pub autonomy_flags_json: String,
    /// Canonical working directory captured for CoW checkpointing.
    pub cwd: Option<String>,
    /// UTC timestamp when the flight session started.
    pub started_at: DateTime<Utc>,
    /// UTC timestamp when the flight session ended, if finished/rewound.
    pub ended_at: Option<DateTime<Utc>>,
    /// Session status (e.g. `"active"`, `"checkpointed"`, `"rewound"`, `"closed"`).
    pub status: String,
    /// JSON array of protected CoW checkpoint entries inside `flight_vault`.
    pub checkpoint_json: String,
    /// Cumulative tokens burned during the flight session.
    pub total_tokens: u64,
    /// Estimated USD cost accrued during the flight session.
    pub estimated_usd: f64,
    /// Total bytes written to disk attributed to the session.
    pub disk_written_bytes: u64,
    /// Number of outbound network sockets observed for the session subtree.
    pub outbound_sockets: u64,
    /// Number of files mutated by the session.
    pub files_mutated: u64,
    /// JSON array of correlated blast-radius timeline events.
    pub timeline_json: String,
}

pub(crate) fn upsert_agent_flight_session(
    conn: &Connection,
    rec: &AgentFlightSessionRecord,
) -> Result<(), StorageError> {
    let pid_i64 = i64::from(rec.pid);
    let started_at_ms = rec.started_at.timestamp_millis();
    let ended_at_ms = rec.ended_at.map(|ts| ts.timestamp_millis());
    let total_tokens_i64 = i64::try_from(rec.total_tokens).unwrap_or(i64::MAX);
    let disk_written_i64 = i64::try_from(rec.disk_written_bytes).unwrap_or(i64::MAX);
    let outbound_sockets_i64 = i64::try_from(rec.outbound_sockets).unwrap_or(i64::MAX);
    let files_mutated_i64 = i64::try_from(rec.files_mutated).unwrap_or(i64::MAX);

    let mut stmt = conn.prepare_cached(UPSERT_AGENT_FLIGHT_SESSION_SQL)?;
    stmt.execute(params![
        rec.session_id,
        pid_i64,
        rec.harness_id,
        rec.autonomy_flags_json,
        rec.cwd,
        started_at_ms,
        ended_at_ms,
        rec.status,
        rec.checkpoint_json,
        total_tokens_i64,
        rec.estimated_usd,
        disk_written_i64,
        outbound_sockets_i64,
        files_mutated_i64,
        rec.timeline_json,
    ])?;
    Ok(())
}

pub(crate) fn select_agent_flight_session(
    conn: &Connection,
    session_id: &str,
) -> Result<Option<AgentFlightSessionRecord>, StorageError> {
    let sql = format!(
        "SELECT {AGENT_FLIGHT_SESSION_COLUMNS}
         FROM agent_flight_sessions
         WHERE session_id = ?1"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(None),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let record = stmt
        .query_row(params![session_id], map_agent_flight_session_row)
        .optional()?;
    Ok(record)
}

pub(crate) fn list_agent_flight_sessions(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<AgentFlightSessionRecord>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let sql = format!(
        "SELECT {AGENT_FLIGHT_SESSION_COLUMNS}
         FROM agent_flight_sessions
         ORDER BY started_at_ms DESC, session_id DESC
         LIMIT ?1"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let rows = stmt.query_map(params![limit_i64], map_agent_flight_session_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn update_agent_flight_status(
    conn: &Connection,
    session_id: &str,
    status: &str,
    ended_at: Option<DateTime<Utc>>,
) -> Result<bool, StorageError> {
    let ended_at_ms = ended_at.map(|ts| ts.timestamp_millis());
    let mut stmt = conn.prepare_cached(
        "UPDATE agent_flight_sessions
         SET status = ?2,
             ended_at_ms = COALESCE(?3, ended_at_ms)
         WHERE session_id = ?1",
    )?;
    let updated = stmt.execute(params![session_id, status, ended_at_ms])?;
    Ok(updated > 0)
}

pub(crate) fn prune_finished_flight_sessions_before(
    conn: &Connection,
    cutoff: DateTime<Utc>,
) -> Result<usize, StorageError> {
    let cutoff_ms = cutoff.timestamp_millis();
    let mut stmt = match conn.prepare_cached(
        "DELETE FROM agent_flight_sessions
         WHERE status IN ('rewound', 'closed')
           AND COALESCE(ended_at_ms, started_at_ms) < ?1",
    ) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(0),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let deleted = stmt.execute(params![cutoff_ms])?;
    Ok(deleted)
}

fn map_agent_flight_session_row(row: &Row<'_>) -> rusqlite::Result<AgentFlightSessionRecord> {
    let session_id: String = row.get(0)?;
    let pid_i64: i64 = row.get(1)?;
    let harness_id: String = row.get(2)?;
    let autonomy_flags_json: String = row.get(3)?;
    let cwd: Option<String> = row.get(4)?;
    let started_at_ms: i64 = row.get(5)?;
    let ended_at_ms: Option<i64> = row.get(6)?;
    let status: String = row.get(7)?;
    let checkpoint_json: String = row.get(8)?;
    let total_tokens_i64: i64 = row.get(9)?;
    let estimated_usd: f64 = row.get(10)?;
    let disk_written_i64: i64 = row.get(11)?;
    let outbound_sockets_i64: i64 = row.get(12)?;
    let files_mutated_i64: i64 = row.get(13)?;
    let timeline_json: String = row.get(14)?;

    Ok(AgentFlightSessionRecord {
        session_id,
        pid: u32::try_from(pid_i64).unwrap_or(0),
        harness_id,
        autonomy_flags_json,
        cwd,
        started_at: DateTime::from_timestamp_millis(started_at_ms).unwrap_or(DateTime::UNIX_EPOCH),
        ended_at: ended_at_ms
            .map(|ms| DateTime::from_timestamp_millis(ms).unwrap_or(DateTime::UNIX_EPOCH)),
        status,
        checkpoint_json,
        total_tokens: u64::try_from(total_tokens_i64).unwrap_or(0),
        estimated_usd,
        disk_written_bytes: u64::try_from(disk_written_i64).unwrap_or(0),
        outbound_sockets: u64::try_from(outbound_sockets_i64).unwrap_or(0),
        files_mutated: u64::try_from(files_mutated_i64).unwrap_or(0),
        timeline_json,
    })
}
