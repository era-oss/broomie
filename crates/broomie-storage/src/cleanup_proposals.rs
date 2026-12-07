use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::is_missing_table_error;

const UPSERT_SIGNED_CLEANUP_PROPOSAL_SQL: &str = "INSERT INTO signed_cleanup_proposals (
        proposal_hash, uri, created_at_ms, expires_at_ms, source_tool,
        summary, deletion_mode, plan_json, signature_mac_hex,
        signature_kind, status, acted_at_ms
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
    ON CONFLICT(proposal_hash) DO UPDATE SET
        uri               = excluded.uri,
        created_at_ms     = excluded.created_at_ms,
        expires_at_ms     = excluded.expires_at_ms,
        source_tool       = excluded.source_tool,
        summary           = excluded.summary,
        deletion_mode     = excluded.deletion_mode,
        plan_json         = excluded.plan_json,
        signature_mac_hex = excluded.signature_mac_hex,
        signature_kind    = excluded.signature_kind,
        status            = excluded.status,
        acted_at_ms       = excluded.acted_at_ms";

const SIGNED_CLEANUP_PROPOSAL_COLUMNS: &str = "proposal_hash, uri, created_at_ms, expires_at_ms,
    source_tool, summary, deletion_mode, plan_json,
    signature_mac_hex, signature_kind, status, acted_at_ms";

/// Persisted signed cleanup proposal (`broomie://plan/<hash>`) awaiting or recording human action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCleanupProposalRecord {
    /// BLAKE3 hash of the canonical proposal payload (primary key).
    pub proposal_hash: String,
    /// Proposal handoff URI (`broomie://plan/<hash>`).
    pub uri: String,
    /// UTC timestamp when the proposal was created.
    pub created_at: DateTime<Utc>,
    /// UTC timestamp when the proposal expires.
    pub expires_at: DateTime<Utc>,
    /// Originating read-only tool or subsystem identifier.
    pub source_tool: String,
    /// Human-readable summary of proposed cleanup items.
    pub summary: String,
    /// Proposed deletion mode (e.g. `"Trash"`, `"DryRun"`).
    pub deletion_mode: String,
    /// Canonical serialized `CleanupPlan` JSON.
    pub plan_json: String,
    /// Keyed BLAKE3 MAC hex string (empty when unsigned in read-only MCP mode).
    pub signature_mac_hex: String,
    /// Signature kind tag (e.g. `"blake3_keyed_device"`, `"unsigned_no_device_key"`).
    pub signature_kind: String,
    /// Lifecycle status (e.g. `"pending"`, `"applied"`, `"rejected"`, `"expired"`).
    pub status: String,
    /// UTC timestamp when a human approved or rejected the proposal, if acted upon.
    pub acted_at: Option<DateTime<Utc>>,
}

pub(crate) fn upsert_signed_cleanup_proposal(
    conn: &Connection,
    rec: &SignedCleanupProposalRecord,
) -> Result<(), StorageError> {
    let created_at_ms = rec.created_at.timestamp_millis();
    let expires_at_ms = rec.expires_at.timestamp_millis();
    let acted_at_ms = rec.acted_at.map(|ts| ts.timestamp_millis());

    let mut stmt = conn.prepare_cached(UPSERT_SIGNED_CLEANUP_PROPOSAL_SQL)?;
    stmt.execute(params![
        rec.proposal_hash,
        rec.uri,
        created_at_ms,
        expires_at_ms,
        rec.source_tool,
        rec.summary,
        rec.deletion_mode,
        rec.plan_json,
        rec.signature_mac_hex,
        rec.signature_kind,
        rec.status,
        acted_at_ms,
    ])?;
    Ok(())
}

pub(crate) fn select_signed_cleanup_proposal(
    conn: &Connection,
    proposal_hash: &str,
) -> Result<Option<SignedCleanupProposalRecord>, StorageError> {
    let sql = format!(
        "SELECT {SIGNED_CLEANUP_PROPOSAL_COLUMNS}
         FROM signed_cleanup_proposals
         WHERE proposal_hash = ?1"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(None),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let record = stmt
        .query_row(params![proposal_hash], map_signed_cleanup_proposal_row)
        .optional()?;
    Ok(record)
}

pub(crate) fn list_signed_cleanup_proposals(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<SignedCleanupProposalRecord>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let sql = format!(
        "SELECT {SIGNED_CLEANUP_PROPOSAL_COLUMNS}
         FROM signed_cleanup_proposals
         ORDER BY created_at_ms DESC, proposal_hash DESC
         LIMIT ?1"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let rows = stmt.query_map(params![limit_i64], map_signed_cleanup_proposal_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn mark_signed_cleanup_proposal_status(
    conn: &Connection,
    proposal_hash: &str,
    status: &str,
    acted_at: DateTime<Utc>,
) -> Result<bool, StorageError> {
    let acted_at_ms = acted_at.timestamp_millis();
    let mut stmt = conn.prepare_cached(
        "UPDATE signed_cleanup_proposals
         SET status = ?2,
             acted_at_ms = ?3
         WHERE proposal_hash = ?1",
    )?;
    let updated = stmt.execute(params![proposal_hash, status, acted_at_ms])?;
    Ok(updated > 0)
}

pub(crate) fn prune_non_pending_proposals_before(
    conn: &Connection,
    cutoff: DateTime<Utc>,
) -> Result<usize, StorageError> {
    let cutoff_ms = cutoff.timestamp_millis();
    let mut stmt = match conn.prepare_cached(
        "DELETE FROM signed_cleanup_proposals
         WHERE status != 'pending'
           AND created_at_ms < ?1",
    ) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(0),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let deleted = stmt.execute(params![cutoff_ms])?;
    Ok(deleted)
}

fn map_signed_cleanup_proposal_row(row: &Row<'_>) -> rusqlite::Result<SignedCleanupProposalRecord> {
    let proposal_hash: String = row.get(0)?;
    let uri: String = row.get(1)?;
    let created_at_ms: i64 = row.get(2)?;
    let expires_at_ms: i64 = row.get(3)?;
    let source_tool: String = row.get(4)?;
    let summary: String = row.get(5)?;
    let deletion_mode: String = row.get(6)?;
    let plan_json: String = row.get(7)?;
    let signature_mac_hex: String = row.get(8)?;
    let signature_kind: String = row.get(9)?;
    let status: String = row.get(10)?;
    let acted_at_ms: Option<i64> = row.get(11)?;

    Ok(SignedCleanupProposalRecord {
        proposal_hash,
        uri,
        created_at: DateTime::from_timestamp_millis(created_at_ms).unwrap_or(DateTime::UNIX_EPOCH),
        expires_at: DateTime::from_timestamp_millis(expires_at_ms).unwrap_or(DateTime::UNIX_EPOCH),
        source_tool,
        summary,
        deletion_mode,
        plan_json,
        signature_mac_hex,
        signature_kind,
        status,
        acted_at: acted_at_ms
            .map(|ms| DateTime::from_timestamp_millis(ms).unwrap_or(DateTime::UNIX_EPOCH)),
    })
}
