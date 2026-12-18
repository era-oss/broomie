use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::is_missing_table_error;

const UPSERT_BACKUP_DRILL_SQL: &str = "INSERT INTO backup_drill_runs (
        drill_id, tool_kind, repo_label, started_at_ms, duration_ms,
        status, files_verified, blake3_matched, decryption_ready, rto_ms, gaps_json
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
    ON CONFLICT(drill_id) DO UPDATE SET
        tool_kind = excluded.tool_kind,
        repo_label = excluded.repo_label,
        started_at_ms = excluded.started_at_ms,
        duration_ms = excluded.duration_ms,
        status = excluded.status,
        files_verified = excluded.files_verified,
        blake3_matched = excluded.blake3_matched,
        decryption_ready = excluded.decryption_ready,
        rto_ms = excluded.rto_ms,
        gaps_json = excluded.gaps_json";

const BACKUP_DRILL_COLUMNS: &str = "drill_id, tool_kind, repo_label, started_at_ms, duration_ms,
    status, files_verified, blake3_matched, decryption_ready, rto_ms, gaps_json";

/// Persisted result of an opt-in sandboxed backup restore-drill run (`SCHEMA_V15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupDrillRunRecord {
    /// Unique drill run identifier (PRIMARY KEY).
    pub drill_id: String,
    /// Backup tool identifier (`"restic"`, `"borg"`, `"kopia"`, `"time_machine"`, `"snapper"`, `"zfs"`).
    pub tool_kind: String,
    /// Repository label or sanitized target path.
    pub repo_label: String,
    /// Drill start timestamp in Unix epoch milliseconds.
    pub started_at_ms: i64,
    /// Total drill wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Outcome status (`"passed"`, `"partial"`, `"failed"`, `"dry_run"`).
    pub status: String,
    /// Number of sample files restored and verified inside the ephemeral sandbox.
    pub files_verified: u64,
    /// Number of restored sample files whose BLAKE3 digest matched or passed integrity check.
    pub blake3_matched: u64,
    /// Whether decryption credentials/key readiness passed without interactive prompts.
    pub decryption_ready: bool,
    /// Measured Recovery Time Objective (sample restore + verification latency) in milliseconds.
    pub rto_ms: u64,
    /// JSON array of detected gaps or warnings during the drill.
    pub gaps_json: String,
}

pub(crate) fn upsert_backup_drill_run(
    conn: &Connection,
    rec: &BackupDrillRunRecord,
) -> Result<(), StorageError> {
    let mut stmt = conn.prepare_cached(UPSERT_BACKUP_DRILL_SQL)?;
    stmt.execute(params![
        rec.drill_id,
        rec.tool_kind,
        rec.repo_label,
        rec.started_at_ms,
        u64_to_i64(rec.duration_ms),
        rec.status,
        u64_to_i64(rec.files_verified),
        u64_to_i64(rec.blake3_matched),
        i64::from(u8::from(rec.decryption_ready)),
        u64_to_i64(rec.rto_ms),
        rec.gaps_json,
    ])?;
    Ok(())
}

pub(crate) fn get_backup_drill_run(
    conn: &Connection,
    drill_id: &str,
) -> Result<Option<BackupDrillRunRecord>, StorageError> {
    let sql = format!(
        "SELECT {BACKUP_DRILL_COLUMNS}
         FROM backup_drill_runs
         WHERE drill_id = ?1"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(None),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    Ok(stmt
        .query_row(params![drill_id], map_backup_drill_row)
        .optional()?)
}

pub(crate) fn list_backup_drill_runs(
    conn: &Connection,
    tool_kind: Option<&str>,
    limit: usize,
) -> Result<Vec<BackupDrillRunRecord>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut out = Vec::new();
    match tool_kind {
        Some(tool) => {
            let sql = format!(
                "SELECT {BACKUP_DRILL_COLUMNS}
                 FROM backup_drill_runs
                 WHERE tool_kind = ?1
                 ORDER BY started_at_ms DESC, drill_id DESC
                 LIMIT ?2"
            );
            let mut stmt = match conn.prepare_cached(&sql) {
                Ok(stmt) => stmt,
                Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
                Err(err) => return Err(StorageError::Sqlite(err)),
            };
            let rows = stmt.query_map(params![tool, limit_i64], map_backup_drill_row)?;
            for row in rows {
                out.push(row?);
            }
        }
        None => {
            let sql = format!(
                "SELECT {BACKUP_DRILL_COLUMNS}
                 FROM backup_drill_runs
                 ORDER BY started_at_ms DESC, drill_id DESC
                 LIMIT ?1"
            );
            let mut stmt = match conn.prepare_cached(&sql) {
                Ok(stmt) => stmt,
                Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
                Err(err) => return Err(StorageError::Sqlite(err)),
            };
            let rows = stmt.query_map(params![limit_i64], map_backup_drill_row)?;
            for row in rows {
                out.push(row?);
            }
        }
    }
    Ok(out)
}

pub(crate) fn prune_backup_drill_runs_older_than(
    conn: &Connection,
    cutoff_ms: i64,
) -> Result<usize, StorageError> {
    let mut stmt =
        match conn.prepare_cached("DELETE FROM backup_drill_runs WHERE started_at_ms < ?1") {
            Ok(stmt) => stmt,
            Err(err) if is_missing_table_error(&err) => return Ok(0),
            Err(err) => return Err(StorageError::Sqlite(err)),
        };
    Ok(stmt.execute(params![cutoff_ms])?)
}

fn u64_to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn i64_to_u64(value: i64) -> u64 {
    u64::try_from(value.max(0)).unwrap_or(0)
}

fn map_backup_drill_row(row: &Row<'_>) -> rusqlite::Result<BackupDrillRunRecord> {
    let dec_ready: i64 = row.get(8)?;
    Ok(BackupDrillRunRecord {
        drill_id: row.get(0)?,
        tool_kind: row.get(1)?,
        repo_label: row.get(2)?,
        started_at_ms: row.get(3)?,
        duration_ms: i64_to_u64(row.get(4)?),
        status: row.get(5)?,
        files_verified: i64_to_u64(row.get(6)?),
        blake3_matched: i64_to_u64(row.get(7)?),
        decryption_ready: dec_ready != 0,
        rto_ms: i64_to_u64(row.get(9)?),
        gaps_json: row.get(10)?,
    })
}
