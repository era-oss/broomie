use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::is_missing_table_error;

const UPSERT_QUARANTINE_ENTRY_SQL: &str = "INSERT INTO quarantine_entries (
        id, original_path, quarantine_path, blake3_hex, size_bytes,
        unix_mode, reason, rule_id, severity, cipher_suite,
        nonce_hex, quarantined_at_ms, restored_at_ms, status
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
    ON CONFLICT(id) DO UPDATE SET
        original_path     = excluded.original_path,
        quarantine_path   = excluded.quarantine_path,
        blake3_hex        = excluded.blake3_hex,
        size_bytes        = excluded.size_bytes,
        unix_mode         = excluded.unix_mode,
        reason            = excluded.reason,
        rule_id           = excluded.rule_id,
        severity          = excluded.severity,
        cipher_suite      = excluded.cipher_suite,
        nonce_hex         = excluded.nonce_hex,
        quarantined_at_ms = excluded.quarantined_at_ms,
        restored_at_ms    = excluded.restored_at_ms,
        status            = excluded.status";

const QUARANTINE_ENTRY_COLUMNS: &str = "id, original_path, quarantine_path, blake3_hex,
    size_bytes, unix_mode, reason, rule_id, severity, cipher_suite,
    nonce_hex, quarantined_at_ms, restored_at_ms, status";

/// Persisted metadata for a file sealed inside the encrypted ChaCha20-Poly1305 quarantine vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntryRecord {
    /// Unique quarantine entry identifier (primary key).
    pub id: String,
    /// Original filesystem path prior to quarantine.
    pub original_path: String,
    /// Vault blob path (`.bqv`) inside Broomie's quarantine storage directory.
    pub quarantine_path: String,
    /// BLAKE3 hex digest of the original plaintext file.
    pub blake3_hex: String,
    /// Original plaintext file size in bytes.
    pub size_bytes: u64,
    /// Original POSIX mode bits (`0` on non-Unix platforms).
    pub unix_mode: u32,
    /// Human-readable reason / finding explanation.
    pub reason: String,
    /// Heuristic or signature rule identifier that flagged the file.
    pub rule_id: String,
    /// Finding severity (`"low"`, `"medium"`, `"high"`, `"critical"`).
    pub severity: String,
    /// AEAD cipher suite identifier (e.g. `"chacha20-poly1305"`).
    pub cipher_suite: String,
    /// Hex-encoded 96-bit base nonce used to encrypt the `.bqv` vault blob.
    pub nonce_hex: String,
    /// Quarantine timestamp in Unix epoch milliseconds.
    pub quarantined_at_ms: i64,
    /// Restore/purge timestamp in Unix epoch milliseconds, if transitioned.
    pub restored_at_ms: Option<i64>,
    /// Lifecycle status (`"quarantined"`, `"restored"`, `"purged"`).
    pub status: String,
}

pub(crate) fn upsert_quarantine_entry(
    conn: &Connection,
    rec: &QuarantineEntryRecord,
) -> Result<(), StorageError> {
    let size_i64 = i64::try_from(rec.size_bytes).unwrap_or(i64::MAX);
    let mode_i64 = i64::from(rec.unix_mode);
    let mut stmt = conn.prepare_cached(UPSERT_QUARANTINE_ENTRY_SQL)?;
    stmt.execute(params![
        rec.id,
        rec.original_path,
        rec.quarantine_path,
        rec.blake3_hex,
        size_i64,
        mode_i64,
        rec.reason,
        rec.rule_id,
        rec.severity,
        rec.cipher_suite,
        rec.nonce_hex,
        rec.quarantined_at_ms,
        rec.restored_at_ms,
        rec.status,
    ])?;
    Ok(())
}

pub(crate) fn get_quarantine_entry(
    conn: &Connection,
    id: &str,
) -> Result<Option<QuarantineEntryRecord>, StorageError> {
    let sql = format!(
        "SELECT {QUARANTINE_ENTRY_COLUMNS}
         FROM quarantine_entries
         WHERE id = ?1"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(None),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let record = stmt
        .query_row(params![id], map_quarantine_entry_row)
        .optional()?;
    Ok(record)
}

pub(crate) fn list_quarantine_entries(
    conn: &Connection,
    status_filter: Option<&str>,
    limit: usize,
) -> Result<Vec<QuarantineEntryRecord>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let status_f = status_filter.map(str::trim).filter(|s| !s.is_empty());

    let mut out = Vec::new();
    match status_f {
        Some(status) => {
            let sql = format!(
                "SELECT {QUARANTINE_ENTRY_COLUMNS}
                 FROM quarantine_entries
                 WHERE status = ?1
                 ORDER BY quarantined_at_ms DESC, id DESC
                 LIMIT ?2"
            );
            let mut stmt = match conn.prepare_cached(&sql) {
                Ok(stmt) => stmt,
                Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
                Err(err) => return Err(StorageError::Sqlite(err)),
            };
            let rows = stmt.query_map(params![status, limit_i64], map_quarantine_entry_row)?;
            for row in rows {
                out.push(row?);
            }
        }
        None => {
            let sql = format!(
                "SELECT {QUARANTINE_ENTRY_COLUMNS}
                 FROM quarantine_entries
                 ORDER BY quarantined_at_ms DESC, id DESC
                 LIMIT ?1"
            );
            let mut stmt = match conn.prepare_cached(&sql) {
                Ok(stmt) => stmt,
                Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
                Err(err) => return Err(StorageError::Sqlite(err)),
            };
            let rows = stmt.query_map(params![limit_i64], map_quarantine_entry_row)?;
            for row in rows {
                out.push(row?);
            }
        }
    }
    Ok(out)
}

pub(crate) fn mark_quarantine_status(
    conn: &Connection,
    id: &str,
    status: &str,
    restored_at_ms: Option<i64>,
) -> Result<bool, StorageError> {
    let mut stmt = conn.prepare_cached(
        "UPDATE quarantine_entries
         SET status = ?2,
             restored_at_ms = COALESCE(?3, restored_at_ms)
         WHERE id = ?1",
    )?;
    let updated = stmt.execute(params![id, status, restored_at_ms])?;
    Ok(updated > 0)
}

pub(crate) fn prune_non_quarantined_entries_before(
    conn: &Connection,
    cutoff_ms: i64,
) -> Result<usize, StorageError> {
    let mut stmt = match conn.prepare_cached(
        "DELETE FROM quarantine_entries
         WHERE status != 'quarantined'
           AND COALESCE(restored_at_ms, quarantined_at_ms) < ?1",
    ) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(0),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let deleted = stmt.execute(params![cutoff_ms])?;
    Ok(deleted)
}

fn map_quarantine_entry_row(row: &Row<'_>) -> rusqlite::Result<QuarantineEntryRecord> {
    let id: String = row.get(0)?;
    let original_path: String = row.get(1)?;
    let quarantine_path: String = row.get(2)?;
    let blake3_hex: String = row.get(3)?;
    let size_i64: i64 = row.get(4)?;
    let mode_i64: i64 = row.get(5)?;
    let reason: String = row.get(6)?;
    let rule_id: String = row.get(7)?;
    let severity: String = row.get(8)?;
    let cipher_suite: String = row.get(9)?;
    let nonce_hex: String = row.get(10)?;
    let quarantined_at_ms: i64 = row.get(11)?;
    let restored_at_ms: Option<i64> = row.get(12)?;
    let status: String = row.get(13)?;

    Ok(QuarantineEntryRecord {
        id,
        original_path,
        quarantine_path,
        blake3_hex,
        size_bytes: u64::try_from(size_i64).unwrap_or(0),
        unix_mode: u32::try_from(mode_i64).unwrap_or(0),
        reason,
        rule_id,
        severity,
        cipher_suite,
        nonce_hex,
        quarantined_at_ms,
        restored_at_ms,
        status,
    })
}
