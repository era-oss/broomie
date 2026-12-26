use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::install_traces::{format_utc_rfc3339, parse_utc_rfc3339};
use crate::is_missing_table_error;

const UPSERT_VAULT_ENTRY_SQL: &str = "INSERT INTO vault_entries (
        id, original_path, vault_path, size_bytes, blake3_hex,
        created_at, expires_at, watched_root, used_cow_clone
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
    ON CONFLICT(id) DO UPDATE SET
        original_path  = excluded.original_path,
        vault_path     = excluded.vault_path,
        size_bytes     = excluded.size_bytes,
        blake3_hex     = excluded.blake3_hex,
        created_at     = excluded.created_at,
        expires_at     = excluded.expires_at,
        watched_root   = excluded.watched_root,
        used_cow_clone = excluded.used_cow_clone";

macro_rules! vault_select_sql {
    ($suffix:literal) => {
        concat!(
            "SELECT id, original_path, vault_path, size_bytes, blake3_hex,
    created_at, expires_at, watched_root, used_cow_clone ",
            $suffix
        )
    };
}

const LIST_VAULT_ENTRIES_SQL: &str = vault_select_sql!(
    "FROM vault_entries
         ORDER BY created_at DESC, id DESC
         LIMIT ?1"
);
const LIST_VAULT_EVICTION_CANDIDATES_SQL: &str = vault_select_sql!(
    "FROM vault_entries
         ORDER BY created_at ASC, id ASC
         LIMIT ?1"
);
const GET_VAULT_ENTRY_SQL: &str = vault_select_sql!(
    "FROM vault_entries
         WHERE id = ?1"
);
const LIST_EXPIRED_VAULT_ENTRIES_SQL: &str = vault_select_sql!(
    "FROM vault_entries
         WHERE expires_at <= ?1
         ORDER BY expires_at ASC, id ASC"
);
const SUM_VAULT_BYTES_SQL: &str = "SELECT COALESCE(TOTAL(size_bytes), 0) FROM vault_entries";

/// Persisted metadata for an opt-in Copy-on-Write recovery vault entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultEntryRecord {
    /// Unique vault entry identifier (primary key).
    pub id: String,
    /// Original file path prior to cleanup.
    pub original_path: String,
    /// Backing file path inside the recovery vault directory.
    pub vault_path: String,
    /// Protected file size in bytes.
    pub size_bytes: u64,
    /// BLAKE3 digest hex string of the protected file contents.
    pub blake3_hex: String,
    /// UTC timestamp when the vault snapshot was created.
    pub created_at: DateTime<Utc>,
    /// UTC timestamp after which the entry is eligible for pruning.
    pub expires_at: DateTime<Utc>,
    /// Opt-in watched root directory containing `original_path`.
    pub watched_root: String,
    /// Whether the vault file was created via zero-copy CoW reflink clone.
    pub used_cow_clone: bool,
}

pub(crate) fn insert_vault_entry(
    conn: &Connection,
    rec: &VaultEntryRecord,
) -> Result<(), StorageError> {
    let size_i64 = i64::try_from(rec.size_bytes).unwrap_or(i64::MAX);
    let created_at_str = format_utc_rfc3339(rec.created_at);
    let expires_at_str = format_utc_rfc3339(rec.expires_at);
    let cow_i64 = i64::from(rec.used_cow_clone);

    let mut stmt = conn.prepare_cached(UPSERT_VAULT_ENTRY_SQL)?;
    stmt.execute(params![
        rec.id,
        rec.original_path,
        rec.vault_path,
        size_i64,
        rec.blake3_hex,
        created_at_str,
        expires_at_str,
        rec.watched_root,
        cow_i64,
    ])?;
    Ok(())
}

pub(crate) fn list_vault_entries(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<VaultEntryRecord>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = match conn.prepare_cached(LIST_VAULT_ENTRIES_SQL) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let rows = stmt.query_map(params![limit_i64], read_raw_vault_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(parse_raw_vault_entry(row?)?);
    }
    Ok(out)
}

pub(crate) fn sum_vault_bytes(conn: &Connection) -> Result<u64, StorageError> {
    let mut stmt = match conn.prepare_cached(SUM_VAULT_BYTES_SQL) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(0),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    stmt.query_row([], |row| {
        crate::snapshots::value_ref_to_u64(row.get_ref(0)?, 0, "total_vault_bytes")
    })
    .map_err(StorageError::from)
}

pub(crate) fn list_vault_eviction_candidates(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<VaultEntryRecord>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = match conn.prepare_cached(LIST_VAULT_EVICTION_CANDIDATES_SQL) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let rows = stmt.query_map(params![limit_i64], read_raw_vault_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(parse_raw_vault_entry(row?)?);
    }
    Ok(out)
}

pub(crate) fn get_vault_entry(
    conn: &Connection,
    id: &str,
) -> Result<Option<VaultEntryRecord>, StorageError> {
    let mut stmt = match conn.prepare_cached(GET_VAULT_ENTRY_SQL) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(None),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let raw = stmt.query_row(params![id], read_raw_vault_row).optional()?;
    raw.map(parse_raw_vault_entry).transpose()
}

pub(crate) fn delete_vault_entry(conn: &Connection, id: &str) -> Result<bool, StorageError> {
    let mut stmt = conn.prepare_cached("DELETE FROM vault_entries WHERE id = ?1")?;
    let deleted = stmt.execute(params![id])?;
    Ok(deleted > 0)
}

pub(crate) fn prune_expired_vault_entries(
    conn: &mut Connection,
    now: DateTime<Utc>,
) -> Result<Vec<VaultEntryRecord>, StorageError> {
    // Immediate transaction fails fast on read-only connections even when zero rows are expired.
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let now_str = format_utc_rfc3339(now);
    let mut expired = Vec::new();
    {
        let mut stmt = tx.prepare_cached(LIST_EXPIRED_VAULT_ENTRIES_SQL)?;
        let rows = stmt.query_map(params![&now_str], read_raw_vault_row)?;
        for row in rows {
            expired.push(parse_raw_vault_entry(row?)?);
        }
    }
    if !expired.is_empty() {
        let mut del_stmt = tx.prepare_cached("DELETE FROM vault_entries WHERE expires_at <= ?1")?;
        del_stmt.execute(params![&now_str])?;
    }
    tx.commit()?;
    Ok(expired)
}

struct RawVaultEntry {
    id: String,
    original_path: String,
    vault_path: String,
    size_bytes: i64,
    blake3_hex: String,
    created_at: String,
    expires_at: String,
    watched_root: String,
    used_cow_clone: i64,
}

fn read_raw_vault_row(row: &Row<'_>) -> rusqlite::Result<RawVaultEntry> {
    Ok(RawVaultEntry {
        id: row.get(0)?,
        original_path: row.get(1)?,
        vault_path: row.get(2)?,
        size_bytes: row.get(3)?,
        blake3_hex: row.get(4)?,
        created_at: row.get(5)?,
        expires_at: row.get(6)?,
        watched_root: row.get(7)?,
        used_cow_clone: row.get(8)?,
    })
}

fn parse_raw_vault_entry(raw: RawVaultEntry) -> Result<VaultEntryRecord, StorageError> {
    Ok(VaultEntryRecord {
        id: raw.id,
        original_path: raw.original_path,
        vault_path: raw.vault_path,
        size_bytes: u64::try_from(raw.size_bytes).unwrap_or(0),
        blake3_hex: raw.blake3_hex,
        created_at: parse_utc_rfc3339(&raw.created_at)?,
        expires_at: parse_utc_rfc3339(&raw.expires_at)?,
        watched_root: raw.watched_root,
        used_cow_clone: raw.used_cow_clone != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sum_vault_bytes_handles_total_exceeding_i64_max() {
        let conn = Connection::open_in_memory().unwrap_or_else(|e| panic!("open db: {e}"));
        conn.execute_batch(
            "CREATE TABLE vault_entries (
                id             TEXT PRIMARY KEY,
                original_path  TEXT NOT NULL,
                vault_path     TEXT NOT NULL,
                size_bytes     INTEGER NOT NULL,
                blake3_hex     TEXT NOT NULL,
                created_at     TEXT NOT NULL,
                expires_at     TEXT NOT NULL,
                watched_root   TEXT NOT NULL,
                used_cow_clone INTEGER NOT NULL DEFAULT 0
            );",
        )
        .unwrap_or_else(|e| panic!("create schema: {e}"));

        assert_eq!(
            sum_vault_bytes(&conn).unwrap_or_else(|e| panic!("empty sum: {e}")),
            0
        );

        let now = Utc::now();
        // Two entries each > i64::MAX / 2 so SUM(size_bytes) would overflow integer arithmetic
        // while TOTAL(size_bytes) promotes to REAL without overflowing.
        let half_plus = (i64::MAX as u64) / 2 + 1000;
        for id in ["entry-a", "entry-b"] {
            insert_vault_entry(
                &conn,
                &VaultEntryRecord {
                    id: id.to_string(),
                    original_path: format!("/tmp/{id}"),
                    vault_path: format!("/vault/{id}"),
                    size_bytes: half_plus,
                    blake3_hex: "00".repeat(32),
                    created_at: now,
                    expires_at: now + chrono::Duration::hours(1),
                    watched_root: "/tmp".to_string(),
                    used_cow_clone: false,
                },
            )
            .unwrap_or_else(|e| panic!("insert {id}: {e}"));
        }

        let total = sum_vault_bytes(&conn).unwrap_or_else(|e| panic!("sum vault bytes: {e}"));
        assert!(total > i64::MAX as u64);
    }
}
