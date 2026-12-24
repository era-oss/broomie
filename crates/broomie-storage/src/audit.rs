use chrono::{DateTime, Utc};
use rusqlite::{
    Connection, OptionalExtension, Row, TransactionBehavior, params, params_from_iter, types::Value,
};
use serde::{Deserialize, Serialize};

use crate::connection::{escape_like, push_filter_clause};
use crate::error::StorageError;
use crate::migrations::table_columns;
use crate::{is_missing_column_error, is_missing_table_error};

/// Fixed 32-byte all-zero hex anchor used as `prev_hash` for the first hash-chained audit entry.
pub const AUDIT_CHAIN_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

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

/// Full v13 audit ledger row including BLAKE3 hash-chain metadata and optional pre-mutation
/// snapshot reference JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLedgerEntry {
    /// Core audit record fields.
    pub record: AuditRecord,
    /// Hex-encoded BLAKE3 digest of the previous entry (or [`AUDIT_CHAIN_GENESIS_HASH`] / retention anchor).
    pub prev_hash: Option<String>,
    /// Hex-encoded BLAKE3 digest over the canonical fields of this entry.
    pub entry_hash: Option<String>,
    /// Optional JSON-serialized `SnapshotRef` linking this action to a pre-mutation snapshot.
    pub snapshot_ref: Option<String>,
}

/// Verification summary returned by [`crate::StorageDb::verify_audit_log_chain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainVerificationReport {
    /// `true` when every hash-chained entry and checkpoint anchor verified intact.
    pub valid: bool,
    /// Count of hash-chained entries successfully verified.
    pub verified_entries: usize,
    /// Count of legacy pre-v13 unhashed entries preceding the hash chain.
    pub legacy_unhashed_entries: usize,
    /// Row ID of the first entry where chain continuity or hash integrity failed.
    pub first_broken_id: Option<i64>,
    /// Human-readable reason describing the first detected integrity failure, if any.
    pub reason: Option<String>,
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

const AUDIT_LEDGER_COLUMNS: &str = "id, session_id, timestamp_ms, cleaner_id, path, size_bytes,
    deletion_mode, risk_level, outcome, error_msg, prev_hash, entry_hash, snapshot_ref";

const INSERT_AUDIT_WITH_HASH_SQL: &str = "INSERT INTO audit_logs (
            id, session_id, timestamp_ms, cleaner_id, path, size_bytes,
            deletion_mode, risk_level, outcome, error_msg, prev_hash, entry_hash, snapshot_ref
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)";

#[derive(Debug, Clone)]
pub(crate) struct AuditChainState {
    pub(crate) anchor_after_id: i64,
    pub(crate) anchor_hash: String,
    pub(crate) pruned_hashed_rows: i64,
    pub(crate) head_id: i64,
    pub(crate) head_hash: String,
}

impl Default for AuditChainState {
    fn default() -> Self {
        Self {
            anchor_after_id: 0,
            anchor_hash: AUDIT_CHAIN_GENESIS_HASH.to_string(),
            pruned_hashed_rows: 0,
            head_id: 0,
            head_hash: AUDIT_CHAIN_GENESIS_HASH.to_string(),
        }
    }
}

/// Computes the deterministic canonical BLAKE3 hex digest for a single `audit_logs` row.
///
/// Every column of the row is length-prefixed with an explicit domain separator so that
/// modifying any field (or omitting/altering `Option` values) alters the digest.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn compute_audit_entry_hash(
    prev_hash: &str,
    id: i64,
    session_id: &str,
    timestamp_ms: i64,
    cleaner_id: &str,
    path: &str,
    size_bytes: i64,
    deletion_mode: &str,
    risk_level: &str,
    outcome: &str,
    error_msg: Option<&str>,
    snapshot_ref: Option<&str>,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"broomie-audit-ledger-v1\0");
    update_len_prefixed_str(&mut hasher, prev_hash);
    hasher.update(&id.to_le_bytes());
    update_len_prefixed_str(&mut hasher, session_id);
    hasher.update(&timestamp_ms.to_le_bytes());
    update_len_prefixed_str(&mut hasher, cleaner_id);
    update_len_prefixed_str(&mut hasher, path);
    hasher.update(&size_bytes.to_le_bytes());
    update_len_prefixed_str(&mut hasher, deletion_mode);
    update_len_prefixed_str(&mut hasher, risk_level);
    update_len_prefixed_str(&mut hasher, outcome);
    update_opt_len_prefixed_str(&mut hasher, error_msg);
    update_opt_len_prefixed_str(&mut hasher, snapshot_ref);
    hasher.finalize().to_hex().to_string()
}

fn update_len_prefixed_str(hasher: &mut blake3::Hasher, value: &str) {
    let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    hasher.update(value.as_bytes());
}

fn update_opt_len_prefixed_str(hasher: &mut blake3::Hasher, value: Option<&str>) {
    match value {
        None => {
            hasher.update(&[0u8]);
        }
        Some(text) => {
            hasher.update(&[1u8]);
            update_len_prefixed_str(hasher, text);
        }
    }
}

pub(crate) fn ensure_chain_state_row(conn: &Connection) -> Result<(), StorageError> {
    conn.execute(
        "INSERT OR IGNORE INTO audit_chain_state (
            id, anchor_after_id, anchor_hash, pruned_hashed_rows, head_id, head_hash
         ) VALUES (1, 0, ?1, 0, 0, ?1)",
        params![AUDIT_CHAIN_GENESIS_HASH],
    )?;
    Ok(())
}

pub(crate) fn read_chain_state(conn: &Connection) -> Result<(AuditChainState, bool), StorageError> {
    match conn.query_row(
        "SELECT anchor_after_id, anchor_hash, pruned_hashed_rows, head_id, head_hash
         FROM audit_chain_state
         WHERE id = 1",
        [],
        |r| {
            Ok(AuditChainState {
                anchor_after_id: r.get(0)?,
                anchor_hash: r.get(1)?,
                pruned_hashed_rows: r.get(2)?,
                head_id: r.get(3)?,
                head_hash: r.get(4)?,
            })
        },
    ) {
        Ok(state) => Ok((state, true)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok((AuditChainState::default(), false)),
        Err(err) if is_missing_table_error(&err) => Ok((AuditChainState::default(), false)),
        Err(err) => Err(StorageError::Sqlite(err)),
    }
}

pub(crate) fn insert_audit(
    conn: &mut Connection,
    record: &AuditRecord,
    snapshot_ref: Option<&str>,
) -> Result<i64, StorageError> {
    let ids = insert_audits_batch_with_snapshots(conn, &[(record, snapshot_ref)])?;
    ids.into_iter()
        .next()
        .ok_or_else(|| StorageError::DataCorruption("audit insert returned no row id".to_string()))
}

pub(crate) fn insert_audits_batch(
    conn: &mut Connection,
    records: &[AuditRecord],
) -> Result<Vec<i64>, StorageError> {
    if records.is_empty() {
        return Ok(Vec::new());
    }
    let items: Vec<(&AuditRecord, Option<&str>)> = records.iter().map(|r| (r, None)).collect();
    insert_audits_batch_with_snapshots(conn, &items)
}

pub(crate) fn insert_audits_batch_with_snapshots(
    conn: &mut Connection,
    records: &[(&AuditRecord, Option<&str>)],
) -> Result<Vec<i64>, StorageError> {
    if records.is_empty() {
        return Ok(Vec::new());
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    ensure_chain_state_row(&tx)?;
    let (state, _) = read_chain_state(&tx)?;

    let latest_row: Option<(i64, Option<String>)> = tx
        .query_row(
            "SELECT id, entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let max_existing_id = latest_row.as_ref().map_or(0, |(id, _)| *id);

    let mut prev_hash = match latest_row {
        None => {
            if state.head_id > state.anchor_after_id {
                return Err(StorageError::DataCorruption(format!(
                    "audit_logs is missing expected chain head id {}",
                    state.head_id
                )));
            }
            state.anchor_hash.clone()
        }
        Some((last_id, Some(last_hash))) => {
            if state.head_id > state.anchor_after_id
                && (last_id != state.head_id || last_hash != state.head_hash)
            {
                return Err(StorageError::DataCorruption(format!(
                    "audit_logs chain head mismatch (expected id {}, found id {last_id})",
                    state.head_id
                )));
            }
            last_hash
        }
        Some((last_id, None)) => {
            let has_hashed_rows: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM audit_logs WHERE entry_hash IS NOT NULL)",
                [],
                |row| row.get(0),
            )?;
            if has_hashed_rows || state.head_id > state.anchor_after_id {
                return Err(StorageError::DataCorruption(format!(
                    "unhashed audit_logs row id {last_id} follows hash-chained entries"
                )));
            }
            state.anchor_hash.clone()
        }
    };

    let seq_id: i64 = tx
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = 'audit_logs'",
            [],
            |row| row.get(0),
        )
        .optional()
        .or_else(|err| {
            if is_missing_table_error(&err) {
                Ok(None)
            } else {
                Err(err)
            }
        })?
        .unwrap_or(0);
    let mut last_id = seq_id
        .max(max_existing_id)
        .max(state.head_id)
        .max(state.anchor_after_id);

    let mut ids = Vec::with_capacity(records.len());
    {
        let mut insert_stmt = tx.prepare_cached(INSERT_AUDIT_WITH_HASH_SQL)?;
        for (record, snapshot_ref) in records {
            let id = last_id.checked_add(1).ok_or_else(|| {
                StorageError::DataCorruption("audit_logs row id overflow".to_string())
            })?;
            let ts_ms = record.timestamp.timestamp_millis();
            let size_i64 = i64::try_from(record.size_bytes).unwrap_or(i64::MAX);
            let entry_hash = compute_audit_entry_hash(
                &prev_hash,
                id,
                &record.session_id,
                ts_ms,
                &record.cleaner_id,
                &record.path,
                size_i64,
                &record.deletion_mode,
                &record.risk_level,
                &record.outcome,
                record.error_msg.as_deref(),
                *snapshot_ref,
            );
            insert_stmt.execute(params![
                id,
                record.session_id,
                ts_ms,
                record.cleaner_id,
                record.path,
                size_i64,
                record.deletion_mode,
                record.risk_level,
                record.outcome,
                record.error_msg,
                prev_hash,
                entry_hash,
                *snapshot_ref,
            ])?;
            prev_hash = entry_hash;
            last_id = id;
            ids.push(id);
        }
    }

    tx.execute(
        "UPDATE audit_chain_state SET head_id = ?1, head_hash = ?2 WHERE id = 1",
        params![last_id, prev_hash],
    )?;
    tx.commit()?;
    Ok(ids)
}

pub(crate) fn verify_audit_log_chain(
    conn: &Connection,
) -> Result<AuditChainVerificationReport, StorageError> {
    conn.execute_batch("BEGIN DEFERRED")?;
    let res = verify_audit_log_chain_in_tx(conn);
    conn.execute_batch("ROLLBACK").ok();
    res
}

fn verify_audit_log_chain_in_tx(
    conn: &Connection,
) -> Result<AuditChainVerificationReport, StorageError> {
    let cols = table_columns(conn, "audit_logs")?;
    if cols.is_empty() {
        return Ok(AuditChainVerificationReport {
            valid: true,
            verified_entries: 0,
            legacy_unhashed_entries: 0,
            first_broken_id: None,
            reason: None,
        });
    }

    if !cols.contains("prev_hash") || !cols.contains("entry_hash") {
        let legacy_count_i64: i64 =
            conn.query_row("SELECT COUNT(*) FROM audit_logs", [], |row| row.get(0))?;
        return Ok(AuditChainVerificationReport {
            valid: true,
            verified_entries: 0,
            legacy_unhashed_entries: usize::try_from(legacy_count_i64).unwrap_or(0),
            first_broken_id: None,
            reason: None,
        });
    }

    let (state, has_state_row) = read_chain_state(conn)?;
    let mut expected_prev = state.anchor_hash.clone();
    let mut saw_hashed =
        state.pruned_hashed_rows > 0 || state.anchor_hash != AUDIT_CHAIN_GENESIS_HASH;
    let mut verified_entries = 0usize;
    let mut legacy_unhashed_entries = 0usize;
    let mut last_hashed_id: Option<i64> = None;

    let snapshot_col = if cols.contains("snapshot_ref") {
        "snapshot_ref"
    } else {
        "NULL AS snapshot_ref"
    };
    let sql = format!(
        "SELECT id, session_id, timestamp_ms, cleaner_id, path, size_bytes,
                deletion_mode, risk_level, outcome, error_msg, prev_hash, entry_hash, {snapshot_col}
         FROM audit_logs
         ORDER BY id ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;

    while let Some(row) = rows.next()? {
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
        let prev_hash: Option<String> = row.get(10)?;
        let entry_hash: Option<String> = row.get(11)?;
        let snapshot_ref: Option<String> = row.get(12)?;

        match (prev_hash, entry_hash) {
            (None, None) => {
                if saw_hashed {
                    return Ok(AuditChainVerificationReport {
                        valid: false,
                        verified_entries,
                        legacy_unhashed_entries,
                        first_broken_id: Some(id),
                        reason: Some(format!(
                            "unhashed audit_logs entry at id {id} appeared after hash-chained rows"
                        )),
                    });
                }
                legacy_unhashed_entries += 1;
            }
            (Some(_), None) | (None, Some(_)) => {
                return Ok(AuditChainVerificationReport {
                    valid: false,
                    verified_entries,
                    legacy_unhashed_entries,
                    first_broken_id: Some(id),
                    reason: Some(format!(
                        "incomplete hash-chain metadata at audit_logs id {id}"
                    )),
                });
            }
            (Some(row_prev), Some(row_hash)) => {
                if saw_hashed && id <= state.anchor_after_id {
                    return Ok(AuditChainVerificationReport {
                        valid: false,
                        verified_entries,
                        legacy_unhashed_entries,
                        first_broken_id: Some(id),
                        reason: Some(format!(
                            "audit_logs id {id} precedes retention checkpoint anchor id {}",
                            state.anchor_after_id
                        )),
                    });
                }
                saw_hashed = true;
                if row_prev != expected_prev {
                    return Ok(AuditChainVerificationReport {
                        valid: false,
                        verified_entries,
                        legacy_unhashed_entries,
                        first_broken_id: Some(id),
                        reason: Some(format!(
                            "prev_hash mismatch at audit_logs id {id}: expected {expected_prev}, got {row_prev}"
                        )),
                    });
                }
                let recomputed = compute_audit_entry_hash(
                    &row_prev,
                    id,
                    &session_id,
                    ts_ms,
                    &cleaner_id,
                    &path,
                    size_i64,
                    &deletion_mode,
                    &risk_level,
                    &outcome,
                    error_msg.as_deref(),
                    snapshot_ref.as_deref(),
                );
                if row_hash != recomputed {
                    return Ok(AuditChainVerificationReport {
                        valid: false,
                        verified_entries,
                        legacy_unhashed_entries,
                        first_broken_id: Some(id),
                        reason: Some(format!(
                            "entry_hash mismatch at audit_logs id {id}: expected {recomputed}, got {row_hash}"
                        )),
                    });
                }
                expected_prev = row_hash;
                last_hashed_id = Some(id);
                verified_entries += 1;
            }
        }
    }

    if has_state_row
        && state.head_id > state.anchor_after_id
        && (last_hashed_id != Some(state.head_id) || expected_prev != state.head_hash)
    {
        return Ok(AuditChainVerificationReport {
            valid: false,
            verified_entries,
            legacy_unhashed_entries,
            first_broken_id: Some(state.head_id),
            reason: Some(format!(
                "audit_logs chain head mismatch: expected tail id {} ({}), observed {:?} ({expected_prev})",
                state.head_id, state.head_hash, last_hashed_id
            )),
        });
    }

    Ok(AuditChainVerificationReport {
        valid: true,
        verified_entries,
        legacy_unhashed_entries,
        first_broken_id: None,
        reason: None,
    })
}

pub(crate) fn get_audit_snapshot_ref(
    conn: &Connection,
    id: i64,
) -> Result<Option<String>, StorageError> {
    let mut stmt = match conn.prepare_cached("SELECT snapshot_ref FROM audit_logs WHERE id = ?1") {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) || is_missing_column_error(&err) => {
            return Ok(None);
        }
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let val: Option<Option<String>> = stmt.query_row(params![id], |row| row.get(0)).optional()?;
    Ok(val.flatten())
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

pub(crate) fn query_audit_ledger_entries(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<AuditLedgerEntry>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let sql = format!(
        "SELECT {AUDIT_LEDGER_COLUMNS}
         FROM audit_logs
         ORDER BY timestamp_ms DESC, id DESC
         LIMIT ?1"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) if is_missing_column_error(&err) => {
            return query_audit_logs(conn, limit).map(|rows| {
                rows.into_iter()
                    .map(|record| AuditLedgerEntry {
                        record,
                        prev_hash: None,
                        entry_hash: None,
                        snapshot_ref: None,
                    })
                    .collect()
            });
        }
        Err(err) => return Err(StorageError::Sqlite(err)),
    };

    let rows = stmt.query_map(params![limit_i64], map_audit_ledger_row)?;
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
    query_audit_rows_filtered(
        conn,
        AUDIT_LOG_COLUMNS,
        filter,
        limit,
        offset,
        map_audit_row,
    )
}

pub(crate) fn query_audit_ledger_entries_filtered(
    conn: &Connection,
    filter: &AuditLogFilter,
    limit: usize,
    offset: usize,
) -> Result<Vec<AuditLedgerEntry>, StorageError> {
    match query_audit_rows_filtered(
        conn,
        AUDIT_LEDGER_COLUMNS,
        filter,
        limit,
        offset,
        map_audit_ledger_row,
    ) {
        Ok(rows) => Ok(rows),
        Err(StorageError::Sqlite(err)) if is_missing_column_error(&err) => {
            query_audit_logs_filtered(conn, filter, limit, offset).map(|rows| {
                rows.into_iter()
                    .map(|record| AuditLedgerEntry {
                        record,
                        prev_hash: None,
                        entry_hash: None,
                        snapshot_ref: None,
                    })
                    .collect()
            })
        }
        Err(err) => Err(err),
    }
}

fn query_audit_rows_filtered<T, F>(
    conn: &Connection,
    columns: &str,
    filter: &AuditLogFilter,
    limit: usize,
    offset: usize,
    mapper: F,
) -> Result<Vec<T>, StorageError>
where
    F: FnMut(&Row<'_>) -> rusqlite::Result<T>,
{
    if limit == 0 {
        return Ok(Vec::new());
    }
    if let (Some(since), Some(until)) = (filter.since, filter.until)
        && since > until
    {
        return Ok(Vec::new());
    }

    let mut sql = format!("SELECT {columns} FROM audit_logs WHERE 1=1");
    let mut bind_values = Vec::new();
    append_audit_filter_clauses(&mut sql, &mut bind_values, filter);

    let limit_idx = bind_values.len() + 1;
    let offset_idx = bind_values.len() + 2;
    sql.push_str(&format!(
        " ORDER BY timestamp_ms DESC, id DESC LIMIT ?{limit_idx} OFFSET ?{offset_idx}"
    ));
    bind_values.push(Value::Integer(i64::try_from(limit).unwrap_or(i64::MAX)));
    bind_values.push(Value::Integer(i64::try_from(offset).unwrap_or(i64::MAX)));

    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };

    let rows = stmt.query_map(params_from_iter(bind_values.iter()), mapper)?;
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

    let mut stmt = match conn.prepare_cached(&sql) {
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

fn map_audit_ledger_row(row: &Row<'_>) -> rusqlite::Result<AuditLedgerEntry> {
    let record = map_audit_row(row)?;
    let prev_hash: Option<String> = row.get(10)?;
    let entry_hash: Option<String> = row.get(11)?;
    let snapshot_ref: Option<String> = row.get(12)?;
    Ok(AuditLedgerEntry {
        record,
        prev_hash,
        entry_hash,
        snapshot_ref,
    })
}
