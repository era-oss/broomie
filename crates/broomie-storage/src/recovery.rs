use chrono::{DateTime, Utc};
use rusqlite::{
    Connection, OptionalExtension, Row, TransactionBehavior, params, params_from_iter, types::Value,
};
use serde::{Deserialize, Serialize};

use crate::connection::{escape_like, push_filter_clause};
use crate::error::StorageError;
use crate::{is_missing_column_error, is_missing_table_error};

const UPSERT_RECOVERY_SESSION_SQL: &str = "INSERT INTO recovery_sessions (
        id, source_path, source_kind, filesystem, scan_mode,
        tier_mask, total_bytes, scanned_bytes, status,
        bad_ranges_json, candidate_count, created_at_ms, updated_at_ms,
        last_scanned_offset
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
    ON CONFLICT(id) DO UPDATE SET
        source_path         = excluded.source_path,
        source_kind         = excluded.source_kind,
        filesystem          = excluded.filesystem,
        scan_mode           = excluded.scan_mode,
        tier_mask           = excluded.tier_mask,
        total_bytes         = excluded.total_bytes,
        scanned_bytes       = excluded.scanned_bytes,
        status              = excluded.status,
        bad_ranges_json     = excluded.bad_ranges_json,
        candidate_count     = MAX(recovery_sessions.candidate_count, excluded.candidate_count),
        created_at_ms       = recovery_sessions.created_at_ms,
        updated_at_ms       = excluded.updated_at_ms,
        last_scanned_offset = excluded.last_scanned_offset";

const SELECT_CANDIDATE_COLUMNS: &str = "id, session_id, tier, offset, extents_json, size_bytes,
    kind, category, original_name, virtual_path,
    validation_level, recoverability, intact_pct, timestamps_json";

const SQLITE_IN_CHUNK_SIZE: usize = 500;

/// Persisted metadata and progress state for a file recovery or disk imaging session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySessionRecord {
    /// Unique session identifier (primary key).
    pub id: String,
    /// Source block device, mount path, or disk image path.
    pub source_path: String,
    /// Source kind (`"Volume"` or `"Image"`).
    pub source_kind: String,
    /// Detected or specified filesystem name (e.g. `"ext4"`, `"ntfs"`, `"apfs"`, `"raw"`).
    pub filesystem: String,
    /// Scan mode (`"UnusedOnly"` or `"FullRaw"`).
    pub scan_mode: String,
    /// Bitmask of enabled recovery tiers (`1..=4`).
    pub tier_mask: u32,
    /// Total size of the scan or image target in bytes.
    pub total_bytes: u64,
    /// Bytes scanned or imaged so far.
    pub scanned_bytes: u64,
    /// Current session status (`"Running"`, `"Paused"`, `"Completed"`, `"Cancelled"`, or `"Failed"`).
    pub status: String,
    /// JSON array of unreadable or bad-sector ranges.
    pub bad_ranges_json: String,
    /// Total number of persisted candidate records for this session.
    pub candidate_count: u64,
    /// UTC timestamp when the session was created.
    pub created_at: DateTime<Utc>,
    /// UTC timestamp when the session was last updated.
    pub updated_at: DateTime<Utc>,
    /// Last byte offset scanned so far (used for incremental resume).
    #[serde(default)]
    pub last_scanned_offset: u64,
}

/// A single recoverable file candidate discovered during a recovery session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryCandidateRecord {
    /// Database row ID (`None` before insertion).
    pub id: Option<i64>,
    /// Owning recovery session ID.
    pub session_id: String,
    /// Discovery tier (`1..=4`).
    pub tier: u8,
    /// Starting byte offset on the volume or disk image.
    pub offset: u64,
    /// JSON array of extent ranges.
    pub extents_json: String,
    /// Estimated or exact file size in bytes.
    pub size_bytes: u64,
    /// File kind / format identifier (e.g. `"jpg"`, `"pdf"`, `"sqlite"`).
    pub kind: String,
    /// High-level file category (e.g. `"Images"`, `"Documents"`, `"Archives"`).
    pub category: String,
    /// Original filename if recovered from filesystem metadata.
    pub original_name: Option<String>,
    /// Reconstructed virtual path if available.
    pub virtual_path: Option<String>,
    /// Validation level (e.g. `"HeaderOnly"`, `"ParsedStructure"`, `"ChecksumVerified"`).
    pub validation_level: String,
    /// Recoverability classification (`"High"`, `"Partial"`, `"Overwritten"`, `"TrimSuspected"`, `"Unverified"`).
    pub recoverability: String,
    /// Estimated intact percentage (`0..=100`), if known.
    pub intact_pct: Option<u8>,
    /// JSON object storing recovered file timestamps.
    pub timestamps_json: String,
}

/// Query filter parameters for listing persisted recovery candidates.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryCandidateFilter {
    /// Filter by discovery tier (`1..=4`).
    pub tier: Option<u8>,
    /// Filter by exact file category.
    pub category: Option<String>,
    /// Filter by exact recoverability classification.
    pub recoverability: Option<String>,
    /// Filter by exact validation level.
    pub validation_level: Option<String>,
    /// Filter by exact file kind.
    pub kind: Option<String>,
    /// Minimum file size in bytes (inclusive).
    pub min_size_bytes: Option<u64>,
    /// Case-insensitive substring matched against `original_name` or `virtual_path`.
    pub search: Option<String>,
}

pub(crate) fn upsert_recovery_session(
    conn: &Connection,
    session: &RecoverySessionRecord,
) -> Result<(), StorageError> {
    let tier_mask_i64 = i64::from(session.tier_mask);
    let total_bytes_i64 = i64::try_from(session.total_bytes).unwrap_or(i64::MAX);
    let scanned_bytes_i64 = i64::try_from(session.scanned_bytes).unwrap_or(i64::MAX);
    let candidate_count_i64 = i64::try_from(session.candidate_count).unwrap_or(i64::MAX);
    let created_at_ms = session.created_at.timestamp_millis();
    let updated_at_ms = session.updated_at.timestamp_millis();
    let last_scanned_offset_i64 = i64::try_from(session.last_scanned_offset).unwrap_or(i64::MAX);

    let mut stmt = conn.prepare_cached(UPSERT_RECOVERY_SESSION_SQL)?;
    stmt.execute(params![
        session.id,
        session.source_path,
        session.source_kind,
        session.filesystem,
        session.scan_mode,
        tier_mask_i64,
        total_bytes_i64,
        scanned_bytes_i64,
        session.status,
        session.bad_ranges_json,
        candidate_count_i64,
        created_at_ms,
        updated_at_ms,
        last_scanned_offset_i64,
    ])?;
    Ok(())
}

pub(crate) fn update_recovery_session_status(
    conn: &Connection,
    session_id: &str,
    status: &str,
    last_scanned_offset: Option<u64>,
    updated_at_ms: i64,
) -> Result<(), StorageError> {
    let offset_i64 = last_scanned_offset.map(|v| i64::try_from(v).unwrap_or(i64::MAX));
    let mut stmt = conn.prepare_cached(
        "UPDATE recovery_sessions
         SET status = ?2,
             last_scanned_offset = COALESCE(?3, last_scanned_offset),
             updated_at_ms = ?4
         WHERE id = ?1",
    )?;
    stmt.execute(params![session_id, status, offset_i64, updated_at_ms])?;
    Ok(())
}

pub(crate) fn select_recovery_session(
    conn: &Connection,
    id: &str,
) -> Result<Option<RecoverySessionRecord>, StorageError> {
    let (mut stmt, has_offset_col) = match conn.prepare_cached(
        "SELECT id, source_path, source_kind, filesystem, scan_mode,
                tier_mask, total_bytes, scanned_bytes, status,
                bad_ranges_json, candidate_count, created_at_ms, updated_at_ms,
                last_scanned_offset
         FROM recovery_sessions
         WHERE id = ?1",
    ) {
        Ok(stmt) => (stmt, true),
        Err(err) if is_missing_table_error(&err) => return Ok(None),
        Err(err) if is_missing_column_error(&err) => {
            let legacy = match conn.prepare_cached(
                "SELECT id, source_path, source_kind, filesystem, scan_mode,
                        tier_mask, total_bytes, scanned_bytes, status,
                        bad_ranges_json, candidate_count, created_at_ms, updated_at_ms
                 FROM recovery_sessions
                 WHERE id = ?1",
            ) {
                Ok(stmt) => stmt,
                Err(e) if is_missing_table_error(&e) => return Ok(None),
                Err(e) => return Err(StorageError::Sqlite(e)),
            };
            (legacy, false)
        }
        Err(err) => return Err(StorageError::Sqlite(err)),
    };

    let record = stmt
        .query_row(params![id], |row| map_session_row(row, has_offset_col))
        .optional()?;
    Ok(record)
}

pub(crate) fn select_recovery_sessions(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<RecoverySessionRecord>, StorageError> {
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let (mut stmt, has_offset_col) = match conn.prepare_cached(
        "SELECT id, source_path, source_kind, filesystem, scan_mode,
                tier_mask, total_bytes, scanned_bytes, status,
                bad_ranges_json, candidate_count, created_at_ms, updated_at_ms,
                last_scanned_offset
         FROM recovery_sessions
         ORDER BY updated_at_ms DESC, created_at_ms DESC, id DESC
         LIMIT ?1",
    ) {
        Ok(stmt) => (stmt, true),
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) if is_missing_column_error(&err) => {
            let legacy = match conn.prepare_cached(
                "SELECT id, source_path, source_kind, filesystem, scan_mode,
                        tier_mask, total_bytes, scanned_bytes, status,
                        bad_ranges_json, candidate_count, created_at_ms, updated_at_ms
                 FROM recovery_sessions
                 ORDER BY updated_at_ms DESC, created_at_ms DESC, id DESC
                 LIMIT ?1",
            ) {
                Ok(stmt) => stmt,
                Err(e) if is_missing_table_error(&e) => return Ok(Vec::new()),
                Err(e) => return Err(StorageError::Sqlite(e)),
            };
            (legacy, false)
        }
        Err(err) => return Err(StorageError::Sqlite(err)),
    };

    let rows = stmt.query_map(params![limit_i64], |row| {
        map_session_row(row, has_offset_col)
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn delete_recovery_session(
    conn: &mut Connection,
    id: &str,
) -> Result<bool, StorageError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // Explicit child deletion guarantees cascade cleanup even when foreign_keys pragma is off.
    match tx.execute(
        "DELETE FROM recovery_candidates WHERE session_id = ?1",
        params![id],
    ) {
        Ok(_) => {}
        Err(err) if is_missing_table_error(&err) => return Ok(false),
        Err(err) => return Err(StorageError::Sqlite(err)),
    }
    let deleted = match tx.execute("DELETE FROM recovery_sessions WHERE id = ?1", params![id]) {
        Ok(n) => n,
        Err(err) if is_missing_table_error(&err) => return Ok(false),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    tx.commit()?;
    Ok(deleted > 0)
}

pub(crate) fn insert_recovery_candidates(
    conn: &mut Connection,
    session_id: &str,
    candidates: &[RecoveryCandidateRecord],
) -> Result<Vec<i64>, StorageError> {
    if candidates.is_empty() {
        return Ok(Vec::new());
    }

    let now_ms = Utc::now().timestamp_millis();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut inserted_ids = Vec::with_capacity(candidates.len());
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO recovery_candidates (
                session_id, tier, offset, extents_json, size_bytes,
                kind, category, original_name, virtual_path,
                validation_level, recoverability, intact_pct, timestamps_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        )?;
        for candidate in candidates {
            let tier_i64 = i64::from(candidate.tier);
            let offset_i64 = i64::try_from(candidate.offset).unwrap_or(i64::MAX);
            let size_i64 = i64::try_from(candidate.size_bytes).unwrap_or(i64::MAX);
            let intact_pct_i64 = candidate.intact_pct.map(i64::from);

            stmt.execute(params![
                session_id,
                tier_i64,
                offset_i64,
                candidate.extents_json,
                size_i64,
                candidate.kind,
                candidate.category,
                candidate.original_name,
                candidate.virtual_path,
                candidate.validation_level,
                candidate.recoverability,
                intact_pct_i64,
                candidate.timestamps_json,
            ])?;
            inserted_ids.push(tx.last_insert_rowid());
        }
    }

    let added_i64 = i64::try_from(candidates.len()).unwrap_or(i64::MAX);
    {
        let mut update_stmt = tx.prepare_cached(
            "UPDATE recovery_sessions
             SET candidate_count = candidate_count + ?3,
                 updated_at_ms = ?2
             WHERE id = ?1",
        )?;
        update_stmt.execute(params![session_id, now_ms, added_i64])?;
    }
    tx.commit()?;
    Ok(inserted_ids)
}

pub(crate) fn select_recovery_candidates(
    conn: &Connection,
    session_id: &str,
    filter: &RecoveryCandidateFilter,
    limit: usize,
    offset: usize,
) -> Result<Vec<RecoveryCandidateRecord>, StorageError> {
    select_recovery_candidates_inner(
        conn,
        session_id,
        filter,
        CandidatePagination::Offset { limit, offset },
    )
}

pub(crate) fn select_recovery_candidates_keyset(
    conn: &Connection,
    session_id: &str,
    filter: &RecoveryCandidateFilter,
    after_id: Option<i64>,
    limit: usize,
) -> Result<Vec<RecoveryCandidateRecord>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    select_recovery_candidates_inner(
        conn,
        session_id,
        filter,
        CandidatePagination::Keyset { after_id, limit },
    )
}

#[derive(Clone, Copy)]
enum CandidatePagination {
    Offset { limit: usize, offset: usize },
    Keyset { after_id: Option<i64>, limit: usize },
}

fn fts5_search_query(search: &str) -> Option<String> {
    if search.is_empty() || search.chars().any(|ch| ch == '\0' || ch.is_control()) {
        return None;
    }
    let tokens: Vec<String> = search
        .split_whitespace()
        .filter(|tok| tok.chars().count() >= 3)
        .map(|tok| format!("\"{}\"", tok.replace('"', "\"\"")))
        .collect();
    if tokens.is_empty() {
        return None;
    }
    Some(tokens.join(" AND "))
}

fn build_recovery_candidates_query(
    session_id: &str,
    filter: &RecoveryCandidateFilter,
    pagination: CandidatePagination,
    allow_fts: bool,
) -> (String, Vec<Value>, bool) {
    let mut sql =
        format!("SELECT {SELECT_CANDIDATE_COLUMNS} FROM recovery_candidates WHERE session_id = ?1");
    let mut bind_values = vec![Value::Text(session_id.to_string())];

    if let Some(tier) = filter.tier {
        push_filter_clause(
            &mut sql,
            &mut bind_values,
            "tier =",
            Value::Integer(i64::from(tier)),
        );
    }
    if let Some(ref category) = filter.category {
        push_filter_clause(
            &mut sql,
            &mut bind_values,
            "category =",
            Value::Text(category.clone()),
        );
    }
    if let Some(ref recoverability) = filter.recoverability {
        push_filter_clause(
            &mut sql,
            &mut bind_values,
            "recoverability =",
            Value::Text(recoverability.clone()),
        );
    }
    if let Some(ref validation_level) = filter.validation_level {
        push_filter_clause(
            &mut sql,
            &mut bind_values,
            "validation_level =",
            Value::Text(validation_level.clone()),
        );
    }
    if let Some(ref kind) = filter.kind {
        push_filter_clause(
            &mut sql,
            &mut bind_values,
            "kind =",
            Value::Text(kind.clone()),
        );
    }
    if let Some(min_size) = filter.min_size_bytes {
        let min_i64 = i64::try_from(min_size).unwrap_or(i64::MAX);
        push_filter_clause(
            &mut sql,
            &mut bind_values,
            "size_bytes >=",
            Value::Integer(min_i64),
        );
    }
    let mut used_fts = false;
    if let Some(ref search) = filter.search
        && !search.is_empty()
    {
        if allow_fts && let Some(fts_query) = fts5_search_query(search) {
            let fts_idx = bind_values.len() + 1;
            sql.push_str(&format!(
                " AND id IN (SELECT rowid FROM recovery_candidates_fts WHERE recovery_candidates_fts MATCH ?{fts_idx})"
            ));
            bind_values.push(Value::Text(fts_query));
            used_fts = true;
        }
        let idx = bind_values.len() + 1;
        let pattern = format!("%{}%", escape_like(&search.to_lowercase()));
        sql.push_str(&format!(
            " AND (LOWER(COALESCE(original_name, '')) LIKE ?{idx} ESCAPE '\\' \
              OR LOWER(COALESCE(virtual_path, '')) LIKE ?{idx} ESCAPE '\\')"
        ));
        bind_values.push(Value::Text(pattern));
    }

    match pagination {
        CandidatePagination::Offset { limit, offset } => {
            let limit_idx = bind_values.len() + 1;
            let offset_idx = bind_values.len() + 2;
            sql.push_str(&format!(
                " ORDER BY id ASC LIMIT ?{limit_idx} OFFSET ?{offset_idx}"
            ));
            bind_values.push(Value::Integer(i64::try_from(limit).unwrap_or(i64::MAX)));
            bind_values.push(Value::Integer(i64::try_from(offset).unwrap_or(i64::MAX)));
        }
        CandidatePagination::Keyset { after_id, limit } => {
            if let Some(after) = after_id {
                let after_idx = bind_values.len() + 1;
                sql.push_str(&format!(" AND id > ?{after_idx}"));
                bind_values.push(Value::Integer(after));
            }
            let limit_idx = bind_values.len() + 1;
            sql.push_str(&format!(" ORDER BY id ASC LIMIT ?{limit_idx}"));
            bind_values.push(Value::Integer(i64::try_from(limit).unwrap_or(i64::MAX)));
        }
    }

    (sql, bind_values, used_fts)
}

fn select_recovery_candidates_inner(
    conn: &Connection,
    session_id: &str,
    filter: &RecoveryCandidateFilter,
    pagination: CandidatePagination,
) -> Result<Vec<RecoveryCandidateRecord>, StorageError> {
    let (sql, bind_values, used_fts) =
        build_recovery_candidates_query(session_id, filter, pagination, true);

    let (mut stmt, active_binds) = match conn.prepare_cached(&sql) {
        Ok(stmt) => (stmt, bind_values),
        Err(err) if used_fts && is_missing_table_error(&err) => {
            // Legacy V5-V8 read-only DBs lack `recovery_candidates_fts`; fall back to LIKE.
            let (fallback_sql, fallback_binds, _) =
                build_recovery_candidates_query(session_id, filter, pagination, false);
            let fallback_stmt = match conn.prepare_cached(&fallback_sql) {
                Ok(stmt) => stmt,
                Err(e) if is_missing_table_error(&e) => return Ok(Vec::new()),
                Err(e) => return Err(StorageError::Sqlite(e)),
            };
            (fallback_stmt, fallback_binds)
        }
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };

    let rows = stmt.query_map(params_from_iter(active_binds.iter()), map_candidate_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn select_recovery_candidates_by_ids(
    conn: &Connection,
    session_id: &str,
    ids: &[i64],
) -> Result<Vec<RecoveryCandidateRecord>, StorageError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    for chunk in ids.chunks(SQLITE_IN_CHUNK_SIZE) {
        let mut placeholders = String::new();
        let mut bind_values = Vec::with_capacity(chunk.len() + 1);
        bind_values.push(Value::Text(session_id.to_string()));
        for (i, &id) in chunk.iter().enumerate() {
            if i > 0 {
                placeholders.push_str(", ");
            }
            let param_idx = i + 2;
            placeholders.push_str(&format!("?{param_idx}"));
            bind_values.push(Value::Integer(id));
        }

        let sql = format!(
            "SELECT {SELECT_CANDIDATE_COLUMNS}
             FROM recovery_candidates
             WHERE session_id = ?1 AND id IN ({placeholders})
             ORDER BY id ASC"
        );
        let mut stmt = match conn.prepare(&sql) {
            Ok(stmt) => stmt,
            Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
            Err(err) => return Err(StorageError::Sqlite(err)),
        };
        let rows = stmt.query_map(params_from_iter(bind_values.iter()), map_candidate_row)?;
        for row in rows {
            out.push(row?);
        }
    }

    if ids.len() > SQLITE_IN_CHUNK_SIZE {
        out.sort_by_key(|c| c.id);
        out.dedup_by_key(|c| c.id);
    }
    Ok(out)
}

pub(crate) fn delete_finished_sessions_before(
    conn: &mut Connection,
    cutoff: DateTime<Utc>,
) -> Result<usize, StorageError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let deleted = delete_finished_sessions_before_conn(&tx, cutoff)?;
    tx.commit()?;
    Ok(deleted)
}

pub(crate) fn delete_finished_sessions_before_conn(
    conn: &Connection,
    cutoff: DateTime<Utc>,
) -> Result<usize, StorageError> {
    let cutoff_ms = cutoff.timestamp_millis();
    match conn.execute(
        "DELETE FROM recovery_candidates
         WHERE session_id IN (
             SELECT id FROM recovery_sessions
             WHERE status IN ('Completed', 'Cancelled', 'Failed')
               AND updated_at_ms < ?1
         )",
        params![cutoff_ms],
    ) {
        Ok(_) => {}
        Err(err) if is_missing_table_error(&err) => return Ok(0),
        Err(err) => return Err(StorageError::Sqlite(err)),
    }
    let deleted = match conn.execute(
        "DELETE FROM recovery_sessions
         WHERE status IN ('Completed', 'Cancelled', 'Failed')
           AND updated_at_ms < ?1",
        params![cutoff_ms],
    ) {
        Ok(n) => n,
        Err(err) if is_missing_table_error(&err) => return Ok(0),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    Ok(deleted)
}

fn map_session_row(row: &Row<'_>, has_offset_col: bool) -> rusqlite::Result<RecoverySessionRecord> {
    let id: String = row.get(0)?;
    let source_path: String = row.get(1)?;
    let source_kind: String = row.get(2)?;
    let filesystem: String = row.get(3)?;
    let scan_mode: String = row.get(4)?;
    let tier_mask_i64: i64 = row.get(5)?;
    let total_bytes_i64: i64 = row.get(6)?;
    let scanned_bytes_i64: i64 = row.get(7)?;
    let status: String = row.get(8)?;
    let bad_ranges_json: String = row.get(9)?;
    let candidate_count_i64: i64 = row.get(10)?;
    let created_at_ms: i64 = row.get(11)?;
    let updated_at_ms: i64 = row.get(12)?;
    let last_scanned_offset_i64: i64 = if has_offset_col { row.get(13)? } else { 0 };

    Ok(RecoverySessionRecord {
        id,
        source_path,
        source_kind,
        filesystem,
        scan_mode,
        tier_mask: u32::try_from(tier_mask_i64).unwrap_or(0),
        total_bytes: u64::try_from(total_bytes_i64).unwrap_or(0),
        scanned_bytes: u64::try_from(scanned_bytes_i64).unwrap_or(0),
        status,
        bad_ranges_json,
        candidate_count: u64::try_from(candidate_count_i64).unwrap_or(0),
        created_at: DateTime::from_timestamp_millis(created_at_ms).unwrap_or(DateTime::UNIX_EPOCH),
        updated_at: DateTime::from_timestamp_millis(updated_at_ms).unwrap_or(DateTime::UNIX_EPOCH),
        last_scanned_offset: u64::try_from(last_scanned_offset_i64).unwrap_or(0),
    })
}

fn map_candidate_row(row: &Row<'_>) -> rusqlite::Result<RecoveryCandidateRecord> {
    let id: i64 = row.get(0)?;
    let session_id: String = row.get(1)?;
    let tier_i64: i64 = row.get(2)?;
    let offset_i64: i64 = row.get(3)?;
    let extents_json: String = row.get(4)?;
    let size_bytes_i64: i64 = row.get(5)?;
    let kind: String = row.get(6)?;
    let category: String = row.get(7)?;
    let original_name: Option<String> = row.get(8)?;
    let virtual_path: Option<String> = row.get(9)?;
    let validation_level: String = row.get(10)?;
    let recoverability: String = row.get(11)?;
    let intact_pct_i64: Option<i64> = row.get(12)?;
    let timestamps_json: String = row.get(13)?;

    Ok(RecoveryCandidateRecord {
        id: Some(id),
        session_id,
        tier: u8::try_from(tier_i64).unwrap_or(0),
        offset: u64::try_from(offset_i64).unwrap_or(0),
        extents_json,
        size_bytes: u64::try_from(size_bytes_i64).unwrap_or(0),
        kind,
        category,
        original_name,
        virtual_path,
        validation_level,
        recoverability,
        intact_pct: intact_pct_i64.and_then(|v| u8::try_from(v).ok()),
        timestamps_json,
    })
}

#[cfg(test)]
mod tests {
    use super::fts5_search_query;

    #[test]
    fn fts5_search_query_handles_punctuation_quotes_and_unicode() {
        assert_eq!(
            fts5_search_query("ab_short.txt").as_deref(),
            Some("\"ab_short.txt\"")
        );
        assert_eq!(
            fts5_search_query("foo-bar.tar.gz").as_deref(),
            Some("\"foo-bar.tar.gz\"")
        );
        assert_eq!(fts5_search_query("über").as_deref(), Some("\"über\""));
        assert_eq!(fts5_search_query("tài").as_deref(), Some("\"tài\""));
        assert_eq!(
            fts5_search_query("TÀI_LIỆU").as_deref(),
            Some("\"TÀI_LIỆU\"")
        );
        assert_eq!(
            fts5_search_query("my \"quoted\" file.pdf").as_deref(),
            Some("\"\"\"quoted\"\"\" AND \"file.pdf\"")
        );
        assert_eq!(fts5_search_query("a report").as_deref(), Some("\"report\""));
        assert_eq!(fts5_search_query("ab"), None);
        assert_eq!(fts5_search_query(""), None);
        assert_eq!(fts5_search_query("bad\0name"), None);
    }
}
