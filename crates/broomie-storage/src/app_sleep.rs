use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::is_missing_table_error;

const UPSERT_APP_SLEEP_STATE_SQL: &str = "INSERT INTO app_sleep_state (
        app_id, display_name, platform, state, suspended_pids_json,
        disabled_units_json, estimated_ram_bytes, slept_at_ms, woken_at_ms
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
    ON CONFLICT(app_id) DO UPDATE SET
        display_name        = excluded.display_name,
        platform            = excluded.platform,
        state               = excluded.state,
        suspended_pids_json = excluded.suspended_pids_json,
        disabled_units_json = excluded.disabled_units_json,
        estimated_ram_bytes = excluded.estimated_ram_bytes,
        slept_at_ms         = excluded.slept_at_ms,
        woken_at_ms         = excluded.woken_at_ms";

const APP_SLEEP_STATE_COLUMNS: &str = "app_id, display_name, platform, state,
    suspended_pids_json, disabled_units_json, estimated_ram_bytes,
    slept_at_ms, woken_at_ms";

/// Persisted state for a reversibly slept application and its suspended PIDs/units.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSleepStateRecord {
    /// Application group identifier (primary key).
    pub app_id: String,
    /// Human-readable application display name.
    pub display_name: String,
    /// Platform tag (`"linux"`, `"macos"`, `"windows"`).
    pub platform: String,
    /// Current sleep lifecycle state (`"sleeping"`, `"woken"`).
    pub state: String,
    /// JSON array of suspended PIDs.
    pub suspended_pids_json: String,
    /// JSON array of temporarily disabled background units/agents.
    pub disabled_units_json: String,
    /// Estimated resident memory freed/frozen in bytes.
    pub estimated_ram_bytes: u64,
    /// Timestamp when the app was put to sleep in Unix epoch milliseconds.
    pub slept_at_ms: i64,
    /// Timestamp when the app was woken up in Unix epoch milliseconds, if woken.
    pub woken_at_ms: Option<i64>,
}

pub(crate) fn upsert_app_sleep_state(
    conn: &Connection,
    rec: &AppSleepStateRecord,
) -> Result<(), StorageError> {
    let ram_i64 = i64::try_from(rec.estimated_ram_bytes).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare_cached(UPSERT_APP_SLEEP_STATE_SQL)?;
    stmt.execute(params![
        rec.app_id,
        rec.display_name,
        rec.platform,
        rec.state,
        rec.suspended_pids_json,
        rec.disabled_units_json,
        ram_i64,
        rec.slept_at_ms,
        rec.woken_at_ms,
    ])?;
    Ok(())
}

pub(crate) fn list_app_sleep_states(
    conn: &Connection,
) -> Result<Vec<AppSleepStateRecord>, StorageError> {
    let sql = format!(
        "SELECT {APP_SLEEP_STATE_COLUMNS}
         FROM app_sleep_state
         ORDER BY slept_at_ms DESC, app_id ASC"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let rows = stmt.query_map([], map_app_sleep_state_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn get_app_sleep_state(
    conn: &Connection,
    app_id: &str,
) -> Result<Option<AppSleepStateRecord>, StorageError> {
    let sql = format!(
        "SELECT {APP_SLEEP_STATE_COLUMNS}
         FROM app_sleep_state
         WHERE app_id = ?1"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(None),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let record = stmt
        .query_row(params![app_id], map_app_sleep_state_row)
        .optional()?;
    Ok(record)
}

pub(crate) fn prune_woken_app_sleep_before(
    conn: &Connection,
    cutoff_ms: i64,
) -> Result<usize, StorageError> {
    let mut stmt = match conn.prepare_cached(
        "DELETE FROM app_sleep_state
         WHERE state != 'sleeping'
           AND COALESCE(woken_at_ms, slept_at_ms) < ?1",
    ) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(0),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let deleted = stmt.execute(params![cutoff_ms])?;
    Ok(deleted)
}

fn map_app_sleep_state_row(row: &Row<'_>) -> rusqlite::Result<AppSleepStateRecord> {
    let app_id: String = row.get(0)?;
    let display_name: String = row.get(1)?;
    let platform: String = row.get(2)?;
    let state: String = row.get(3)?;
    let suspended_pids_json: String = row.get(4)?;
    let disabled_units_json: String = row.get(5)?;
    let ram_i64: i64 = row.get(6)?;
    let slept_at_ms: i64 = row.get(7)?;
    let woken_at_ms: Option<i64> = row.get(8)?;

    Ok(AppSleepStateRecord {
        app_id,
        display_name,
        platform,
        state,
        suspended_pids_json,
        disabled_units_json,
        estimated_ram_bytes: u64::try_from(ram_i64).unwrap_or(0),
        slept_at_ms,
        woken_at_ms,
    })
}
