use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::is_missing_table_error;

const UPSERT_APP_SLEEP_UNIT_SQL: &str = "INSERT INTO app_sleep_units (
        unit_id, app_id, platform, unit_kind, prior_state, slept_at_ms, restored_at_ms
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
    ON CONFLICT(unit_id) DO UPDATE SET
        app_id         = excluded.app_id,
        platform       = excluded.platform,
        unit_kind      = excluded.unit_kind,
        prior_state    = excluded.prior_state,
        slept_at_ms    = excluded.slept_at_ms,
        restored_at_ms = excluded.restored_at_ms";

const APP_SLEEP_UNIT_COLUMNS: &str =
    "unit_id, app_id, platform, unit_kind, prior_state, slept_at_ms, restored_at_ms";

/// Persisted slept OS background unit/service/agent record so App Sleep restores survive restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSleepUnitRecord {
    /// Platform-scoped unit identifier (primary key, e.g. `"systemd:user:foo.service"`).
    pub unit_id: String,
    /// Owning application identifier matching `app_sleep_state.app_id`.
    pub app_id: String,
    /// Platform tag (`"linux"`, `"macos"`, `"windows"`).
    pub platform: String,
    /// OS unit/service mechanism (e.g. `"systemd_user"`, `"launchd_agent"`, `"windows_service"`).
    pub unit_kind: String,
    /// Recorded unit state before sleeping (e.g. `"active"`, `"loaded"`, `"running"`).
    pub prior_state: String,
    /// Timestamp when the unit was put to sleep in Unix epoch milliseconds.
    pub slept_at_ms: i64,
    /// Timestamp when the unit was restored in Unix epoch milliseconds, if restored.
    pub restored_at_ms: Option<i64>,
}

pub(crate) fn upsert_app_sleep_unit(
    conn: &Connection,
    rec: &AppSleepUnitRecord,
) -> Result<(), StorageError> {
    let mut stmt = conn.prepare_cached(UPSERT_APP_SLEEP_UNIT_SQL)?;
    stmt.execute(params![
        rec.unit_id,
        rec.app_id,
        rec.platform,
        rec.unit_kind,
        rec.prior_state,
        rec.slept_at_ms,
        rec.restored_at_ms,
    ])?;
    Ok(())
}

pub(crate) fn get_app_sleep_unit(
    conn: &Connection,
    unit_id: &str,
) -> Result<Option<AppSleepUnitRecord>, StorageError> {
    let sql = format!(
        "SELECT {APP_SLEEP_UNIT_COLUMNS}
         FROM app_sleep_units
         WHERE unit_id = ?1"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(None),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let record = stmt
        .query_row(params![unit_id], map_app_sleep_unit_row)
        .optional()?;
    Ok(record)
}

pub(crate) fn list_app_sleep_units(
    conn: &Connection,
    app_id: Option<&str>,
    only_unrestored: bool,
) -> Result<Vec<AppSleepUnitRecord>, StorageError> {
    let mut clauses = Vec::new();
    let mut bind: Vec<rusqlite::types::Value> = Vec::new();
    if let Some(app) = app_id {
        bind.push(app.to_string().into());
        clauses.push(format!("app_id = ?{}", bind.len()));
    }
    if only_unrestored {
        clauses.push("restored_at_ms IS NULL".to_string());
    }
    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };
    let sql = format!(
        "SELECT {APP_SLEEP_UNIT_COLUMNS}
         FROM app_sleep_units
         {where_sql}
         ORDER BY slept_at_ms DESC, unit_id ASC"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let rows = stmt.query_map(rusqlite::params_from_iter(bind), map_app_sleep_unit_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn mark_app_sleep_unit_restored(
    conn: &Connection,
    unit_id: &str,
    restored_at_ms: i64,
) -> Result<bool, StorageError> {
    let mut stmt = match conn.prepare_cached(
        "UPDATE app_sleep_units
         SET restored_at_ms = ?2
         WHERE unit_id = ?1",
    ) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(false),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let updated = stmt.execute(params![unit_id, restored_at_ms])?;
    Ok(updated > 0)
}

pub(crate) fn delete_app_sleep_unit(
    conn: &Connection,
    unit_id: &str,
) -> Result<bool, StorageError> {
    let mut stmt = match conn.prepare_cached("DELETE FROM app_sleep_units WHERE unit_id = ?1") {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(false),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let deleted = stmt.execute(params![unit_id])?;
    Ok(deleted > 0)
}

/// Prunes restored `app_sleep_units` rows older than `cutoff_ms`; unrestored units
/// (`restored_at_ms IS NULL`) are never auto-pruned so restores survive restarts indefinitely.
pub(crate) fn prune_restored_app_sleep_units_before(
    conn: &Connection,
    cutoff_ms: i64,
) -> Result<usize, StorageError> {
    let mut stmt = match conn.prepare_cached(
        "DELETE FROM app_sleep_units
         WHERE restored_at_ms IS NOT NULL
           AND restored_at_ms < ?1",
    ) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(0),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let deleted = stmt.execute(params![cutoff_ms])?;
    Ok(deleted)
}

fn map_app_sleep_unit_row(row: &Row<'_>) -> rusqlite::Result<AppSleepUnitRecord> {
    Ok(AppSleepUnitRecord {
        unit_id: row.get(0)?,
        app_id: row.get(1)?,
        platform: row.get(2)?,
        unit_kind: row.get(3)?,
        prior_state: row.get(4)?,
        slept_at_ms: row.get(5)?,
        restored_at_ms: row.get(6)?,
    })
}
