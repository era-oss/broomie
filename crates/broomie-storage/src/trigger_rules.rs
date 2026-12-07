use rusqlite::{Connection, Row, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::is_missing_table_error;

const UPSERT_TRIGGER_RULE_SQL: &str = "INSERT INTO trigger_rules (
        id, name, enabled, metric, comparator, threshold_value,
        sustained_secs, action_kind, action_target, cooldown_secs,
        last_triggered_ms, created_at_ms, updated_at_ms
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
    ON CONFLICT(id) DO UPDATE SET
        name              = excluded.name,
        enabled           = excluded.enabled,
        metric            = excluded.metric,
        comparator        = excluded.comparator,
        threshold_value   = excluded.threshold_value,
        sustained_secs    = excluded.sustained_secs,
        action_kind       = excluded.action_kind,
        action_target     = excluded.action_target,
        cooldown_secs     = excluded.cooldown_secs,
        last_triggered_ms = excluded.last_triggered_ms,
        created_at_ms     = excluded.created_at_ms,
        updated_at_ms     = excluded.updated_at_ms";

const TRIGGER_RULE_COLUMNS: &str = "id, name, enabled, metric, comparator, threshold_value,
    sustained_secs, action_kind, action_target, cooldown_secs,
    last_triggered_ms, created_at_ms, updated_at_ms";

/// Persisted declarative trigger rule for automated monitoring and non-destructive actions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TriggerRuleRecord {
    /// Unique trigger rule identifier (primary key).
    pub id: String,
    /// Human-readable rule name.
    pub name: String,
    /// Whether the rule is actively evaluated.
    pub enabled: bool,
    /// Monitored metric identifier (e.g. `"cpu_percent"`, `"ram_percent"`).
    pub metric: String,
    /// Comparison operator (`"gt"`, `"gte"`, `"lt"`, `"lte"`, `"changed"`).
    pub comparator: String,
    /// Numeric threshold value for comparisons.
    pub threshold_value: f64,
    /// Required sustained duration in seconds before firing.
    pub sustained_secs: u64,
    /// Action kind (`"os_notification"`, `"dry_run_clean_preview"`, etc.).
    pub action_kind: String,
    /// Optional target identifier (preset hook name, webhook URL, app ID, etc.).
    pub action_target: Option<String>,
    /// Minimum cooldown period in seconds between successive triggers.
    pub cooldown_secs: u64,
    /// Unix epoch milliseconds when this rule last fired, if ever.
    pub last_triggered_ms: Option<i64>,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at_ms: i64,
    /// Last modification timestamp in Unix epoch milliseconds.
    pub updated_at_ms: i64,
}

pub(crate) fn upsert_trigger_rule(
    conn: &Connection,
    rec: &TriggerRuleRecord,
) -> Result<(), StorageError> {
    let enabled_i64 = i64::from(rec.enabled);
    let sustained_i64 = i64::try_from(rec.sustained_secs).unwrap_or(i64::MAX);
    let cooldown_i64 = i64::try_from(rec.cooldown_secs).unwrap_or(i64::MAX);

    let mut stmt = conn.prepare_cached(UPSERT_TRIGGER_RULE_SQL)?;
    stmt.execute(params![
        rec.id,
        rec.name,
        enabled_i64,
        rec.metric,
        rec.comparator,
        rec.threshold_value,
        sustained_i64,
        rec.action_kind,
        rec.action_target,
        cooldown_i64,
        rec.last_triggered_ms,
        rec.created_at_ms,
        rec.updated_at_ms,
    ])?;
    Ok(())
}

pub(crate) fn list_trigger_rules(
    conn: &Connection,
) -> Result<Vec<TriggerRuleRecord>, StorageError> {
    let sql = format!(
        "SELECT {TRIGGER_RULE_COLUMNS}
         FROM trigger_rules
         ORDER BY created_at_ms ASC, id ASC"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let rows = stmt.query_map([], map_trigger_rule_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn delete_trigger_rule(conn: &Connection, id: &str) -> Result<bool, StorageError> {
    let mut stmt = conn.prepare_cached("DELETE FROM trigger_rules WHERE id = ?1")?;
    let deleted = stmt.execute(params![id])?;
    Ok(deleted > 0)
}

pub(crate) fn mark_trigger_rule_fired(
    conn: &Connection,
    id: &str,
    fired_at_ms: i64,
) -> Result<bool, StorageError> {
    let mut stmt =
        conn.prepare_cached("UPDATE trigger_rules SET last_triggered_ms = ?2 WHERE id = ?1")?;
    let updated = stmt.execute(params![id, fired_at_ms])?;
    Ok(updated > 0)
}

fn map_trigger_rule_row(row: &Row<'_>) -> rusqlite::Result<TriggerRuleRecord> {
    let id: String = row.get(0)?;
    let name: String = row.get(1)?;
    let enabled_i64: i64 = row.get(2)?;
    let metric: String = row.get(3)?;
    let comparator: String = row.get(4)?;
    let threshold_value: f64 = row.get(5)?;
    let sustained_i64: i64 = row.get(6)?;
    let action_kind: String = row.get(7)?;
    let action_target: Option<String> = row.get(8)?;
    let cooldown_i64: i64 = row.get(9)?;
    let last_triggered_ms: Option<i64> = row.get(10)?;
    let created_at_ms: i64 = row.get(11)?;
    let updated_at_ms: i64 = row.get(12)?;

    Ok(TriggerRuleRecord {
        id,
        name,
        enabled: enabled_i64 != 0,
        metric,
        comparator,
        threshold_value,
        sustained_secs: u64::try_from(sustained_i64).unwrap_or(0),
        action_kind,
        action_target,
        cooldown_secs: u64::try_from(cooldown_i64).unwrap_or(0),
        last_triggered_ms,
        created_at_ms,
        updated_at_ms,
    })
}
