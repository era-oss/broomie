use std::collections::HashSet;

use rusqlite::{Connection, TransactionBehavior};

use crate::audit::AUDIT_CHAIN_GENESIS_HASH;
use crate::error::StorageError;
use crate::schema::{
    BASELINE_INDEXES, BASELINE_SCHEMA_V15, BASELINE_TABLES, BASELINE_TRIGGERS,
    BASELINE_VIRTUAL_TABLES, LATEST_SCHEMA_VERSION, LEGACY_DEPRECATED_INDEXES,
};

pub(crate) const AUTO_VACUUM_INCREMENTAL: i64 = 2;

pub(crate) fn read_user_version(conn: &Connection) -> Result<i64, StorageError> {
    Ok(conn.query_row("PRAGMA user_version", [], |row| row.get(0))?)
}

pub(crate) fn read_auto_vacuum(conn: &Connection) -> Result<i64, StorageError> {
    Ok(conn.query_row("PRAGMA auto_vacuum", [], |row| row.get(0))?)
}

pub(crate) fn read_max_migration_version(conn: &Connection) -> Result<Option<i64>, StorageError> {
    let cols = table_columns(conn, "schema_migrations")?;
    if cols.is_empty() || !cols.contains("version") {
        return Ok(None);
    }
    let max_ver: Option<i64> =
        conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
            row.get(0)
        })?;
    Ok(max_ver)
}

/// Detects whether a database on disk was written by a schema version newer than supported.
///
/// With monotonic versioning (`LATEST_SCHEMA_VERSION = 15`), pre-squash releases (`v0.1.0`..`v0.8.0`,
/// `1..=7`), `v0.9.0` (`1`), mixed `v0.9.0`/`v0.8.0` databases, `v0.9.x` (`8`), `v0.11.0` (`9`),
/// `v0.12.0` (`10`), `v1.0.0` (`11`), `v1.1.0` (`12`), `v1.2.0`..`v1.7.x` (`13`), and `v1.8.0` (`14`)
/// all upgrade cleanly, while any genuinely newer schema (`> LATEST_SCHEMA_VERSION`, i.e., `>= 16`)
/// fails closed without mutating the DB.
pub(crate) fn detect_newer_schema_version(conn: &Connection) -> Result<Option<i64>, StorageError> {
    let user_ver = read_user_version(conn)?;
    let mig_max = read_max_migration_version(conn)?;
    let found_max = mig_max.map_or(user_ver, |m| user_ver.max(m));
    if found_max > LATEST_SCHEMA_VERSION {
        return Ok(Some(found_max));
    }
    Ok(None)
}

fn newer_schema_version_error(found_version: i64) -> StorageError {
    StorageError::DataCorruption(format!(
        "database schema version {found_version} is newer than supported version {LATEST_SCHEMA_VERSION}"
    ))
}

pub(crate) fn check_not_newer_schema(conn: &Connection) -> Result<(), StorageError> {
    if let Some(ver) = detect_newer_schema_version(conn)? {
        return Err(newer_schema_version_error(ver));
    }
    Ok(())
}

pub(crate) fn table_columns(
    conn: &Connection,
    table: &str,
) -> Result<HashSet<String>, StorageError> {
    let sql = format!("PRAGMA table_info({table})");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    let mut cols = HashSet::new();
    for col in rows {
        cols.insert(col?.to_ascii_lowercase());
    }
    Ok(cols)
}

#[cfg(test)]
pub(crate) fn existing_master_names(
    conn: &Connection,
    object_type: &str,
) -> Result<HashSet<String>, StorageError> {
    let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type = ?1")?;
    let rows = stmt.query_map([object_type], |row| row.get::<_, String>(0))?;
    let mut names = HashSet::new();
    for name in rows {
        names.insert(name?.to_ascii_lowercase());
    }
    Ok(names)
}

#[cfg(test)]
pub(crate) fn existing_index_names(conn: &Connection) -> Result<HashSet<String>, StorageError> {
    existing_master_names(conn, "index")
}

pub(crate) fn is_schema_reconciled(conn: &Connection) -> Result<bool, StorageError> {
    if read_user_version(conn)? != LATEST_SCHEMA_VERSION {
        return Ok(false);
    }

    let mig_cols = table_columns(conn, "schema_migrations")?;
    if mig_cols.len() != 2 || !mig_cols.contains("version") || !mig_cols.contains("applied_at") {
        return Ok(false);
    }

    let (count, max_ver): (i64, i64) = conn.query_row(
        "SELECT COUNT(*), COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if count != 1 || max_ver != LATEST_SCHEMA_VERSION {
        return Ok(false);
    }

    for table in BASELINE_TABLES {
        let cols = table_columns(conn, table.name)?;
        if cols.is_empty() || !table.columns.iter().all(|col| cols.contains(col.name)) {
            return Ok(false);
        }
    }

    let has_chain_anchor: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM audit_chain_state WHERE id = 1)",
            [],
            |row| row.get(0),
        )
        .unwrap_or(false);
    if !has_chain_anchor {
        return Ok(false);
    }

    // Load all sqlite_master entries once instead of issuing separate queries per object type/index.
    let mut tables = HashSet::new();
    let mut triggers = HashSet::new();
    let mut indexes = HashSet::new();
    let mut index_sqls = std::collections::HashMap::new();
    let mut fts_sql: Option<String> = None;
    {
        let mut stmt = conn.prepare("SELECT type, name, sql FROM sqlite_master")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })?;
        for row in rows {
            let (obj_type, obj_name, obj_sql) = row?;
            let name_lower = obj_name.to_ascii_lowercase();
            match obj_type.as_str() {
                "table" => {
                    if name_lower == "recovery_candidates_fts" {
                        fts_sql = obj_sql;
                    }
                    tables.insert(name_lower);
                }
                "trigger" => {
                    triggers.insert(name_lower);
                }
                "index" => {
                    if let Some(sql) = obj_sql {
                        index_sqls.insert(name_lower.clone(), sql);
                    }
                    indexes.insert(name_lower);
                }
                _ => {}
            }
        }
    }

    if !BASELINE_VIRTUAL_TABLES
        .iter()
        .all(|vt| tables.contains(*vt))
    {
        return Ok(false);
    }
    if !fts_sql
        .as_deref()
        .is_some_and(|sql| sql.to_ascii_lowercase().contains("trigram"))
    {
        return Ok(false);
    }

    if !BASELINE_TRIGGERS.iter().all(|trg| triggers.contains(*trg)) {
        return Ok(false);
    }

    if !BASELINE_INDEXES.iter().all(|idx| indexes.contains(*idx)) {
        return Ok(false);
    }
    if LEGACY_DEPRECATED_INDEXES
        .iter()
        .any(|idx| indexes.contains(*idx))
    {
        return Ok(false);
    }
    for (idx, required_substr) in [
        ("idx_net_rollups_proc_ts", "nocase"),
        ("idx_net_rollups_country_asn", "nocase"),
        ("idx_audit_logs_timestamp_outcome", "(outcome,"),
        ("idx_smart_samples_device_time", "id desc"),
    ] {
        let idx_sql = index_sqls.get(idx).map(String::as_str);
        if !idx_sql.is_some_and(|s| s.to_ascii_lowercase().contains(required_substr)) {
            return Ok(false);
        }
    }

    Ok(true)
}

fn reconcile_missing_columns(conn: &Connection) -> Result<(), StorageError> {
    for table in BASELINE_TABLES {
        let existing = table_columns(conn, table.name)?;
        if existing.is_empty() {
            // Table does not exist yet; BASELINE_SCHEMA_V14 creates it with all columns.
            continue;
        }
        for col in table.columns {
            let Some(alter_def) = col.alter_definition else {
                continue;
            };
            if !existing.contains(col.name) {
                let sql = format!(
                    "ALTER TABLE {} ADD COLUMN {} {}",
                    table.name, col.name, alter_def
                );
                conn.execute(&sql, [])?;
            }
        }
    }
    Ok(())
}

fn drop_legacy_deprecated_indexes(conn: &Connection) -> Result<(), StorageError> {
    for idx_name in LEGACY_DEPRECATED_INDEXES {
        let sql = format!("DROP INDEX IF EXISTS {idx_name}");
        conn.execute(&sql, [])?;
    }
    Ok(())
}

fn reconcile_schema_migrations(conn: &Connection) -> Result<(), StorageError> {
    let cols = table_columns(conn, "schema_migrations")?;
    let is_canonical = cols.len() == 2 && cols.contains("version") && cols.contains("applied_at");
    if is_canonical {
        conn.execute(
            "DELETE FROM schema_migrations WHERE version != ?1",
            [LATEST_SCHEMA_VERSION],
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations (version) VALUES (?1)",
            [LATEST_SCHEMA_VERSION],
        )?;
    } else {
        conn.execute_batch(
            "DROP TABLE IF EXISTS schema_migrations;
             CREATE TABLE schema_migrations (
                 version     INTEGER PRIMARY KEY,
                 applied_at  TEXT NOT NULL DEFAULT (datetime('now'))
             );",
        )?;
        conn.execute(
            "INSERT INTO schema_migrations (version) VALUES (?1)",
            [LATEST_SCHEMA_VERSION],
        )?;
    }
    Ok(())
}

/// Ensures `PRAGMA auto_vacuum = INCREMENTAL` is configured before opening reader connections.
///
/// Must be called outside any transaction after `check_not_newer_schema`.
pub(crate) fn ensure_incremental_auto_vacuum(conn: &Connection) -> Result<(), StorageError> {
    if read_auto_vacuum(conn)? == AUTO_VACUUM_INCREMENTAL {
        return Ok(());
    }
    conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
    let table_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'",
        [],
        |r| r.get(0),
    )?;
    if table_count > 0 {
        // Switching `auto_vacuum` on an already-populated DB requires one `VACUUM` rewrite.
        conn.execute_batch("VACUUM;")?;
    }
    Ok(())
}

pub(crate) fn apply_migrations(conn: &mut Connection) -> Result<(), StorageError> {
    check_not_newer_schema(conn)?;
    if is_schema_reconciled(conn)? {
        return Ok(());
    }

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    check_not_newer_schema(&tx)?;
    reconcile_missing_columns(&tx)?;
    let fts_existing_sql: Option<String> = tx
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'recovery_candidates_fts'",
            [],
            |row| row.get(0),
        )
        .ok();
    let fts_existed = fts_existing_sql.is_some();
    let fts_needs_recreate = fts_existing_sql
        .as_deref()
        .is_some_and(|sql| !sql.to_ascii_lowercase().contains("trigram"));
    if fts_needs_recreate {
        tx.execute("DROP TABLE IF EXISTS recovery_candidates_fts", [])?;
    }
    for (idx, required_substr) in [
        ("idx_net_rollups_proc_ts", "nocase"),
        ("idx_net_rollups_country_asn", "nocase"),
        ("idx_audit_logs_timestamp_outcome", "(outcome,"),
        ("idx_smart_samples_device_time", "id desc"),
    ] {
        let idx_sql: Option<String> = tx
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?1",
                [idx],
                |row| row.get(0),
            )
            .ok();
        if idx_sql
            .as_deref()
            .is_some_and(|s| !s.to_ascii_lowercase().contains(required_substr))
        {
            tx.execute(&format!("DROP INDEX IF EXISTS {idx}"), [])?;
        }
    }
    tx.execute_batch(BASELINE_SCHEMA_V15)?;
    tx.execute(
        "INSERT OR IGNORE INTO audit_chain_state (
            id, anchor_after_id, anchor_hash, pruned_hashed_rows, head_id, head_hash
         ) VALUES (1, 0, ?1, 0, 0, ?1)",
        [AUDIT_CHAIN_GENESIS_HASH],
    )?;
    if !fts_existed || fts_needs_recreate {
        tx.execute(
            "INSERT INTO recovery_candidates_fts(recovery_candidates_fts) VALUES('rebuild')",
            [],
        )?;
    }
    drop_legacy_deprecated_indexes(&tx)?;
    reconcile_schema_migrations(&tx)?;
    tx.pragma_update(None, "user_version", LATEST_SCHEMA_VERSION)?;
    tx.commit()?;
    Ok(())
}
