use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::is_missing_table_error;

const UPSERT_MCP_BASELINE_SQL: &str = "INSERT INTO mcp_baselines (
        server_id, config_path, server_name, entrypoint_cmd,
        entrypoint_blake3, lockfile_blake3, schema_blake3,
        tools_count, resources_count, prompts_count,
        canonical_manifest, approved_at_ms, updated_at_ms
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
    ON CONFLICT(server_id) DO UPDATE SET
        config_path        = excluded.config_path,
        server_name        = excluded.server_name,
        entrypoint_cmd     = excluded.entrypoint_cmd,
        entrypoint_blake3  = excluded.entrypoint_blake3,
        lockfile_blake3    = excluded.lockfile_blake3,
        schema_blake3      = excluded.schema_blake3,
        tools_count        = excluded.tools_count,
        resources_count    = excluded.resources_count,
        prompts_count      = excluded.prompts_count,
        canonical_manifest = excluded.canonical_manifest,
        approved_at_ms     = excluded.approved_at_ms,
        updated_at_ms      = excluded.updated_at_ms";

const MCP_BASELINE_COLUMNS: &str = "server_id, config_path, server_name, entrypoint_cmd,
    entrypoint_blake3, lockfile_blake3, schema_blake3,
    tools_count, resources_count, prompts_count,
    canonical_manifest, approved_at_ms, updated_at_ms";

/// Pinned BLAKE3 entrypoint and schema baseline for an MCP server definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpBaselineRecord {
    /// Deterministic server identifier (primary key).
    pub server_id: String,
    /// Path to the MCP client configuration file declaring this server.
    pub config_path: String,
    /// Server key name within the configuration file.
    pub server_name: String,
    /// Entrypoint command string and arguments.
    pub entrypoint_cmd: String,
    /// BLAKE3 hex digest of the resolved entrypoint binary/script + args.
    pub entrypoint_blake3: String,
    /// Optional BLAKE3 hex digest of an adjacent lockfile.
    pub lockfile_blake3: Option<String>,
    /// BLAKE3 hex digest of the canonicalized MCP manifest.
    pub schema_blake3: String,
    /// Number of pinned tools in the manifest.
    pub tools_count: u64,
    /// Number of pinned resources in the manifest.
    pub resources_count: u64,
    /// Number of pinned prompts in the manifest.
    pub prompts_count: u64,
    /// Canonical JSON representation of the approved MCP manifest.
    pub canonical_manifest: String,
    /// UTC timestamp when the user approved/pinned this baseline.
    pub approved_at: DateTime<Utc>,
    /// UTC timestamp when this baseline row was last updated.
    pub updated_at: DateTime<Utc>,
}

pub(crate) fn select_mcp_baseline(
    conn: &Connection,
    server_id: &str,
) -> Result<Option<McpBaselineRecord>, StorageError> {
    let sql = format!(
        "SELECT {MCP_BASELINE_COLUMNS}
         FROM mcp_baselines
         WHERE server_id = ?1"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(None),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let record = stmt
        .query_row(params![server_id], map_mcp_baseline_row)
        .optional()?;
    Ok(record)
}

pub(crate) fn list_mcp_baselines(
    conn: &Connection,
) -> Result<Vec<McpBaselineRecord>, StorageError> {
    let sql = format!(
        "SELECT {MCP_BASELINE_COLUMNS}
         FROM mcp_baselines
         ORDER BY config_path ASC, server_name ASC, server_id ASC"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let rows = stmt.query_map([], map_mcp_baseline_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn upsert_mcp_baseline(
    conn: &Connection,
    rec: &McpBaselineRecord,
) -> Result<(), StorageError> {
    let tools_i64 = i64::try_from(rec.tools_count).unwrap_or(i64::MAX);
    let resources_i64 = i64::try_from(rec.resources_count).unwrap_or(i64::MAX);
    let prompts_i64 = i64::try_from(rec.prompts_count).unwrap_or(i64::MAX);
    let approved_at_ms = rec.approved_at.timestamp_millis();
    let updated_at_ms = rec.updated_at.timestamp_millis();

    let mut stmt = conn.prepare_cached(UPSERT_MCP_BASELINE_SQL)?;
    stmt.execute(params![
        rec.server_id,
        rec.config_path,
        rec.server_name,
        rec.entrypoint_cmd,
        rec.entrypoint_blake3,
        rec.lockfile_blake3,
        rec.schema_blake3,
        tools_i64,
        resources_i64,
        prompts_i64,
        rec.canonical_manifest,
        approved_at_ms,
        updated_at_ms,
    ])?;
    Ok(())
}

pub(crate) fn delete_mcp_baseline(
    conn: &Connection,
    server_id: &str,
) -> Result<bool, StorageError> {
    let mut stmt = conn.prepare_cached("DELETE FROM mcp_baselines WHERE server_id = ?1")?;
    let deleted = stmt.execute(params![server_id])?;
    Ok(deleted > 0)
}

fn map_mcp_baseline_row(row: &Row<'_>) -> rusqlite::Result<McpBaselineRecord> {
    let server_id: String = row.get(0)?;
    let config_path: String = row.get(1)?;
    let server_name: String = row.get(2)?;
    let entrypoint_cmd: String = row.get(3)?;
    let entrypoint_blake3: String = row.get(4)?;
    let lockfile_blake3: Option<String> = row.get(5)?;
    let schema_blake3: String = row.get(6)?;
    let tools_i64: i64 = row.get(7)?;
    let resources_i64: i64 = row.get(8)?;
    let prompts_i64: i64 = row.get(9)?;
    let canonical_manifest: String = row.get(10)?;
    let approved_at_ms: i64 = row.get(11)?;
    let updated_at_ms: i64 = row.get(12)?;

    Ok(McpBaselineRecord {
        server_id,
        config_path,
        server_name,
        entrypoint_cmd,
        entrypoint_blake3,
        lockfile_blake3,
        schema_blake3,
        tools_count: u64::try_from(tools_i64).unwrap_or(0),
        resources_count: u64::try_from(resources_i64).unwrap_or(0),
        prompts_count: u64::try_from(prompts_i64).unwrap_or(0),
        canonical_manifest,
        approved_at: DateTime::from_timestamp_millis(approved_at_ms)
            .unwrap_or(DateTime::UNIX_EPOCH),
        updated_at: DateTime::from_timestamp_millis(updated_at_ms).unwrap_or(DateTime::UNIX_EPOCH),
    })
}
