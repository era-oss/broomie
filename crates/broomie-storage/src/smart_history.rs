use rusqlite::{Connection, Row, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::is_missing_table_error;

const INSERT_SMART_HISTORY_SQL: &str = "INSERT INTO smart_history_samples (
        device_id, model, serial, sampled_at_ms, temp_c, wear_pct,
        tbw_bytes, reallocated_sectors, pending_sectors, health_grade, metrics_json
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)";

const SMART_HISTORY_COLUMNS: &str = "id, device_id, model, serial, sampled_at_ms, temp_c,
    wear_pct, tbw_bytes, reallocated_sectors, pending_sectors, health_grade, metrics_json";

/// Persisted Scrutiny-class time-series S.M.A.R.T. / NVMe 2.0 sample for longitudinal
/// degradation velocity and remaining-lifetime estimation (`SCHEMA_V15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartHistorySampleRecord {
    /// Database row ID (`None` before insertion).
    pub id: Option<i64>,
    /// Platform device identifier (e.g. `"/dev/nvme0n1"`, `"PhysicalDrive0"`, `"disk0"`).
    pub device_id: String,
    /// Drive model string.
    pub model: String,
    /// Drive serial number (empty string when unavailable).
    pub serial: String,
    /// Sample timestamp in Unix epoch milliseconds.
    pub sampled_at_ms: i64,
    /// Drive temperature in degrees Celsius, if reported.
    pub temp_c: Option<i32>,
    /// Percentage of rated endurance wear consumed (`0..=255`), if reported.
    pub wear_pct: Option<u8>,
    /// Total host bytes written (TBW in bytes), if reported.
    pub tbw_bytes: Option<u64>,
    /// ATA ID 5: Reallocated Sectors Count.
    pub reallocated_sectors: Option<u64>,
    /// ATA ID 197: Current Pending Sector Count.
    pub pending_sectors: Option<u64>,
    /// Predictive health grade (`"Healthy"`, `"Warning"`, `"Failing"`, `"Unknown"`).
    pub health_grade: String,
    /// Structured JSON payload for additional SMART/NVMe 2.0 log counters and bridge diagnostics.
    pub metrics_json: String,
}

pub(crate) fn insert_smart_history_sample(
    conn: &Connection,
    rec: &SmartHistorySampleRecord,
) -> Result<i64, StorageError> {
    let mut stmt = conn.prepare_cached(INSERT_SMART_HISTORY_SQL)?;
    stmt.execute(params![
        rec.device_id,
        rec.model,
        rec.serial,
        rec.sampled_at_ms,
        rec.temp_c.map(i64::from),
        rec.wear_pct.map(i64::from),
        rec.tbw_bytes.map(u64_to_i64),
        rec.reallocated_sectors.map(u64_to_i64),
        rec.pending_sectors.map(u64_to_i64),
        rec.health_grade,
        rec.metrics_json,
    ])?;
    Ok(conn.last_insert_rowid())
}

pub(crate) fn list_smart_history_samples(
    conn: &Connection,
    device_id: Option<&str>,
    limit: usize,
) -> Result<Vec<SmartHistorySampleRecord>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut out = Vec::new();
    match device_id {
        Some(dev) => {
            let sql = format!(
                "SELECT {SMART_HISTORY_COLUMNS}
                 FROM smart_history_samples
                 WHERE device_id = ?1
                 ORDER BY sampled_at_ms DESC, id DESC
                 LIMIT ?2"
            );
            let mut stmt = match conn.prepare_cached(&sql) {
                Ok(stmt) => stmt,
                Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
                Err(err) => return Err(StorageError::Sqlite(err)),
            };
            let rows = stmt.query_map(params![dev, limit_i64], map_smart_history_row)?;
            for row in rows {
                out.push(row?);
            }
        }
        None => {
            let sql = format!(
                "SELECT {SMART_HISTORY_COLUMNS}
                 FROM smart_history_samples
                 ORDER BY sampled_at_ms DESC, id DESC
                 LIMIT ?1"
            );
            let mut stmt = match conn.prepare_cached(&sql) {
                Ok(stmt) => stmt,
                Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
                Err(err) => return Err(StorageError::Sqlite(err)),
            };
            let rows = stmt.query_map(params![limit_i64], map_smart_history_row)?;
            for row in rows {
                out.push(row?);
            }
        }
    }
    Ok(out)
}

pub(crate) fn list_smart_history_samples_since(
    conn: &Connection,
    device_id: &str,
    since_ms: i64,
    limit: usize,
) -> Result<Vec<SmartHistorySampleRecord>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let sql = format!(
        "SELECT {SMART_HISTORY_COLUMNS}
         FROM smart_history_samples
         WHERE device_id = ?1 AND sampled_at_ms >= ?2
         ORDER BY sampled_at_ms ASC, id ASC
         LIMIT ?3"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let rows = stmt.query_map(
        params![device_id, since_ms, limit_i64],
        map_smart_history_row,
    )?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn latest_smart_history_samples(
    conn: &Connection,
) -> Result<Vec<SmartHistorySampleRecord>, StorageError> {
    let sql = format!(
        "WITH ranked AS (
             SELECT {SMART_HISTORY_COLUMNS},
                    ROW_NUMBER() OVER (
                        PARTITION BY device_id
                        ORDER BY sampled_at_ms DESC, id DESC
                    ) AS rn
             FROM smart_history_samples
         )
         SELECT {SMART_HISTORY_COLUMNS}
         FROM ranked
         WHERE rn = 1
         ORDER BY device_id ASC"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let rows = stmt.query_map([], map_smart_history_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn prune_smart_history_samples_older_than(
    conn: &Connection,
    cutoff_ms: i64,
) -> Result<usize, StorageError> {
    let mut stmt =
        match conn.prepare_cached("DELETE FROM smart_history_samples WHERE sampled_at_ms < ?1") {
            Ok(stmt) => stmt,
            Err(err) if is_missing_table_error(&err) => return Ok(0),
            Err(err) => return Err(StorageError::Sqlite(err)),
        };
    Ok(stmt.execute(params![cutoff_ms])?)
}

fn u64_to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn opt_u64(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<u64>> {
    let val: Option<i64> = row.get(idx)?;
    Ok(val.and_then(|v| u64::try_from(v).ok()))
}

fn opt_u8(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<u8>> {
    let val: Option<i64> = row.get(idx)?;
    Ok(val.and_then(|v| u8::try_from(v).ok()))
}

fn map_smart_history_row(row: &Row<'_>) -> rusqlite::Result<SmartHistorySampleRecord> {
    let temp_i64: Option<i64> = row.get(5)?;
    Ok(SmartHistorySampleRecord {
        id: Some(row.get(0)?),
        device_id: row.get(1)?,
        model: row.get(2)?,
        serial: row.get(3)?,
        sampled_at_ms: row.get(4)?,
        temp_c: temp_i64.and_then(|v| i32::try_from(v).ok()),
        wear_pct: opt_u8(row, 6)?,
        tbw_bytes: opt_u64(row, 7)?,
        reallocated_sectors: opt_u64(row, 8)?,
        pending_sectors: opt_u64(row, 9)?,
        health_grade: row.get(10)?,
        metrics_json: row.get(11)?,
    })
}
