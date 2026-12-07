use rusqlite::{Connection, Row, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::is_missing_table_error;

const INSERT_SMART_SAMPLE_SQL: &str = "INSERT INTO smart_samples (
        device_id, model, protocol, sampled_at_ms, grade,
        temperature_c, wear_percent, reallocated_sectors, pending_sectors,
        uncorrectable_sectors, command_timeouts, reported_uncorrect,
        nvme_critical_warning, nvme_available_spare, nvme_media_errors,
        reasons_json
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)";

const SMART_SAMPLE_COLUMNS: &str = "id, device_id, model, protocol, sampled_at_ms, grade,
    temperature_c, wear_percent, reallocated_sectors, pending_sectors,
    uncorrectable_sectors, command_timeouts, reported_uncorrect,
    nvme_critical_warning, nvme_available_spare, nvme_media_errors,
    reasons_json";

/// Persisted point-in-time predictive S.M.A.R.T. health sample for a storage device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartSampleRecord {
    /// Database row ID (`None` before insertion).
    pub id: Option<i64>,
    /// Platform device identifier (e.g. `"/dev/nvme0n1"`, `"PhysicalDrive0"`, `"disk0"`).
    pub device_id: String,
    /// Drive model string.
    pub model: String,
    /// Bus/protocol identifier (`"nvme"`, `"sata"`, `"sas"`, `"unknown"`).
    pub protocol: String,
    /// Sample timestamp in Unix epoch milliseconds.
    pub sampled_at_ms: i64,
    /// Predictive health grade (`"healthy"`, `"warning"`, `"failing"`).
    pub grade: String,
    /// Drive temperature in degrees Celsius, if reported.
    pub temperature_c: Option<i32>,
    /// Percentage of rated drive wear used (`0..=100`), if reported.
    pub wear_percent: Option<u8>,
    /// ATA ID 5: Reallocated Sectors Count.
    pub reallocated_sectors: Option<u64>,
    /// ATA ID 197: Current Pending Sector Count.
    pub pending_sectors: Option<u64>,
    /// ATA ID 198: Offline Uncorrectable Sector Count.
    pub uncorrectable_sectors: Option<u64>,
    /// ATA ID 188: Command Timeout Count.
    pub command_timeouts: Option<u64>,
    /// ATA ID 187: Reported Uncorrectable Errors.
    pub reported_uncorrect: Option<u64>,
    /// NVMe Critical Warning bitmask.
    pub nvme_critical_warning: Option<u8>,
    /// NVMe Available Spare percentage (`0..=100`).
    pub nvme_available_spare: Option<u8>,
    /// NVMe Media and Data Integrity Errors count.
    pub nvme_media_errors: Option<u64>,
    /// JSON array of human-readable health/warning reasons.
    pub reasons_json: String,
}

pub(crate) fn insert_smart_sample(
    conn: &Connection,
    rec: &SmartSampleRecord,
) -> Result<i64, StorageError> {
    let mut stmt = conn.prepare_cached(INSERT_SMART_SAMPLE_SQL)?;
    stmt.execute(params![
        rec.device_id,
        rec.model,
        rec.protocol,
        rec.sampled_at_ms,
        rec.grade,
        rec.temperature_c.map(i64::from),
        rec.wear_percent.map(i64::from),
        rec.reallocated_sectors.map(u64_to_i64),
        rec.pending_sectors.map(u64_to_i64),
        rec.uncorrectable_sectors.map(u64_to_i64),
        rec.command_timeouts.map(u64_to_i64),
        rec.reported_uncorrect.map(u64_to_i64),
        rec.nvme_critical_warning.map(i64::from),
        rec.nvme_available_spare.map(i64::from),
        rec.nvme_media_errors.map(u64_to_i64),
        rec.reasons_json,
    ])?;
    Ok(conn.last_insert_rowid())
}

pub(crate) fn list_smart_samples(
    conn: &Connection,
    device_id: &str,
    limit: usize,
) -> Result<Vec<SmartSampleRecord>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let sql = format!(
        "SELECT {SMART_SAMPLE_COLUMNS}
         FROM smart_samples
         WHERE device_id = ?1
         ORDER BY sampled_at_ms DESC, id DESC
         LIMIT ?2"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let rows = stmt.query_map(params![device_id, limit_i64], map_smart_sample_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn latest_smart_samples(
    conn: &Connection,
) -> Result<Vec<SmartSampleRecord>, StorageError> {
    let sql = format!(
        "WITH ranked AS (
             SELECT {SMART_SAMPLE_COLUMNS},
                    ROW_NUMBER() OVER (
                        PARTITION BY device_id
                        ORDER BY sampled_at_ms DESC, id DESC
                    ) AS rn
             FROM smart_samples
         )
         SELECT {SMART_SAMPLE_COLUMNS}
         FROM ranked
         WHERE rn = 1
         ORDER BY device_id ASC"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let rows = stmt.query_map([], map_smart_sample_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn prune_smart_samples_older_than(
    conn: &Connection,
    cutoff_ms: i64,
) -> Result<usize, StorageError> {
    let mut stmt = match conn.prepare_cached("DELETE FROM smart_samples WHERE sampled_at_ms < ?1") {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(0),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let deleted = stmt.execute(params![cutoff_ms])?;
    Ok(deleted)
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

fn map_smart_sample_row(row: &Row<'_>) -> rusqlite::Result<SmartSampleRecord> {
    let temp_i64: Option<i64> = row.get(6)?;
    Ok(SmartSampleRecord {
        id: Some(row.get(0)?),
        device_id: row.get(1)?,
        model: row.get(2)?,
        protocol: row.get(3)?,
        sampled_at_ms: row.get(4)?,
        grade: row.get(5)?,
        temperature_c: temp_i64.and_then(|v| i32::try_from(v).ok()),
        wear_percent: opt_u8(row, 7)?,
        reallocated_sectors: opt_u64(row, 8)?,
        pending_sectors: opt_u64(row, 9)?,
        uncorrectable_sectors: opt_u64(row, 10)?,
        command_timeouts: opt_u64(row, 11)?,
        reported_uncorrect: opt_u64(row, 12)?,
        nvme_critical_warning: opt_u8(row, 13)?,
        nvme_available_spare: opt_u8(row, 14)?,
        nvme_media_errors: opt_u64(row, 15)?,
        reasons_json: row.get(16)?,
    })
}
