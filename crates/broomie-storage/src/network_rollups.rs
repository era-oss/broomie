use rusqlite::{Connection, Row, TransactionBehavior, params, params_from_iter};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::is_missing_table_error;

const INSERT_NETWORK_FLOW_ROLLUP_SQL: &str = "INSERT INTO network_flow_rollups (
        bucket_start_ms, bucket_secs, pid, process_name, app_group,
        remote_ip, remote_port, protocol, asn, asn_org,
        country_code, service_name, rx_bytes, tx_bytes
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)";

const NETWORK_FLOW_ROLLUP_COLUMNS: &str = "id, bucket_start_ms, bucket_secs, pid, process_name,
    app_group, remote_ip, remote_port, protocol, asn, asn_org,
    country_code, service_name, rx_bytes, tx_bytes";

/// Persisted 60-second (or configured bucket) network flow rollup record for Network Time Machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkFlowRollupRecord {
    /// Auto-assigned database row ID (`0` before insertion).
    pub id: i64,
    /// Bucket start timestamp in Unix epoch milliseconds.
    pub bucket_start_ms: i64,
    /// Bucket duration in seconds (default `60`).
    pub bucket_secs: u32,
    /// OS process ID.
    pub pid: u32,
    /// Process executable/comm name.
    pub process_name: String,
    /// Normalized application group identifier.
    pub app_group: String,
    /// Remote peer IP address string.
    pub remote_ip: String,
    /// Remote peer TCP/UDP port.
    pub remote_port: u16,
    /// Transport protocol (`"tcp"`, `"udp"`, etc.).
    pub protocol: String,
    /// Optional Autonomous System Number from offline GeoIP/ASN lookup.
    pub asn: Option<u32>,
    /// Optional Autonomous System organization name.
    pub asn_org: Option<String>,
    /// Optional ISO-3166-1 alpha-2 country code.
    pub country_code: Option<String>,
    /// Optional resolved service name from the port/service catalog.
    pub service_name: Option<String>,
    /// Bytes received in this bucket.
    pub rx_bytes: u64,
    /// Bytes transmitted in this bucket.
    pub tx_bytes: u64,
}

pub(crate) fn insert_network_flow_rollups_batch(
    conn: &mut Connection,
    records: &[NetworkFlowRollupRecord],
) -> Result<usize, StorageError> {
    if records.is_empty() {
        return Ok(0);
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    {
        let mut stmt = tx.prepare_cached(INSERT_NETWORK_FLOW_ROLLUP_SQL)?;
        for rec in records {
            let bucket_secs_i64 = i64::from(rec.bucket_secs);
            let pid_i64 = i64::from(rec.pid);
            let remote_port_i64 = i64::from(rec.remote_port);
            let asn_i64 = rec.asn.map(i64::from);
            let rx_i64 = i64::try_from(rec.rx_bytes).unwrap_or(i64::MAX);
            let tx_i64 = i64::try_from(rec.tx_bytes).unwrap_or(i64::MAX);
            let normalized_country = rec
                .country_code
                .as_deref()
                .map(|code| code.trim().to_ascii_uppercase());

            stmt.execute(params![
                rec.bucket_start_ms,
                bucket_secs_i64,
                pid_i64,
                rec.process_name,
                rec.app_group,
                rec.remote_ip,
                remote_port_i64,
                rec.protocol,
                asn_i64,
                rec.asn_org,
                normalized_country,
                rec.service_name,
                rx_i64,
                tx_i64,
            ])?;
        }
    }
    tx.commit()?;
    Ok(records.len())
}

pub(crate) fn query_network_flow_rollups(
    conn: &Connection,
    since_ms: i64,
    until_ms: i64,
    process_filter: Option<&str>,
    country_filter: Option<&str>,
    limit: usize,
) -> Result<Vec<NetworkFlowRollupRecord>, StorageError> {
    if limit == 0 || since_ms > until_ms {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let proc_f = process_filter.map(str::trim).filter(|s| !s.is_empty());
    let country_f = country_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);

    let (where_tail, filter_params): (&str, Vec<rusqlite::types::Value>) = match (proc_f, country_f)
    {
        (None, None) => ("", vec![since_ms.into(), until_ms.into(), limit_i64.into()]),
        (Some(proc_name), None) => (
            "AND process_name = ?3 COLLATE NOCASE",
            vec![
                since_ms.into(),
                until_ms.into(),
                proc_name.to_string().into(),
                limit_i64.into(),
            ],
        ),
        (None, Some(country)) => (
            "AND country_code = ?3 COLLATE NOCASE",
            vec![
                since_ms.into(),
                until_ms.into(),
                country.into(),
                limit_i64.into(),
            ],
        ),
        (Some(proc_name), Some(country)) => (
            "AND process_name = ?3 COLLATE NOCASE\n           AND country_code = ?4 COLLATE NOCASE",
            vec![
                since_ms.into(),
                until_ms.into(),
                proc_name.to_string().into(),
                country.into(),
                limit_i64.into(),
            ],
        ),
    };
    let limit_param = filter_params.len();
    let sql = format!(
        "SELECT {NETWORK_FLOW_ROLLUP_COLUMNS}
         FROM network_flow_rollups
         WHERE bucket_start_ms >= ?1
           AND bucket_start_ms <= ?2
           {where_tail}
         ORDER BY bucket_start_ms DESC, id DESC
         LIMIT ?{limit_param}"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let rows = stmt.query_map(params_from_iter(filter_params), map_network_flow_rollup_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn prune_network_rollups_before(
    conn: &Connection,
    cutoff_ms: i64,
) -> Result<usize, StorageError> {
    let mut stmt =
        match conn.prepare_cached("DELETE FROM network_flow_rollups WHERE bucket_start_ms < ?1") {
            Ok(stmt) => stmt,
            Err(err) if is_missing_table_error(&err) => return Ok(0),
            Err(err) => return Err(StorageError::Sqlite(err)),
        };
    let deleted = stmt.execute(params![cutoff_ms])?;
    Ok(deleted)
}

fn map_network_flow_rollup_row(row: &Row<'_>) -> rusqlite::Result<NetworkFlowRollupRecord> {
    let id: i64 = row.get(0)?;
    let bucket_start_ms: i64 = row.get(1)?;
    let bucket_secs_i64: i64 = row.get(2)?;
    let pid_i64: i64 = row.get(3)?;
    let process_name: String = row.get(4)?;
    let app_group: String = row.get(5)?;
    let remote_ip: String = row.get(6)?;
    let remote_port_i64: i64 = row.get(7)?;
    let protocol: String = row.get(8)?;
    let asn_i64: Option<i64> = row.get(9)?;
    let asn_org: Option<String> = row.get(10)?;
    let country_code: Option<String> = row.get(11)?;
    let service_name: Option<String> = row.get(12)?;
    let rx_i64: i64 = row.get(13)?;
    let tx_i64: i64 = row.get(14)?;

    Ok(NetworkFlowRollupRecord {
        id,
        bucket_start_ms,
        bucket_secs: u32::try_from(bucket_secs_i64).unwrap_or(60),
        pid: u32::try_from(pid_i64).unwrap_or(0),
        process_name,
        app_group,
        remote_ip,
        remote_port: u16::try_from(remote_port_i64).unwrap_or(0),
        protocol,
        asn: asn_i64.and_then(|v| u32::try_from(v).ok()),
        asn_org,
        country_code,
        service_name,
        rx_bytes: u64::try_from(rx_i64).unwrap_or(0),
        tx_bytes: u64::try_from(tx_i64).unwrap_or(0),
    })
}
