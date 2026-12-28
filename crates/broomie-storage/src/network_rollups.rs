use std::collections::HashMap;

use rusqlite::{Connection, Row, TransactionBehavior, params, params_from_iter};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::is_missing_table_error;

/// Retention duration for raw 60-second `network_flow_rollups` rows before downsampling to 3600s.
pub const NETWORK_ROLLUP_RAW_RETENTION_HOURS: i64 = 24;
/// Retention duration for 3600-second `network_flow_rollups` rows before downsampling to 86400s.
pub const NETWORK_ROLLUP_HOURLY_RETENTION_DAYS: i64 = 30;
/// Maximum retention duration for 86400-second `network_flow_rollups` rows before deletion.
pub const NETWORK_ROLLUP_DAILY_RETENTION_DAYS: i64 = 365;

/// Bucket width in seconds for raw network flow rollups.
pub const NETWORK_ROLLUP_RAW_BUCKET_SECS: i64 = 60;
/// Bucket width in seconds for hourly network flow rollups.
pub const NETWORK_ROLLUP_HOURLY_BUCKET_SECS: i64 = 3600;
/// Bucket width in seconds for daily network flow rollups.
pub const NETWORK_ROLLUP_DAILY_BUCKET_SECS: i64 = 86_400;

/// Maximum number of source rows consumed per downsampling tier per retention cycle so
/// write transactions remain bounded even after long offline gaps.
const MAX_DOWNSAMPLE_SOURCE_ROWS_PER_TIER: usize = 50_000;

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

/// Summary of `network_flow_rollups` maintenance performed during a retention prune cycle.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct NetworkRollupRetentionCounts {
    /// Expired rows older than 365 days removed from `network_flow_rollups`.
    pub deleted_expired: usize,
    /// Fine-grained (`bucket_secs < 3600`) rows rolled up into 3600s buckets.
    pub downsampled_3600s: usize,
    /// Sub-daily (`bucket_secs < 86400`) rows rolled up into 86400s buckets.
    pub downsampled_86400s: usize,
}

struct AggregatedRollupBucket {
    bucket_start_ms: i64,
    pid: i64,
    process_name: String,
    app_group: String,
    remote_ip: String,
    remote_port: i64,
    protocol: String,
    asn: Option<i64>,
    asn_org: Option<String>,
    country_code: Option<String>,
    service_name: Option<String>,
    rx_bytes: i64,
    tx_bytes: i64,
}

/// Executes within an active write transaction to enforce the three-tier retention schedule:
/// 1. Delete rows older than `daily_cutoff_ms` (365 days).
/// 2. Roll up `bucket_secs < 86400` older than `hourly_cutoff_ms` (30 days) into `86400s` buckets.
/// 3. Roll up `bucket_secs < 3600` older than `raw_cutoff_ms` (24 hours) into `3600s` buckets.
///
/// Running 86400s before 3600s collapses stale (>30d) raw rows directly into daily buckets in one
/// pass, while merging into any pre-existing target bucket guarantees idempotency and prevents
/// double counting. Each tier is bounded to `MAX_DOWNSAMPLE_SOURCE_ROWS_PER_TIER` rows per pass.
pub(crate) fn downsample_and_prune_network_rollups(
    conn: &Connection,
    raw_cutoff_ms: i64,
    hourly_cutoff_ms: i64,
    daily_cutoff_ms: i64,
) -> Result<NetworkRollupRetentionCounts, StorageError> {
    let deleted_expired = prune_network_rollups_before(conn, daily_cutoff_ms)?;
    let downsampled_86400s = downsample_tier(
        conn,
        NETWORK_ROLLUP_DAILY_BUCKET_SECS,
        hourly_cutoff_ms,
        MAX_DOWNSAMPLE_SOURCE_ROWS_PER_TIER,
    )?;
    let downsampled_3600s = downsample_tier(
        conn,
        NETWORK_ROLLUP_HOURLY_BUCKET_SECS,
        raw_cutoff_ms,
        MAX_DOWNSAMPLE_SOURCE_ROWS_PER_TIER,
    )?;
    Ok(NetworkRollupRetentionCounts {
        deleted_expired,
        downsampled_3600s,
        downsampled_86400s,
    })
}

fn downsample_tier(
    conn: &Connection,
    target_bucket_secs: i64,
    cutoff_ms: i64,
    max_source_rows: usize,
) -> Result<usize, StorageError> {
    if max_source_rows == 0 || target_bucket_secs <= 0 {
        return Ok(0);
    }
    let target_bucket_ms = target_bucket_secs.saturating_mul(1000);
    let max_rows_i64 = i64::try_from(max_source_rows).unwrap_or(i64::MAX);

    conn.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS _broomie_rollup_src (id INTEGER PRIMARY KEY);
         DELETE FROM _broomie_rollup_src;",
    )?;

    let queued = match if target_bucket_secs == NETWORK_ROLLUP_HOURLY_BUCKET_SECS {
        conn.execute(
            "INSERT INTO _broomie_rollup_src (id)
             SELECT id
             FROM network_flow_rollups
             WHERE bucket_secs = ?1
               AND bucket_start_ms < ?2
             ORDER BY bucket_start_ms ASC, id ASC
             LIMIT ?3",
            params![NETWORK_ROLLUP_RAW_BUCKET_SECS, cutoff_ms, max_rows_i64],
        )
    } else if target_bucket_secs == NETWORK_ROLLUP_DAILY_BUCKET_SECS {
        conn.execute(
            "INSERT INTO _broomie_rollup_src (id)
             SELECT id
             FROM network_flow_rollups
             WHERE bucket_secs IN (?1, ?2)
               AND bucket_start_ms < ?3
             ORDER BY bucket_start_ms ASC, id ASC
             LIMIT ?4",
            params![
                NETWORK_ROLLUP_RAW_BUCKET_SECS,
                NETWORK_ROLLUP_HOURLY_BUCKET_SECS,
                cutoff_ms,
                max_rows_i64
            ],
        )
    } else {
        conn.execute(
            "INSERT INTO _broomie_rollup_src (id)
             SELECT id
             FROM network_flow_rollups
             WHERE bucket_secs < ?1
               AND bucket_start_ms < ?2
             ORDER BY bucket_start_ms ASC, id ASC
             LIMIT ?3",
            params![target_bucket_secs, cutoff_ms, max_rows_i64],
        )
    } {
        Ok(n) => n,
        Err(err) if is_missing_table_error(&err) => return Ok(0),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    if queued == 0 {
        return Ok(0);
    }

    let agg_rows = {
        let mut agg_stmt = conn.prepare_cached(
            "SELECT
                CASE
                    WHEN r.bucket_start_ms >= 0 OR r.bucket_start_ms % ?1 = 0
                        THEN (r.bucket_start_ms / ?1) * ?1
                    ELSE ((r.bucket_start_ms / ?1) - 1) * ?1
                END AS aligned_start_ms,
                CASE WHEN MIN(r.pid) = MAX(r.pid) THEN MIN(r.pid) ELSE 0 END AS pid,
                r.process_name,
                r.app_group,
                r.remote_ip,
                r.remote_port,
                r.protocol,
                r.asn,
                MAX(r.asn_org) AS asn_org,
                r.country_code,
                r.service_name,
                SUM(r.rx_bytes) AS rx_sum,
                SUM(r.tx_bytes) AS tx_sum
             FROM network_flow_rollups r
             INNER JOIN _broomie_rollup_src s ON s.id = r.id
             GROUP BY
                aligned_start_ms,
                r.process_name,
                r.app_group,
                r.remote_ip,
                r.remote_port,
                r.protocol,
                r.asn,
                r.country_code,
                r.service_name",
        )?;
        let rows = agg_stmt.query_map(params![target_bucket_ms], |row| {
            Ok(AggregatedRollupBucket {
                bucket_start_ms: row.get(0)?,
                pid: row.get(1)?,
                process_name: row.get(2)?,
                app_group: row.get(3)?,
                remote_ip: row.get(4)?,
                remote_port: row.get(5)?,
                protocol: row.get(6)?,
                asn: row.get(7)?,
                asn_org: row.get(8)?,
                country_code: row.get(9)?,
                service_name: row.get(10)?,
                rx_bytes: value_to_nonneg_i64(row.get(11)?),
                tx_bytes: value_to_nonneg_i64(row.get(12)?),
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out
    };

    let deleted = conn.execute(
        "DELETE FROM network_flow_rollups
         WHERE id IN (SELECT id FROM _broomie_rollup_src)",
        [],
    )?;
    conn.execute("DELETE FROM _broomie_rollup_src", [])?;

    let mut min_aligned_ms = i64::MAX;
    let mut max_aligned_ms = i64::MIN;
    for agg in &agg_rows {
        min_aligned_ms = min_aligned_ms.min(agg.bucket_start_ms);
        max_aligned_ms = max_aligned_ms.max(agg.bucket_start_ms);
    }

    // Preload existing target-tier buckets across the affected time window into a HashMap
    // to eliminate the O(B^2) per-row SELECT loop while preserving exact SQL `=` / `IS` matching.
    #[derive(Hash, PartialEq, Eq)]
    struct RollupMergeKey {
        bucket_start_ms: i64,
        process_name: String,
        app_group: String,
        remote_ip: String,
        remote_port: i64,
        protocol: String,
        asn: Option<i64>,
        country_code: Option<String>,
        service_name: Option<String>,
    }

    let mut existing_map: HashMap<RollupMergeKey, (i64, i64, i64, i64)> = HashMap::new();
    if !agg_rows.is_empty() {
        let mut preload_stmt = conn.prepare_cached(
            "SELECT id, bucket_start_ms, pid, process_name, app_group,
                    remote_ip, remote_port, protocol, asn, country_code,
                    service_name, rx_bytes, tx_bytes
             FROM network_flow_rollups
             WHERE bucket_secs = ?1
               AND bucket_start_ms >= ?2
               AND bucket_start_ms <= ?3
             ORDER BY id ASC",
        )?;
        let rows = preload_stmt.query_map(
            params![target_bucket_secs, min_aligned_ms, max_aligned_ms],
            |row| {
                Ok((
                    RollupMergeKey {
                        bucket_start_ms: row.get(1)?,
                        process_name: row.get(3)?,
                        app_group: row.get(4)?,
                        remote_ip: row.get(5)?,
                        remote_port: row.get(6)?,
                        protocol: row.get(7)?,
                        asn: row.get(8)?,
                        country_code: row.get(9)?,
                        service_name: row.get(10)?,
                    },
                    (row.get(0)?, row.get(2)?, row.get(11)?, row.get(12)?),
                ))
            },
        )?;
        for row in rows {
            let (key, val) = row?;
            // Preserve `ORDER BY id ASC LIMIT 1` semantics if duplicate target rows already exist.
            existing_map.entry(key).or_insert(val);
        }
    }

    let mut update_existing_stmt = conn.prepare_cached(
        "UPDATE network_flow_rollups
         SET pid = ?1,
             asn_org = COALESCE(asn_org, ?2),
             rx_bytes = ?3,
             tx_bytes = ?4
         WHERE id = ?5",
    )?;
    let mut insert_stmt = conn.prepare_cached(INSERT_NETWORK_FLOW_ROLLUP_SQL)?;

    for agg in agg_rows {
        let key = RollupMergeKey {
            bucket_start_ms: agg.bucket_start_ms,
            process_name: agg.process_name,
            app_group: agg.app_group,
            remote_ip: agg.remote_ip,
            remote_port: agg.remote_port,
            protocol: agg.protocol,
            asn: agg.asn,
            country_code: agg.country_code,
            service_name: agg.service_name,
        };

        if let Some((existing_id, existing_pid, existing_rx, existing_tx)) =
            existing_map.get_mut(&key)
        {
            let merged_pid = if *existing_pid == agg.pid {
                *existing_pid
            } else {
                0
            };
            let merged_rx = (*existing_rx).max(0).saturating_add(agg.rx_bytes);
            let merged_tx = (*existing_tx).max(0).saturating_add(agg.tx_bytes);
            update_existing_stmt.execute(params![
                merged_pid,
                agg.asn_org,
                merged_rx,
                merged_tx,
                *existing_id,
            ])?;
            *existing_pid = merged_pid;
            *existing_rx = merged_rx;
            *existing_tx = merged_tx;
        } else {
            insert_stmt.execute(params![
                key.bucket_start_ms,
                target_bucket_secs,
                agg.pid,
                key.process_name,
                key.app_group,
                key.remote_ip,
                key.remote_port,
                key.protocol,
                key.asn,
                agg.asn_org,
                key.country_code,
                key.service_name,
                agg.rx_bytes,
                agg.tx_bytes,
            ])?;
            let new_id = conn.last_insert_rowid();
            existing_map.insert(key, (new_id, agg.pid, agg.rx_bytes, agg.tx_bytes));
        }
    }

    Ok(deleted)
}

fn value_to_nonneg_i64(val: rusqlite::types::Value) -> i64 {
    match val {
        rusqlite::types::Value::Integer(n) => n.max(0),
        rusqlite::types::Value::Real(f) if f.is_finite() && f >= 0.0 => {
            if f >= i64::MAX as f64 {
                i64::MAX
            } else {
                f as i64
            }
        }
        _ => 0,
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StorageDb;

    #[test]
    fn downsample_tier_merges_existing_buckets_and_handles_nulls() {
        let db = StorageDb::open_in_memory().expect("open in-memory db");
        let hour_ms = 3_600_000_i64 * 1_000;
        let pre_existing = NetworkFlowRollupRecord {
            id: 0,
            bucket_start_ms: hour_ms,
            bucket_secs: 3600,
            pid: 100,
            process_name: "curl".to_string(),
            app_group: "net".to_string(),
            remote_ip: "93.184.216.34".to_string(),
            remote_port: 443,
            protocol: "tcp".to_string(),
            asn: None,
            asn_org: None,
            country_code: None,
            service_name: None,
            rx_bytes: 500,
            tx_bytes: 200,
        };
        let raw_same_pid = NetworkFlowRollupRecord {
            id: 0,
            bucket_start_ms: hour_ms + 60_000,
            bucket_secs: 60,
            pid: 100,
            process_name: "curl".to_string(),
            app_group: "net".to_string(),
            remote_ip: "93.184.216.34".to_string(),
            remote_port: 443,
            protocol: "tcp".to_string(),
            asn: None,
            asn_org: Some("Example".to_string()),
            country_code: None,
            service_name: None,
            rx_bytes: 300,
            tx_bytes: 100,
        };
        let raw_diff_pid = NetworkFlowRollupRecord {
            id: 0,
            bucket_start_ms: hour_ms + 120_000,
            bucket_secs: 60,
            pid: 202,
            process_name: "curl".to_string(),
            app_group: "net".to_string(),
            remote_ip: "93.184.216.34".to_string(),
            remote_port: 443,
            protocol: "tcp".to_string(),
            asn: None,
            asn_org: None,
            country_code: None,
            service_name: None,
            rx_bytes: 50,
            tx_bytes: 25,
        };
        db.insert_network_flow_rollups_batch(&[pre_existing, raw_same_pid, raw_diff_pid])
            .expect("insert rollups");

        let counts = db
            .with_writer_mut(|conn| {
                downsample_and_prune_network_rollups(conn, hour_ms + 3_600_000, 0, 0)
            })
            .expect("downsample");
        assert_eq!(counts.downsampled_3600s, 2);

        let rows = db
            .query_network_flow_rollups(hour_ms, hour_ms + 3_600_000, None, None, 10)
            .expect("query rollups");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].bucket_secs, 3600);
        assert_eq!(rows[0].rx_bytes, 850);
        assert_eq!(rows[0].tx_bytes, 325);
        assert_eq!(rows[0].pid, 0);
        assert_eq!(rows[0].asn_org.as_deref(), Some("Example"));
    }

    #[test]
    fn downsample_tier_uses_idx_net_rollups_bucket_secs_ts_for_discrete_tiers() {
        let db = StorageDb::open_in_memory().expect("open in-memory db");
        let daily_plan: Vec<String> = db
            .with_reader(|conn| {
                let mut stmt = conn.prepare(
                    "EXPLAIN QUERY PLAN
                     SELECT id
                     FROM network_flow_rollups
                     WHERE bucket_secs IN (?1, ?2)
                       AND bucket_start_ms < ?3
                     ORDER BY bucket_start_ms ASC, id ASC
                     LIMIT ?4",
                )?;
                let rows = stmt.query_map(
                    params![
                        NETWORK_ROLLUP_RAW_BUCKET_SECS,
                        NETWORK_ROLLUP_HOURLY_BUCKET_SECS,
                        10_000_i64,
                        100_i64
                    ],
                    |row| row.get::<_, String>(3),
                )?;
                let mut details = Vec::new();
                for r in rows {
                    details.push(r?);
                }
                Ok(details)
            })
            .expect("explain query plan");
        assert!(
            daily_plan
                .iter()
                .any(|d| d.contains("idx_net_rollups_bucket_secs_ts")),
            "expected idx_net_rollups_bucket_secs_ts in query plan, got: {daily_plan:?}"
        );
    }
}
