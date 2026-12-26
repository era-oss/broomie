use std::io::ErrorKind;
use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, ErrorCode, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::audit::ensure_chain_state_row;
use crate::connection::is_missing_table_error;
use crate::error::StorageError;
use crate::install_traces::format_utc_rfc3339;
use crate::migrations::{AUTO_VACUUM_INCREMENTAL, read_auto_vacuum, table_columns};
use crate::{
    agent_flights, agent_ingest, app_sleep, app_sleep_units, backup_drills, cleanup_proposals,
    disk_snapshots, media_cache, network_rollups, quarantine, recovery, smart_history,
    smart_samples, snapshots,
};

/// Default retention window (days) for ephemeral telemetry and finished operational records.
pub const DEFAULT_TELEMETRY_RETENTION_DAYS: i64 = 30;
/// Default minimum retention window (days) for `audit_logs`.
pub const DEFAULT_AUDIT_LOG_RETENTION_DAYS: i64 = 90;
/// Default retention window (days) for acknowledged `sentinel_events`.
pub const DEFAULT_SENTINEL_EVENT_RETENTION_DAYS: i64 = 30;
/// Default minimum retention window (days) for reverted `privacy_rollback_entries`.
pub const DEFAULT_PRIVACY_ROLLBACK_RETENTION_DAYS: i64 = 90;
/// Default minimum retention window (days) for `install_traces`.
pub const DEFAULT_INSTALL_TRACE_RETENTION_DAYS: i64 = 180;
/// Default retention window (days) for orphaned `agent_usage_offsets`.
pub const DEFAULT_AGENT_USAGE_OFFSET_RETENTION_DAYS: i64 = 30;
/// Default minimum retention window (days) for `disk_snapshots`.
pub const DEFAULT_DISK_SNAPSHOT_RETENTION_DAYS: i64 = 90;
/// Default minimum retention window (days) for `smart_samples`.
pub const DEFAULT_SMART_SAMPLE_RETENTION_DAYS: i64 = 180;
/// Default minimum retention window (days) for Scrutiny-class `smart_history_samples`.
pub const DEFAULT_SMART_HISTORY_RETENTION_DAYS: i64 = 365;
/// Default minimum retention window (days) for `backup_drill_runs`.
pub const DEFAULT_BACKUP_DRILL_RETENTION_DAYS: i64 = 180;
/// Default bounded freelist pages reclaimed per `PRAGMA incremental_vacuum(N)` cycle.
pub const DEFAULT_VACUUM_FREELIST_PAGES: u32 = 4096;
/// Default maximum number of rows retained in `process_write_samples`.
pub const DEFAULT_MAX_PROCESS_WRITE_SAMPLES_ROWS: usize = 250_000;

const PROCESS_WRITE_SAMPLES_PRUNE_BATCH_SIZE: usize = 25_000;
const WAL_CHECKPOINT_BOUNDED_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

fn default_smart_history_days() -> i64 {
    DEFAULT_SMART_HISTORY_RETENTION_DAYS
}

fn default_backup_drill_days() -> i64 {
    DEFAULT_BACKUP_DRILL_RETENTION_DAYS
}

fn default_max_process_write_samples_rows() -> usize {
    DEFAULT_MAX_PROCESS_WRITE_SAMPLES_ROWS
}

/// Configurable per-table retention windows and post-prune compaction budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    /// Retention window in days for telemetry snapshots, finished recovery sessions, media hash
    /// cache, finalized proposals/flights, network rollups, woken app sleep, and purged quarantine rows.
    pub telemetry_days: i64,
    /// Retention window in days for `audit_logs`.
    pub audit_log_days: i64,
    /// Retention window in days for acknowledged `sentinel_events` (unacknowledged events are kept).
    pub sentinel_event_days: i64,
    /// Retention window in days for reverted `privacy_rollback_entries` (un-reverted rules are kept).
    pub privacy_rollback_days: i64,
    /// Retention window in days for `install_traces`.
    pub install_trace_days: i64,
    /// Retention window in days for orphaned `agent_usage_offsets` (rows whose files still exist are kept).
    pub agent_usage_offset_days: i64,
    /// Retention window in days for `disk_snapshots`.
    pub disk_snapshot_days: i64,
    /// Retention window in days for `smart_samples`.
    pub smart_sample_days: i64,
    /// Retention window in days for `smart_history_samples`.
    #[serde(default = "default_smart_history_days")]
    pub smart_history_days: i64,
    /// Retention window in days for `backup_drill_runs`.
    #[serde(default = "default_backup_drill_days")]
    pub backup_drill_days: i64,
    /// Maximum freelist pages to reclaim via `PRAGMA incremental_vacuum(N)` (`0` disables vacuum).
    pub vacuum_freelist_pages: u32,
    /// Maximum number of rows retained in `process_write_samples` (`0` disables the row cap).
    #[serde(default = "default_max_process_write_samples_rows")]
    pub max_process_write_samples_rows: usize,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            telemetry_days: DEFAULT_TELEMETRY_RETENTION_DAYS,
            audit_log_days: DEFAULT_AUDIT_LOG_RETENTION_DAYS,
            sentinel_event_days: DEFAULT_SENTINEL_EVENT_RETENTION_DAYS,
            privacy_rollback_days: DEFAULT_PRIVACY_ROLLBACK_RETENTION_DAYS,
            install_trace_days: DEFAULT_INSTALL_TRACE_RETENTION_DAYS,
            agent_usage_offset_days: DEFAULT_AGENT_USAGE_OFFSET_RETENTION_DAYS,
            disk_snapshot_days: DEFAULT_DISK_SNAPSHOT_RETENTION_DAYS,
            smart_sample_days: DEFAULT_SMART_SAMPLE_RETENTION_DAYS,
            smart_history_days: DEFAULT_SMART_HISTORY_RETENTION_DAYS,
            backup_drill_days: DEFAULT_BACKUP_DRILL_RETENTION_DAYS,
            vacuum_freelist_pages: DEFAULT_VACUUM_FREELIST_PAGES,
            max_process_write_samples_rows: DEFAULT_MAX_PROCESS_WRITE_SAMPLES_ROWS,
        }
    }
}

/// Summary of deleted rows and WAL/vacuum compaction from a retention prune cycle.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPruneReport {
    /// Deleted rows from `dir_snapshots`.
    pub deleted_dir_snapshots: usize,
    /// Deleted rows from `process_write_samples`.
    pub deleted_process_write_samples: usize,
    /// Deleted finished rows from `recovery_sessions` (plus cascaded `recovery_candidates`).
    pub deleted_recovery_sessions: usize,
    /// Deleted rows from `media_hashes`.
    pub deleted_media_hashes: usize,
    /// Deleted rows from `disk_snapshots`.
    pub deleted_disk_snapshots: usize,
    /// Deleted rows from `smart_samples`.
    pub deleted_smart_samples: usize,
    /// Deleted rows from `smart_history_samples`.
    #[serde(default)]
    pub deleted_smart_history_samples: usize,
    /// Deleted rows from `backup_drill_runs`.
    #[serde(default)]
    pub deleted_backup_drill_runs: usize,
    /// Deleted non-pending rows from `signed_cleanup_proposals`.
    pub deleted_signed_cleanup_proposals: usize,
    /// Deleted finished rows from `agent_flight_sessions`.
    pub deleted_agent_flight_sessions: usize,
    /// Deleted rows from `network_flow_rollups` (expired beyond 365-day retention).
    pub deleted_network_flow_rollups: usize,
    /// Fine-grained `network_flow_rollups` rows rolled up into 3600s hourly buckets.
    #[serde(default)]
    pub downsampled_network_flow_rollups_3600s: usize,
    /// Sub-daily `network_flow_rollups` rows rolled up into 86400s daily buckets.
    #[serde(default)]
    pub downsampled_network_flow_rollups_86400s: usize,
    /// Deleted finished rows from `agent_ingest_sessions`.
    #[serde(default)]
    pub deleted_agent_ingest_sessions: usize,
    /// Deleted rows from `agent_ingest_spans` (expired or cascaded from finished sessions).
    #[serde(default)]
    pub deleted_agent_ingest_spans: usize,
    /// Deleted woken rows from `app_sleep_state`.
    pub deleted_app_sleep_states: usize,
    /// Deleted restored rows from `app_sleep_units`.
    #[serde(default)]
    pub deleted_app_sleep_units: usize,
    /// Deleted non-quarantined rows from `quarantine_entries`.
    pub deleted_quarantine_entries: usize,
    /// Deleted rows from `audit_logs`.
    pub deleted_audit_logs: usize,
    /// Deleted acknowledged rows from `sentinel_events`.
    pub deleted_sentinel_events: usize,
    /// Deleted reverted rows from `privacy_rollback_entries`.
    pub deleted_privacy_rollback_entries: usize,
    /// Deleted rows from `install_traces`.
    pub deleted_install_traces: usize,
    /// Deleted orphaned rows from `agent_usage_offsets`.
    pub deleted_agent_usage_offsets: usize,
    /// Total rows deleted across all pruned tables.
    pub total_deleted: usize,
    /// Whether `PRAGMA wal_checkpoint(TRUNCATE)` encountered an active concurrent lock.
    pub wal_checkpoint_busy: bool,
    /// Number of WAL frames checkpointed during post-prune compaction (`-1` if not WAL).
    pub wal_pages_checkpointed: i64,
    /// Whether `PRAGMA incremental_vacuum` executed after pruning.
    pub incremental_vacuum_ran: bool,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RetentionCutoffs {
    now: DateTime<Utc>,
    telemetry: DateTime<Utc>,
    audit_log: DateTime<Utc>,
    sentinel_event: DateTime<Utc>,
    privacy_rollback: DateTime<Utc>,
    install_trace: DateTime<Utc>,
    pub(crate) agent_usage_offset: DateTime<Utc>,
    disk_snapshot: DateTime<Utc>,
    smart_sample: DateTime<Utc>,
    smart_history: DateTime<Utc>,
    backup_drill: DateTime<Utc>,
    vacuum_freelist_pages: u32,
    max_process_write_samples_rows: usize,
}

impl RetentionCutoffs {
    pub(crate) fn from_legacy_cutoff(now: DateTime<Utc>, cutoff: DateTime<Utc>) -> Self {
        Self {
            now,
            telemetry: cutoff,
            audit_log: cutoff.min(now - Duration::days(DEFAULT_AUDIT_LOG_RETENTION_DAYS)),
            sentinel_event: cutoff.min(now - Duration::days(DEFAULT_SENTINEL_EVENT_RETENTION_DAYS)),
            privacy_rollback: cutoff
                .min(now - Duration::days(DEFAULT_PRIVACY_ROLLBACK_RETENTION_DAYS)),
            install_trace: cutoff.min(now - Duration::days(DEFAULT_INSTALL_TRACE_RETENTION_DAYS)),
            agent_usage_offset: cutoff
                .min(now - Duration::days(DEFAULT_AGENT_USAGE_OFFSET_RETENTION_DAYS)),
            disk_snapshot: cutoff.min(now - Duration::days(DEFAULT_DISK_SNAPSHOT_RETENTION_DAYS)),
            smart_sample: cutoff.min(now - Duration::days(DEFAULT_SMART_SAMPLE_RETENTION_DAYS)),
            smart_history: cutoff.min(now - Duration::days(DEFAULT_SMART_HISTORY_RETENTION_DAYS)),
            backup_drill: cutoff.min(now - Duration::days(DEFAULT_BACKUP_DRILL_RETENTION_DAYS)),
            vacuum_freelist_pages: DEFAULT_VACUUM_FREELIST_PAGES,
            max_process_write_samples_rows: DEFAULT_MAX_PROCESS_WRITE_SAMPLES_ROWS,
        }
    }

    pub(crate) fn from_policy(now: DateTime<Utc>, policy: &RetentionPolicy) -> Self {
        let shift = |days: i64| now - Duration::days(days.max(0));
        Self {
            now,
            telemetry: shift(policy.telemetry_days),
            audit_log: shift(policy.audit_log_days),
            sentinel_event: shift(policy.sentinel_event_days),
            privacy_rollback: shift(policy.privacy_rollback_days),
            install_trace: shift(policy.install_trace_days),
            agent_usage_offset: shift(policy.agent_usage_offset_days),
            disk_snapshot: shift(policy.disk_snapshot_days),
            smart_sample: shift(policy.smart_sample_days),
            smart_history: shift(policy.smart_history_days),
            backup_drill: shift(policy.backup_drill_days),
            vacuum_freelist_pages: policy.vacuum_freelist_pages,
            max_process_write_samples_rows: policy.max_process_write_samples_rows,
        }
    }
}

#[cfg(test)]
pub(crate) fn prune_retention_all_conn(
    conn: &mut Connection,
    cutoff: DateTime<Utc>,
) -> Result<usize, StorageError> {
    let now = Utc::now();
    let cutoffs = RetentionCutoffs::from_legacy_cutoff(now, cutoff);
    let candidates = select_agent_usage_offset_candidates_before(
        conn,
        cutoffs.agent_usage_offset.timestamp_millis(),
    )?;
    let stale_paths = filter_missing_agent_usage_offset_paths(candidates);
    let report = prune_with_cutoffs_and_stale_offsets_conn(conn, cutoffs, &stale_paths)?;
    Ok(report.total_deleted)
}

pub(crate) fn select_agent_usage_offset_candidates_before(
    conn: &Connection,
    cutoff_ms: i64,
) -> Result<Vec<String>, StorageError> {
    let mut select_stmt = match conn
        .prepare_cached("SELECT file_path FROM agent_usage_offsets WHERE updated_at_ms < ?1")
    {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let rows = select_stmt.query_map(params![cutoff_ms], |row| row.get::<_, String>(0))?;
    let mut candidates = Vec::new();
    for row in rows {
        candidates.push(row?);
    }
    Ok(candidates)
}

pub(crate) fn filter_missing_agent_usage_offset_paths(candidates: Vec<String>) -> Vec<String> {
    let mut stale_paths = Vec::new();
    for file_path in candidates {
        // Never purge cached byte offsets while the tracked log file still exists on disk.
        if matches!(
            std::fs::symlink_metadata(Path::new(&file_path)),
            Err(err) if err.kind() == ErrorKind::NotFound
        ) {
            stale_paths.push(file_path);
        }
    }
    stale_paths
}

pub(crate) fn prune_with_cutoffs_and_stale_offsets_conn(
    conn: &mut Connection,
    cutoffs: RetentionCutoffs,
    stale_agent_offset_paths: &[String],
) -> Result<RetentionPruneReport, StorageError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (del_dirs, del_writes) = snapshots::delete_telemetry_before(&tx, cutoffs.telemetry)?;
    let del_sessions = recovery::delete_finished_sessions_before_conn(&tx, cutoffs.telemetry)?;
    let del_media = match media_cache::delete_media_hashes_older_than(&tx, cutoffs.telemetry) {
        Ok(n) => n,
        Err(StorageError::Sqlite(err)) if is_missing_table_error(&err) => 0,
        Err(err) => return Err(err),
    };
    let del_disk_snapshots = match disk_snapshots::prune_disk_snapshots_older_than(
        &tx,
        cutoffs.disk_snapshot.timestamp_millis(),
    ) {
        Ok(n) => n,
        Err(StorageError::Sqlite(err)) if is_missing_table_error(&err) => 0,
        Err(err) => return Err(err),
    };
    let del_smart_samples = match smart_samples::prune_smart_samples_older_than(
        &tx,
        cutoffs.smart_sample.timestamp_millis(),
    ) {
        Ok(n) => n,
        Err(StorageError::Sqlite(err)) if is_missing_table_error(&err) => 0,
        Err(err) => return Err(err),
    };
    let del_smart_history_samples = match smart_history::prune_smart_history_samples_older_than(
        &tx,
        cutoffs.smart_history.timestamp_millis(),
    ) {
        Ok(n) => n,
        Err(StorageError::Sqlite(err)) if is_missing_table_error(&err) => 0,
        Err(err) => return Err(err),
    };
    let del_backup_drill_runs = match backup_drills::prune_backup_drill_runs_older_than(
        &tx,
        cutoffs.backup_drill.timestamp_millis(),
    ) {
        Ok(n) => n,
        Err(StorageError::Sqlite(err)) if is_missing_table_error(&err) => 0,
        Err(err) => return Err(err),
    };
    // `mcp_baselines` and `trigger_rules` are user-configured/pinned and must never auto-expire.
    let del_proposals =
        cleanup_proposals::prune_non_pending_proposals_before(&tx, cutoffs.telemetry)?;
    let del_flights = agent_flights::prune_finished_flight_sessions_before(&tx, cutoffs.telemetry)?;
    let telemetry_ms = cutoffs.telemetry.timestamp_millis();
    let (del_ingest_sessions, del_ingest_spans) =
        agent_ingest::prune_agent_ingest_before(&tx, telemetry_ms)?;
    let raw_rollup_cutoff_ms = (cutoffs.now
        - Duration::hours(network_rollups::NETWORK_ROLLUP_RAW_RETENTION_HOURS))
    .timestamp_millis();
    let hourly_rollup_cutoff_ms = (cutoffs.now
        - Duration::days(network_rollups::NETWORK_ROLLUP_HOURLY_RETENTION_DAYS))
    .timestamp_millis();
    let daily_rollup_cutoff_ms = (cutoffs.now
        - Duration::days(network_rollups::NETWORK_ROLLUP_DAILY_RETENTION_DAYS))
    .timestamp_millis();
    let net_rollup_counts = network_rollups::downsample_and_prune_network_rollups(
        &tx,
        raw_rollup_cutoff_ms,
        hourly_rollup_cutoff_ms,
        daily_rollup_cutoff_ms,
    )?;
    let del_net_rollups = net_rollup_counts.deleted_expired;
    let del_app_sleep = app_sleep::prune_woken_app_sleep_before(&tx, telemetry_ms)?;
    let del_app_sleep_units =
        app_sleep_units::prune_restored_app_sleep_units_before(&tx, telemetry_ms)?;
    let del_quarantine = quarantine::prune_non_quarantined_entries_before(&tx, telemetry_ms)?;

    let del_audit_logs = prune_audit_logs_before(&tx, cutoffs.audit_log.timestamp_millis())?;
    let del_sentinel_events =
        prune_acknowledged_sentinel_events_before(&tx, cutoffs.sentinel_event.timestamp_millis())?;
    let del_privacy_rollbacks =
        prune_reverted_privacy_rollbacks_before(&tx, cutoffs.privacy_rollback.timestamp_millis())?;
    let del_install_traces =
        prune_install_traces_before(&tx, &format_utc_rfc3339(cutoffs.install_trace))?;
    let del_agent_offsets = delete_stale_agent_usage_offsets_before(
        &tx,
        stale_agent_offset_paths,
        cutoffs.agent_usage_offset.timestamp_millis(),
    )?;

    tx.commit()?;

    // Enforce bounded max-row retention on `process_write_samples` in short write transactions
    // after time-based pruning commits, avoiding long lock holds or any FS I/O under locks.
    let del_excess_writes =
        prune_excess_process_write_samples_batched(conn, cutoffs.max_process_write_samples_rows)?;
    let del_writes = del_writes + del_excess_writes;

    let total_deleted = del_dirs
        + del_writes
        + del_sessions
        + del_media
        + del_disk_snapshots
        + del_smart_samples
        + del_smart_history_samples
        + del_backup_drill_runs
        + del_proposals
        + del_flights
        + del_ingest_sessions
        + del_ingest_spans
        + del_net_rollups
        + del_app_sleep
        + del_app_sleep_units
        + del_quarantine
        + del_audit_logs
        + del_sentinel_events
        + del_privacy_rollbacks
        + del_install_traces
        + del_agent_offsets;

    let (incremental_vacuum_ran, wal_checkpoint_busy, wal_pages_checkpointed) =
        run_post_prune_hygiene(conn, cutoffs.vacuum_freelist_pages)?;

    Ok(RetentionPruneReport {
        deleted_dir_snapshots: del_dirs,
        deleted_process_write_samples: del_writes,
        deleted_recovery_sessions: del_sessions,
        deleted_media_hashes: del_media,
        deleted_disk_snapshots: del_disk_snapshots,
        deleted_smart_samples: del_smart_samples,
        deleted_smart_history_samples: del_smart_history_samples,
        deleted_backup_drill_runs: del_backup_drill_runs,
        deleted_signed_cleanup_proposals: del_proposals,
        deleted_agent_flight_sessions: del_flights,
        deleted_network_flow_rollups: del_net_rollups,
        downsampled_network_flow_rollups_3600s: net_rollup_counts.downsampled_3600s,
        downsampled_network_flow_rollups_86400s: net_rollup_counts.downsampled_86400s,
        deleted_agent_ingest_sessions: del_ingest_sessions,
        deleted_agent_ingest_spans: del_ingest_spans,
        deleted_app_sleep_states: del_app_sleep,
        deleted_app_sleep_units: del_app_sleep_units,
        deleted_quarantine_entries: del_quarantine,
        deleted_audit_logs: del_audit_logs,
        deleted_sentinel_events: del_sentinel_events,
        deleted_privacy_rollback_entries: del_privacy_rollbacks,
        deleted_install_traces: del_install_traces,
        deleted_agent_usage_offsets: del_agent_offsets,
        total_deleted,
        wal_checkpoint_busy,
        wal_pages_checkpointed,
        incremental_vacuum_ran,
    })
}

fn delete_by_cutoff(conn: &Connection, sql: &str, cutoff_ms: i64) -> Result<usize, StorageError> {
    let mut stmt = match conn.prepare_cached(sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(0),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    Ok(stmt.execute(params![cutoff_ms])?)
}

fn prune_audit_logs_before(conn: &Connection, cutoff_ms: i64) -> Result<usize, StorageError> {
    let cols = table_columns(conn, "audit_logs")?;
    if cols.is_empty() {
        return Ok(0);
    }
    if !cols.contains("entry_hash") {
        return delete_by_cutoff(
            conn,
            "DELETE FROM audit_logs WHERE timestamp_ms < ?1",
            cutoff_ms,
        );
    }

    let first_kept_id: Option<i64> = conn
        .prepare_cached("SELECT MIN(id) FROM audit_logs WHERE timestamp_ms >= ?1")?
        .query_row(params![cutoff_ms], |row| row.get(0))?;

    let (max_deleted_id, hashed_deleted_count, last_hashed): (
        Option<i64>,
        i64,
        Option<(i64, String)>,
    ) = if let Some(kept_id) = first_kept_id {
        let max_id: Option<i64> = conn
            .prepare_cached("SELECT MAX(id) FROM audit_logs WHERE id < ?1")?
            .query_row(params![kept_id], |row| row.get(0))?;
        if max_id.is_none() {
            return Ok(0);
        }
        let hashed_count: i64 = conn
            .prepare_cached(
                "SELECT COUNT(*) FROM audit_logs WHERE id < ?1 AND entry_hash IS NOT NULL",
            )?
            .query_row(params![kept_id], |row| row.get(0))?;
        let last_hashed_row = conn
            .prepare_cached(
                "SELECT id, entry_hash FROM audit_logs
                 WHERE id < ?1 AND entry_hash IS NOT NULL
                 ORDER BY id DESC LIMIT 1",
            )?
            .query_row(params![kept_id], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .optional()?;
        (max_id, hashed_count, last_hashed_row)
    } else {
        let max_id: Option<i64> = conn
            .prepare_cached("SELECT MAX(id) FROM audit_logs")?
            .query_row([], |row| row.get(0))?;
        if max_id.is_none() {
            return Ok(0);
        }
        let hashed_count: i64 = conn
            .prepare_cached("SELECT COUNT(*) FROM audit_logs WHERE entry_hash IS NOT NULL")?
            .query_row([], |row| row.get(0))?;
        let last_hashed_row = conn
            .prepare_cached(
                "SELECT id, entry_hash FROM audit_logs
                 WHERE entry_hash IS NOT NULL
                 ORDER BY id DESC LIMIT 1",
            )?
            .query_row([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .optional()?;
        (max_id, hashed_count, last_hashed_row)
    };

    let state_cols = table_columns(conn, "audit_chain_state")?;
    if !state_cols.is_empty() {
        ensure_chain_state_row(conn)?;
        if let Some((last_id, last_hash)) = last_hashed {
            conn.prepare_cached(
                "UPDATE audit_chain_state
                 SET anchor_after_id = MAX(anchor_after_id, ?1),
                     anchor_hash = ?2,
                     pruned_hashed_rows = pruned_hashed_rows + ?3
                 WHERE id = 1",
            )?
            .execute(params![last_id, last_hash, hashed_deleted_count])?;
        } else if let Some(max_id) = max_deleted_id {
            conn.prepare_cached(
                "UPDATE audit_chain_state
                 SET anchor_after_id = MAX(anchor_after_id, ?1)
                 WHERE id = 1",
            )?
            .execute(params![max_id])?;
        }
    }

    let deleted = if let Some(kept_id) = first_kept_id {
        conn.prepare_cached("DELETE FROM audit_logs WHERE id < ?1")?
            .execute(params![kept_id])?
    } else {
        conn.prepare_cached("DELETE FROM audit_logs")?.execute([])?
    };
    Ok(deleted)
}

fn prune_acknowledged_sentinel_events_before(
    conn: &Connection,
    cutoff_ms: i64,
) -> Result<usize, StorageError> {
    // Unacknowledged sentinel events remain active until a user reviews or dismisses them.
    delete_by_cutoff(
        conn,
        "DELETE FROM sentinel_events
         WHERE acknowledged != 0
           AND captured_at_ms < ?1",
        cutoff_ms,
    )
}

fn prune_reverted_privacy_rollbacks_before(
    conn: &Connection,
    cutoff_ms: i64,
) -> Result<usize, StorageError> {
    // Active un-reverted hardening changes (`reverted_at_ms IS NULL`) must never be deleted.
    delete_by_cutoff(
        conn,
        "DELETE FROM privacy_rollback_entries
         WHERE reverted_at_ms IS NOT NULL
           AND reverted_at_ms < ?1",
        cutoff_ms,
    )
}

fn prune_install_traces_before(
    conn: &Connection,
    cutoff_rfc3339: &str,
) -> Result<usize, StorageError> {
    let mut stmt = match conn.prepare_cached("DELETE FROM install_traces WHERE created_at < ?1") {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(0),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    Ok(stmt.execute(params![cutoff_rfc3339])?)
}

fn delete_stale_agent_usage_offsets_before(
    conn: &Connection,
    stale_paths: &[String],
    cutoff_ms: i64,
) -> Result<usize, StorageError> {
    if stale_paths.is_empty() {
        return Ok(0);
    }

    // Re-check `updated_at_ms < ?2` inside the write transaction so a row refreshed concurrently
    // after our lock-free `symlink_metadata` probe is never deleted.
    let mut del_stmt = match conn.prepare_cached(
        "DELETE FROM agent_usage_offsets WHERE file_path = ?1 AND updated_at_ms < ?2",
    ) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(0),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let mut deleted = 0usize;
    for path in stale_paths {
        deleted += del_stmt.execute(params![path, cutoff_ms])?;
    }
    Ok(deleted)
}

fn prune_excess_process_write_samples_batched(
    conn: &mut Connection,
    max_rows: usize,
) -> Result<usize, StorageError> {
    if max_rows == 0 {
        return Ok(0);
    }
    let total_rows: i64 =
        match conn.query_row("SELECT COUNT(*) FROM process_write_samples", [], |r| {
            r.get(0)
        }) {
            Ok(n) => n,
            Err(err) if is_missing_table_error(&err) => return Ok(0),
            Err(err) => return Err(StorageError::Sqlite(err)),
        };
    let total_usize = usize::try_from(total_rows.max(0)).unwrap_or(usize::MAX);
    let mut remaining = total_usize.saturating_sub(max_rows);
    if remaining == 0 {
        return Ok(0);
    }

    let mut total_deleted = 0usize;
    while remaining > 0 {
        let batch_limit = i64::try_from(remaining.min(PROCESS_WRITE_SAMPLES_PRUNE_BATCH_SIZE))
            .unwrap_or(i64::MAX);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let deleted = match tx.execute(
            "DELETE FROM process_write_samples
             WHERE id IN (
                 SELECT id FROM process_write_samples
                 ORDER BY captured_at_ms ASC, id ASC
                 LIMIT ?1
             )",
            params![batch_limit],
        ) {
            Ok(n) => n,
            Err(err) if is_missing_table_error(&err) => {
                tx.rollback().ok();
                return Ok(total_deleted);
            }
            Err(err) => return Err(StorageError::Sqlite(err)),
        };
        tx.commit()?;
        if deleted == 0 {
            break;
        }
        total_deleted = total_deleted.saturating_add(deleted);
        remaining = remaining.saturating_sub(deleted);
    }
    Ok(total_deleted)
}

struct BusyTimeoutGuard<'a> {
    conn: &'a Connection,
    restore_ms: i64,
}

impl Drop for BusyTimeoutGuard<'_> {
    fn drop(&mut self) {
        let ms = u64::try_from(self.restore_ms.max(0)).unwrap_or(0);
        self.conn
            .busy_timeout(std::time::Duration::from_millis(ms))
            .ok();
    }
}

pub(crate) fn run_post_prune_hygiene(
    conn: &Connection,
    vacuum_freelist_pages: u32,
) -> Result<(bool, bool, i64), StorageError> {
    let vacuum_ran = incremental_vacuum_conn(conn, vacuum_freelist_pages)?;
    let (busy, _log, checkpointed) = wal_checkpoint_truncate_conn(conn)?;
    Ok((vacuum_ran, busy, checkpointed))
}

pub(crate) fn incremental_vacuum_conn(
    conn: &Connection,
    max_pages: u32,
) -> Result<bool, StorageError> {
    if max_pages == 0 || read_auto_vacuum(conn)? != AUTO_VACUUM_INCREMENTAL {
        return Ok(false);
    }
    // Run incremental vacuum before WAL truncation so freed-page truncations flush into the main DB.
    let mut stmt = conn.prepare(&format!("PRAGMA incremental_vacuum({max_pages})"))?;
    let mut rows = stmt.query([])?;
    while rows.next()?.is_some() {}
    Ok(true)
}

pub(crate) fn wal_checkpoint_truncate_conn(
    conn: &Connection,
) -> Result<(bool, i64, i64), StorageError> {
    let prev_timeout_ms: i64 = conn.query_row("PRAGMA busy_timeout", [], |r| r.get(0))?;
    let _guard = BusyTimeoutGuard {
        conn,
        restore_ms: prev_timeout_ms,
    };
    conn.busy_timeout(WAL_CHECKPOINT_BOUNDED_TIMEOUT)?;

    match conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
        ))
    }) {
        Ok((busy, log, checkpointed)) => Ok((busy != 0, log, checkpointed)),
        Err(rusqlite::Error::SqliteFailure(err, _))
            if matches!(
                err.code,
                ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked
            ) =>
        {
            tracing::debug!("bounded wal_checkpoint(TRUNCATE) skipped due to active reader lock");
            Ok((true, 0, 0))
        }
        Err(err) => Err(StorageError::Sqlite(err)),
    }
}
