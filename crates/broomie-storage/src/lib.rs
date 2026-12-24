//! Bundled SQLite persistence layer (`rusqlite`) for `broomie`.
//!
//! Stores clean audit logs ([`AuditRecord`]), directory size snapshots ([`DirSnapshot`]),
//! process disk-write telemetry ([`ProcessWriteSample`]), media hash cache entries
//! ([`MediaHashRecord`]), sentinel events ([`SentinelEventRecord`]), file recovery
//! sessions/candidates ([`RecoverySessionRecord`], [`RecoveryCandidateRecord`]),
//! exportable disk tree snapshots ([`DiskSnapshotRecord`]), predictive S.M.A.R.T.
//! health samples ([`SmartSampleRecord`]), privacy hardening rollback entries
//! ([`PrivacyRollbackRecord`]), install trace snapshots ([`InstallTraceRecord`]),
//! CoW recovery vault entries ([`VaultEntryRecord`]), AI coding agent usage offset
//! records ([`AgentUsageOffsetRecord`]), MCP server baselines ([`McpBaselineRecord`]),
//! agent flight recorder sessions ([`AgentFlightSessionRecord`]), agent telemetry
//! ingest sessions and spans ([`AgentIngestSessionRecord`], [`AgentIngestSpanRecord`]),
//! signed cleanup proposals ([`SignedCleanupProposalRecord`]), network flow rollups
//! ([`NetworkFlowRollupRecord`]), trigger rules ([`TriggerRuleRecord`]),
//! reversible app sleep states and persisted OS service units
//! ([`AppSleepStateRecord`], [`AppSleepUnitRecord`]), and encrypted
//! quarantine vault metadata ([`QuarantineEntryRecord`]) in `telemetry.db`.

pub mod agent_flights;
pub mod agent_ingest;
pub mod agent_usage;
pub mod analytics;
pub mod app_sleep;
pub mod app_sleep_units;
pub mod audit;
pub mod backup_drills;
pub mod cleanup_proposals;
mod connection;
pub mod disk_snapshots;
pub mod error;
pub mod install_traces;
pub mod mcp_baselines;
pub mod media_cache;
mod migrations;
pub mod network_rollups;
pub mod privacy_rollback;
pub mod quarantine;
pub mod recovery;
pub mod retention;
mod schema;
pub mod sentinel;
pub mod smart_history;
pub mod smart_samples;
pub mod snapshots;
pub mod trigger_rules;
pub mod vault;

use std::sync::Arc;

use chrono::{DateTime, Utc};
use rusqlite::TransactionBehavior;

pub use agent_flights::{
    AgentFlightSessionRecord, MAX_FLIGHT_CHECKPOINT_JSON_BYTES, MAX_FLIGHT_TIMELINE_JSON_BYTES,
    cap_json_array_keep_newest,
};
pub use agent_ingest::{AgentIngestSessionRecord, AgentIngestSpanRecord};
pub use agent_usage::AgentUsageOffsetRecord;
pub use analytics::{CleanerReclaimedBucket, DailyReclaimedBucket, SpaceReclaimedAnalytics};
pub use app_sleep::AppSleepStateRecord;
pub use app_sleep_units::AppSleepUnitRecord;
pub use audit::{
    AUDIT_CHAIN_GENESIS_HASH, AuditChainVerificationReport, AuditLedgerEntry, AuditLogFilter,
    AuditRecord, compute_audit_entry_hash,
};
/// Alias for [`AuditRecord`].
pub type AuditEntry = AuditRecord;
pub use backup_drills::BackupDrillRunRecord;
pub use cleanup_proposals::SignedCleanupProposalRecord;
pub use connection::StorageDb;
pub use disk_snapshots::{DiskSnapshotEncoding, DiskSnapshotRecord, DiskSnapshotSummary};
pub use error::StorageError;
pub use install_traces::InstallTraceRecord;
pub use mcp_baselines::McpBaselineRecord;
pub use media_cache::MediaHashRecord;
pub use network_rollups::NetworkFlowRollupRecord;
pub use privacy_rollback::PrivacyRollbackRecord;
pub use quarantine::QuarantineEntryRecord;
pub use recovery::{RecoveryCandidateFilter, RecoveryCandidateRecord, RecoverySessionRecord};
pub use retention::{
    DEFAULT_AGENT_USAGE_OFFSET_RETENTION_DAYS, DEFAULT_AUDIT_LOG_RETENTION_DAYS,
    DEFAULT_BACKUP_DRILL_RETENTION_DAYS, DEFAULT_DISK_SNAPSHOT_RETENTION_DAYS,
    DEFAULT_INSTALL_TRACE_RETENTION_DAYS, DEFAULT_PRIVACY_ROLLBACK_RETENTION_DAYS,
    DEFAULT_SENTINEL_EVENT_RETENTION_DAYS, DEFAULT_SMART_HISTORY_RETENTION_DAYS,
    DEFAULT_SMART_SAMPLE_RETENTION_DAYS, DEFAULT_TELEMETRY_RETENTION_DAYS,
    DEFAULT_VACUUM_FREELIST_PAGES, RetentionPolicy, RetentionPruneReport,
};
pub use schema::{LATEST_SCHEMA_VERSION, LEGACY_MAX_SCHEMA_VERSION};
pub use sentinel::SentinelEventRecord;
pub use smart_history::SmartHistorySampleRecord;
pub use smart_samples::SmartSampleRecord;
pub use snapshots::{
    DirGrowthRecord, DirSnapshot, ProcessWriteBatchConfig, ProcessWriteBatchStats,
    ProcessWriteBatcher, ProcessWriteSample, ProcessWriteSummary,
};
pub use trigger_rules::TriggerRuleRecord;
pub use vault::VaultEntryRecord;

pub(crate) use connection::{is_missing_column_error, is_missing_table_error};

impl StorageDb {
    /// Deletes telemetry rows (`dir_snapshots`, `process_write_samples`) and finished
    /// recovery sessions older than `cutoff`.
    /// Returns `(deleted_dir_snapshots, deleted_process_write_samples)`.
    pub fn prune_telemetry_before(
        &self,
        cutoff: DateTime<Utc>,
    ) -> Result<(usize, usize), StorageError> {
        self.with_writer_mut(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let telemetry_deleted = snapshots::delete_telemetry_before(&tx, cutoff)?;
            let _ = recovery::delete_finished_sessions_before_conn(&tx, cutoff)?;
            tx.commit()?;
            Ok(telemetry_deleted)
        })
    }

    /// Deletes finished recovery sessions (`Completed`, `Cancelled`, `Failed`) whose
    /// `updated_at` timestamp is older than `cutoff`, along with their candidates.
    /// Active (`Running`, `Paused`) sessions are never deleted.
    pub fn prune_recovery_sessions_before(
        &self,
        cutoff: DateTime<Utc>,
    ) -> Result<usize, StorageError> {
        self.with_writer_mut(|conn| recovery::delete_finished_sessions_before(conn, cutoff))
    }

    /// Runs a passive WAL checkpoint (`PRAGMA wal_checkpoint(PASSIVE)`).
    pub fn wal_checkpoint_passive(&self) -> Result<(), StorageError> {
        self.with_writer(|conn| {
            conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()))?;
            Ok(())
        })
    }

    /// Runs a bounded truncating WAL checkpoint (`PRAGMA wal_checkpoint(TRUNCATE)`).
    ///
    /// Returns `(busy, log_frames, checkpointed_frames)`.
    pub fn wal_checkpoint_truncate(&self) -> Result<(bool, i64, i64), StorageError> {
        self.with_writer(retention::wal_checkpoint_truncate_conn)
    }

    /// Runs bounded `PRAGMA incremental_vacuum(max_pages)` when `auto_vacuum = INCREMENTAL` is active.
    ///
    /// Returns `Ok(true)` if incremental vacuum ran, or `Ok(false)` if skipped.
    pub fn incremental_vacuum(&self, max_pages: u32) -> Result<bool, StorageError> {
        self.with_writer(|conn| retention::incremental_vacuum_conn(conn, max_pages))
    }

    /// Prunes expired rows across telemetry, finished recovery sessions, media hashes,
    /// disk snapshots (>=90d), S.M.A.R.T. samples (>=180d), finalized proposals/flights,
    /// network rollups, woken app sleep, purged quarantine entries, audit logs (>=90d),
    /// acknowledged sentinel events (>=30d), reverted privacy rollback entries (>=90d),
    /// install traces (>=180d), and orphaned agent usage offsets (>=30d whose files no longer
    /// exist), followed by bounded incremental vacuum and `PRAGMA wal_checkpoint(TRUNCATE)`.
    ///
    /// Pinned `mcp_baselines`, `trigger_rules`, unacknowledged `sentinel_events`, active
    /// `privacy_rollback_entries`, existing-file `agent_usage_offsets`, sleeping `app_sleep_state`,
    /// and quarantined `quarantine_entries` never auto-expire.
    /// Returns the total number of deleted rows across those tables.
    pub fn prune_retention_all(&self, cutoff: DateTime<Utc>) -> Result<usize, StorageError> {
        if self.is_read_only() {
            return Err(StorageDb::read_only_write_err());
        }
        let now = Utc::now();
        let cutoffs = retention::RetentionCutoffs::from_legacy_cutoff(now, cutoff);
        let candidates = self.with_reader(|conn| {
            retention::select_agent_usage_offset_candidates_before(
                conn,
                cutoffs.agent_usage_offset.timestamp_millis(),
            )
        })?;
        let stale_paths = retention::filter_missing_agent_usage_offset_paths(candidates);
        let report = self.with_writer_mut(|conn| {
            retention::prune_with_cutoffs_and_stale_offsets_conn(conn, cutoffs, &stale_paths)
        })?;
        Ok(report.total_deleted)
    }

    /// Prunes expired rows according to `policy` relative to `Utc::now()` and performs bounded
    /// incremental vacuum and WAL truncation.
    pub fn prune_retention_with_policy(
        &self,
        policy: &RetentionPolicy,
    ) -> Result<RetentionPruneReport, StorageError> {
        self.prune_retention_with_policy_at(Utc::now(), policy)
    }

    /// Deterministic timestamp variant of [`Self::prune_retention_with_policy`].
    pub fn prune_retention_with_policy_at(
        &self,
        now: DateTime<Utc>,
        policy: &RetentionPolicy,
    ) -> Result<RetentionPruneReport, StorageError> {
        if self.is_read_only() {
            return Err(StorageDb::read_only_write_err());
        }
        let cutoffs = retention::RetentionCutoffs::from_policy(now, policy);
        let candidates = self.with_reader(|conn| {
            retention::select_agent_usage_offset_candidates_before(
                conn,
                cutoffs.agent_usage_offset.timestamp_millis(),
            )
        })?;
        let stale_paths = retention::filter_missing_agent_usage_offset_paths(candidates);
        self.with_writer_mut(|conn| {
            retention::prune_with_cutoffs_and_stale_offsets_conn(conn, cutoffs, &stale_paths)
        })
    }

    /// Inserts an [`AuditRecord`] inside an atomic `IMMEDIATE` transaction, chaining its BLAKE3
    /// digest from the preceding ledger entry, and returns its assigned row ID.
    pub fn record_audit(&self, record: &AuditRecord) -> Result<i64, StorageError> {
        self.with_writer_mut(|conn| audit::insert_audit(conn, record, None))
    }

    /// Inserts an [`AuditRecord`] with an optional JSON-serialized `snapshot_ref` inside an
    /// atomic `IMMEDIATE` transaction, chaining its BLAKE3 digest, and returns its row ID.
    pub fn record_audit_with_snapshot(
        &self,
        record: &AuditRecord,
        snapshot_ref: Option<&str>,
    ) -> Result<i64, StorageError> {
        self.with_writer_mut(|conn| audit::insert_audit(conn, record, snapshot_ref))
    }

    /// Inserts a batch of [`AuditRecord`] entries in a single transaction, chaining their BLAKE3
    /// digests deterministically, and returns their row IDs.
    pub fn record_audits_batch(&self, entries: &[AuditRecord]) -> Result<Vec<i64>, StorageError> {
        self.with_writer_mut(|conn| audit::insert_audits_batch(conn, entries))
    }

    /// Inserts a batch of `(AuditRecord, Option<&str>)` `(record, snapshot_ref)` pairs in a
    /// single transaction, chaining their BLAKE3 digests, and returns their row IDs.
    pub fn record_audits_batch_with_snapshots(
        &self,
        entries: &[(&AuditRecord, Option<&str>)],
    ) -> Result<Vec<i64>, StorageError> {
        self.with_writer_mut(|conn| audit::insert_audits_batch_with_snapshots(conn, entries))
    }

    /// Verifies the BLAKE3 hash chain of `audit_logs` from the genesis/retention checkpoint
    /// anchor through the tail entry, returning a detailed [`AuditChainVerificationReport`].
    pub fn verify_audit_log_chain(&self) -> Result<AuditChainVerificationReport, StorageError> {
        self.with_reader(audit::verify_audit_log_chain)
    }

    /// Fetches the stored `snapshot_ref` JSON string for `audit_logs.id`, if present.
    pub fn get_audit_snapshot_ref(&self, id: i64) -> Result<Option<String>, StorageError> {
        self.with_reader(|conn| audit::get_audit_snapshot_ref(conn, id))
    }

    /// Returns up to `limit` most recent [`AuditRecord`] entries.
    ///
    /// Returns `Ok(Vec::new())` if `audit_logs` is absent in a legacy read-only DB.
    pub fn list_audit_logs(&self, limit: usize) -> Result<Vec<AuditRecord>, StorageError> {
        self.with_reader(|conn| audit::query_audit_logs(conn, limit))
    }

    /// Returns up to `limit` most recent [`AuditLedgerEntry`] rows including hash-chain and
    /// `snapshot_ref` fields.
    pub fn list_audit_ledger_entries(
        &self,
        limit: usize,
    ) -> Result<Vec<AuditLedgerEntry>, StorageError> {
        self.with_reader(|conn| audit::query_audit_ledger_entries(conn, limit))
    }

    /// Returns paginated [`AuditRecord`] entries matching `filter`, ordered newest first.
    ///
    /// Returns `Ok(Vec::new())` if `audit_logs` is absent in a legacy read-only DB.
    pub fn list_audit_logs_filtered(
        &self,
        filter: &AuditLogFilter,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<AuditRecord>, StorageError> {
        self.with_reader(|conn| audit::query_audit_logs_filtered(conn, filter, limit, offset))
    }

    /// Returns paginated [`AuditLedgerEntry`] rows matching `filter`, ordered newest first.
    pub fn list_audit_ledger_entries_filtered(
        &self,
        filter: &AuditLogFilter,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<AuditLedgerEntry>, StorageError> {
        self.with_reader(|conn| {
            audit::query_audit_ledger_entries_filtered(conn, filter, limit, offset)
        })
    }

    /// Counts total [`AuditRecord`] entries matching `filter`.
    ///
    /// Returns `Ok(0)` if `audit_logs` is absent in a legacy read-only DB.
    pub fn count_audit_logs_filtered(&self, filter: &AuditLogFilter) -> Result<u64, StorageError> {
        self.with_reader(|conn| audit::count_audit_logs_filtered(conn, filter))
    }

    /// Records a batch of directory size snapshots for a Junk Radar session.
    pub fn record_dir_snapshots(
        &self,
        session_id: &str,
        captured_at: DateTime<Utc>,
        snapshots: &[DirSnapshot],
    ) -> Result<(), StorageError> {
        self.with_writer_mut(|conn| {
            snapshots::insert_dir_snapshots(conn, session_id, captured_at, snapshots)
        })
    }

    /// Computes directory growth between baseline and latest snapshots since `since`.
    ///
    /// Returns `Ok(Vec::new())` if `dir_snapshots` is absent in a legacy read-only DB.
    pub fn query_dir_growth(
        &self,
        since: DateTime<Utc>,
    ) -> Result<Vec<DirGrowthRecord>, StorageError> {
        self.with_reader(|conn| snapshots::select_dir_growth(conn, since))
    }

    /// Inserts a batch of live process write velocity samples.
    pub fn record_process_write_samples(
        &self,
        samples: &[ProcessWriteSample],
    ) -> Result<(), StorageError> {
        self.with_writer_mut(|conn| snapshots::insert_process_write_samples(conn, samples))
    }

    /// Inserts a batch of live process write velocity samples in a single transaction,
    /// returning the number of rows inserted.
    pub fn record_process_write_samples_batch(
        &self,
        samples: &[ProcessWriteSample],
    ) -> Result<usize, StorageError> {
        self.with_writer_mut(|conn| snapshots::insert_process_write_samples_batch(conn, samples))
    }

    /// Creates an async-friendly debounced [`ProcessWriteBatcher`] backed by this handle.
    pub fn process_write_batcher(
        self: &Arc<Self>,
        config: ProcessWriteBatchConfig,
    ) -> Result<ProcessWriteBatcher, StorageError> {
        ProcessWriteBatcher::new(Arc::clone(self), config)
    }

    /// Aggregates top disk-writing process groups since `since`.
    ///
    /// Returns `Ok(Vec::new())` if `process_write_samples` is absent in a legacy read-only DB.
    pub fn query_top_writers_since(
        &self,
        since: DateTime<Utc>,
        limit: usize,
    ) -> Result<Vec<ProcessWriteSummary>, StorageError> {
        self.with_reader(|conn| snapshots::select_top_writers_since(conn, since, limit))
    }

    /// Looks up a cached [`MediaHashRecord`] matching `path`, `mtime_secs`, and `size_bytes`.
    ///
    /// Returns `Ok(None)` on a cache miss or if the `media_hashes` table does not exist yet
    /// in a legacy read-only V1 database.
    pub fn get_media_hash(
        &self,
        path: &str,
        mtime_secs: i64,
        size_bytes: u64,
    ) -> Result<Option<MediaHashRecord>, StorageError> {
        self.with_reader(|conn| media_cache::select_media_hash(conn, path, mtime_secs, size_bytes))
    }

    /// Inserts or replaces a single [`MediaHashRecord`] keyed by `path`.
    pub fn upsert_media_hash(&self, record: &MediaHashRecord) -> Result<(), StorageError> {
        self.with_writer(|conn| media_cache::upsert_media_hash(conn, record))
    }

    /// Inserts or replaces a batch of [`MediaHashRecord`] entries in a single transaction.
    pub fn upsert_media_hashes_batch(
        &self,
        records: &[MediaHashRecord],
    ) -> Result<(), StorageError> {
        self.with_writer_mut(|conn| media_cache::upsert_media_hashes_batch(conn, records))
    }

    /// Deletes `media_hashes` entries whose `updated_at` timestamp is older than `cutoff`.
    pub fn prune_media_hashes_older_than(
        &self,
        cutoff: DateTime<Utc>,
    ) -> Result<usize, StorageError> {
        self.with_writer(|conn| media_cache::delete_media_hashes_older_than(conn, cutoff))
    }

    /// Inserts a [`SentinelEventRecord`] and returns its assigned row ID.
    pub fn record_sentinel_event(&self, event: &SentinelEventRecord) -> Result<i64, StorageError> {
        self.with_writer(|conn| sentinel::insert_sentinel_event(conn, event))
    }

    /// Returns up to `limit` most recent [`SentinelEventRecord`] entries, ordered newest first.
    ///
    /// Returns `Ok(Vec::new())` if the `sentinel_events` table does not exist yet
    /// in a legacy read-only V1 database.
    pub fn list_sentinel_events(
        &self,
        limit: usize,
    ) -> Result<Vec<SentinelEventRecord>, StorageError> {
        self.with_reader(|conn| sentinel::select_sentinel_events(conn, limit))
    }

    /// Fetches a single [`SentinelEventRecord`] by primary-key `id`.
    ///
    /// Returns `Ok(None)` if not found or if `sentinel_events` is absent in a legacy read-only DB.
    pub fn get_sentinel_event_by_id(
        &self,
        id: i64,
    ) -> Result<Option<SentinelEventRecord>, StorageError> {
        self.with_reader(|conn| sentinel::select_sentinel_event_by_id(conn, id))
    }

    /// Marks the sentinel event with `id` as acknowledged.
    ///
    /// Returns `Ok(true)` if a matching row was updated, or `Ok(false)` if `id` was not found.
    pub fn acknowledge_sentinel_event(&self, id: i64) -> Result<bool, StorageError> {
        self.with_writer(|conn| sentinel::mark_sentinel_event_acknowledged(conn, id))
    }

    /// Inserts or updates a [`RecoverySessionRecord`] in-place without cascading child deletion.
    pub fn upsert_recovery_session(
        &self,
        session: &RecoverySessionRecord,
    ) -> Result<(), StorageError> {
        self.with_writer(|conn| recovery::upsert_recovery_session(conn, session))
    }

    /// Updates `status`, optional `last_scanned_offset`, and `updated_at_ms` on an existing
    /// recovery session without overwriting `candidate_count`.
    pub fn update_recovery_session_status(
        &self,
        session_id: &str,
        status: &str,
        last_scanned_offset: Option<u64>,
        updated_at_ms: i64,
    ) -> Result<(), StorageError> {
        self.with_writer(|conn| {
            recovery::update_recovery_session_status(
                conn,
                session_id,
                status,
                last_scanned_offset,
                updated_at_ms,
            )
        })
    }

    /// Fetches a [`RecoverySessionRecord`] by `id`.
    ///
    /// Returns `Ok(None)` if not found or if `recovery_sessions` is absent in a legacy read-only DB.
    pub fn get_recovery_session(
        &self,
        id: &str,
    ) -> Result<Option<RecoverySessionRecord>, StorageError> {
        self.with_reader(|conn| recovery::select_recovery_session(conn, id))
    }

    /// Lists up to `limit` most recently updated [`RecoverySessionRecord`] entries.
    ///
    /// Returns `Ok(Vec::new())` if `recovery_sessions` is absent in a legacy read-only DB.
    pub fn list_recovery_sessions(
        &self,
        limit: usize,
    ) -> Result<Vec<RecoverySessionRecord>, StorageError> {
        self.with_reader(|conn| recovery::select_recovery_sessions(conn, limit))
    }

    /// Atomically deletes a recovery session and all of its persisted candidates.
    ///
    /// Returns `Ok(true)` if the session existed and was deleted, or `Ok(false)` otherwise.
    pub fn delete_recovery_session(&self, id: &str) -> Result<bool, StorageError> {
        self.with_writer_mut(|conn| recovery::delete_recovery_session(conn, id))
    }

    /// Inserts a batch of [`RecoveryCandidateRecord`] rows for `session_id` in one transaction,
    /// updates `candidate_count` and `updated_at_ms` on the session, and returns inserted row IDs.
    pub fn insert_recovery_candidates(
        &self,
        session_id: &str,
        candidates: &[RecoveryCandidateRecord],
    ) -> Result<Vec<i64>, StorageError> {
        self.with_writer_mut(|conn| {
            recovery::insert_recovery_candidates(conn, session_id, candidates)
        })
    }

    /// Lists recovery candidates for `session_id` matching `filter`, ordered by row ID ascending.
    pub fn list_recovery_candidates(
        &self,
        session_id: &str,
        filter: &RecoveryCandidateFilter,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<RecoveryCandidateRecord>, StorageError> {
        self.with_reader(|conn| {
            recovery::select_recovery_candidates(conn, session_id, filter, limit, offset)
        })
    }

    /// Lists recovery candidates for `session_id` matching `filter` via keyset pagination
    /// (`id > after_id`), ordered by row ID ascending.
    pub fn list_recovery_candidates_keyset(
        &self,
        session_id: &str,
        filter: &RecoveryCandidateFilter,
        after_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<RecoveryCandidateRecord>, StorageError> {
        self.with_reader(|conn| {
            recovery::select_recovery_candidates_keyset(conn, session_id, filter, after_id, limit)
        })
    }

    /// Fetches specific recovery candidates by `ids` belonging to `session_id`.
    pub fn get_recovery_candidates_by_ids(
        &self,
        session_id: &str,
        ids: &[i64],
    ) -> Result<Vec<RecoveryCandidateRecord>, StorageError> {
        self.with_reader(|conn| recovery::select_recovery_candidates_by_ids(conn, session_id, ids))
    }

    /// Inserts or updates a persisted [`DiskSnapshotRecord`] keyed by `id`.
    pub fn insert_disk_snapshot(&self, rec: &DiskSnapshotRecord) -> Result<(), StorageError> {
        self.insert_disk_snapshot_with_encoding(rec, DiskSnapshotEncoding::Zlib)
    }

    /// Inserts or updates a persisted [`DiskSnapshotRecord`] using the requested compression encoding.
    pub fn insert_disk_snapshot_with_encoding(
        &self,
        rec: &DiskSnapshotRecord,
        encoding: DiskSnapshotEncoding,
    ) -> Result<(), StorageError> {
        // Compress outside the writer mutex so CPU-heavy encoding never blocks concurrent writes.
        let compressed_blob =
            disk_snapshots::encode_disk_snapshot_blob(&rec.payload_json, encoding)?;
        self.with_writer(|conn| {
            disk_snapshots::insert_disk_snapshot_encoded(conn, rec, encoding, &compressed_blob)
        })
    }

    /// Lists up to `limit` [`DiskSnapshotSummary`] entries ordered newest first, optionally
    /// filtered by `root_path`.
    ///
    /// Returns `Ok(Vec::new())` if `disk_snapshots` is absent in a legacy read-only DB.
    pub fn list_disk_snapshots(
        &self,
        root_path: Option<&str>,
        limit: usize,
    ) -> Result<Vec<DiskSnapshotSummary>, StorageError> {
        self.with_reader(|conn| disk_snapshots::list_disk_snapshots(conn, root_path, limit))
    }

    /// Loads a full [`DiskSnapshotRecord`] (including `payload_json`) by `id`.
    ///
    /// Returns `Ok(None)` if not found or if `disk_snapshots` is absent in a legacy read-only DB.
    pub fn load_disk_snapshot(&self, id: &str) -> Result<Option<DiskSnapshotRecord>, StorageError> {
        // Decompress after returning the pooled reader connection.
        let raw = self.with_reader(|conn| disk_snapshots::load_disk_snapshot_raw(conn, id))?;
        raw.map(disk_snapshots::RawDiskSnapshotRow::decode)
            .transpose()
    }

    /// Deletes a persisted disk snapshot by `id`.
    ///
    /// Returns `Ok(true)` if a matching row was deleted, or `Ok(false)` otherwise.
    pub fn delete_disk_snapshot(&self, id: &str) -> Result<bool, StorageError> {
        self.with_writer(|conn| disk_snapshots::delete_disk_snapshot(conn, id))
    }

    /// Deletes `disk_snapshots` rows whose `captured_at_ms` is strictly older than `cutoff_ms`.
    pub fn prune_disk_snapshots_older_than(&self, cutoff_ms: i64) -> Result<usize, StorageError> {
        self.with_writer(|conn| disk_snapshots::prune_disk_snapshots_older_than(conn, cutoff_ms))
    }

    /// Inserts a [`SmartSampleRecord`] and returns its assigned row ID.
    pub fn insert_smart_sample(&self, rec: &SmartSampleRecord) -> Result<i64, StorageError> {
        self.with_writer(|conn| smart_samples::insert_smart_sample(conn, rec))
    }

    /// Lists up to `limit` most recent [`SmartSampleRecord`] entries for `device_id`.
    ///
    /// Returns `Ok(Vec::new())` if `smart_samples` is absent in a legacy read-only DB.
    pub fn list_smart_samples(
        &self,
        device_id: &str,
        limit: usize,
    ) -> Result<Vec<SmartSampleRecord>, StorageError> {
        self.with_reader(|conn| smart_samples::list_smart_samples(conn, device_id, limit))
    }

    /// Returns the most recent [`SmartSampleRecord`] for each distinct `device_id`.
    ///
    /// Returns `Ok(Vec::new())` if `smart_samples` is absent in a legacy read-only DB.
    pub fn latest_smart_samples(&self) -> Result<Vec<SmartSampleRecord>, StorageError> {
        self.with_reader(smart_samples::latest_smart_samples)
    }

    /// Deletes `smart_samples` rows whose `sampled_at_ms` is strictly older than `cutoff_ms`.
    pub fn prune_smart_samples_older_than(&self, cutoff_ms: i64) -> Result<usize, StorageError> {
        self.with_writer(|conn| smart_samples::prune_smart_samples_older_than(conn, cutoff_ms))
    }

    /// Inserts a [`SmartHistorySampleRecord`] and returns its assigned row ID.
    pub fn insert_smart_history_sample(
        &self,
        rec: &SmartHistorySampleRecord,
    ) -> Result<i64, StorageError> {
        self.with_writer(|conn| smart_history::insert_smart_history_sample(conn, rec))
    }

    /// Lists up to `limit` most recent [`SmartHistorySampleRecord`] entries, optionally filtered by `device_id`.
    ///
    /// Returns `Ok(Vec::new())` if `smart_history_samples` is absent in a legacy read-only DB.
    pub fn list_smart_history_samples(
        &self,
        device_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<SmartHistorySampleRecord>, StorageError> {
        self.with_reader(|conn| smart_history::list_smart_history_samples(conn, device_id, limit))
    }

    /// Lists up to `limit` [`SmartHistorySampleRecord`] entries for `device_id` with
    /// `sampled_at_ms >= since_ms` ordered chronologically (oldest first).
    pub fn list_smart_history_samples_since(
        &self,
        device_id: &str,
        since_ms: i64,
        limit: usize,
    ) -> Result<Vec<SmartHistorySampleRecord>, StorageError> {
        self.with_reader(|conn| {
            smart_history::list_smart_history_samples_since(conn, device_id, since_ms, limit)
        })
    }

    /// Returns the most recent [`SmartHistorySampleRecord`] for each distinct `device_id`.
    ///
    /// Returns `Ok(Vec::new())` if `smart_history_samples` is absent in a legacy read-only DB.
    pub fn latest_smart_history_samples(
        &self,
    ) -> Result<Vec<SmartHistorySampleRecord>, StorageError> {
        self.with_reader(smart_history::latest_smart_history_samples)
    }

    /// Deletes `smart_history_samples` rows whose `sampled_at_ms` is strictly older than `cutoff_ms`.
    pub fn prune_smart_history_samples_older_than(
        &self,
        cutoff_ms: i64,
    ) -> Result<usize, StorageError> {
        self.with_writer(|conn| {
            smart_history::prune_smart_history_samples_older_than(conn, cutoff_ms)
        })
    }

    /// Inserts or updates a [`BackupDrillRunRecord`] keyed by `drill_id`.
    pub fn upsert_backup_drill_run(&self, rec: &BackupDrillRunRecord) -> Result<(), StorageError> {
        self.with_writer(|conn| backup_drills::upsert_backup_drill_run(conn, rec))
    }

    /// Fetches a single [`BackupDrillRunRecord`] by `drill_id`.
    ///
    /// Returns `Ok(None)` if not found or if `backup_drill_runs` is absent in a legacy read-only DB.
    pub fn get_backup_drill_run(
        &self,
        drill_id: &str,
    ) -> Result<Option<BackupDrillRunRecord>, StorageError> {
        self.with_reader(|conn| backup_drills::get_backup_drill_run(conn, drill_id))
    }

    /// Lists up to `limit` most recent [`BackupDrillRunRecord`] entries ordered newest first,
    /// optionally filtered by `tool_kind`.
    ///
    /// Returns `Ok(Vec::new())` if `backup_drill_runs` is absent in a legacy read-only DB.
    pub fn list_backup_drill_runs(
        &self,
        tool_kind: Option<&str>,
        limit: usize,
    ) -> Result<Vec<BackupDrillRunRecord>, StorageError> {
        self.with_reader(|conn| backup_drills::list_backup_drill_runs(conn, tool_kind, limit))
    }

    /// Deletes `backup_drill_runs` rows whose `started_at_ms` is strictly older than `cutoff_ms`.
    pub fn prune_backup_drill_runs_older_than(
        &self,
        cutoff_ms: i64,
    ) -> Result<usize, StorageError> {
        self.with_writer(|conn| backup_drills::prune_backup_drill_runs_older_than(conn, cutoff_ms))
    }

    /// Inserts a [`PrivacyRollbackRecord`] and returns its assigned row ID.
    pub fn record_privacy_rollback(
        &self,
        rec: &PrivacyRollbackRecord,
    ) -> Result<i64, StorageError> {
        self.with_writer(|conn| privacy_rollback::insert_privacy_rollback(conn, rec))
    }

    /// Lists up to `limit` [`PrivacyRollbackRecord`] entries ordered newest first, optionally
    /// filtered by `rule_id`.
    ///
    /// Returns `Ok(Vec::new())` if `privacy_rollback_entries` is absent in a legacy read-only DB.
    pub fn list_privacy_rollbacks(
        &self,
        rule_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<PrivacyRollbackRecord>, StorageError> {
        self.with_reader(|conn| privacy_rollback::list_privacy_rollbacks(conn, rule_id, limit))
    }

    /// Marks the privacy rollback entry with `id` as reverted at `reverted_at_ms`.
    ///
    /// Returns `Ok(true)` if a matching row was updated, or `Ok(false)` if `id` was not found.
    pub fn mark_privacy_rollback_reverted(
        &self,
        id: i64,
        reverted_at_ms: i64,
    ) -> Result<bool, StorageError> {
        self.with_writer(|conn| {
            privacy_rollback::mark_privacy_rollback_reverted(conn, id, reverted_at_ms)
        })
    }

    /// Inserts or updates an [`InstallTraceRecord`] keyed by `id`.
    pub fn save_install_trace(&self, rec: &InstallTraceRecord) -> Result<(), StorageError> {
        self.with_writer(|conn| install_traces::save_install_trace(conn, rec))
    }

    /// Lists up to `limit` [`InstallTraceRecord`] entries ordered newest first.
    ///
    /// Returns `Ok(Vec::new())` if `install_traces` is absent in a legacy read-only DB.
    pub fn list_install_traces(
        &self,
        limit: usize,
    ) -> Result<Vec<InstallTraceRecord>, StorageError> {
        self.with_reader(|conn| install_traces::list_install_traces(conn, limit))
    }

    /// Fetches a single [`InstallTraceRecord`] by `id`.
    ///
    /// Returns `Ok(None)` if not found or if `install_traces` is absent in a legacy read-only DB.
    pub fn get_install_trace(&self, id: &str) -> Result<Option<InstallTraceRecord>, StorageError> {
        self.with_reader(|conn| install_traces::get_install_trace(conn, id))
    }

    /// Deletes an install trace by `id`.
    ///
    /// Returns `Ok(true)` if a matching row was deleted, or `Ok(false)` otherwise.
    pub fn delete_install_trace(&self, id: &str) -> Result<bool, StorageError> {
        self.with_writer(|conn| install_traces::delete_install_trace(conn, id))
    }

    /// Inserts or updates a [`VaultEntryRecord`] keyed by `id`.
    pub fn insert_vault_entry(&self, rec: &VaultEntryRecord) -> Result<(), StorageError> {
        self.with_writer(|conn| vault::insert_vault_entry(conn, rec))
    }

    /// Lists up to `limit` [`VaultEntryRecord`] entries ordered newest first.
    ///
    /// Returns `Ok(Vec::new())` if `vault_entries` is absent in a legacy read-only DB.
    pub fn list_vault_entries(&self, limit: usize) -> Result<Vec<VaultEntryRecord>, StorageError> {
        self.with_reader(|conn| vault::list_vault_entries(conn, limit))
    }

    /// Returns the total byte size across all persisted [`VaultEntryRecord`] entries.
    pub fn sum_vault_bytes(&self) -> Result<u64, StorageError> {
        self.with_reader(vault::sum_vault_bytes)
    }

    /// Lists up to `limit` oldest [`VaultEntryRecord`] entries ordered by `created_at ASC, id ASC`
    /// for quota eviction checks.
    pub fn list_vault_eviction_candidates(
        &self,
        limit: usize,
    ) -> Result<Vec<VaultEntryRecord>, StorageError> {
        self.with_reader(|conn| vault::list_vault_eviction_candidates(conn, limit))
    }

    /// Fetches a single [`VaultEntryRecord`] by `id`.
    ///
    /// Returns `Ok(None)` if not found or if `vault_entries` is absent in a legacy read-only DB.
    pub fn get_vault_entry(&self, id: &str) -> Result<Option<VaultEntryRecord>, StorageError> {
        self.with_reader(|conn| vault::get_vault_entry(conn, id))
    }

    /// Deletes a recovery vault entry by `id`.
    ///
    /// Returns `Ok(true)` if a matching row was deleted, or `Ok(false)` otherwise.
    pub fn delete_vault_entry(&self, id: &str) -> Result<bool, StorageError> {
        self.with_writer(|conn| vault::delete_vault_entry(conn, id))
    }

    /// Atomically removes all recovery vault entries whose `expires_at <= now` and returns them.
    pub fn prune_expired_vault_entries(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Vec<VaultEntryRecord>, StorageError> {
        self.with_writer_mut(|conn| vault::prune_expired_vault_entries(conn, now))
    }

    /// Aggregates actual non-dry-run reclaimed space from `audit_logs` within the last `days` days.
    pub fn reclaimed_space_analytics(
        &self,
        days: i64,
    ) -> Result<SpaceReclaimedAnalytics, StorageError> {
        self.with_reader(|conn| analytics::query_reclaimed_space_analytics(conn, days))
    }

    /// Fetches a persisted [`AgentUsageOffsetRecord`] by `file_path`.
    ///
    /// Returns `Ok(None)` if not found or if `agent_usage_offsets` is absent in a legacy read-only DB.
    pub fn get_agent_usage_offset(
        &self,
        file_path: &str,
    ) -> Result<Option<AgentUsageOffsetRecord>, StorageError> {
        self.with_reader(|conn| agent_usage::select_agent_usage_offset(conn, file_path))
    }

    /// Lists all persisted [`AgentUsageOffsetRecord`] entries ordered newest updated first.
    ///
    /// Returns `Ok(Vec::new())` if `agent_usage_offsets` is absent in a legacy read-only DB.
    pub fn list_agent_usage_offsets(&self) -> Result<Vec<AgentUsageOffsetRecord>, StorageError> {
        self.with_reader(agent_usage::list_agent_usage_offsets)
    }

    /// Lists up to `limit` most recently updated [`AgentUsageOffsetRecord`] entries.
    ///
    /// Returns `Ok(Vec::new())` if `agent_usage_offsets` is absent in a legacy read-only DB.
    pub fn list_agent_usage_offsets_limited(
        &self,
        limit: usize,
    ) -> Result<Vec<AgentUsageOffsetRecord>, StorageError> {
        self.with_reader(|conn| agent_usage::list_agent_usage_offsets_limited(conn, limit))
    }

    /// Inserts or updates a batch of [`AgentUsageOffsetRecord`] entries in a single transaction.
    pub fn upsert_agent_usage_offsets_batch(
        &self,
        records: &[AgentUsageOffsetRecord],
    ) -> Result<(), StorageError> {
        self.with_writer_mut(|conn| agent_usage::upsert_agent_usage_offsets_batch(conn, records))
    }

    /// Fetches a pinned [`McpBaselineRecord`] by `server_id`.
    ///
    /// Returns `Ok(None)` if not found or if `mcp_baselines` is absent in a legacy read-only DB.
    pub fn get_mcp_baseline(
        &self,
        server_id: &str,
    ) -> Result<Option<McpBaselineRecord>, StorageError> {
        self.with_reader(|conn| mcp_baselines::select_mcp_baseline(conn, server_id))
    }

    /// Lists all pinned [`McpBaselineRecord`] entries.
    ///
    /// Returns `Ok(Vec::new())` if `mcp_baselines` is absent in a legacy read-only DB.
    pub fn list_mcp_baselines(&self) -> Result<Vec<McpBaselineRecord>, StorageError> {
        self.with_reader(mcp_baselines::list_mcp_baselines)
    }

    /// Inserts or updates a pinned [`McpBaselineRecord`] keyed by `server_id`.
    pub fn upsert_mcp_baseline(&self, rec: &McpBaselineRecord) -> Result<(), StorageError> {
        self.with_writer(|conn| mcp_baselines::upsert_mcp_baseline(conn, rec))
    }

    /// Deletes a pinned [`McpBaselineRecord`] by `server_id`.
    ///
    /// Returns `Ok(true)` if a matching row was deleted, or `Ok(false)` otherwise.
    pub fn delete_mcp_baseline(&self, server_id: &str) -> Result<bool, StorageError> {
        self.with_writer(|conn| mcp_baselines::delete_mcp_baseline(conn, server_id))
    }

    /// Inserts or updates an [`AgentFlightSessionRecord`] keyed by `session_id`.
    pub fn upsert_agent_flight_session(
        &self,
        rec: &AgentFlightSessionRecord,
    ) -> Result<(), StorageError> {
        // Truncate and compress outside the writer mutex.
        let payloads = agent_flights::prepare_flight_session_payloads(rec)?;
        self.with_writer(|conn| {
            agent_flights::upsert_agent_flight_session_prepared(conn, rec, &payloads)
        })
    }

    /// Fetches a single [`AgentFlightSessionRecord`] by `session_id`.
    ///
    /// Returns `Ok(None)` if not found or if `agent_flight_sessions` is absent in a legacy read-only DB.
    pub fn get_agent_flight_session(
        &self,
        session_id: &str,
    ) -> Result<Option<AgentFlightSessionRecord>, StorageError> {
        let raw = self
            .with_reader(|conn| agent_flights::select_agent_flight_session_raw(conn, session_id))?;
        raw.map(agent_flights::RawFlightRow::decode).transpose()
    }

    /// Lists up to `limit` most recent [`AgentFlightSessionRecord`] entries ordered newest first.
    ///
    /// Returns `Ok(Vec::new())` if `agent_flight_sessions` is absent in a legacy read-only DB.
    pub fn list_agent_flight_sessions(
        &self,
        limit: usize,
    ) -> Result<Vec<AgentFlightSessionRecord>, StorageError> {
        let raw =
            self.with_reader(|conn| agent_flights::list_agent_flight_sessions_raw(conn, limit))?;
        raw.into_iter()
            .map(agent_flights::RawFlightRow::decode)
            .collect()
    }

    /// Updates the `status` and optional `ended_at` timestamp on an [`AgentFlightSessionRecord`].
    ///
    /// Returns `Ok(true)` if a matching row was updated, or `Ok(false)` if `session_id` was not found.
    pub fn update_agent_flight_status(
        &self,
        session_id: &str,
        status: &str,
        ended_at: Option<DateTime<Utc>>,
    ) -> Result<bool, StorageError> {
        self.with_writer(|conn| {
            agent_flights::update_agent_flight_status(conn, session_id, status, ended_at)
        })
    }

    /// Inserts or updates an [`AgentIngestSessionRecord`] keyed by `session_id`.
    pub fn upsert_agent_ingest_session(
        &self,
        rec: &AgentIngestSessionRecord,
    ) -> Result<(), StorageError> {
        self.with_writer(|conn| agent_ingest::upsert_agent_ingest_session(conn, rec))
    }

    /// Fetches a single [`AgentIngestSessionRecord`] by `session_id`.
    ///
    /// Returns `Ok(None)` if not found or if `agent_ingest_sessions` is absent in a legacy read-only DB.
    pub fn get_agent_ingest_session(
        &self,
        session_id: &str,
    ) -> Result<Option<AgentIngestSessionRecord>, StorageError> {
        self.with_reader(|conn| agent_ingest::get_agent_ingest_session(conn, session_id))
    }

    /// Lists up to `limit` [`AgentIngestSessionRecord`] entries ordered newest first.
    ///
    /// Returns `Ok(Vec::new())` if `agent_ingest_sessions` is absent in a legacy read-only DB.
    pub fn list_agent_ingest_sessions(
        &self,
        limit: usize,
    ) -> Result<Vec<AgentIngestSessionRecord>, StorageError> {
        self.with_reader(|conn| agent_ingest::list_agent_ingest_sessions(conn, limit))
    }

    /// Deletes an [`AgentIngestSessionRecord`] by `session_id` (cascading to `agent_ingest_spans`).
    ///
    /// Returns `Ok(true)` if a matching row was deleted, or `Ok(false)` otherwise.
    pub fn delete_agent_ingest_session(&self, session_id: &str) -> Result<bool, StorageError> {
        self.with_writer(|conn| agent_ingest::delete_agent_ingest_session(conn, session_id))
    }

    /// Inserts a batch of [`AgentIngestSpanRecord`] rows inside an `IMMEDIATE` transaction,
    /// returning their assigned row IDs.
    pub fn insert_agent_ingest_spans(
        &self,
        spans: &[AgentIngestSpanRecord],
    ) -> Result<Vec<i64>, StorageError> {
        self.with_writer_mut(|conn| agent_ingest::insert_agent_ingest_spans(conn, spans))
    }

    /// Lists up to `limit` [`AgentIngestSpanRecord`] rows for `session_id` ordered chronologically.
    ///
    /// Returns `Ok(Vec::new())` if `agent_ingest_spans` is absent in a legacy read-only DB.
    pub fn list_agent_ingest_spans(
        &self,
        session_id: &str,
        limit: usize,
    ) -> Result<Vec<AgentIngestSpanRecord>, StorageError> {
        self.with_reader(|conn| agent_ingest::list_agent_ingest_spans(conn, session_id, limit))
    }

    /// Inserts or updates a [`SignedCleanupProposalRecord`] keyed by `proposal_hash`.
    pub fn upsert_signed_cleanup_proposal(
        &self,
        rec: &SignedCleanupProposalRecord,
    ) -> Result<(), StorageError> {
        self.with_writer(|conn| cleanup_proposals::upsert_signed_cleanup_proposal(conn, rec))
    }

    /// Fetches a [`SignedCleanupProposalRecord`] by `proposal_hash`.
    ///
    /// Returns `Ok(None)` if not found or if `signed_cleanup_proposals` is absent in a legacy read-only DB.
    pub fn get_signed_cleanup_proposal(
        &self,
        proposal_hash: &str,
    ) -> Result<Option<SignedCleanupProposalRecord>, StorageError> {
        self.with_reader(|conn| {
            cleanup_proposals::select_signed_cleanup_proposal(conn, proposal_hash)
        })
    }

    /// Lists up to `limit` most recent [`SignedCleanupProposalRecord`] entries ordered newest first.
    ///
    /// Returns `Ok(Vec::new())` if `signed_cleanup_proposals` is absent in a legacy read-only DB.
    pub fn list_signed_cleanup_proposals(
        &self,
        limit: usize,
    ) -> Result<Vec<SignedCleanupProposalRecord>, StorageError> {
        self.with_reader(|conn| cleanup_proposals::list_signed_cleanup_proposals(conn, limit))
    }

    /// Updates the `status` and `acted_at` timestamp on a [`SignedCleanupProposalRecord`].
    ///
    /// Returns `Ok(true)` if a matching row was updated, or `Ok(false)` if `proposal_hash` was not found.
    pub fn mark_signed_cleanup_proposal_status(
        &self,
        proposal_hash: &str,
        status: &str,
        acted_at: DateTime<Utc>,
    ) -> Result<bool, StorageError> {
        self.with_writer(|conn| {
            cleanup_proposals::mark_signed_cleanup_proposal_status(
                conn,
                proposal_hash,
                status,
                acted_at,
            )
        })
    }

    /// Inserts a batch of [`NetworkFlowRollupRecord`] rows in a single transaction and returns
    /// the number of inserted rows.
    pub fn insert_network_flow_rollups_batch(
        &self,
        records: &[NetworkFlowRollupRecord],
    ) -> Result<usize, StorageError> {
        self.with_writer_mut(|conn| {
            network_rollups::insert_network_flow_rollups_batch(conn, records)
        })
    }

    /// Queries [`NetworkFlowRollupRecord`] rows within `[since_ms, until_ms]` ordered newest
    /// first, optionally filtered by `process_filter` and/or `country_filter`.
    ///
    /// Returns `Ok(Vec::new())` if `network_flow_rollups` is absent in a legacy read-only DB.
    pub fn query_network_flow_rollups(
        &self,
        since_ms: i64,
        until_ms: i64,
        process_filter: Option<&str>,
        country_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<NetworkFlowRollupRecord>, StorageError> {
        self.with_reader(|conn| {
            network_rollups::query_network_flow_rollups(
                conn,
                since_ms,
                until_ms,
                process_filter,
                country_filter,
                limit,
            )
        })
    }

    /// Inserts or updates a [`TriggerRuleRecord`] keyed by `id`.
    pub fn upsert_trigger_rule(&self, rec: &TriggerRuleRecord) -> Result<(), StorageError> {
        self.with_writer(|conn| trigger_rules::upsert_trigger_rule(conn, rec))
    }

    /// Lists all persisted [`TriggerRuleRecord`] entries ordered by creation timestamp.
    ///
    /// Returns `Ok(Vec::new())` if `trigger_rules` is absent in a legacy read-only DB.
    pub fn list_trigger_rules(&self) -> Result<Vec<TriggerRuleRecord>, StorageError> {
        self.with_reader(trigger_rules::list_trigger_rules)
    }

    /// Deletes a trigger rule by `id`.
    ///
    /// Returns `Ok(true)` if a matching row was deleted, or `Ok(false)` otherwise.
    pub fn delete_trigger_rule(&self, id: &str) -> Result<bool, StorageError> {
        self.with_writer(|conn| trigger_rules::delete_trigger_rule(conn, id))
    }

    /// Records `last_triggered_ms = fired_at_ms` on a trigger rule by `id`.
    ///
    /// Returns `Ok(true)` if a matching row was updated, or `Ok(false)` otherwise.
    pub fn mark_trigger_rule_fired(
        &self,
        id: &str,
        fired_at_ms: i64,
    ) -> Result<bool, StorageError> {
        self.with_writer(|conn| trigger_rules::mark_trigger_rule_fired(conn, id, fired_at_ms))
    }

    /// Inserts or updates an [`AppSleepStateRecord`] keyed by `app_id`.
    pub fn upsert_app_sleep_state(&self, rec: &AppSleepStateRecord) -> Result<(), StorageError> {
        self.with_writer(|conn| app_sleep::upsert_app_sleep_state(conn, rec))
    }

    /// Lists all persisted [`AppSleepStateRecord`] entries ordered most recently slept first.
    ///
    /// Returns `Ok(Vec::new())` if `app_sleep_state` is absent in a legacy read-only DB.
    pub fn list_app_sleep_states(&self) -> Result<Vec<AppSleepStateRecord>, StorageError> {
        self.with_reader(app_sleep::list_app_sleep_states)
    }

    /// Fetches a single [`AppSleepStateRecord`] by `app_id`.
    ///
    /// Returns `Ok(None)` if not found or if `app_sleep_state` is absent in a legacy read-only DB.
    pub fn get_app_sleep_state(
        &self,
        app_id: &str,
    ) -> Result<Option<AppSleepStateRecord>, StorageError> {
        self.with_reader(|conn| app_sleep::get_app_sleep_state(conn, app_id))
    }

    /// Inserts or updates an [`AppSleepUnitRecord`] keyed by `unit_id`.
    pub fn upsert_app_sleep_unit(&self, rec: &AppSleepUnitRecord) -> Result<(), StorageError> {
        self.with_writer(|conn| app_sleep_units::upsert_app_sleep_unit(conn, rec))
    }

    /// Fetches a single [`AppSleepUnitRecord`] by `unit_id`.
    ///
    /// Returns `Ok(None)` if not found or if `app_sleep_units` is absent in a legacy read-only DB.
    pub fn get_app_sleep_unit(
        &self,
        unit_id: &str,
    ) -> Result<Option<AppSleepUnitRecord>, StorageError> {
        self.with_reader(|conn| app_sleep_units::get_app_sleep_unit(conn, unit_id))
    }

    /// Lists [`AppSleepUnitRecord`] entries, optionally filtered by `app_id` and/or unrestored only.
    ///
    /// Returns `Ok(Vec::new())` if `app_sleep_units` is absent in a legacy read-only DB.
    pub fn list_app_sleep_units(
        &self,
        app_id: Option<&str>,
        only_unrestored: bool,
    ) -> Result<Vec<AppSleepUnitRecord>, StorageError> {
        self.with_reader(|conn| {
            app_sleep_units::list_app_sleep_units(conn, app_id, only_unrestored)
        })
    }

    /// Marks an [`AppSleepUnitRecord`] as restored at `restored_at_ms`.
    ///
    /// Returns `Ok(true)` if a matching row was updated, or `Ok(false)` otherwise.
    pub fn mark_app_sleep_unit_restored(
        &self,
        unit_id: &str,
        restored_at_ms: i64,
    ) -> Result<bool, StorageError> {
        self.with_writer(|conn| {
            app_sleep_units::mark_app_sleep_unit_restored(conn, unit_id, restored_at_ms)
        })
    }

    /// Deletes an [`AppSleepUnitRecord`] by `unit_id`.
    ///
    /// Returns `Ok(true)` if a matching row was deleted, or `Ok(false)` otherwise.
    pub fn delete_app_sleep_unit(&self, unit_id: &str) -> Result<bool, StorageError> {
        self.with_writer(|conn| app_sleep_units::delete_app_sleep_unit(conn, unit_id))
    }

    /// Inserts or updates a [`QuarantineEntryRecord`] keyed by `id`.
    pub fn upsert_quarantine_entry(&self, rec: &QuarantineEntryRecord) -> Result<(), StorageError> {
        self.with_writer(|conn| quarantine::upsert_quarantine_entry(conn, rec))
    }

    /// Fetches a single [`QuarantineEntryRecord`] by `id`.
    ///
    /// Returns `Ok(None)` if not found or if `quarantine_entries` is absent in a legacy read-only DB.
    pub fn get_quarantine_entry(
        &self,
        id: &str,
    ) -> Result<Option<QuarantineEntryRecord>, StorageError> {
        self.with_reader(|conn| quarantine::get_quarantine_entry(conn, id))
    }

    /// Lists up to `limit` [`QuarantineEntryRecord`] entries ordered newest first, optionally
    /// filtered by `status_filter`.
    ///
    /// Returns `Ok(Vec::new())` if `quarantine_entries` is absent in a legacy read-only DB.
    pub fn list_quarantine_entries(
        &self,
        status_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<QuarantineEntryRecord>, StorageError> {
        self.with_reader(|conn| quarantine::list_quarantine_entries(conn, status_filter, limit))
    }

    /// Updates `status` and optional `restored_at_ms` on a [`QuarantineEntryRecord`] by `id`.
    ///
    /// Returns `Ok(true)` if a matching row was updated, or `Ok(false)` otherwise.
    pub fn mark_quarantine_status(
        &self,
        id: &str,
        status: &str,
        restored_at_ms: Option<i64>,
    ) -> Result<bool, StorageError> {
        self.with_writer(|conn| {
            quarantine::mark_quarantine_status(conn, id, status, restored_at_ms)
        })
    }
}

#[cfg(test)]
mod tests;
