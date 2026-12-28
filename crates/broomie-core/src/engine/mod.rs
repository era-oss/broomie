use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use async_trait::async_trait;
use broomie_cleaners::CleanerRegistry;
use broomie_monitor::{
    BandwidthSampler, BootProfileReport, BootServiceDelta, IoTracker, NetworkAnomalyAlert,
    NetworkAnomalyDetector, OsTimerCommandRunner, ProBalanceTracker, ResourceSnapshot,
    SmartHealthGrade, TimerCommandRunner, TriggerAlertEvent, TriggerEvaluator,
};
use broomie_platform::{
    ElevationRunner, PlatformProfile, ProcessInspector, ProcessSignaler, StandardPaths,
    SysProcessBackend, SystemElevationRunner,
};
use broomie_storage::StorageDb;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::Instrument as _;

use crate::config::BroomieConfig;
use crate::daemon::{BROOMIE_NO_DAEMON_ENV, DaemonEndpoint};
use crate::error::BroomieError;
use crate::events::{CoreBackend, CoreCommand, CoreEvent};
use crate::hygiene::{HygieneCliRunner, OsHygieneCliRunner};
use crate::pre_mutation::PreMutationGuard;
use crate::recovery_bridge::execute_real_recovery_command;
use crate::safety::SafetyGuard;

pub mod disk;
pub(crate) mod flight_recorder;
pub mod m3;
pub(crate) mod m4;
pub mod m5;
#[cfg(any(test, feature = "test-support"))]
pub mod mock;
mod monitor_agents;
pub(crate) mod scan_clean;
pub(crate) mod tools_optimize;
mod v06;
pub(crate) mod v13;
pub(crate) mod v14;

#[cfg(any(test, feature = "test-support"))]
pub use mock::MockCoreBackend;
pub use tools_optimize::{app_uninstall_item_preview, parse_virustotal_file_json};
#[cfg(any(test, feature = "test-support"))]
pub use v13::{is_lock_related_error_message, maybe_emit_failure_locks};

pub(super) struct MonitorReq {
    pub(super) lite: bool,
    pub(super) collect_io: bool,
    pub(super) reply: tokio::sync::oneshot::Sender<
        Result<(ResourceSnapshot, Vec<broomie_storage::ProcessWriteSample>), BroomieError>,
    >,
}

pub(super) struct CachedDiskScanMetrics {
    pub(super) root: PathBuf,
    pub(super) captured_at: Instant,
    pub(super) scanned_bytes: u64,
    pub(super) cloud_apparent_bytes: u64,
    pub(super) permission_denied_count: u64,
}

/// Coalesces rapid progress callbacks from synchronous `spawn_blocking` workers onto an async
/// `mpsc::Sender<CoreEvent>` without blocking workers or dropping the latest progress update.
pub(crate) struct CoalescingProgressSender {
    latest: Arc<Mutex<Option<CoreEvent>>>,
    closed: Arc<AtomicBool>,
    notify: Arc<tokio::sync::Notify>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

#[derive(Clone)]
pub(crate) struct CoalescingProgressHandle {
    latest: Arc<Mutex<Option<CoreEvent>>>,
    notify: Arc<tokio::sync::Notify>,
}

impl CoalescingProgressHandle {
    pub(crate) fn update(&self, event: CoreEvent) {
        *self
            .latest
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(event);
        self.notify.notify_one();
    }
}

impl Drop for CoalescingProgressSender {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.notify.notify_one();
    }
}

impl CoalescingProgressSender {
    pub(crate) fn spawn(events: mpsc::Sender<CoreEvent>) -> Self {
        let latest = Arc::new(Mutex::new(None::<CoreEvent>));
        let closed = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(tokio::sync::Notify::new());

        let latest_bg = Arc::clone(&latest);
        let closed_bg = Arc::clone(&closed);
        let notify_bg = Arc::clone(&notify);
        let handle = tokio::spawn(async move {
            loop {
                let notified = notify_bg.notified();
                loop {
                    let next = latest_bg
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take();
                    let Some(ev) = next else {
                        break;
                    };
                    if events.send(ev).await.is_err() {
                        return;
                    }
                }
                if closed_bg.load(Ordering::Acquire) {
                    let final_ev = latest_bg
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take();
                    if let Some(ev) = final_ev {
                        drop(events.send(ev).await);
                    }
                    break;
                }
                let is_empty = latest_bg
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .is_none();
                if is_empty && !closed_bg.load(Ordering::Acquire) {
                    notified.await;
                }
            }
        });

        Self {
            latest,
            closed,
            notify,
            handle: Some(handle),
        }
    }

    pub(crate) fn handle(&self) -> CoalescingProgressHandle {
        CoalescingProgressHandle {
            latest: Arc::clone(&self.latest),
            notify: Arc::clone(&self.notify),
        }
    }

    pub(crate) async fn finish(mut self) {
        self.closed.store(true, Ordering::Release);
        self.notify.notify_one();
        if let Some(handle) = self.handle.take() {
            drop(handle.await);
        }
    }
}

pub(super) type CachedBootProfile = Arc<Mutex<Option<(BootProfileReport, Vec<BootServiceDelta>)>>>;

type PublicIpCache = Arc<Mutex<Option<(Option<String>, chrono::DateTime<chrono::Utc>, Instant)>>>;

type LatencyCache = Arc<Mutex<Option<(Option<broomie_monitor::NetworkLatencySnapshot>, Instant)>>>;

/// Production [`CoreBackend`] wiring `broomie-platform`, `broomie-storage`, `broomie-cleaners`,
/// `broomie-monitor`, `broomie-analyzer`, and [`SafetyGuard`].
pub struct RealCoreBackend {
    pub(super) profile: PlatformProfile,
    pub(super) paths: StandardPaths,
    pub(super) config: RwLock<BroomieConfig>,
    pub(super) config_save_lock: Arc<tokio::sync::Mutex<()>>,
    pub(super) proposal_apply_lock: Arc<tokio::sync::Mutex<()>>,
    pub(super) storage: Option<Arc<StorageDb>>,
    pub(super) storage_newer_schema_blocked: Arc<AtomicBool>,
    pub(super) read_only: bool,
    pub(super) registry: Arc<CleanerRegistry>,
    pub(super) monitor_tx: Mutex<Option<std::sync::mpsc::Sender<MonitorReq>>>,
    pub(super) last_disk_scan_metrics: Mutex<Option<CachedDiskScanMetrics>>,
    pub(super) last_disk_tree: Mutex<Option<Arc<broomie_analyzer::DiskTreeNode>>>,
    pub(super) io_tracker: Arc<Mutex<IoTracker>>,
    pub(super) bandwidth_sampler: Arc<Mutex<BandwidthSampler>>,
    pub(super) inspector: Arc<dyn ProcessInspector>,
    pub(super) has_custom_inspector: bool,
    pub(super) signaler: Arc<dyn ProcessSignaler>,
    pub(super) elevation_runner: Arc<dyn ElevationRunner>,
    pub(super) hygiene_cli_runner: Arc<dyn HygieneCliRunner>,
    pub(super) timer_runner: Arc<dyn TimerCommandRunner>,
    pub(super) pre_mutation_runner:
        Option<Arc<dyn broomie_recovery::PreMutationCommandRunner + Send + Sync>>,
    pub(super) allow_live_host_hygiene_cli: bool,
    pub(super) async_staging: bool,
    pub(super) guard: SafetyGuard,
    pub(super) daemon_endpoint_override: Option<DaemonEndpoint>,
    pub(super) probe_daemon_on_update: bool,
    pub(super) trigger_evaluator: Arc<Mutex<TriggerEvaluator>>,
    pub(super) probalance_tracker: Arc<Mutex<ProBalanceTracker>>,
    pub(super) anomaly_detector: Arc<Mutex<NetworkAnomalyDetector>>,
    pub(super) pending_trigger_alerts: Arc<Mutex<Vec<TriggerAlertEvent>>>,
    pub(super) pending_network_anomalies: Arc<Mutex<Vec<NetworkAnomalyAlert>>>,
    pub(super) unlocked_volumes: Arc<Mutex<HashMap<String, v14::UnlockedVolumeEntry>>>,
    pub(super) last_smart_grades: Arc<Mutex<HashMap<String, SmartHealthGrade>>>,
    pub(super) last_boot_profile: CachedBootProfile,
    pub(super) trigger_telemetry_cache: Arc<Mutex<v13::TriggerTelemetryCache>>,
    pub(super) process_write_batcher: Arc<Mutex<Option<Arc<broomie_storage::ProcessWriteBatcher>>>>,
    pub(super) public_ip_cache: PublicIpCache,
    pub(super) latency_cache: LatencyCache,
    pub(super) network_usage_ledger: Arc<Mutex<broomie_monitor::NetworkUsageLedger>>,
    pub(super) network_usage_save_lock: Arc<Mutex<()>>,
    pub(super) network_usage_gen: Arc<AtomicU64>,
    pub(super) network_usage_saved_gen: Arc<AtomicU64>,
    pub(super) last_network_usage_save: Arc<Mutex<Option<Instant>>>,
}

impl Drop for RealCoreBackend {
    fn drop(&mut self) {
        if !self.read_only
            && self.network_usage_gen.load(Ordering::Acquire)
                > self.network_usage_saved_gen.load(Ordering::Acquire)
        {
            let path = self.network_usage_path();
            if let Err(err) = v13::persist_network_usage_latest(
                &path,
                &self.network_usage_ledger,
                &self.network_usage_save_lock,
                &self.network_usage_gen,
                &self.network_usage_saved_gen,
                &self.last_network_usage_save,
            ) {
                tracing::debug!(%err, path = %path.display(), "failed to flush network usage ledger on drop");
            }
        }
        self.shutdown_process_write_batcher();
        crate::safety::flush_pending_staging_drains();
        v14::clear_all_unlocked_volumes(&self.unlocked_volumes);
    }
}

pub(crate) fn open_storage_rw_graceful(
    db_path: &Path,
    newer_schema_blocked: Option<&AtomicBool>,
) -> Result<Option<StorageDb>, BroomieError> {
    if newer_schema_blocked.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return Ok(None);
    }
    match StorageDb::open(db_path) {
        Ok(db) => Ok(Some(db)),
        Err(err) if err.is_newer_schema_version() => {
            let already_logged =
                newer_schema_blocked.is_some_and(|flag| flag.swap(true, Ordering::AcqRel));
            if !already_logged {
                tracing::warn!(
                    %err,
                    path = %db_path.display(),
                    supported_schema = broomie_storage::LATEST_SCHEMA_VERSION,
                    app_version = env!("CARGO_PKG_VERSION"),
                    session_id = crate::diagnostics::current_session_id(),
                    error_code = "DB_SCHEMA_NEWER",
                    "telemetry database uses a newer schema version than supported by this build; continuing with local telemetry storage disabled"
                );
            }
            Ok(None)
        }
        Err(broomie_storage::StorageError::Io(io_err)) => {
            tracing::warn!(
                %io_err,
                path = %db_path.display(),
                os_errno = io_err.raw_os_error(),
                io_kind = ?io_err.kind(),
                app_version = env!("CARGO_PKG_VERSION"),
                session_id = crate::diagnostics::current_session_id(),
                error_code = "DB_OPEN_IO",
                "failed to open telemetry database"
            );
            Err(broomie_storage::StorageError::Io(io_err).into())
        }
        Err(err) => Err(err.into()),
    }
}

pub(super) fn open_storage_ro_graceful(
    db_path: &Path,
    newer_schema_blocked: Option<&AtomicBool>,
) -> Result<Option<StorageDb>, BroomieError> {
    if newer_schema_blocked.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return Ok(None);
    }
    match StorageDb::open_read_only(db_path) {
        Ok(db) => Ok(db),
        Err(err) if err.is_newer_schema_version() => {
            let already_logged =
                newer_schema_blocked.is_some_and(|flag| flag.swap(true, Ordering::AcqRel));
            if !already_logged {
                tracing::warn!(
                    %err,
                    path = %db_path.display(),
                    supported_schema = broomie_storage::LATEST_SCHEMA_VERSION,
                    app_version = env!("CARGO_PKG_VERSION"),
                    session_id = crate::diagnostics::current_session_id(),
                    error_code = "DB_SCHEMA_NEWER",
                    "telemetry database uses a newer schema version than supported by this build; continuing with read-only telemetry storage disabled"
                );
            }
            Ok(None)
        }
        Err(broomie_storage::StorageError::Io(io_err)) => {
            tracing::warn!(
                %io_err,
                path = %db_path.display(),
                os_errno = io_err.raw_os_error(),
                io_kind = ?io_err.kind(),
                app_version = env!("CARGO_PKG_VERSION"),
                session_id = crate::diagnostics::current_session_id(),
                error_code = "DB_OPEN_IO",
                "failed to open read-only telemetry database"
            );
            Err(broomie_storage::StorageError::Io(io_err).into())
        }
        Err(err) => Err(err.into()),
    }
}

pub(super) fn open_storage_or_read_only(
    existing: Option<Arc<StorageDb>>,
    db_path: &Path,
    newer_schema_blocked: &AtomicBool,
) -> Result<Option<Arc<StorageDb>>, BroomieError> {
    if let Some(db) = existing {
        Ok(Some(db))
    } else {
        Ok(open_storage_ro_graceful(db_path, Some(newer_schema_blocked))?.map(Arc::new))
    }
}

impl RealCoreBackend {
    /// Initializes a live [`RealCoreBackend`] using resolved OS paths, detected platform profile,
    /// persisted `config.toml`, and `telemetry.db`.
    pub fn new() -> Result<Self, BroomieError> {
        let paths = StandardPaths::resolve()?;
        Self::new_with_paths(paths)
    }

    /// Initializes a live [`RealCoreBackend`] using explicit [`StandardPaths`].
    ///
    /// If `telemetry.db` on disk uses a schema version newer than [`broomie_storage::LATEST_SCHEMA_VERSION`],
    /// degrades gracefully to `storage = None` instead of failing startup or altering the newer DB.
    pub fn new_with_paths(paths: StandardPaths) -> Result<Self, BroomieError> {
        let profile = PlatformProfile::detect();
        let config = BroomieConfig::load_or_default(&paths)?;
        let blocked = Arc::new(AtomicBool::new(false));
        let storage = open_storage_rw_graceful(&paths.broomie_telemetry_db(), Some(&blocked))?;
        let no_daemon = std::env::var(BROOMIE_NO_DAEMON_ENV).is_ok_and(|v| {
            let t = v.trim();
            t == "1" || t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("yes")
        });
        // Initialize the per-device proposal signing key ONLY on writable startup (never read-only).
        if let Err(err) = crate::proposal::ensure_proposal_device_key(&paths) {
            tracing::warn!(%err, "failed to initialize proposal.key during writable backend startup");
        }
        let mut backend = Self::with_context(profile, paths, config, storage)?;
        backend.storage_newer_schema_blocked = blocked;
        backend.probe_daemon_on_update = !no_daemon;
        // Sweep orphaned `.broomie-staging-*` dirs ONLY on writable startup (never read-only MCP).
        let _ = backend.guard.sweep_orphan_staging_dirs();
        Ok(backend)
    }

    /// Initializes a strict read-only [`RealCoreBackend`] (for `broomie mcp`) that never creates
    /// or writes to `telemetry.db` or records process write samples.
    pub fn new_read_only() -> Result<Self, BroomieError> {
        let paths = StandardPaths::resolve()?;
        Self::new_read_only_with_paths(paths)
    }

    /// Initializes a strict read-only [`RealCoreBackend`] using explicit [`StandardPaths`]
    /// (never creates or writes to `telemetry.db` or records process write samples).
    pub fn new_read_only_with_paths(paths: StandardPaths) -> Result<Self, BroomieError> {
        let profile = PlatformProfile::detect();
        let config = BroomieConfig::load_or_default_read_only(&paths)?;
        let blocked = Arc::new(AtomicBool::new(false));
        let storage = open_storage_ro_graceful(&paths.broomie_telemetry_db(), Some(&blocked))?;
        let mut backend = Self::with_context(profile, paths, config, storage)?.with_read_only(true);
        backend.storage_newer_schema_blocked = blocked;
        Ok(backend)
    }

    /// Constructs a [`RealCoreBackend`] with explicit context (useful for isolated tests).
    pub fn with_context(
        profile: PlatformProfile,
        paths: StandardPaths,
        config: BroomieConfig,
        storage: Option<StorageDb>,
    ) -> Result<Self, BroomieError> {
        let registry = Arc::new(CleanerRegistry::with_builtins(&paths)?);
        let guard = SafetyGuard::new(&paths, profile.privilege);
        let sys = Arc::new(SysProcessBackend::new());
        let allow_live_host_hygiene_cli = paths.is_real_home();
        let initial_net_usage = broomie_monitor::NetworkUsageLedger::load_from_path(
            &paths.data_dir.join("network_usage.json"),
        )
        .unwrap_or_else(|| broomie_monitor::NetworkUsageLedger::new(chrono::Utc::now()));
        Ok(Self {
            profile,
            paths,
            config: RwLock::new(config),
            config_save_lock: Arc::new(tokio::sync::Mutex::new(())),
            proposal_apply_lock: Arc::new(tokio::sync::Mutex::new(())),
            storage: storage.map(Arc::new),
            storage_newer_schema_blocked: Arc::new(AtomicBool::new(false)),
            read_only: false,
            registry,
            monitor_tx: Mutex::new(None),
            last_disk_scan_metrics: Mutex::new(None),
            last_disk_tree: Mutex::new(None),
            io_tracker: Arc::new(Mutex::new(IoTracker::new())),
            bandwidth_sampler: Arc::new(Mutex::new(BandwidthSampler::new())),
            inspector: sys.clone(),
            has_custom_inspector: false,
            signaler: sys,
            elevation_runner: Arc::new(SystemElevationRunner),
            hygiene_cli_runner: Arc::new(OsHygieneCliRunner),
            timer_runner: Arc::new(OsTimerCommandRunner),
            pre_mutation_runner: None,
            allow_live_host_hygiene_cli,
            async_staging: false,
            guard,
            daemon_endpoint_override: None,
            probe_daemon_on_update: false,
            trigger_evaluator: Arc::new(Mutex::new(TriggerEvaluator::new())),
            probalance_tracker: Arc::new(Mutex::new(ProBalanceTracker::default())),
            anomaly_detector: Arc::new(Mutex::new(NetworkAnomalyDetector::new())),
            pending_trigger_alerts: Arc::new(Mutex::new(Vec::new())),
            pending_network_anomalies: Arc::new(Mutex::new(Vec::new())),
            unlocked_volumes: Arc::new(Mutex::new(HashMap::new())),
            last_smart_grades: Arc::new(Mutex::new(HashMap::new())),
            last_boot_profile: Arc::new(Mutex::new(None)),
            trigger_telemetry_cache: Arc::new(Mutex::new(v13::TriggerTelemetryCache::default())),
            process_write_batcher: Arc::new(Mutex::new(None)),
            public_ip_cache: Arc::new(Mutex::new(None)),
            latency_cache: Arc::new(Mutex::new(None)),
            network_usage_ledger: Arc::new(Mutex::new(initial_net_usage)),
            network_usage_save_lock: Arc::new(Mutex::new(())),
            network_usage_gen: Arc::new(AtomicU64::new(0)),
            network_usage_saved_gen: Arc::new(AtomicU64::new(0)),
            last_network_usage_save: Arc::new(Mutex::new(None)),
        })
    }

    /// Overrides the daemon IPC endpoint inspected during self-update pre-flight (primarily for tests).
    pub fn with_daemon_endpoint(mut self, endpoint: DaemonEndpoint) -> Self {
        self.daemon_endpoint_override = Some(endpoint);
        self.probe_daemon_on_update = true;
        self
    }

    /// Enables same-filesystem atomic rename-to-staging + background drain on interactive cleans.
    pub fn with_async_staging(mut self, enabled: bool) -> Self {
        self.async_staging = enabled;
        self
    }

    pub(crate) fn with_storage_newer_schema_blocked(mut self, blocked: Arc<AtomicBool>) -> Self {
        self.storage_newer_schema_blocked = blocked;
        self
    }

    /// Marks this backend as read-only, disabling telemetry writes on `SampleResources`.
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        if read_only {
            self.shutdown_process_write_batcher();
        }
        self.read_only = read_only;
        self
    }

    pub(super) fn get_or_init_process_write_batcher(
        &self,
        db: &Arc<StorageDb>,
    ) -> Option<Arc<broomie_storage::ProcessWriteBatcher>> {
        if self.read_only {
            return None;
        }
        let mut guard = self
            .process_write_batcher
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.as_ref() {
            return Some(Arc::clone(existing));
        }
        match db.process_write_batcher(broomie_storage::ProcessWriteBatchConfig::default()) {
            Ok(batcher) => {
                let arc = Arc::new(batcher);
                *guard = Some(Arc::clone(&arc));
                Some(arc)
            }
            Err(err) => {
                tracing::warn!(%err, "failed to start telemetry ProcessWriteBatcher");
                None
            }
        }
    }

    /// Flushes any queued process write telemetry samples to SQLite synchronously.
    pub fn flush_process_write_batcher(&self) {
        let batcher = {
            let guard = self
                .process_write_batcher
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.as_ref().map(Arc::clone)
        };
        if let Some(batcher) = batcher
            && let Err(err) = batcher.flush()
        {
            tracing::debug!(%err, "failed flushing telemetry ProcessWriteBatcher");
        }
    }

    /// Flushes and shuts down the background process write telemetry worker if running.
    pub fn shutdown_process_write_batcher(&self) {
        let batcher = {
            let mut guard = self
                .process_write_batcher
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.take()
        };
        if let Some(batcher) = batcher
            && let Err(err) = batcher.shutdown()
        {
            tracing::debug!(%err, "failed shutting down telemetry ProcessWriteBatcher");
        }
    }

    /// Overrides the elevation runner (e.g. with [`broomie_platform::MockElevationRunner`]).
    pub fn with_elevation_runner(mut self, runner: Arc<dyn ElevationRunner>) -> Self {
        self.elevation_runner = runner;
        self
    }

    /// Overrides the process inspector and signaler (e.g. with [`broomie_platform::MockProcessBackend`]).
    pub fn with_process_backends(
        mut self,
        inspector: Arc<dyn ProcessInspector>,
        signaler: Arc<dyn ProcessSignaler>,
    ) -> Self {
        self.inspector = inspector;
        self.has_custom_inspector = true;
        self.signaler = signaler;
        self
    }

    /// Overrides the CLI tool runner used by scheduled Dev Cache Sweep (primarily for isolated tests).
    pub fn with_hygiene_cli_runner(mut self, runner: Arc<dyn HygieneCliRunner>) -> Self {
        self.hygiene_cli_runner = runner;
        self.allow_live_host_hygiene_cli = true;
        self
    }

    /// Overrides the OS timer command runner used by Auto-Hygiene schedule commands (primarily for tests).
    pub fn with_timer_runner(mut self, runner: Arc<dyn TimerCommandRunner>) -> Self {
        self.timer_runner = runner;
        self
    }

    /// Overrides the OS pre-mutation snapshot command runner (primarily for tests).
    pub fn with_pre_mutation_runner(
        mut self,
        runner: Arc<dyn broomie_recovery::PreMutationCommandRunner + Send + Sync>,
    ) -> Self {
        self.pre_mutation_runner = Some(runner);
        self
    }

    /// Builds a [`PreMutationGuard`] configured from current runtime configuration and paths.
    #[must_use]
    pub fn pre_mutation_guard(&self) -> PreMutationGuard {
        let policy = self.read_config().pre_mutation_policy;
        match &self.pre_mutation_runner {
            Some(runner) => PreMutationGuard::with_runner(&self.paths, policy, runner.clone()),
            None => PreMutationGuard::new(&self.paths, policy),
        }
    }

    /// Returns a reference to the backing [`StorageDb`], if configured.
    pub fn storage(&self) -> Option<&StorageDb> {
        self.storage.as_deref()
    }

    /// Returns a cloned handle to the writable backing [`StorageDb`], if configured and not read-only.
    pub(crate) fn storage_arc(&self) -> Option<Arc<StorageDb>> {
        if self.read_only {
            None
        } else {
            self.storage.clone()
        }
    }

    /// Returns a reference to the [`SafetyGuard`].
    pub fn safety_guard(&self) -> &SafetyGuard {
        &self.guard
    }

    pub(super) fn with_config<R>(&self, f: impl FnOnce(&BroomieConfig) -> R) -> R {
        let guard = self
            .config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&guard)
    }

    pub(super) fn read_config(&self) -> BroomieConfig {
        self.with_config(Clone::clone)
    }

    pub(super) fn write_config(&self, new_cfg: BroomieConfig) {
        if let Ok(mut guard) = self.config.write() {
            *guard = new_cfg;
        }
    }

    pub(crate) fn update_config_in_memory(&self, new_cfg: BroomieConfig) {
        self.write_config(new_cfg);
    }

    pub(super) async fn emit(events: &mpsc::Sender<CoreEvent>, event: CoreEvent) {
        if let Err(err) = events.send(event).await {
            tracing::debug!(%err, "core event receiver dropped");
        }
    }
}

#[async_trait]
impl CoreBackend for RealCoreBackend {
    async fn execute(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let policy = cmd.command_policy();
        let cmd_feature = cmd.feature_context().1;
        if !matches!(policy.access_class, crate::events::AccessClass::ReadOnly) {
            if self.read_only {
                return Err(BroomieError::ReadOnly(format!(
                    "{cmd_feature} requires a writable backend ({:?})",
                    policy.access_class
                )));
            }
            #[cfg(not(feature = "mutating-engine"))]
            return Err(BroomieError::ReadOnly(format!(
                "{cmd_feature} is unavailable without the `mutating-engine` feature"
            )));
        }

        let cmd_span = tracing::info_span!("core_cmd", feature = cmd_feature);
        async move {
            match real_dispatch_bucket(&cmd) {
                1 => Box::pin(self.exec_real_slice_1(cmd, events, cancel)).await,
                2 => Box::pin(self.exec_real_slice_2(cmd, events, cancel)).await,
                3 => Box::pin(self.exec_real_slice_3(cmd, events, cancel)).await,
                4 => Box::pin(self.exec_real_slice_4(cmd, events, cancel)).await,
                5 => Box::pin(self.exec_real_slice_5(cmd, events, cancel)).await,
                _ => unreachable!(),
            }
        }
        .instrument(cmd_span)
        .await
    }

    fn profile(&self) -> PlatformProfile {
        self.profile.clone()
    }

    fn config(&self) -> BroomieConfig {
        self.read_config()
    }

    fn paths(&self) -> StandardPaths {
        self.paths.clone()
    }

    fn has_passwordless_elevation(&self) -> bool {
        self.elevation_runner.has_cached_or_nopasswd_sudo()
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn notify_background_job_finished(&self, title: String, message: String, is_failure: bool) {
        let severity = if is_failure {
            broomie_monitor::AlertSeverity::Warning
        } else {
            broomie_monitor::AlertSeverity::Info
        };
        self.dispatch_core_alert_with_options(
            title,
            message,
            severity,
            "daemon_job",
            vec!["daemon".to_string(), "job".to_string()],
            true,
        );
    }

    fn storage_arc(&self) -> Option<Arc<StorageDb>> {
        RealCoreBackend::storage_arc(self)
    }
}

const fn real_dispatch_bucket(cmd: &CoreCommand) -> u8 {
    match cmd {
        CoreCommand::DetectPlatform
        | CoreCommand::ProbeSystemPermissions
        | CoreCommand::ScanCleaners { .. }
        | CoreCommand::CleanItems { .. }
        | CoreCommand::CleanItemsElevated { .. }
        | CoreCommand::RecordElevatedAudit { .. }
        | CoreCommand::SampleResources
        | CoreCommand::SampleResourcesLite
        | CoreCommand::ScanAgents
        | CoreCommand::ReapAgents { .. }
        | CoreCommand::ScanDisk { .. }
        | CoreCommand::ListHiddenSpaceInsights
        | CoreCommand::RunHiddenSpaceInsightCleanup { .. }
        | CoreCommand::FindLargeOld { .. }
        | CoreCommand::FindDuplicates { .. }
        | CoreCommand::FindMediaDuplicates { .. }
        | CoreCommand::ScanBrokenFiles { .. }
        | CoreCommand::ScanHygiene { .. }
        | CoreCommand::ListSentinelEvents { .. }
        | CoreCommand::SentinelStatus
        | CoreCommand::InstallSentinelService
        | CoreCommand::UninstallSentinelService
        | CoreCommand::TakeJunkSnapshot
        | CoreCommand::GenerateJunkReport { .. }
        | CoreCommand::InstallRadarTimer { .. }
        | CoreCommand::UninstallRadarTimer
        | CoreCommand::ListAuditLogs { .. }
        | CoreCommand::ListDiagnosticLogs { .. }
        | CoreCommand::ClearDiagnosticLogs { .. }
        | CoreCommand::ListStartup
        | CoreCommand::SetStartupEnabled { .. }
        | CoreCommand::GetAutoStartStatus
        | CoreCommand::SetAutoStart { .. }
        | CoreCommand::ListInstalledApps
        | CoreCommand::FindAppRemnants { .. }
        | CoreCommand::ScanAppLeftovers { .. }
        | CoreCommand::UninstallApp { .. }
        | CoreCommand::ScanOrphanedAppData
        | CoreCommand::ScanOutdatedPackages
        | CoreCommand::SampleHardwareHealth
        | CoreCommand::SampleProcessNetwork { .. }
        | CoreCommand::ScanOptimizations
        | CoreCommand::ApplyOptimization { .. }
        | CoreCommand::RunSmartCareScan
        | CoreCommand::ApplySmartCareSafe { .. }
        | CoreCommand::RunHygieneProfile { .. }
        | CoreCommand::RadarTimerStatus
        | CoreCommand::AcknowledgeSentinelEvent { .. }
        | CoreCommand::HygieneTimerStatus { .. }
        | CoreCommand::InstallHygieneTimer { .. }
        | CoreCommand::UninstallHygieneTimer { .. }
        | CoreCommand::SetHygieneSchedule { .. }
        | CoreCommand::SetHygieneProfileCategories { .. }
        | CoreCommand::ScanExternalVolume { .. }
        | CoreCommand::CheckUpdate { .. }
        | CoreCommand::ApplyUpdate { .. }
        | CoreCommand::GetTouchIdStatus
        | CoreCommand::SetTouchId { .. }
        | CoreCommand::ScanUniversalApps { .. }
        | CoreCommand::SlimUniversalApps { .. } => 1,

        CoreCommand::SaveConfig(_)
        | CoreCommand::ScanCloudStorage
        | CoreCommand::DeduplicateGroupZeroLoss { .. }
        | CoreCommand::SaveDiskSnapshot { .. }
        | CoreCommand::ListDiskSnapshots { .. }
        | CoreCommand::DiffDiskSnapshots { .. }
        | CoreCommand::DeleteDiskSnapshot { .. }
        | CoreCommand::ExportDiskSnapshotNcdu { .. }
        | CoreCommand::ScanAppFactoryReset { .. }
        | CoreCommand::ScanForcedUninstall { .. }
        | CoreCommand::BuildSentinelLeftoverItems { .. }
        | CoreCommand::InspectBrowserDomainStorage
        | CoreCommand::ListBrowserExtensions
        | CoreCommand::SamplePredictiveSmart
        | CoreCommand::GenerateCleanupPlan { .. }
        | CoreCommand::ScanAiModels
        | CoreCommand::ScanAgentStorage
        | CoreCommand::ScanGitHygiene { .. }
        | CoreCommand::OptimizeGitRepos { .. }
        | CoreCommand::ScanDevInfra
        | CoreCommand::AuditPersistence { .. }
        | CoreCommand::LookupVirusTotalHash { .. }
        | CoreCommand::InspectFileMetadata { .. }
        | CoreCommand::ScrubFileMetadata { .. }
        | CoreCommand::ScanOsTraces
        | CoreCommand::AuditSecretHygiene { .. }
        | CoreCommand::FixSshKeyPermissions { .. }
        | CoreCommand::AuditPrivacyPermissions
        | CoreCommand::ProbeVolumeSanitization { .. }
        | CoreCommand::InspectVolumeSpaceBreakdown { .. }
        | CoreCommand::InspectCollectorBasketRisks { .. }
        | CoreCommand::CleanCollectorBasket { .. }
        | CoreCommand::PlanUniversalUpgrade { .. }
        | CoreCommand::ApplyUniversalUpgrade { .. }
        | CoreCommand::FetchPackageReleaseNotes { .. }
        | CoreCommand::ExportMachineBundle { .. }
        | CoreCommand::DiffMachineBundles { .. }
        | CoreCommand::SampleProcessBandwidth { .. }
        | CoreCommand::SampleDeepSensors
        | CoreCommand::ProfileBootTime
        | CoreCommand::CaptureInstallBaseline { .. }
        | CoreCommand::DiffAndSaveInstallTrace { .. }
        | CoreCommand::ListInstallTraces { .. }
        | CoreCommand::DeleteInstallTrace { .. }
        | CoreCommand::ProtectFileInVault { .. }
        | CoreCommand::ListVaultEntries { .. }
        | CoreCommand::RestoreVaultEntry { .. }
        | CoreCommand::PruneVaultExpired
        | CoreCommand::PreviewVaultThinning { .. }
        | CoreCommand::RepairMp4WithReference { .. } => 2,

        CoreCommand::GetSpaceReclaimedAnalytics { .. }
        | CoreCommand::EvaluateSmartCareContext { .. }
        | CoreCommand::ImportCleanerMlXml { .. }
        | CoreCommand::InstallCommunityRulePack { .. }
        | CoreCommand::InspectPackageDiskOwnership { .. }
        | CoreCommand::InspectActiveCleanBlockers { .. }
        | CoreCommand::QuitBlockingProcesses { .. }
        | CoreCommand::RunCustomDiskHook { .. }
        | CoreCommand::LoadMediaThumbnail { .. }
        | CoreCommand::CompactWslVhdx { .. }
        | CoreCommand::ExportDiskSnapshotNcdu2 { .. }
        | CoreCommand::InspectBtrfsCompsize { .. }
        | CoreCommand::ScanAgentUsage { .. }
        | CoreCommand::AuditMcpSecurity { .. }
        | CoreCommand::AuditSecretHygieneAdvanced { .. }
        | CoreCommand::PinMcpBaseline { .. }
        | CoreCommand::MigrateMcpSecretToKeychain { .. }
        | CoreCommand::DetectMcpClientTargets
        | CoreCommand::InstallMcpClientConfigs { .. }
        | CoreCommand::SampleMcpFirewall
        | CoreCommand::ListAgentFlightSessions { .. }
        | CoreCommand::CaptureAgentFlightCheckpoint { .. }
        | CoreCommand::RewindAgentFlightSession { .. }
        | CoreCommand::DeduplicateWorktreeReflinks { .. }
        | CoreCommand::ProposeSignedCleanupPlan { .. }
        | CoreCommand::VerifySignedCleanupProposal { .. }
        | CoreCommand::ApplySignedCleanupProposal { .. }
        | CoreCommand::BuildCausalForensicsGraph { .. }
        | CoreCommand::GetHelperStatus
        | CoreCommand::InstallHelperService { .. }
        | CoreCommand::UninstallHelperService { .. }
        | CoreCommand::InspectFileLocks { .. }
        | CoreCommand::SampleAggregatedApps { .. }
        | CoreCommand::ListTriggerRules
        | CoreCommand::UpsertTriggerRule { .. }
        | CoreCommand::DeleteTriggerRule { .. }
        | CoreCommand::EvaluateTriggersNow => 3,

        CoreCommand::SleepApp { .. }
        | CoreCommand::WakeApp { .. }
        | CoreCommand::RestoreAllAppSleep { .. }
        | CoreCommand::ListAppSleepStates
        | CoreCommand::RunProBalancePass { .. }
        | CoreCommand::SampleNetworkTimeline { .. }
        | CoreCommand::SampleNetworkAnomalies
        | CoreCommand::SampleNetworkContext
        | CoreCommand::SamplePublicIp { .. }
        | CoreCommand::GetNetworkUsage
        | CoreCommand::ResetNetworkUsage
        | CoreCommand::ExportNetworkUsageReport { .. }
        | CoreCommand::ExportNetworkPcap { .. }
        | CoreCommand::InspectNetworkPcap { .. }
        | CoreCommand::ImportWinapp2Ini { .. }
        | CoreCommand::ExplainEntity { .. }
        | CoreCommand::PickWindowTarget
        | CoreCommand::RunBatchSilentUninstall { .. }
        | CoreCommand::ScanFilenameSanitize { .. }
        | CoreCommand::ApplyFilenameSanitize { .. }
        | CoreCommand::ScanCorruptedVideosAndElf { .. }
        | CoreCommand::WipeFreeSpace { .. }
        | CoreCommand::ScanPupThreats { .. }
        | CoreCommand::QuarantineFile { .. }
        | CoreCommand::ListQuarantineEntries { .. }
        | CoreCommand::RestoreQuarantinedFile { .. }
        | CoreCommand::PurgeQuarantinedFile { .. }
        | CoreCommand::VerifyMachineBundle { .. }
        | CoreCommand::InstallDatasetPack { .. }
        | CoreCommand::ListDatasetStatuses
        | CoreCommand::UnlockEncryptedVolume { .. } => 4,

        CoreCommand::CloseUnlockedVolume { .. }
        | CoreCommand::ProbeSmartStoryAndBenchmark { .. }
        | CoreCommand::ExportRmaDiagnosticBundle { .. }
        | CoreCommand::PlanEmergencyEvacuation { .. }
        | CoreCommand::ExecuteEmergencyEvacuation { .. }
        | CoreCommand::ScanRemoteDiskSsh { .. }
        | CoreCommand::ScanRcloneDisk { .. }
        | CoreCommand::PlanRemoteUpgrade { .. }
        | CoreCommand::ApplyRemoteUpgrade { .. }
        | CoreCommand::RunEcmpTraceroute { .. }
        | CoreCommand::RenderPrometheusMetrics
        | CoreCommand::RollbackPreMutationSnapshot { .. }
        | CoreCommand::TestLlmProfile { .. }
        | CoreCommand::ListLlmModels { .. }
        | CoreCommand::VerifyAuditChain
        | CoreCommand::AuditBackups
        | CoreCommand::RunBackupDrill(_)
        | CoreCommand::ListBackupDrillRuns { .. }
        | CoreCommand::AuditBackupCoverage
        | CoreCommand::QuerySmartHistory { .. }
        | CoreCommand::RunSmartSurfaceScan { .. }
        | CoreCommand::AssessAiModelsVramFit
        | CoreCommand::AssessAiModelsVramFitWithOptions { .. }
        | CoreCommand::InspectLiveLocalLlms
        | CoreCommand::UnloadLocalLlmModel { .. }
        | CoreCommand::DedupeAiModelWeights { .. }
        | CoreCommand::EvaluateAgentQuotas
        | CoreCommand::ListAgentIngestSessions { .. }
        | CoreCommand::ForecastDiskExhaustion { .. }
        | CoreCommand::InspectStoragePools
        | CoreCommand::InspectNixGcRoots
        | CoreCommand::RunFleetStatus { .. }
        | CoreCommand::RunFleetProposals { .. }
        | CoreCommand::ImportFleetTargets { .. }
        | CoreCommand::SyncCommunityRulePack { .. }
        | CoreCommand::ValidatePolicyCode { .. }
        | CoreCommand::DiffPolicyCode { .. }
        | CoreCommand::RunCiClean(_)
        | CoreCommand::InspectPolicyEnvelopes
        | CoreCommand::SignPolicyEnvelope(_)
        | CoreCommand::EvaluatePolicyEnvelopeDryRun { .. }
        | CoreCommand::RevokePolicyEnvelope { .. }
        | CoreCommand::InspectProcessDetail { .. }
        | CoreCommand::QuitProcess { .. }
        | CoreCommand::ExportMonitorSnapshot { .. }
        | CoreCommand::PushOtlpMetricsNow
        | CoreCommand::TestAlertSinksNow
        | CoreCommand::SampleSleepBlockers
        | CoreCommand::SampleSocketInspection
        | CoreCommand::SampleBootProfileDeltas
        | CoreCommand::ExportBootProfileCsv { .. }
        | CoreCommand::ScanTrashAndAuditUndo
        | CoreCommand::RestoreTrashItems { .. }
        | CoreCommand::EmptyTrash { .. }
        | CoreCommand::ListSnapshots
        | CoreCommand::BrowseSnapshotDir { .. }
        | CoreCommand::RestoreSnapshotItems { .. }
        | CoreCommand::SearchSnapshotHistory { .. }
        | CoreCommand::DiffUnifiedSnapshots { .. }
        | CoreCommand::ListRecoveryDrives
        | CoreCommand::InspectRecoverySource { .. }
        | CoreCommand::ReadRecoverySourceHex { .. }
        | CoreCommand::CheckRecoveryDestination { .. }
        | CoreCommand::StartRecoveryScan { .. }
        | CoreCommand::CreateDiskImage { .. }
        | CoreCommand::CreateDdrescueImage { .. }
        | CoreCommand::SearchLostPartitions { .. }
        | CoreCommand::ScanLostPartition { .. }
        | CoreCommand::PreviewRecoveryCandidate { .. }
        | CoreCommand::ExportRecoveryCandidates { .. }
        | CoreCommand::ListRecoverySessions { .. }
        | CoreCommand::LoadRecoverySession { .. }
        | CoreCommand::DeleteRecoverySession { .. }
        | CoreCommand::GenerateDdrescueDomainMapfile { .. }
        | CoreCommand::ApplyDdrescueFillMode { .. }
        | CoreCommand::AnalyzeDdrescueBadSectorImpact { .. }
        | CoreCommand::RepairMp4Streaming { .. }
        | CoreCommand::BuildRecoveryMacbTimeline { .. }
        | CoreCommand::SearchUnallocatedKeywords { .. }
        | CoreCommand::DiffSnapperSnapshots { .. }
        | CoreCommand::RollbackSnapperSnapshot { .. }
        | CoreCommand::ReloadExternalCarvingRules { .. }
        | CoreCommand::StitchCameraVideoAcr { .. }
        | CoreCommand::ScanVirtualRaid { .. } => 5,
    }
}

impl RealCoreBackend {
    #[inline(never)]
    async fn exec_real_slice_1(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        match cmd {
            CoreCommand::DetectPlatform => {
                Self::emit(
                    &events,
                    CoreEvent::PlatformDetected(Box::new(self.profile.clone())),
                )
                .await;
                Ok(())
            }
            CoreCommand::ProbeSystemPermissions => self.cmd_probe_system_permissions(events).await,

            CoreCommand::ScanCleaners {
                profile,
                filter,
                idle_days_override,
                include_recent_projects,
                sweep_days,
            } => {
                self.cmd_scan_cleaners(
                    profile,
                    filter,
                    idle_days_override,
                    include_recent_projects,
                    sweep_days,
                    events,
                    cancel,
                )
                .await
            }

            CoreCommand::CleanItems {
                items,
                mode,
                allow_active,
            } => {
                self.cmd_clean_items(items, mode, allow_active, events, cancel)
                    .await
            }

            CoreCommand::CleanItemsElevated {
                items,
                mode,
                allow_active,
                credential,
                allow_permanent_for_elevated,
            } => {
                self.cmd_clean_items_elevated(
                    items,
                    mode,
                    allow_active,
                    allow_permanent_for_elevated,
                    credential,
                    events,
                    cancel,
                )
                .await
            }

            CoreCommand::RecordElevatedAudit {
                item,
                outcome,
                error,
            } => self.cmd_record_elevated_audit(*item, outcome, error).await,

            CoreCommand::SampleResources => self.cmd_sample_resources(events).await,
            CoreCommand::SampleResourcesLite => self.cmd_sample_resources_lite(events).await,
            CoreCommand::ScanAgents => self.cmd_scan_agents(events).await,
            CoreCommand::ReapAgents { action, dry_run } => {
                self.cmd_reap_agents(action, dry_run, events).await
            }

            CoreCommand::ScanDisk { root, max_depth } => {
                self.cmd_scan_disk(root, max_depth, events, cancel).await
            }
            CoreCommand::ListHiddenSpaceInsights => {
                self.cmd_list_hidden_space_insights(events).await
            }
            CoreCommand::RunHiddenSpaceInsightCleanup { insight_id, action } => {
                self.cmd_run_hidden_space_insight_cleanup(insight_id, action, events, cancel)
                    .await
            }
            CoreCommand::FindLargeOld { root, filter } => {
                self.cmd_find_large_old(root, filter, events, cancel).await
            }
            CoreCommand::FindDuplicates {
                root,
                min_size_bytes,
                include_empty_broken,
            } => {
                self.cmd_find_duplicates(root, min_size_bytes, include_empty_broken, events, cancel)
                    .await
            }
            CoreCommand::FindMediaDuplicates {
                root,
                max_hamming_distance,
                include_video,
            } => {
                self.cmd_find_media_duplicates(
                    root,
                    max_hamming_distance,
                    include_video,
                    events,
                    cancel,
                )
                .await
            }
            CoreCommand::ScanBrokenFiles {
                root,
                check_bad_extensions,
            } => {
                self.cmd_scan_broken_files(root, check_bad_extensions, events, cancel)
                    .await
            }
            CoreCommand::ScanHygiene { root } => self.cmd_scan_hygiene(root, events, cancel).await,

            CoreCommand::ListSentinelEvents { limit } => {
                self.cmd_list_sentinel_events(limit, events).await
            }
            CoreCommand::SentinelStatus => self.cmd_sentinel_status(events).await,
            CoreCommand::InstallSentinelService => self.cmd_install_sentinel_service(events).await,
            CoreCommand::UninstallSentinelService => {
                self.cmd_uninstall_sentinel_service(events).await
            }
            CoreCommand::TakeJunkSnapshot => self.cmd_take_junk_snapshot(events).await,
            CoreCommand::GenerateJunkReport { since_hours } => {
                self.cmd_generate_junk_report(since_hours, events).await
            }
            CoreCommand::InstallRadarTimer { interval_minutes } => {
                self.cmd_install_radar_timer(interval_minutes, events).await
            }
            CoreCommand::UninstallRadarTimer => self.cmd_uninstall_radar_timer(events).await,
            CoreCommand::ListAuditLogs { limit } => self.cmd_list_audit_logs(limit, events).await,
            CoreCommand::ListDiagnosticLogs { limit } => {
                self.cmd_list_diagnostic_logs(limit, events).await
            }
            CoreCommand::ClearDiagnosticLogs { cleared_after } => {
                self.cmd_clear_diagnostic_logs(cleared_after).await
            }

            CoreCommand::ListStartup => self.cmd_list_startup(events).await,
            CoreCommand::SetStartupEnabled { entry, enabled } => {
                self.cmd_set_startup_enabled(entry, enabled, events).await
            }
            CoreCommand::GetAutoStartStatus => self.cmd_get_autostart_status(events).await,
            CoreCommand::SetAutoStart { enabled, mode } => {
                self.cmd_set_autostart(enabled, mode, events).await
            }
            CoreCommand::ListInstalledApps => self.cmd_list_installed_apps(events).await,
            CoreCommand::FindAppRemnants { app_filter } => {
                self.cmd_find_app_remnants(app_filter, events).await
            }
            CoreCommand::ScanAppLeftovers { app_identifier } => {
                self.cmd_scan_app_leftovers(app_identifier, events, cancel)
                    .await
            }
            CoreCommand::UninstallApp {
                app_identifier,
                remnants_only,
                mode,
                keep_data,
                selected_remnant_paths,
                credential,
                allow_permanent_for_elevated,
            } => {
                self.cmd_uninstall_app(
                    app_identifier,
                    remnants_only,
                    mode,
                    keep_data,
                    selected_remnant_paths,
                    credential,
                    allow_permanent_for_elevated,
                    events,
                    cancel,
                )
                .await
            }
            CoreCommand::ScanOrphanedAppData => {
                self.cmd_scan_orphaned_app_data(events, cancel).await
            }
            CoreCommand::ScanOutdatedPackages => {
                self.cmd_scan_outdated_packages(events, cancel).await
            }
            CoreCommand::SampleHardwareHealth => {
                self.cmd_sample_hardware_health(events, cancel).await
            }
            CoreCommand::SampleProcessNetwork { top } => {
                self.cmd_sample_process_network(top, events, cancel).await
            }
            CoreCommand::ScanOptimizations => self.cmd_scan_optimizations(events).await,
            CoreCommand::ApplyOptimization {
                recommendation,
                dry_run,
                credential,
            } => {
                self.cmd_apply_optimization(*recommendation, dry_run, credential, events, cancel)
                    .await
            }

            CoreCommand::RunSmartCareScan => self.cmd_run_smart_care_scan(events, cancel).await,
            CoreCommand::ApplySmartCareSafe { items, dry_run } => {
                self.cmd_apply_smart_care_safe(items, dry_run, events, cancel)
                    .await
            }
            CoreCommand::RunHygieneProfile {
                profile_name,
                dry_run,
                scheduled,
            } => {
                self.cmd_run_hygiene_profile(profile_name, dry_run, scheduled, events, cancel)
                    .await
            }
            CoreCommand::RadarTimerStatus => self.cmd_radar_timer_status(events).await,
            CoreCommand::AcknowledgeSentinelEvent { id } => {
                self.cmd_acknowledge_sentinel_event(id, events).await
            }
            CoreCommand::HygieneTimerStatus { profile_name } => {
                self.cmd_hygiene_timer_status(profile_name, events).await
            }
            CoreCommand::InstallHygieneTimer {
                profile_name,
                interval_hours,
            } => {
                self.cmd_install_hygiene_timer(profile_name, interval_hours, events)
                    .await
            }
            CoreCommand::UninstallHygieneTimer { profile_name } => {
                self.cmd_uninstall_hygiene_timer(profile_name, events).await
            }
            CoreCommand::SetHygieneSchedule {
                profile_name,
                enabled,
                interval_hours,
                stale_days,
                run_hour,
                run_weekday,
            } => {
                self.cmd_set_hygiene_schedule(
                    profile_name,
                    enabled,
                    interval_hours,
                    stale_days,
                    run_hour,
                    run_weekday,
                    events,
                )
                .await
            }
            CoreCommand::SetHygieneProfileCategories {
                profile_name,
                categories,
            } => {
                self.cmd_set_hygiene_profile_categories(profile_name, categories, events)
                    .await
            }
            CoreCommand::ScanExternalVolume { root } => {
                self.cmd_scan_external_volume(root, events, cancel).await
            }
            CoreCommand::CheckUpdate {
                repo,
                target_package,
                force,
                current_version,
            } => {
                self.cmd_check_update(repo, target_package, force, current_version, events, cancel)
                    .await
            }
            CoreCommand::ApplyUpdate {
                repo,
                target_package,
                force,
            } => {
                self.cmd_apply_update(repo, target_package, force, events, cancel)
                    .await
            }
            CoreCommand::GetTouchIdStatus => self.cmd_get_touchid_status(events).await,
            CoreCommand::SetTouchId {
                enabled,
                dry_run,
                credential,
            } => {
                self.cmd_set_touchid(enabled, dry_run, credential, events, cancel)
                    .await
            }
            CoreCommand::ScanUniversalApps { root } => {
                self.cmd_scan_universal_apps(root, events).await
            }
            CoreCommand::SlimUniversalApps {
                paths: bundle_paths,
                dry_run,
                credential,
            } => {
                self.cmd_slim_universal_apps(bundle_paths, dry_run, credential, events, cancel)
                    .await
            }
            _ => unreachable!("real slice 1 received unexpected command"),
        }
    }

    #[inline(never)]
    async fn exec_real_slice_2(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        match cmd {
            CoreCommand::SaveConfig(new_cfg) => {
                let _save_guard = self.config_save_lock.lock().await;
                let paths = self.paths.clone();
                let cfg_to_save = new_cfg.clone();
                tokio::task::spawn_blocking(move || cfg_to_save.save(&paths))
                    .await
                    .map_err(|e| BroomieError::Other(format!("save config join error: {e}")))??;
                self.write_config((*new_cfg).clone());
                Self::emit(&events, CoreEvent::ConfigUpdated(new_cfg)).await;
                Ok(())
            }

            CoreCommand::ScanCloudStorage => self.cmd_scan_cloud_storage(events, cancel).await,
            CoreCommand::DeduplicateGroupZeroLoss {
                keep,
                targets,
                action,
                dry_run,
            } => {
                self.cmd_deduplicate_group_zero_loss(keep, targets, action, dry_run, events, cancel)
                    .await
            }
            CoreCommand::SaveDiskSnapshot {
                root,
                label,
                max_depth,
            } => {
                self.cmd_save_disk_snapshot(root, label, max_depth, events, cancel)
                    .await
            }
            CoreCommand::ListDiskSnapshots { root, limit } => {
                self.cmd_list_disk_snapshots(root, limit, events).await
            }
            CoreCommand::DiffDiskSnapshots {
                before_id,
                after_id,
                root,
                max_entries,
            } => {
                self.cmd_diff_disk_snapshots(before_id, after_id, root, max_entries, events, cancel)
                    .await
            }
            CoreCommand::DeleteDiskSnapshot { id } => {
                self.cmd_delete_disk_snapshot(id, events).await
            }
            CoreCommand::ExportDiskSnapshotNcdu {
                snapshot_id,
                root,
                out_path,
            } => {
                self.cmd_export_disk_snapshot_ncdu(snapshot_id, root, out_path, events, cancel)
                    .await
            }
            CoreCommand::ScanAppFactoryReset { app } => {
                self.cmd_scan_app_factory_reset(*app, events, cancel).await
            }
            CoreCommand::ScanForcedUninstall { target } => {
                self.cmd_scan_forced_uninstall(target, events, cancel).await
            }
            CoreCommand::BuildSentinelLeftoverItems { event_id } => {
                self.cmd_build_sentinel_leftover_items(event_id, events)
                    .await
            }
            CoreCommand::InspectBrowserDomainStorage => {
                self.cmd_inspect_browser_domain_storage(events, cancel)
                    .await
            }
            CoreCommand::ListBrowserExtensions => {
                self.cmd_list_browser_extensions(events, cancel).await
            }
            CoreCommand::SamplePredictiveSmart => {
                self.cmd_sample_predictive_smart(events, cancel).await
            }
            CoreCommand::GenerateCleanupPlan {
                profile,
                deletion_mode,
                filter,
            } => {
                self.cmd_generate_cleanup_plan(profile, deletion_mode, filter, events, cancel)
                    .await
            }
            CoreCommand::ScanAiModels => self.cmd_scan_ai_models(events, cancel).await,
            CoreCommand::ScanAgentStorage => self.cmd_scan_agent_storage(events, cancel).await,
            CoreCommand::ScanGitHygiene { roots } => {
                self.cmd_scan_git_hygiene(roots, events, cancel).await
            }
            CoreCommand::OptimizeGitRepos { targets, dry_run } => {
                self.cmd_optimize_git_repos(targets, dry_run, events, cancel)
                    .await
            }
            CoreCommand::ScanDevInfra => self.cmd_scan_dev_infra(events, cancel).await,
            CoreCommand::AuditPersistence { hide_verified_os } => {
                self.cmd_audit_persistence(hide_verified_os, events, cancel)
                    .await
            }
            CoreCommand::LookupVirusTotalHash { sha256 } => {
                self.cmd_lookup_virustotal_hash(sha256, events, cancel)
                    .await
            }
            CoreCommand::InspectFileMetadata { path } => {
                self.cmd_inspect_file_metadata(path, events, cancel).await
            }
            CoreCommand::ScrubFileMetadata { paths, dry_run } => {
                self.cmd_scrub_file_metadata(paths, dry_run, events, cancel)
                    .await
            }
            CoreCommand::ScanOsTraces => self.cmd_scan_os_traces(events, cancel).await,
            CoreCommand::AuditSecretHygiene { max_files } => {
                self.cmd_audit_secret_hygiene(max_files, events, cancel)
                    .await
            }
            CoreCommand::FixSshKeyPermissions { path, dry_run } => {
                self.cmd_fix_ssh_key_permissions(path, dry_run, events, cancel)
                    .await
            }
            CoreCommand::AuditPrivacyPermissions => {
                self.cmd_audit_privacy_permissions(events, cancel).await
            }
            CoreCommand::ProbeVolumeSanitization { path } => {
                self.cmd_probe_volume_sanitization(path, events, cancel)
                    .await
            }
            CoreCommand::InspectVolumeSpaceBreakdown {
                root,
                scanned_bytes,
                cloud_apparent_bytes,
            } => {
                self.cmd_inspect_volume_space_breakdown(
                    root,
                    scanned_bytes,
                    cloud_apparent_bytes,
                    events,
                    cancel,
                )
                .await
            }
            CoreCommand::InspectCollectorBasketRisks { items } => {
                self.cmd_inspect_collector_basket_risks(items, events, cancel)
                    .await
            }
            CoreCommand::CleanCollectorBasket {
                items,
                mode,
                allow_nested_project_markers,
            } => {
                self.cmd_clean_collector_basket(
                    items,
                    mode,
                    allow_nested_project_markers,
                    events,
                    cancel,
                )
                .await
            }
            CoreCommand::PlanUniversalUpgrade { policy_override } => {
                self.cmd_plan_universal_upgrade(policy_override, events, cancel)
                    .await
            }
            CoreCommand::ApplyUniversalUpgrade { plan, dry_run } => {
                self.cmd_apply_universal_upgrade(*plan, dry_run, events, cancel)
                    .await
            }
            CoreCommand::FetchPackageReleaseNotes { manager, name, url } => {
                self.cmd_fetch_package_release_notes(manager, name, url, events, cancel)
                    .await
            }
            CoreCommand::ExportMachineBundle { out_path } => {
                self.cmd_export_machine_bundle(out_path, events, cancel)
                    .await
            }
            CoreCommand::DiffMachineBundles { baseline_path } => {
                self.cmd_diff_machine_bundles(baseline_path, events, cancel)
                    .await
            }
            CoreCommand::SampleProcessBandwidth {
                enable_packet_probe,
            } => {
                self.cmd_sample_process_bandwidth(enable_packet_probe, events, cancel)
                    .await
            }
            CoreCommand::SampleDeepSensors => self.cmd_sample_deep_sensors(events, cancel).await,
            CoreCommand::ProfileBootTime => self.cmd_profile_boot_time(events, cancel).await,
            CoreCommand::CaptureInstallBaseline { label, roots } => {
                self.cmd_capture_install_baseline(label, roots, events, cancel)
                    .await
            }
            CoreCommand::DiffAndSaveInstallTrace { app_name, before } => {
                self.cmd_diff_and_save_install_trace(app_name, *before, events, cancel)
                    .await
            }
            CoreCommand::ListInstallTraces { limit } => {
                self.cmd_list_install_traces(limit, events).await
            }
            CoreCommand::DeleteInstallTrace { id } => {
                self.cmd_delete_install_trace(id, events).await
            }
            CoreCommand::ProtectFileInVault { path, watched_root } => {
                self.cmd_protect_file_in_vault(path, watched_root, events)
                    .await
            }
            CoreCommand::ListVaultEntries { limit } => {
                self.cmd_list_vault_entries(limit, events).await
            }
            CoreCommand::RestoreVaultEntry {
                entry_id,
                dest_override,
                conflict_policy,
                dry_run,
            } => {
                self.cmd_restore_vault_entry(
                    entry_id,
                    dest_override,
                    conflict_policy,
                    dry_run,
                    events,
                )
                .await
            }
            CoreCommand::PruneVaultExpired => self.cmd_prune_vault_expired(events).await,
            CoreCommand::PreviewVaultThinning { incoming_bytes } => {
                self.cmd_preview_vault_thinning(incoming_bytes, events)
                    .await
            }
            CoreCommand::RepairMp4WithReference {
                broken_path,
                reference_path,
                output_path,
                dry_run,
            } => {
                self.cmd_repair_mp4_with_reference(
                    broken_path,
                    reference_path,
                    output_path,
                    dry_run,
                    events,
                )
                .await
            }
            _ => unreachable!("real slice 2 received unexpected command"),
        }
    }

    #[inline(never)]
    async fn exec_real_slice_3(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        match cmd {
            CoreCommand::GetSpaceReclaimedAnalytics { days } => {
                self.cmd_get_space_reclaimed_analytics(days, events).await
            }
            CoreCommand::EvaluateSmartCareContext { policy_override } => {
                self.cmd_evaluate_smart_care_context(policy_override, events, cancel)
                    .await
            }
            CoreCommand::ImportCleanerMlXml { source_label, xml } => {
                self.cmd_import_cleaner_ml_xml(source_label, xml, events)
                    .await
            }
            CoreCommand::InstallCommunityRulePack {
                filename,
                raw_toml,
                dry_run,
            } => {
                self.cmd_install_community_rule_pack(filename, raw_toml, dry_run, events)
                    .await
            }
            CoreCommand::InspectPackageDiskOwnership { root, max_files } => {
                self.cmd_inspect_package_disk_ownership(root, max_files, events, cancel)
                    .await
            }
            CoreCommand::InspectActiveCleanBlockers { items } => {
                self.cmd_inspect_active_clean_blockers(items, events, cancel)
                    .await
            }
            CoreCommand::QuitBlockingProcesses { targets, force } => {
                self.cmd_quit_blocking_processes(targets, force, events, cancel)
                    .await
            }
            CoreCommand::RunCustomDiskHook {
                hook_id,
                command_template,
                target_path,
            } => {
                self.cmd_run_custom_disk_hook(
                    hook_id,
                    command_template,
                    target_path,
                    events,
                    cancel,
                )
                .await
            }
            CoreCommand::LoadMediaThumbnail { path, max_dim } => {
                self.cmd_load_media_thumbnail(path, max_dim, events, cancel)
                    .await
            }
            CoreCommand::CompactWslVhdx {
                prune_docker,
                distros,
            } => {
                self.cmd_compact_wsl_vhdx(prune_docker, distros, events, cancel)
                    .await
            }
            CoreCommand::ExportDiskSnapshotNcdu2 { root, out_path } => {
                self.cmd_export_disk_snapshot_ncdu2(root, out_path, events, cancel)
                    .await
            }
            CoreCommand::InspectBtrfsCompsize { path } => {
                self.cmd_inspect_btrfs_compsize(path, events, cancel).await
            }
            // v0.12.0 commands
            CoreCommand::ScanAgentUsage { persist_offsets } => {
                self.cmd_scan_agent_usage(persist_offsets, events).await
            }
            CoreCommand::AuditMcpSecurity {
                probe_live_schemas,
                project_roots,
            } => {
                self.cmd_audit_mcp_security(probe_live_schemas, project_roots, events, cancel)
                    .await
            }
            CoreCommand::AuditSecretHygieneAdvanced {
                max_files,
                cel_filter,
                verify_live,
            } => {
                self.cmd_audit_secret_hygiene_advanced(
                    max_files,
                    cel_filter,
                    verify_live,
                    events,
                    cancel,
                )
                .await
            }
            CoreCommand::PinMcpBaseline { server_id, approve } => {
                self.cmd_pin_mcp_baseline(server_id, approve, events).await
            }
            CoreCommand::MigrateMcpSecretToKeychain {
                config_path,
                server_name,
                env_var,
                dry_run,
            } => {
                self.cmd_migrate_mcp_secret_to_keychain(
                    config_path,
                    server_name,
                    env_var,
                    dry_run,
                    events,
                )
                .await
            }
            CoreCommand::DetectMcpClientTargets => self.cmd_detect_mcp_client_targets(events).await,
            CoreCommand::InstallMcpClientConfigs { request } => {
                self.cmd_install_mcp_client_configs(request, events).await
            }
            CoreCommand::SampleMcpFirewall => self.cmd_sample_mcp_firewall(events).await,
            CoreCommand::ListAgentFlightSessions { limit } => {
                self.cmd_list_agent_flight_sessions(limit, events).await
            }
            CoreCommand::CaptureAgentFlightCheckpoint { pid } => {
                self.cmd_capture_agent_flight_checkpoint(pid, events).await
            }
            CoreCommand::RewindAgentFlightSession {
                session_id,
                terminate_agent,
                dry_run,
            } => {
                self.cmd_rewind_agent_flight_session(
                    session_id,
                    terminate_agent,
                    dry_run,
                    events,
                    cancel,
                )
                .await
            }
            CoreCommand::DeduplicateWorktreeReflinks { repo_root, dry_run } => {
                self.cmd_deduplicate_worktree_reflinks(repo_root, dry_run, events, cancel)
                    .await
            }
            CoreCommand::ProposeSignedCleanupPlan {
                profile,
                deletion_mode,
                summary,
                persist,
            } => {
                self.cmd_propose_signed_cleanup_plan(
                    profile,
                    deletion_mode,
                    summary,
                    persist,
                    events,
                    cancel,
                )
                .await
            }
            CoreCommand::VerifySignedCleanupProposal {
                uri_or_hash,
                raw_json,
            } => {
                self.cmd_verify_signed_cleanup_proposal(uri_or_hash, raw_json, events, cancel)
                    .await
            }
            CoreCommand::ApplySignedCleanupProposal {
                proposal_hash,
                dry_run,
            } => {
                self.cmd_apply_signed_cleanup_proposal(proposal_hash, dry_run, events, cancel)
                    .await
            }
            CoreCommand::BuildCausalForensicsGraph { since_hours } => {
                self.cmd_build_causal_forensics_graph(since_hours, events)
                    .await
            }
            CoreCommand::GetHelperStatus => self.cmd_get_helper_status(events).await,
            CoreCommand::InstallHelperService { dry_run } => {
                self.cmd_install_helper_service(dry_run, events, cancel)
                    .await
            }
            CoreCommand::UninstallHelperService { dry_run } => {
                self.cmd_uninstall_helper_service(dry_run, events, cancel)
                    .await
            }
            CoreCommand::InspectFileLocks { target_paths } => {
                self.cmd_inspect_file_locks(target_paths, events, cancel)
                    .await
            }
            CoreCommand::SampleAggregatedApps {
                include_background_services,
            } => {
                self.cmd_sample_aggregated_apps(include_background_services, events, cancel)
                    .await
            }
            CoreCommand::ListTriggerRules => self.cmd_list_trigger_rules(events).await,
            CoreCommand::UpsertTriggerRule { rule } => {
                self.cmd_upsert_trigger_rule(rule, events).await
            }
            CoreCommand::DeleteTriggerRule { id } => self.cmd_delete_trigger_rule(id, events).await,
            CoreCommand::EvaluateTriggersNow => self.cmd_evaluate_triggers_now(events).await,
            _ => unreachable!("real slice 3 received unexpected command"),
        }
    }

    #[inline(never)]
    async fn exec_real_slice_4(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        match cmd {
            CoreCommand::SleepApp {
                app_id,
                display_name,
                pids,
                unit_names,
                dry_run,
            } => {
                self.cmd_sleep_app(app_id, display_name, pids, unit_names, dry_run, events)
                    .await
            }
            CoreCommand::WakeApp { app_id, dry_run } => {
                self.cmd_wake_app(app_id, dry_run, events).await
            }
            CoreCommand::RestoreAllAppSleep { dry_run } => {
                self.cmd_restore_all_app_sleep(dry_run, events).await
            }
            CoreCommand::ListAppSleepStates => self.cmd_list_app_sleep_states(events).await,
            CoreCommand::RunProBalancePass { dry_run } => {
                self.cmd_run_probalance_pass(dry_run, events).await
            }
            CoreCommand::SampleNetworkTimeline {
                since_hours,
                bucket_secs,
                process_filter,
                country_filter,
            } => {
                self.cmd_sample_network_timeline(
                    since_hours,
                    bucket_secs,
                    process_filter,
                    country_filter,
                    events,
                )
                .await
            }
            CoreCommand::SampleNetworkAnomalies => self.cmd_sample_network_anomalies(events).await,
            CoreCommand::SampleNetworkContext => {
                self.cmd_sample_network_context(events, cancel).await
            }
            CoreCommand::SamplePublicIp { force } => {
                self.cmd_sample_public_ip(force, events, cancel).await
            }
            CoreCommand::GetNetworkUsage => self.cmd_get_network_usage(events).await,
            CoreCommand::ResetNetworkUsage => self.cmd_reset_network_usage(events).await,
            CoreCommand::ExportNetworkUsageReport { path, format } => {
                self.cmd_export_network_usage_report(path, format, events, cancel)
                    .await
            }
            CoreCommand::ExportNetworkPcap {
                out_path,
                max_packets,
            } => {
                self.cmd_export_network_pcap(out_path, max_packets, events)
                    .await
            }
            CoreCommand::InspectNetworkPcap { path, limit } => {
                self.cmd_inspect_network_pcap(path, limit, events).await
            }
            CoreCommand::ImportWinapp2Ini {
                source_label,
                ini_content,
                expected_sha256,
                dry_run,
                trim_installed,
            } => {
                self.cmd_import_winapp2_ini(
                    source_label,
                    ini_content,
                    expected_sha256,
                    dry_run,
                    trim_installed,
                    events,
                )
                .await
            }
            CoreCommand::ExplainEntity {
                kind,
                identifier,
                detail,
                use_ai_fallback,
            } => {
                self.cmd_explain_entity(kind, identifier, detail, use_ai_fallback, events, cancel)
                    .await
            }
            CoreCommand::PickWindowTarget => self.cmd_pick_window_target(events).await,
            CoreCommand::RunBatchSilentUninstall { items, dry_run } => {
                self.cmd_run_batch_silent_uninstall(items, dry_run, events, cancel)
                    .await
            }
            CoreCommand::ScanFilenameSanitize { root } => {
                self.cmd_scan_filename_sanitize(root, events, cancel).await
            }
            CoreCommand::ApplyFilenameSanitize { report, dry_run } => {
                self.cmd_apply_filename_sanitize(report, dry_run, events)
                    .await
            }
            CoreCommand::ScanCorruptedVideosAndElf {
                root,
                min_elf_bytes,
            } => {
                self.cmd_scan_corrupted_videos_and_elf(root, min_elf_bytes, events, cancel)
                    .await
            }
            CoreCommand::WipeFreeSpace { options } => {
                self.cmd_wipe_free_space(options, events, cancel).await
            }
            CoreCommand::ScanPupThreats { custom_roots } => {
                self.cmd_scan_pup_threats(custom_roots, events, cancel)
                    .await
            }
            CoreCommand::QuarantineFile {
                path,
                reason,
                rule_id,
                severity,
            } => {
                self.cmd_quarantine_file(path, reason, rule_id, severity, events)
                    .await
            }
            CoreCommand::ListQuarantineEntries {
                status_filter,
                limit,
            } => {
                self.cmd_list_quarantine_entries(status_filter, limit, events)
                    .await
            }
            CoreCommand::RestoreQuarantinedFile {
                entry_id,
                dest_override,
                conflict_policy,
                dry_run,
            } => {
                self.cmd_restore_quarantined_file(
                    entry_id,
                    dest_override,
                    conflict_policy,
                    dry_run,
                    events,
                )
                .await
            }
            CoreCommand::PurgeQuarantinedFile { entry_id } => {
                self.cmd_purge_quarantined_file(entry_id, events).await
            }
            CoreCommand::VerifyMachineBundle { baseline_path } => {
                self.cmd_verify_machine_bundle(baseline_path, events, cancel)
                    .await
            }
            CoreCommand::InstallDatasetPack {
                kind,
                local_path,
                url,
                expected_sha256,
            } => {
                self.cmd_install_dataset_pack(kind, local_path, url, expected_sha256, events)
                    .await
            }
            CoreCommand::ListDatasetStatuses => self.cmd_list_dataset_statuses(events).await,

            // v0.14.0 commands
            CoreCommand::UnlockEncryptedVolume {
                source_path,
                partition_offset,
                partition_length,
                credential,
            } => {
                self.cmd_unlock_encrypted_volume(
                    source_path,
                    partition_offset,
                    partition_length,
                    credential,
                    events,
                )
                .await
            }
            _ => unreachable!("real slice 4 received unexpected command"),
        }
    }

    #[inline(never)]
    async fn exec_real_slice_5(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        match cmd {
            CoreCommand::CloseUnlockedVolume { session_id } => {
                self.cmd_close_unlocked_volume(session_id, events).await
            }
            CoreCommand::ProbeSmartStoryAndBenchmark {
                device_id,
                run_benchmark,
                benchmark_dir,
            } => {
                self.cmd_probe_smart_story_and_benchmark(
                    device_id,
                    run_benchmark,
                    benchmark_dir,
                    events,
                    cancel,
                )
                .await
            }
            CoreCommand::ExportRmaDiagnosticBundle {
                out_path,
                device_id,
            } => {
                self.cmd_export_rma_diagnostic_bundle(out_path, device_id, events)
                    .await
            }
            CoreCommand::PlanEmergencyEvacuation {
                device_id,
                source_mount,
                dest_dir,
            } => {
                self.cmd_plan_emergency_evacuation(
                    device_id,
                    source_mount,
                    dest_dir,
                    events,
                    cancel,
                )
                .await
            }
            CoreCommand::ExecuteEmergencyEvacuation {
                plan,
                dest_dir,
                allow_unknown_destination,
                include_disk_image_fallback,
                dry_run,
            } => {
                self.cmd_execute_emergency_evacuation(
                    plan,
                    dest_dir,
                    allow_unknown_destination,
                    include_disk_image_fallback,
                    dry_run,
                    events,
                    cancel,
                )
                .await
            }
            CoreCommand::ScanRemoteDiskSsh { target_uri } => {
                self.cmd_scan_remote_disk_ssh(target_uri, events, cancel)
                    .await
            }
            CoreCommand::ScanRcloneDisk { target_uri } => {
                self.cmd_scan_rclone_disk(target_uri, events, cancel).await
            }
            CoreCommand::PlanRemoteUpgrade {
                hosts,
                pre_hook,
                post_hook,
            } => {
                self.cmd_plan_remote_upgrade(hosts, pre_hook, post_hook, events, cancel)
                    .await
            }
            CoreCommand::ApplyRemoteUpgrade {
                hosts,
                pre_hook,
                post_hook,
                confirmed,
                dry_run,
            } => {
                self.cmd_apply_remote_upgrade(
                    hosts, pre_hook, post_hook, confirmed, dry_run, events, cancel,
                )
                .await
            }
            CoreCommand::RunEcmpTraceroute { config } => {
                self.cmd_run_ecmp_traceroute(config, events).await
            }
            CoreCommand::RenderPrometheusMetrics => {
                self.cmd_render_prometheus_metrics(events).await
            }
            CoreCommand::RollbackPreMutationSnapshot { snapshot_ref } => {
                self.cmd_rollback_pre_mutation_snapshot(snapshot_ref, events)
                    .await
            }
            CoreCommand::TestLlmProfile { profile_id } => {
                self.cmd_test_llm_profile(profile_id, events, cancel).await
            }
            CoreCommand::ListLlmModels { profile_id } => {
                self.cmd_list_llm_models(profile_id, events, cancel).await
            }
            CoreCommand::VerifyAuditChain => self.cmd_verify_audit_chain(events).await,
            CoreCommand::AuditBackups => self.cmd_audit_backups(events).await,
            CoreCommand::RunBackupDrill(req) => self.cmd_run_backup_drill(req, events).await,
            CoreCommand::ListBackupDrillRuns { tool_kind, limit } => {
                self.cmd_list_backup_drill_runs(tool_kind, limit, events)
                    .await
            }
            CoreCommand::AuditBackupCoverage => self.cmd_audit_backup_coverage(events).await,
            CoreCommand::QuerySmartHistory { device_id, limit } => {
                self.cmd_query_smart_history(device_id, limit, events).await
            }
            CoreCommand::RunSmartSurfaceScan {
                source_path,
                options,
            } => {
                self.cmd_run_smart_surface_scan(source_path, options, events, cancel)
                    .await
            }
            CoreCommand::AssessAiModelsVramFit => {
                self.cmd_assess_ai_models_vram_fit(events, cancel).await
            }
            CoreCommand::AssessAiModelsVramFitWithOptions {
                options,
                model_path,
            } => {
                self.cmd_assess_ai_models_vram_fit_with_options(options, model_path, events, cancel)
                    .await
            }
            CoreCommand::InspectLiveLocalLlms => {
                self.cmd_inspect_live_local_llms(events, cancel).await
            }
            CoreCommand::UnloadLocalLlmModel {
                runtime,
                model_name,
                dry_run,
            } => {
                self.cmd_unload_local_llm_model(runtime, model_name, dry_run, events, cancel)
                    .await
            }
            CoreCommand::DedupeAiModelWeights { clusters, dry_run } => {
                self.cmd_dedupe_ai_model_weights(clusters, dry_run, events, cancel)
                    .await
            }
            CoreCommand::EvaluateAgentQuotas => self.cmd_evaluate_agent_quotas(events).await,
            CoreCommand::ListAgentIngestSessions { limit } => {
                self.cmd_list_agent_ingest_sessions(limit, events).await
            }
            CoreCommand::ForecastDiskExhaustion {
                mount,
                lookback_days,
            } => {
                self.cmd_forecast_disk_exhaustion(mount, lookback_days, events, cancel)
                    .await
            }
            CoreCommand::InspectStoragePools => self.cmd_inspect_storage_pools(events).await,
            CoreCommand::InspectNixGcRoots => self.cmd_inspect_nix_gc_roots(events, cancel).await,
            CoreCommand::RunFleetStatus {
                inventory_path,
                tag,
            } => {
                self.cmd_run_fleet_status(inventory_path, tag, events, cancel)
                    .await
            }
            CoreCommand::RunFleetProposals {
                inventory_path,
                tag,
            } => {
                self.cmd_run_fleet_proposals(inventory_path, tag, events, cancel)
                    .await
            }
            CoreCommand::ImportFleetTargets {
                source,
                inventory_path,
            } => {
                self.cmd_import_fleet_targets(source, inventory_path, events)
                    .await
            }
            CoreCommand::SyncCommunityRulePack {
                source,
                pinned_pubkey_hex,
                dry_run,
            } => {
                self.cmd_sync_community_rule_pack(
                    source,
                    pinned_pubkey_hex,
                    dry_run,
                    events,
                    cancel,
                )
                .await
            }
            CoreCommand::ValidatePolicyCode { path, repo_root } => {
                self.cmd_validate_policy_code(path, repo_root, events).await
            }
            CoreCommand::DiffPolicyCode { path, repo_root } => {
                self.cmd_diff_policy_code(path, repo_root, events).await
            }
            CoreCommand::RunCiClean(req) => self.cmd_run_ci_clean(req, events, cancel).await,
            CoreCommand::InspectPolicyEnvelopes => self.cmd_inspect_policy_envelopes(events).await,
            CoreCommand::SignPolicyEnvelope(draft) => {
                self.cmd_sign_policy_envelope(draft, events).await
            }
            CoreCommand::EvaluatePolicyEnvelopeDryRun { envelope_id } => {
                self.cmd_evaluate_policy_envelope_dry_run(envelope_id, events, cancel)
                    .await
            }
            CoreCommand::RevokePolicyEnvelope { envelope_id } => {
                self.cmd_revoke_policy_envelope(envelope_id, events).await
            }
            CoreCommand::InspectProcessDetail { pid } => {
                self.cmd_inspect_process_detail(pid, events, cancel).await
            }
            CoreCommand::QuitProcess { pid, force } => {
                self.cmd_quit_process(pid, force, events, cancel).await
            }
            CoreCommand::ExportMonitorSnapshot { path, format } => {
                self.cmd_export_monitor_snapshot(path, format, events, cancel)
                    .await
            }
            CoreCommand::PushOtlpMetricsNow => self.cmd_push_otlp_metrics_now(events, cancel).await,
            CoreCommand::TestAlertSinksNow => self.cmd_test_alert_sinks_now(events, cancel).await,
            CoreCommand::SampleSleepBlockers => {
                self.cmd_sample_sleep_blockers(events, cancel).await
            }
            CoreCommand::SampleSocketInspection => {
                self.cmd_sample_socket_inspection(events, cancel).await
            }
            CoreCommand::SampleBootProfileDeltas => {
                self.cmd_sample_boot_profile_deltas(events, cancel).await
            }
            CoreCommand::ExportBootProfileCsv { path } => {
                self.cmd_export_boot_profile_csv(path, events, cancel).await
            }

            cmd @ (CoreCommand::ScanTrashAndAuditUndo
            | CoreCommand::RestoreTrashItems { .. }
            | CoreCommand::EmptyTrash { .. }
            | CoreCommand::ListSnapshots
            | CoreCommand::BrowseSnapshotDir { .. }
            | CoreCommand::RestoreSnapshotItems { .. }
            | CoreCommand::SearchSnapshotHistory { .. }
            | CoreCommand::DiffUnifiedSnapshots { .. }
            | CoreCommand::ListRecoveryDrives
            | CoreCommand::InspectRecoverySource { .. }
            | CoreCommand::ReadRecoverySourceHex { .. }
            | CoreCommand::CheckRecoveryDestination { .. }
            | CoreCommand::StartRecoveryScan { .. }
            | CoreCommand::CreateDiskImage { .. }
            | CoreCommand::CreateDdrescueImage { .. }
            | CoreCommand::SearchLostPartitions { .. }
            | CoreCommand::ScanLostPartition { .. }
            | CoreCommand::PreviewRecoveryCandidate { .. }
            | CoreCommand::ExportRecoveryCandidates { .. }
            | CoreCommand::ListRecoverySessions { .. }
            | CoreCommand::LoadRecoverySession { .. }
            | CoreCommand::DeleteRecoverySession { .. }
            | CoreCommand::GenerateDdrescueDomainMapfile { .. }
            | CoreCommand::ApplyDdrescueFillMode { .. }
            | CoreCommand::AnalyzeDdrescueBadSectorImpact { .. }
            | CoreCommand::RepairMp4Streaming { .. }
            | CoreCommand::BuildRecoveryMacbTimeline { .. }
            | CoreCommand::SearchUnallocatedKeywords { .. }
            | CoreCommand::DiffSnapperSnapshots { .. }
            | CoreCommand::RollbackSnapperSnapshot { .. }
            | CoreCommand::ReloadExternalCarvingRules { .. }
            | CoreCommand::StitchCameraVideoAcr { .. }
            | CoreCommand::ScanVirtualRaid { .. }) => {
                let is_live_empty_trash = matches!(cmd, CoreCommand::EmptyTrash { dry_run: false });
                let cfg = self.read_config();
                let helper_opt_in_enabled = cfg.helper_opt_in_enabled;
                let res = execute_real_recovery_command(
                    cmd,
                    &self.paths,
                    self.storage.clone(),
                    self.read_only,
                    &self.guard,
                    self.inspector.clone(),
                    helper_opt_in_enabled,
                    cfg.nsrl_bloom_path,
                    cfg.ddrescue_thermal_pause_celsius,
                    Arc::clone(&self.unlocked_volumes),
                    &events,
                    &cancel,
                )
                .await;
                if res.is_ok() && is_live_empty_trash {
                    self.invalidate_disk_scan_metrics();
                }
                res
            }
            _ => unreachable!("real slice 5 received unexpected command"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use broomie_cleaners::dev::docker::{
        DockerDfBreakdown, build_docker_items, build_podman_items,
    };

    use super::monitor_agents::safe_since_timestamp;
    use super::scan_clean::compute_scan_totals;

    #[test]
    fn compute_scan_totals_deduplicates_docker_and_podman_full_and_granular() {
        let docker_bd = DockerDfBreakdown {
            images_bytes: 1_000,
            containers_bytes: 200,
            volumes_bytes: 500,
            build_cache_bytes: 300,
            other_bytes: 50,
        };
        let podman_bd = DockerDfBreakdown {
            images_bytes: 800,
            containers_bytes: 100,
            volumes_bytes: 400,
            build_cache_bytes: 0,
            other_bytes: 0,
        };

        let mut items = build_docker_items(&docker_bd);
        items.extend(build_podman_items(PathBuf::from("/tmp/podman"), &podman_bd));

        let (total, _selected) = compute_scan_totals(&items);
        assert_eq!(total, docker_bd.total_bytes() + podman_bd.total_bytes());
    }

    #[test]
    fn safe_since_timestamp_clamps_extreme_hours_without_panicking() {
        let _ = safe_since_timestamp(i64::MAX);
        let _ = safe_since_timestamp(i64::MIN);
        let _ = safe_since_timestamp(0);
    }

    #[test]
    fn newer_schema_warns_once_and_suppresses_repeated_reopen_spam() {
        use std::sync::Arc;

        use broomie_platform::StandardPaths;
        use broomie_storage::{LATEST_SCHEMA_VERSION, StorageDb};
        use tempfile::TempDir;
        use tracing_subscriber::prelude::*;

        use super::RealCoreBackend;
        use crate::diagnostics::{DiagnosticLevel, DiagnosticLogStore, TracingDiagnosticLayer};

        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let paths = StandardPaths::for_home(home);
        let db_path = paths.broomie_telemetry_db();

        {
            let db = StorageDb::open(&db_path).expect("seed baseline db");
            drop(db);
            let conn = rusqlite::Connection::open(&db_path).expect("raw open");
            conn.pragma_update(None, "user_version", LATEST_SCHEMA_VERSION + 1)
                .expect("bump user_version");
        }

        let store = Arc::new(DiagnosticLogStore::new(32));
        let subscriber =
            tracing_subscriber::registry().with(TracingDiagnosticLayer::with_store(store.clone()));

        tracing::subscriber::with_default(subscriber, || {
            let rw_backend = RealCoreBackend::new_with_paths(paths.clone())
                .expect("rw backend degrades gracefully");
            assert!(rw_backend.storage().is_none());

            // Repeated read/write open checks against the same backend must NOT re-log WARN.
            for _ in 0..5 {
                assert!(
                    super::open_storage_or_read_only(
                        rw_backend.storage.clone(),
                        &db_path,
                        &rw_backend.storage_newer_schema_blocked,
                    )
                    .expect("graceful ro check")
                    .is_none()
                );
                assert!(
                    super::open_storage_rw_graceful(
                        &db_path,
                        Some(&rw_backend.storage_newer_schema_blocked),
                    )
                    .expect("graceful rw check")
                    .is_none()
                );
            }

            let ro_backend = RealCoreBackend::new_read_only_with_paths(paths.clone())
                .expect("ro backend degrades gracefully");
            assert!(ro_backend.storage().is_none());
            for _ in 0..5 {
                assert!(
                    super::open_storage_ro_graceful(
                        &db_path,
                        Some(&ro_backend.storage_newer_schema_blocked),
                    )
                    .expect("graceful ro re-check")
                    .is_none()
                );
            }
        });

        let warnings: Vec<_> = store
            .snapshot()
            .into_iter()
            .filter(|e| e.level == DiagnosticLevel::Warn)
            .collect();
        assert_eq!(
            warnings.len(),
            2,
            "expected exactly 1 RW startup warn + 1 RO startup warn without spam, got: {warnings:?}"
        );
    }

    #[tokio::test]
    async fn coalescing_progress_sender_delivers_latest_update_on_backpressured_channel() {
        use crate::events::CoreEvent;
        use tokio::sync::mpsc;

        let (tx, mut rx) = mpsc::channel(1);
        let coalescer = super::CoalescingProgressSender::spawn(tx);
        let handle = coalescer.handle();

        for i in 1..=500usize {
            handle.update(CoreEvent::CleanProgress {
                completed: i,
                total: 500,
                freed_bytes: (i as u64) * 1024,
            });
        }
        coalescer.finish().await;

        let mut received = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let CoreEvent::CleanProgress { completed, .. } = ev {
                received.push(completed);
            }
        }
        assert!(
            !received.is_empty(),
            "at least the latest coalesced progress must arrive"
        );
        assert_eq!(
            received.last().copied(),
            Some(500),
            "final progress update 500/500 must NEVER be dropped"
        );
    }

    #[test]
    fn real_dispatch_bucket_matches_exec_real_slices_for_every_command() {
        use std::collections::{BTreeMap, BTreeSet};

        fn extract_core_command_variants(block: &str) -> Vec<String> {
            let mut out = Vec::new();
            for line in block.lines() {
                let code = line.split("//").next().unwrap_or("");
                let mut rest = code;
                while let Some(pos) = rest.find("CoreCommand::") {
                    let after = &rest[pos + "CoreCommand::".len()..];
                    let ident: String = after
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    if !ident.is_empty() {
                        out.push(ident);
                    }
                    rest = after;
                }
            }
            out
        }

        fn extract_fn_body<'a>(src: &'a str, signature: &str, closing_delim: &str) -> &'a str {
            let start = src
                .find(signature)
                .unwrap_or_else(|| panic!("missing `{signature}` in engine/mod.rs"));
            let after_sig = &src[start..];
            let end = after_sig
                .find(closing_delim)
                .unwrap_or_else(|| panic!("missing closing delimiter for `{signature}`"));
            &after_sig[..end]
        }

        let src = include_str!("mod.rs");

        // 1. Parse `real_dispatch_bucket`: exhaustive match (compiler-enforced) mapping each
        //    `CoreCommand::<Variant>` to bucket 1..=5.
        let bucket_fn = extract_fn_body(
            src,
            "const fn real_dispatch_bucket(cmd: &CoreCommand) -> u8 {",
            "\n}\n",
        );
        let mut bucket_map: BTreeMap<String, u8> = BTreeMap::new();
        let mut current_arm_variants: Vec<String> = Vec::new();
        for line in bucket_fn.lines() {
            let code = line.split("//").next().unwrap_or("");
            current_arm_variants.extend(extract_core_command_variants(code));
            if let Some((_, rhs)) = code.split_once("=>") {
                let digit = rhs.trim().trim_end_matches(',');
                if let Ok(bucket) = digit.parse::<u8>() {
                    assert!(
                        (1..=5).contains(&bucket),
                        "unexpected bucket {bucket} in real_dispatch_bucket"
                    );
                    for variant in current_arm_variants.drain(..) {
                        let prev = bucket_map.insert(variant.clone(), bucket);
                        assert!(
                            prev.is_none(),
                            "CoreCommand::{variant} appeared twice in real_dispatch_bucket"
                        );
                    }
                }
            }
        }
        assert!(
            current_arm_variants.is_empty(),
            "unassigned variants in real_dispatch_bucket: {current_arm_variants:?}"
        );
        assert!(
            bucket_map.len() >= 240,
            "expected >= 240 CoreCommand variants in real_dispatch_bucket, parsed {}",
            bucket_map.len()
        );
        assert_eq!(
            bucket_map.get("SampleNetworkContext"),
            Some(&4),
            "SampleNetworkContext must route to exec_real_slice_4"
        );

        // 2. Parse each `exec_real_slice_1..=5` and verify exact 1-to-1 alignment with buckets.
        let mut slice_map: BTreeMap<u8, BTreeSet<String>> = BTreeMap::new();
        for slice_idx in 1u8..=5 {
            let sig = format!("async fn exec_real_slice_{slice_idx}(");
            let body = extract_fn_body(src, &sig, "\n    }\n");
            let variants: BTreeSet<String> =
                extract_core_command_variants(body).into_iter().collect();
            assert!(
                !variants.is_empty(),
                "exec_real_slice_{slice_idx} parsed zero CoreCommand variants"
            );
            for variant in &variants {
                let routed = bucket_map.get(variant).copied();
                assert_eq!(
                    routed,
                    Some(slice_idx),
                    "CoreCommand::{variant} is handled in exec_real_slice_{slice_idx} but real_dispatch_bucket routes it to {routed:?}"
                );
            }
            slice_map.insert(slice_idx, variants);
        }

        // 3. Verify every variant in `real_dispatch_bucket` is actually handled in its target slice.
        for (variant, bucket) in &bucket_map {
            let handled = slice_map
                .get(bucket)
                .is_some_and(|set| set.contains(variant));
            assert!(
                handled,
                "CoreCommand::{variant} is routed to bucket {bucket} by real_dispatch_bucket, but exec_real_slice_{bucket} has no match arm for it (would panic via unreachable!)"
            );
        }
    }

    #[tokio::test]
    async fn sample_network_context_real_backend_routes_and_respects_cancel() {
        use broomie_platform::StandardPaths;
        use tokio::sync::mpsc;
        use tokio_util::sync::CancellationToken;

        use super::{CoreBackend, RealCoreBackend};
        use crate::{BroomieError, CoreCommand};

        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let paths = StandardPaths::for_home(home);
        let backend = RealCoreBackend::new_with_paths(paths).expect("real backend");
        let (tx, mut rx) = mpsc::channel(8);
        let cancel = CancellationToken::new();
        cancel.cancel();

        let err = backend
            .execute(CoreCommand::SampleNetworkContext, tx, cancel)
            .await
            .expect_err("cancelled SampleNetworkContext must return Cancelled");
        assert!(
            matches!(err, BroomieError::Cancelled),
            "expected BroomieError::Cancelled, got {err:?}"
        );
        assert!(
            rx.try_recv().is_err(),
            "cancelled SampleNetworkContext must not emit NetworkContextReady"
        );
    }
}
