use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use broomie_monitor::{
    HardwareHealthSnapshot, ResourceSnapshot, default_sentinel_watch_paths, run_sentinel_watcher,
    sample_hardware_health,
};
use chrono::Utc;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, Notify, RwLock, broadcast, mpsc};
use tokio_util::sync::CancellationToken;

use crate::daemon::build_id;
use crate::daemon::protocol::{
    BackgroundJobInfo, BackgroundJobState, ClientFrame, DAEMON_PROTOCOL_VERSION, DaemonStatusInfo,
    FrameWriteError, ServerFrame, read_frame, write_frame, write_frame_typed,
};
use crate::daemon::transport::{
    DaemonEndpoint, DaemonListener, DaemonStream, is_transient_accept_error,
};
use crate::engine::RealCoreBackend;
use crate::error::BroomieError;
use crate::events::{CoreBackend, CoreCommand, CoreEvent};
use crate::optimizer::OptimizationAction;
use crate::sentinel::handle_sentinel_candidate_with_profile;

const MAX_BUFFERED_JOB_EVENTS: usize = 4096;
const MAX_RETAINED_FINISHED_JOBS: usize = 32;
const RESOURCE_WARM_TTL: Duration = Duration::from_secs(2);
const RESOURCE_TICK_INTERVAL: Duration = Duration::from_secs(1);
const HARDWARE_HEALTH_TTL: Duration = Duration::from_secs(30);
const DB_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(30 * 60);
const DB_RETENTION_DAYS: i64 = 30;

/// Configuration for [`DaemonServer`].
#[derive(Debug, Clone)]
pub struct DaemonServerConfig {
    pub endpoint: DaemonEndpoint,
    pub idle_timeout_secs: Option<u64>,
    pub embed_sentinel: bool,
}

#[derive(Debug)]
struct JobEntry {
    info: BackgroundJobInfo,
    events: VecDeque<CoreEvent>,
    tx: Option<broadcast::Sender<CoreEvent>>,
    cancel: CancellationToken,
}

#[derive(Default)]
struct JobManagerInner {
    next_seq: u64,
    jobs: HashMap<String, JobEntry>,
    order: VecDeque<String>,
}

/// Manages detached background scan/read-only jobs with event replay and live streaming.
pub struct JobManager {
    inner: Mutex<JobManagerInner>,
    active_count: AtomicUsize,
    state_notify: Arc<Notify>,
}

impl JobManager {
    fn new(state_notify: Arc<Notify>) -> Self {
        Self {
            inner: Mutex::new(JobManagerInner::default()),
            active_count: AtomicUsize::new(0),
            state_notify,
        }
    }

    pub fn active_jobs(&self) -> usize {
        self.active_count.load(Ordering::SeqCst)
    }

    async fn total_jobs(&self) -> usize {
        self.inner.lock().await.jobs.len()
    }

    async fn list_jobs(&self) -> Vec<BackgroundJobInfo> {
        let guard = self.inner.lock().await;
        let mut out = Vec::with_capacity(guard.order.len());
        for id in &guard.order {
            if let Some(entry) = guard.jobs.get(id) {
                out.push(entry.info.clone());
            }
        }
        out
    }

    async fn submit(
        self: &Arc<Self>,
        backend: Arc<RealCoreBackend>,
        label: String,
        cmd: CoreCommand,
        daemon_shutdown: CancellationToken,
    ) -> Result<BackgroundJobInfo, BroomieError> {
        if !is_background_job_allowed(&cmd) {
            return Err(BroomieError::Other(
                "mutating or elevated commands cannot be submitted as detached background jobs"
                    .to_string(),
            ));
        }

        let job_cancel = daemon_shutdown.child_token();
        let (tx, _rx) = broadcast::channel::<CoreEvent>(256);

        let info = {
            let mut guard = self.inner.lock().await;
            guard.next_seq = guard.next_seq.saturating_add(1);
            let job_id = format!("job-{}", guard.next_seq);
            let info = BackgroundJobInfo {
                job_id: job_id.clone(),
                label,
                state: BackgroundJobState::Running,
                started_at: Utc::now(),
                finished_at: None,
                event_count: 0,
                error: None,
            };
            guard.jobs.insert(
                job_id.clone(),
                JobEntry {
                    info: info.clone(),
                    events: VecDeque::new(),
                    tx: Some(tx.clone()),
                    cancel: job_cancel.clone(),
                },
            );
            guard.order.push_back(job_id);
            self.active_count.fetch_add(1, Ordering::SeqCst);
            self.state_notify.notify_waiters();
            info
        };

        let manager = Arc::clone(self);
        let job_id = info.job_id.clone();
        tokio::spawn(async move {
            let (ev_tx, mut ev_rx) = mpsc::channel::<CoreEvent>(128);
            let exec_backend = Arc::clone(&backend);
            let exec_cancel = job_cancel.clone();
            let exec_handle =
                tokio::spawn(async move { exec_backend.execute(cmd, ev_tx, exec_cancel).await });

            while let Some(ev) = ev_rx.recv().await {
                let mut guard = manager.inner.lock().await;
                if let Some(entry) = guard.jobs.get_mut(&job_id) {
                    entry.info.event_count = entry.info.event_count.saturating_add(1);
                    if entry.events.len() >= MAX_BUFFERED_JOB_EVENTS {
                        entry.events.pop_front();
                    }
                    entry.events.push_back(ev.clone());
                    if let Some(ref sender) = entry.tx {
                        drop(sender.send(ev));
                    }
                }
            }

            let exec_res = match exec_handle.await {
                Ok(res) => res,
                Err(join_err) => Err(BroomieError::Other(format!(
                    "background job task panicked: {join_err}"
                ))),
            };

            {
                let mut guard = manager.inner.lock().await;
                if let Some(entry) = guard.jobs.get_mut(&job_id) {
                    entry.info.finished_at = Some(Utc::now());
                    match exec_res {
                        Ok(()) => {
                            entry.info.state = BackgroundJobState::Completed;
                        }
                        Err(err) if is_cancelled_error(&err) || job_cancel.is_cancelled() => {
                            entry.info.state = BackgroundJobState::Cancelled;
                            entry.info.error = Some("cancelled".to_string());
                        }
                        Err(err) => {
                            entry.info.state = BackgroundJobState::Failed;
                            entry.info.error = Some(err.to_string());
                        }
                    }
                    // Drop the broadcast sender so attached receivers drain remaining events and observe Closed.
                    entry.tx = None;
                }
                prune_finished_jobs_locked(&mut guard);
            }

            manager.active_count.fetch_sub(1, Ordering::SeqCst);
            manager.state_notify.notify_waiters();
        });

        Ok(info)
    }

    async fn snapshot_for_attach(
        &self,
        job_id: &str,
    ) -> Result<
        (
            BackgroundJobInfo,
            Vec<CoreEvent>,
            Option<broadcast::Receiver<CoreEvent>>,
        ),
        BroomieError,
    > {
        let guard = self.inner.lock().await;
        let entry = guard
            .jobs
            .get(job_id)
            .ok_or_else(|| BroomieError::NotFound(format!("background job '{job_id}'")))?;
        let info = entry.info.clone();
        let replay: Vec<CoreEvent> = entry.events.iter().cloned().collect();
        let rx = entry.tx.as_ref().map(broadcast::Sender::subscribe);
        Ok((info, replay, rx))
    }

    async fn get_info(&self, job_id: &str) -> Option<BackgroundJobInfo> {
        let guard = self.inner.lock().await;
        guard.jobs.get(job_id).map(|e| e.info.clone())
    }

    async fn cancel_job(&self, job_id: &str) -> bool {
        let guard = self.inner.lock().await;
        if let Some(entry) = guard.jobs.get(job_id)
            && entry.info.state == BackgroundJobState::Running
        {
            entry.cancel.cancel();
            return true;
        }
        false
    }
}

fn prune_finished_jobs_locked(guard: &mut JobManagerInner) {
    let finished_count = guard
        .jobs
        .values()
        .filter(|e| e.info.state != BackgroundJobState::Running)
        .count();
    if finished_count <= MAX_RETAINED_FINISHED_JOBS {
        return;
    }
    let mut to_remove = finished_count - MAX_RETAINED_FINISHED_JOBS;
    let mut idx = 0usize;
    while to_remove > 0 && idx < guard.order.len() {
        let id = &guard.order[idx];
        let is_finished = guard
            .jobs
            .get(id)
            .is_some_and(|e| e.info.state != BackgroundJobState::Running);
        if is_finished {
            let removed = guard.order.remove(idx);
            if let Some(rm_id) = removed {
                guard.jobs.remove(&rm_id);
            }
            to_remove -= 1;
        } else {
            idx += 1;
        }
    }
}

/// Returns `true` if `cmd` is a read-only/scan command safe to run as a detached background job.
pub fn is_background_job_allowed(cmd: &CoreCommand) -> bool {
    matches!(
        cmd,
        CoreCommand::DetectPlatform
            | CoreCommand::ScanCleaners { .. }
            | CoreCommand::SampleResources
            | CoreCommand::ScanAgents
            | CoreCommand::ScanDisk { .. }
            | CoreCommand::ListHiddenSpaceInsights
            | CoreCommand::FindLargeOld { .. }
            | CoreCommand::FindDuplicates { .. }
            | CoreCommand::FindMediaDuplicates { .. }
            | CoreCommand::ScanBrokenFiles { .. }
            | CoreCommand::ListSentinelEvents { .. }
            | CoreCommand::SentinelStatus
            | CoreCommand::GenerateJunkReport { .. }
            | CoreCommand::RadarTimerStatus
            | CoreCommand::HygieneTimerStatus { .. }
            | CoreCommand::ScanExternalVolume { .. }
            | CoreCommand::CheckUpdate { .. }
            | CoreCommand::GetTouchIdStatus
            | CoreCommand::ScanUniversalApps { .. }
            | CoreCommand::ListAuditLogs { .. }
            | CoreCommand::ListDiagnosticLogs { .. }
            | CoreCommand::ListStartup
            | CoreCommand::GetAutoStartStatus
            | CoreCommand::ListInstalledApps
            | CoreCommand::FindAppRemnants { .. }
            | CoreCommand::ScanAppLeftovers { .. }
            | CoreCommand::ScanOrphanedAppData
            | CoreCommand::ScanOutdatedPackages
            | CoreCommand::SampleHardwareHealth
            | CoreCommand::SampleProcessNetwork { .. }
            | CoreCommand::ScanOptimizations
            | CoreCommand::RunSmartCareScan
            | CoreCommand::ScanTrashAndAuditUndo
            | CoreCommand::ListSnapshots
            | CoreCommand::BrowseSnapshotDir { .. }
            | CoreCommand::ListRecoveryDrives
            | CoreCommand::InspectRecoverySource { .. }
            | CoreCommand::ReadRecoverySourceHex { .. }
            | CoreCommand::CheckRecoveryDestination { .. }
            | CoreCommand::ListRecoverySessions { .. }
            | CoreCommand::LoadRecoverySession { .. }
            | CoreCommand::StartRecoveryScan { .. }
            | CoreCommand::CreateDiskImage { .. }
            | CoreCommand::PreviewRecoveryCandidate { .. }
            | CoreCommand::ScanCloudStorage
            | CoreCommand::ListDiskSnapshots { .. }
            | CoreCommand::DiffDiskSnapshots { .. }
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
            | CoreCommand::ScanDevInfra
            | CoreCommand::AuditPersistence { .. }
            | CoreCommand::LookupVirusTotalHash { .. }
            | CoreCommand::InspectFileMetadata { .. }
            | CoreCommand::ScanOsTraces
            | CoreCommand::AuditSecretHygiene { .. }
            | CoreCommand::AuditPrivacyPermissions
            | CoreCommand::ProbeVolumeSanitization { .. }
            | CoreCommand::InspectVolumeSpaceBreakdown { .. }
            | CoreCommand::InspectCollectorBasketRisks { .. }
            | CoreCommand::PlanUniversalUpgrade { .. }
            | CoreCommand::ExportMachineBundle { out_path: None }
            | CoreCommand::DiffMachineBundles { .. }
            | CoreCommand::SearchLostPartitions { .. }
            | CoreCommand::ScanLostPartition { .. }
            | CoreCommand::SampleProcessBandwidth { .. }
            | CoreCommand::SampleDeepSensors
            | CoreCommand::ProfileBootTime
            | CoreCommand::CaptureInstallBaseline { .. }
            | CoreCommand::ListInstallTraces { .. }
            | CoreCommand::ListVaultEntries { .. }
            | CoreCommand::GetSpaceReclaimedAnalytics { .. }
            | CoreCommand::EvaluateSmartCareContext { .. }
            | CoreCommand::ImportCleanerMlXml { .. }
            | CoreCommand::InspectPackageDiskOwnership { .. }
            | CoreCommand::InspectActiveCleanBlockers { .. }
    )
}

fn is_cancelled_error(err: &BroomieError) -> bool {
    matches!(
        err,
        BroomieError::Cancelled
            | BroomieError::Analyzer(broomie_analyzer::AnalyzerError::Cancelled)
            | BroomieError::Cleaner(broomie_cleaners::CleanerError::Cancelled)
            | BroomieError::Recovery(broomie_recovery::RecoveryError::Cancelled)
    )
}

/// Returns `true` if `cmd` mutates disk/system state (requiring graceful shutdown to wait).
pub fn is_mutating_command(cmd: &CoreCommand) -> bool {
    matches!(
        cmd,
        CoreCommand::CreateDiskImage { .. } | CoreCommand::CreateDdrescueImage { .. }
    ) || !is_background_job_allowed(cmd)
}

fn is_elevated_ipc_rejected(cmd: &CoreCommand) -> bool {
    match cmd {
        CoreCommand::CleanItemsElevated { .. }
        | CoreCommand::SetTouchId { .. }
        | CoreCommand::SlimUniversalApps { .. } => true,
        CoreCommand::ApplyOptimization { recommendation, .. } => matches!(
            recommendation.action,
            OptimizationAction::Command {
                requires_elevation: Some(_),
                ..
            }
        ),
        _ => false,
    }
}

struct ServerState {
    backend: Arc<RealCoreBackend>,
    config: DaemonServerConfig,
    idle_duration: Option<Duration>,
    started_at: Instant,
    connected_clients: AtomicUsize,
    active_commands: AtomicUsize,
    active_mutating_tasks: AtomicUsize,
    warm_telemetry_ready: AtomicBool,
    warm_resource: RwLock<Option<(Instant, ResourceSnapshot)>>,
    warm_hardware: RwLock<Option<(Instant, HardwareHealthSnapshot)>>,
    jobs: Arc<JobManager>,
    state_notify: Arc<Notify>,
    shutdown: CancellationToken,
}

impl ServerState {
    fn is_idle(&self) -> bool {
        self.connected_clients.load(Ordering::SeqCst) == 0
            && self.active_commands.load(Ordering::SeqCst) == 0
            && self.jobs.active_jobs() == 0
    }

    fn is_persistent(&self) -> bool {
        self.idle_duration.is_none() || self.config.embed_sentinel
    }

    async fn sample_resources_warm_or_live(&self) -> Result<ResourceSnapshot, BroomieError> {
        {
            let guard = self.warm_resource.read().await;
            if let Some((captured, snap)) = guard.as_ref()
                && captured.elapsed() < RESOURCE_WARM_TTL
            {
                return Ok(snap.clone());
            }
        }
        let snap = self.backend.sample_resources_snapshot().await?;
        {
            let mut guard = self.warm_resource.write().await;
            *guard = Some((Instant::now(), snap.clone()));
        }
        self.warm_telemetry_ready.store(true, Ordering::SeqCst);
        Ok(snap)
    }

    async fn sample_hardware_health_cached(&self) -> Result<HardwareHealthSnapshot, BroomieError> {
        {
            let guard = self.warm_hardware.read().await;
            if let Some((captured, snap)) = guard.as_ref()
                && captured.elapsed() < HARDWARE_HEALTH_TTL
            {
                return Ok(snap.clone());
            }
        }
        let snap = tokio::task::spawn_blocking(sample_hardware_health)
            .await
            .map_err(|e| BroomieError::Other(format!("sample hardware health join error: {e}")))?;
        {
            let mut guard = self.warm_hardware.write().await;
            *guard = Some((Instant::now(), snap.clone()));
        }
        Ok(snap)
    }

    async fn status_info(&self) -> DaemonStatusInfo {
        DaemonStatusInfo {
            pid: std::process::id(),
            binary_version: env!("CARGO_PKG_VERSION").to_string(),
            build_id: build_id().to_string(),
            protocol_version: DAEMON_PROTOCOL_VERSION,
            uptime_secs: self.started_at.elapsed().as_secs(),
            persistent: self.is_persistent(),
            idle_timeout_secs: self.config.idle_timeout_secs,
            connected_clients: self.connected_clients.load(Ordering::SeqCst),
            active_commands: self.active_commands.load(Ordering::SeqCst),
            active_jobs: self.jobs.active_jobs(),
            total_jobs: self.jobs.total_jobs().await,
            sentinel_embedded: self.config.embed_sentinel,
            socket_path: self.config.endpoint.socket_path.display().to_string(),
            warm_telemetry_ready: self.warm_telemetry_ready.load(Ordering::SeqCst),
        }
    }
}

/// Multi-client IPC daemon server wrapping [`RealCoreBackend`] with warm telemetry,
/// background job management, optional embedded Sentinel, and idle auto-exit.
pub struct DaemonServer {
    listener: DaemonListener,
    state: Arc<ServerState>,
}

impl DaemonServer {
    /// Binds the IPC listener first so clients connect immediately, before background warm-up starts.
    pub async fn bind(
        config: DaemonServerConfig,
        backend: Arc<RealCoreBackend>,
    ) -> Result<Self, BroomieError> {
        Self::bind_with_options(config, backend, None, CancellationToken::new()).await
    }

    /// Binds the IPC listener with optional sub-second idle duration override and external shutdown token.
    pub async fn bind_with_options(
        config: DaemonServerConfig,
        backend: Arc<RealCoreBackend>,
        idle_override: Option<Duration>,
        shutdown: CancellationToken,
    ) -> Result<Self, BroomieError> {
        let listener = DaemonListener::bind(&config.endpoint).await?;
        let state_notify = Arc::new(Notify::new());
        let idle_duration = if config.embed_sentinel {
            None
        } else {
            idle_override.or_else(|| config.idle_timeout_secs.map(Duration::from_secs))
        };
        let state = Arc::new(ServerState {
            backend,
            config,
            idle_duration,
            started_at: Instant::now(),
            connected_clients: AtomicUsize::new(0),
            active_commands: AtomicUsize::new(0),
            active_mutating_tasks: AtomicUsize::new(0),
            warm_telemetry_ready: AtomicBool::new(false),
            warm_resource: RwLock::new(None),
            warm_hardware: RwLock::new(None),
            jobs: Arc::new(JobManager::new(Arc::clone(&state_notify))),
            state_notify,
            shutdown,
        });
        Ok(Self { listener, state })
    }

    /// Convenience entrypoint constructing a default [`RealCoreBackend`] and serving until exit.
    pub async fn run(config: DaemonServerConfig) -> Result<(), BroomieError> {
        let backend = Arc::new(
            tokio::task::spawn_blocking(RealCoreBackend::new)
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("daemon backend init join error: {e}"))
                })??,
        );
        let server = Self::bind(config, backend).await?;
        server.serve().await
    }

    /// Serves incoming clients on an already-bound [`DaemonServer`] until shutdown or idle exit.
    pub async fn serve(self) -> Result<(), BroomieError> {
        let Self {
            mut listener,
            state,
        } = self;
        let mut clients = tokio::task::JoinSet::new();
        let warm_task = tokio::spawn(run_warm_telemetry_loop(Arc::clone(&state)));
        let maintenance_task =
            spawn_db_maintenance_loop(Arc::clone(&state), DB_MAINTENANCE_INTERVAL);

        let sentinel_task = if state.config.embed_sentinel {
            Some(spawn_embedded_sentinel(Arc::clone(&state)))
        } else {
            None
        };

        let signal_task = spawn_signal_handlers(state.shutdown.clone());

        let mut idle_deadline: Option<tokio::time::Instant> =
            compute_idle_deadline(&state, state.idle_duration);

        loop {
            while clients.try_join_next().is_some() {}

            let idle_fut = async {
                match idle_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            };

            tokio::select! {
                biased;

                _ = state.shutdown.cancelled() => {
                    tracing::info!("daemon shutting down on cancellation/signal");
                    break;
                }

                _ = idle_fut => {
                    if state.is_idle() {
                        tracing::info!("daemon idle timeout reached; exiting cleanly");
                        state.shutdown.cancel();
                        break;
                    }
                    idle_deadline = compute_idle_deadline(&state, state.idle_duration);
                }

                _ = state.state_notify.notified() => {
                    idle_deadline = compute_idle_deadline(&state, state.idle_duration);
                }

                accept_res = listener.accept() => {
                    match accept_res {
                        Ok(stream) => {
                            state.connected_clients.fetch_add(1, Ordering::SeqCst);
                            idle_deadline = None;
                            state.state_notify.notify_waiters();
                            let client_state = Arc::clone(&state);
                            clients.spawn(async move {
                                struct ClientConnectionGuard(Arc<ServerState>);
                                impl Drop for ClientConnectionGuard {
                                    fn drop(&mut self) {
                                        self.0.connected_clients.fetch_sub(1, Ordering::SeqCst);
                                        self.0.state_notify.notify_waiters();
                                    }
                                }
                                let _conn_guard = ClientConnectionGuard(Arc::clone(&client_state));
                                if let Err(err) =
                                    handle_client_connection(stream, client_state).await
                                {
                                    tracing::debug!(%err, "daemon client session ended");
                                }
                            });
                        }
                        Err(BroomieError::Io(ref io_err))
                            if is_transient_accept_error(io_err) =>
                        {
                            tracing::debug!(%io_err, "ignoring transient daemon listener accept error");
                            continue;
                        }
                        Err(err) => {
                            tracing::warn!(%err, "daemon listener accept error");
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    }
                }
            }
        }

        state.shutdown.cancel();
        // Close and unlink the listener immediately so upgrading clients do not connect into
        // the kernel listen backlog or collide with AddrInUse while existing sessions drain.
        listener.cleanup();
        drop(listener);
        // Let live sessions finish their final frames (e.g. `ShutdownAck`) instead of
        // tearing the runtime down mid-write, which makes clients observe a dropped IPC link.
        let drain_deadline = Duration::from_secs(5);
        if tokio::time::timeout(drain_deadline, async {
            while clients.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            clients.abort_all();
            while clients.join_next().await.is_some() {}
        }
        warm_task.abort();
        maintenance_task.abort();
        signal_task.abort();
        if let Some(handle) = sentinel_task {
            drop(handle.await);
        }
        Ok(())
    }
}

fn compute_idle_deadline(
    state: &ServerState,
    idle_duration: Option<Duration>,
) -> Option<tokio::time::Instant> {
    let dur = idle_duration?;
    if state.is_idle() {
        Some(tokio::time::Instant::now() + dur)
    } else {
        None
    }
}

async fn run_warm_telemetry_loop(state: Arc<ServerState>) {
    // Initial warm-up after listener bind so first SampleResources is already fast.
    if !state.shutdown.is_cancelled()
        && let Err(err) = state.sample_resources_warm_or_live().await
    {
        tracing::debug!(%err, "initial daemon telemetry warm-up failed");
    }

    loop {
        if state.shutdown.is_cancelled() {
            break;
        }
        let should_tick =
            state.connected_clients.load(Ordering::SeqCst) > 0 || state.is_persistent();
        if should_tick {
            tokio::select! {
                _ = state.shutdown.cancelled() => break,
                _ = tokio::time::sleep(RESOURCE_TICK_INTERVAL) => {
                    if (state.connected_clients.load(Ordering::SeqCst) > 0 || state.is_persistent())
                        && let Err(err) = state.sample_resources_warm_or_live().await
                    {
                        tracing::debug!(%err, "warm telemetry refresh failed");
                    }
                }
            }
        } else {
            // Completely idle: sleep without polling until a client connects or daemon shuts down.
            tokio::select! {
                _ = state.shutdown.cancelled() => break,
                _ = state.state_notify.notified() => {}
            }
        }
    }
}

/// Runs one pass of SQLite retention pruning + passive WAL checkpointing on a blocking thread.
pub async fn run_db_maintenance_once(
    backend: &RealCoreBackend,
    retention_days: i64,
) -> Result<usize, BroomieError> {
    let Some(db) = backend.storage_arc() else {
        return Ok(0);
    };
    let clamped_days = retention_days.max(1);
    tokio::task::spawn_blocking(move || -> Result<usize, BroomieError> {
        let cutoff = Utc::now() - chrono::Duration::days(clamped_days);
        let pruned = db.prune_retention_all(cutoff)?;
        db.wal_checkpoint_passive()?;
        Ok(pruned)
    })
    .await
    .map_err(|e| BroomieError::Other(format!("daemon db maintenance join error: {e}")))?
}

fn spawn_db_maintenance_loop(
    state: Arc<ServerState>,
    interval_dur: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(interval_dur);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // First tick fires immediately; skip it because StorageDb::open already pruned on startup.
        interval.tick().await;

        loop {
            tokio::select! {
                _ = state.shutdown.cancelled() => break,
                _ = interval.tick() => {
                    match run_db_maintenance_once(&state.backend, DB_RETENTION_DAYS).await {
                        Ok(pruned) => {
                            tracing::debug!(pruned, "periodic daemon SQLite maintenance completed");
                        }
                        Err(err) => {
                            tracing::warn!(%err, "periodic daemon SQLite maintenance failed");
                        }
                    }
                }
            }
        }
    })
}

fn spawn_embedded_sentinel(state: Arc<ServerState>) -> tokio::task::JoinHandle<()> {
    let paths = state.backend.paths();
    let profile = state.backend.profile();
    let backend = Arc::clone(&state.backend);
    let cancel = state.shutdown.child_token();

    tokio::task::spawn_blocking(move || {
        let watch_paths = default_sentinel_watch_paths(&paths);
        if let Err(err) = run_sentinel_watcher(&watch_paths, &cancel, |candidate| {
            let storage = backend.storage();
            if let Err(err) =
                handle_sentinel_candidate_with_profile(&profile, &paths, storage, &candidate, true)
            {
                tracing::warn!(%err, app = %candidate.app_name, "embedded sentinel failed to handle candidate");
            }
        }) {
            tracing::warn!(%err, "embedded sentinel watcher stopped");
        }
    })
}

fn spawn_signal_handlers(shutdown: CancellationToken) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sighup = signal(SignalKind::hangup()).ok();
            let mut sigterm = signal(SignalKind::terminate()).ok();

            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = tokio::signal::ctrl_c() => {
                        shutdown.cancel();
                        break;
                    }
                    _ = async {
                        match sigterm.as_mut() {
                            Some(s) => { s.recv().await; }
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        shutdown.cancel();
                        break;
                    }
                    _ = async {
                        match sighup.as_mut() {
                            Some(s) => { s.recv().await; }
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        // Ignore SIGHUP so closing a launching terminal never kills the daemon.
                    }
                }
            }
        }

        #[cfg(not(unix))]
        {
            tokio::select! {
                _ = shutdown.cancelled() => {}
                res = tokio::signal::ctrl_c() => {
                    if res.is_ok() {
                        shutdown.cancel();
                    } else {
                        shutdown.cancelled().await;
                    }
                }
            }
        }
    })
}

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

async fn handle_client_connection(
    stream: DaemonStream,
    state: Arc<ServerState>,
) -> Result<(), BroomieError> {
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);

    let first_frame = tokio::select! {
        biased;
        _ = state.shutdown.cancelled() => return Ok(()),
        res = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_frame::<_, ClientFrame>(&mut reader)) => {
            match res {
                Ok(Ok(Some(frame))) => frame,
                Ok(Ok(None)) => return Ok(()),
                Ok(Err(err)) => return Err(err),
                Err(_) => {
                    drop(
                        write_frame(
                            &mut write_half,
                            &ServerFrame::Error {
                                req_id: None,
                                message: "handshake timed out".to_string(),
                            },
                        )
                        .await,
                    );
                    return Err(BroomieError::Other(
                        "daemon client handshake timed out".to_string(),
                    ));
                }
            }
        }
    };
    let ClientFrame::Hello {
        protocol_version: _,
        binary_version: client_version,
        build_id: client_build_id,
        client_kind,
        storage_schema_version: client_schema_version,
    } = first_frame
    else {
        drop(
            write_frame(
                &mut write_half,
                &ServerFrame::Error {
                    req_id: None,
                    message: "first frame must be Hello".to_string(),
                },
            )
            .await,
        );
        return Err(BroomieError::Other(
            "client violated handshake protocol".to_string(),
        ));
    };

    tracing::debug!(
        ?client_kind,
        %client_version,
        %client_build_id,
        ?client_schema_version,
        server_schema = broomie_storage::LATEST_SCHEMA_VERSION,
        "accepted daemon client handshake"
    );

    let backend_for_elev = Arc::clone(&state.backend);
    let passwordless_elevation =
        tokio::task::spawn_blocking(move || backend_for_elev.has_passwordless_elevation())
            .await
            .unwrap_or(false);

    let welcome = ServerFrame::Welcome {
        protocol_version: DAEMON_PROTOCOL_VERSION,
        binary_version: env!("CARGO_PKG_VERSION").to_string(),
        build_id: build_id().to_string(),
        storage_schema_version: Some(broomie_storage::LATEST_SCHEMA_VERSION),
        pid: std::process::id(),
        uptime_secs: state.started_at.elapsed().as_secs(),
        persistent: state.is_persistent(),
        idle_timeout_secs: state.config.idle_timeout_secs,
        active_jobs: state.jobs.active_jobs(),
        active_mutating_tasks: state.active_mutating_tasks.load(Ordering::SeqCst),
        socket_path: state.config.endpoint.socket_path.display().to_string(),
        profile: Box::new(state.backend.profile()),
        config: Box::new(state.backend.config()),
        paths: Box::new(state.backend.paths()),
        passwordless_elevation,
    };
    write_frame(&mut write_half, &welcome).await?;

    let in_flight: Arc<Mutex<HashMap<u64, CancellationToken>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let (out_tx, mut out_rx) = mpsc::channel::<ServerFrame>(256);
    let conn_shutdown = state.shutdown.child_token();
    let writer_shutdown = conn_shutdown.clone();
    let writer_in_flight = Arc::clone(&in_flight);
    let writer_handle = tokio::spawn(async move {
        let mut failed_reqs: HashSet<u64> = HashSet::new();
        loop {
            let frame = tokio::select! {
                biased;
                maybe_frame = out_rx.recv() => match maybe_frame {
                    Some(f) => f,
                    None => break,
                },
                _ = writer_shutdown.cancelled() => {
                    while let Ok(f) = out_rx.try_recv() {
                        if write_server_frame_isolated(
                            &mut write_half,
                            &f,
                            &mut failed_reqs,
                            &writer_in_flight,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    break;
                }
            };
            if write_server_frame_isolated(
                &mut write_half,
                &frame,
                &mut failed_reqs,
                &writer_in_flight,
            )
            .await
            .is_err()
            {
                writer_shutdown.cancel();
                break;
            }
        }
        drop(write_half.shutdown().await);
    });

    loop {
        let next = tokio::select! {
            _ = conn_shutdown.cancelled() => break,
            res = read_frame::<_, ClientFrame>(&mut reader) => match res {
                Ok(opt) => opt,
                Err(err) => {
                    tracing::warn!(%err, "daemon client read error; closing session");
                    return Err(err);
                }
            },
        };
        let Some(frame) = next else {
            break;
        };

        match frame {
            ClientFrame::Hello { .. } => {
                if out_tx
                    .send(ServerFrame::Error {
                        req_id: None,
                        message: "duplicate Hello frame".to_string(),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
            ClientFrame::Execute { req_id, cmd } => {
                if is_elevated_ipc_rejected(&cmd) {
                    if out_tx
                        .send(ServerFrame::CommandDone {
                            req_id,
                            ok: false,
                            error: Some(
                                "elevated operations are rejected over daemon IPC; execute locally"
                                    .to_string(),
                            ),
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }

                let req_cancel = conn_shutdown.child_token();
                in_flight.lock().await.insert(req_id, req_cancel.clone());

                let req_state = Arc::clone(&state);
                let req_out = out_tx.clone();
                let req_map = Arc::clone(&in_flight);

                tokio::spawn(async move {
                    let mutating = is_mutating_command(&cmd);
                    req_state.active_commands.fetch_add(1, Ordering::SeqCst);
                    if mutating {
                        req_state
                            .active_mutating_tasks
                            .fetch_add(1, Ordering::SeqCst);
                    }
                    req_state.state_notify.notify_waiters();

                    let cancel_check = req_cancel.clone();
                    let res = execute_command_on_server(
                        &req_state,
                        req_id,
                        *cmd,
                        req_out.clone(),
                        req_cancel,
                    )
                    .await;

                    req_map.lock().await.remove(&req_id);
                    if mutating {
                        req_state
                            .active_mutating_tasks
                            .fetch_sub(1, Ordering::SeqCst);
                    }
                    req_state.active_commands.fetch_sub(1, Ordering::SeqCst);
                    req_state.state_notify.notify_waiters();

                    let done = match res {
                        Ok(()) => ServerFrame::CommandDone {
                            req_id,
                            ok: true,
                            error: None,
                        },
                        Err(err) if is_cancelled_error(&err) || cancel_check.is_cancelled() => {
                            ServerFrame::CommandDone {
                                req_id,
                                ok: false,
                                error: Some("operation cancelled".to_string()),
                            }
                        }
                        Err(err) => ServerFrame::CommandDone {
                            req_id,
                            ok: false,
                            error: Some(err.to_string()),
                        },
                    };
                    drop(req_out.send(done).await);
                });
            }
            ClientFrame::Cancel { req_id } => {
                if let Some(tok) = in_flight.lock().await.get(&req_id) {
                    tok.cancel();
                }
            }
            ClientFrame::SubmitJob { req_id, label, cmd } => {
                match state
                    .jobs
                    .submit(
                        Arc::clone(&state.backend),
                        label,
                        *cmd,
                        state.shutdown.clone(),
                    )
                    .await
                {
                    Ok(job) => {
                        if out_tx
                            .send(ServerFrame::JobSubmitted { req_id, job })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(err) => {
                        if out_tx
                            .send(ServerFrame::Error {
                                req_id: Some(req_id),
                                message: err.to_string(),
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            ClientFrame::ListJobs { req_id } => {
                let jobs = state.jobs.list_jobs().await;
                if out_tx
                    .send(ServerFrame::JobsList { req_id, jobs })
                    .await
                    .is_err()
                {
                    break;
                }
            }
            ClientFrame::AttachJob { req_id, job_id } => {
                let req_cancel = conn_shutdown.child_token();
                in_flight.lock().await.insert(req_id, req_cancel.clone());

                let req_state = Arc::clone(&state);
                let req_out = out_tx.clone();
                let req_map = Arc::clone(&in_flight);

                tokio::spawn(async move {
                    stream_attached_job(&req_state, req_id, &job_id, &req_out, &req_cancel).await;
                    req_map.lock().await.remove(&req_id);
                });
            }
            ClientFrame::CancelJob { req_id, job_id } => {
                let cancelled = state.jobs.cancel_job(&job_id).await;
                if out_tx
                    .send(ServerFrame::JobCancelled {
                        req_id,
                        job_id,
                        cancelled,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
            ClientFrame::DaemonStatus { req_id } => {
                let status = state.status_info().await;
                if out_tx
                    .send(ServerFrame::Status { req_id, status })
                    .await
                    .is_err()
                {
                    break;
                }
            }
            ClientFrame::DaemonShutdown {
                req_id,
                graceful,
                force,
            } => {
                let busy_jobs = state.jobs.active_jobs();
                let busy_mutating = state.active_mutating_tasks.load(Ordering::SeqCst);
                let (accepted, reason) = if !force
                    && graceful
                    && (busy_jobs > 0 || busy_mutating > 0)
                {
                    (
                        false,
                        format!(
                            "refusing graceful shutdown while {busy_jobs} background job(s) and {busy_mutating} mutating task(s) are active"
                        ),
                    )
                } else {
                    (true, "daemon shutting down".to_string())
                };
                if out_tx
                    .send(ServerFrame::ShutdownAck {
                        req_id,
                        accepted,
                        reason,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
                if accepted {
                    state.shutdown.cancel();
                    break;
                }
            }
        }
    }

    // Cancel any foreground Execute / AttachJob handlers tied to this socket connection,
    // without disturbing detached background jobs in `JobManager`.
    {
        let mut guard = in_flight.lock().await;
        for (_, tok) in guard.drain() {
            tok.cancel();
        }
    }
    conn_shutdown.cancel();
    drop(out_tx);
    drop(writer_handle.await);
    Ok(())
}

const fn is_terminal_server_frame(frame: &ServerFrame) -> bool {
    matches!(
        frame,
        ServerFrame::CommandDone { .. }
            | ServerFrame::JobDone { .. }
            | ServerFrame::JobSubmitted { .. }
            | ServerFrame::JobsList { .. }
            | ServerFrame::JobCancelled { .. }
            | ServerFrame::Status { .. }
            | ServerFrame::ShutdownAck { .. }
            | ServerFrame::Error { .. }
    )
}

async fn write_server_frame_isolated<W>(
    write_half: &mut W,
    frame: &ServerFrame,
    failed_reqs: &mut HashSet<u64>,
    in_flight: &Mutex<HashMap<u64, CancellationToken>>,
) -> Result<(), ()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let req_id_opt = frame.req_id();
    if let Some(req_id) = req_id_opt
        && failed_reqs.contains(&req_id)
    {
        if is_terminal_server_frame(frame) {
            failed_reqs.remove(&req_id);
        }
        return Ok(());
    }

    match write_frame_typed(write_half, frame).await {
        Ok(()) => Ok(()),
        Err(FrameWriteError::Transport(io_err)) => {
            tracing::warn!(
                req_id = ?req_id_opt,
                %io_err,
                "daemon IPC transport write error; closing client session"
            );
            Err(())
        }
        Err(FrameWriteError::RejectedBeforeWrite(reason)) => {
            tracing::warn!(
                req_id = ?req_id_opt,
                %reason,
                "daemon outgoing frame rejected before write; failing only the originating request"
            );
            let Some(req_id) = req_id_opt else {
                return Ok(());
            };
            if let Some(tok) = in_flight.lock().await.get(&req_id) {
                tok.cancel();
            }
            let fallback = match frame {
                ServerFrame::Event { .. } => {
                    failed_reqs.insert(req_id);
                    ServerFrame::CommandDone {
                        req_id,
                        ok: false,
                        error: Some(reason),
                    }
                }
                ServerFrame::JobEvent { .. } => {
                    failed_reqs.insert(req_id);
                    ServerFrame::Error {
                        req_id: Some(req_id),
                        message: reason,
                    }
                }
                ServerFrame::CommandDone { .. } => ServerFrame::CommandDone {
                    req_id,
                    ok: false,
                    error: Some(reason),
                },
                _ => ServerFrame::Error {
                    req_id: Some(req_id),
                    message: reason,
                },
            };
            match write_frame_typed(write_half, &fallback).await {
                Ok(()) => Ok(()),
                Err(FrameWriteError::Transport(io_err)) => {
                    tracing::warn!(
                        req_id,
                        %io_err,
                        "daemon IPC transport write error sending frame rejection; closing client session"
                    );
                    Err(())
                }
                Err(FrameWriteError::RejectedBeforeWrite(inner_reason)) => {
                    tracing::warn!(
                        req_id,
                        reason = %inner_reason,
                        "unexpected rejection writing minimal error frame"
                    );
                    Ok(())
                }
            }
        }
    }
}

async fn execute_command_on_server(
    state: &ServerState,
    req_id: u64,
    cmd: CoreCommand,
    out_tx: mpsc::Sender<ServerFrame>,
    cancel: CancellationToken,
) -> Result<(), BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }

    match cmd {
        CoreCommand::SampleResources => {
            let snap = state.sample_resources_warm_or_live().await?;
            drop(
                out_tx
                    .send(ServerFrame::Event {
                        req_id,
                        event: Box::new(CoreEvent::ResourceTick(Box::new(snap))),
                    })
                    .await,
            );
            Ok(())
        }
        CoreCommand::SampleHardwareHealth => {
            let snap = state.sample_hardware_health_cached().await?;
            drop(
                out_tx
                    .send(ServerFrame::Event {
                        req_id,
                        event: Box::new(CoreEvent::HardwareHealthReady(snap)),
                    })
                    .await,
            );
            Ok(())
        }
        other => {
            let (ev_tx, mut ev_rx) = mpsc::channel::<CoreEvent>(64);
            let fwd_out = out_tx.clone();
            let fwd_handle = tokio::spawn(async move {
                while let Some(event) = ev_rx.recv().await {
                    if fwd_out
                        .send(ServerFrame::Event {
                            req_id,
                            event: Box::new(event),
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });

            let res = state.backend.execute(other, ev_tx, cancel).await;
            drop(fwd_handle.await);
            res
        }
    }
}

async fn stream_attached_job(
    state: &ServerState,
    req_id: u64,
    job_id: &str,
    out_tx: &mpsc::Sender<ServerFrame>,
    cancel: &CancellationToken,
) {
    let (info, replay, maybe_rx) = match state.jobs.snapshot_for_attach(job_id).await {
        Ok(tuple) => tuple,
        Err(err) => {
            drop(
                out_tx
                    .send(ServerFrame::Error {
                        req_id: Some(req_id),
                        message: err.to_string(),
                    })
                    .await,
            );
            return;
        }
    };

    for event in replay {
        if cancel.is_cancelled() {
            drop(
                out_tx
                    .send(ServerFrame::CommandDone {
                        req_id,
                        ok: false,
                        error: Some("detached".to_string()),
                    })
                    .await,
            );
            return;
        }
        if out_tx
            .send(ServerFrame::JobEvent {
                req_id,
                job_id: job_id.to_string(),
                event: Box::new(event),
            })
            .await
            .is_err()
        {
            return;
        }
    }

    let Some(mut rx) = maybe_rx else {
        drop(
            out_tx
                .send(ServerFrame::JobDone { req_id, job: info })
                .await,
        );
        return;
    };

    if info.state != BackgroundJobState::Running {
        drop(
            out_tx
                .send(ServerFrame::JobDone { req_id, job: info })
                .await,
        );
        return;
    }

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                drop(
                    out_tx
                        .send(ServerFrame::CommandDone {
                            req_id,
                            ok: false,
                            error: Some("detached".to_string()),
                        })
                        .await,
                );
                return;
            }
            recv = rx.recv() => {
                match recv {
                    Ok(event) => {
                        if out_tx
                            .send(ServerFrame::JobEvent {
                                req_id,
                                job_id: job_id.to_string(),
                                event: Box::new(event),
                            })
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => {
                        if let Some(latest) = state.jobs.get_info(job_id).await {
                            drop(out_tx.send(ServerFrame::JobDone { req_id, job: latest }).await);
                        } else {
                            drop(
                                out_tx
                                    .send(ServerFrame::Error {
                                        req_id: Some(req_id),
                                        message: format!(
                                            "background job '{job_id}' was pruned before completion status could be read"
                                        ),
                                    })
                                    .await,
                            );
                        }
                        return;
                    }
                }
            }
        }
    }
}
