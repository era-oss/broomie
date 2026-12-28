use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use broomie_monitor::{
    HardwareHealthSnapshot, ResourceSnapshot, default_sentinel_watch_paths, run_sentinel_watcher,
    sample_hardware_health,
};
use chrono::Utc;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, Notify, OwnedSemaphorePermit, RwLock, Semaphore, broadcast, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::Instrument as _;

use crate::agent_ingest::{AgentIngestServerConfig, serve_agent_ingest, validate_loopback_bind};
use crate::daemon::build_id;
use crate::daemon::protocol::{
    BackgroundJobInfo, BackgroundJobState, ClientFrame, DAEMON_PROTOCOL_VERSION, DaemonEvent,
    DaemonStatusInfo, DaemonTopic, FrameWriteError, ServerFrame, read_frame, write_frame,
    write_frame_typed_buf,
};
use crate::daemon::pubsub::{ConnectionSubscription, DaemonEventBus, resource_tick_event};
use crate::daemon::transport::{
    DaemonEndpoint, DaemonListener, DaemonStream, is_transient_accept_error,
};
use crate::engine::RealCoreBackend;
use crate::error::BroomieError;
use crate::events::{AccessClass, CoreBackend, CoreCommand, CoreEvent};
use crate::sentinel::handle_sentinel_candidate_with_profile;

const MAX_BUFFERED_JOB_EVENTS: usize = 4096;
const MAX_RETAINED_FINISHED_JOB_EVENTS: usize = 64;
const MAX_RETAINED_HEAVY_FINISHED_JOBS: usize = 4;
const MAX_RETAINED_FINISHED_JOBS: usize = 32;
const RESOURCE_WARM_TTL: Duration = Duration::from_secs(2);
const V13_FAST_LOOP_INTERVAL: Duration = Duration::from_secs(5);
const HARDWARE_HEALTH_TTL: Duration = Duration::from_secs(30);
const PUBSUB_RESOURCE_PUSH_INTERVAL: Duration = Duration::from_secs(2);
const PUBSUB_AGENT_BURN_PUSH_INTERVAL: Duration = Duration::from_secs(15);
const PUBSUB_SMART_PUSH_INTERVAL: Duration = Duration::from_secs(60);
const PER_CLIENT_PUSH_QUEUE_CAPACITY: usize = 16;
const DB_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(30 * 60);
const DB_STARTUP_MAINTENANCE_DELAY: Duration = Duration::from_secs(5);
const DB_RETENTION_DAYS: i64 = 30;
/// Maximum number of simultaneously served IPC client connections.
pub const MAX_CONCURRENT_CLIENTS: usize = 64;
/// Maximum number of concurrently in-flight `Execute` / `AttachJob` requests per client connection.
pub const MAX_IN_FLIGHT_PER_CLIENT: usize = 128;
/// Maximum number of simultaneously running detached background jobs.
pub const MAX_ACTIVE_BACKGROUND_JOBS: usize = 16;

/// Broadcast payload for live job events: `(sequence number, shared event)`.
type JobBroadcast = (u64, Arc<CoreEvent>);

/// Configuration for [`DaemonServer`].
#[derive(Debug, Clone)]
pub struct DaemonServerConfig {
    pub endpoint: DaemonEndpoint,
    pub idle_timeout_secs: Option<u64>,
    pub embed_sentinel: bool,
    pub headless: bool,
}

#[derive(Debug)]
struct JobEntry {
    info: BackgroundJobInfo,
    /// Retained `(seq, event)` ring; `seq` is the 1-based index of the event in the job stream.
    events: VecDeque<JobBroadcast>,
    /// Highest event sequence number evicted from `events` due to ring overflow or finished-job
    /// buffer pruning (never incremented by dropping redundant transient progress updates).
    evicted_before_seq: u64,
    tx: Option<broadcast::Sender<JobBroadcast>>,
    cancel: CancellationToken,
}

impl JobEntry {
    fn push_retained_event(&mut self, seq: u64, ev: Arc<CoreEvent>) {
        if self.events.len() >= MAX_BUFFERED_JOB_EVENTS
            && let Some((evicted_seq, _)) = self.events.pop_front()
        {
            self.evicted_before_seq = self.evicted_before_seq.max(evicted_seq);
        }
        self.events.push_back((seq, ev));
    }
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
    job_semaphore: Arc<Semaphore>,
    max_active_jobs: usize,
    state_notify: Arc<Notify>,
}

struct ActiveJobDropGuard {
    manager: Arc<JobManager>,
    permit: Option<OwnedSemaphorePermit>,
}

impl Drop for ActiveJobDropGuard {
    fn drop(&mut self) {
        self.manager.active_count.fetch_sub(1, Ordering::SeqCst);
        self.manager.state_notify.notify_waiters();
        // Release the semaphore permit AFTER active_count has been decremented so a
        // subsequent submitter acquiring the permit observes consistent active_jobs().
        drop(self.permit.take());
    }
}

struct ActiveCommandDropGuard {
    state: Arc<ServerState>,
    mutating: bool,
    permit: Option<OwnedSemaphorePermit>,
}

impl ActiveCommandDropGuard {
    fn acquire(state: Arc<ServerState>, mutating: bool, permit: OwnedSemaphorePermit) -> Self {
        state.active_commands.fetch_add(1, Ordering::SeqCst);
        if mutating {
            state.active_mutating_tasks.fetch_add(1, Ordering::SeqCst);
        }
        state.state_notify.notify_waiters();
        Self {
            state,
            mutating,
            permit: Some(permit),
        }
    }
}

impl Drop for ActiveCommandDropGuard {
    fn drop(&mut self) {
        if self.mutating {
            self.state
                .active_mutating_tasks
                .fetch_sub(1, Ordering::SeqCst);
        }
        self.state.active_commands.fetch_sub(1, Ordering::SeqCst);
        self.state.state_notify.notify_waiters();
        // Release the per-client concurrency permit AFTER counters are decremented so a
        // subsequent request or idle/shutdown observer sees consistent busy counts.
        drop(self.permit.take());
    }
}

impl JobManager {
    fn with_limit(state_notify: Arc<Notify>, max_active_jobs: usize) -> Self {
        let max_active_jobs = max_active_jobs.max(1);
        Self {
            inner: Mutex::new(JobManagerInner::default()),
            active_count: AtomicUsize::new(0),
            job_semaphore: Arc::new(Semaphore::new(max_active_jobs)),
            max_active_jobs,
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

    async fn submit<B: CoreBackend + 'static>(
        self: &Arc<Self>,
        backend: Arc<B>,
        label: String,
        cmd: CoreCommand,
        daemon_shutdown: CancellationToken,
    ) -> Result<BackgroundJobInfo, BroomieError> {
        if is_elevated_ipc_rejected(&cmd) || !is_background_job_allowed(&cmd) {
            return Err(BroomieError::Other(
                "mutating or elevated commands cannot be submitted as detached background jobs"
                    .to_string(),
            ));
        }
        if command_has_in_ram_recovery_handle(&cmd) {
            return Err(BroomieError::Other(
                "credentialed or in-RAM unlocked recovery commands cannot cross daemon IPC as background jobs"
                    .to_string(),
            ));
        }

        let dedup_key = crate::scan_dedup_key(&cmd);

        let (permit, info, job_cancel) = {
            let mut guard = self.inner.lock().await;
            if let Some(key) = dedup_key
                && let Some(existing) = guard.jobs.values().find(|entry| {
                    entry.info.state == BackgroundJobState::Running
                        && entry.info.dedup_key.as_deref() == Some(key)
                })
            {
                return Ok(existing.info.clone());
            }

            let permit = self.job_semaphore.clone().try_acquire_owned().map_err(|_| {
                BroomieError::Other(format!(
                    "too many active background jobs ({}/{}); wait for a job to finish or cancel one",
                    self.active_jobs(),
                    self.max_active_jobs,
                ))
            })?;

            let job_cancel = daemon_shutdown.child_token();
            let (tx, _rx) = broadcast::channel::<JobBroadcast>(256);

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
                dedup_key: dedup_key.map(str::to_string),
            };
            guard.jobs.insert(
                job_id.clone(),
                JobEntry {
                    info: info.clone(),
                    events: VecDeque::new(),
                    evicted_before_seq: 0,
                    tx: Some(tx),
                    cancel: job_cancel.clone(),
                },
            );
            guard.order.push_back(job_id);
            self.active_count.fetch_add(1, Ordering::SeqCst);
            self.state_notify.notify_waiters();
            (permit, info, job_cancel)
        };

        let manager = Arc::clone(self);
        let job_id = info.job_id.clone();
        tokio::spawn(async move {
            let _active_guard = ActiveJobDropGuard {
                manager: Arc::clone(&manager),
                permit: Some(permit),
            };
            let (ev_tx, mut ev_rx) = mpsc::channel::<CoreEvent>(128);
            let exec_backend = Arc::clone(&backend);
            let exec_cancel = job_cancel.clone();
            let exec_handle =
                tokio::spawn(async move { exec_backend.execute(cmd, ev_tx, exec_cancel).await });

            while let Some(ev) = ev_rx.recv().await {
                let shared_ev = Arc::new(ev);
                let mut guard = manager.inner.lock().await;
                if let Some(entry) = guard.jobs.get_mut(&job_id) {
                    entry.info.event_count = entry.info.event_count.saturating_add(1);
                    let seq = entry.info.event_count as u64;
                    if let Some(ref sender) = entry.tx
                        && sender.receiver_count() > 0
                    {
                        drop(sender.send((seq, Arc::clone(&shared_ev))));
                    }
                    entry.push_retained_event(seq, shared_ev);
                }
            }

            let exec_res = match exec_handle.await {
                Ok(res) => res,
                Err(join_err) => Err(BroomieError::Other(format!(
                    "background job task panicked: {join_err}"
                ))),
            };

            let mut alert_info: Option<(String, String, bool)> = None;
            {
                let mut guard = manager.inner.lock().await;
                if let Some(entry) = guard.jobs.get_mut(&job_id) {
                    entry.info.finished_at = Some(Utc::now());
                    match exec_res {
                        Ok(()) => {
                            entry.info.state = BackgroundJobState::Completed;
                            alert_info = Some((
                                format!("Background job completed: {}", entry.info.label),
                                format!(
                                    "Job {} ({}) finished with {} event(s).",
                                    entry.info.job_id, entry.info.label, entry.info.event_count
                                ),
                                false,
                            ));
                        }
                        Err(err) if is_cancelled_error(&err) || job_cancel.is_cancelled() => {
                            entry.info.state = BackgroundJobState::Cancelled;
                            entry.info.error = Some("cancelled".to_string());
                        }
                        Err(err) => {
                            let err_msg = err.to_string();
                            entry.info.state = BackgroundJobState::Failed;
                            entry.info.error = Some(err_msg.clone());
                            alert_info = Some((
                                format!("Background job failed: {}", entry.info.label),
                                format!(
                                    "Job {} ({}) failed: {err_msg}",
                                    entry.info.job_id, entry.info.label
                                ),
                                true,
                            ));
                        }
                    }
                    // Drop the broadcast sender so attached receivers drain remaining events and observe Closed.
                    entry.tx = None;
                    trim_finished_job_events(&mut entry.events, &mut entry.evicted_before_seq);
                }
                prune_finished_jobs_locked(&mut guard);
            }
            if let Some((title, message, is_failure)) = alert_info {
                backend.notify_background_job_finished(title, message, is_failure);
            }
        });

        Ok(info)
    }

    async fn snapshot_for_attach(
        &self,
        job_id: &str,
    ) -> Result<
        (
            BackgroundJobInfo,
            Vec<JobBroadcast>,
            u64,
            Option<broadcast::Receiver<JobBroadcast>>,
        ),
        BroomieError,
    > {
        let guard = self.inner.lock().await;
        let entry = guard
            .jobs
            .get(job_id)
            .ok_or_else(|| BroomieError::NotFound(format!("background job '{job_id}'")))?;
        let info = entry.info.clone();
        let replay: Vec<JobBroadcast> = entry.events.iter().cloned().collect();
        let evicted_before_seq = entry.evicted_before_seq;
        let rx = entry.tx.as_ref().map(broadcast::Sender::subscribe);
        Ok((info, replay, evicted_before_seq, rx))
    }

    /// Returns retained events with `seq > after_seq` plus the number of events that were
    /// already evicted from the retention ring (unrecoverable gap), or `None` if the job is gone.
    async fn events_after(&self, job_id: &str, after_seq: u64) -> Option<(Vec<JobBroadcast>, u64)> {
        let guard = self.inner.lock().await;
        let entry = guard.jobs.get(job_id)?;
        let missed: Vec<JobBroadcast> = entry
            .events
            .iter()
            .filter(|(seq, _)| *seq > after_seq)
            .cloned()
            .collect();
        let gap = entry.evicted_before_seq.saturating_sub(after_seq);
        Some((missed, gap))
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

fn is_transient_job_progress_event(ev: &CoreEvent) -> bool {
    matches!(
        ev,
        CoreEvent::ScanProgress { .. }
            | CoreEvent::CleanProgress { .. }
            | CoreEvent::RecoveryScanProgress { .. }
            | CoreEvent::DiskImageProgress(_)
            | CoreEvent::UpdateProgress(_)
    )
}

fn trim_finished_job_events(events: &mut VecDeque<JobBroadcast>, evicted_before_seq: &mut u64) {
    if events.len() > MAX_RETAINED_FINISHED_JOB_EVENTS {
        let non_progress_count = events
            .iter()
            .filter(|(_, ev)| !is_transient_job_progress_event(ev))
            .count();
        let progress_budget = MAX_RETAINED_FINISHED_JOB_EVENTS.saturating_sub(non_progress_count);
        let total_progress = events.len().saturating_sub(non_progress_count);
        let mut drop_progress = total_progress.saturating_sub(progress_budget);
        events.retain(|(_, ev)| {
            if is_transient_job_progress_event(ev) && drop_progress > 0 {
                drop_progress -= 1;
                false
            } else {
                true
            }
        });
    }
    // Cap total retained non-progress events for finished jobs as well, bumping
    // `evicted_before_seq` so late replay callers observe the gap explicitly.
    while events.len() > MAX_RETAINED_FINISHED_JOB_EVENTS {
        if let Some((evicted_seq, _)) = events.pop_front() {
            *evicted_before_seq = (*evicted_before_seq).max(evicted_seq);
        }
    }
    events.shrink_to_fit();
}

fn prune_finished_jobs_locked(guard: &mut JobManagerInner) {
    let finished_count = guard
        .jobs
        .values()
        .filter(|e| e.info.state != BackgroundJobState::Running)
        .count();
    if finished_count > MAX_RETAINED_FINISHED_JOBS {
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

    // Retain full replay payloads only on the most recently *finished* jobs (ranked by
    // `finished_at`, with start-order tie-breaker) so a long-running job that finishes after
    // several shorter jobs never loses its replay buffer immediately upon completion.
    let mut finished_ranked: Vec<(Option<chrono::DateTime<Utc>>, usize, String)> = guard
        .order
        .iter()
        .enumerate()
        .filter_map(|(order_idx, id)| {
            let entry = guard.jobs.get(id)?;
            if entry.info.state != BackgroundJobState::Running {
                Some((entry.info.finished_at, order_idx, id.clone()))
            } else {
                None
            }
        })
        .collect();
    finished_ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    for (_, _, id) in finished_ranked
        .into_iter()
        .skip(MAX_RETAINED_HEAVY_FINISHED_JOBS)
    {
        if let Some(entry) = guard.jobs.get_mut(&id)
            && !entry.events.is_empty()
        {
            entry.evicted_before_seq = entry.evicted_before_seq.max(entry.info.event_count as u64);
            entry.events.clear();
            entry.events.shrink_to_fit();
        }
    }
}

/// Returns `true` if `cmd` is allowed to run as a detached daemon background job.
pub fn is_background_job_allowed(cmd: &CoreCommand) -> bool {
    cmd.command_policy().background_allowed
}

fn is_in_ram_uri_path(path: &std::path::Path) -> bool {
    path.to_str()
        .is_some_and(|s| s.starts_with("unlocked://") || s.starts_with("raid://"))
}

/// Returns `true` when `cmd` references an in-RAM decrypted volume / RAID handle or session ID
/// that must remain process-local and never cross daemon IPC.
pub fn command_has_in_ram_recovery_handle(cmd: &CoreCommand) -> bool {
    match cmd {
        CoreCommand::UnlockEncryptedVolume { .. }
        | CoreCommand::CloseUnlockedVolume { .. }
        | CoreCommand::ScanVirtualRaid { .. } => true,
        CoreCommand::CreateDiskImage { source_path, .. }
        | CoreCommand::CreateDdrescueImage { source_path, .. }
        | CoreCommand::ReadRecoverySourceHex { source_path, .. }
        | CoreCommand::SearchLostPartitions { source_path } => is_in_ram_uri_path(source_path),
        CoreCommand::StartRecoveryScan {
            source_path,
            unlocked_session_id,
            ..
        }
        | CoreCommand::InspectRecoverySource {
            source_path,
            unlocked_session_id,
        }
        | CoreCommand::ScanLostPartition {
            source_path,
            unlocked_session_id,
            ..
        }
        | CoreCommand::GenerateDdrescueDomainMapfile {
            source_path,
            unlocked_session_id,
            ..
        }
        | CoreCommand::SearchUnallocatedKeywords {
            source_path,
            unlocked_session_id,
            ..
        }
        | CoreCommand::StitchCameraVideoAcr {
            source_path,
            unlocked_session_id,
            ..
        } => unlocked_session_id.is_some() || is_in_ram_uri_path(source_path),
        CoreCommand::PreviewRecoveryCandidate {
            unlocked_session_id,
            ..
        }
        | CoreCommand::ExportRecoveryCandidates {
            unlocked_session_id,
            ..
        } => unlocked_session_id.is_some(),
        _ => false,
    }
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
    let policy = cmd.command_policy();
    matches!(policy.access_class, AccessClass::Mutating) || !policy.background_allowed
}

/// Returns `true` if `cmd` must never execute inside the headless daemon over IPC.
///
/// These commands either need an interactive elevation prompt (UAC / sudo / pkexec), hold
/// client-local in-RAM secrets, or would let an IPC peer make the daemon run caller-supplied
/// programs. `DaemonCoreBackend` routes every such command to its local in-process backend.
pub fn is_elevated_ipc_rejected(cmd: &CoreCommand) -> bool {
    cmd.command_policy().elevated_ipc_rejected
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
    warm_resource: RwLock<Option<(Instant, ResourceSnapshot, bool)>>,
    warm_hardware: RwLock<Option<(Instant, HardwareHealthSnapshot)>>,
    client_semaphore: Arc<Semaphore>,
    max_clients: usize,
    max_in_flight_per_client: usize,
    jobs: Arc<JobManager>,
    event_bus: Arc<DaemonEventBus>,
    state_notify: Arc<Notify>,
    shutdown: CancellationToken,
    #[cfg(test)]
    panic_execute_req_id: AtomicU64,
    #[cfg(test)]
    panic_attach_req_id: AtomicU64,
}

impl ServerState {
    fn is_idle(&self) -> bool {
        self.connected_clients.load(Ordering::SeqCst) == 0
            && self.active_commands.load(Ordering::SeqCst) == 0
            && self.jobs.active_jobs() == 0
    }

    fn is_persistent(&self) -> bool {
        self.idle_duration.is_none() || self.config.embed_sentinel || self.config.headless
    }

    async fn sample_resources_warm_or_live(&self) -> Result<ResourceSnapshot, BroomieError> {
        self.sample_resources_warm_with_ttl(RESOURCE_WARM_TTL).await
    }

    async fn sample_resources_warm_with_ttl(
        &self,
        ttl: Duration,
    ) -> Result<ResourceSnapshot, BroomieError> {
        {
            let guard = self.warm_resource.read().await;
            if let Some((captured, snap, is_full)) = guard.as_ref()
                && *is_full
                && captured.elapsed() < ttl
            {
                return Ok(snap.clone());
            }
        }
        let snap = self.backend.sample_resources_snapshot().await?;
        {
            let mut guard = self.warm_resource.write().await;
            *guard = Some((Instant::now(), snap.clone(), true));
        }
        self.warm_telemetry_ready.store(true, Ordering::SeqCst);
        if self.event_bus.has_subscribers(DaemonTopic::ResourceTick) {
            self.event_bus.publish(resource_tick_event(&snap));
        }
        Ok(snap)
    }

    async fn sample_resources_lite_warm_or_live(&self) -> Result<ResourceSnapshot, BroomieError> {
        let (snap, _already_published) = self.sample_resources_lite_warm_or_live_tracked().await?;
        Ok(snap)
    }

    /// Returns `(snapshot, already_published_to_event_bus)` so callers emitting regular
    /// `ResourceTick` heartbeats never double-publish on a warm-cache miss.
    async fn sample_resources_lite_warm_or_live_tracked(
        &self,
    ) -> Result<(ResourceSnapshot, bool), BroomieError> {
        {
            let guard = self.warm_resource.read().await;
            if let Some((captured, snap, _is_full)) = guard.as_ref()
                && captured.elapsed() < RESOURCE_WARM_TTL
            {
                return Ok((snap.clone(), false));
            }
        }
        let snap = self.backend.sample_resources_lite_snapshot().await?;
        {
            let mut guard = self.warm_resource.write().await;
            let keep_full = guard.as_ref().is_some_and(|(captured, _, is_full)| {
                *is_full && captured.elapsed() < RESOURCE_WARM_TTL
            });
            if !keep_full {
                *guard = Some((Instant::now(), snap.clone(), false));
            }
        }
        self.warm_telemetry_ready.store(true, Ordering::SeqCst);
        let published = if self.event_bus.has_subscribers(DaemonTopic::ResourceTick) {
            self.event_bus.publish(resource_tick_event(&snap));
            true
        } else {
            false
        };
        Ok((snap, published))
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
        self.event_bus.publish_smart_transitions(&snap);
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
/// background job management, optional embedded Sentinel, optional opt-in loopback
/// `AgentIngest` listener wired to Pub/Sub, and idle auto-exit.
pub struct DaemonServer {
    listener: DaemonListener,
    state: Arc<ServerState>,
    agent_ingest: Option<(
        AgentIngestServerConfig,
        Option<tokio::sync::oneshot::Sender<std::net::SocketAddr>>,
    )>,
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
        let idle_duration = if config.embed_sentinel || config.headless {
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
            client_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS)),
            max_clients: MAX_CONCURRENT_CLIENTS,
            max_in_flight_per_client: MAX_IN_FLIGHT_PER_CLIENT,
            jobs: Arc::new(JobManager::with_limit(
                Arc::clone(&state_notify),
                MAX_ACTIVE_BACKGROUND_JOBS,
            )),
            event_bus: Arc::new(DaemonEventBus::default()),
            state_notify,
            shutdown,
            #[cfg(test)]
            panic_execute_req_id: AtomicU64::new(0),
            #[cfg(test)]
            panic_attach_req_id: AtomicU64::new(0),
        });
        Ok(Self {
            listener,
            state,
            agent_ingest: None,
        })
    }

    /// Enables an opt-in loopback (`127.0.0.1` / `::1`) OTLP/hook [`crate::agent_ingest`] server
    /// hosted inside this daemon and wired directly to `self.event_bus()`, so detected Stuck-Agent
    /// Loop alerts are pushed live over `DaemonTopic::TriggerAlert`.
    ///
    /// Strictly opt-in (off by default to preserve the zero-startup-network invariant) and fails
    /// closed on non-loopback bind addresses.
    pub fn with_agent_ingest(
        mut self,
        config: AgentIngestServerConfig,
        ready_tx: Option<tokio::sync::oneshot::Sender<std::net::SocketAddr>>,
    ) -> Result<Self, BroomieError> {
        validate_loopback_bind(config.bind_addr)?;
        self.agent_ingest = Some((config, ready_tx));
        Ok(self)
    }

    /// Overrides client, per-client in-flight request, and active background job limits for tests.
    #[doc(hidden)]
    pub fn with_limits_for_test(
        mut self,
        max_clients: usize,
        max_in_flight_per_client: usize,
        max_active_jobs: usize,
    ) -> Self {
        let max_clients = max_clients.max(1);
        let max_in_flight_per_client = max_in_flight_per_client.max(1);
        let max_active_jobs = max_active_jobs.max(1);
        if let Some(state_mut) = Arc::get_mut(&mut self.state) {
            state_mut.client_semaphore = Arc::new(Semaphore::new(max_clients));
            state_mut.max_clients = max_clients;
            state_mut.max_in_flight_per_client = max_in_flight_per_client;
            state_mut.jobs = Arc::new(JobManager::with_limit(
                Arc::clone(&state_mut.state_notify),
                max_active_jobs,
            ));
        }
        self
    }

    /// Returns a handle to this daemon's Pub/Sub push bus.
    #[must_use]
    pub fn event_bus(&self) -> Arc<DaemonEventBus> {
        Arc::clone(&self.state.event_bus)
    }

    /// Overrides the Pub/Sub broadcast ring capacity for deterministic backpressure tests.
    #[doc(hidden)]
    pub fn with_event_bus_capacity_for_test(mut self, capacity: usize) -> Self {
        if let Some(state_mut) = Arc::get_mut(&mut self.state) {
            state_mut.event_bus = Arc::new(DaemonEventBus::new(capacity));
        }
        self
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
            agent_ingest,
        } = self;
        let mut clients = tokio::task::JoinSet::new();
        let reject_sem = Arc::new(Semaphore::new(8));
        let warm_task = tokio::spawn(run_warm_telemetry_loop(Arc::clone(&state)));
        let maintenance_task =
            spawn_db_maintenance_loop(Arc::clone(&state), DB_MAINTENANCE_INTERVAL);

        let sentinel_task = if state.config.embed_sentinel {
            Some(spawn_embedded_sentinel(Arc::clone(&state)))
        } else {
            None
        };
        let flight_recorder_task = spawn_flight_recorder_loop(Arc::clone(&state));
        let v13_fast_task = spawn_v13_fast_loop(Arc::clone(&state));
        let v13_rollup_task = spawn_v13_rollup_loop(Arc::clone(&state));
        let agent_quota_task = spawn_m3_agent_quota_loop(Arc::clone(&state));
        let policy_envelope_task = spawn_m5_policy_envelope_loop(Arc::clone(&state));
        let prometheus_task = spawn_m4_prometheus_server(&state);
        let agent_ingest_task = agent_ingest
            .map(|(ingest_cfg, ready_tx)| spawn_opt_in_agent_ingest(&state, ingest_cfg, ready_tx));
        let otlp_task = spawn_m4_otlp_loop(Arc::clone(&state));
        let pubsub_telemetry_task = spawn_pubsub_telemetry_loop(Arc::clone(&state));

        let signal_task = spawn_signal_handlers(state.shutdown.clone());

        let mut idle_deadline: Option<tokio::time::Instant> =
            compute_idle_deadline(&state, state.idle_duration);

        loop {
            while let Some(res) = clients.try_join_next() {
                log_unexpected_task_join_error("client_session", res);
            }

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
                            let Ok(client_permit) = state.client_semaphore.clone().try_acquire_owned() else {
                                tracing::warn!(
                                    max_clients = state.max_clients,
                                    "rejecting daemon IPC client: concurrent client limit reached"
                                );
                                if let Ok(rej_permit) = reject_sem.clone().try_acquire_owned() {
                                    let max_clients = state.max_clients;
                                    tokio::spawn(async move {
                                        let _rej = rej_permit;
                                        let (_r, mut w) = tokio::io::split(stream);
                                        drop(
                                            tokio::time::timeout(
                                                Duration::from_millis(100),
                                                write_frame(
                                                    &mut w,
                                                    &ServerFrame::Error {
                                                        req_id: None,
                                                        message: format!(
                                                            "daemon concurrent client limit reached ({max_clients})"
                                                        ),
                                                    },
                                                ),
                                            )
                                            .await,
                                        );
                                        drop(tokio::time::timeout(Duration::from_millis(50), w.shutdown()).await);
                                    });
                                } else {
                                    drop(stream);
                                }
                                continue;
                            };

                            state.connected_clients.fetch_add(1, Ordering::SeqCst);
                            idle_deadline = None;
                            state.state_notify.notify_waiters();
                            let client_state = Arc::clone(&state);
                            clients.spawn(async move {
                                struct ClientConnectionGuard {
                                    state: Arc<ServerState>,
                                    permit: Option<OwnedSemaphorePermit>,
                                }
                                impl Drop for ClientConnectionGuard {
                                    fn drop(&mut self) {
                                        self.state.connected_clients.fetch_sub(1, Ordering::SeqCst);
                                        self.state.state_notify.notify_waiters();
                                        drop(self.permit.take());
                                    }
                                }
                                let _conn_guard = ClientConnectionGuard {
                                    state: Arc::clone(&client_state),
                                    permit: Some(client_permit),
                                };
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
            while let Some(res) = clients.join_next().await {
                log_unexpected_task_join_error("client_session", res);
            }
        })
        .await
        .is_err()
        {
            clients.abort_all();
            while let Some(res) = clients.join_next().await {
                log_unexpected_task_join_error("client_session", res);
            }
        }
        warm_task.abort();
        maintenance_task.abort();
        flight_recorder_task.abort();
        v13_fast_task.abort();
        v13_rollup_task.abort();
        agent_quota_task.abort();
        policy_envelope_task.abort();
        if let Some(handle) = prometheus_task {
            handle.abort();
        }
        if let Some(handle) = agent_ingest_task {
            drop(tokio::time::timeout(Duration::from_secs(2), handle).await);
        }
        otlp_task.abort();
        pubsub_telemetry_task.abort();
        signal_task.abort();
        if let Some(handle) = sentinel_task {
            drop(handle.await);
        }
        state.backend.shutdown_process_write_batcher();
        drop(tokio::task::spawn_blocking(crate::safety::flush_pending_staging_drains).await);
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
    // Initial warm-up after listener bind so first SampleResources is already fast without
    // spinning a 1 Hz process-scanning background loop while clients are idle.
    if !state.shutdown.is_cancelled()
        && let Err(err) = state.sample_resources_warm_or_live().await
    {
        tracing::debug!(%err, "initial daemon telemetry warm-up failed");
    }
    state.shutdown.cancelled().await;
}

/// Runs one pass of SQLite retention pruning + passive WAL checkpointing on a blocking thread.
pub async fn run_db_maintenance_once(
    backend: &RealCoreBackend,
    retention_days: i64,
) -> Result<usize, BroomieError> {
    let db_opt = backend.storage_arc();
    let pre_mutation_guard = backend.pre_mutation_guard();
    let clamped_days = retention_days.max(1);
    tokio::task::spawn_blocking(move || -> Result<usize, BroomieError> {
        let mut total_pruned = 0usize;
        if let Some(db) = db_opt {
            let policy = crate::storage::RetentionPolicy {
                telemetry_days: clamped_days,
                ..crate::storage::RetentionPolicy::default()
            };
            let report = db.prune_retention_with_policy(&policy)?;
            db.wal_checkpoint_passive()?;
            total_pruned = total_pruned.saturating_add(report.total_deleted);
        }
        match pre_mutation_guard.prune_stale_vault() {
            Ok(vault_report) => {
                if !vault_report.errors.is_empty() {
                    tracing::warn!(
                        errors = ?vault_report.errors,
                        "daemon maintenance pre-mutation vault prune reported partial errors"
                    );
                }
                let vault_pruned = vault_report.pruned_ids.len();
                if vault_pruned > 0 || vault_report.freed_bytes > 0 {
                    tracing::info!(
                        pruned = vault_pruned,
                        freed_bytes = vault_report.freed_bytes,
                        "daemon maintenance pruned stale pre-mutation vault artifacts"
                    );
                }
                total_pruned = total_pruned.saturating_add(vault_pruned);
            }
            Err(err) => {
                tracing::warn!(
                    %err,
                    "daemon maintenance pre-mutation vault prune failed"
                );
            }
        }
        Ok(total_pruned)
    })
    .await
    .map_err(|e| BroomieError::Other(format!("daemon db maintenance join error: {e}")))?
}

fn spawn_db_maintenance_loop(
    state: Arc<ServerState>,
    interval_dur: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // StorageDb::open no longer runs retention pruning synchronously; run an initial
        // background retention pass shortly after startup without blocking daemon bind/handshake.
        let initial_delay = DB_STARTUP_MAINTENANCE_DELAY.min(interval_dur);
        tokio::select! {
            _ = state.shutdown.cancelled() => return,
            _ = tokio::time::sleep(initial_delay) => {
                match run_db_maintenance_once(&state.backend, DB_RETENTION_DAYS).await {
                    Ok(pruned) => {
                        tracing::debug!(pruned, "initial daemon SQLite retention maintenance completed");
                    }
                    Err(err) => {
                        tracing::warn!(%err, "initial daemon SQLite retention maintenance failed");
                    }
                }
            }
        }

        let mut interval = tokio::time::interval(interval_dur);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick so the next pass fires after `interval_dur`.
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
    let event_bus = Arc::clone(&state.event_bus);
    let cancel = state.shutdown.child_token();

    tokio::task::spawn_blocking(move || {
        let watch_paths = default_sentinel_watch_paths(&paths);
        if let Err(err) = run_sentinel_watcher(&watch_paths, &cancel, |candidate| {
            let storage = backend.storage();
            match handle_sentinel_candidate_with_profile(
                &profile, &paths, storage, &candidate, true,
            ) {
                Ok(rec) => {
                    event_bus.publish(DaemonEvent::SentinelAppTrashed {
                        app_name: rec.app_name.clone(),
                        trigger_path: rec.trigger_path.clone(),
                        remnant_count: rec.remnant_count,
                        remnant_bytes: rec.remnant_bytes,
                        captured_at_ms: rec.captured_at.timestamp_millis(),
                    });
                    backend.dispatch_core_alert_with_options(
                        format!("Sentinel detected uninstalled app: {}", rec.app_name),
                        format!(
                            "Detected leftovers for '{}' ({} items, {} bytes). Run `broomie uninstall \"{}\" --remnants-only` to review.",
                            rec.app_name, rec.remnant_count, rec.remnant_bytes, rec.app_name
                        ),
                        broomie_monitor::AlertSeverity::Warning,
                        "sentinel",
                        vec!["sentinel".to_string()],
                        false,
                    );
                }
                Err(err) => {
                    tracing::warn!(%err, app = %candidate.app_name, "embedded sentinel failed to handle candidate");
                }
            }
        }) {
            tracing::warn!(%err, "embedded sentinel watcher stopped");
        }
    })
}

fn has_clients_or_persistent(state: &ServerState) -> bool {
    state.connected_clients.load(Ordering::SeqCst) > 0 || state.is_persistent()
}

async fn has_enabled_trigger_rules(backend: &RealCoreBackend) -> bool {
    backend
        .cached_trigger_rules()
        .await
        .map(|rules| rules.iter().any(|r| r.enabled))
        .unwrap_or(false)
}

fn spawn_flight_recorder_loop(state: Arc<ServerState>) -> tokio::task::JoinHandle<()> {
    let cancel = state.shutdown.child_token();
    tokio::spawn(async move {
        loop {
            if cancel.is_cancelled() {
                break;
            }
            let notified = state.state_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let active = has_clients_or_persistent(&state)
                && state.backend.config().agent_flight_recorder_enabled;
            if !active {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = &mut notified => continue,
                }
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_secs(10)) => {
                    if has_clients_or_persistent(&state)
                        && state.backend.config().agent_flight_recorder_enabled
                    {
                        let bg_backend = Arc::clone(&state.backend);
                        if let Err(err) = tokio::task::spawn_blocking(move || bg_backend.run_flight_recorder_tick()).await {
                            tracing::debug!(%err, "flight recorder background tick join error");
                        }
                    }
                }
            }
        }
    })
}

fn should_run_periodic_network_anomaly_loop(config: &DaemonServerConfig) -> bool {
    config.embed_sentinel || config.headless
}

fn spawn_v13_fast_loop(state: Arc<ServerState>) -> tokio::task::JoinHandle<()> {
    let cancel = state.shutdown.child_token();
    tokio::spawn(async move {
        loop {
            if cancel.is_cancelled() {
                break;
            }
            let notified = state.state_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !has_clients_or_persistent(&state) {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = &mut notified => continue,
                }
            }
            let has_rules = has_enabled_trigger_rules(&state.backend).await;
            let probalance_on = state.backend.config().probalance_policy.enabled;
            let anomaly_on = should_run_periodic_network_anomaly_loop(&state.config);
            if !has_rules && !probalance_on && !anomaly_on && !state.is_persistent() {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = &mut notified => continue,
                }
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(V13_FAST_LOOP_INTERVAL) => {
                    if !has_clients_or_persistent(&state) {
                        continue;
                    }
                    let swept_volumes = state.backend.sweep_expired_unlocked_volumes();
                    if swept_volumes > 0 {
                        tracing::debug!(swept_volumes, "swept expired unlocked volume leases");
                    }
                    let trigger_rules = state
                        .backend
                        .cached_trigger_rules()
                        .await
                        .unwrap_or_default();
                    if trigger_rules.iter().any(|r| r.enabled)
                        && let Ok(resources) = state
                            .sample_resources_warm_with_ttl(V13_FAST_LOOP_INTERVAL)
                            .await
                    {
                        let hw = state.sample_hardware_health_cached().await.ok();
                        match state
                            .backend
                            .run_v13_trigger_tick_with_rules(&resources, hw.as_ref(), &trigger_rules)
                            .await
                        {
                            Ok(fired) => {
                                state.event_bus.publish_trigger_alerts(&fired);
                            }
                            Err(err) => {
                                tracing::debug!(%err, "v0.13 trigger tick failed");
                            }
                        }
                    }
                    if state.backend.config().probalance_policy.enabled
                        && let Err(err) = state.backend.run_v13_probalance_pass(false).await
                    {
                        tracing::debug!(%err, "v0.13 probalance tick failed");
                    }
                    if anomaly_on
                        && let Err(err) = state.backend.run_v13_network_anomaly_tick().await
                    {
                        tracing::debug!(%err, "v0.13 network anomaly tick failed");
                    }
                }
            }
        }
    })
}

fn spawn_v13_rollup_loop(state: Arc<ServerState>) -> tokio::task::JoinHandle<()> {
    let cancel = state.shutdown.child_token();
    tokio::spawn(async move {
        loop {
            if cancel.is_cancelled() {
                break;
            }
            let notified = state.state_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let active = has_clients_or_persistent(&state)
                && state.backend.config().network_time_machine_enabled
                && state.backend.storage_arc().is_some();
            if !active {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = &mut notified => continue,
                }
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_secs(60)) => {
                    if has_clients_or_persistent(&state)
                        && state.backend.config().network_time_machine_enabled
                        && state.backend.storage_arc().is_some()
                        && let Err(err) = state.backend.run_v13_network_rollup_tick().await
                    {
                        tracing::debug!(%err, "v0.13 network rollup tick failed");
                    }
                }
            }
        }
    })
}

fn spawn_m3_agent_quota_loop(state: Arc<ServerState>) -> tokio::task::JoinHandle<()> {
    let cancel = state.shutdown.child_token();
    tokio::spawn(async move {
        loop {
            if cancel.is_cancelled() {
                break;
            }
            let notified = state.state_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let active = state.config.headless && state.backend.config().agent_quota_guard_enabled;
            if !active {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = &mut notified => continue,
                }
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_secs(300)) => {
                    if state.config.headless
                        && state.backend.config().agent_quota_guard_enabled
                    {
                        match state.backend.run_m3_agent_quota_tick().await {
                            Ok(Some(prop)) => {
                                tracing::info!(
                                    uri = %prop.uri,
                                    "headless agent quota guard emitted cleanup review proposal"
                                );
                            }
                            Ok(None) => {}
                            Err(err) => {
                                tracing::debug!(%err, "m3 agent quota daemon tick failed");
                            }
                        }
                    }
                }
            }
        }
    })
}

fn spawn_m5_policy_envelope_loop(state: Arc<ServerState>) -> tokio::task::JoinHandle<()> {
    let cancel = state.shutdown.child_token();
    tokio::spawn(async move {
        loop {
            if cancel.is_cancelled() {
                break;
            }
            let notified = state.state_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let active = state.config.headless;
            if !active {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = &mut notified => continue,
                }
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_secs(300)) => {
                    if state.config.headless {
                        match state.backend.run_m5_policy_envelope_tick().await {
                            Ok(crate::policy_envelope::PolicyEnvelopeTickOutcome::ProposeAndNotifyOnly {
                                candidate_count,
                                proposal_uri: Some(uri),
                            }) => {
                                tracing::info!(
                                    candidate_count,
                                    uri = %uri,
                                    "headless policy envelope default emitted Propose & Notify proposal (0 auto-deletions)"
                                );
                            }
                            Ok(crate::policy_envelope::PolicyEnvelopeTickOutcome::AutonomousExecuted {
                                reports,
                            }) => {
                                let applied: usize = reports.iter().map(|r| r.applied_count).sum();
                                tracing::info!(
                                    envelope_count = reports.len(),
                                    applied_items = applied,
                                    "headless policy envelope tick completed"
                                );
                            }
                            Ok(_) => {}
                            Err(err) => {
                                tracing::debug!(%err, "m5 policy envelope daemon tick failed");
                            }
                        }
                    }
                }
            }
        }
    })
}

fn spawn_m4_prometheus_server(state: &Arc<ServerState>) -> Option<tokio::task::JoinHandle<()>> {
    let cfg = state.backend.config();
    if !cfg.prometheus.enabled {
        return None;
    }
    let bind = match broomie_monitor::normalize_prometheus_bind(&cfg.prometheus.bind) {
        Ok(addr) => addr,
        Err(err) => {
            tracing::warn!(%err, bind = %cfg.prometheus.bind, "invalid daemon prometheus bind address; skipping server startup");
            return None;
        }
    };
    let bearer_token = if state.backend.paths().is_real_home() {
        cfg.prometheus
            .resolve_bearer_token(&broomie_platform::OsKeychainBackend)
    } else {
        cfg.prometheus.resolve_bearer_token(&DaemonNoKeychain)
    };
    let server_cfg = broomie_monitor::PrometheusServerConfig {
        bind,
        bearer_token,
        require_auth_on_non_loopback: cfg.prometheus.require_auth_on_non_loopback,
        ready: true,
    };
    let cancel = state.shutdown.child_token();
    let backend = Arc::clone(&state.backend);
    Some(tokio::spawn(async move {
        if let Err(err) = broomie_monitor::serve_prometheus_metrics_with_config(
            server_cfg,
            move || backend.build_prometheus_extended_snapshot_sync(),
            cancel,
        )
        .await
        {
            tracing::warn!(%err, "daemon Prometheus /metrics exporter exited with error");
        }
    }))
}

fn spawn_opt_in_agent_ingest(
    state: &Arc<ServerState>,
    ingest_cfg: AgentIngestServerConfig,
    ready_tx: Option<tokio::sync::oneshot::Sender<std::net::SocketAddr>>,
) -> tokio::task::JoinHandle<()> {
    let cancel = state.shutdown.child_token();
    let backend = Arc::clone(&state.backend);
    let bus = Arc::clone(&state.event_bus);
    tokio::spawn(async move {
        let storage = match backend.storage_arc() {
            Some(db) => db,
            None => {
                let db_path = backend.paths().data_dir.join("telemetry.db");
                match broomie_storage::StorageDb::open(&db_path) {
                    Ok(db) => Arc::new(db),
                    Err(err) => {
                        tracing::warn!(%err, "daemon opt-in agent ingest could not open telemetry.db");
                        return;
                    }
                }
            }
        };
        let pricing =
            Arc::new(broomie_monitor::PricingCatalog::load(&backend.paths()).unwrap_or_default());
        if let Err(err) = serve_agent_ingest(
            ingest_cfg,
            storage,
            pricing,
            Some(bus),
            None,
            ready_tx,
            cancel,
        )
        .await
        {
            tracing::warn!(%err, "daemon opt-in agent ingest server exited with error");
        }
    })
}

fn spawn_m4_otlp_loop(state: Arc<ServerState>) -> tokio::task::JoinHandle<()> {
    let cancel = state.shutdown.child_token();
    tokio::spawn(async move {
        loop {
            if cancel.is_cancelled() {
                break;
            }
            let notified = state.state_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let cfg = state.backend.config();
            let active =
                state.config.headless && cfg.otlp.enabled && !cfg.otlp.endpoint.trim().is_empty();
            if !active {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = &mut notified => continue,
                }
            }
            let interval_secs = cfg.otlp.push_interval_secs.clamp(5, 86_400);
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_secs(interval_secs)) => {
                    run_m4_otlp_push_once(&state, &cancel).await;
                }
            }
        }
    })
}

#[cfg(feature = "http-client")]
async fn run_m4_otlp_push_once(state: &Arc<ServerState>, cancel: &CancellationToken) {
    let cfg = state.backend.config();
    if !state.config.headless || !cfg.otlp.enabled || cfg.otlp.endpoint.trim().is_empty() {
        return;
    }
    let report = state.backend.push_otlp_once_report(cancel).await;
    if report.succeeded {
        tracing::debug!(
            status = report.status_code,
            metrics_sent = report.metrics_sent,
            "pushed OTLP metrics batch"
        );
    } else {
        tracing::debug!(message = %report.message, "OTLP metrics push failed");
    }
}

#[cfg(not(feature = "http-client"))]
async fn run_m4_otlp_push_once(_state: &Arc<ServerState>, _cancel: &CancellationToken) {}

struct DaemonNoKeychain;

impl broomie_platform::KeychainBackend for DaemonNoKeychain {
    fn backend_name(&self) -> &'static str {
        "disabled"
    }

    fn is_available(&self) -> bool {
        false
    }

    fn get_secret(
        &self,
        _service: &str,
        _key: &str,
    ) -> Result<Option<zeroize::Zeroizing<String>>, broomie_platform::PlatformError> {
        Ok(None)
    }

    fn set_secret(
        &self,
        _service: &str,
        _key: &str,
        _value: &str,
    ) -> Result<(), broomie_platform::PlatformError> {
        Err(broomie_platform::PlatformError::Unsupported(
            "disabled".to_string(),
        ))
    }

    fn delete_secret(
        &self,
        _service: &str,
        _key: &str,
    ) -> Result<bool, broomie_platform::PlatformError> {
        Ok(false)
    }
}

fn spawn_pubsub_telemetry_loop(state: Arc<ServerState>) -> tokio::task::JoinHandle<()> {
    let cancel = state.shutdown.child_token();
    let burn_in_flight = Arc::new(AtomicBool::new(false));
    tokio::spawn(async move {
        let mut last_resource_push: Option<Instant> = None;
        let mut last_burn_push: Option<Instant> = None;
        let mut last_smart_push: Option<Instant> = None;
        loop {
            if cancel.is_cancelled() {
                break;
            }
            let sub_notified = state.event_bus.subscribers_changed_notified();
            tokio::pin!(sub_notified);
            sub_notified.as_mut().enable();
            let want_res = state.event_bus.has_subscribers(DaemonTopic::ResourceTick);
            let want_burn = state
                .event_bus
                .has_subscribers(DaemonTopic::AgentBurnUpdate);
            let want_smart = state
                .event_bus
                .has_subscribers(DaemonTopic::SmartHealthTransition);
            if !want_res && !want_burn && !want_smart {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    () = &mut sub_notified => continue,
                }
            }

            let now = Instant::now();
            if want_res
                && last_resource_push
                    .is_none_or(|t| now.duration_since(t) >= PUBSUB_RESOURCE_PUSH_INTERVAL)
            {
                last_resource_push = Some(now);
                if let Ok((snap, already_published)) =
                    state.sample_resources_lite_warm_or_live_tracked().await
                    && !already_published
                {
                    // Publish even if satisfied from warm cache so subscribers receive regular ticks.
                    state.event_bus.publish(resource_tick_event(&snap));
                }
            }

            if want_burn
                && last_burn_push
                    .is_none_or(|t| now.duration_since(t) >= PUBSUB_AGENT_BURN_PUSH_INTERVAL)
                && burn_in_flight
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                last_burn_push = Some(now);
                let burn_state = Arc::clone(&state);
                let burn_cancel = cancel.child_token();
                let in_flight = Arc::clone(&burn_in_flight);
                tokio::spawn(async move {
                    struct ResetFlag(Arc<AtomicBool>);
                    impl Drop for ResetFlag {
                        fn drop(&mut self) {
                            self.0.store(false, Ordering::Release);
                        }
                    }
                    let _reset = ResetFlag(in_flight);
                    let (ev_tx, mut ev_rx) = mpsc::channel::<CoreEvent>(16);
                    let bus = Arc::clone(&burn_state.event_bus);
                    let obs_handle = tokio::spawn(async move {
                        while let Some(ev) = ev_rx.recv().await {
                            bus.observe_core_event(&ev);
                        }
                    });
                    for cmd in [
                        CoreCommand::ScanAgents,
                        CoreCommand::ScanAgentUsage {
                            persist_offsets: false,
                        },
                    ] {
                        drop(
                            burn_state
                                .backend
                                .execute(cmd, ev_tx.clone(), burn_cancel.child_token())
                                .await,
                        );
                    }
                    drop(ev_tx);
                    drop(obs_handle.await);
                });
            }

            if want_smart
                && last_smart_push
                    .is_none_or(|t| now.duration_since(t) >= PUBSUB_SMART_PUSH_INTERVAL)
            {
                last_smart_push = Some(now);
                drop(state.sample_hardware_health_cached().await);
            }

            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                () = state.event_bus.subscribers_changed() => {},
                () = tokio::time::sleep(PUBSUB_RESOURCE_PUSH_INTERVAL) => {},
            }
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

struct AbortHandleOnDrop(Option<tokio::task::AbortHandle>);

impl Drop for AbortHandleOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

fn log_unexpected_task_join_error(kind: &'static str, res: Result<(), tokio::task::JoinError>) {
    if let Err(join_err) = res
        && !join_err.is_cancelled()
    {
        tracing::error!(
            task_kind = kind,
            %join_err,
            error_code = "DAEMON_TASK_PANIC",
            "daemon task exited with unexpected join error"
        );
    }
}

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
        protocol_version,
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

    if protocol_version != DAEMON_PROTOCOL_VERSION {
        let msg = format!(
            "unsupported daemon protocol version {protocol_version}; expected {DAEMON_PROTOCOL_VERSION}"
        );
        drop(
            write_frame(
                &mut write_half,
                &ServerFrame::Error {
                    req_id: None,
                    message: msg.clone(),
                },
            )
            .await,
        );
        return Err(BroomieError::Other(msg));
    }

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
    let req_sem = Arc::new(Semaphore::new(state.max_in_flight_per_client));
    let (out_tx, mut out_rx) = mpsc::channel::<ServerFrame>(256);
    let (push_tx, mut push_rx) = mpsc::channel::<ServerFrame>(PER_CLIENT_PUSH_QUEUE_CAPACITY);
    let conn_shutdown = state.shutdown.child_token();
    let writer_shutdown = conn_shutdown.clone();
    let writer_in_flight = Arc::clone(&in_flight);
    let writer_handle = tokio::spawn(async move {
        let mut failed_reqs: HashSet<u64> = HashSet::new();
        let mut frame_buf: Vec<u8> = Vec::with_capacity(4096);
        let mut out_closed = false;
        let mut push_closed = false;
        loop {
            if out_closed && push_closed {
                break;
            }
            let frame = tokio::select! {
                biased;
                maybe_frame = out_rx.recv(), if !out_closed => match maybe_frame {
                    Some(f) => f,
                    None => {
                        out_closed = true;
                        continue;
                    }
                },
                maybe_push = push_rx.recv(), if !push_closed => match maybe_push {
                    Some(f) => f,
                    None => {
                        push_closed = true;
                        continue;
                    }
                },
                _ = writer_shutdown.cancelled() => {
                    while let Ok(f) = out_rx.try_recv() {
                        let flush = out_rx.is_empty();
                        if write_server_frame_isolated(
                            &mut write_half,
                            &f,
                            &mut failed_reqs,
                            &writer_in_flight,
                            &mut frame_buf,
                            flush,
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
            let flush = out_rx.is_empty() && push_rx.is_empty();
            if write_server_frame_isolated(
                &mut write_half,
                &frame,
                &mut failed_reqs,
                &writer_in_flight,
                &mut frame_buf,
                flush,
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

    let mut subscription =
        ConnectionSubscription::new(Arc::clone(&state.event_bus), &conn_shutdown);
    let mut foreground_tasks = tokio::task::JoinSet::new();
    let mut loop_err: Option<BroomieError> = None;
    loop {
        while let Some(res) = foreground_tasks.try_join_next() {
            log_unexpected_task_join_error("foreground_request", res);
        }
        let next = tokio::select! {
            _ = conn_shutdown.cancelled() => break,
            res = read_frame::<_, ClientFrame>(&mut reader) => match res {
                Ok(opt) => opt,
                Err(err) => {
                    let os_errno = if let BroomieError::Io(ref io_err) = err {
                        io_err.raw_os_error()
                    } else {
                        None
                    };
                    let transport = if cfg!(windows) {
                        "named_pipe"
                    } else {
                        "unix_socket"
                    };
                    tracing::warn!(
                        transport,
                        os_errno,
                        error_code = "IPC_READ",
                        %err,
                        "daemon client read error; closing session"
                    );
                    loop_err = Some(err);
                    break;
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

                let (req_permit, req_cancel) = match try_acquire_in_flight(
                    req_id,
                    &in_flight,
                    &req_sem,
                    &conn_shutdown,
                    &out_tx,
                    state.max_in_flight_per_client,
                )
                .await
                {
                    Ok(Some(pair)) => pair,
                    Ok(None) => continue,
                    Err(()) => break,
                };

                let req_state = Arc::clone(&state);
                let req_out = out_tx.clone();
                let req_map = Arc::clone(&in_flight);
                let interactive_staging =
                    matches!(client_kind, super::ClientKind::Gui | super::ClientKind::Tui);
                let cmd_feature = cmd.feature_context().1;
                let req_span = tracing::info_span!("daemon_req", req_id, cmd = cmd_feature);

                foreground_tasks.spawn(
                    async move {
                        let mutating = is_mutating_command(&cmd);
                        let active_guard = ActiveCommandDropGuard::acquire(
                            Arc::clone(&req_state),
                            mutating,
                            req_permit,
                        );

                        let cancel_check = req_cancel.clone();
                        let inner_state = Arc::clone(&req_state);
                        let inner_out = req_out.clone();
                        let inner_cancel = req_cancel.clone();
                        let inner_span = tracing::Span::current();
                        let inner_handle = tokio::spawn(
                            async move {
                                execute_command_on_server(
                                    &inner_state,
                                    req_id,
                                    *cmd,
                                    interactive_staging,
                                    inner_out,
                                    inner_cancel,
                                )
                                .await
                            }
                            .instrument(inner_span),
                        );
                        let mut abort_guard = AbortHandleOnDrop(Some(inner_handle.abort_handle()));
                        let join_res = inner_handle.await;
                        abort_guard.0 = None;

                        req_map.lock().await.remove(&req_id);
                        drop(active_guard);

                        let done = match join_res {
                            Ok(Ok(())) => ServerFrame::CommandDone {
                                req_id,
                                ok: true,
                                error: None,
                            },
                            Ok(Err(err))
                                if is_cancelled_error(&err) || cancel_check.is_cancelled() =>
                            {
                                ServerFrame::CommandDone {
                                    req_id,
                                    ok: false,
                                    error: Some("operation cancelled".to_string()),
                                }
                            }
                            Ok(Err(err)) => ServerFrame::CommandDone {
                                req_id,
                                ok: false,
                                error: Some(err.to_string()),
                            },
                            Err(join_err) => {
                                tracing::error!(
                                    req_id,
                                    cmd = cmd_feature,
                                    %join_err,
                                    error_code = "DAEMON_CMD_PANIC",
                                    "daemon command task panicked"
                                );
                                ServerFrame::CommandDone {
                                    req_id,
                                    ok: false,
                                    error: Some(format!("daemon command panicked: {join_err}")),
                                }
                            }
                        };
                        drop(req_out.send(done).await);
                    }
                    .instrument(req_span),
                );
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
                let (req_permit, req_cancel) = match try_acquire_in_flight(
                    req_id,
                    &in_flight,
                    &req_sem,
                    &conn_shutdown,
                    &out_tx,
                    state.max_in_flight_per_client,
                )
                .await
                {
                    Ok(Some(pair)) => pair,
                    Ok(None) => continue,
                    Err(()) => break,
                };

                let req_state = Arc::clone(&state);
                let req_out = out_tx.clone();
                let req_map = Arc::clone(&in_flight);

                let req_span = tracing::info_span!("daemon_attach_job", req_id, job_id = %job_id);
                foreground_tasks.spawn(
                    async move {
                        let inner_state = Arc::clone(&req_state);
                        let inner_job_id = job_id.clone();
                        let inner_out = req_out.clone();
                        let inner_cancel = req_cancel.clone();
                        let inner_span = tracing::Span::current();
                        let inner_handle = tokio::spawn(
                            async move {
                                stream_attached_job(
                                    &inner_state,
                                    req_id,
                                    &inner_job_id,
                                    &inner_out,
                                    &inner_cancel,
                                )
                                .await;
                            }
                            .instrument(inner_span),
                        );
                        let mut abort_guard = AbortHandleOnDrop(Some(inner_handle.abort_handle()));
                        let join_res = inner_handle.await;
                        abort_guard.0 = None;

                        req_map.lock().await.remove(&req_id);
                        drop(req_permit);

                        if let Err(join_err) = join_res {
                            tracing::error!(
                                req_id,
                                %job_id,
                                %join_err,
                                error_code = "DAEMON_ATTACH_PANIC",
                                "daemon attach job task panicked"
                            );
                            drop(
                                req_out
                                    .send(ServerFrame::Error {
                                        req_id: Some(req_id),
                                        message: format!(
                                            "daemon attach job task panicked: {join_err}"
                                        ),
                                    })
                                    .await,
                            );
                        }
                    }
                    .instrument(req_span),
                );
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
                graceful: _,
                force,
            } => {
                let busy_jobs = state.jobs.active_jobs();
                let busy_mutating = state.active_mutating_tasks.load(Ordering::SeqCst);
                let (accepted, reason) = if !force && (busy_jobs > 0 || busy_mutating > 0) {
                    (
                        false,
                        format!(
                            "refusing shutdown while {busy_jobs} background job(s) and {busy_mutating} mutating task(s) are active"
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
            ClientFrame::SubscribeEvents { req_id, topics } => {
                let retained = subscription.subscribe(&topics, &push_tx);
                let active_topics = subscription.topics().topics();
                if out_tx
                    .send(ServerFrame::SubscriptionAck {
                        req_id,
                        topics: active_topics,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
                for (seq, event) in retained {
                    if push_tx
                        .try_send(ServerFrame::PushEvent {
                            seq,
                            dropped: 0,
                            event: Box::new((*event).clone()),
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            }
            ClientFrame::UnsubscribeEvents { req_id, topics } => {
                subscription.unsubscribe(&topics, &push_tx);
                let active_topics = subscription.topics().topics();
                if out_tx
                    .send(ServerFrame::SubscriptionAck {
                        req_id,
                        topics: active_topics,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
            ClientFrame::PublishStuckLoopAlerts { req_id, alerts } => {
                const MAX_FORWARDED_ALERTS_PER_FRAME: usize = 64;
                let bounded = &alerts[..alerts.len().min(MAX_FORWARDED_ALERTS_PER_FRAME)];
                let published = state.event_bus.publish_stuck_loop_alerts(bounded);
                if out_tx
                    .send(ServerFrame::AlertsPublished { req_id, published })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }

    drop(subscription);
    drop(push_tx);

    // Cancel any foreground Execute / AttachJob handlers tied to this socket connection,
    // without disturbing detached background jobs in `JobManager`.
    {
        let mut guard = in_flight.lock().await;
        for (_, tok) in guard.drain() {
            tok.cancel();
        }
    }
    conn_shutdown.cancel();
    if tokio::time::timeout(Duration::from_secs(4), async {
        while let Some(res) = foreground_tasks.join_next().await {
            log_unexpected_task_join_error("foreground_request", res);
        }
    })
    .await
    .is_err()
    {
        foreground_tasks.abort_all();
        while let Some(res) = foreground_tasks.join_next().await {
            log_unexpected_task_join_error("foreground_request", res);
        }
    }
    drop(out_tx);
    drop(writer_handle.await);
    match loop_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// Registers a new active `req_id` in `in_flight` if unique and within `max_in_flight`.
/// Returns `Ok(None)` when rejected (already notified client), or `Err(())` if `out_tx` closed.
async fn try_acquire_in_flight(
    req_id: u64,
    in_flight: &Mutex<HashMap<u64, CancellationToken>>,
    req_sem: &Arc<Semaphore>,
    conn_shutdown: &CancellationToken,
    out_tx: &mpsc::Sender<ServerFrame>,
    max_in_flight: usize,
) -> Result<Option<(OwnedSemaphorePermit, CancellationToken)>, ()> {
    enum SlotCheck {
        Acquired(OwnedSemaphorePermit, CancellationToken),
        Duplicate,
        LimitReached,
    }
    let check = {
        let mut guard = in_flight.lock().await;
        match guard.entry(req_id) {
            std::collections::hash_map::Entry::Occupied(_) => SlotCheck::Duplicate,
            std::collections::hash_map::Entry::Vacant(slot) => {
                if let Ok(permit) = req_sem.clone().try_acquire_owned() {
                    let tok = conn_shutdown.child_token();
                    slot.insert(tok.clone());
                    SlotCheck::Acquired(permit, tok)
                } else {
                    SlotCheck::LimitReached
                }
            }
        }
    };
    match check {
        SlotCheck::Acquired(permit, tok) => Ok(Some((permit, tok))),
        SlotCheck::Duplicate => {
            out_tx
                .send(ServerFrame::Error {
                    req_id: Some(req_id),
                    message: format!("duplicate active request id {req_id}"),
                })
                .await
                .map_err(|_| ())?;
            Ok(None)
        }
        SlotCheck::LimitReached => {
            out_tx
                .send(ServerFrame::Error {
                    req_id: Some(req_id),
                    message: format!(
                        "too many concurrent in-flight requests (limit {max_in_flight})"
                    ),
                })
                .await
                .map_err(|_| ())?;
            Ok(None)
        }
    }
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
    frame_buf: &mut Vec<u8>,
    flush: bool,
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

    match write_frame_typed_buf(write_half, frame, frame_buf, flush).await {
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
            match write_frame_typed_buf(write_half, &fallback, frame_buf, flush).await {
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
    interactive_staging: bool,
    out_tx: mpsc::Sender<ServerFrame>,
    cancel: CancellationToken,
) -> Result<(), BroomieError> {
    #[cfg(test)]
    if req_id != 0 && state.panic_execute_req_id.load(Ordering::SeqCst) == req_id {
        panic!("simulated daemon command panic for req_id {req_id}");
    }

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
        CoreCommand::SampleResourcesLite => {
            let snap = state.sample_resources_lite_warm_or_live().await?;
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
            if let CoreCommand::RunCustomDiskHook {
                ref hook_id,
                ref command_template,
                ..
            } = other
            {
                let cfg = state.backend.config();
                let registered = cfg.custom_disk_hooks.iter().find(|h| h.id == *hook_id);
                match registered {
                    Some(hook) if hook.command_template == *command_template => {}
                    Some(_) => {
                        return Err(BroomieError::SafetyViolation(
                            crate::error::SafetyError::InvalidPath {
                                path: std::path::PathBuf::from(hook_id),
                                reason: format!(
                                    "custom disk hook '{hook_id}' command template does not match persisted configuration"
                                ),
                            },
                        ));
                    }
                    None => {
                        return Err(BroomieError::SafetyViolation(
                            crate::error::SafetyError::InvalidPath {
                                path: std::path::PathBuf::from(hook_id),
                                reason: format!(
                                    "custom disk hook '{hook_id}' is not registered in persisted configuration"
                                ),
                            },
                        ));
                    }
                }
            }

            let notify_loops = matches!(
                other,
                CoreCommand::SaveConfig(_)
                    | CoreCommand::UpsertTriggerRule { .. }
                    | CoreCommand::DeleteTriggerRule { .. }
            );
            let (ev_tx, mut ev_rx) = mpsc::channel::<CoreEvent>(64);
            let fwd_out = out_tx.clone();
            let fwd_bus = Arc::clone(&state.event_bus);
            let fwd_handle = tokio::spawn(async move {
                while let Some(event) = ev_rx.recv().await {
                    fwd_bus.observe_core_event(&event);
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

            let res = if interactive_staging
                && let CoreCommand::CleanItems {
                    items,
                    mode,
                    allow_active,
                } = other
            {
                state
                    .backend
                    .cmd_clean_items_with_staging(items, mode, allow_active, true, ev_tx, cancel)
                    .await
            } else {
                state.backend.execute(other, ev_tx, cancel).await
            };
            drop(fwd_handle.await);
            if res.is_ok() && notify_loops {
                state.state_notify.notify_waiters();
            }
            res
        }
    }
}

async fn forward_job_replay_events(
    req_id: u64,
    job_id: &str,
    events: Vec<JobBroadcast>,
    gap: u64,
    last_seq: &mut u64,
    out_tx: &mpsc::Sender<ServerFrame>,
    cancel: &CancellationToken,
) -> bool {
    if gap > 0 {
        let notice = CoreEvent::Error(format!(
            "background job '{job_id}' event stream lagged: {gap} older event(s) evicted before replay"
        ));
        if out_tx
            .send(ServerFrame::JobEvent {
                req_id,
                job_id: job_id.to_string(),
                event: Box::new(notice),
            })
            .await
            .is_err()
        {
            return false;
        }
    }
    for (seq, event) in events {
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
            return false;
        }
        *last_seq = (*last_seq).max(seq);
        if out_tx
            .send(ServerFrame::JobEvent {
                req_id,
                job_id: job_id.to_string(),
                event: Box::new(Arc::unwrap_or_clone(event)),
            })
            .await
            .is_err()
        {
            return false;
        }
    }
    true
}

async fn stream_attached_job(
    state: &ServerState,
    req_id: u64,
    job_id: &str,
    out_tx: &mpsc::Sender<ServerFrame>,
    cancel: &CancellationToken,
) {
    #[cfg(test)]
    if req_id != 0 && state.panic_attach_req_id.load(Ordering::SeqCst) == req_id {
        panic!("simulated daemon attach panic for req_id {req_id}");
    }

    let (info, replay, evicted_before_seq, maybe_rx) =
        match state.jobs.snapshot_for_attach(job_id).await {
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

    let mut last_seq: u64 = 0;
    if !forward_job_replay_events(
        req_id,
        job_id,
        replay,
        evicted_before_seq,
        &mut last_seq,
        out_tx,
        cancel,
    )
    .await
    {
        return;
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
                    Ok((seq, event)) => {
                        if seq <= last_seq {
                            continue;
                        }
                        last_seq = seq;
                        if out_tx
                            .send(ServerFrame::JobEvent {
                                req_id,
                                job_id: job_id.to_string(),
                                event: Box::new(Arc::unwrap_or_clone(event)),
                            })
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(
                            %job_id,
                            skipped,
                            "background job broadcast lagged; replaying retained events"
                        );
                        let Some((missed, gap)) = state.jobs.events_after(job_id, last_seq).await else {
                            drop(
                                out_tx
                                    .send(ServerFrame::Error {
                                        req_id: Some(req_id),
                                        message: format!(
                                            "background job '{job_id}' event stream lagged by {skipped} event(s) and job was pruned"
                                        ),
                                    })
                                    .await,
                            );
                            return;
                        };
                        if !forward_job_replay_events(
                            req_id,
                            job_id,
                            missed,
                            gap,
                            &mut last_seq,
                            out_tx,
                            cancel,
                        )
                        .await
                        {
                            return;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        if let Some((missed, gap)) = state.jobs.events_after(job_id, last_seq).await
                            && !forward_job_replay_events(
                                req_id,
                                job_id,
                                missed,
                                gap,
                                &mut last_seq,
                                out_tx,
                                cancel,
                            )
                            .await
                        {
                            return;
                        }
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

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::config::BroomieConfig;
    #[cfg(unix)]
    use crate::daemon::protocol::ClientKind;
    use broomie_platform::{LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths};
    use tempfile::TempDir;

    fn test_server_state(
        tmp: &TempDir,
        max_clients: usize,
        max_in_flight: usize,
        max_jobs: usize,
    ) -> Arc<ServerState> {
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let paths = StandardPaths::for_home(home);
        let profile = PlatformProfile {
            os: OsKind::Linux(LinuxDistro::Arch),
            arch: "x86_64".to_string(),
            hostname: "server-unit-test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        let backend = Arc::new(
            RealCoreBackend::with_context(profile, paths, BroomieConfig::default(), None)
                .expect("backend"),
        );
        let state_notify = Arc::new(Notify::new());
        Arc::new(ServerState {
            backend,
            config: DaemonServerConfig {
                endpoint: DaemonEndpoint {
                    socket_path: tmp.path().join("test.sock"),
                    lock_path: tmp.path().join("test.lock"),
                },
                idle_timeout_secs: None,
                embed_sentinel: false,
                headless: false,
            },
            idle_duration: None,
            started_at: Instant::now(),
            connected_clients: AtomicUsize::new(0),
            active_commands: AtomicUsize::new(0),
            active_mutating_tasks: AtomicUsize::new(0),
            warm_telemetry_ready: AtomicBool::new(false),
            warm_resource: RwLock::new(None),
            warm_hardware: RwLock::new(None),
            client_semaphore: Arc::new(Semaphore::new(max_clients)),
            max_clients,
            max_in_flight_per_client: max_in_flight,
            jobs: Arc::new(JobManager::with_limit(Arc::clone(&state_notify), max_jobs)),
            event_bus: Arc::new(DaemonEventBus::default()),
            state_notify,
            shutdown: CancellationToken::new(),
            panic_execute_req_id: AtomicU64::new(0),
            panic_attach_req_id: AtomicU64::new(0),
        })
    }

    async fn insert_synthetic_running_job(
        state: &ServerState,
        job_id: &str,
    ) -> (broadcast::Sender<JobBroadcast>, CancellationToken) {
        let (tx, _rx) = broadcast::channel::<JobBroadcast>(256);
        let cancel = state.shutdown.child_token();
        let mut guard = state.jobs.inner.lock().await;
        guard.jobs.insert(
            job_id.to_string(),
            JobEntry {
                info: BackgroundJobInfo {
                    job_id: job_id.to_string(),
                    label: "synthetic".to_string(),
                    state: BackgroundJobState::Running,
                    started_at: Utc::now(),
                    finished_at: None,
                    event_count: 0,
                    error: None,
                    dedup_key: None,
                },
                events: VecDeque::new(),
                evicted_before_seq: 0,
                tx: Some(tx.clone()),
                cancel: cancel.clone(),
            },
        );
        guard.order.push_back(job_id.to_string());
        state.jobs.active_count.fetch_add(1, Ordering::SeqCst);
        (tx, cancel)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn core27_read_frame_error_cleans_up_in_flight_and_writer() {
        let tmp = TempDir::new().expect("tempdir");
        let state = test_server_state(&tmp, 8, 8, 8);
        let (_job_tx, job_cancel) = insert_synthetic_running_job(&state, "job-hang").await;

        let (srv_sock, cli_sock) = tokio::net::UnixStream::pair().expect("pair");
        let conn_state = Arc::clone(&state);
        let conn_task = tokio::spawn(async move {
            handle_client_connection(DaemonStream::Unix(srv_sock), conn_state).await
        });

        let (r, mut w) = tokio::io::split(cli_sock);
        let mut reader = BufReader::new(r);
        write_frame(
            &mut w,
            &ClientFrame::Hello {
                protocol_version: DAEMON_PROTOCOL_VERSION,
                binary_version: "0.1.0".to_string(),
                build_id: build_id().to_string(),
                client_kind: ClientKind::Cli,
                storage_schema_version: None,
            },
        )
        .await
        .expect("send hello");
        let welcome = read_frame::<_, ServerFrame>(&mut reader)
            .await
            .expect("read welcome")
            .expect("welcome");
        assert!(matches!(welcome, ServerFrame::Welcome { .. }));

        // Attach to the synthetic running job so `in_flight` holds an active task.
        write_frame(
            &mut w,
            &ClientFrame::AttachJob {
                req_id: 7,
                job_id: "job-hang".to_string(),
            },
        )
        .await
        .expect("send attach");

        // Wait until the AttachJob handler is live (it will stay open while job-hang is Running).
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Send a malformed NDJSON line to trigger a `read_frame` error on the server.
        w.write_all(b"{invalid-json-frame\n")
            .await
            .expect("write invalid frame");
        w.flush().await.expect("flush");

        // The server must break to its cleanup block: cancel `in_flight`, shut down writer, and exit.
        let conn_res = tokio::time::timeout(Duration::from_secs(2), conn_task)
            .await
            .expect("connection task must exit cleanly")
            .expect("join");
        assert!(conn_res.is_err(), "malformed frame must return error");

        // Client reader must observe EOF (or CommandDone("detached") followed by EOF) because writer_handle joined & shut down write half.
        loop {
            match tokio::time::timeout(
                Duration::from_secs(2),
                read_frame::<_, ServerFrame>(&mut reader),
            )
            .await
            .expect("read until eof")
            {
                Ok(None) => break,
                Ok(Some(ServerFrame::CommandDone {
                    req_id: 7,
                    ok: false,
                    ..
                })) => continue,
                Ok(Some(other)) => panic!("unexpected frame during teardown: {other:?}"),
                Err(e) => panic!("unexpected read error waiting for EOF: {e}"),
            }
        }
        // Job itself was detached, not cancelled.
        assert!(!job_cancel.is_cancelled());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn core29_duplicate_active_req_id_and_per_client_limit_rejected_without_clobbering() {
        let tmp = TempDir::new().expect("tempdir");
        let state = test_server_state(&tmp, 8, 1, 8);
        let (_job_tx, _job_cancel) = insert_synthetic_running_job(&state, "job-hold").await;

        let (srv_sock, cli_sock) = tokio::net::UnixStream::pair().expect("pair");
        let conn_state = Arc::clone(&state);
        let conn_task = tokio::spawn(async move {
            handle_client_connection(DaemonStream::Unix(srv_sock), conn_state).await
        });

        let (r, mut w) = tokio::io::split(cli_sock);
        let mut reader = BufReader::new(r);
        write_frame(
            &mut w,
            &ClientFrame::Hello {
                protocol_version: DAEMON_PROTOCOL_VERSION,
                binary_version: "0.1.0".to_string(),
                build_id: build_id().to_string(),
                client_kind: ClientKind::Cli,
                storage_schema_version: None,
            },
        )
        .await
        .expect("hello");
        assert!(matches!(
            read_frame::<_, ServerFrame>(&mut reader)
                .await
                .expect("welcome"),
            Some(ServerFrame::Welcome { .. })
        ));

        // 1. Occupy slot with req_id = 11 (`AttachJob`).
        write_frame(
            &mut w,
            &ClientFrame::AttachJob {
                req_id: 11,
                job_id: "job-hold".to_string(),
            },
        )
        .await
        .expect("attach 11");
        tokio::time::sleep(Duration::from_millis(20)).await;

        // 2. Duplicate active req_id = 11 must be rejected with ServerFrame::Error without replacing req 11.
        write_frame(
            &mut w,
            &ClientFrame::Execute {
                req_id: 11,
                cmd: Box::new(CoreCommand::DetectPlatform),
            },
        )
        .await
        .expect("dup 11");
        let dup_reply = read_frame::<_, ServerFrame>(&mut reader)
            .await
            .expect("dup reply")
            .expect("frame");
        assert!(
            matches!(
                dup_reply,
                ServerFrame::Error {
                    req_id: Some(11),
                    ref message,
                } if message.contains("duplicate active request id")
            ),
            "expected duplicate req_id error, got {dup_reply:?}"
        );

        // 3. New req_id = 12 exceeds max_in_flight_per_client = 1 -> rejected with ServerFrame::Error.
        write_frame(
            &mut w,
            &ClientFrame::Execute {
                req_id: 12,
                cmd: Box::new(CoreCommand::DetectPlatform),
            },
        )
        .await
        .expect("limit 12");
        let limit_reply = read_frame::<_, ServerFrame>(&mut reader)
            .await
            .expect("limit reply")
            .expect("frame");
        assert!(
            matches!(
                limit_reply,
                ServerFrame::Error {
                    req_id: Some(12),
                    ref message,
                } if message.contains("too many concurrent in-flight requests")
            ),
            "expected in-flight limit error, got {limit_reply:?}"
        );

        // 4. Original req_id = 11 is still intact and cancellable!
        write_frame(&mut w, &ClientFrame::Cancel { req_id: 11 })
            .await
            .expect("cancel 11");
        let cancel_reply = read_frame::<_, ServerFrame>(&mut reader)
            .await
            .expect("cancel reply")
            .expect("frame");
        assert!(matches!(
            cancel_reply,
            ServerFrame::CommandDone {
                req_id: 11,
                ok: false,
                ..
            }
        ));

        // 5. After req 11 completes, req 12 now succeeds.
        tokio::time::sleep(Duration::from_millis(20)).await;
        write_frame(
            &mut w,
            &ClientFrame::Execute {
                req_id: 12,
                cmd: Box::new(CoreCommand::DetectPlatform),
            },
        )
        .await
        .expect("exec 12");
        let ev_frame = read_frame::<_, ServerFrame>(&mut reader)
            .await
            .expect("ev 12")
            .expect("frame");
        assert!(matches!(ev_frame, ServerFrame::Event { req_id: 12, .. }));
        let done_frame = read_frame::<_, ServerFrame>(&mut reader)
            .await
            .expect("done 12")
            .expect("frame");
        assert!(matches!(
            done_frame,
            ServerFrame::CommandDone {
                req_id: 12,
                ok: true,
                ..
            }
        ));

        drop(w);
        drop(reader);
        conn_task.await.expect("join").expect("clean eof");
    }

    #[tokio::test]
    async fn core39_stream_attached_job_replays_lagged_events_and_surfaces_eviction_gap() {
        let tmp = TempDir::new().expect("tempdir");
        let state = test_server_state(&tmp, 8, 8, 8);

        async fn push_synthetic_event(
            state: &ServerState,
            job_id: &str,
            tx: &broadcast::Sender<JobBroadcast>,
            seq: u64,
            prefix: &str,
        ) {
            let ev = Arc::new(CoreEvent::ScanProgress {
                module_id: format!("{prefix}-{seq}"),
                scanned_files: seq,
                found_bytes: seq * 10,
            });
            {
                let mut guard = state.jobs.inner.lock().await;
                let entry = guard.jobs.get_mut(job_id).expect("entry");
                entry.info.event_count = seq as usize;
                entry.push_retained_event(seq, Arc::clone(&ev));
            }
            drop(tx.send((seq, ev)));
        }

        // Case A: Broadcast buffer (256) overflows while `out_tx_a` is backpressured,
        // so all 300 events still fit within MAX_BUFFERED_JOB_EVENTS (4096) and must be replayed with zero loss.
        let (tx_a, _cancel_a) = insert_synthetic_running_job(&state, "job-lag-replay").await;
        let (out_tx_a, mut out_rx_a) = mpsc::channel::<ServerFrame>(1);
        let cancel_a = CancellationToken::new();
        let state_a = Arc::clone(&state);
        let attach_task_a = tokio::spawn(async move {
            stream_attached_job(&state_a, 1, "job-lag-replay", &out_tx_a, &cancel_a).await;
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        for seq in 1u64..=300 {
            push_synthetic_event(&state, "job-lag-replay", &tx_a, seq, "m").await;
        }
        {
            let mut guard = state.jobs.inner.lock().await;
            let entry = guard.jobs.get_mut("job-lag-replay").expect("entry");
            entry.info.state = BackgroundJobState::Completed;
            entry.info.finished_at = Some(Utc::now());
            entry.tx = None;
        }
        drop(tx_a);

        let mut received_seqs = Vec::new();
        let mut saw_done_a = false;
        while let Some(frame) = out_rx_a.recv().await {
            match frame {
                ServerFrame::JobEvent { event, .. } => {
                    if let CoreEvent::ScanProgress { scanned_files, .. } = *event {
                        received_seqs.push(scanned_files);
                    }
                }
                ServerFrame::JobDone { .. } => saw_done_a = true,
                other => panic!("unexpected frame in lag replay: {other:?}"),
            }
        }
        attach_task_a.await.expect("attach task a");
        assert!(saw_done_a);
        assert_eq!(received_seqs, (1u64..=300).collect::<Vec<_>>());

        // Case B: More than MAX_BUFFERED_JOB_EVENTS (4096) occur while `out_tx_b` is backpressured
        // -> explicit lag gap event must be surfaced before replaying remaining retained events.
        let (tx_b, _cancel_b) = insert_synthetic_running_job(&state, "job-lag-gap").await;
        let (out_tx_b, mut out_rx_b) = mpsc::channel::<ServerFrame>(1);
        let cancel_b = CancellationToken::new();
        let state_b = Arc::clone(&state);
        let attach_task_b = tokio::spawn(async move {
            stream_attached_job(&state_b, 2, "job-lag-gap", &out_tx_b, &cancel_b).await;
        });
        tokio::time::sleep(Duration::from_millis(20)).await;

        let total_b = (MAX_BUFFERED_JOB_EVENTS as u64) + 100;
        for seq in 1u64..=total_b {
            push_synthetic_event(&state, "job-lag-gap", &tx_b, seq, "g").await;
        }
        {
            let mut guard = state.jobs.inner.lock().await;
            let entry = guard.jobs.get_mut("job-lag-gap").expect("entry");
            entry.info.state = BackgroundJobState::Completed;
            entry.info.finished_at = Some(Utc::now());
            entry.tx = None;
        }
        drop(tx_b);

        let mut saw_lag_notice = false;
        let mut saw_done_b = false;
        while let Some(frame) = out_rx_b.recv().await {
            match frame {
                ServerFrame::JobEvent { event, .. } => {
                    if let CoreEvent::Error(msg) = *event
                        && msg.contains("event stream lagged")
                    {
                        saw_lag_notice = true;
                    }
                }
                ServerFrame::JobDone { .. } => saw_done_b = true,
                other => panic!("unexpected frame in lag gap: {other:?}"),
            }
        }
        attach_task_b.await.expect("attach task b");
        assert!(saw_lag_notice, "expected eviction lag notice on >4096 lag");
        assert!(saw_done_b);
    }

    #[test]
    fn trim_finished_job_events_caps_non_progress_events_and_bumps_evicted_before_seq() {
        let mut events = VecDeque::new();
        let total = (MAX_RETAINED_FINISHED_JOB_EVENTS as u64) + 25;
        for seq in 1u64..=total {
            events.push_back((seq, Arc::new(CoreEvent::Error(format!("err-{seq}")))));
        }
        let mut evicted_before_seq = 0u64;
        trim_finished_job_events(&mut events, &mut evicted_before_seq);
        assert_eq!(events.len(), MAX_RETAINED_FINISHED_JOB_EVENTS);
        assert_eq!(evicted_before_seq, 25);
        assert_eq!(events.front().map(|(seq, _)| *seq), Some(26));
        assert_eq!(events.back().map(|(seq, _)| *seq), Some(total));
    }

    #[tokio::test]
    async fn attach_after_trim_evicts_non_progress_events_emits_lag_notice() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = test_server_state(&tmp, 4, 2, 4);
        let job_id = "job-evicted-attach";
        let total = (MAX_RETAINED_FINISHED_JOB_EVENTS as u64) + 17;
        {
            let mut guard = state.jobs.inner.lock().await;
            let mut events = VecDeque::new();
            for seq in 1u64..=total {
                events.push_back((seq, Arc::new(CoreEvent::Error(format!("err-{seq}")))));
            }
            let mut evicted_before_seq = 0u64;
            trim_finished_job_events(&mut events, &mut evicted_before_seq);
            assert_eq!(evicted_before_seq, 17);
            let entry = JobEntry {
                info: BackgroundJobInfo {
                    job_id: job_id.to_string(),
                    label: "evicted attach".to_string(),
                    state: BackgroundJobState::Completed,
                    event_count: total as usize,
                    started_at: Utc::now(),
                    finished_at: Some(Utc::now()),
                    error: None,
                    dedup_key: None,
                },
                cancel: CancellationToken::new(),
                tx: None,
                events,
                evicted_before_seq,
            };
            guard.order.push_back(job_id.to_string());
            guard.jobs.insert(job_id.to_string(), entry);
        }

        let (out_tx, mut out_rx) = mpsc::channel(MAX_RETAINED_FINISHED_JOB_EVENTS + 16);
        let cancel = CancellationToken::new();
        stream_attached_job(&state, 42, job_id, &out_tx, &cancel).await;
        drop(out_tx);

        let mut saw_lag_notice = false;
        let mut saw_first_retained = false;
        let mut saw_done = false;
        while let Some(frame) = out_rx.recv().await {
            match frame {
                ServerFrame::JobEvent { event, .. } => match *event {
                    CoreEvent::Error(msg)
                        if msg.contains("event stream lagged")
                            && msg.contains("17 older event(s)") =>
                    {
                        saw_lag_notice = true;
                    }
                    CoreEvent::Error(msg) if msg == "err-18" => {
                        assert!(saw_lag_notice, "lag notice must precede replayed events");
                        saw_first_retained = true;
                    }
                    _ => {}
                },
                ServerFrame::JobDone { .. } => saw_done = true,
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        assert!(
            saw_lag_notice,
            "attaching after non-progress eviction must emit a lag notice"
        );
        assert!(saw_first_retained, "expected first retained event err-18");
        assert!(saw_done, "expected JobDone frame");
    }

    #[tokio::test]
    async fn daemon_submit_job_deduplicates_running_same_scanner_and_allows_rerun_after_finish() {
        use std::sync::atomic::AtomicUsize;

        struct BarrierBackend {
            profile: broomie_platform::PlatformProfile,
            paths: broomie_platform::StandardPaths,
            exec_count: AtomicUsize,
            started_notify: Arc<Notify>,
            release_notify: Arc<Notify>,
        }

        #[async_trait::async_trait]
        impl CoreBackend for BarrierBackend {
            async fn execute(
                &self,
                _cmd: CoreCommand,
                _events: mpsc::Sender<CoreEvent>,
                cancel: CancellationToken,
            ) -> Result<(), BroomieError> {
                self.exec_count.fetch_add(1, Ordering::SeqCst);
                self.started_notify.notify_waiters();
                tokio::select! {
                    () = self.release_notify.notified() => Ok(()),
                    () = cancel.cancelled() => Err(BroomieError::Cancelled),
                }
            }

            fn profile(&self) -> broomie_platform::PlatformProfile {
                self.profile.clone()
            }

            fn config(&self) -> crate::config::BroomieConfig {
                crate::config::BroomieConfig::default()
            }

            fn paths(&self) -> broomie_platform::StandardPaths {
                self.paths.clone()
            }
        }

        let tmp = TempDir::new().expect("tempdir");
        let base_state = test_server_state(&tmp, 8, 8, 2);
        let started_notify = Arc::new(Notify::new());
        let release_notify = Arc::new(Notify::new());
        let backend = Arc::new(BarrierBackend {
            profile: base_state.backend.profile(),
            paths: base_state.backend.paths(),
            exec_count: AtomicUsize::new(0),
            started_notify: Arc::clone(&started_notify),
            release_notify: Arc::clone(&release_notify),
        });
        let state_notify = Arc::new(Notify::new());
        let jobs = Arc::new(JobManager::with_limit(Arc::clone(&state_notify), 1));
        let shutdown = CancellationToken::new();

        let disk_cmd = || CoreCommand::ScanDisk {
            root: tmp.path().to_path_buf(),
            max_depth: Some(1),
        };

        // 1. Submit ScanDisk -> allocates job-1 and runs in-flight.
        let started_wait = started_notify.notified();
        let job1 = jobs
            .submit(
                Arc::clone(&backend),
                "Disk Scan".to_string(),
                disk_cmd(),
                shutdown.clone(),
            )
            .await
            .expect("first submit");
        assert_eq!(job1.job_id, "job-1");
        assert_eq!(job1.state, BackgroundJobState::Running);
        assert_eq!(job1.dedup_key.as_deref(), Some("scan.disk_tree"));
        assert_eq!(jobs.active_jobs(), 1);
        tokio::time::timeout(Duration::from_secs(2), started_wait)
            .await
            .expect("job-1 must start executing");
        assert_eq!(backend.exec_count.load(Ordering::SeqCst), 1);

        // 2. Re-submit ScanDisk while job-1 is Running (even with max_active_jobs == 1):
        // must return the exact same job-1 without consuming a permit, incrementing next_seq,
        // cancelling job-1, or spawning a duplicate execution.
        let dup = jobs
            .submit(
                Arc::clone(&backend),
                "Disk Scan Duplicate".to_string(),
                disk_cmd(),
                shutdown.clone(),
            )
            .await
            .expect("duplicate submit returns running job");
        assert_eq!(dup.job_id, job1.job_id);
        assert_eq!(dup.dedup_key.as_deref(), Some("scan.disk_tree"));
        assert_eq!(jobs.active_jobs(), 1);
        assert_eq!(jobs.list_jobs().await.len(), 1);
        assert_eq!(backend.exec_count.load(Ordering::SeqCst), 1);

        // 3. Release job-1 and wait until it completes cleanly.
        let done_wait = state_notify.notified();
        release_notify.notify_waiters();
        tokio::time::timeout(Duration::from_secs(2), done_wait)
            .await
            .expect("job-1 completion notification");
        let job1_after = jobs.get_info("job-1").await.expect("job-1 retained");
        assert_eq!(job1_after.state, BackgroundJobState::Completed);
        assert_eq!(jobs.active_jobs(), 0);

        // 4. After completion, submitting ScanDisk again creates a fresh job-2.
        let started_wait_2 = started_notify.notified();
        let job2 = jobs
            .submit(
                Arc::clone(&backend),
                "Disk Scan Rerun".to_string(),
                disk_cmd(),
                shutdown.clone(),
            )
            .await
            .expect("rerun after completion");
        assert_eq!(job2.job_id, "job-2");
        assert_eq!(job2.state, BackgroundJobState::Running);
        assert_eq!(job2.dedup_key.as_deref(), Some("scan.disk_tree"));
        assert_eq!(jobs.active_jobs(), 1);
        assert_eq!(jobs.list_jobs().await.len(), 2);
        tokio::time::timeout(Duration::from_secs(2), started_wait_2)
            .await
            .expect("job-2 must start executing");
        assert_eq!(backend.exec_count.load(Ordering::SeqCst), 2);

        // 5. Cancel job-2, wait for completion, then verify ScanDisk can be submitted once more (job-3).
        let cancel_wait = state_notify.notified();
        assert!(jobs.cancel_job("job-2").await);
        tokio::time::timeout(Duration::from_secs(2), cancel_wait)
            .await
            .expect("job-2 cancel notification");
        let job2_after = jobs.get_info("job-2").await.expect("job-2 retained");
        assert_eq!(job2_after.state, BackgroundJobState::Cancelled);
        assert_eq!(jobs.active_jobs(), 0);

        let started_wait_3 = started_notify.notified();
        let job3 = jobs
            .submit(
                Arc::clone(&backend),
                "Disk Scan After Cancel".to_string(),
                disk_cmd(),
                shutdown,
            )
            .await
            .expect("rerun after cancel");
        assert_eq!(job3.job_id, "job-3");
        tokio::time::timeout(Duration::from_secs(2), started_wait_3)
            .await
            .expect("job-3 must start executing");
        release_notify.notify_waiters();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn non_graceful_non_force_shutdown_refused_while_mutating_task_active() {
        let tmp = TempDir::new().expect("tempdir");
        let state = test_server_state(&tmp, 8, 8, 8);
        state.active_mutating_tasks.store(1, Ordering::SeqCst);

        let (srv_sock, cli_sock) = tokio::net::UnixStream::pair().expect("pair");
        let server_state = Arc::clone(&state);
        let server_handle = tokio::spawn(async move {
            handle_client_connection(DaemonStream::Unix(srv_sock), server_state).await
        });

        let (read_half, mut write_half) = tokio::io::split(cli_sock);
        let mut reader = BufReader::new(read_half);

        write_frame(
            &mut write_half,
            &ClientFrame::Hello {
                protocol_version: DAEMON_PROTOCOL_VERSION,
                binary_version: "0.1.0".to_string(),
                build_id: build_id().to_string(),
                client_kind: ClientKind::Cli,
                storage_schema_version: None,
            },
        )
        .await
        .expect("send hello");

        let welcome = read_frame::<_, ServerFrame>(&mut reader)
            .await
            .expect("read welcome")
            .expect("welcome present");
        assert!(matches!(welcome, ServerFrame::Welcome { .. }));

        write_frame(
            &mut write_half,
            &ClientFrame::DaemonShutdown {
                req_id: 1,
                graceful: false,
                force: false,
            },
        )
        .await
        .expect("send non-graceful non-force shutdown");

        let ack1 = read_frame::<_, ServerFrame>(&mut reader)
            .await
            .expect("read ack1")
            .expect("ack1 present");
        assert!(
            matches!(
                ack1,
                ServerFrame::ShutdownAck {
                    req_id: 1,
                    accepted: false,
                    ..
                }
            ),
            "graceful=false, force=false must be refused while busy: {ack1:?}"
        );
        assert!(!state.shutdown.is_cancelled());

        write_frame(
            &mut write_half,
            &ClientFrame::DaemonShutdown {
                req_id: 2,
                graceful: false,
                force: true,
            },
        )
        .await
        .expect("send forced shutdown");

        let ack2 = read_frame::<_, ServerFrame>(&mut reader)
            .await
            .expect("read ack2")
            .expect("ack2 present");
        assert!(
            matches!(
                ack2,
                ServerFrame::ShutdownAck {
                    req_id: 2,
                    accepted: true,
                    ..
                }
            ),
            "force=true must accept shutdown: {ack2:?}"
        );
        assert!(state.shutdown.is_cancelled());
        drop(write_half);
        drop(server_handle.await);
    }

    #[tokio::test]
    async fn headless_daemon_is_persistent_with_zero_clients_and_sweeps_unlocked_volumes() {
        #[cfg(unix)]
        let tmp = tempfile::tempdir_in("/tmp").expect("short socket directory");
        #[cfg(windows)]
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = test_server_state(&tmp, 4, 4, 4);
        assert!(!state.config.headless);

        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        // A test must never bind the developer's per-user daemon endpoint.
        #[cfg(unix)]
        let ep = DaemonEndpoint {
            socket_path: tmp.path().join("sock/daemon.sock"),
            lock_path: tmp.path().join("sock/daemon.lock"),
        };
        #[cfg(windows)]
        let ep = DaemonEndpoint {
            socket_path: std::path::PathBuf::from(format!(
                r"\\.\pipe\broomie-test-headless-{}-{}",
                std::process::id(),
                tmp.path()
                    .file_name()
                    .expect("tempdir name")
                    .to_string_lossy()
            )),
            lock_path: state.config.endpoint.lock_path.clone(),
        };
        let backend = Arc::new(
            crate::engine::RealCoreBackend::with_context(
                crate::platform::PlatformProfile::detect(),
                paths,
                crate::config::BroomieConfig::default(),
                None,
            )
            .expect("backend"),
        );
        let srv = DaemonServer::bind_with_options(
            DaemonServerConfig {
                endpoint: ep,
                idle_timeout_secs: Some(30),
                embed_sentinel: false,
                headless: true,
            },
            backend,
            Some(Duration::from_millis(50)),
            CancellationToken::new(),
        )
        .await
        .expect("bind headless daemon");
        assert!(
            srv.state.is_persistent(),
            "headless=true must keep daemon persistent without idle exit"
        );
        assert!(has_clients_or_persistent(&srv.state));
        assert_eq!(srv.state.backend.sweep_expired_unlocked_volumes(), 0);
    }

    #[test]
    fn periodic_network_anomaly_loop_requires_sentinel_or_headless_not_just_clients() {
        #[cfg(unix)]
        let tmp = tempfile::tempdir_in("/tmp").expect("short socket directory");
        #[cfg(windows)]
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = test_server_state(&tmp, 4, 4, 4);
        state.connected_clients.store(3, Ordering::SeqCst);
        assert!(
            !should_run_periodic_network_anomaly_loop(&state.config),
            "connected GUI/TUI clients alone must NOT trigger 5s background network anomaly polling"
        );

        let mut sentinel_cfg = state.config.clone();
        sentinel_cfg.embed_sentinel = true;
        assert!(should_run_periodic_network_anomaly_loop(&sentinel_cfg));

        let mut headless_cfg = state.config.clone();
        headless_cfg.headless = true;
        assert!(should_run_periodic_network_anomaly_loop(&headless_cfg));
    }

    #[tokio::test]
    async fn server_sample_resources_lite_does_not_overwrite_warm_full_cache() {
        #[cfg(unix)]
        let tmp = tempfile::tempdir_in("/tmp").expect("short socket directory");
        #[cfg(windows)]
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = test_server_state(&tmp, 4, 4, 4);

        let lite = state
            .sample_resources_lite_warm_or_live()
            .await
            .expect("lite warm sample");
        assert!(lite.top_processes.is_empty());

        let full = state
            .sample_resources_warm_or_live()
            .await
            .expect("full warm sample must not return cached lite snapshot");
        assert!(!full.top_processes.is_empty());
    }

    #[test]
    fn core14_finished_job_trims_progress_noise_and_clears_older_heavy_buffers() {
        let mut events = VecDeque::new();
        for seq in 1u64..=200 {
            events.push_back((
                seq,
                Arc::new(CoreEvent::ScanProgress {
                    module_id: format!("m-{seq}"),
                    scanned_files: seq,
                    found_bytes: seq * 10,
                }),
            ));
        }
        events.push_back((201, Arc::new(CoreEvent::Error("terminal note".to_string()))));

        let mut evicted_before_seq = 0u64;
        trim_finished_job_events(&mut events, &mut evicted_before_seq);
        assert_eq!(evicted_before_seq, 0);
        assert!(events.len() <= MAX_RETAINED_FINISHED_JOB_EVENTS);
        assert!(
            events
                .iter()
                .any(|(seq, ev)| *seq == 201 && matches!(ev.as_ref(), CoreEvent::Error(_))),
            "non-progress terminal event must be preserved"
        );

        let base = Utc::now();
        let mut inner = JobManagerInner::default();
        for idx in 1..=8usize {
            let job_id = format!("job-{idx}");
            let mut evs = VecDeque::new();
            evs.push_back((1, Arc::new(CoreEvent::Error(format!("done-{idx}")))));
            // `job-1` started earliest (`order_idx = 0`) but finished LAST (simulating a long
            // scan finishing after 7 shorter jobs); it must retain its replay events while the
            // earliest-finished short jobs release theirs.
            let finished_at = if idx == 1 {
                base + chrono::Duration::seconds(100)
            } else {
                base + chrono::Duration::seconds(idx as i64)
            };
            inner.jobs.insert(
                job_id.clone(),
                JobEntry {
                    info: BackgroundJobInfo {
                        job_id: job_id.clone(),
                        label: job_id.clone(),
                        state: BackgroundJobState::Completed,
                        started_at: base,
                        finished_at: Some(finished_at),
                        event_count: 1,
                        error: None,
                        dedup_key: None,
                    },
                    events: evs,
                    evicted_before_seq: 0,
                    tx: None,
                    cancel: CancellationToken::new(),
                },
            );
            inner.order.push_back(job_id);
        }

        prune_finished_jobs_locked(&mut inner);
        assert_eq!(
            inner.jobs.len(),
            8,
            "all 8 finished job infos stay retained"
        );
        // Most recently finished 4 jobs: job-1 (t+100), job-8 (t+8), job-7 (t+7), job-6 (t+6).
        for idx in [1usize, 6, 7, 8] {
            assert_eq!(
                inner.jobs[&format!("job-{idx}")].events.len(),
                1,
                "recently finished job-{idx} must retain replay events"
            );
        }
        // Earlier-finished jobs: job-2..=job-5 must release heavy event buffers and record eviction.
        for idx in 2..=5usize {
            let pruned = &inner.jobs[&format!("job-{idx}")];
            assert!(
                pruned.events.is_empty(),
                "older finished job-{idx} must release heavy event buffers"
            );
            assert_eq!(
                pruned.evicted_before_seq, 1,
                "pruned finished job-{idx} must record evicted_before_seq"
            );
        }
    }

    #[tokio::test]
    async fn core14_trimmed_finished_job_reports_zero_eviction_gap_for_slow_subscriber() {
        let tmp = TempDir::new().expect("tempdir");
        let state = test_server_state(&tmp, 8, 8, 8);
        let (tx, _cancel) = insert_synthetic_running_job(&state, "job-trimmed-replay").await;

        let (out_tx, mut out_rx) = mpsc::channel::<ServerFrame>(1);
        let cancel = CancellationToken::new();
        let state_bg = Arc::clone(&state);
        let attach_task = tokio::spawn(async move {
            stream_attached_job(&state_bg, 7, "job-trimmed-replay", &out_tx, &cancel).await;
        });
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Emit 300 transient ScanProgress events (> 256 broadcast capacity, < 4096 ring cap)
        // followed by a non-progress terminal event, then finish and trim progress noise.
        for seq in 1u64..=300 {
            let ev = Arc::new(CoreEvent::ScanProgress {
                module_id: format!("m-{seq}"),
                scanned_files: seq,
                found_bytes: seq * 10,
            });
            {
                let mut guard = state.jobs.inner.lock().await;
                let entry = guard.jobs.get_mut("job-trimmed-replay").expect("entry");
                entry.info.event_count = seq as usize;
                entry.push_retained_event(seq, Arc::clone(&ev));
            }
            drop(tx.send((seq, ev)));
        }
        let terminal_ev = Arc::new(CoreEvent::HiddenSpaceInsightsReady(Vec::new()));
        {
            let mut guard = state.jobs.inner.lock().await;
            let entry = guard.jobs.get_mut("job-trimmed-replay").expect("entry");
            entry.info.event_count = 301;
            entry.push_retained_event(301, Arc::clone(&terminal_ev));
            entry.info.state = BackgroundJobState::Completed;
            entry.info.finished_at = Some(Utc::now());
            entry.tx = None;
            trim_finished_job_events(&mut entry.events, &mut entry.evicted_before_seq);
        }
        drop(tx.send((301, terminal_ev)));
        drop(tx);

        // Directly verify events_after reports gap == 0 even though events.front().seq > 11.
        let (missed, gap) = state
            .jobs
            .events_after("job-trimmed-replay", 10)
            .await
            .expect("job retained");
        assert_eq!(
            gap, 0,
            "trimmed progress noise must NOT report an eviction gap"
        );
        assert!(
            missed.iter().any(|(seq, ev)| {
                *seq == 301 && matches!(ev.as_ref(), CoreEvent::HiddenSpaceInsightsReady(_))
            }),
            "non-progress terminal event must remain replayable after trim"
        );

        let mut saw_lag_error = false;
        let mut saw_terminal = false;
        let mut saw_done = false;
        while let Some(frame) = out_rx.recv().await {
            match frame {
                ServerFrame::JobEvent { event, .. } => match *event {
                    CoreEvent::Error(msg) if msg.contains("event stream lagged") => {
                        saw_lag_error = true;
                    }
                    CoreEvent::HiddenSpaceInsightsReady(_) => {
                        saw_terminal = true;
                    }
                    _ => {}
                },
                ServerFrame::JobDone { .. } => saw_done = true,
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        attach_task.await.expect("attach task");
        assert!(
            !saw_lag_error,
            "slow subscriber replaying a trimmed finished job must NOT receive spurious lag error"
        );
        assert!(saw_terminal, "subscriber must still receive ScanComplete");
        assert!(saw_done, "subscriber must receive JobDone");
    }

    #[tokio::test]
    async fn active_command_drop_guard_releases_counters_on_abort_and_panic() {
        #[cfg(unix)]
        let tmp = tempfile::tempdir_in("/tmp").expect("short tempdir");
        #[cfg(windows)]
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = test_server_state(&tmp, 4, 2, 4);
        let req_sem = Arc::new(Semaphore::new(2));

        // 1. Aborting an in-flight mutating command task must never leak counters.
        let mut foreground_tasks = tokio::task::JoinSet::new();
        let started = Arc::new(Notify::new());
        let started_bg = Arc::clone(&started);
        let permit = Arc::clone(&req_sem)
            .try_acquire_owned()
            .expect("acquire permit");
        let state_bg = Arc::clone(&state);
        foreground_tasks.spawn(async move {
            let _guard = ActiveCommandDropGuard::acquire(state_bg, true, permit);
            started_bg.notify_one();
            std::future::pending::<()>().await;
        });

        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .expect("mutating task started");
        assert_eq!(state.active_commands.load(Ordering::SeqCst), 1);
        assert_eq!(state.active_mutating_tasks.load(Ordering::SeqCst), 1);
        assert!(!state.is_idle());
        assert_eq!(req_sem.available_permits(), 1);

        let idle_notified = state.state_notify.notified();
        foreground_tasks.abort_all();
        while foreground_tasks.join_next().await.is_some() {}
        tokio::time::timeout(Duration::from_secs(2), idle_notified)
            .await
            .expect("abort must notify state waiters");

        assert_eq!(state.active_commands.load(Ordering::SeqCst), 0);
        assert_eq!(state.active_mutating_tasks.load(Ordering::SeqCst), 0);
        assert!(state.is_idle());
        assert_eq!(req_sem.available_permits(), 2);

        // 2. Panicking inside an in-flight mutating command task must also unwind counters cleanly.
        let panic_permit = Arc::clone(&req_sem)
            .try_acquire_owned()
            .expect("acquire panic permit");
        let state_panic = Arc::clone(&state);
        let panic_notified = state.state_notify.notified();
        foreground_tasks.spawn(async move {
            let _guard = ActiveCommandDropGuard::acquire(state_panic, true, panic_permit);
            panic!("simulated command panic");
        });
        while let Some(res) = foreground_tasks.join_next().await {
            assert!(res.is_err(), "panic task must join as Err");
        }
        tokio::time::timeout(Duration::from_secs(2), panic_notified)
            .await
            .expect("panic unwind must notify state waiters");
        assert_eq!(state.active_commands.load(Ordering::SeqCst), 0);
        assert_eq!(state.active_mutating_tasks.load(Ordering::SeqCst), 0);
        assert!(state.is_idle());
        assert_eq!(req_sem.available_permits(), 2);
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn panicking_execute_and_attach_send_terminal_error_log_diagnostic_and_keep_session_usable()
     {
        use tracing_subscriber::prelude::*;

        use crate::diagnostics::{
            DiagnosticCategory, DiagnosticLevel, DiagnosticLogStore, TracingDiagnosticLayer,
        };

        let store = Arc::new(DiagnosticLogStore::new(64));
        let subscriber =
            tracing_subscriber::registry().with(TracingDiagnosticLayer::with_store(store.clone()));
        let _sub_guard = tracing::subscriber::set_default(subscriber);

        let tmp = TempDir::new().expect("tempdir");
        // Use max_in_flight = 1 so any leaked `in_flight` entry or permit would immediately
        // reject the follow-up request with "too many concurrent in-flight requests".
        let state = test_server_state(&tmp, 8, 1, 8);
        state.panic_execute_req_id.store(41, Ordering::SeqCst);
        state.panic_attach_req_id.store(42, Ordering::SeqCst);

        let (srv_sock, cli_sock) = tokio::net::UnixStream::pair().expect("pair");
        let conn_state = Arc::clone(&state);
        let conn_task = tokio::spawn(async move {
            handle_client_connection(DaemonStream::Unix(srv_sock), conn_state).await
        });

        let (r, mut w) = tokio::io::split(cli_sock);
        let mut reader = BufReader::new(r);
        write_frame(
            &mut w,
            &ClientFrame::Hello {
                protocol_version: DAEMON_PROTOCOL_VERSION,
                binary_version: "0.1.0".to_string(),
                build_id: build_id().to_string(),
                client_kind: ClientKind::Gui,
                storage_schema_version: None,
            },
        )
        .await
        .expect("send hello");
        assert!(matches!(
            read_frame::<_, ServerFrame>(&mut reader)
                .await
                .expect("read welcome"),
            Some(ServerFrame::Welcome { .. })
        ));

        // 1. Panicking Execute (mutating command) must return CommandDone { ok: false, error: Some(...) }.
        write_frame(
            &mut w,
            &ClientFrame::Execute {
                req_id: 41,
                cmd: Box::new(CoreCommand::SaveConfig(Box::default())),
            },
        )
        .await
        .expect("send panicking execute");

        let done_41 = tokio::time::timeout(
            Duration::from_secs(2),
            read_frame::<_, ServerFrame>(&mut reader),
        )
        .await
        .expect("panicking execute must never hang")
        .expect("read frame")
        .expect("CommandDone frame");
        assert!(
            matches!(
                done_41,
                ServerFrame::CommandDone {
                    req_id: 41,
                    ok: false,
                    error: Some(ref msg),
                } if msg.contains("daemon command panicked")
            ),
            "expected panic CommandDone, got {done_41:?}"
        );
        assert_eq!(state.active_commands.load(Ordering::SeqCst), 0);
        assert_eq!(state.active_mutating_tasks.load(Ordering::SeqCst), 0);

        // 2. Reusing the exact same req_id (41) succeeds, proving `in_flight` and semaphore permit were cleaned.
        state.panic_execute_req_id.store(0, Ordering::SeqCst);
        write_frame(
            &mut w,
            &ClientFrame::Execute {
                req_id: 41,
                cmd: Box::new(CoreCommand::DetectPlatform),
            },
        )
        .await
        .expect("send follow-up execute");

        let ev_41 = tokio::time::timeout(
            Duration::from_secs(2),
            read_frame::<_, ServerFrame>(&mut reader),
        )
        .await
        .expect("follow-up event")
        .expect("read frame")
        .expect("Event frame");
        assert!(matches!(ev_41, ServerFrame::Event { req_id: 41, .. }));
        let ok_41 = tokio::time::timeout(
            Duration::from_secs(2),
            read_frame::<_, ServerFrame>(&mut reader),
        )
        .await
        .expect("follow-up done")
        .expect("read frame")
        .expect("CommandDone frame");
        assert!(matches!(
            ok_41,
            ServerFrame::CommandDone {
                req_id: 41,
                ok: true,
                error: None,
            }
        ));

        // 3. Panicking AttachJob must return ServerFrame::Error, clean `in_flight`, and keep session usable.
        write_frame(
            &mut w,
            &ClientFrame::AttachJob {
                req_id: 42,
                job_id: "job-panic".to_string(),
            },
        )
        .await
        .expect("send panicking attach");

        let err_42 = tokio::time::timeout(
            Duration::from_secs(2),
            read_frame::<_, ServerFrame>(&mut reader),
        )
        .await
        .expect("panicking attach must never hang")
        .expect("read frame")
        .expect("Error frame");
        assert!(
            matches!(
                err_42,
                ServerFrame::Error {
                    req_id: Some(42),
                    ref message,
                } if message.contains("daemon attach job task panicked")
            ),
            "expected panic Error frame, got {err_42:?}"
        );

        // Follow-up command after AttachJob panic succeeds.
        write_frame(
            &mut w,
            &ClientFrame::Execute {
                req_id: 42,
                cmd: Box::new(CoreCommand::DetectPlatform),
            },
        )
        .await
        .expect("send post-attach execute");
        assert!(matches!(
            tokio::time::timeout(
                Duration::from_secs(2),
                read_frame::<_, ServerFrame>(&mut reader),
            )
            .await
            .expect("post-attach event")
            .expect("read frame"),
            Some(ServerFrame::Event { req_id: 42, .. })
        ));
        assert!(matches!(
            tokio::time::timeout(
                Duration::from_secs(2),
                read_frame::<_, ServerFrame>(&mut reader),
            )
            .await
            .expect("post-attach done")
            .expect("read frame"),
            Some(ServerFrame::CommandDone {
                req_id: 42,
                ok: true,
                error: None,
            })
        ));

        drop(w);
        drop(reader);
        conn_task.await.expect("join").expect("clean eof");

        let diags = store.snapshot();
        assert!(
            diags.iter().any(|e| {
                e.level == DiagnosticLevel::Error
                    && e.category == DiagnosticCategory::Daemon
                    && e.error_code.as_deref() == Some("DAEMON_CMD_PANIC")
                    && e.message.contains("daemon command task panicked")
            }),
            "expected DAEMON_CMD_PANIC diagnostic, got: {diags:?}"
        );
        assert!(
            diags.iter().any(|e| {
                e.level == DiagnosticLevel::Error
                    && e.category == DiagnosticCategory::Daemon
                    && e.error_code.as_deref() == Some("DAEMON_ATTACH_PANIC")
                    && e.message.contains("daemon attach job task panicked")
            }),
            "expected DAEMON_ATTACH_PANIC diagnostic, got: {diags:?}"
        );
    }
}
