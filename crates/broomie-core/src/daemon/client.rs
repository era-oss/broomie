use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock, Weak};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use broomie_platform::{
    PlatformProfile, ProcessInspector, ProcessSignaler, SignalKind, StandardPaths,
};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, OnceCell, broadcast, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::agent_ingest::StuckLoopAlert;
use crate::config::BroomieConfig;
use crate::daemon::protocol::{
    BackgroundJobInfo, ClientFrame, ClientKind, DAEMON_PROTOCOL_VERSION, DaemonPushEvent,
    DaemonStatusInfo, DaemonTopic, DaemonTopicSet, FrameWriteError, ServerFrame, read_frame,
    write_frame, write_frame_typed_buf,
};
use crate::daemon::pubsub::DAEMON_EVENT_BUS_CAPACITY;
#[cfg(unix)]
use crate::daemon::transport::ensure_secure_socket_dir;
use crate::daemon::transport::{
    DaemonEndpoint, DaemonLock, DaemonStream, connect_stream, remove_stale_socket_if_dead,
    resolve_daemon_endpoint, spawn_detached_daemon, spawn_detached_gui_daemon_pid,
};
use crate::daemon::{
    BROOMIE_DAEMON_CHILD_ENV, BROOMIE_NO_DAEMON_ENV, DEFAULT_DAEMON_IDLE_TIMEOUT_SECS,
    GUI_DAEMON_CHILD_ARG, build_id, startup_exe,
};
use crate::engine::RealCoreBackend;
use crate::error::BroomieError;
use crate::events::{
    BackendMode, BackendRuntimeInfo, CoreBackend, CoreCommand, CoreEvent, DaemonControl,
};

const POST_CANCEL_DONE_GRACE: Duration = Duration::from_secs(2);

enum PendingWaitOutcome<T> {
    Completed(Result<T, PendingTerminalError>),
    CancelGraceTimedOut,
}

async fn await_pending_response_with_cancel<T>(
    conn: &Arc<DaemonConnection>,
    req_id: u64,
    done_rx: oneshot::Receiver<Result<T, PendingTerminalError>>,
    cancel: &CancellationToken,
    closed_err_msg: &'static str,
    post_cancel_grace: Duration,
) -> PendingWaitOutcome<T> {
    tokio::pin!(done_rx);
    tokio::select! {
        biased;
        recv = &mut done_rx => PendingWaitOutcome::Completed(match recv {
            Ok(terminal) => terminal,
            Err(_) => Err(PendingTerminalError::ConnectionLost(
                closed_err_msg.to_string(),
            )),
        }),
        _ = cancel.cancelled() => {
            // Notify the daemon to cancel this request, then race `done_rx` against a short
            // post-cancel grace timeout so a wedged or legacy daemon cannot strand the client.
            let grace_res = tokio::time::timeout(post_cancel_grace, async {
                drop(
                    conn.write_tx
                        .send(OutboundClientFrame {
                            frame: ClientFrame::Cancel { req_id },
                            dispatched_to_socket: None,
                        })
                        .await,
                );
                done_rx.await
            })
            .await;

            match grace_res {
                Ok(Ok(terminal)) => PendingWaitOutcome::Completed(terminal),
                Ok(Err(_)) => PendingWaitOutcome::Completed(Err(
                    PendingTerminalError::ConnectionLost(closed_err_msg.to_string()),
                )),
                Err(_) => {
                    let removed = conn.pending.lock().await.remove(&req_id).is_some();
                    tracing::warn!(
                        req_id,
                        removed,
                        grace_ms = post_cancel_grace.as_millis() as u64,
                        error_code = "IPC_CANCEL_GRACE_TIMEOUT",
                        "daemon did not acknowledge cancellation within grace period; unblocking client request"
                    );
                    PendingWaitOutcome::CancelGraceTimedOut
                }
            }
        }
    }
}

/// Configuration for connecting to or auto-spawning a Broomie daemon.
#[derive(Debug, Clone)]
pub struct DaemonClientConfig {
    pub endpoint: DaemonEndpoint,
    pub client_kind: ClientKind,
    pub auto_spawn: bool,
    pub idle_timeout_secs: Option<u64>,
    pub spawn_exe: Option<PathBuf>,
    pub connect_timeout: Duration,
}

impl DaemonClientConfig {
    /// Creates a client configuration with default auto-spawn, 300s idle timeout, and 3s readiness timeout.
    pub fn new(endpoint: DaemonEndpoint, client_kind: ClientKind) -> Self {
        Self {
            endpoint,
            client_kind,
            auto_spawn: true,
            idle_timeout_secs: Some(DEFAULT_DAEMON_IDLE_TIMEOUT_SECS),
            spawn_exe: None,
            connect_timeout: Duration::from_secs(3),
        }
    }
}

const FAILURE_BACKOFF_SCHEDULE_MS: &[u64] = &[250, 500, 1_000, 2_000, 5_000, 15_000];
const DEFAULT_FLAP_WINDOW: Duration = Duration::from_secs(15);
const DEFAULT_FLAP_THRESHOLD: usize = 5;
const DEFAULT_CIRCUIT_OPEN_DURATION: Duration = Duration::from_secs(15);
const BUILD_MISMATCH_COOLDOWN: Duration = Duration::from_secs(60);

/// Returns `true` when `cmd` is strictly idempotent and side-effect-free so a mid-flight IPC
/// disconnect after sending the command may safely retry it once on a recovered connection.
///
/// Mutating commands and SQLite-session-creating recovery scans (`StartRecoveryScan`,
/// `ScanLostPartition`) always return `false`. Exhaustive match (no wildcard) guarantees every
/// new [`CoreCommand`] variant is explicitly classified.
#[must_use]
pub fn is_idempotent_retryable_command(cmd: &CoreCommand) -> bool {
    cmd.command_policy().idempotent_retryable
}

#[derive(Debug)]
enum PendingTerminalError {
    CommandOrServer(BroomieError),
    RejectedBeforeWrite(String),
    ConnectionLost(String),
}

impl From<PendingTerminalError> for BroomieError {
    fn from(err: PendingTerminalError) -> Self {
        match err {
            PendingTerminalError::CommandOrServer(e) => e,
            PendingTerminalError::RejectedBeforeWrite(msg)
            | PendingTerminalError::ConnectionLost(msg) => Self::Other(msg),
        }
    }
}

const DAEMON_EVENT_FWD_CAPACITY: usize = 512;

enum PendingRequest {
    Execute {
        events: mpsc::Sender<CoreEvent>,
        done: oneshot::Sender<Result<(), PendingTerminalError>>,
    },
    AttachJob {
        events: mpsc::Sender<CoreEvent>,
        done: oneshot::Sender<Result<BackgroundJobInfo, PendingTerminalError>>,
    },
    Single(oneshot::Sender<Result<ServerFrame, PendingTerminalError>>),
}

struct PendingEntry {
    kind: PendingRequest,
    cmd_feature: &'static str,
}

const fn ipc_transport_label() -> &'static str {
    if cfg!(windows) {
        "named_pipe"
    } else {
        "unix_socket"
    }
}

fn client_frame_label(frame: &ClientFrame) -> &'static str {
    match frame {
        ClientFrame::Hello { .. } => "Daemon -> Hello",
        ClientFrame::Execute { cmd, .. } => cmd.feature_context().1,
        ClientFrame::Cancel { .. } => "Daemon -> Cancel",
        ClientFrame::SubmitJob { cmd, .. } => cmd.feature_context().1,
        ClientFrame::ListJobs { .. } => "Daemon -> ListJobs",
        ClientFrame::AttachJob { .. } => "Daemon -> AttachJob",
        ClientFrame::CancelJob { .. } => "Daemon -> CancelJob",
        ClientFrame::DaemonStatus { .. } => "Daemon -> DaemonStatus",
        ClientFrame::DaemonShutdown { .. } => "Daemon -> DaemonShutdown",
        ClientFrame::SubscribeEvents { .. } => "Daemon -> SubscribeEvents",
        ClientFrame::UnsubscribeEvents { .. } => "Daemon -> UnsubscribeEvents",
        ClientFrame::PublishStuckLoopAlerts { .. } => "Daemon -> PublishStuckLoopAlerts",
    }
}

fn extract_io_os_errno(err: &BroomieError) -> Option<i32> {
    if let BroomieError::Io(io_err) = err {
        io_err.raw_os_error()
    } else {
        None
    }
}

fn format_in_flight_summary(pending: &HashMap<u64, PendingEntry>) -> String {
    if pending.is_empty() {
        return "none".to_string();
    }
    let mut items: Vec<(u64, &'static str)> = pending
        .iter()
        .map(|(&req_id, entry)| (req_id, entry.cmd_feature))
        .collect();
    items.sort_by_key(|(req_id, _)| *req_id);
    items
        .into_iter()
        .take(4)
        .map(|(req_id, feat)| format!("{req_id}:{feat}"))
        .collect::<Vec<_>>()
        .join(", ")
}

struct OutboundClientFrame {
    frame: ClientFrame,
    dispatched_to_socket: Option<Arc<AtomicBool>>,
}

struct AbortOnDrop<T>(Option<tokio::task::JoinHandle<T>>);

impl<T> AbortOnDrop<T> {
    fn new(handle: tokio::task::JoinHandle<T>) -> Self {
        Self(Some(handle))
    }

    async fn finish(mut self) -> Result<T, tokio::task::JoinError> {
        if let Some(handle) = self.0.take() {
            handle.await
        } else {
            std::future::pending().await
        }
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

type SharedDaemonSpawner = Arc<dyn Fn(&DaemonEndpoint) -> Result<(), BroomieError> + Send + Sync>;

#[derive(Clone, Copy)]
pub struct RecoveryTimings {
    pub flap_window: Duration,
    pub flap_threshold: usize,
    pub circuit_open_duration: Duration,
    pub backoff_ms: &'static [u64],
}

impl Default for RecoveryTimings {
    fn default() -> Self {
        Self {
            flap_window: DEFAULT_FLAP_WINDOW,
            flap_threshold: DEFAULT_FLAP_THRESHOLD,
            circuit_open_duration: DEFAULT_CIRCUIT_OPEN_DURATION,
            backoff_ms: FAILURE_BACKOFF_SCHEDULE_MS,
        }
    }
}

#[derive(Clone)]
struct RecoveryPolicy {
    client_config: DaemonClientConfig,
    expected_build_id: String,
    allow_local_fallback: bool,
    spawner: Option<SharedDaemonSpawner>,
    spawned_gui_daemon_pid: Option<Arc<AtomicU32>>,
}

impl RecoveryPolicy {
    fn existing(endpoint: &DaemonEndpoint, client_kind: ClientKind, build_id: String) -> Self {
        let mut client_config = DaemonClientConfig::new(endpoint.clone(), client_kind);
        client_config.auto_spawn = false;
        Self {
            client_config,
            expected_build_id: build_id,
            allow_local_fallback: false,
            spawner: None,
            spawned_gui_daemon_pid: None,
        }
    }
}

struct DaemonConnection {
    generation: u64,
    daemon_pid: u32,
    daemon_build_id: String,
    base_uptime_secs: u64,
    connected_at: Instant,
    persistent: bool,
    socket_path: String,
    known_active_jobs: Arc<AtomicUsize>,
    next_req_id: AtomicU64,
    write_tx: mpsc::Sender<OutboundClientFrame>,
    pending: Arc<Mutex<HashMap<u64, PendingEntry>>>,
    closed: CancellationToken,
}

enum ConnectionSlot {
    Connected(Arc<DaemonConnection>),
    LocalFallback {
        reason: String,
        since: Instant,
        explicit_shutdown: bool,
    },
    Disconnected {
        explicit_shutdown: bool,
    },
}

#[derive(Clone)]
enum ConnectionAction {
    Connected(Arc<DaemonConnection>),
    LocalFallback,
}

#[derive(Clone)]
enum ReconnectFailure {
    BuildMismatch {
        running_build_id: String,
        client_build_id: String,
        active_jobs: usize,
        active_mutating_tasks: usize,
    },
    Io(std::io::ErrorKind, String),
    NotFound(String),
    Other(String),
}

impl ReconnectFailure {
    fn from_error(err: &BroomieError) -> Self {
        match err {
            BroomieError::DaemonBuildMismatch {
                running_build_id,
                client_build_id,
                active_jobs,
                active_mutating_tasks,
            } => Self::BuildMismatch {
                running_build_id: running_build_id.clone(),
                client_build_id: client_build_id.clone(),
                active_jobs: *active_jobs,
                active_mutating_tasks: *active_mutating_tasks,
            },
            BroomieError::Io(io_err) => Self::Io(io_err.kind(), io_err.to_string()),
            BroomieError::NotFound(msg) => Self::NotFound(msg.clone()),
            other => Self::Other(other.to_string()),
        }
    }

    fn into_error(self) -> BroomieError {
        match self {
            Self::Other(msg) => BroomieError::Other(msg),
            Self::BuildMismatch {
                running_build_id,
                client_build_id,
                active_jobs,
                active_mutating_tasks,
            } => BroomieError::DaemonBuildMismatch {
                running_build_id,
                client_build_id,
                active_jobs,
                active_mutating_tasks,
            },
            Self::Io(kind, msg) => BroomieError::Io(std::io::Error::new(kind, msg)),
            Self::NotFound(msg) => BroomieError::NotFound(msg),
        }
    }
}

struct ReconnectThrottle {
    timings: RecoveryTimings,
    consecutive_failures: u32,
    cooldown_until: Option<Instant>,
    recent_reconnects: VecDeque<Instant>,
    circuit_open_until: Option<Instant>,
    explicit_shutdown: bool,
}

impl ReconnectThrottle {
    fn new(timings: RecoveryTimings) -> Self {
        Self {
            timings,
            consecutive_failures: 0,
            cooldown_until: None,
            recent_reconnects: VecDeque::new(),
            circuit_open_until: None,
            explicit_shutdown: false,
        }
    }

    fn prune_recent(&mut self, now: Instant) {
        while let Some(&front) = self.recent_reconnects.front() {
            if now.saturating_duration_since(front) > self.timings.flap_window {
                self.recent_reconnects.pop_front();
            } else {
                break;
            }
        }
    }

    fn check_ready_for_reconnect(
        &mut self,
        now: Instant,
        count_flap_from_drop: bool,
    ) -> Result<(), &'static str> {
        if self.explicit_shutdown {
            return Err("daemon was explicitly shut down");
        }
        if let Some(until) = self.circuit_open_until {
            if now < until {
                return Err("daemon reconnect circuit breaker cooldown active");
            }
            self.circuit_open_until = None;
            self.recent_reconnects.clear();
        }
        if let Some(until) = self.cooldown_until {
            if now < until {
                return Err("daemon reconnect failure backoff cooldown active");
            }
            self.cooldown_until = None;
        }
        if count_flap_from_drop {
            self.prune_recent(now);
            if self.recent_reconnects.len() >= self.timings.flap_threshold {
                self.circuit_open_until = Some(now + self.timings.circuit_open_duration);
                tracing::warn!(
                    reconnects_in_window = self.recent_reconnects.len(),
                    cooldown_secs = self.timings.circuit_open_duration.as_secs(),
                    "daemon IPC reconnect flap breaker opened"
                );
                return Err("daemon reconnect flap circuit breaker opened");
            }
        }
        Ok(())
    }

    fn record_success(&mut self, now: Instant, is_recovery: bool) {
        self.consecutive_failures = 0;
        self.cooldown_until = None;
        self.circuit_open_until = None;
        if is_recovery {
            self.prune_recent(now);
            self.recent_reconnects.push_back(now);
        }
    }

    fn record_failure(&mut self, now: Instant, err: &BroomieError) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let delay = if matches!(err, BroomieError::DaemonBuildMismatch { .. }) {
            BUILD_MISMATCH_COOLDOWN
        } else {
            let idx = (self.consecutive_failures as usize)
                .saturating_sub(1)
                .min(self.timings.backoff_ms.len().saturating_sub(1));
            Duration::from_millis(self.timings.backoff_ms[idx])
        };
        self.cooldown_until = Some(now + delay);
    }
}

struct ClearReconnectJoinGuard {
    session: Arc<DaemonSessionManager>,
}

impl Drop for ClearReconnectJoinGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.session.reconnect_join.lock() {
            *g = None;
        }
    }
}

type ReconnectJoinRx = watch::Receiver<Option<Result<ConnectionAction, ReconnectFailure>>>;

struct DaemonSessionManager {
    policy: RecoveryPolicy,
    profile: PlatformProfile,
    paths: StandardPaths,
    config: Arc<RwLock<BroomieConfig>>,
    backend_shutdown: CancellationToken,
    last_daemon_pid: AtomicU32,
    last_daemon_build_id: RwLock<String>,
    next_generation: AtomicU64,
    slot: Arc<RwLock<ConnectionSlot>>,
    throttle: StdMutex<ReconnectThrottle>,
    reconnect_join: StdMutex<Option<ReconnectJoinRx>>,
    reconnect_exec_lock: Mutex<()>,
    local_elevation_backend: Arc<OnceCell<(Arc<RealCoreBackend>, bool, bool)>>,
    local_in_ram_recovery_sessions: Arc<StdMutex<HashSet<String>>>,
    push_tx: broadcast::Sender<DaemonPushEvent>,
    subscribed_topics: Arc<StdMutex<DaemonTopicSet>>,
}

struct RawStreamHandshake {
    reader: BufReader<tokio::io::ReadHalf<DaemonStream>>,
    write_half: tokio::io::WriteHalf<DaemonStream>,
    snapshot: WelcomeSnapshot,
    protocol_version: u32,
    active_jobs: usize,
    active_mutating_tasks: usize,
}

fn mark_connection_disconnected(slot_weak: &Weak<RwLock<ConnectionSlot>>, generation: u64) {
    let Some(slot_lock) = slot_weak.upgrade() else {
        return;
    };
    if let Ok(mut guard) = slot_lock.write()
        && let ConnectionSlot::Connected(ref conn) = *guard
        && conn.generation == generation
    {
        *guard = ConnectionSlot::Disconnected {
            explicit_shutdown: false,
        };
    }
}

impl DaemonSessionManager {
    fn from_raw_handshake(raw: RawStreamHandshake, policy: RecoveryPolicy) -> Arc<Self> {
        let profile = raw.snapshot.profile.clone();
        let paths = raw.snapshot.paths.clone();
        let config = Arc::new(RwLock::new(raw.snapshot.config.clone()));
        let pid = raw.snapshot.pid;
        let build = raw.snapshot.build_id.clone();
        let session = Arc::new(Self {
            policy,
            profile,
            paths,
            config,
            backend_shutdown: CancellationToken::new(),
            last_daemon_pid: AtomicU32::new(pid),
            last_daemon_build_id: RwLock::new(build),
            next_generation: AtomicU64::new(1),
            slot: Arc::new(RwLock::new(ConnectionSlot::Disconnected {
                explicit_shutdown: false,
            })),
            throttle: StdMutex::new(ReconnectThrottle::new(RecoveryTimings::default())),
            reconnect_join: StdMutex::new(None),
            reconnect_exec_lock: Mutex::new(()),
            local_elevation_backend: Arc::new(OnceCell::new()),
            local_in_ram_recovery_sessions: Arc::new(StdMutex::new(HashSet::new())),
            push_tx: broadcast::channel(DAEMON_EVENT_BUS_CAPACITY).0,
            subscribed_topics: Arc::new(StdMutex::new(DaemonTopicSet::EMPTY)),
        });
        let conn = session.install_handshake_connection(raw);
        if let Ok(mut guard) = session.slot.write() {
            *guard = ConnectionSlot::Connected(conn);
        }
        session
    }

    fn install_handshake_connection(&self, raw: RawStreamHandshake) -> Arc<DaemonConnection> {
        let generation = self.next_generation.fetch_add(1, Ordering::SeqCst);
        let snapshot = raw.snapshot;
        let daemon_pid = snapshot.pid;
        let known_active_jobs = Arc::new(AtomicUsize::new(snapshot.active_jobs));
        let pending: Arc<Mutex<HashMap<u64, PendingEntry>>> = Arc::new(Mutex::new(HashMap::new()));
        let (write_tx, mut write_rx) = mpsc::channel::<OutboundClientFrame>(256);
        let closed = self.backend_shutdown.child_token();

        let mut write_half = raw.write_half;
        let writer_shutdown = closed.clone();
        let writer_pending = Arc::clone(&pending);
        let writer_slot = Arc::downgrade(&self.slot);
        tokio::spawn(async move {
            let mut frame_buf: Vec<u8> = Vec::with_capacity(4096);
            loop {
                tokio::select! {
                    _ = writer_shutdown.cancelled() => break,
                    maybe_item = write_rx.recv() => {
                        let Some(item) = maybe_item else { break; };
                        let req_id_opt = item.frame.req_id();
                        let cmd_feature = client_frame_label(&item.frame);
                        if let Some(ref flag) = item.dispatched_to_socket {
                            flag.store(true, Ordering::Release);
                        }
                        let flush = write_rx.is_empty();
                        match write_frame_typed_buf(&mut write_half, &item.frame, &mut frame_buf, flush).await {
                            Ok(()) => {}
                            Err(FrameWriteError::RejectedBeforeWrite(reason)) => {
                                tracing::warn!(
                                    generation,
                                    daemon_pid,
                                    transport = ipc_transport_label(),
                                    req_id = ?req_id_opt,
                                    cmd_feature,
                                    error_code = "IPC_WRITE_REJECTED",
                                    %reason,
                                    "daemon client frame rejected before write; failing only the originating request"
                                );
                                if let Some(req_id) = req_id_opt {
                                    fail_single_pending(
                                        &writer_pending,
                                        req_id,
                                        PendingTerminalError::RejectedBeforeWrite(reason),
                                    )
                                    .await;
                                }
                            }
                            Err(FrameWriteError::Transport(io_err)) => {
                                tracing::warn!(
                                    generation,
                                    daemon_pid,
                                    transport = ipc_transport_label(),
                                    req_id = ?req_id_opt,
                                    cmd_feature,
                                    os_errno = io_err.raw_os_error(),
                                    io_kind = ?io_err.kind(),
                                    error_code = "IPC_WRITE",
                                    %io_err,
                                    "daemon client IPC transport write error"
                                );
                                break;
                            }
                        }
                    }
                }
            }
            writer_shutdown.cancel();
            fail_all_pending(&writer_pending, "daemon IPC writer closed").await;
            mark_connection_disconnected(&writer_slot, generation);
            drop(write_half.shutdown().await);
        });

        let mut reader = raw.reader;
        let reader_pending = Arc::clone(&pending);
        let reader_cfg = Arc::clone(&self.config);
        let reader_jobs = Arc::clone(&known_active_jobs);
        let reader_in_ram = Arc::clone(&self.local_in_ram_recovery_sessions);
        let reader_local_backend = Arc::clone(&self.local_elevation_backend);
        let reader_push_tx = self.push_tx.clone();
        let reader_shutdown = closed.clone();
        let reader_slot = Arc::downgrade(&self.slot);
        tokio::spawn(async move {
            loop {
                let frame_res = tokio::select! {
                    _ = reader_shutdown.cancelled() => break,
                    res = read_frame::<_, ServerFrame>(&mut reader) => res,
                };
                match frame_res {
                    Ok(Some(frame)) => {
                        dispatch_server_frame(
                            frame,
                            &reader_pending,
                            &reader_cfg,
                            &reader_jobs,
                            &reader_in_ram,
                            &reader_local_backend,
                            &reader_push_tx,
                        )
                        .await;
                    }
                    Ok(None) => {
                        tracing::debug!(
                            generation,
                            daemon_pid,
                            "daemon IPC connection closed (EOF)"
                        );
                        break;
                    }
                    Err(err) => {
                        let in_flight = {
                            let guard = reader_pending.lock().await;
                            format_in_flight_summary(&guard)
                        };
                        tracing::warn!(
                            generation,
                            daemon_pid,
                            transport = ipc_transport_label(),
                            %in_flight,
                            os_errno = extract_io_os_errno(&err),
                            error_code = "IPC_READ",
                            %err,
                            "daemon IPC reader error"
                        );
                        break;
                    }
                }
            }
            reader_shutdown.cancel();
            fail_all_pending(&reader_pending, "daemon IPC connection closed").await;
            mark_connection_disconnected(&reader_slot, generation);
        });

        self.last_daemon_pid.store(snapshot.pid, Ordering::SeqCst);
        if let Ok(mut b) = self.last_daemon_build_id.write() {
            *b = snapshot.build_id.clone();
        }
        if let Ok(mut cfg_w) = self.config.write() {
            *cfg_w = snapshot.config.clone();
        }
        if let Some((local, _, _)) = self.local_elevation_backend.get() {
            local.update_config_in_memory(snapshot.config);
        }

        let conn = Arc::new(DaemonConnection {
            generation,
            daemon_pid: snapshot.pid,
            daemon_build_id: snapshot.build_id,
            base_uptime_secs: snapshot.uptime_secs,
            connected_at: Instant::now(),
            persistent: snapshot.persistent,
            socket_path: snapshot.socket_path,
            known_active_jobs,
            next_req_id: AtomicU64::new(1),
            write_tx,
            pending,
            closed,
        });

        // Restore active Pub/Sub subscriptions automatically after an IPC reconnect.
        if let Ok(guard) = self.subscribed_topics.lock()
            && !guard.is_empty()
        {
            let topics = guard.topics();
            let req_id = conn.next_req_id.fetch_add(1, Ordering::SeqCst);
            drop(conn.write_tx.try_send(OutboundClientFrame {
                frame: ClientFrame::SubscribeEvents { req_id, topics },
                dispatched_to_socket: None,
            }));
        }

        conn
    }

    fn current_connected(&self) -> Option<Arc<DaemonConnection>> {
        let guard = self.slot.read().ok()?;
        match &*guard {
            ConnectionSlot::Connected(conn) if !conn.closed.is_cancelled() => {
                Some(Arc::clone(conn))
            }
            _ => None,
        }
    }

    fn is_explicitly_shutdown(&self) -> bool {
        if let Ok(t) = self.throttle.lock()
            && t.explicit_shutdown
        {
            return true;
        }
        matches!(
            self.slot.read().ok().as_deref(),
            Some(
                ConnectionSlot::Disconnected {
                    explicit_shutdown: true
                } | ConnectionSlot::LocalFallback {
                    explicit_shutdown: true,
                    ..
                }
            )
        )
    }

    fn mark_explicit_shutdown(&self, close_existing: Option<&Arc<DaemonConnection>>) {
        if let Ok(mut t) = self.throttle.lock() {
            t.explicit_shutdown = true;
        }
        if let Ok(mut guard) = self.slot.write() {
            *guard = if self.policy.allow_local_fallback {
                ConnectionSlot::LocalFallback {
                    reason: "daemon was explicitly shut down".to_string(),
                    since: Instant::now(),
                    explicit_shutdown: true,
                }
            } else {
                ConnectionSlot::Disconnected {
                    explicit_shutdown: true,
                }
            };
        }
        if let Some(conn) = close_existing {
            conn.closed.cancel();
        }
    }

    fn local_fallback_error(&self, prefix: &str) -> BroomieError {
        if let Ok(guard) = self.slot.read()
            && let ConnectionSlot::LocalFallback { reason, since, .. } = &*guard
        {
            return BroomieError::Other(format!(
                "{prefix} ({reason}; fallback_age_secs={})",
                since.elapsed().as_secs()
            ));
        }
        BroomieError::Other(prefix.to_string())
    }

    fn enter_fallback_or_disconnected(&self, reason: String) -> ConnectionAction {
        if let Ok(mut guard) = self.slot.write() {
            let explicit = matches!(
                *guard,
                ConnectionSlot::Disconnected {
                    explicit_shutdown: true
                } | ConnectionSlot::LocalFallback {
                    explicit_shutdown: true,
                    ..
                }
            );
            *guard = if self.policy.allow_local_fallback {
                ConnectionSlot::LocalFallback {
                    reason,
                    since: Instant::now(),
                    explicit_shutdown: explicit,
                }
            } else {
                ConnectionSlot::Disconnected {
                    explicit_shutdown: explicit,
                }
            };
        }
        ConnectionAction::LocalFallback
    }

    fn fast_check_slot(
        &self,
        failed_generation: Option<u64>,
        allow_probe_from_fallback: bool,
    ) -> Option<Result<ConnectionAction, BroomieError>> {
        if self.backend_shutdown.is_cancelled() {
            return Some(Err(BroomieError::Other(
                "daemon IPC connection closed".to_string(),
            )));
        }
        if self.is_explicitly_shutdown() {
            return Some(if self.policy.allow_local_fallback {
                Ok(ConnectionAction::LocalFallback)
            } else {
                Err(BroomieError::Other(
                    "daemon IPC connection closed".to_string(),
                ))
            });
        }
        if let Ok(guard) = self.slot.read() {
            match &*guard {
                ConnectionSlot::Connected(conn)
                    if !conn.closed.is_cancelled()
                        && failed_generation.is_none_or(|g| conn.generation > g) =>
                {
                    return Some(Ok(ConnectionAction::Connected(Arc::clone(conn))));
                }
                ConnectionSlot::LocalFallback { .. } if !allow_probe_from_fallback => {
                    return Some(Ok(ConnectionAction::LocalFallback));
                }
                _ => {}
            }
        }
        None
    }

    fn is_recovery_attempt(&self, failed_generation: Option<u64>) -> bool {
        failed_generation.is_some() || self.next_generation.load(Ordering::SeqCst) > 1
    }

    async fn perform_reconnect_under_lock(
        self: &Arc<Self>,
        failed_generation: Option<u64>,
    ) -> Result<ConnectionAction, ReconnectFailure> {
        if let Some(fast) = self.fast_check_slot(failed_generation, true) {
            return fast.map_err(|e| ReconnectFailure::from_error(&e));
        }

        let is_recovery = self.is_recovery_attempt(failed_generation);
        let now = Instant::now();
        let throttle_block = self
            .throttle
            .lock()
            .ok()
            .and_then(|mut t| t.check_ready_for_reconnect(now, is_recovery).err());
        if let Some(reason) = throttle_block {
            if self.policy.allow_local_fallback {
                return Ok(self.enter_fallback_or_disconnected(reason.to_string()));
            }
            return Err(ReconnectFailure::Other(reason.to_string()));
        }

        tracing::info!(
            endpoint = %self.policy.client_config.endpoint.socket_path.display(),
            ?failed_generation,
            "attempting daemon IPC reconnect"
        );

        let spawner_ref = self.policy.spawner.as_ref();
        let attempt = tokio::select! {
            _ = self.backend_shutdown.cancelled() => {
                Err(BroomieError::Other("daemon IPC connection closed".to_string()))
            }
            res = connect_or_spawn_handshake(
                &self.policy.client_config,
                &self.policy.expected_build_id,
                |ep| match spawner_ref {
                    Some(sp) => sp(ep),
                    None => default_spawn_daemon(&self.policy.client_config, ep),
                },
            ) => res,
        };

        match attempt {
            Ok(raw) => {
                let conn = self.install_handshake_connection(raw);
                if let Ok(mut t) = self.throttle.lock() {
                    t.record_success(Instant::now(), is_recovery);
                }
                if let Ok(mut guard) = self.slot.write() {
                    *guard = ConnectionSlot::Connected(Arc::clone(&conn));
                }
                tracing::info!(
                    pid = conn.daemon_pid,
                    generation = conn.generation,
                    "daemon IPC connection recovered"
                );
                Ok(ConnectionAction::Connected(conn))
            }
            Err(err) => {
                if self.policy.allow_local_fallback
                    && matches!(err, BroomieError::DaemonBuildMismatch { .. })
                {
                    tracing::debug!(
                        last_daemon_pid = self.last_daemon_pid.load(Ordering::Relaxed),
                        transport = ipc_transport_label(),
                        %err,
                        "daemon IPC reconnect deferred to local fallback on build/schema mismatch"
                    );
                } else {
                    tracing::warn!(
                        last_daemon_pid = self.last_daemon_pid.load(Ordering::Relaxed),
                        transport = ipc_transport_label(),
                        os_errno = extract_io_os_errno(&err),
                        error_code = "IPC_RECONNECT",
                        %err,
                        "daemon IPC reconnect attempt failed"
                    );
                }
                if let Ok(mut t) = self.throttle.lock() {
                    t.record_failure(Instant::now(), &err);
                }
                if self.policy.allow_local_fallback {
                    Ok(self.enter_fallback_or_disconnected(err.to_string()))
                } else {
                    let _ = self.enter_fallback_or_disconnected(err.to_string());
                    Err(ReconnectFailure::from_error(&err))
                }
            }
        }
    }

    async fn ensure_connected(
        self: &Arc<Self>,
        failed_generation: Option<u64>,
        allow_probe_from_fallback: bool,
        cancel: &CancellationToken,
    ) -> Result<ConnectionAction, BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if let Some(fast) = self.fast_check_slot(failed_generation, allow_probe_from_fallback) {
            return fast;
        }

        let is_recovery = self.is_recovery_attempt(failed_generation);
        let now = Instant::now();
        let throttle_block = self
            .throttle
            .lock()
            .ok()
            .and_then(|mut t| t.check_ready_for_reconnect(now, is_recovery).err());
        if let Some(reason) = throttle_block {
            if self.policy.allow_local_fallback {
                return Ok(self.enter_fallback_or_disconnected(reason.to_string()));
            }
            return Err(BroomieError::Other(reason.to_string()));
        }

        let mut rx = {
            let mut join_guard = self
                .reconnect_join
                .lock()
                .map_err(|_| BroomieError::Other("reconnect lock poisoned".to_string()))?;
            if let Some(fast) = self.fast_check_slot(failed_generation, allow_probe_from_fallback) {
                return fast;
            }
            if let Some(existing_rx) = join_guard.as_ref() {
                existing_rx.clone()
            } else {
                let (tx, rx) = watch::channel(None);
                *join_guard = Some(rx.clone());
                let session = Arc::clone(self);
                tokio::spawn(async move {
                    let _clear_guard = ClearReconnectJoinGuard {
                        session: Arc::clone(&session),
                    };
                    let _exec_guard = session.reconnect_exec_lock.lock().await;
                    let outcome = session
                        .perform_reconnect_under_lock(failed_generation)
                        .await;
                    drop(_clear_guard);
                    drop(tx.send(Some(outcome)));
                });
                rx
            }
        };

        loop {
            if let Some(res) = rx.borrow().clone() {
                return res.map_err(ReconnectFailure::into_error);
            }
            tokio::select! {
                _ = cancel.cancelled() => return Err(BroomieError::Cancelled),
                _ = self.backend_shutdown.cancelled() => {
                    return Err(BroomieError::Other("daemon IPC connection closed".to_string()));
                }
                changed = rx.changed() => {
                    if changed.is_err() {
                        return Err(BroomieError::Other(
                            "daemon reconnect coordinator closed".to_string(),
                        ));
                    }
                }
            }
        }
    }

    async fn single_rpc_on_conn(
        conn: &Arc<DaemonConnection>,
        frame: ClientFrame,
        req_id: u64,
        dispatched: &Arc<AtomicBool>,
    ) -> Result<ServerFrame, PendingTerminalError> {
        let cmd_feature = client_frame_label(&frame);
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = conn.pending.lock().await;
            if conn.closed.is_cancelled() {
                return Err(PendingTerminalError::ConnectionLost(
                    "daemon IPC connection closed".to_string(),
                ));
            }
            guard.insert(
                req_id,
                PendingEntry {
                    kind: PendingRequest::Single(tx),
                    cmd_feature,
                },
            );
        }

        if let Err(err) = conn
            .write_tx
            .send(OutboundClientFrame {
                frame,
                dispatched_to_socket: Some(Arc::clone(dispatched)),
            })
            .await
        {
            conn.pending.lock().await.remove(&req_id);
            return Err(PendingTerminalError::ConnectionLost(format!(
                "failed to send frame to daemon: {err}"
            )));
        }

        rx.await.map_err(|_| {
            PendingTerminalError::ConnectionLost("daemon RPC response channel closed".to_string())
        })?
    }

    async fn get_or_init_local_elevation_backend(
        &self,
    ) -> Result<&(Arc<RealCoreBackend>, bool, bool), BroomieError> {
        let entry = self
            .local_elevation_backend
            .get_or_try_init(|| async {
                let db_path = self.paths.broomie_telemetry_db();
                let blocked = Arc::new(AtomicBool::new(false));
                let blocked_bg = Arc::clone(&blocked);
                let (storage, db_existed_before, has_local_storage) =
                    tokio::task::spawn_blocking(move || {
                        let existed = db_path.exists();
                        match crate::engine::open_storage_rw_graceful(&db_path, Some(&blocked_bg)) {
                            Ok(Some(db)) => (Some(db), existed, true),
                            Ok(None) => (None, existed, false),
                            Err(err) => {
                                tracing::warn!(
                                    %err,
                                    path = %db_path.display(),
                                    "failed to open SQLite storage for local elevated backend"
                                );
                                (None, existed, false)
                            }
                        }
                    })
                    .await
                    .map_err(|e| {
                        BroomieError::Other(format!("local elevation storage init join error: {e}"))
                    })?;

                let cfg = self.config.read().map(|g| g.clone()).unwrap_or_default();
                let local = RealCoreBackend::with_context(
                    self.profile.clone(),
                    self.paths.clone(),
                    cfg,
                    storage,
                )?
                .with_storage_newer_schema_blocked(blocked)
                .with_daemon_endpoint(self.policy.client_config.endpoint.clone());
                Ok::<_, BroomieError>((Arc::new(local), db_existed_before, has_local_storage))
            })
            .await?;
        // Re-sync in case a ConfigUpdated event updated `self.config` while `OnceCell` was initializing.
        if let Ok(cfg) = self.config.read() {
            entry.0.update_config_in_memory(cfg.clone());
        }
        Ok(entry)
    }

    fn is_local_in_ram_session(&self, session_id: &str) -> bool {
        self.local_in_ram_recovery_sessions
            .lock()
            .is_ok_and(|g| g.contains(session_id))
    }

    async fn execute_on_local_backend(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
        track_in_ram_session: bool,
        capture_clean_summary: bool,
    ) -> Result<(bool, bool, Option<crate::events::CleanSummary>), BroomieError> {
        let (local, db_existed_before, has_local_storage) =
            self.get_or_init_local_elevation_backend().await?;
        let db_existed_before = *db_existed_before;
        let has_local_storage = *has_local_storage;

        let (local_tx, mut local_rx) = mpsc::channel::<CoreEvent>(64);
        let fwd_events = events;
        let summary_slot = Arc::new(Mutex::new(None));
        let summary_capture = Arc::clone(&summary_slot);
        let cfg_lock = Arc::clone(&self.config);
        let in_ram_lock = Arc::clone(&self.local_in_ram_recovery_sessions);

        let fwd_task = tokio::spawn(async move {
            while let Some(ev) = local_rx.recv().await {
                if capture_clean_summary && let CoreEvent::CleanCompleted(ref summary) = ev {
                    *summary_capture.lock().await = Some(summary.clone());
                }
                observe_core_event_state(&ev, &cfg_lock, &in_ram_lock, None, track_in_ram_session);
                if fwd_events.send(ev).await.is_err() {
                    break;
                }
            }
        });

        let res = local.execute(cmd, local_tx, cancel).await;
        drop(fwd_task.await);
        res?;
        let summary = if capture_clean_summary {
            summary_slot.lock().await.take()
        } else {
            None
        };
        Ok((db_existed_before, has_local_storage, summary))
    }

    async fn execute_local_fallback(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let track_in_ram = is_in_ram_recovery_command(&cmd, self);
        self.execute_on_local_backend(cmd, events, cancel, track_in_ram, false)
            .await
            .map(|_| ())
    }

    async fn send_execute_once_on_conn(
        conn: &Arc<DaemonConnection>,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
        dispatched: &Arc<AtomicBool>,
    ) -> Result<(), PendingTerminalError> {
        Self::send_execute_once_on_conn_with_grace(
            conn,
            cmd,
            events,
            cancel,
            dispatched,
            POST_CANCEL_DONE_GRACE,
        )
        .await
    }

    async fn send_execute_once_on_conn_with_grace(
        conn: &Arc<DaemonConnection>,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
        dispatched: &Arc<AtomicBool>,
        post_cancel_grace: Duration,
    ) -> Result<(), PendingTerminalError> {
        if cancel.is_cancelled() {
            return Err(PendingTerminalError::CommandOrServer(
                BroomieError::Cancelled,
            ));
        }

        let req_id = conn.next_req_id.fetch_add(1, Ordering::SeqCst);
        let cmd_feature = cmd.feature_context().1;
        let (ev_fwd_tx, mut ev_fwd_rx) = mpsc::channel::<CoreEvent>(DAEMON_EVENT_FWD_CAPACITY);
        let (done_tx, done_rx) = oneshot::channel();
        {
            let mut guard = conn.pending.lock().await;
            if conn.closed.is_cancelled() {
                return Err(PendingTerminalError::ConnectionLost(
                    "daemon IPC connection closed".to_string(),
                ));
            }
            guard.insert(
                req_id,
                PendingEntry {
                    kind: PendingRequest::Execute {
                        events: ev_fwd_tx,
                        done: done_tx,
                    },
                    cmd_feature,
                },
            );
        }

        let fwd_handle = AbortOnDrop::new(tokio::spawn(async move {
            while let Some(ev) = ev_fwd_rx.recv().await {
                if events.send(ev).await.is_err() {
                    break;
                }
            }
        }));

        if let Err(err) = conn
            .write_tx
            .send(OutboundClientFrame {
                frame: ClientFrame::Execute {
                    req_id,
                    cmd: Box::new(cmd),
                },
                dispatched_to_socket: Some(Arc::clone(dispatched)),
            })
            .await
        {
            conn.pending.lock().await.remove(&req_id);
            drop(fwd_handle);
            return Err(PendingTerminalError::ConnectionLost(format!(
                "failed to send Execute frame to daemon: {err}"
            )));
        }

        match await_pending_response_with_cancel(
            conn,
            req_id,
            done_rx,
            cancel,
            "daemon execute response channel closed",
            post_cancel_grace,
        )
        .await
        {
            PendingWaitOutcome::Completed(res) => {
                drop(fwd_handle.finish().await);
                res
            }
            PendingWaitOutcome::CancelGraceTimedOut => {
                drop(fwd_handle);
                Err(PendingTerminalError::CommandOrServer(
                    BroomieError::Cancelled,
                ))
            }
        }
    }

    async fn send_execute_over_ipc(
        self: &Arc<Self>,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let first_conn = match self.ensure_connected(None, true, &cancel).await? {
            ConnectionAction::Connected(conn) => conn,
            ConnectionAction::LocalFallback => {
                return self.execute_local_fallback(cmd, events, cancel).await;
            }
        };

        let dispatched = Arc::new(AtomicBool::new(false));
        let first_res = Self::send_execute_once_on_conn(
            &first_conn,
            cmd.clone(),
            events.clone(),
            &cancel,
            &dispatched,
        )
        .await;

        match first_res {
            Ok(()) => Ok(()),
            Err(PendingTerminalError::CommandOrServer(err)) => Err(err),
            Err(PendingTerminalError::RejectedBeforeWrite(reason)) => {
                Err(BroomieError::Other(reason))
            }
            Err(PendingTerminalError::ConnectionLost(_reason)) => {
                let was_dispatched = dispatched.load(Ordering::Acquire);
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }

                if was_dispatched && !is_idempotent_retryable_command(&cmd) {
                    // Recover connection for subsequent requests without ever re-executing
                    // a mid-flight mutating or session-creating command, while honoring `&cancel`.
                    if let Err(BroomieError::Cancelled) = self
                        .ensure_connected(Some(first_conn.generation), true, &cancel)
                        .await
                    {
                        return Err(BroomieError::Cancelled);
                    }
                    if cancel.is_cancelled() {
                        return Err(BroomieError::Cancelled);
                    }
                    return Err(BroomieError::Other(
                        "daemon IPC connection dropped while mutating command was in flight; state may be partially applied — inspect before retrying"
                            .to_string(),
                    ));
                }

                let recovered = self
                    .ensure_connected(Some(first_conn.generation), true, &cancel)
                    .await?;
                match recovered {
                    ConnectionAction::Connected(new_conn) => {
                        let retry_dispatched = Arc::new(AtomicBool::new(false));
                        Self::send_execute_once_on_conn(
                            &new_conn,
                            cmd,
                            events,
                            &cancel,
                            &retry_dispatched,
                        )
                        .await
                        .map_err(BroomieError::from)
                    }
                    ConnectionAction::LocalFallback => {
                        self.execute_local_fallback(cmd, events, cancel).await
                    }
                }
            }
        }
    }

    async fn attach_background_job_once(
        conn: &Arc<DaemonConnection>,
        job_id: &str,
        events: mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
        dispatched: &Arc<AtomicBool>,
    ) -> Result<BackgroundJobInfo, PendingTerminalError> {
        Self::attach_background_job_once_with_grace(
            conn,
            job_id,
            events,
            cancel,
            dispatched,
            POST_CANCEL_DONE_GRACE,
        )
        .await
    }

    async fn attach_background_job_once_with_grace(
        conn: &Arc<DaemonConnection>,
        job_id: &str,
        events: mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
        dispatched: &Arc<AtomicBool>,
        post_cancel_grace: Duration,
    ) -> Result<BackgroundJobInfo, PendingTerminalError> {
        if cancel.is_cancelled() {
            return Err(PendingTerminalError::CommandOrServer(
                BroomieError::Cancelled,
            ));
        }

        let req_id = conn.next_req_id.fetch_add(1, Ordering::SeqCst);
        let (ev_fwd_tx, mut ev_fwd_rx) = mpsc::channel::<CoreEvent>(DAEMON_EVENT_FWD_CAPACITY);
        let (done_tx, done_rx) = oneshot::channel();
        {
            let mut guard = conn.pending.lock().await;
            if conn.closed.is_cancelled() {
                return Err(PendingTerminalError::ConnectionLost(
                    "daemon IPC connection closed".to_string(),
                ));
            }
            guard.insert(
                req_id,
                PendingEntry {
                    kind: PendingRequest::AttachJob {
                        events: ev_fwd_tx,
                        done: done_tx,
                    },
                    cmd_feature: "Daemon -> AttachJob",
                },
            );
        }

        let fwd_handle = AbortOnDrop::new(tokio::spawn(async move {
            while let Some(ev) = ev_fwd_rx.recv().await {
                if events.send(ev).await.is_err() {
                    break;
                }
            }
        }));

        if let Err(err) = conn
            .write_tx
            .send(OutboundClientFrame {
                frame: ClientFrame::AttachJob {
                    req_id,
                    job_id: job_id.to_string(),
                },
                dispatched_to_socket: Some(Arc::clone(dispatched)),
            })
            .await
        {
            conn.pending.lock().await.remove(&req_id);
            drop(fwd_handle);
            return Err(PendingTerminalError::ConnectionLost(format!(
                "failed to send AttachJob frame to daemon: {err}"
            )));
        }

        match await_pending_response_with_cancel(
            conn,
            req_id,
            done_rx,
            cancel,
            "daemon attach response channel closed",
            post_cancel_grace,
        )
        .await
        {
            PendingWaitOutcome::Completed(res) => {
                drop(fwd_handle.finish().await);
                res
            }
            PendingWaitOutcome::CancelGraceTimedOut => {
                drop(fwd_handle);
                Err(PendingTerminalError::CommandOrServer(
                    BroomieError::Cancelled,
                ))
            }
        }
    }

    fn runtime_info(&self) -> BackendRuntimeInfo {
        if let Ok(guard) = self.slot.read()
            && let ConnectionSlot::Connected(ref conn) = *guard
        {
            return BackendRuntimeInfo {
                mode: BackendMode::Daemon {
                    pid: conn.daemon_pid,
                    uptime_secs: conn
                        .base_uptime_secs
                        .saturating_add(conn.connected_at.elapsed().as_secs()),
                    active_jobs: conn.known_active_jobs.load(Ordering::SeqCst),
                    persistent: conn.persistent,
                    socket_path: conn.socket_path.clone(),
                },
                build_id: conn.daemon_build_id.clone(),
            };
        }
        let build = self
            .last_daemon_build_id
            .read()
            .map(|b| b.clone())
            .unwrap_or_else(|_| self.policy.expected_build_id.clone());
        BackendRuntimeInfo {
            mode: BackendMode::Standalone,
            build_id: build,
        }
    }

    fn set_recovery_timings_for_test(&self, timings: RecoveryTimings) {
        if let Ok(mut t) = self.throttle.lock() {
            t.timings = timings;
            t.cooldown_until = None;
            t.circuit_open_until = None;
            t.recent_reconnects.clear();
            t.consecutive_failures = 0;
        }
    }

    async fn daemon_status(self: &Arc<Self>) -> Result<DaemonStatusInfo, BroomieError> {
        if self.is_explicitly_shutdown() {
            return Err(BroomieError::Other(
                "daemon IPC connection closed".to_string(),
            ));
        }
        let tok = CancellationToken::new();
        let conn = match self.ensure_connected(None, true, &tok).await? {
            ConnectionAction::Connected(c) => c,
            ConnectionAction::LocalFallback => {
                return Err(
                    self.local_fallback_error("daemon unavailable; running in local fallback mode")
                );
            }
        };
        let req_id = conn.next_req_id.fetch_add(1, Ordering::SeqCst);
        let dispatched = Arc::new(AtomicBool::new(false));
        let first = Self::single_rpc_on_conn(
            &conn,
            ClientFrame::DaemonStatus { req_id },
            req_id,
            &dispatched,
        )
        .await;
        let frame = match first {
            Ok(f) => f,
            Err(PendingTerminalError::ConnectionLost(_)) => {
                let new_conn = match self
                    .ensure_connected(Some(conn.generation), true, &tok)
                    .await?
                {
                    ConnectionAction::Connected(c) => c,
                    ConnectionAction::LocalFallback => {
                        return Err(BroomieError::Other(
                            "daemon unavailable; running in local fallback mode".to_string(),
                        ));
                    }
                };
                let retry_id = new_conn.next_req_id.fetch_add(1, Ordering::SeqCst);
                let retry_dispatched = Arc::new(AtomicBool::new(false));
                Self::single_rpc_on_conn(
                    &new_conn,
                    ClientFrame::DaemonStatus { req_id: retry_id },
                    retry_id,
                    &retry_dispatched,
                )
                .await
                .map_err(BroomieError::from)?
            }
            Err(other) => return Err(BroomieError::from(other)),
        };

        match frame {
            ServerFrame::Status { status, .. } => {
                conn.known_active_jobs
                    .store(status.active_jobs, Ordering::SeqCst);
                if let Some(cur) = self.current_connected() {
                    cur.known_active_jobs
                        .store(status.active_jobs, Ordering::SeqCst);
                }
                Ok(status)
            }
            other => Err(BroomieError::Other(format!(
                "unexpected response to DaemonStatus: {other:?}"
            ))),
        }
    }

    async fn list_background_jobs(
        self: &Arc<Self>,
    ) -> Result<Vec<BackgroundJobInfo>, BroomieError> {
        if self.is_explicitly_shutdown() {
            return Err(BroomieError::Other(
                "daemon IPC connection closed".to_string(),
            ));
        }
        let tok = CancellationToken::new();
        let conn = match self.ensure_connected(None, true, &tok).await? {
            ConnectionAction::Connected(c) => c,
            ConnectionAction::LocalFallback => {
                return Err(
                    self.local_fallback_error("daemon unavailable; running in local fallback mode")
                );
            }
        };
        let req_id = conn.next_req_id.fetch_add(1, Ordering::SeqCst);
        let dispatched = Arc::new(AtomicBool::new(false));
        let frame = match Self::single_rpc_on_conn(
            &conn,
            ClientFrame::ListJobs { req_id },
            req_id,
            &dispatched,
        )
        .await
        {
            Ok(f) => f,
            Err(PendingTerminalError::ConnectionLost(_)) => {
                let new_conn = match self
                    .ensure_connected(Some(conn.generation), true, &tok)
                    .await?
                {
                    ConnectionAction::Connected(c) => c,
                    ConnectionAction::LocalFallback => {
                        return Err(BroomieError::Other(
                            "daemon unavailable; running in local fallback mode".to_string(),
                        ));
                    }
                };
                let retry_id = new_conn.next_req_id.fetch_add(1, Ordering::SeqCst);
                let retry_dispatched = Arc::new(AtomicBool::new(false));
                Self::single_rpc_on_conn(
                    &new_conn,
                    ClientFrame::ListJobs { req_id: retry_id },
                    retry_id,
                    &retry_dispatched,
                )
                .await
                .map_err(BroomieError::from)?
            }
            Err(other) => return Err(BroomieError::from(other)),
        };

        match frame {
            ServerFrame::JobsList { jobs, .. } => Ok(jobs),
            other => Err(BroomieError::Other(format!(
                "unexpected response to ListJobs: {other:?}"
            ))),
        }
    }

    async fn submit_background_job(
        self: &Arc<Self>,
        label: String,
        cmd: CoreCommand,
    ) -> Result<BackgroundJobInfo, BroomieError> {
        if self.is_explicitly_shutdown() {
            return Err(BroomieError::Other(
                "daemon IPC connection closed".to_string(),
            ));
        }
        if cmd.command_policy().elevated_ipc_rejected || is_in_ram_recovery_command(&cmd, self) {
            return Err(BroomieError::Other(
                "elevated or credentialed recovery commands cannot cross daemon IPC as background jobs"
                    .to_string(),
            ));
        }
        let tok = CancellationToken::new();
        let conn = match self.ensure_connected(None, true, &tok).await? {
            ConnectionAction::Connected(c) => c,
            ConnectionAction::LocalFallback => {
                return Err(BroomieError::Other(
                    "daemon unavailable; cannot submit background job in local fallback mode"
                        .to_string(),
                ));
            }
        };
        let req_id = conn.next_req_id.fetch_add(1, Ordering::SeqCst);
        let dispatched = Arc::new(AtomicBool::new(false));
        let frame = match Self::single_rpc_on_conn(
            &conn,
            ClientFrame::SubmitJob {
                req_id,
                label: label.clone(),
                cmd: Box::new(cmd.clone()),
            },
            req_id,
            &dispatched,
        )
        .await
        {
            Ok(f) => f,
            Err(PendingTerminalError::ConnectionLost(msg)) => {
                let was_dispatched = dispatched.load(Ordering::Acquire);
                let rec = self
                    .ensure_connected(Some(conn.generation), true, &tok)
                    .await;
                if was_dispatched {
                    return Err(BroomieError::Other(format!(
                        "daemon IPC connection dropped while submitting background job ({msg}); check job list before retrying"
                    )));
                }
                let new_conn = match rec? {
                    ConnectionAction::Connected(c) => c,
                    ConnectionAction::LocalFallback => {
                        return Err(BroomieError::Other(
                            "daemon unavailable; cannot submit background job in local fallback mode"
                                .to_string(),
                        ));
                    }
                };
                let retry_id = new_conn.next_req_id.fetch_add(1, Ordering::SeqCst);
                let retry_dispatched = Arc::new(AtomicBool::new(false));
                Self::single_rpc_on_conn(
                    &new_conn,
                    ClientFrame::SubmitJob {
                        req_id: retry_id,
                        label,
                        cmd: Box::new(cmd),
                    },
                    retry_id,
                    &retry_dispatched,
                )
                .await
                .map_err(BroomieError::from)?
            }
            Err(other) => return Err(BroomieError::from(other)),
        };

        match frame {
            ServerFrame::JobSubmitted { job, .. } => {
                if let Some(cur) = self.current_connected() {
                    cur.known_active_jobs.fetch_add(1, Ordering::SeqCst);
                }
                Ok(job)
            }
            other => Err(BroomieError::Other(format!(
                "unexpected response to SubmitJob: {other:?}"
            ))),
        }
    }

    async fn attach_background_job(
        self: &Arc<Self>,
        job_id: String,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<BackgroundJobInfo, BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if self.is_explicitly_shutdown() {
            return Err(BroomieError::Other(
                "daemon IPC connection closed".to_string(),
            ));
        }

        let conn = match self.ensure_connected(None, true, &cancel).await? {
            ConnectionAction::Connected(c) => c,
            ConnectionAction::LocalFallback => {
                return Err(BroomieError::Other(
                    "daemon unavailable; cannot attach background job in local fallback mode"
                        .to_string(),
                ));
            }
        };
        let initial_pid = conn.daemon_pid;
        let dispatched = Arc::new(AtomicBool::new(false));
        match Self::attach_background_job_once(&conn, &job_id, events.clone(), &cancel, &dispatched)
            .await
        {
            Ok(info) => Ok(info),
            Err(PendingTerminalError::ConnectionLost(msg)) => {
                let was_dispatched = dispatched.load(Ordering::Acquire);
                let recovered = self
                    .ensure_connected(Some(conn.generation), true, &cancel)
                    .await;
                if let Ok(ConnectionAction::Connected(new_conn)) = recovered
                    && !was_dispatched
                    && new_conn.daemon_pid == initial_pid
                {
                    let retry_dispatched = Arc::new(AtomicBool::new(false));
                    return Self::attach_background_job_once(
                        &new_conn,
                        &job_id,
                        events,
                        &cancel,
                        &retry_dispatched,
                    )
                    .await
                    .map_err(BroomieError::from);
                }
                Err(BroomieError::Other(format!(
                    "background job '{job_id}' stream disconnected (original daemon pid {initial_pid}: {msg})"
                )))
            }
            Err(other) => Err(BroomieError::from(other)),
        }
    }

    async fn cancel_background_job(self: &Arc<Self>, job_id: String) -> Result<bool, BroomieError> {
        if self.is_explicitly_shutdown() {
            return Err(BroomieError::Other(
                "daemon IPC connection closed".to_string(),
            ));
        }
        let tok = CancellationToken::new();
        let conn = match self.ensure_connected(None, true, &tok).await? {
            ConnectionAction::Connected(c) => c,
            ConnectionAction::LocalFallback => {
                return Err(BroomieError::Other(
                    "daemon unavailable; cannot cancel background job in local fallback mode"
                        .to_string(),
                ));
            }
        };
        let initial_pid = conn.daemon_pid;
        let req_id = conn.next_req_id.fetch_add(1, Ordering::SeqCst);
        let dispatched = Arc::new(AtomicBool::new(false));
        let frame = match Self::single_rpc_on_conn(
            &conn,
            ClientFrame::CancelJob {
                req_id,
                job_id: job_id.clone(),
            },
            req_id,
            &dispatched,
        )
        .await
        {
            Ok(f) => f,
            Err(PendingTerminalError::ConnectionLost(msg)) => {
                let recovered = self
                    .ensure_connected(Some(conn.generation), true, &tok)
                    .await;
                if let Ok(ConnectionAction::Connected(new_conn)) = recovered
                    && new_conn.daemon_pid == initial_pid
                {
                    let retry_id = new_conn.next_req_id.fetch_add(1, Ordering::SeqCst);
                    let retry_dispatched = Arc::new(AtomicBool::new(false));
                    Self::single_rpc_on_conn(
                        &new_conn,
                        ClientFrame::CancelJob {
                            req_id: retry_id,
                            job_id,
                        },
                        retry_id,
                        &retry_dispatched,
                    )
                    .await
                    .map_err(BroomieError::from)?
                } else {
                    return Err(BroomieError::Other(format!(
                        "daemon restarted or disconnected while cancelling job '{job_id}' (pid {initial_pid}): {msg}"
                    )));
                }
            }
            Err(other) => return Err(BroomieError::from(other)),
        };

        match frame {
            ServerFrame::JobCancelled { cancelled, .. } => Ok(cancelled),
            other => Err(BroomieError::Other(format!(
                "unexpected response to CancelJob: {other:?}"
            ))),
        }
    }

    async fn request_shutdown(
        self: &Arc<Self>,
        graceful: bool,
        force: bool,
    ) -> Result<(bool, String), BroomieError> {
        let Some(conn) = self.current_connected() else {
            return Err(BroomieError::Other(
                "daemon IPC connection closed".to_string(),
            ));
        };
        let req_id = conn.next_req_id.fetch_add(1, Ordering::SeqCst);
        let dispatched = Arc::new(AtomicBool::new(false));
        let res = Self::single_rpc_on_conn(
            &conn,
            ClientFrame::DaemonShutdown {
                req_id,
                graceful,
                force,
            },
            req_id,
            &dispatched,
        )
        .await;

        match res {
            Ok(ServerFrame::ShutdownAck {
                accepted, reason, ..
            }) => {
                if accepted {
                    self.mark_explicit_shutdown(Some(&conn));
                }
                Ok((accepted, reason))
            }
            Ok(other) => Err(BroomieError::Other(format!(
                "unexpected response to DaemonShutdown: {other:?}"
            ))),
            Err(PendingTerminalError::ConnectionLost(msg)) => {
                if dispatched.load(Ordering::Acquire) {
                    self.mark_explicit_shutdown(Some(&conn));
                }
                Err(BroomieError::Other(msg))
            }
            Err(other) => Err(BroomieError::from(other)),
        }
    }

    async fn subscribe_events(
        self: &Arc<Self>,
        topics: Vec<DaemonTopic>,
    ) -> Result<broadcast::Receiver<DaemonPushEvent>, BroomieError> {
        // Subscribe to the local broadcast channel before sending the wire frame so retained
        // snapshots replayed immediately after `SubscriptionAck` are never missed.
        let rx = self.push_tx.subscribe();
        let cancel = CancellationToken::new();
        let conn = match self.ensure_connected(None, false, &cancel).await? {
            ConnectionAction::Connected(conn) => conn,
            ConnectionAction::LocalFallback => {
                return Err(self.local_fallback_error("daemon event subscription unavailable"));
            }
        };
        let req_id = conn.next_req_id.fetch_add(1, Ordering::SeqCst);
        let dispatched = Arc::new(AtomicBool::new(false));
        let res = Self::single_rpc_on_conn(
            &conn,
            ClientFrame::SubscribeEvents {
                req_id,
                topics: topics.clone(),
            },
            req_id,
            &dispatched,
        )
        .await;

        match res {
            Ok(ServerFrame::SubscriptionAck {
                topics: active_topics,
                ..
            }) => {
                if let Ok(mut guard) = self.subscribed_topics.lock() {
                    *guard = DaemonTopicSet::from_topics(&active_topics);
                }
                Ok(rx)
            }
            Ok(other) => Err(BroomieError::Other(format!(
                "unexpected response to SubscribeEvents: {other:?}"
            ))),
            Err(err) => Err(BroomieError::from(err)),
        }
    }

    async fn unsubscribe_events(
        self: &Arc<Self>,
        topics: Vec<DaemonTopic>,
    ) -> Result<Vec<DaemonTopic>, BroomieError> {
        let Some(conn) = self.current_connected() else {
            if let Ok(mut guard) = self.subscribed_topics.lock() {
                let removed = DaemonTopicSet::from_topics_or_all(&topics);
                *guard = guard.difference(removed);
                return Ok(guard.topics());
            }
            return Ok(Vec::new());
        };
        let req_id = conn.next_req_id.fetch_add(1, Ordering::SeqCst);
        let dispatched = Arc::new(AtomicBool::new(false));
        let res = Self::single_rpc_on_conn(
            &conn,
            ClientFrame::UnsubscribeEvents { req_id, topics },
            req_id,
            &dispatched,
        )
        .await;

        match res {
            Ok(ServerFrame::SubscriptionAck {
                topics: active_topics,
                ..
            }) => {
                if let Ok(mut guard) = self.subscribed_topics.lock() {
                    *guard = DaemonTopicSet::from_topics(&active_topics);
                }
                Ok(active_topics)
            }
            Ok(other) => Err(BroomieError::Other(format!(
                "unexpected response to UnsubscribeEvents: {other:?}"
            ))),
            Err(err) => Err(BroomieError::from(err)),
        }
    }

    async fn publish_stuck_loop_alerts(
        self: &Arc<Self>,
        alerts: Vec<StuckLoopAlert>,
    ) -> Result<usize, BroomieError> {
        if alerts.is_empty() {
            return Ok(0);
        }
        let cancel = CancellationToken::new();
        let conn = match self.ensure_connected(None, false, &cancel).await? {
            ConnectionAction::Connected(conn) => conn,
            ConnectionAction::LocalFallback => {
                return Err(self.local_fallback_error("daemon alert forwarding unavailable"));
            }
        };
        let req_id = conn.next_req_id.fetch_add(1, Ordering::SeqCst);
        let dispatched = Arc::new(AtomicBool::new(false));
        let res = Self::single_rpc_on_conn(
            &conn,
            ClientFrame::PublishStuckLoopAlerts { req_id, alerts },
            req_id,
            &dispatched,
        )
        .await;
        match res {
            Ok(ServerFrame::AlertsPublished { published, .. }) => Ok(published),
            Ok(other) => Err(BroomieError::Other(format!(
                "unexpected response to PublishStuckLoopAlerts: {other:?}"
            ))),
            Err(err) => Err(BroomieError::from(err)),
        }
    }

    fn daemon_pid(&self) -> Option<u32> {
        self.current_connected().map(|c| c.daemon_pid)
    }

    fn is_gui_managed_child(&self) -> bool {
        let Some(pid) = self.daemon_pid() else {
            return false;
        };
        if pid == 0 {
            return false;
        }
        if self
            .policy
            .spawned_gui_daemon_pid
            .as_ref()
            .is_some_and(|tracked| tracked.load(Ordering::Acquire) == pid)
        {
            return true;
        }
        broomie_platform::SysProcessBackend::new()
            .inspect_process_light(pid)
            .ok()
            .flatten()
            .is_some_and(|info| info.cmd.iter().any(|arg| arg == GUI_DAEMON_CHILD_ARG))
    }
}

struct SharedDaemonControl(Arc<DaemonSessionManager>);

#[async_trait]
impl DaemonControl for SharedDaemonControl {
    async fn daemon_status(&self) -> Result<DaemonStatusInfo, BroomieError> {
        self.0.daemon_status().await
    }

    async fn list_background_jobs(&self) -> Result<Vec<BackgroundJobInfo>, BroomieError> {
        self.0.list_background_jobs().await
    }

    async fn submit_background_job(
        &self,
        label: String,
        cmd: CoreCommand,
    ) -> Result<BackgroundJobInfo, BroomieError> {
        self.0.submit_background_job(label, cmd).await
    }

    async fn attach_background_job(
        &self,
        job_id: String,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<BackgroundJobInfo, BroomieError> {
        self.0.attach_background_job(job_id, events, cancel).await
    }

    async fn cancel_background_job(&self, job_id: String) -> Result<bool, BroomieError> {
        self.0.cancel_background_job(job_id).await
    }

    async fn request_shutdown(
        &self,
        graceful: bool,
        force: bool,
    ) -> Result<(bool, String), BroomieError> {
        self.0.request_shutdown(graceful, force).await
    }

    fn daemon_endpoint(&self) -> Option<DaemonEndpoint> {
        Some(self.0.policy.client_config.endpoint.clone())
    }

    fn daemon_pid(&self) -> Option<u32> {
        self.0.daemon_pid()
    }

    fn is_gui_managed_child(&self) -> bool {
        self.0.is_gui_managed_child()
    }

    async fn subscribe_events(
        &self,
        topics: Vec<DaemonTopic>,
    ) -> Result<broadcast::Receiver<DaemonPushEvent>, BroomieError> {
        self.0.subscribe_events(topics).await
    }

    async fn unsubscribe_events(
        &self,
        topics: Vec<DaemonTopic>,
    ) -> Result<Vec<DaemonTopic>, BroomieError> {
        self.0.unsubscribe_events(topics).await
    }
}

/// [`CoreBackend`] implementation backed by a persistent multiplexed IPC connection to `broomie daemon`.
pub struct DaemonCoreBackend {
    session: Arc<DaemonSessionManager>,
}

impl Drop for DaemonCoreBackend {
    fn drop(&mut self) {
        self.session.backend_shutdown.cancel();
    }
}

impl DaemonCoreBackend {
    fn from_raw_handshake(raw: RawStreamHandshake, policy: RecoveryPolicy) -> Self {
        Self {
            session: DaemonSessionManager::from_raw_handshake(raw, policy),
        }
    }

    async fn connect_raw_handshake(
        endpoint: &DaemonEndpoint,
        client_kind: ClientKind,
        client_build_id: &str,
    ) -> Result<RawStreamHandshake, ConnectAttemptError> {
        let stream = connect_stream(endpoint)
            .await
            .map_err(ConnectAttemptError::Transport)?;

        let (read_half, mut write_half) = tokio::io::split(stream);
        let mut reader = BufReader::new(read_half);

        let hello = ClientFrame::Hello {
            protocol_version: DAEMON_PROTOCOL_VERSION,
            binary_version: env!("CARGO_PKG_VERSION").to_string(),
            build_id: client_build_id.to_string(),
            client_kind,
            storage_schema_version: Some(broomie_storage::LATEST_SCHEMA_VERSION),
        };
        write_frame(&mut write_half, &hello)
            .await
            .map_err(classify_handshake_error)?;

        let welcome_frame = read_frame::<_, ServerFrame>(&mut reader)
            .await
            .map_err(classify_handshake_error)?
            .ok_or_else(|| {
                ConnectAttemptError::HandshakeClosed(BroomieError::Other(
                    "daemon closed connection before Welcome".to_string(),
                ))
            })?;

        let (
            protocol_version,
            server_binary_version,
            server_build_id,
            server_schema_version,
            pid,
            uptime_secs,
            persistent,
            active_jobs,
            active_mutating_tasks,
            socket_path,
            profile,
            config,
            paths,
        ) = match welcome_frame {
            ServerFrame::Welcome {
                protocol_version,
                binary_version,
                build_id,
                storage_schema_version,
                pid,
                uptime_secs,
                persistent,
                idle_timeout_secs: _,
                active_jobs,
                active_mutating_tasks,
                socket_path,
                profile,
                config,
                paths,
                passwordless_elevation: _,
            } => (
                protocol_version,
                binary_version,
                build_id,
                storage_schema_version,
                pid,
                uptime_secs,
                persistent,
                active_jobs,
                active_mutating_tasks,
                socket_path,
                profile,
                config,
                paths,
            ),
            ServerFrame::Error { message, .. } => {
                return Err(ConnectAttemptError::Other(BroomieError::Other(message)));
            }
            other => {
                return Err(ConnectAttemptError::Other(BroomieError::Other(format!(
                    "unexpected daemon handshake frame: {other:?}"
                ))));
            }
        };

        let snapshot = WelcomeSnapshot {
            binary_version: server_binary_version,
            build_id: server_build_id,
            storage_schema_version: server_schema_version,
            pid,
            uptime_secs,
            persistent,
            socket_path,
            active_jobs,
            profile: *profile,
            config: *config,
            paths: *paths,
        };

        Ok(RawStreamHandshake {
            reader,
            write_half,
            snapshot,
            protocol_version,
            active_jobs,
            active_mutating_tasks,
        })
    }

    async fn connect_raw(
        endpoint: &DaemonEndpoint,
        client_kind: ClientKind,
        client_build_id: &str,
    ) -> Result<(Self, WelcomeSnapshot, u32, usize, usize), ConnectAttemptError> {
        let raw = Self::connect_raw_handshake(endpoint, client_kind, client_build_id).await?;
        let snapshot = raw.snapshot.clone();
        let protocol_version = raw.protocol_version;
        let active_jobs = raw.active_jobs;
        let active_mutating_tasks = raw.active_mutating_tasks;
        let backend = Self::from_raw_handshake(
            raw,
            RecoveryPolicy::existing(endpoint, client_kind, client_build_id.to_string()),
        );
        Ok((
            backend,
            snapshot,
            protocol_version,
            active_jobs,
            active_mutating_tasks,
        ))
    }

    async fn execute_local_elevated(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
        track_in_ram_session: bool,
    ) -> Result<(), BroomieError> {
        let is_clean_elevated = matches!(cmd, CoreCommand::CleanItemsElevated { .. });
        let clean_items = match &cmd {
            CoreCommand::CleanItemsElevated { items, .. } => items.clone(),
            _ => Vec::new(),
        };
        let (db_existed_before, has_local_storage, summary_opt) = self
            .session
            .execute_on_local_backend(cmd, events, cancel, track_in_ram_session, is_clean_elevated)
            .await?;

        let need_ipc_audit = !db_existed_before || !has_local_storage;
        if need_ipc_audit && let Some(summary) = summary_opt {
            let item_map: HashMap<String, _> =
                clean_items.into_iter().map(|i| (i.id.clone(), i)).collect();
            for outcome in summary.outcomes {
                if let Some(item) = item_map.get(&outcome.item_id) {
                    let (audit_tx, _audit_rx) = mpsc::channel(4);
                    if let Err(err) = self
                        .session
                        .send_execute_over_ipc(
                            CoreCommand::RecordElevatedAudit {
                                item: Box::new(item.clone()),
                                outcome: outcome.outcome,
                                error: outcome.error,
                            },
                            audit_tx,
                            CancellationToken::new(),
                        )
                        .await
                    {
                        tracing::warn!(
                            %err,
                            item_id = %outcome.item_id,
                            "failed to forward elevated clean audit record over daemon IPC"
                        );
                    }
                }
            }
        }

        Ok(())
    }

    async fn send_execute_over_ipc(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        self.session
            .send_execute_over_ipc(cmd, events, cancel)
            .await
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    async fn execute_with_macos_tcc_fallback(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let (ipc_tx, mut ipc_rx) = mpsc::channel::<CoreEvent>(64);
        let drain_ipc = async {
            let mut buffered = Vec::new();
            while let Some(ev) = ipc_rx.recv().await {
                buffered.push(ev);
            }
            buffered
        };
        let (ipc_res, ipc_events) = tokio::join!(
            self.send_execute_over_ipc(cmd.clone(), ipc_tx, cancel.clone()),
            drain_ipc
        );

        let should_retry_local = match (&cmd, &ipc_res) {
            (CoreCommand::ScanTrashAndAuditUndo, Ok(())) => ipc_events.iter().any(|ev| {
                matches!(
                    ev,
                    CoreEvent::TrashUndoReady {
                        permission_notices,
                        ..
                    } if !permission_notices.is_empty()
                )
            }),
            (CoreCommand::EmptyTrash { .. }, Ok(())) => ipc_events.iter().any(|ev| {
                matches!(
                    ev,
                    CoreEvent::TrashEmptied(summary) if !summary.permission_notices.is_empty()
                )
            }),
            (CoreCommand::AuditPrivacyPermissions, Ok(())) => ipc_events.iter().any(|ev| {
                matches!(
                    ev,
                    CoreEvent::PrivacyPermissionsReady(rep)
                        if rep.source_notes.iter().any(|n| n.contains("TCC.db unreadable"))
                )
            }),
            (
                CoreCommand::RestoreTrashItems { .. }
                | CoreCommand::EmptyTrash { .. }
                | CoreCommand::BrowseSnapshotDir { .. }
                | CoreCommand::RestoreSnapshotItems { .. },
                Err(err),
            ) => is_permission_denied_error(err),
            _ => false,
        };

        if !should_retry_local {
            for ev in ipc_events {
                if events.send(ev).await.is_err() {
                    break;
                }
            }
            return ipc_res;
        }

        let (local_tx, mut local_rx) = mpsc::channel::<CoreEvent>(64);
        let drain_local = async {
            let mut buffered = Vec::new();
            while let Some(ev) = local_rx.recv().await {
                buffered.push(ev);
            }
            buffered
        };
        let (local_res, local_events) = tokio::join!(
            self.execute_local_elevated(cmd.clone(), local_tx, cancel, false),
            drain_local
        );

        let local_improved = match (&cmd, &local_res) {
            (CoreCommand::ScanTrashAndAuditUndo, Ok(())) => local_events.iter().any(|ev| {
                matches!(
                    ev,
                    CoreEvent::TrashUndoReady {
                        permission_notices,
                        ..
                    } if permission_notices.is_empty()
                )
            }),
            (CoreCommand::EmptyTrash { .. }, Ok(())) => local_events.iter().any(|ev| {
                matches!(
                    ev,
                    CoreEvent::TrashEmptied(summary) if summary.permission_notices.is_empty()
                )
            }),
            (CoreCommand::AuditPrivacyPermissions, Ok(())) => local_events.iter().any(|ev| {
                matches!(
                    ev,
                    CoreEvent::PrivacyPermissionsReady(rep)
                        if !rep.source_notes.iter().any(|n| n.contains("TCC.db unreadable"))
                )
            }),
            (_, Ok(())) => true,
            _ => false,
        };

        if local_improved {
            for ev in merge_tcc_fallback_events(&ipc_events, local_events) {
                if events.send(ev).await.is_err() {
                    break;
                }
            }
            return Ok(());
        }

        for ev in ipc_events {
            if events.send(ev).await.is_err() {
                break;
            }
        }
        ipc_res
    }

    /// Returns the PID of the currently connected (or last connected) daemon process.
    pub fn daemon_pid(&self) -> u32 {
        self.session
            .daemon_pid()
            .unwrap_or_else(|| self.session.last_daemon_pid.load(Ordering::SeqCst))
    }

    /// Returns the IPC endpoint of the connected daemon.
    pub fn endpoint(&self) -> &DaemonEndpoint {
        &self.session.policy.client_config.endpoint
    }

    /// Queries live runtime status from the connected daemon.
    pub async fn daemon_status(&self) -> Result<DaemonStatusInfo, BroomieError> {
        self.session.daemon_status().await
    }

    /// Requests daemon shutdown, returning `(accepted, reason)`.
    pub async fn request_shutdown(
        &self,
        graceful: bool,
        force: bool,
    ) -> Result<(bool, String), BroomieError> {
        self.session.request_shutdown(graceful, force).await
    }

    /// Submits a detached read-only/scan background job to the daemon.
    pub async fn submit_background_job(
        &self,
        label: impl Into<String>,
        cmd: CoreCommand,
    ) -> Result<BackgroundJobInfo, BroomieError> {
        self.session.submit_background_job(label.into(), cmd).await
    }

    /// Lists all active and recently retained background jobs on the daemon.
    pub async fn list_background_jobs(&self) -> Result<Vec<BackgroundJobInfo>, BroomieError> {
        self.session.list_background_jobs().await
    }

    /// Attaches to a background job, replaying buffered events and streaming live events until completion.
    ///
    /// Cancelling `cancel` detaches this client stream without stopping the background job.
    pub async fn attach_background_job(
        &self,
        job_id: impl Into<String>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<BackgroundJobInfo, BroomieError> {
        self.session
            .attach_background_job(job_id.into(), events, cancel)
            .await
    }

    /// Cancels a running background job by ID, returning `true` if a running job was signalled.
    pub async fn cancel_background_job(
        &self,
        job_id: impl Into<String>,
    ) -> Result<bool, BroomieError> {
        self.session.cancel_background_job(job_id.into()).await
    }

    /// Subscribes this client to daemon push events for `topics` (empty = all topics).
    pub async fn subscribe_events(
        &self,
        topics: Vec<DaemonTopic>,
    ) -> Result<broadcast::Receiver<DaemonPushEvent>, BroomieError> {
        self.session.subscribe_events(topics).await
    }

    /// Unsubscribes this client from daemon push events for `topics` (empty = all topics).
    pub async fn unsubscribe_events(
        &self,
        topics: Vec<DaemonTopic>,
    ) -> Result<Vec<DaemonTopic>, BroomieError> {
        self.session.unsubscribe_events(topics).await
    }

    /// Forwards newly detected stuck-agent loop alerts to the connected daemon's Pub/Sub bus.
    pub async fn publish_stuck_loop_alerts(
        &self,
        alerts: Vec<StuckLoopAlert>,
    ) -> Result<usize, BroomieError> {
        self.session.publish_stuck_loop_alerts(alerts).await
    }

    #[doc(hidden)]
    pub fn set_recovery_timings_for_test(&self, timings: RecoveryTimings) {
        self.session.set_recovery_timings_for_test(timings);
    }
}

#[async_trait]
impl DaemonControl for DaemonCoreBackend {
    async fn daemon_status(&self) -> Result<DaemonStatusInfo, BroomieError> {
        self.session.daemon_status().await
    }

    async fn list_background_jobs(&self) -> Result<Vec<BackgroundJobInfo>, BroomieError> {
        self.session.list_background_jobs().await
    }

    async fn submit_background_job(
        &self,
        label: String,
        cmd: CoreCommand,
    ) -> Result<BackgroundJobInfo, BroomieError> {
        self.session.submit_background_job(label, cmd).await
    }

    async fn attach_background_job(
        &self,
        job_id: String,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<BackgroundJobInfo, BroomieError> {
        self.session
            .attach_background_job(job_id, events, cancel)
            .await
    }

    async fn cancel_background_job(&self, job_id: String) -> Result<bool, BroomieError> {
        self.session.cancel_background_job(job_id).await
    }

    async fn request_shutdown(
        &self,
        graceful: bool,
        force: bool,
    ) -> Result<(bool, String), BroomieError> {
        self.session.request_shutdown(graceful, force).await
    }

    fn daemon_endpoint(&self) -> Option<DaemonEndpoint> {
        Some(self.session.policy.client_config.endpoint.clone())
    }

    fn daemon_pid(&self) -> Option<u32> {
        self.session.daemon_pid()
    }

    fn is_gui_managed_child(&self) -> bool {
        self.session.is_gui_managed_child()
    }

    async fn subscribe_events(
        &self,
        topics: Vec<DaemonTopic>,
    ) -> Result<broadcast::Receiver<DaemonPushEvent>, BroomieError> {
        self.session.subscribe_events(topics).await
    }

    async fn unsubscribe_events(
        &self,
        topics: Vec<DaemonTopic>,
    ) -> Result<Vec<DaemonTopic>, BroomieError> {
        self.session.unsubscribe_events(topics).await
    }
}

#[async_trait]
impl CoreBackend for DaemonCoreBackend {
    async fn execute(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let needs_local_elevation = cmd.command_policy().elevated_ipc_rejected;

        let is_macos_tcc_cmd = matches!(
            &cmd,
            CoreCommand::ScanTrashAndAuditUndo
                | CoreCommand::RestoreTrashItems { .. }
                | CoreCommand::EmptyTrash { .. }
                | CoreCommand::BrowseSnapshotDir { .. }
                | CoreCommand::RestoreSnapshotItems { .. }
                | CoreCommand::AuditPrivacyPermissions
        );
        let needs_local_macos_tcc = cfg!(target_os = "macos")
            && self.session.policy.client_config.client_kind == ClientKind::Gui
            && is_macos_tcc_cmd;

        let needs_in_ram_session_local = is_in_ram_recovery_command(&cmd, &self.session);

        if matches!(&cmd, CoreCommand::ApplyUpdate { .. }) || needs_in_ram_session_local {
            return self
                .execute_local_elevated(cmd, events, cancel, needs_in_ram_session_local)
                .await;
        }

        if needs_local_elevation || needs_local_macos_tcc {
            return self
                .execute_local_elevated(cmd, events, cancel, false)
                .await;
        }

        if cfg!(target_os = "macos") && is_macos_tcc_cmd {
            return self
                .execute_with_macos_tcc_fallback(cmd, events, cancel)
                .await;
        }

        self.send_execute_over_ipc(cmd, events, cancel).await
    }

    fn profile(&self) -> PlatformProfile {
        self.session.profile.clone()
    }

    fn config(&self) -> BroomieConfig {
        self.session
            .config
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn paths(&self) -> StandardPaths {
        self.session.paths.clone()
    }

    fn has_passwordless_elevation(&self) -> bool {
        if !self.session.profile.supports_password_elevation() {
            return false;
        }
        broomie_platform::ElevationRunner::has_cached_or_nopasswd_sudo(
            &broomie_platform::SystemElevationRunner,
        )
    }

    fn runtime_info(&self) -> BackendRuntimeInfo {
        self.session.runtime_info()
    }

    fn daemon_control(&self) -> Option<Arc<dyn DaemonControl>> {
        Some(Arc::new(SharedDaemonControl(Arc::clone(&self.session))) as Arc<dyn DaemonControl>)
    }
}

#[derive(Clone)]
struct WelcomeSnapshot {
    binary_version: String,
    build_id: String,
    storage_schema_version: Option<i64>,
    pid: u32,
    uptime_secs: u64,
    persistent: bool,
    socket_path: String,
    active_jobs: usize,
    profile: PlatformProfile,
    config: BroomieConfig,
    paths: StandardPaths,
}

fn is_in_ram_source_uri(s: &str) -> bool {
    s.starts_with("unlocked://") || s.starts_with("raid://")
}

fn is_in_ram_recovery_command(cmd: &CoreCommand, session: &DaemonSessionManager) -> bool {
    match cmd {
        CoreCommand::UnlockEncryptedVolume { .. }
        | CoreCommand::CloseUnlockedVolume { .. }
        | CoreCommand::ScanVirtualRaid { .. } => true,
        CoreCommand::CreateDiskImage { source_path, .. }
        | CoreCommand::CreateDdrescueImage { source_path, .. }
        | CoreCommand::ReadRecoverySourceHex { source_path, .. }
        | CoreCommand::SearchLostPartitions { source_path } => {
            source_path.to_str().is_some_and(is_in_ram_source_uri)
        }
        CoreCommand::StartRecoveryScan {
            source_path,
            resume_session_id,
            unlocked_session_id,
            ..
        } => {
            unlocked_session_id.is_some()
                || source_path.to_str().is_some_and(is_in_ram_source_uri)
                || resume_session_id
                    .as_deref()
                    .is_some_and(|sid| session.is_local_in_ram_session(sid))
        }
        CoreCommand::InspectRecoverySource {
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
        } => {
            unlocked_session_id.is_some() || source_path.to_str().is_some_and(is_in_ram_source_uri)
        }
        CoreCommand::PreviewRecoveryCandidate {
            session_id,
            unlocked_session_id,
            ..
        }
        | CoreCommand::ExportRecoveryCandidates {
            session_id,
            unlocked_session_id,
            ..
        } => unlocked_session_id.is_some() || session.is_local_in_ram_session(session_id),
        _ => false,
    }
}

fn observe_core_event_state(
    event: &CoreEvent,
    config_lock: &RwLock<BroomieConfig>,
    local_in_ram_sessions: &StdMutex<HashSet<String>>,
    local_elevation_backend: Option<&OnceCell<(Arc<RealCoreBackend>, bool, bool)>>,
    from_in_ram_local: bool,
) {
    match event {
        CoreEvent::ConfigUpdated(new_cfg) => {
            if let Ok(mut w) = config_lock.write() {
                *w = new_cfg.as_ref().clone();
            }
            if let Some(cell) = local_elevation_backend
                && let Some((local, _, _)) = cell.get()
            {
                local.update_config_in_memory(new_cfg.as_ref().clone());
            }
        }
        CoreEvent::RecoveryScanProgress { session_id, .. }
        | CoreEvent::RecoveryCandidateFound { session_id, .. }
            if from_in_ram_local =>
        {
            if let Ok(mut guard) = local_in_ram_sessions.lock() {
                guard.insert(session_id.clone());
            }
        }
        CoreEvent::RecoveryScanCompleted {
            session_id,
            summary,
            ..
        } => {
            if (from_in_ram_local
                || summary
                    .source_path
                    .to_str()
                    .is_some_and(is_in_ram_source_uri))
                && let Ok(mut guard) = local_in_ram_sessions.lock()
            {
                guard.insert(session_id.clone());
            }
        }
        CoreEvent::RecoverySessionLoaded { session, .. } => {
            if is_in_ram_source_uri(&session.source_path)
                && let Ok(mut guard) = local_in_ram_sessions.lock()
            {
                guard.insert(session.id.clone());
            }
        }
        CoreEvent::RecoverySessionsReady(sessions) => {
            if let Ok(mut guard) = local_in_ram_sessions.lock() {
                for s in sessions {
                    if is_in_ram_source_uri(&s.source_path) {
                        guard.insert(s.id.clone());
                    }
                }
            }
        }
        CoreEvent::RecoverySessionDeleted {
            session_id,
            deleted: true,
        } => {
            if let Ok(mut guard) = local_in_ram_sessions.lock() {
                guard.remove(session_id);
            }
        }
        _ => {}
    }
}

async fn dispatch_server_frame(
    frame: ServerFrame,
    pending: &Mutex<HashMap<u64, PendingEntry>>,
    config_lock: &RwLock<BroomieConfig>,
    active_jobs_counter: &AtomicUsize,
    local_in_ram_sessions: &StdMutex<HashSet<String>>,
    local_elevation_backend: &OnceCell<(Arc<RealCoreBackend>, bool, bool)>,
    push_tx: &broadcast::Sender<DaemonPushEvent>,
) {
    match frame {
        ServerFrame::Event { req_id, event } => {
            observe_core_event_state(
                &event,
                config_lock,
                local_in_ram_sessions,
                Some(local_elevation_backend),
                false,
            );
            let sender = {
                let guard = pending.lock().await;
                match guard.get(&req_id).map(|e| &e.kind) {
                    Some(PendingRequest::Execute { events, .. }) => Some(events.clone()),
                    _ => None,
                }
            };
            if let Some(tx) = sender
                && let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(*event)
            {
                tracing::debug!(
                    req_id,
                    "dropped daemon CoreEvent due to full bounded forward queue"
                );
            }
        }
        ServerFrame::CommandDone { req_id, ok, error } => {
            let entry = pending.lock().await.remove(&req_id).map(|e| e.kind);
            match entry {
                Some(PendingRequest::Execute { done, .. }) => {
                    let res = if ok {
                        Ok(())
                    } else {
                        Err(PendingTerminalError::CommandOrServer(
                            classify_command_error(error),
                        ))
                    };
                    drop(done.send(res));
                }
                Some(PendingRequest::AttachJob { done, .. }) => {
                    let err_msg = error.unwrap_or_else(|| "detached".to_string());
                    let res = if err_msg == "detached" || err_msg == "operation cancelled" {
                        Err(PendingTerminalError::CommandOrServer(
                            BroomieError::Cancelled,
                        ))
                    } else {
                        Err(PendingTerminalError::CommandOrServer(BroomieError::Other(
                            err_msg,
                        )))
                    };
                    drop(done.send(res));
                }
                Some(PendingRequest::Single(tx)) => {
                    drop(tx.send(Err(PendingTerminalError::CommandOrServer(
                        BroomieError::Other(
                            error.unwrap_or_else(|| "unexpected CommandDone".to_string()),
                        ),
                    ))));
                }
                None => {}
            }
        }
        ServerFrame::JobEvent { req_id, event, .. } => {
            observe_core_event_state(
                &event,
                config_lock,
                local_in_ram_sessions,
                Some(local_elevation_backend),
                false,
            );
            let sender = {
                let guard = pending.lock().await;
                match guard.get(&req_id).map(|e| &e.kind) {
                    Some(PendingRequest::AttachJob { events, .. }) => Some(events.clone()),
                    _ => None,
                }
            };
            if let Some(tx) = sender
                && let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(*event)
            {
                tracing::debug!(
                    req_id,
                    "dropped daemon JobEvent due to full bounded forward queue"
                );
            }
        }
        ServerFrame::JobDone { req_id, job } => {
            if let Some(PendingRequest::AttachJob { done, .. }) =
                pending.lock().await.remove(&req_id).map(|e| e.kind)
            {
                drop(done.send(Ok(job)));
            }
        }
        ServerFrame::JobSubmitted { req_id, job } => {
            if let Some(PendingRequest::Single(tx)) =
                pending.lock().await.remove(&req_id).map(|e| e.kind)
            {
                drop(tx.send(Ok(ServerFrame::JobSubmitted { req_id, job })));
            }
        }
        ServerFrame::JobsList { req_id, jobs } => {
            let running = jobs
                .iter()
                .filter(|j| j.state == crate::daemon::protocol::BackgroundJobState::Running)
                .count();
            active_jobs_counter.store(running, Ordering::SeqCst);
            if let Some(PendingRequest::Single(tx)) =
                pending.lock().await.remove(&req_id).map(|e| e.kind)
            {
                drop(tx.send(Ok(ServerFrame::JobsList { req_id, jobs })));
            }
        }
        ServerFrame::JobCancelled {
            req_id,
            job_id,
            cancelled,
        } => {
            if let Some(PendingRequest::Single(tx)) =
                pending.lock().await.remove(&req_id).map(|e| e.kind)
            {
                drop(tx.send(Ok(ServerFrame::JobCancelled {
                    req_id,
                    job_id,
                    cancelled,
                })));
            }
        }
        ServerFrame::Status { req_id, status } => {
            active_jobs_counter.store(status.active_jobs, Ordering::SeqCst);
            if let Some(PendingRequest::Single(tx)) =
                pending.lock().await.remove(&req_id).map(|e| e.kind)
            {
                drop(tx.send(Ok(ServerFrame::Status { req_id, status })));
            }
        }
        ServerFrame::ShutdownAck {
            req_id,
            accepted,
            reason,
        } => {
            if let Some(PendingRequest::Single(tx)) =
                pending.lock().await.remove(&req_id).map(|e| e.kind)
            {
                drop(tx.send(Ok(ServerFrame::ShutdownAck {
                    req_id,
                    accepted,
                    reason,
                })));
            }
        }
        ServerFrame::SubscriptionAck { req_id, topics } => {
            if let Some(PendingRequest::Single(tx)) =
                pending.lock().await.remove(&req_id).map(|e| e.kind)
            {
                drop(tx.send(Ok(ServerFrame::SubscriptionAck { req_id, topics })));
            }
        }
        ServerFrame::AlertsPublished { req_id, published } => {
            if let Some(PendingRequest::Single(tx)) =
                pending.lock().await.remove(&req_id).map(|e| e.kind)
            {
                drop(tx.send(Ok(ServerFrame::AlertsPublished { req_id, published })));
            }
        }
        ServerFrame::PushEvent {
            seq,
            dropped,
            event,
        } => {
            drop(push_tx.send(DaemonPushEvent {
                seq,
                dropped,
                event: *event,
            }));
        }
        ServerFrame::Error {
            req_id: Some(req_id),
            message,
        } => {
            if let Some(entry) = pending.lock().await.remove(&req_id).map(|e| e.kind) {
                match entry {
                    PendingRequest::Execute { done, .. } => {
                        drop(done.send(Err(PendingTerminalError::CommandOrServer(
                            BroomieError::Other(message),
                        ))));
                    }
                    PendingRequest::AttachJob { done, .. } => {
                        drop(done.send(Err(PendingTerminalError::CommandOrServer(
                            BroomieError::Other(message),
                        ))));
                    }
                    PendingRequest::Single(tx) => {
                        drop(tx.send(Err(PendingTerminalError::CommandOrServer(
                            BroomieError::Other(message),
                        ))));
                    }
                }
            }
        }
        ServerFrame::Error {
            req_id: None,
            message,
        } => {
            tracing::warn!(%message, "daemon sent unassociated IPC error");
        }
        ServerFrame::Welcome { .. } => {}
    }
}

fn classify_command_error(error: Option<String>) -> BroomieError {
    let msg = error.unwrap_or_else(|| "daemon command failed".to_string());
    if msg == "operation cancelled" {
        BroomieError::Cancelled
    } else if let Some(rest) = msg.strip_prefix("elevation authentication failed: ") {
        BroomieError::ElevationAuthFailed(rest.to_string())
    } else if let Some(rest) = msg.strip_prefix("update check unavailable: ") {
        BroomieError::UpdateCheckUnavailable(rest.to_string())
    } else {
        BroomieError::Other(msg)
    }
}

async fn fail_single_pending(
    pending: &Mutex<HashMap<u64, PendingEntry>>,
    req_id: u64,
    err: PendingTerminalError,
) {
    if let Some(entry) = pending.lock().await.remove(&req_id).map(|e| e.kind) {
        match entry {
            PendingRequest::Execute { done, .. } => {
                drop(done.send(Err(err)));
            }
            PendingRequest::AttachJob { done, .. } => {
                drop(done.send(Err(err)));
            }
            PendingRequest::Single(tx) => {
                drop(tx.send(Err(err)));
            }
        }
    }
}

async fn fail_all_pending(pending: &Mutex<HashMap<u64, PendingEntry>>, message: &str) {
    let mut guard = pending.lock().await;
    for (_, entry) in guard.drain() {
        let err = PendingTerminalError::ConnectionLost(message.to_string());
        match entry.kind {
            PendingRequest::Execute { done, .. } => {
                drop(done.send(Err(err)));
            }
            PendingRequest::AttachJob { done, .. } => {
                drop(done.send(Err(err)));
            }
            PendingRequest::Single(tx) => {
                drop(tx.send(Err(err)));
            }
        }
    }
}

enum ConnectAttemptError {
    Transport(std::io::Error),
    HandshakeClosed(BroomieError),
    Other(BroomieError),
}

fn classify_handshake_error(err: BroomieError) -> ConnectAttemptError {
    match &err {
        BroomieError::Io(io_err)
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::UnexpectedEof
            ) =>
        {
            ConnectAttemptError::HandshakeClosed(err)
        }
        _ => ConnectAttemptError::Other(err),
    }
}

fn is_connect_missing_or_refused(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::NotFound
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::AddrNotAvailable
    )
}

/// Outcome of preparing a running daemon before applying a self-update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonUpdatePrepOutcome {
    NotRunning,
    StoppedGracefully { pid: u32 },
    ForceStopped { pid: u32 },
}

async fn probe_socket_open(endpoint: &DaemonEndpoint) -> bool {
    connect_stream(endpoint).await.is_ok()
}

/// Performs a read-only check of whether a running Broomie daemon has active background jobs
/// or mutating tasks that would block a non-forced self-update (`force == false`), without
/// disconnecting or shutting down the daemon.
pub async fn check_daemon_busy_for_self_update(
    endpoint: &DaemonEndpoint,
) -> Result<(), BroomieError> {
    let (_client, _welcome, proto, mut active_jobs, active_mutating_tasks) =
        match tokio::time::timeout(
            Duration::from_secs(3),
            DaemonCoreBackend::connect_raw(endpoint, ClientKind::Cli, build_id()),
        )
        .await
        {
            Ok(Ok(res)) => res,
            Ok(Err(ConnectAttemptError::Transport(err))) if is_connect_missing_or_refused(&err) => {
                return Ok(());
            }
            Ok(Err(ConnectAttemptError::Transport(err))) => return Err(BroomieError::Io(err)),
            Ok(Err(
                ConnectAttemptError::HandshakeClosed(err) | ConnectAttemptError::Other(err),
            )) => return Err(err),
            Err(_) => {
                return Err(BroomieError::Other(
                    "timed out connecting to daemon before self-update".to_string(),
                ));
            }
        };

    if proto != DAEMON_PROTOCOL_VERSION {
        return Err(BroomieError::Other(format!(
            "daemon protocol version mismatch: server reports {proto}, client expects {DAEMON_PROTOCOL_VERSION}"
        )));
    }
    if let Ok(Ok(status)) =
        tokio::time::timeout(Duration::from_secs(2), _client.daemon_status()).await
    {
        active_jobs = status.active_jobs;
    }

    if active_jobs > 0 || active_mutating_tasks > 0 {
        return Err(BroomieError::DaemonBusy {
            active_jobs,
            active_mutating_tasks,
        });
    }
    Ok(())
}

/// Checks and stops (gracefully when idle, or forcefully when `force == true`) any Broomie
/// daemon listening on `endpoint` prior to applying a self-update.
///
/// When `force == false` and the daemon reports active background jobs or mutating tasks,
/// returns `Err(BroomieError::DaemonBusy { .. })` without terminating background work.
pub async fn prepare_daemon_for_self_update(
    endpoint: &DaemonEndpoint,
    force: bool,
    signaler: Option<&dyn ProcessSignaler>,
    inspector: Option<&dyn ProcessInspector>,
) -> Result<DaemonUpdatePrepOutcome, BroomieError> {
    let (client, welcome, proto, mut active_jobs, mut active_mutating_tasks) =
        match tokio::time::timeout(
            Duration::from_secs(3),
            DaemonCoreBackend::connect_raw(endpoint, ClientKind::Cli, build_id()),
        )
        .await
        {
            Ok(Ok(res)) => res,
            Ok(Err(ConnectAttemptError::Transport(err))) if is_connect_missing_or_refused(&err) => {
                return Ok(DaemonUpdatePrepOutcome::NotRunning);
            }
            Ok(Err(ConnectAttemptError::Transport(err))) => {
                if force {
                    remove_stale_socket_if_dead(endpoint);
                    return Ok(DaemonUpdatePrepOutcome::NotRunning);
                }
                return Err(BroomieError::Io(err));
            }
            Ok(Err(
                ConnectAttemptError::HandshakeClosed(err) | ConnectAttemptError::Other(err),
            )) => {
                if force {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    remove_stale_socket_if_dead(endpoint);
                    return Ok(DaemonUpdatePrepOutcome::NotRunning);
                }
                return Err(err);
            }
            Err(_) => {
                if force {
                    remove_stale_socket_if_dead(endpoint);
                    return Ok(DaemonUpdatePrepOutcome::NotRunning);
                }
                return Err(BroomieError::Other(
                    "timed out connecting to daemon before self-update".to_string(),
                ));
            }
        };

    let pid = welcome.pid;
    if proto != DAEMON_PROTOCOL_VERSION {
        drop(client);
        if force {
            if pid != 0
                && pid != std::process::id()
                && (probe_socket_open(endpoint).await
                    || inspector.is_some_and(|insp| insp.is_process_alive(pid)))
            {
                force_terminate_daemon_pid(pid, Some(endpoint), signaler, inspector).await;
            }
            remove_stale_socket_if_dead(endpoint);
            return Ok(DaemonUpdatePrepOutcome::ForceStopped { pid });
        }
        return Err(BroomieError::Other(format!(
            "daemon protocol version mismatch: server reports {proto}, client expects {DAEMON_PROTOCOL_VERSION}"
        )));
    }
    if let Ok(status) = tokio::time::timeout(Duration::from_secs(2), client.daemon_status()).await
        && let Ok(status) = status
    {
        active_jobs = status.active_jobs;
    }

    if !force && (active_jobs > 0 || active_mutating_tasks > 0) {
        return Err(BroomieError::DaemonBusy {
            active_jobs,
            active_mutating_tasks,
        });
    }

    let shutdown_res =
        tokio::time::timeout(Duration::from_secs(3), client.request_shutdown(true, force)).await;

    match shutdown_res {
        Ok(Ok((true, _))) => {
            drop(client);
            if force {
                wait_for_daemon_exit(Some(endpoint), pid, inspector, Duration::from_secs(1)).await;
                let still_running = pid != 0
                    && pid != std::process::id()
                    && (probe_socket_open(endpoint).await
                        || inspector.is_some_and(|insp| insp.is_process_alive(pid)));
                if still_running {
                    force_terminate_daemon_pid(pid, Some(endpoint), signaler, inspector).await;
                }
            } else {
                wait_for_daemon_exit(Some(endpoint), pid, inspector, Duration::from_secs(6)).await;
                let still_running = probe_socket_open(endpoint).await
                    || (pid != 0
                        && pid != std::process::id()
                        && inspector.is_some_and(|insp| insp.is_process_alive(pid)));
                if still_running {
                    return Err(BroomieError::Other(
                        "running daemon did not exit cleanly before self-update".to_string(),
                    ));
                }
            }
            remove_stale_socket_if_dead(endpoint);
            Ok(if force {
                DaemonUpdatePrepOutcome::ForceStopped { pid }
            } else {
                DaemonUpdatePrepOutcome::StoppedGracefully { pid }
            })
        }
        Ok(Ok((false, _))) => {
            if let Ok(Ok(status)) =
                tokio::time::timeout(Duration::from_secs(1), client.daemon_status()).await
            {
                active_jobs = status.active_jobs;
                if active_jobs == 0 && active_mutating_tasks == 0 {
                    active_mutating_tasks = 1;
                }
            }
            Err(BroomieError::DaemonBusy {
                active_jobs,
                active_mutating_tasks,
            })
        }
        Ok(Err(_)) | Err(_) => {
            drop(client);
            if force {
                wait_for_daemon_exit(Some(endpoint), pid, inspector, Duration::from_millis(500))
                    .await;
                let still_running = pid != 0
                    && pid != std::process::id()
                    && (probe_socket_open(endpoint).await
                        || inspector.is_some_and(|insp| insp.is_process_alive(pid)));
                if still_running {
                    force_terminate_daemon_pid(pid, Some(endpoint), signaler, inspector).await;
                }
                remove_stale_socket_if_dead(endpoint);
                Ok(DaemonUpdatePrepOutcome::ForceStopped { pid })
            } else {
                wait_for_daemon_exit(Some(endpoint), pid, inspector, Duration::from_secs(5)).await;
                let still_running = probe_socket_open(endpoint).await
                    || (pid != 0
                        && pid != std::process::id()
                        && inspector.is_some_and(|insp| insp.is_process_alive(pid)));
                if still_running {
                    return Err(BroomieError::Other(
                        "failed shutting down running daemon before self-update".to_string(),
                    ));
                }
                remove_stale_socket_if_dead(endpoint);
                Ok(DaemonUpdatePrepOutcome::StoppedGracefully { pid })
            }
        }
    }
}

async fn wait_for_daemon_exit(
    endpoint: Option<&DaemonEndpoint>,
    pid: u32,
    inspector: Option<&dyn ProcessInspector>,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    loop {
        let socket_open = match endpoint {
            Some(ep) => probe_socket_open(ep).await,
            None => false,
        };
        let pid_alive = pid != 0
            && pid != std::process::id()
            && inspector.is_some_and(|insp| insp.is_process_alive(pid));
        if !socket_open && !pid_alive {
            return;
        }
        if Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn force_terminate_daemon_pid(
    pid: u32,
    endpoint: Option<&DaemonEndpoint>,
    signaler: Option<&dyn ProcessSignaler>,
    inspector: Option<&dyn ProcessInspector>,
) {
    if pid == 0 || pid == std::process::id() {
        if let Some(ep) = endpoint {
            wait_for_socket_close(ep, Duration::from_millis(600)).await;
        }
        return;
    }
    let Some(sig) = signaler else {
        return;
    };
    if let Err(err) = sig.send_signal(pid, SignalKind::SigTerm) {
        tracing::debug!(%err, pid, "SIGTERM to stubborn daemon failed");
    }
    wait_for_daemon_exit(endpoint, pid, inspector, Duration::from_millis(600)).await;
    let socket_open = match endpoint {
        Some(ep) => probe_socket_open(ep).await,
        None => false,
    };
    let still_alive = socket_open || inspector.is_some_and(|insp| insp.is_process_alive(pid));
    if still_alive {
        if let Err(err) = sig.send_signal(pid, SignalKind::SigKill) {
            tracing::debug!(%err, pid, "SIGKILL to stubborn daemon failed");
        }
        wait_for_daemon_exit(endpoint, pid, inspector, Duration::from_millis(500)).await;
    }
}

/// Waits for a previously known daemon process `pid` (and optional `endpoint`) to finish exiting
/// after shutdown has been initiated, escalating to `SIGTERM` / `SIGKILL` when `force == true`.
pub async fn ensure_daemon_pid_stopped(
    endpoint: Option<&DaemonEndpoint>,
    pid: u32,
    force: bool,
    signaler: Option<&dyn ProcessSignaler>,
    inspector: Option<&dyn ProcessInspector>,
) -> Result<(), BroomieError> {
    if pid == 0 || pid == std::process::id() {
        if let Some(ep) = endpoint {
            wait_for_socket_close(ep, Duration::from_secs(3)).await;
            remove_stale_socket_if_dead(ep);
        }
        return Ok(());
    }

    let initial_wait = if force {
        Duration::from_millis(800)
    } else {
        Duration::from_secs(6)
    };
    wait_for_daemon_exit(endpoint, pid, inspector, initial_wait).await;

    let socket_open = match endpoint {
        Some(ep) => probe_socket_open(ep).await,
        None => false,
    };
    let still_alive = socket_open || inspector.is_some_and(|insp| insp.is_process_alive(pid));
    if still_alive {
        if force {
            force_terminate_daemon_pid(pid, endpoint, signaler, inspector).await;
        } else {
            return Err(BroomieError::Other(
                "running daemon did not exit cleanly before self-update".to_string(),
            ));
        }
    }
    if let Some(ep) = endpoint {
        remove_stale_socket_if_dead(ep);
    }
    Ok(())
}

/// Decision returned by [`evaluate_gui_daemon_teardown_policy`] when `broomie-gui` quits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuiDaemonQuitAction {
    /// Connected daemon is an ephemeral GUI-managed `--broomie-daemon-child` with no other
    /// connected clients or active jobs; cleanly shut it down and wait briefly for exit.
    ShutdownAndWait,
    /// Connected daemon is not a GUI-managed `--broomie-daemon-child` (e.g. external CLI/LaunchAgent).
    KeepRunningNotGuiChild,
    /// Connected daemon is persistent (`--no-idle-exit` / `--headless` / LaunchAgent).
    KeepRunningPersistent,
    /// Connected daemon has an embedded Sentinel watcher.
    KeepRunningEmbeddedSentinel,
    /// Connected daemon still serves other active clients (`connected_clients > 1`).
    KeepRunningOtherClients,
    /// Connected daemon has active background jobs (`active_jobs > 0`).
    KeepRunningActiveJobs,
    /// Daemon status could not be queried within the quit timeout.
    KeepRunningStatusUnavailable,
}

/// Evaluates whether `broomie-gui` should shut down its connected daemon when the GUI quits
/// (including macOS `Quit & Reopen` / `NSApplication::terminate:` / non-tray window close).
#[must_use]
pub fn evaluate_gui_daemon_teardown_policy(
    is_gui_managed_child: bool,
    status: &DaemonStatusInfo,
) -> GuiDaemonQuitAction {
    if !is_gui_managed_child {
        return GuiDaemonQuitAction::KeepRunningNotGuiChild;
    }
    if status.sentinel_embedded {
        return GuiDaemonQuitAction::KeepRunningEmbeddedSentinel;
    }
    if status.persistent {
        return GuiDaemonQuitAction::KeepRunningPersistent;
    }
    if status.connected_clients > 1 {
        return GuiDaemonQuitAction::KeepRunningOtherClients;
    }
    if status.active_jobs > 0 {
        return GuiDaemonQuitAction::KeepRunningActiveJobs;
    }
    GuiDaemonQuitAction::ShutdownAndWait
}

/// Cleanly shuts down a GUI-managed ephemeral `--broomie-daemon-child` on GUI exit and waits up
/// to `wait_timeout` for process & socket teardown, leaving external/persistent or shared daemons
/// untouched.
pub async fn shutdown_gui_managed_daemon_on_quit(
    ctrl: Arc<dyn DaemonControl>,
    wait_timeout: Duration,
) -> GuiDaemonQuitAction {
    if !ctrl.is_gui_managed_child() {
        return GuiDaemonQuitAction::KeepRunningNotGuiChild;
    }
    let Ok(Ok(status)) =
        tokio::time::timeout(Duration::from_millis(200), ctrl.daemon_status()).await
    else {
        return GuiDaemonQuitAction::KeepRunningStatusUnavailable;
    };
    let action = evaluate_gui_daemon_teardown_policy(true, &status);
    if action != GuiDaemonQuitAction::ShutdownAndWait {
        return action;
    }

    let pid = ctrl.daemon_pid().unwrap_or(status.pid);
    let endpoint = ctrl.daemon_endpoint();
    match tokio::time::timeout(
        Duration::from_millis(250),
        ctrl.request_shutdown(true, false),
    )
    .await
    {
        Ok(Ok((true, _))) => {
            drop(ctrl);
            let inspector = broomie_platform::SysProcessBackend::new();
            wait_for_daemon_exit(endpoint.as_ref(), pid, Some(&inspector), wait_timeout).await;
            if let Some(ep) = endpoint.as_ref() {
                remove_stale_socket_if_dead(ep);
            }
        }
        Ok(Ok((false, reason))) => {
            tracing::debug!(%reason, "ephemeral GUI daemon refused graceful quit shutdown");
            return GuiDaemonQuitAction::KeepRunningActiveJobs;
        }
        Ok(Err(err)) => {
            tracing::debug!(%err, "ephemeral GUI daemon shutdown RPC failed during quit");
        }
        Err(_) => {
            tracing::debug!("ephemeral GUI daemon shutdown RPC timed out during quit");
        }
    }
    GuiDaemonQuitAction::ShutdownAndWait
}

/// Force-stops any Broomie daemon listening on `endpoint`, cancelling active daemon jobs.
pub async fn force_stop_running_daemon(
    endpoint: &DaemonEndpoint,
    signaler: Option<&dyn ProcessSignaler>,
    inspector: Option<&dyn ProcessInspector>,
) -> Result<DaemonUpdatePrepOutcome, BroomieError> {
    prepare_daemon_for_self_update(endpoint, true, signaler, inspector).await
}

/// Connects to an already-running daemon without auto-spawning.
///
/// Returns `Ok(None)` when no daemon socket/pipe is currently listening.
pub async fn connect_existing(
    endpoint: &DaemonEndpoint,
    client_kind: ClientKind,
) -> Result<Option<DaemonCoreBackend>, BroomieError> {
    match DaemonCoreBackend::connect_raw(endpoint, client_kind, build_id()).await {
        Ok((backend, _, proto, _, _)) => {
            if proto != DAEMON_PROTOCOL_VERSION {
                drop(backend);
                return Err(BroomieError::Other(format!(
                    "daemon protocol version mismatch: server reports {proto}, client expects {DAEMON_PROTOCOL_VERSION}"
                )));
            }
            Ok(Some(backend))
        }
        Err(ConnectAttemptError::Transport(err)) if is_connect_missing_or_refused(&err) => Ok(None),
        Err(ConnectAttemptError::Transport(err)) => Err(BroomieError::Io(err)),
        Err(ConnectAttemptError::HandshakeClosed(err)) | Err(ConnectAttemptError::Other(err)) => {
            Err(err)
        }
    }
}

/// Best-effort lightweight forwarding of stuck-agent loop alerts to an already-running daemon
/// socket/pipe without auto-spawning. Returns `Ok(0)` if no daemon is listening.
pub async fn forward_stuck_loop_alerts_to_daemon(
    endpoint: &DaemonEndpoint,
    alerts: &[StuckLoopAlert],
) -> Result<usize, BroomieError> {
    if alerts.is_empty() {
        return Ok(0);
    }
    let connect_res = tokio::time::timeout(
        Duration::from_millis(500),
        connect_existing(endpoint, ClientKind::Cli),
    )
    .await;
    let Some(client) = (match connect_res {
        Ok(Ok(opt)) => opt,
        Ok(Err(err)) => return Err(err),
        Err(_) => {
            return Err(BroomieError::Other(
                "timed out connecting to daemon for stuck-loop alert forwarding".to_string(),
            ));
        }
    }) else {
        return Ok(0);
    };
    tokio::time::timeout(
        Duration::from_millis(500),
        client.publish_stuck_loop_alerts(alerts.to_vec()),
    )
    .await
    .map_err(|_| {
        BroomieError::Other("timed out forwarding stuck-loop alerts to daemon".to_string())
    })?
}

fn daemon_cli_binary_name() -> &'static str {
    if cfg!(windows) {
        "broomie.exe"
    } else {
        "broomie"
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// Resolves the executable path used to auto-spawn a Broomie daemon for `client_kind`.
///
/// When `client_kind == ClientKind::Gui` and `spawn_exe_override` is `None`:
/// 1. Looks for a sibling `broomie` / `broomie.exe` next to `current_exe`.
/// 2. Falls back to searching `path_env` (`PATH`) for `broomie` / `broomie.exe`.
/// 3. Never returns `broomie-gui` itself, returning [`BroomieError::NotFound`] so callers
///    such as [`connect_or_fallback`] fall back cleanly to `Standalone`.
pub fn resolve_daemon_spawn_exe_with(
    client_kind: ClientKind,
    spawn_exe_override: Option<&Path>,
    current_exe: &Path,
    path_env: Option<&OsStr>,
) -> Result<PathBuf, BroomieError> {
    if let Some(explicit) = spawn_exe_override {
        return Ok(explicit.to_path_buf());
    }

    if client_kind != ClientKind::Gui {
        return Ok(current_exe.to_path_buf());
    }

    let bin_name = daemon_cli_binary_name();
    if let Some(parent) = current_exe.parent()
        && !parent.as_os_str().is_empty()
    {
        let sibling = parent.join(bin_name);
        if is_executable_file(&sibling) {
            return Ok(sibling);
        }
    }

    if let Some(path_var) = path_env {
        for dir in std::env::split_paths(path_var) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let candidate = dir.join(bin_name);
            if is_executable_file(&candidate) {
                return Ok(candidate);
            }
        }
    }

    Err(BroomieError::NotFound(format!(
        "no sibling `{bin_name}` next to {} or in PATH; refusing recursive GUI daemon spawn",
        current_exe.display()
    )))
}

/// Resolves the daemon executable path using [`startup_exe`] and `PATH`.
pub fn resolve_daemon_spawn_exe(config: &DaemonClientConfig) -> Result<PathBuf, BroomieError> {
    let current = startup_exe();
    let path_env = std::env::var_os("PATH");
    resolve_daemon_spawn_exe_with(
        config.client_kind,
        config.spawn_exe.as_deref(),
        &current,
        path_env.as_deref(),
    )
}

fn default_spawn_daemon(
    config: &DaemonClientConfig,
    endpoint: &DaemonEndpoint,
) -> Result<(), BroomieError> {
    let current = startup_exe();
    let path_env = std::env::var_os("PATH");
    let exe = resolve_daemon_spawn_exe_with(
        config.client_kind,
        config.spawn_exe.as_deref(),
        &current,
        path_env.as_deref(),
    )?;
    spawn_detached_daemon(&exe, endpoint, config.idle_timeout_secs, false)
}

fn make_default_spawner(config: &DaemonClientConfig) -> SharedDaemonSpawner {
    let cfg = config.clone();
    Arc::new(move |endpoint| default_spawn_daemon(&cfg, endpoint))
}

/// Connects to an existing daemon or auto-spawns one under `daemon.lock` with TOCTOU double-check.
pub async fn connect_or_spawn(
    config: DaemonClientConfig,
) -> Result<DaemonCoreBackend, BroomieError> {
    connect_or_spawn_with_policy(
        config.clone(),
        build_id(),
        false,
        Some(make_default_spawner(&config)),
    )
    .await
}

/// Test-friendly variant of [`connect_or_spawn`] with injectable spawner and expected `build_id`.
#[doc(hidden)]
pub async fn connect_or_spawn_with_spawner<F>(
    config: DaemonClientConfig,
    expected_build_id: &str,
    spawner: F,
) -> Result<DaemonCoreBackend, BroomieError>
where
    F: FnMut(&DaemonEndpoint) -> Result<(), BroomieError>,
{
    let raw = connect_or_spawn_handshake(&config, expected_build_id, spawner).await?;
    Ok(DaemonCoreBackend::from_raw_handshake(
        raw,
        RecoveryPolicy {
            client_config: config,
            expected_build_id: expected_build_id.to_string(),
            allow_local_fallback: false,
            spawner: None,
            spawned_gui_daemon_pid: None,
        },
    ))
}

/// Test-friendly variant of [`connect_or_spawn`] retaining a `Send + Sync` spawner for runtime auto-respawn.
#[doc(hidden)]
pub async fn connect_or_spawn_with_shared_spawner<F>(
    config: DaemonClientConfig,
    expected_build_id: &str,
    spawner: F,
) -> Result<DaemonCoreBackend, BroomieError>
where
    F: Fn(&DaemonEndpoint) -> Result<(), BroomieError> + Send + Sync + 'static,
{
    connect_or_spawn_with_policy(config, expected_build_id, false, Some(Arc::new(spawner))).await
}

/// Test-friendly variant enabling automatic local `RealCoreBackend` fallback after runtime disconnect/circuit-break.
#[doc(hidden)]
pub async fn connect_or_fallback_with_shared_spawner<F>(
    config: DaemonClientConfig,
    expected_build_id: &str,
    spawner: F,
) -> Result<DaemonCoreBackend, BroomieError>
where
    F: Fn(&DaemonEndpoint) -> Result<(), BroomieError> + Send + Sync + 'static,
{
    connect_or_spawn_with_policy(config, expected_build_id, true, Some(Arc::new(spawner))).await
}

async fn connect_or_spawn_with_policy(
    config: DaemonClientConfig,
    expected_build_id: &str,
    allow_local_fallback: bool,
    spawner: Option<SharedDaemonSpawner>,
) -> Result<DaemonCoreBackend, BroomieError> {
    connect_or_spawn_with_policy_and_tracked_pid(
        config,
        expected_build_id,
        allow_local_fallback,
        spawner,
        None,
    )
    .await
}

async fn connect_or_spawn_with_policy_and_tracked_pid(
    config: DaemonClientConfig,
    expected_build_id: &str,
    allow_local_fallback: bool,
    spawner: Option<SharedDaemonSpawner>,
    spawned_gui_daemon_pid: Option<Arc<AtomicU32>>,
) -> Result<DaemonCoreBackend, BroomieError> {
    let raw = connect_or_spawn_handshake(&config, expected_build_id, |ep| match &spawner {
        Some(sp) => sp(ep),
        None => default_spawn_daemon(&config, ep),
    })
    .await?;
    Ok(DaemonCoreBackend::from_raw_handshake(
        raw,
        RecoveryPolicy {
            client_config: config,
            expected_build_id: expected_build_id.to_string(),
            allow_local_fallback,
            spawner,
            spawned_gui_daemon_pid,
        },
    ))
}

async fn connect_or_spawn_handshake<F>(
    config: &DaemonClientConfig,
    expected_build_id: &str,
    mut spawner: F,
) -> Result<RawStreamHandshake, BroomieError>
where
    F: FnMut(&DaemonEndpoint) -> Result<(), BroomieError>,
{
    for reload_attempt in 0..2u8 {
        // 1. Fast path without acquiring the lock.
        match try_connect_checked_raw(config, expected_build_id).await? {
            ConnectChecked::Ready(raw) => return Ok(*raw),
            ConnectChecked::ReplacedOldDaemon | ConnectChecked::NotRunning => {}
        }

        if !config.auto_spawn || env_flag_enabled(BROOMIE_DAEMON_CHILD_ENV) {
            return Err(BroomieError::Other(
                "daemon is not running and auto-spawn is disabled".to_string(),
            ));
        }

        #[cfg(unix)]
        if let Some(parent) = config.endpoint.socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_secure_socket_dir(parent)?;
        }

        // 2. Acquire exclusive lock to serialize spawn across concurrent clients.
        let _lock =
            DaemonLock::acquire_with_timeout(&config.endpoint.lock_path, config.connect_timeout)
                .await?;

        // 3. Double-check connect while holding the lock (closes TOCTOU window).
        match try_connect_checked_raw(config, expected_build_id).await? {
            ConnectChecked::Ready(raw) => return Ok(*raw),
            ConnectChecked::ReplacedOldDaemon | ConnectChecked::NotRunning => {}
        }

        remove_stale_socket_if_dead(&config.endpoint);
        spawner(&config.endpoint)?;

        // 4. Poll readiness with exponential backoff (10, 20, 40, 80, 160, 200ms... up to connect_timeout).
        let deadline = Instant::now() + config.connect_timeout;
        let mut backoff = Duration::from_millis(10);
        loop {
            match try_connect_checked_raw(config, expected_build_id).await? {
                ConnectChecked::Ready(raw) => return Ok(*raw),
                ConnectChecked::ReplacedOldDaemon => {
                    if reload_attempt == 0 {
                        break;
                    }
                    return Err(BroomieError::Other(
                        "failed to connect after replacing stale daemon build".to_string(),
                    ));
                }
                ConnectChecked::NotRunning => {}
            }

            if Instant::now() >= deadline {
                return Err(BroomieError::Other(format!(
                    "timed out waiting for daemon socket {} after {:?}",
                    config.endpoint.socket_path.display(),
                    config.connect_timeout
                )));
            }

            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_millis(200));
        }
    }

    Err(BroomieError::Other(
        "failed to connect after replacing stale daemon build".to_string(),
    ))
}

enum ConnectChecked {
    Ready(Box<RawStreamHandshake>),
    NotRunning,
    ReplacedOldDaemon,
}

fn daemon_reports_newer_schema(
    _daemon_binary_version: &str,
    storage_schema_version: Option<i64>,
) -> bool {
    let Some(version) = storage_schema_version else {
        return false;
    };
    version > broomie_storage::LATEST_SCHEMA_VERSION
}

async fn try_connect_checked_raw(
    config: &DaemonClientConfig,
    expected_build_id: &str,
) -> Result<ConnectChecked, BroomieError> {
    let raw = match DaemonCoreBackend::connect_raw_handshake(
        &config.endpoint,
        config.client_kind,
        expected_build_id,
    )
    .await
    {
        Ok(res) => res,
        Err(ConnectAttemptError::Transport(err)) if is_connect_missing_or_refused(&err) => {
            return Ok(ConnectChecked::NotRunning);
        }
        Err(ConnectAttemptError::Transport(err)) => return Err(BroomieError::Io(err)),
        Err(ConnectAttemptError::HandshakeClosed(err)) => {
            // If an outdated daemon closed its listener mid-handshake during shutdown,
            // wait briefly and re-probe so we do not mask a real protocol failure.
            tokio::time::sleep(Duration::from_millis(20)).await;
            match connect_stream(&config.endpoint).await {
                Err(probe_err) if is_connect_missing_or_refused(&probe_err) => {
                    return Ok(ConnectChecked::NotRunning);
                }
                _ => return Err(err),
            }
        }
        Err(ConnectAttemptError::Other(err)) => return Err(err),
    };

    if raw.protocol_version == DAEMON_PROTOCOL_VERSION && raw.snapshot.build_id == expected_build_id
    {
        return Ok(ConnectChecked::Ready(Box::new(raw)));
    }

    let protocol_version = raw.protocol_version;
    let active_jobs = raw.active_jobs;
    let active_mutating_tasks = raw.active_mutating_tasks;
    let welcome = raw.snapshot.clone();

    let daemon_has_newer_schema =
        daemon_reports_newer_schema(&welcome.binary_version, welcome.storage_schema_version);
    let daemon_is_newer_version =
        crate::update::is_newer_version(env!("CARGO_PKG_VERSION"), &welcome.binary_version);
    let daemon_has_newer_protocol = protocol_version > DAEMON_PROTOCOL_VERSION;

    if daemon_has_newer_schema || daemon_is_newer_version || daemon_has_newer_protocol {
        drop(raw);
        tracing::warn!(
            running_build_id = %welcome.build_id,
            running_version = %welcome.binary_version,
            running_schema = ?welcome.storage_schema_version,
            client_build_id = %expected_build_id,
            client_version = env!("CARGO_PKG_VERSION"),
            client_schema = broomie_storage::LATEST_SCHEMA_VERSION,
            active_jobs,
            active_mutating_tasks,
            "running daemon is newer than client; falling back locally without shutting down daemon"
        );
        return Err(BroomieError::DaemonBuildMismatch {
            running_build_id: welcome.build_id,
            client_build_id: expected_build_id.to_string(),
            active_jobs,
            active_mutating_tasks,
        });
    }

    if active_jobs == 0 && active_mutating_tasks == 0 {
        let backend = DaemonCoreBackend::from_raw_handshake(
            raw,
            RecoveryPolicy::existing(
                &config.endpoint,
                config.client_kind,
                expected_build_id.to_string(),
            ),
        );
        tracing::info!(
            running_build_id = %welcome.build_id,
            running_version = %welcome.binary_version,
            running_schema = ?welcome.storage_schema_version,
            client_build_id = %expected_build_id,
            client_version = env!("CARGO_PKG_VERSION"),
            client_schema = broomie_storage::LATEST_SCHEMA_VERSION,
            running_protocol = protocol_version,
            "gracefully shutting down idle outdated daemon before respawn"
        );
        let shutdown_wait = config.connect_timeout.max(Duration::from_secs(2));
        match backend.request_shutdown(true, false).await {
            Ok((true, _)) => {
                drop(backend);
                wait_for_socket_close(&config.endpoint, shutdown_wait).await;
                remove_stale_socket_if_dead(&config.endpoint);
                return Ok(ConnectChecked::ReplacedOldDaemon);
            }
            Ok((false, _)) => {
                // Daemon refused graceful shutdown (e.g. a job became active concurrently).
            }
            Err(err) => {
                tracing::debug!(%err, "graceful shutdown RPC interrupted while closing outdated daemon");
                drop(backend);
                wait_for_socket_close(&config.endpoint, shutdown_wait).await;
                remove_stale_socket_if_dead(&config.endpoint);
                return Ok(ConnectChecked::ReplacedOldDaemon);
            }
        }
    } else {
        drop(raw);
    }

    tracing::debug!(
        running_build_id = %welcome.build_id,
        running_version = %welcome.binary_version,
        client_build_id = %expected_build_id,
        client_version = env!("CARGO_PKG_VERSION"),
        active_jobs,
        active_mutating_tasks,
        hint = "run 'broomie daemon stop --force' if a legacy daemon is stuck",
        "daemon build_id mismatch while jobs/tasks are active; falling back locally without killing daemon"
    );
    Err(BroomieError::DaemonBuildMismatch {
        running_build_id: welcome.build_id,
        client_build_id: expected_build_id.to_string(),
        active_jobs,
        active_mutating_tasks,
    })
}

async fn wait_for_socket_close(endpoint: &DaemonEndpoint, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match connect_stream(endpoint).await {
            Err(err) if is_connect_missing_or_refused(&err) => return,
            Err(_) => return,
            Ok(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
}

/// Connects to or spawns the Broomie daemon, falling back cleanly to [`RealCoreBackend::new`]
/// when `standalone == true`, `BROOMIE_NO_DAEMON=1`, or daemon startup/upgrade fails.
pub async fn connect_or_fallback(
    standalone: bool,
    client_kind: ClientKind,
) -> Result<Arc<dyn CoreBackend>, BroomieError> {
    connect_or_fallback_impl(standalone, client_kind, false).await
}

/// Connects the desktop GUI even when installed without the separate CLI binary.
/// Call only from an executable implementing the internal GUI daemon entrypoint.
pub async fn connect_gui_or_fallback(
    standalone: bool,
) -> Result<Arc<dyn CoreBackend>, BroomieError> {
    connect_or_fallback_impl(standalone, ClientKind::Gui, true).await
}

async fn connect_or_fallback_impl(
    standalone: bool,
    client_kind: ClientKind,
    allow_gui_daemon: bool,
) -> Result<Arc<dyn CoreBackend>, BroomieError> {
    let allow_async_staging = matches!(client_kind, ClientKind::Gui | ClientKind::Tui);
    if standalone
        || env_flag_enabled(BROOMIE_NO_DAEMON_ENV)
        || env_flag_enabled(BROOMIE_DAEMON_CHILD_ENV)
    {
        return Ok(Arc::new(
            RealCoreBackend::new()?.with_async_staging(allow_async_staging),
        ));
    }

    let paths = StandardPaths::resolve()?;
    let cfg = BroomieConfig::load_or_default(&paths)?;
    let endpoint = match resolve_daemon_endpoint(&paths) {
        Ok(ep) => ep,
        Err(err) => {
            tracing::warn!(
                transport = ipc_transport_label(),
                ?client_kind,
                os_errno = extract_io_os_errno(&err),
                error_code = "DAEMON_FALLBACK",
                %err,
                "failed to resolve daemon endpoint; falling back to standalone backend"
            );
            return Ok(Arc::new(
                RealCoreBackend::new_with_paths(paths)?.with_async_staging(allow_async_staging),
            ));
        }
    };

    let idle_timeout_secs = if cfg.daemon_idle_timeout_secs == 0 {
        None
    } else {
        Some(cfg.daemon_idle_timeout_secs)
    };

    let client_cfg = DaemonClientConfig {
        endpoint,
        client_kind,
        auto_spawn: cfg.daemon_auto_start,
        idle_timeout_secs,
        spawn_exe: None,
        connect_timeout: Duration::from_secs(3),
    };

    let spawned_gui_daemon_pid: Option<Arc<AtomicU32>> =
        allow_gui_daemon.then(|| Arc::new(AtomicU32::new(0)));
    let spawner: SharedDaemonSpawner = if allow_gui_daemon {
        let current = startup_exe();
        let tracked = spawned_gui_daemon_pid.clone();
        Arc::new(move |endpoint| {
            let pid = spawn_detached_gui_daemon_pid(&current, endpoint, idle_timeout_secs)?;
            if let Some(ref cell) = tracked {
                cell.store(pid, Ordering::Release);
            }
            Ok(())
        })
    } else {
        make_default_spawner(&client_cfg)
    };
    match connect_or_spawn_with_policy_and_tracked_pid(
        client_cfg,
        build_id(),
        true,
        Some(spawner),
        spawned_gui_daemon_pid,
    )
    .await
    {
        Ok(backend) => Ok(Arc::new(backend)),
        Err(err) => {
            if matches!(err, BroomieError::DaemonBuildMismatch { .. }) {
                tracing::debug!(
                    transport = ipc_transport_label(),
                    ?client_kind,
                    %err,
                    "using local standalone backend due to daemon build/schema mismatch"
                );
            } else {
                tracing::warn!(
                    transport = ipc_transport_label(),
                    ?client_kind,
                    os_errno = extract_io_os_errno(&err),
                    error_code = "DAEMON_FALLBACK",
                    %err,
                    "daemon unavailable; falling back to local standalone backend"
                );
            }
            Ok(Arc::new(
                RealCoreBackend::new_with_paths(paths)?.with_async_staging(allow_async_staging),
            ))
        }
    }
}

/// Isolated test helper matching [`connect_or_fallback`] using explicit `paths`, `no_daemon_env`, and `endpoint`.
#[doc(hidden)]
pub async fn connect_or_fallback_with_paths(
    standalone: bool,
    no_daemon_env: bool,
    paths: StandardPaths,
    endpoint: DaemonEndpoint,
    client_kind: ClientKind,
) -> Result<Arc<dyn CoreBackend>, BroomieError> {
    let profile = PlatformProfile::detect();
    let cfg = BroomieConfig::load_or_default(&paths)?;
    let allow_async_staging = matches!(client_kind, ClientKind::Gui | ClientKind::Tui);
    let make_local = || -> Result<Arc<dyn CoreBackend>, BroomieError> {
        Ok(Arc::new(
            RealCoreBackend::with_context(profile.clone(), paths.clone(), cfg.clone(), None)?
                .with_async_staging(allow_async_staging),
        ))
    };

    if standalone || no_daemon_env {
        return make_local();
    }

    let idle_timeout_secs = if cfg.daemon_idle_timeout_secs == 0 {
        None
    } else {
        Some(cfg.daemon_idle_timeout_secs)
    };

    let client_cfg = DaemonClientConfig {
        endpoint,
        client_kind,
        auto_spawn: cfg.daemon_auto_start,
        idle_timeout_secs,
        spawn_exe: None,
        connect_timeout: Duration::from_secs(3),
    };

    let spawner = make_default_spawner(&client_cfg);
    match connect_or_spawn_with_policy(client_cfg, build_id(), true, Some(spawner)).await {
        Ok(backend) => Ok(Arc::new(backend)),
        Err(_) => make_local(),
    }
}

fn env_flag_enabled(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| {
        let t = v.trim();
        t == "1" || t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("yes")
    })
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn is_permission_denied_error(err: &BroomieError) -> bool {
    match err {
        BroomieError::Recovery(broomie_recovery::RecoveryError::PermissionDenied { .. }) => true,
        BroomieError::Io(io_err) => io_err.kind() == std::io::ErrorKind::PermissionDenied,
        BroomieError::Other(msg) => {
            let lower = msg.to_ascii_lowercase();
            lower.contains("permission denied") || lower.contains("operation not permitted")
        }
        _ => false,
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn merge_tcc_fallback_events(
    ipc_events: &[CoreEvent],
    local_events: Vec<CoreEvent>,
) -> Vec<CoreEvent> {
    let ipc_sessions = ipc_events.iter().find_map(|ev| match ev {
        CoreEvent::TrashUndoReady { sessions, .. } => Some(sessions),
        _ => None,
    });
    let ipc_emptied = ipc_events.iter().find_map(|ev| match ev {
        CoreEvent::TrashEmptied(summary) if !summary.dry_run => Some(summary),
        _ => None,
    });

    local_events
        .into_iter()
        .map(|ev| match ev {
            CoreEvent::TrashUndoReady {
                mut sessions,
                items,
                permission_notices,
            } => {
                if sessions.is_empty()
                    && let Some(daemon_sessions) = ipc_sessions
                    && !daemon_sessions.is_empty()
                {
                    sessions = daemon_sessions.clone();
                }
                CoreEvent::TrashUndoReady {
                    sessions,
                    items,
                    permission_notices,
                }
            }
            CoreEvent::TrashEmptied(mut summary) => {
                if !summary.dry_run
                    && let Some(daemon_summary) = ipc_emptied
                {
                    summary.items_removed = summary
                        .items_removed
                        .saturating_add(daemon_summary.items_removed);
                    summary.bytes_freed = summary
                        .bytes_freed
                        .saturating_add(daemon_summary.bytes_freed);
                    for root in &daemon_summary.trash_roots {
                        if !summary.trash_roots.contains(root) {
                            summary.trash_roots.push(root.clone());
                        }
                    }
                }
                CoreEvent::TrashEmptied(summary)
            }
            other => other,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use broomie_recovery::{AuditUndoSession, TrashItem, TrashPermissionNotice};
    use chrono::Utc;

    #[test]
    fn daemon_command_done_preserves_update_check_unavailability() {
        let failure = BroomieError::UpdateCheckUnavailable("DNS resolution failed".to_string());
        assert!(matches!(
            classify_command_error(Some(failure.to_string())),
            BroomieError::UpdateCheckUnavailable(reason) if reason == "DNS resolution failed"
        ));
        assert!(matches!(
            classify_command_error(Some("failed to verify update signature".to_string())),
            BroomieError::Other(_)
        ));
    }

    #[test]
    fn merge_tcc_fallback_events_preserves_daemon_audit_sessions_when_local_empty() {
        let now = Utc::now();
        let ipc_sessions = vec![AuditUndoSession {
            session_id: "daemon-sess-1".to_string(),
            cleaner_ids: vec!["system.downloads".to_string()],
            timestamp: now,
            matched_items: Vec::new(),
            unmatched_paths: vec!["/Users/alice/Downloads/old.dmg".to_string()],
            total_bytes: 0,
        }];
        let ipc = vec![CoreEvent::TrashUndoReady {
            sessions: ipc_sessions,
            items: Vec::new(),
            permission_notices: vec![TrashPermissionNotice {
                path: PathBuf::from("/Users/alice/.Trash"),
                hint: "Full Disk Access required".to_string(),
            }],
        }];
        let local_item = TrashItem {
            id: "macos:/Users/alice/.Trash/old.dmg".to_string(),
            name: "old.dmg".to_string(),
            trash_path: PathBuf::from("/Users/alice/.Trash/old.dmg"),
            metadata_path: None,
            original_path: Some(PathBuf::from("/Users/alice/Downloads/old.dmg")),
            deleted_at: Some(now),
            size_bytes: 1024,
            is_dir: false,
            source_trash_dir: PathBuf::from("/Users/alice/.Trash"),
        };
        let local = vec![CoreEvent::TrashUndoReady {
            sessions: Vec::new(),
            items: vec![local_item.clone()],
            permission_notices: Vec::new(),
        }];

        let merged = merge_tcc_fallback_events(&ipc, local);
        match merged.as_slice() {
            [
                CoreEvent::TrashUndoReady {
                    sessions,
                    items,
                    permission_notices,
                },
            ] => {
                assert_eq!(sessions.len(), 1);
                assert_eq!(sessions[0].session_id, "daemon-sess-1");
                assert_eq!(items, &[local_item]);
                assert!(permission_notices.is_empty());
            }
            other => panic!("unexpected merged events: {other:?}"),
        }
    }

    #[test]
    fn is_permission_denied_error_recognizes_recovery_io_and_ipc_messages() {
        let rec_err = BroomieError::Recovery(broomie_recovery::RecoveryError::PermissionDenied {
            path: PathBuf::from("/Users/alice/.Trash"),
            hint: "FDA".to_string(),
        });
        assert!(is_permission_denied_error(&rec_err));
        assert!(is_permission_denied_error(&BroomieError::Io(
            std::io::Error::from(std::io::ErrorKind::PermissionDenied)
        )));
        assert!(is_permission_denied_error(&BroomieError::Other(
            "recovery error: permission denied opening /Users/alice/.Trash".to_string()
        )));
        assert!(!is_permission_denied_error(&BroomieError::NotFound(
            "missing".to_string()
        )));
    }

    #[test]
    fn merge_tcc_fallback_events_combines_live_empty_trash_counts() {
        let ipc = vec![CoreEvent::TrashEmptied(
            broomie_recovery::EmptyTrashSummary {
                dry_run: false,
                items_removed: 1,
                bytes_freed: 700,
                failed_count: 1,
                errors: vec![broomie_recovery::TrashEmptyError {
                    path: PathBuf::from("/Users/alice/.Trash"),
                    error: "Permission denied".to_string(),
                }],
                permission_notices: vec![TrashPermissionNotice {
                    path: PathBuf::from("/Users/alice/.Trash"),
                    hint: "Full Disk Access required".to_string(),
                }],
                trash_roots: vec![PathBuf::from("/Volumes/USB/.Trashes/501")],
            },
        )];
        let local = vec![CoreEvent::TrashEmptied(
            broomie_recovery::EmptyTrashSummary {
                dry_run: false,
                items_removed: 2,
                bytes_freed: 1_500,
                failed_count: 0,
                errors: Vec::new(),
                permission_notices: Vec::new(),
                trash_roots: vec![PathBuf::from("/Users/alice/.Trash")],
            },
        )];

        let merged = merge_tcc_fallback_events(&ipc, local);
        match merged.as_slice() {
            [CoreEvent::TrashEmptied(summary)] => {
                assert!(!summary.dry_run);
                assert_eq!(summary.items_removed, 3);
                assert_eq!(summary.bytes_freed, 2_200);
                assert_eq!(summary.failed_count, 0);
                assert!(summary.permission_notices.is_empty());
                assert_eq!(summary.trash_roots.len(), 2);
            }
            other => panic!("unexpected merged events: {other:?}"),
        }
    }

    #[test]
    fn daemon_reports_newer_schema_distinguishes_legacy_from_future_daemons() {
        let latest = broomie_storage::LATEST_SCHEMA_VERSION;
        let legacy_max = broomie_storage::LEGACY_MAX_SCHEMA_VERSION;
        assert!(!daemon_reports_newer_schema("0.8.0", None));
        assert!(!daemon_reports_newer_schema("0.9.0", Some(1)));
        assert!(!daemon_reports_newer_schema("0.7.0", Some(2)));
        assert!(!daemon_reports_newer_schema("0.8.0", Some(legacy_max)));
        assert!(!daemon_reports_newer_schema("0.9.1", Some(latest)));
        assert!(daemon_reports_newer_schema("0.9.1", Some(latest + 1)));
        assert!(daemon_reports_newer_schema("0.10.0", Some(latest + 1)));
    }

    #[test]
    fn idempotent_retry_classifier_excludes_mutations_and_session_creating_scans() {
        assert!(is_idempotent_retryable_command(
            &CoreCommand::DetectPlatform
        ));
        assert!(is_idempotent_retryable_command(&CoreCommand::ScanDisk {
            root: PathBuf::from("/tmp"),
            max_depth: Some(3),
        }));
        assert!(is_idempotent_retryable_command(
            &CoreCommand::InspectCollectorBasketRisks { items: Vec::new() }
        ));
        assert!(is_idempotent_retryable_command(
            &CoreCommand::InspectActiveCleanBlockers { items: Vec::new() }
        ));
        assert!(!is_idempotent_retryable_command(
            &CoreCommand::QuitBlockingProcesses {
                targets: Vec::new(),
                force: false,
            }
        ));
        assert!(is_idempotent_retryable_command(
            &CoreCommand::ExportMachineBundle { out_path: None }
        ));
        assert!(!is_idempotent_retryable_command(
            &CoreCommand::ExportMachineBundle {
                out_path: Some(PathBuf::from("/tmp/bundle.json")),
            }
        ));
        assert!(!is_idempotent_retryable_command(&CoreCommand::CleanItems {
            items: Vec::new(),
            mode: crate::config::DeletionMode::DryRun,
            allow_active: false,
        }));
        assert!(!is_idempotent_retryable_command(&CoreCommand::SaveConfig(
            Box::default()
        )));
        assert!(!is_idempotent_retryable_command(
            &CoreCommand::StartRecoveryScan {
                source_path: PathBuf::from("/tmp"),
                mode: crate::recovery::ScanMode::UnusedOnly,
                categories: Vec::new(),
                resume_session_id: None,
                allow_failing_drive: false,
                unlocked_session_id: None,
                nsrl_skip_known_good: None,
            }
        ));
        assert!(!is_idempotent_retryable_command(
            &CoreCommand::ScanLostPartition {
                source_path: PathBuf::from("/tmp"),
                partition_offset: 0,
                partition_length: 1024,
                config: Box::new(crate::recovery::RecoveryScanConfig {
                    source_path: PathBuf::from("/tmp"),
                    source_kind: crate::recovery::RecoverySourceKind::Image,
                    mode: crate::recovery::ScanMode::UnusedOnly,
                    categories: crate::recovery::ScanCategories::all(),
                    max_candidates: None,
                    max_file_size: None,
                    include_resident_data: false,
                }),
                unlocked_session_id: None,
            }
        ));
    }

    #[allow(clippy::expect_used)]
    #[tokio::test]
    async fn core38_dispatch_config_updated_syncs_local_elevation_backend() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let paths = StandardPaths::for_home(home);
        let profile = PlatformProfile {
            os: broomie_platform::OsKind::Linux(broomie_platform::LinuxDistro::Arch),
            arch: "x86_64".to_string(),
            hostname: "client-unit-test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: broomie_platform::PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        let local = Arc::new(
            RealCoreBackend::with_context(profile, paths, BroomieConfig::default(), None)
                .expect("local backend"),
        );
        let local_cell = OnceCell::new();
        local_cell
            .set((Arc::clone(&local), false, false))
            .ok()
            .expect("set local cell");

        let config_lock = RwLock::new(BroomieConfig::default());
        let pending = Mutex::new(HashMap::new());
        let jobs = AtomicUsize::new(0);
        let in_ram = StdMutex::new(HashSet::new());

        let updated_cfg = BroomieConfig {
            keep_latest_sdk_count: 19,
            ..Default::default()
        };

        let (push_tx, _push_rx) = broadcast::channel(8);
        dispatch_server_frame(
            ServerFrame::Event {
                req_id: 1,
                event: Box::new(CoreEvent::ConfigUpdated(Box::new(updated_cfg))),
            },
            &pending,
            &config_lock,
            &jobs,
            &in_ram,
            &local_cell,
            &push_tx,
        )
        .await;

        assert_eq!(config_lock.read().expect("read").keep_latest_sdk_count, 19);
        assert_eq!(local.config().keep_latest_sdk_count, 19);
    }

    #[allow(clippy::expect_used)]
    #[test]
    fn gui_daemon_teardown_policy_only_stops_single_client_ephemeral_gui_child() {
        let ephemeral_gui_child = DaemonStatusInfo {
            pid: 4242,
            binary_version: "1.3.0".to_string(),
            build_id: "build-test".to_string(),
            protocol_version: DAEMON_PROTOCOL_VERSION,
            uptime_secs: 12,
            persistent: false,
            idle_timeout_secs: Some(300),
            connected_clients: 1,
            active_commands: 0,
            active_jobs: 0,
            total_jobs: 0,
            sentinel_embedded: false,
            socket_path: "/tmp/broomie-test/daemon.sock".to_string(),
            warm_telemetry_ready: true,
        };

        assert_eq!(
            evaluate_gui_daemon_teardown_policy(true, &ephemeral_gui_child),
            GuiDaemonQuitAction::ShutdownAndWait
        );
        // External CLI/LaunchAgent daemon (not GUI child) must never be killed on GUI quit.
        assert_eq!(
            evaluate_gui_daemon_teardown_policy(false, &ephemeral_gui_child),
            GuiDaemonQuitAction::KeepRunningNotGuiChild
        );

        let mut persistent_status = ephemeral_gui_child.clone();
        persistent_status.persistent = true;
        persistent_status.idle_timeout_secs = None;
        assert_eq!(
            evaluate_gui_daemon_teardown_policy(true, &persistent_status),
            GuiDaemonQuitAction::KeepRunningPersistent
        );

        let mut sentinel_status = ephemeral_gui_child.clone();
        sentinel_status.sentinel_embedded = true;
        assert_eq!(
            evaluate_gui_daemon_teardown_policy(true, &sentinel_status),
            GuiDaemonQuitAction::KeepRunningEmbeddedSentinel
        );

        let mut multi_client_status = ephemeral_gui_child.clone();
        multi_client_status.connected_clients = 2;
        assert_eq!(
            evaluate_gui_daemon_teardown_policy(true, &multi_client_status),
            GuiDaemonQuitAction::KeepRunningOtherClients
        );

        let mut active_job_status = ephemeral_gui_child;
        active_job_status.active_jobs = 1;
        assert_eq!(
            evaluate_gui_daemon_teardown_policy(true, &active_job_status),
            GuiDaemonQuitAction::KeepRunningActiveJobs
        );
    }

    #[allow(clippy::expect_used)]
    #[tokio::test]
    async fn shutdown_gui_managed_daemon_on_quit_executes_policy_cleanly() {
        struct FakeDaemonCtrl {
            gui_child: bool,
            status: DaemonStatusInfo,
            shutdown_calls: Arc<StdMutex<Vec<(bool, bool)>>>,
        }

        #[async_trait]
        impl DaemonControl for FakeDaemonCtrl {
            async fn daemon_status(&self) -> Result<DaemonStatusInfo, BroomieError> {
                Ok(self.status.clone())
            }
            async fn list_background_jobs(&self) -> Result<Vec<BackgroundJobInfo>, BroomieError> {
                Ok(Vec::new())
            }
            async fn submit_background_job(
                &self,
                _label: String,
                _cmd: CoreCommand,
            ) -> Result<BackgroundJobInfo, BroomieError> {
                Err(BroomieError::Other("unused".to_string()))
            }
            async fn attach_background_job(
                &self,
                _job_id: String,
                _events: mpsc::Sender<CoreEvent>,
                _cancel: CancellationToken,
            ) -> Result<BackgroundJobInfo, BroomieError> {
                Err(BroomieError::Other("unused".to_string()))
            }
            async fn cancel_background_job(&self, _job_id: String) -> Result<bool, BroomieError> {
                Ok(false)
            }
            async fn request_shutdown(
                &self,
                graceful: bool,
                force: bool,
            ) -> Result<(bool, String), BroomieError> {
                self.shutdown_calls
                    .lock()
                    .expect("lock")
                    .push((graceful, force));
                Ok((true, "shutting down".to_string()))
            }
            fn daemon_pid(&self) -> Option<u32> {
                Some(self.status.pid)
            }
            fn is_gui_managed_child(&self) -> bool {
                self.gui_child
            }
        }

        let base_status = DaemonStatusInfo {
            pid: 0,
            binary_version: "1.3.0".to_string(),
            build_id: "b".to_string(),
            protocol_version: DAEMON_PROTOCOL_VERSION,
            uptime_secs: 5,
            persistent: false,
            idle_timeout_secs: Some(300),
            connected_clients: 1,
            active_commands: 0,
            active_jobs: 0,
            total_jobs: 0,
            sentinel_embedded: false,
            socket_path: String::new(),
            warm_telemetry_ready: true,
        };

        let calls_keep = Arc::new(StdMutex::new(Vec::new()));
        let external_ctrl: Arc<dyn DaemonControl> = Arc::new(FakeDaemonCtrl {
            gui_child: false,
            status: base_status.clone(),
            shutdown_calls: Arc::clone(&calls_keep),
        });
        assert_eq!(
            shutdown_gui_managed_daemon_on_quit(external_ctrl, Duration::from_millis(50)).await,
            GuiDaemonQuitAction::KeepRunningNotGuiChild
        );
        assert!(calls_keep.lock().expect("lock").is_empty());

        let calls_stop = Arc::new(StdMutex::new(Vec::new()));
        let child_ctrl: Arc<dyn DaemonControl> = Arc::new(FakeDaemonCtrl {
            gui_child: true,
            status: base_status,
            shutdown_calls: Arc::clone(&calls_stop),
        });
        assert_eq!(
            shutdown_gui_managed_daemon_on_quit(child_ctrl, Duration::from_millis(50)).await,
            GuiDaemonQuitAction::ShutdownAndWait
        );
        assert_eq!(*calls_stop.lock().expect("lock"), vec![(true, false)]);
    }

    #[allow(clippy::expect_used)]
    #[tokio::test]
    async fn cancel_grace_timeout_unblocks_execute_and_attach_on_silent_daemon() {
        let (write_tx, mut write_rx) = mpsc::channel::<OutboundClientFrame>(16);
        let conn = Arc::new(DaemonConnection {
            generation: 1,
            daemon_pid: 42,
            daemon_build_id: "test-build".to_string(),
            base_uptime_secs: 0,
            connected_at: Instant::now(),
            persistent: false,
            socket_path: "/tmp/broomie-silent-daemon.sock".to_string(),
            known_active_jobs: Arc::new(AtomicUsize::new(0)),
            next_req_id: AtomicU64::new(1),
            write_tx,
            pending: Arc::new(Mutex::new(HashMap::new())),
            closed: CancellationToken::new(),
        });

        // 1. Execute against a silent/wedged daemon unblocks with Cancelled after grace timeout.
        let (ev_tx, _ev_rx) = mpsc::channel(8);
        let cancel_exec = CancellationToken::new();
        let dispatched_exec = Arc::new(AtomicBool::new(false));
        let conn_exec = Arc::clone(&conn);
        let cancel_exec_task = cancel_exec.clone();
        let dispatched_exec_task = Arc::clone(&dispatched_exec);
        let exec_handle = tokio::spawn(async move {
            DaemonSessionManager::send_execute_once_on_conn_with_grace(
                &conn_exec,
                CoreCommand::DetectPlatform,
                ev_tx,
                &cancel_exec_task,
                &dispatched_exec_task,
                Duration::from_millis(60),
            )
            .await
        });

        let exec_outbound = tokio::time::timeout(Duration::from_secs(1), write_rx.recv())
            .await
            .expect("receive execute frame")
            .expect("outbound frame");
        let exec_req_id = match exec_outbound.frame {
            ClientFrame::Execute { req_id, .. } => req_id,
            other => panic!("expected ClientFrame::Execute, got {other:?}"),
        };

        cancel_exec.cancel();
        let cancel_outbound = tokio::time::timeout(Duration::from_secs(1), write_rx.recv())
            .await
            .expect("receive cancel frame")
            .expect("outbound frame");
        assert!(matches!(
            cancel_outbound.frame,
            ClientFrame::Cancel { req_id } if req_id == exec_req_id
        ));

        // Never send CommandDone; client must still unblock within grace timeout.
        let exec_res = tokio::time::timeout(Duration::from_secs(1), exec_handle)
            .await
            .expect("cancelled execute must unblock")
            .expect("join execute");
        assert!(
            matches!(
                exec_res,
                Err(PendingTerminalError::CommandOrServer(
                    BroomieError::Cancelled
                ))
            ),
            "expected Cancelled on grace timeout, got {exec_res:?}"
        );
        assert!(
            conn.pending.lock().await.is_empty(),
            "pending map must not leak req_id after execute cancel timeout"
        );

        // 2. AttachJob against a silent/wedged daemon also unblocks with Cancelled and cleans up pending.
        let (attach_ev_tx, _attach_ev_rx) = mpsc::channel(8);
        let cancel_attach = CancellationToken::new();
        let dispatched_attach = Arc::new(AtomicBool::new(false));
        let conn_attach = Arc::clone(&conn);
        let cancel_attach_task = cancel_attach.clone();
        let dispatched_attach_task = Arc::clone(&dispatched_attach);
        let attach_handle = tokio::spawn(async move {
            DaemonSessionManager::attach_background_job_once_with_grace(
                &conn_attach,
                "job-wedged",
                attach_ev_tx,
                &cancel_attach_task,
                &dispatched_attach_task,
                Duration::from_millis(60),
            )
            .await
        });

        let attach_outbound = tokio::time::timeout(Duration::from_secs(1), write_rx.recv())
            .await
            .expect("receive attach frame")
            .expect("outbound frame");
        let attach_req_id = match attach_outbound.frame {
            ClientFrame::AttachJob { req_id, .. } => req_id,
            other => panic!("expected ClientFrame::AttachJob, got {other:?}"),
        };

        cancel_attach.cancel();
        let attach_cancel_outbound = tokio::time::timeout(Duration::from_secs(1), write_rx.recv())
            .await
            .expect("receive attach cancel frame")
            .expect("outbound frame");
        assert!(matches!(
            attach_cancel_outbound.frame,
            ClientFrame::Cancel { req_id } if req_id == attach_req_id
        ));

        let attach_res = tokio::time::timeout(Duration::from_secs(1), attach_handle)
            .await
            .expect("cancelled attach must unblock")
            .expect("join attach");
        assert!(
            matches!(
                attach_res,
                Err(PendingTerminalError::CommandOrServer(
                    BroomieError::Cancelled
                ))
            ),
            "expected Cancelled on attach grace timeout, got {attach_res:?}"
        );
        assert!(
            conn.pending.lock().await.is_empty(),
            "pending map must not leak req_id after attach cancel timeout"
        );
    }
}
