use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use broomie_platform::{
    PlatformProfile, ProcessInspector, ProcessSignaler, SignalKind, StandardPaths,
};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, OnceCell, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::config::BroomieConfig;
use crate::daemon::protocol::{
    BackgroundJobInfo, ClientFrame, ClientKind, DAEMON_PROTOCOL_VERSION, DaemonStatusInfo,
    ServerFrame, read_frame, write_frame,
};
#[cfg(unix)]
use crate::daemon::transport::ensure_secure_socket_dir;
use crate::daemon::transport::{
    DaemonEndpoint, DaemonLock, connect_stream, remove_stale_socket_if_dead,
    resolve_daemon_endpoint, spawn_detached_daemon,
};
use crate::daemon::{
    BROOMIE_DAEMON_CHILD_ENV, BROOMIE_NO_DAEMON_ENV, DEFAULT_DAEMON_IDLE_TIMEOUT_SECS, build_id,
    startup_exe,
};
use crate::engine::RealCoreBackend;
use crate::error::BroomieError;
use crate::events::{
    BackendMode, BackendRuntimeInfo, CoreBackend, CoreCommand, CoreEvent, DaemonControl,
};
use crate::optimizer::OptimizationAction;
use crate::storage::StorageDb;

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

enum PendingRequest {
    Execute {
        events: mpsc::UnboundedSender<CoreEvent>,
        done: oneshot::Sender<Result<(), BroomieError>>,
    },
    AttachJob {
        events: mpsc::UnboundedSender<CoreEvent>,
        done: oneshot::Sender<Result<BackgroundJobInfo, BroomieError>>,
    },
    Single(oneshot::Sender<Result<ServerFrame, BroomieError>>),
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

struct DaemonRpcControl {
    daemon_pid: u32,
    endpoint: DaemonEndpoint,
    known_active_jobs: Arc<AtomicUsize>,
    next_req_id: AtomicU64,
    write_tx: mpsc::Sender<ClientFrame>,
    pending: Arc<Mutex<HashMap<u64, PendingRequest>>>,
    shutdown: CancellationToken,
}

impl DaemonRpcControl {
    async fn single_rpc(
        &self,
        frame: ClientFrame,
        req_id: u64,
    ) -> Result<ServerFrame, BroomieError> {
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self.pending.lock().await;
            if self.shutdown.is_cancelled() {
                return Err(BroomieError::Other(
                    "daemon IPC connection closed".to_string(),
                ));
            }
            guard.insert(req_id, PendingRequest::Single(tx));
        }

        if let Err(err) = self.write_tx.send(frame).await {
            self.pending.lock().await.remove(&req_id);
            return Err(BroomieError::Other(format!(
                "failed to send frame to daemon: {err}"
            )));
        }

        rx.await
            .map_err(|_| BroomieError::Other("daemon RPC response channel closed".to_string()))?
    }
}

#[async_trait]
impl DaemonControl for DaemonRpcControl {
    async fn daemon_status(&self) -> Result<DaemonStatusInfo, BroomieError> {
        let req_id = self.next_req_id.fetch_add(1, Ordering::SeqCst);
        match self
            .single_rpc(ClientFrame::DaemonStatus { req_id }, req_id)
            .await?
        {
            ServerFrame::Status { status, .. } => {
                self.known_active_jobs
                    .store(status.active_jobs, Ordering::SeqCst);
                Ok(status)
            }
            other => Err(BroomieError::Other(format!(
                "unexpected response to DaemonStatus: {other:?}"
            ))),
        }
    }

    async fn list_background_jobs(&self) -> Result<Vec<BackgroundJobInfo>, BroomieError> {
        let req_id = self.next_req_id.fetch_add(1, Ordering::SeqCst);
        match self
            .single_rpc(ClientFrame::ListJobs { req_id }, req_id)
            .await?
        {
            ServerFrame::JobsList { jobs, .. } => Ok(jobs),
            other => Err(BroomieError::Other(format!(
                "unexpected response to ListJobs: {other:?}"
            ))),
        }
    }

    async fn submit_background_job(
        &self,
        label: String,
        cmd: CoreCommand,
    ) -> Result<BackgroundJobInfo, BroomieError> {
        let req_id = self.next_req_id.fetch_add(1, Ordering::SeqCst);
        match self
            .single_rpc(
                ClientFrame::SubmitJob {
                    req_id,
                    label,
                    cmd: Box::new(cmd),
                },
                req_id,
            )
            .await?
        {
            ServerFrame::JobSubmitted { job, .. } => {
                self.known_active_jobs.fetch_add(1, Ordering::SeqCst);
                Ok(job)
            }
            other => Err(BroomieError::Other(format!(
                "unexpected response to SubmitJob: {other:?}"
            ))),
        }
    }

    async fn attach_background_job(
        &self,
        job_id: String,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<BackgroundJobInfo, BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let req_id = self.next_req_id.fetch_add(1, Ordering::SeqCst);
        let (ev_fwd_tx, mut ev_fwd_rx) = mpsc::unbounded_channel::<CoreEvent>();
        let (done_tx, done_rx) = oneshot::channel();
        {
            let mut guard = self.pending.lock().await;
            if self.shutdown.is_cancelled() {
                return Err(BroomieError::Other(
                    "daemon IPC connection closed".to_string(),
                ));
            }
            guard.insert(
                req_id,
                PendingRequest::AttachJob {
                    events: ev_fwd_tx,
                    done: done_tx,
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

        if let Err(err) = self
            .write_tx
            .send(ClientFrame::AttachJob { req_id, job_id })
            .await
        {
            self.pending.lock().await.remove(&req_id);
            return Err(BroomieError::Other(format!(
                "failed to send AttachJob frame to daemon: {err}"
            )));
        }

        let cancel_tx = self.write_tx.clone();
        let cancel_listener = cancel.clone();
        let cancel_guard = CancellationToken::new();
        let cancel_guard_clone = cancel_guard.clone();
        let cancel_handle = AbortOnDrop::new(tokio::spawn(async move {
            tokio::select! {
                _ = cancel_guard_clone.cancelled() => {}
                _ = cancel_listener.cancelled() => {
                    drop(cancel_tx.send(ClientFrame::Cancel { req_id }).await);
                }
            }
        }));

        let res = done_rx.await.map_err(|_| {
            BroomieError::Other("daemon attach response channel closed".to_string())
        })?;
        cancel_guard.cancel();
        drop(cancel_handle);
        drop(fwd_handle.finish().await);
        res
    }

    async fn cancel_background_job(&self, job_id: String) -> Result<bool, BroomieError> {
        let req_id = self.next_req_id.fetch_add(1, Ordering::SeqCst);
        match self
            .single_rpc(ClientFrame::CancelJob { req_id, job_id }, req_id)
            .await?
        {
            ServerFrame::JobCancelled { cancelled, .. } => Ok(cancelled),
            other => Err(BroomieError::Other(format!(
                "unexpected response to CancelJob: {other:?}"
            ))),
        }
    }

    async fn request_shutdown(
        &self,
        graceful: bool,
        force: bool,
    ) -> Result<(bool, String), BroomieError> {
        let req_id = self.next_req_id.fetch_add(1, Ordering::SeqCst);
        match self
            .single_rpc(
                ClientFrame::DaemonShutdown {
                    req_id,
                    graceful,
                    force,
                },
                req_id,
            )
            .await?
        {
            ServerFrame::ShutdownAck {
                accepted, reason, ..
            } => Ok((accepted, reason)),
            other => Err(BroomieError::Other(format!(
                "unexpected response to DaemonShutdown: {other:?}"
            ))),
        }
    }

    fn daemon_endpoint(&self) -> Option<DaemonEndpoint> {
        Some(self.endpoint.clone())
    }

    fn daemon_pid(&self) -> Option<u32> {
        Some(self.daemon_pid)
    }
}

/// [`CoreBackend`] implementation backed by a persistent multiplexed IPC connection to `broomie daemon`.
pub struct DaemonCoreBackend {
    profile: PlatformProfile,
    paths: StandardPaths,
    config: Arc<RwLock<BroomieConfig>>,
    client_kind: ClientKind,
    daemon_pid: u32,
    daemon_build_id: String,
    base_uptime_secs: u64,
    connected_at: Instant,
    persistent: bool,
    socket_path: String,
    endpoint: DaemonEndpoint,
    control: Arc<DaemonRpcControl>,
    local_elevation_backend: OnceCell<(Arc<RealCoreBackend>, bool, bool)>,
    shutdown: CancellationToken,
}

impl Drop for DaemonCoreBackend {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

impl DaemonCoreBackend {
    async fn connect_raw(
        endpoint: &DaemonEndpoint,
        client_kind: ClientKind,
        client_build_id: &str,
    ) -> Result<(Self, WelcomeSnapshot, u32, usize, usize), ConnectAttemptError> {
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

        let shared_config = Arc::new(RwLock::new(snapshot.config.clone()));
        let known_active_jobs = Arc::new(AtomicUsize::new(snapshot.active_jobs));
        let pending: Arc<Mutex<HashMap<u64, PendingRequest>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (write_tx, mut write_rx) = mpsc::channel::<ClientFrame>(256);
        let shutdown = CancellationToken::new();

        let writer_shutdown = shutdown.clone();
        let writer_pending = Arc::clone(&pending);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = writer_shutdown.cancelled() => break,
                    maybe_frame = write_rx.recv() => {
                        let Some(frame) = maybe_frame else { break; };
                        if write_frame(&mut write_half, &frame).await.is_err() {
                            break;
                        }
                    }
                }
            }
            writer_shutdown.cancel();
            fail_all_pending(&writer_pending, "daemon IPC writer closed").await;
            drop(write_half.shutdown().await);
        });

        let reader_pending = Arc::clone(&pending);
        let reader_cfg = Arc::clone(&shared_config);
        let reader_jobs = Arc::clone(&known_active_jobs);
        let reader_shutdown = shutdown.clone();
        tokio::spawn(async move {
            loop {
                let frame_res = tokio::select! {
                    _ = reader_shutdown.cancelled() => break,
                    res = read_frame::<_, ServerFrame>(&mut reader) => res,
                };
                match frame_res {
                    Ok(Some(frame)) => {
                        dispatch_server_frame(frame, &reader_pending, &reader_cfg, &reader_jobs)
                            .await;
                    }
                    Ok(None) | Err(_) => break,
                }
            }
            reader_shutdown.cancel();
            fail_all_pending(&reader_pending, "daemon IPC connection closed").await;
        });

        let control = Arc::new(DaemonRpcControl {
            daemon_pid: snapshot.pid,
            endpoint: endpoint.clone(),
            known_active_jobs,
            next_req_id: AtomicU64::new(1),
            write_tx,
            pending,
            shutdown: shutdown.clone(),
        });

        let backend = Self {
            profile: snapshot.profile.clone(),
            paths: snapshot.paths.clone(),
            config: shared_config,
            client_kind,
            daemon_pid: snapshot.pid,
            daemon_build_id: snapshot.build_id.clone(),
            base_uptime_secs: snapshot.uptime_secs,
            connected_at: Instant::now(),
            persistent: snapshot.persistent,
            socket_path: snapshot.socket_path.clone(),
            endpoint: endpoint.clone(),
            control,
            local_elevation_backend: OnceCell::new(),
            shutdown,
        };

        Ok((
            backend,
            snapshot,
            protocol_version,
            active_jobs,
            active_mutating_tasks,
        ))
    }

    async fn get_or_init_local_elevation_backend(
        &self,
    ) -> Result<&(Arc<RealCoreBackend>, bool, bool), BroomieError> {
        self.local_elevation_backend
            .get_or_try_init(|| async {
                let db_path = self.paths.broomie_telemetry_db();
                let (storage, db_existed_before, has_local_storage) =
                    tokio::task::spawn_blocking(move || {
                        let existed = db_path.exists();
                        match StorageDb::open(&db_path) {
                            Ok(db) => (Some(db), existed, true),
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

                let local = RealCoreBackend::with_context(
                    self.profile.clone(),
                    self.paths.clone(),
                    self.config(),
                    storage,
                )?
                .with_daemon_endpoint(self.endpoint.clone());
                Ok((Arc::new(local), db_existed_before, has_local_storage))
            })
            .await
    }

    async fn execute_local_elevated(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let (local, db_existed_before, has_local_storage) =
            self.get_or_init_local_elevation_backend().await?;
        let is_clean_elevated = matches!(cmd, CoreCommand::CleanItemsElevated { .. });
        if !is_clean_elevated {
            return local.execute(cmd, events, cancel).await;
        }

        let clean_items = match &cmd {
            CoreCommand::CleanItemsElevated { items, .. } => items.clone(),
            _ => Vec::new(),
        };
        let (local_tx, mut local_rx) = mpsc::channel::<CoreEvent>(64);
        let fwd_events = events.clone();
        let summary_slot = Arc::new(Mutex::new(None));
        let summary_capture = Arc::clone(&summary_slot);

        let fwd_task = tokio::spawn(async move {
            while let Some(ev) = local_rx.recv().await {
                if let CoreEvent::CleanCompleted(ref summary) = ev {
                    *summary_capture.lock().await = Some(summary.clone());
                }
                if fwd_events.send(ev).await.is_err() {
                    break;
                }
            }
        });

        let res = local.execute(cmd, local_tx, cancel).await;
        drop(fwd_task.await);

        // If `local` already had on-disk telemetry DB and it existed before (shared with the daemon),
        // SafetyGuard already persisted every CleanItemOutcome audit row directly to SQLite.
        // Otherwise (e.g. daemon running with an in-memory DB in tests, or local DB open failed),
        // forward outcomes to the daemon via RecordElevatedAudit.
        let need_ipc_audit = !*db_existed_before || !*has_local_storage;
        if need_ipc_audit && let Some(summary) = summary_slot.lock().await.take() {
            let item_map: HashMap<String, _> =
                clean_items.into_iter().map(|i| (i.id.clone(), i)).collect();
            for outcome in summary.outcomes {
                if let Some(item) = item_map.get(&outcome.item_id) {
                    let (audit_tx, _audit_rx) = mpsc::channel(4);
                    if let Err(err) = self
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

        res
    }

    async fn send_execute_over_ipc(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let req_id = self.control.next_req_id.fetch_add(1, Ordering::SeqCst);
        let (ev_fwd_tx, mut ev_fwd_rx) = mpsc::unbounded_channel::<CoreEvent>();
        let (done_tx, done_rx) = oneshot::channel();
        {
            let mut guard = self.control.pending.lock().await;
            if self.shutdown.is_cancelled() {
                return Err(BroomieError::Other(
                    "daemon IPC connection closed".to_string(),
                ));
            }
            guard.insert(
                req_id,
                PendingRequest::Execute {
                    events: ev_fwd_tx,
                    done: done_tx,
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

        if let Err(err) = self
            .control
            .write_tx
            .send(ClientFrame::Execute {
                req_id,
                cmd: Box::new(cmd),
            })
            .await
        {
            self.control.pending.lock().await.remove(&req_id);
            return Err(BroomieError::Other(format!(
                "failed to send Execute frame to daemon: {err}"
            )));
        }

        let cancel_tx = self.control.write_tx.clone();
        let cancel_listener = cancel.clone();
        let cancel_guard = CancellationToken::new();
        let cancel_guard_clone = cancel_guard.clone();
        let cancel_handle = AbortOnDrop::new(tokio::spawn(async move {
            tokio::select! {
                _ = cancel_guard_clone.cancelled() => {}
                _ = cancel_listener.cancelled() => {
                    drop(cancel_tx.send(ClientFrame::Cancel { req_id }).await);
                }
            }
        }));

        let res = done_rx.await.map_err(|_| {
            BroomieError::Other("daemon execute response channel closed".to_string())
        })?;
        cancel_guard.cancel();
        drop(cancel_handle);
        drop(fwd_handle.finish().await);
        res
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
            self.execute_local_elevated(cmd.clone(), local_tx, cancel),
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

    /// Returns the PID of the connected daemon process.
    pub fn daemon_pid(&self) -> u32 {
        self.daemon_pid
    }

    /// Returns the IPC endpoint of the connected daemon.
    pub fn endpoint(&self) -> &DaemonEndpoint {
        &self.endpoint
    }

    /// Queries live runtime status from the connected daemon.
    pub async fn daemon_status(&self) -> Result<DaemonStatusInfo, BroomieError> {
        self.control.daemon_status().await
    }

    /// Requests daemon shutdown, returning `(accepted, reason)`.
    pub async fn request_shutdown(
        &self,
        graceful: bool,
        force: bool,
    ) -> Result<(bool, String), BroomieError> {
        self.control.request_shutdown(graceful, force).await
    }

    /// Submits a detached read-only/scan background job to the daemon.
    pub async fn submit_background_job(
        &self,
        label: impl Into<String>,
        cmd: CoreCommand,
    ) -> Result<BackgroundJobInfo, BroomieError> {
        self.control.submit_background_job(label.into(), cmd).await
    }

    /// Lists all active and recently retained background jobs on the daemon.
    pub async fn list_background_jobs(&self) -> Result<Vec<BackgroundJobInfo>, BroomieError> {
        self.control.list_background_jobs().await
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
        self.control
            .attach_background_job(job_id.into(), events, cancel)
            .await
    }

    /// Cancels a running background job by ID, returning `true` if a running job was signalled.
    pub async fn cancel_background_job(
        &self,
        job_id: impl Into<String>,
    ) -> Result<bool, BroomieError> {
        self.control.cancel_background_job(job_id.into()).await
    }
}

#[async_trait]
impl DaemonControl for DaemonCoreBackend {
    async fn daemon_status(&self) -> Result<DaemonStatusInfo, BroomieError> {
        self.control.daemon_status().await
    }

    async fn list_background_jobs(&self) -> Result<Vec<BackgroundJobInfo>, BroomieError> {
        self.control.list_background_jobs().await
    }

    async fn submit_background_job(
        &self,
        label: String,
        cmd: CoreCommand,
    ) -> Result<BackgroundJobInfo, BroomieError> {
        self.control.submit_background_job(label, cmd).await
    }

    async fn attach_background_job(
        &self,
        job_id: String,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<BackgroundJobInfo, BroomieError> {
        self.control
            .attach_background_job(job_id, events, cancel)
            .await
    }

    async fn cancel_background_job(&self, job_id: String) -> Result<bool, BroomieError> {
        self.control.cancel_background_job(job_id).await
    }

    async fn request_shutdown(
        &self,
        graceful: bool,
        force: bool,
    ) -> Result<(bool, String), BroomieError> {
        self.control.request_shutdown(graceful, force).await
    }

    fn daemon_endpoint(&self) -> Option<DaemonEndpoint> {
        Some(self.endpoint.clone())
    }

    fn daemon_pid(&self) -> Option<u32> {
        Some(self.daemon_pid)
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
        let needs_local_elevation = match &cmd {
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
        };

        // On macOS, TCC Full Disk Access (required for `~/.Trash`, `TCC.db`, and Time Machine
        // local snapshots) is attributed to `Broomie.app` rather than a detached `setsid()`
        // daemon child process. Run FDA-gated commands locally inside the GUI process so
        // `Broomie.app`'s TCC grant applies immediately.
        let is_macos_tcc_cmd = matches!(
            &cmd,
            CoreCommand::ScanTrashAndAuditUndo
                | CoreCommand::RestoreTrashItems { .. }
                | CoreCommand::EmptyTrash { .. }
                | CoreCommand::BrowseSnapshotDir { .. }
                | CoreCommand::RestoreSnapshotItems { .. }
                | CoreCommand::AuditPrivacyPermissions
        );
        let needs_local_macos_tcc =
            cfg!(target_os = "macos") && self.client_kind == ClientKind::Gui && is_macos_tcc_cmd;

        // Self-update always runs locally in the client process (never inside the daemon that
        // may be stopped/replaced during update).
        if matches!(&cmd, CoreCommand::ApplyUpdate { .. }) {
            return self.execute_local_elevated(cmd, events, cancel).await;
        }

        if needs_local_elevation || needs_local_macos_tcc {
            return self.execute_local_elevated(cmd, events, cancel).await;
        }

        // For CLI/TUI clients on macOS, the detached daemon may have been spawned without the
        // terminal emulator's Full Disk Access grant. Try daemon IPC first, and fall back to
        // in-process execution if the daemon reports permission denied / FDA notices.
        if cfg!(target_os = "macos") && is_macos_tcc_cmd {
            return self
                .execute_with_macos_tcc_fallback(cmd, events, cancel)
                .await;
        }

        self.send_execute_over_ipc(cmd, events, cancel).await
    }

    fn profile(&self) -> PlatformProfile {
        self.profile.clone()
    }

    fn config(&self) -> BroomieConfig {
        self.config.read().map(|g| g.clone()).unwrap_or_default()
    }

    fn paths(&self) -> StandardPaths {
        self.paths.clone()
    }

    fn has_passwordless_elevation(&self) -> bool {
        if !self.profile.supports_password_elevation() {
            return false;
        }
        // Probe live `sudo -n true` in addition to daemon startup snapshot because elevated
        // commands run locally in the client and `sudo -v` / `NOPASSWD` state can change at runtime.
        broomie_platform::ElevationRunner::has_cached_or_nopasswd_sudo(
            &broomie_platform::SystemElevationRunner,
        )
    }

    fn runtime_info(&self) -> BackendRuntimeInfo {
        BackendRuntimeInfo {
            mode: BackendMode::Daemon {
                pid: self.daemon_pid,
                uptime_secs: self
                    .base_uptime_secs
                    .saturating_add(self.connected_at.elapsed().as_secs()),
                active_jobs: self.control.known_active_jobs.load(Ordering::SeqCst),
                persistent: self.persistent,
                socket_path: self.socket_path.clone(),
            },
            build_id: self.daemon_build_id.clone(),
        }
    }

    fn daemon_control(&self) -> Option<Arc<dyn DaemonControl>> {
        Some(Arc::clone(&self.control) as Arc<dyn DaemonControl>)
    }
}

async fn dispatch_server_frame(
    frame: ServerFrame,
    pending: &Mutex<HashMap<u64, PendingRequest>>,
    config_lock: &RwLock<BroomieConfig>,
    active_jobs_counter: &AtomicUsize,
) {
    match frame {
        ServerFrame::Event { req_id, event } => {
            if let CoreEvent::ConfigUpdated(ref new_cfg) = *event
                && let Ok(mut w) = config_lock.write()
            {
                *w = new_cfg.clone();
            }
            let sender = {
                let guard = pending.lock().await;
                match guard.get(&req_id) {
                    Some(PendingRequest::Execute { events, .. }) => Some(events.clone()),
                    _ => None,
                }
            };
            if let Some(tx) = sender {
                drop(tx.send(*event));
            }
        }
        ServerFrame::CommandDone { req_id, ok, error } => {
            let entry = pending.lock().await.remove(&req_id);
            match entry {
                Some(PendingRequest::Execute { done, .. }) => {
                    let res = if ok {
                        Ok(())
                    } else {
                        Err(classify_command_error(error))
                    };
                    drop(done.send(res));
                }
                Some(PendingRequest::AttachJob { done, .. }) => {
                    let err_msg = error.unwrap_or_else(|| "detached".to_string());
                    let res = if err_msg == "detached" || err_msg == "operation cancelled" {
                        Err(BroomieError::Cancelled)
                    } else {
                        Err(BroomieError::Other(err_msg))
                    };
                    drop(done.send(res));
                }
                Some(PendingRequest::Single(tx)) => {
                    drop(tx.send(Err(BroomieError::Other(
                        error.unwrap_or_else(|| "unexpected CommandDone".to_string()),
                    ))));
                }
                None => {}
            }
        }
        ServerFrame::JobEvent { req_id, event, .. } => {
            let sender = {
                let guard = pending.lock().await;
                match guard.get(&req_id) {
                    Some(PendingRequest::AttachJob { events, .. }) => Some(events.clone()),
                    _ => None,
                }
            };
            if let Some(tx) = sender {
                drop(tx.send(*event));
            }
        }
        ServerFrame::JobDone { req_id, job } => {
            if let Some(PendingRequest::AttachJob { done, .. }) =
                pending.lock().await.remove(&req_id)
            {
                drop(done.send(Ok(job)));
            }
        }
        ServerFrame::JobSubmitted { req_id, job } => {
            if let Some(PendingRequest::Single(tx)) = pending.lock().await.remove(&req_id) {
                drop(tx.send(Ok(ServerFrame::JobSubmitted { req_id, job })));
            }
        }
        ServerFrame::JobsList { req_id, jobs } => {
            let running = jobs
                .iter()
                .filter(|j| j.state == crate::daemon::protocol::BackgroundJobState::Running)
                .count();
            active_jobs_counter.store(running, Ordering::SeqCst);
            if let Some(PendingRequest::Single(tx)) = pending.lock().await.remove(&req_id) {
                drop(tx.send(Ok(ServerFrame::JobsList { req_id, jobs })));
            }
        }
        ServerFrame::JobCancelled {
            req_id,
            job_id,
            cancelled,
        } => {
            if let Some(PendingRequest::Single(tx)) = pending.lock().await.remove(&req_id) {
                drop(tx.send(Ok(ServerFrame::JobCancelled {
                    req_id,
                    job_id,
                    cancelled,
                })));
            }
        }
        ServerFrame::Status { req_id, status } => {
            active_jobs_counter.store(status.active_jobs, Ordering::SeqCst);
            if let Some(PendingRequest::Single(tx)) = pending.lock().await.remove(&req_id) {
                drop(tx.send(Ok(ServerFrame::Status { req_id, status })));
            }
        }
        ServerFrame::ShutdownAck {
            req_id,
            accepted,
            reason,
        } => {
            if let Some(PendingRequest::Single(tx)) = pending.lock().await.remove(&req_id) {
                drop(tx.send(Ok(ServerFrame::ShutdownAck {
                    req_id,
                    accepted,
                    reason,
                })));
            }
        }
        ServerFrame::Error {
            req_id: Some(req_id),
            message,
        } => {
            if let Some(entry) = pending.lock().await.remove(&req_id) {
                match entry {
                    PendingRequest::Execute { done, .. } => {
                        drop(done.send(Err(BroomieError::Other(message))));
                    }
                    PendingRequest::AttachJob { done, .. } => {
                        drop(done.send(Err(BroomieError::Other(message))));
                    }
                    PendingRequest::Single(tx) => {
                        drop(tx.send(Err(BroomieError::Other(message))));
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
    } else {
        BroomieError::Other(msg)
    }
}

async fn fail_all_pending(pending: &Mutex<HashMap<u64, PendingRequest>>, message: &str) {
    let mut guard = pending.lock().await;
    for (_, entry) in guard.drain() {
        match entry {
            PendingRequest::Execute { done, .. } => {
                drop(done.send(Err(BroomieError::Other(message.to_string()))));
            }
            PendingRequest::AttachJob { done, .. } => {
                drop(done.send(Err(BroomieError::Other(message.to_string()))));
            }
            PendingRequest::Single(tx) => {
                drop(tx.send(Err(BroomieError::Other(message.to_string()))));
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
    let (client, welcome, _proto, mut active_jobs, mut active_mutating_tasks) =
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
        Ok((backend, _, _, _, _)) => Ok(Some(backend)),
        Err(ConnectAttemptError::Transport(err)) if is_connect_missing_or_refused(&err) => Ok(None),
        Err(ConnectAttemptError::Transport(err)) => Err(BroomieError::Io(err)),
        Err(ConnectAttemptError::HandshakeClosed(err)) | Err(ConnectAttemptError::Other(err)) => {
            Err(err)
        }
    }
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

/// Connects to an existing daemon or auto-spawns one under `daemon.lock` with TOCTOU double-check.
pub async fn connect_or_spawn(
    config: DaemonClientConfig,
) -> Result<DaemonCoreBackend, BroomieError> {
    let idle_timeout_secs = config.idle_timeout_secs;
    let client_kind = config.client_kind;
    let spawn_exe_override = config.spawn_exe.clone();
    connect_or_spawn_inner(&config, build_id(), move |endpoint| {
        let current = startup_exe();
        let path_env = std::env::var_os("PATH");
        let exe = resolve_daemon_spawn_exe_with(
            client_kind,
            spawn_exe_override.as_deref(),
            &current,
            path_env.as_deref(),
        )?;
        spawn_detached_daemon(&exe, endpoint, idle_timeout_secs, false)
    })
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
    connect_or_spawn_inner(&config, expected_build_id, spawner).await
}

async fn connect_or_spawn_inner<F>(
    config: &DaemonClientConfig,
    expected_build_id: &str,
    mut spawner: F,
) -> Result<DaemonCoreBackend, BroomieError>
where
    F: FnMut(&DaemonEndpoint) -> Result<(), BroomieError>,
{
    for reload_attempt in 0..2u8 {
        // 1. Fast path without acquiring the lock.
        match try_connect_checked(config, expected_build_id).await? {
            ConnectChecked::Ready(backend) => return Ok(*backend),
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
        match try_connect_checked(config, expected_build_id).await? {
            ConnectChecked::Ready(backend) => return Ok(*backend),
            ConnectChecked::ReplacedOldDaemon | ConnectChecked::NotRunning => {}
        }

        remove_stale_socket_if_dead(&config.endpoint);
        spawner(&config.endpoint)?;

        // 4. Poll readiness with exponential backoff (10, 20, 40, 80, 160, 200ms... up to connect_timeout).
        let deadline = Instant::now() + config.connect_timeout;
        let mut backoff = Duration::from_millis(10);
        loop {
            match try_connect_checked(config, expected_build_id).await? {
                ConnectChecked::Ready(backend) => return Ok(*backend),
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
    Ready(Box<DaemonCoreBackend>),
    NotRunning,
    ReplacedOldDaemon,
}

/// Highest release SemVer whose daemons used pre-squash incremental SQLite schema versions `2..=7`.
const PRE_SQUASH_MAX_VERSION: &str = "0.8.0";

fn daemon_reports_newer_schema(
    daemon_binary_version: &str,
    storage_schema_version: Option<i64>,
) -> bool {
    let Some(version) = storage_schema_version else {
        return false;
    };
    if version > broomie_storage::LEGACY_MAX_SCHEMA_VERSION {
        return true;
    }
    if version <= broomie_storage::LATEST_SCHEMA_VERSION {
        return false;
    }
    // Pre-squash `<= 0.8.0` daemons emitted schema versions `2..=7`; treat them as replaceable
    // outdated daemons while failing closed for any post-squash `> 0.8.0` daemon with `v > 1`.
    crate::update::is_newer_version(PRE_SQUASH_MAX_VERSION, daemon_binary_version)
}

async fn try_connect_checked(
    config: &DaemonClientConfig,
    expected_build_id: &str,
) -> Result<ConnectChecked, BroomieError> {
    let (backend, welcome, protocol_version, active_jobs, active_mutating_tasks) =
        match DaemonCoreBackend::connect_raw(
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

    if protocol_version == DAEMON_PROTOCOL_VERSION && welcome.build_id == expected_build_id {
        return Ok(ConnectChecked::Ready(Box::new(backend)));
    }

    let daemon_has_newer_schema =
        daemon_reports_newer_schema(&welcome.binary_version, welcome.storage_schema_version);
    let daemon_is_newer_version =
        crate::update::is_newer_version(env!("CARGO_PKG_VERSION"), &welcome.binary_version);

    if daemon_has_newer_schema || daemon_is_newer_version {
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
    }

    tracing::warn!(
        running_build_id = %welcome.build_id,
        client_build_id = %expected_build_id,
        active_jobs,
        active_mutating_tasks,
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
    if standalone
        || env_flag_enabled(BROOMIE_NO_DAEMON_ENV)
        || env_flag_enabled(BROOMIE_DAEMON_CHILD_ENV)
    {
        return Ok(Arc::new(RealCoreBackend::new()?));
    }

    let paths = StandardPaths::resolve()?;
    let cfg = BroomieConfig::load_or_default(&paths)?;
    let endpoint = match resolve_daemon_endpoint(&paths) {
        Ok(ep) => ep,
        Err(err) => {
            tracing::warn!(%err, "failed to resolve daemon endpoint; falling back to standalone backend");
            return Ok(Arc::new(RealCoreBackend::new_with_paths(paths)?));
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

    match connect_or_spawn(client_cfg).await {
        Ok(backend) => Ok(Arc::new(backend)),
        Err(err) => {
            tracing::warn!(%err, "daemon unavailable; falling back to local standalone backend");
            Ok(Arc::new(RealCoreBackend::new_with_paths(paths)?))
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
    let make_local = || -> Result<Arc<dyn CoreBackend>, BroomieError> {
        Ok(Arc::new(RealCoreBackend::with_context(
            profile.clone(),
            paths.clone(),
            cfg.clone(),
            None,
        )?))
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

    match connect_or_spawn(client_cfg).await {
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
    fn daemon_reports_newer_schema_distinguishes_pre_squash_legacy_from_newer_daemons() {
        let latest = broomie_storage::LATEST_SCHEMA_VERSION;
        let legacy_max = broomie_storage::LEGACY_MAX_SCHEMA_VERSION;
        assert!(!daemon_reports_newer_schema("0.8.0", None));
        assert!(!daemon_reports_newer_schema("0.8.0", Some(latest)));
        assert!(!daemon_reports_newer_schema("0.7.0", Some(2)));
        assert!(!daemon_reports_newer_schema("0.8.0", Some(legacy_max)));
        assert!(daemon_reports_newer_schema("0.8.0", Some(legacy_max + 1)));
        assert!(daemon_reports_newer_schema("0.8.1", Some(latest + 1)));
        assert!(daemon_reports_newer_schema("0.9.0", Some(latest + 1)));
        assert!(!daemon_reports_newer_schema("0.9.0", Some(latest)));
    }
}
