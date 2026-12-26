use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tokio::sync::{Semaphore, watch};

use crate::ebpf::{probe_ebpf_support, stream_ebpf_events};
use crate::locks::inspect_system_locks;
use crate::peer_auth::resolve_helper_socket_endpoint;
use crate::priority::adjust_priority_safe_for_peer;
use crate::protocol::{
    HELPER_PROTOCOL_VERSION, HelperCapabilities, HelperError, HelperRejectCode, HelperRequest,
    HelperResponse, parse_helper_request_frame, read_bounded_frame_into, write_json_frame,
};
use crate::sensors::read_privileged_sensors;

/// Maximum concurrent client sessions served simultaneously by [`HelperServer`].
pub const MAX_CONCURRENT_HELPER_CONNECTIONS: usize = 16;

/// Default idle timeout waiting for the next newline-delimited request frame on a client stream.
pub const HELPER_FRAME_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Verified authenticated peer identity propagated to RPC handlers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerIdentity {
    UnixUid(u32),
    WindowsSid(String),
}

impl PeerIdentity {
    fn matches(&self, expected: &Self) -> bool {
        match (self, expected) {
            (Self::UnixUid(a), Self::UnixUid(b)) => a == b,
            (Self::WindowsSid(a), Self::WindowsSid(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        }
    }
}

enum AcceptedClient {
    #[cfg(unix)]
    Unix {
        stream: tokio::net::UnixStream,
        peer_uid: u32,
        allowed_uid: u32,
    },
    #[cfg(target_os = "windows")]
    Pipe {
        server: tokio::net::windows::named_pipe::NamedPipeServer,
        peer_sid: String,
        expected_sid: String,
    },
}

/// Configuration for [`HelperServer`].
#[derive(Debug, Clone)]
pub struct HelperServerConfig {
    /// Unix socket path or Windows named pipe path.
    pub socket_path: PathBuf,
    /// Only peers matching this UID (via `SO_PEERCRED` / `LOCAL_PEERCRED`) are permitted on Unix.
    pub allowed_uid: u32,
    /// Only peers matching this Windows SID are permitted on Windows.
    pub allowed_sid: Option<String>,
}

impl HelperServerConfig {
    /// Builds default server configuration for the current process UID / SID and `BROOMIE_HELPER_SOCKET`.
    pub fn for_current_user() -> Result<Self, HelperError> {
        let socket_path = resolve_helper_socket_endpoint()?;
        #[cfg(unix)]
        let allowed_uid = nix::unistd::geteuid().as_raw();
        #[cfg(not(unix))]
        let allowed_uid = 0;

        #[cfg(target_os = "windows")]
        let allowed_sid = crate::peer_auth::current_user_sid_string();
        #[cfg(not(target_os = "windows"))]
        let allowed_sid = None;

        Ok(Self {
            socket_path,
            allowed_uid,
            allowed_sid,
        })
    }
}

/// Probes host helper capabilities for `Ping` responses.
pub fn probe_helper_capabilities() -> HelperCapabilities {
    let ebpf_report = probe_ebpf_support();
    HelperCapabilities {
        platform: std::env::consts::OS.to_string(),
        ebpf_mode: ebpf_report.mode,
        priority_adjust_supported: cfg!(any(unix, target_os = "windows")),
        lock_inspection_supported: cfg!(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "windows"
        )),
        sensor_read_supported: cfg!(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "windows"
        )),
    }
}

/// Minimal-privilege async IPC server for `broomie-helper`.
pub struct HelperServer {
    config: HelperServerConfig,
    idle_read_timeout: Duration,
    #[cfg(unix)]
    listener: tokio::net::UnixListener,
    #[cfg(unix)]
    bound_inode: Option<(u64, u64)>,
    #[cfg(unix)]
    cleaned_up: bool,
    #[cfg(target_os = "windows")]
    next_server: Option<tokio::net::windows::named_pipe::NamedPipeServer>,
    #[cfg(target_os = "windows")]
    expected_sid: String,
}

impl HelperServer {
    /// Overrides the per-frame idle read timeout used for client streams.
    pub fn with_idle_read_timeout(mut self, timeout: Duration) -> Self {
        self.idle_read_timeout = timeout;
        self
    }

    /// Binds a hardened listener on `config.socket_path`.
    pub async fn bind(config: HelperServerConfig) -> Result<Self, HelperError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let listener = crate::peer_auth::bind_unix_helper_listener_for_uid(
                &config.socket_path,
                config.allowed_uid,
            )?;
            let meta = std::fs::symlink_metadata(&config.socket_path)?;
            let bound_inode = Some((meta.dev(), meta.ino()));
            Ok(Self {
                config,
                idle_read_timeout: HELPER_FRAME_IDLE_TIMEOUT,
                listener,
                bound_inode,
                cleaned_up: false,
            })
        }

        #[cfg(target_os = "windows")]
        {
            let expected_sid = match config.allowed_sid.clone() {
                Some(sid) => sid,
                None => {
                    let fallback =
                        crate::peer_auth::current_user_sid_string().ok_or_else(|| {
                            HelperError::UnauthorizedPeer(
                                "unable to resolve authorized Windows user SID".to_string(),
                            )
                        })?;
                    if fallback.eq_ignore_ascii_case("S-1-5-19") {
                        tracing::warn!(
                            sid = %fallback,
                            "broomie-helper started without --allowed-sid; falling back to LOCAL SERVICE (S-1-5-19)"
                        );
                    }
                    fallback
                }
            };
            let first = crate::peer_auth::create_helper_pipe_instance(
                &config.socket_path,
                &expected_sid,
                true,
            )?;
            Ok(Self {
                config,
                idle_read_timeout: HELPER_FRAME_IDLE_TIMEOUT,
                next_server: Some(first),
                expected_sid,
            })
        }

        #[cfg(not(any(unix, target_os = "windows")))]
        {
            let _ = config;
            Err(HelperError::UnsupportedPlatform(
                "HelperServer is unsupported on this OS".to_string(),
            ))
        }
    }

    /// Returns the bound socket or named pipe path.
    pub fn socket_path(&self) -> &Path {
        &self.config.socket_path
    }

    async fn accept_authenticated(&mut self) -> Result<AcceptedClient, HelperError> {
        #[cfg(unix)]
        {
            let (mut stream, _addr) = self.listener.accept().await?;
            let allowed_uid = self.config.allowed_uid;
            match crate::peer_auth::verify_peer_uid(&stream, allowed_uid) {
                Ok(peer_uid) => Ok(AcceptedClient::Unix {
                    stream,
                    peer_uid,
                    allowed_uid,
                }),
                Err(err) => {
                    let resp = HelperResponse::Rejected {
                        code: HelperRejectCode::UnauthorizedPeer,
                        message: err.to_string(),
                    };
                    drop(
                        tokio::time::timeout(
                            Duration::from_millis(250),
                            write_json_frame(&mut stream, &resp),
                        )
                        .await,
                    );
                    Err(err)
                }
            }
        }

        #[cfg(target_os = "windows")]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Foundation::HANDLE;

            loop {
                // Lazily (re)create a pending instance if a previous replacement allocation failed,
                // so a single transient error never leaves the listener permanently without a pipe.
                let pending = match self.next_server.take() {
                    Some(server) => server,
                    None => crate::peer_auth::create_helper_pipe_instance(
                        &self.config.socket_path,
                        &self.expected_sid,
                        false,
                    )?,
                };
                // Keep the pending instance in the slot while awaiting `connect()` so that dropping
                // this future (e.g. losing a `tokio::select!` race) stays cancel-safe and does not
                // tear down a pipe instance a client may be connecting to.
                let pending = self.next_server.insert(pending);
                let connect_res = pending.connect().await;
                // Always extract the connected/errored handle and stage a replacement before branching.
                let finished = self.next_server.take();
                let has_replacement = match crate::peer_auth::create_helper_pipe_instance(
                    &self.config.socket_path,
                    &self.expected_sid,
                    false,
                ) {
                    Ok(replacement) => {
                        self.next_server = Some(replacement);
                        true
                    }
                    Err(err) => {
                        tracing::warn!(
                            %err,
                            "failed to stage replacement helper named pipe instance; will retry on next accept"
                        );
                        false
                    }
                };
                let mut connected = finished.ok_or_else(|| {
                    HelperError::InvalidEndpoint(
                        "named pipe listener lost pending instance".to_string(),
                    )
                })?;
                match connect_res {
                    Ok(()) => {}
                    Err(err) if is_transient_accept_error(&err) && has_replacement => {
                        drop(connected);
                        tracing::debug!(
                            %err,
                            "ignoring transient Windows named pipe accept error"
                        );
                        continue;
                    }
                    Err(err) => {
                        drop(connected);
                        return Err(HelperError::Io(err));
                    }
                }

                let handle = connected.as_raw_handle() as HANDLE;
                // SAFETY: `connected` stays alive in this block so `handle` is an open named pipe server handle.
                let peer_res = unsafe {
                    crate::peer_auth::resolve_named_pipe_client_sid(handle, &self.expected_sid)
                };
                match peer_res {
                    Ok(peer_sid) => {
                        return Ok(AcceptedClient::Pipe {
                            server: connected,
                            peer_sid,
                            expected_sid: self.expected_sid.clone(),
                        });
                    }
                    Err(err) => {
                        let resp = HelperResponse::Rejected {
                            code: HelperRejectCode::UnauthorizedPeer,
                            message: err.to_string(),
                        };
                        drop(
                            tokio::time::timeout(
                                Duration::from_millis(250),
                                write_json_frame(&mut connected, &resp),
                            )
                            .await,
                        );
                        return Err(err);
                    }
                }
            }
        }
    }

    /// Accepts and handles a single connection, verifying peer identity BEFORE parsing any frame.
    pub async fn accept_one(&mut self) -> Result<(), HelperError> {
        let client = self.accept_authenticated().await?;
        serve_accepted_client(client, self.idle_read_timeout).await
    }

    /// Serves incoming connections concurrently (bounded by [`MAX_CONCURRENT_HELPER_CONNECTIONS`])
    /// until `shutdown` signals `true`.
    pub async fn run_until_shutdown(
        &mut self,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), HelperError> {
        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_HELPER_CONNECTIONS));
        loop {
            if *shutdown.borrow() {
                return Ok(());
            }
            let permit = tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                    continue;
                }
                acquired = Arc::clone(&semaphore).acquire_owned() => {
                    acquired.map_err(|_| {
                        HelperError::Io(std::io::Error::other("helper concurrency semaphore closed"))
                    })?
                }
            };
            tokio::select! {
                changed = shutdown.changed() => {
                    drop(permit);
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                }
                res = self.accept_authenticated() => {
                    match res {
                        Ok(client) => {
                            let idle_timeout = self.idle_read_timeout;
                            tokio::spawn(async move {
                                let _permit = permit;
                                if let Err(err) = serve_accepted_client(client, idle_timeout).await {
                                    tracing::debug!(error = %err, "helper connection ended with error");
                                }
                            });
                        }
                        Err(err) => {
                            drop(permit);
                            tracing::warn!(error = %err, "helper connection rejected during authentication");
                        }
                    }
                }
            }
        }
    }

    /// Removes the bound Unix socket only if its `(st_dev, st_ino)` still matches this server.
    pub fn cleanup(&mut self) {
        #[cfg(unix)]
        {
            if self.cleaned_up {
                return;
            }
            self.cleaned_up = true;
            if let Some((dev, ino)) = self.bound_inode {
                use std::os::unix::fs::MetadataExt;
                if let Ok(meta) = std::fs::symlink_metadata(&self.config.socket_path)
                    && !meta.file_type().is_symlink()
                    && meta.dev() == dev
                    && meta.ino() == ino
                {
                    drop(std::fs::remove_file(&self.config.socket_path));
                }
            }
        }
    }
}

impl Drop for HelperServer {
    fn drop(&mut self) {
        self.cleanup();
    }
}

async fn serve_accepted_client(
    client: AcceptedClient,
    idle_timeout: Duration,
) -> Result<(), HelperError> {
    match client {
        #[cfg(unix)]
        AcceptedClient::Unix {
            stream,
            peer_uid,
            allowed_uid,
        } => {
            serve_stream_with_verified_peer(
                stream,
                PeerIdentity::UnixUid(peer_uid),
                PeerIdentity::UnixUid(allowed_uid),
                idle_timeout,
            )
            .await
        }
        #[cfg(target_os = "windows")]
        AcceptedClient::Pipe {
            server,
            peer_sid,
            expected_sid,
        } => {
            serve_stream_with_verified_peer(
                server,
                PeerIdentity::WindowsSid(peer_sid),
                PeerIdentity::WindowsSid(expected_sid),
                idle_timeout,
            )
            .await
        }
    }
}

/// Handles an IPC stream AFTER peer authentication, refusing to read/parse frames if
/// `verified_peer_uid != allowed_uid` (fail-closed pre-parse peer gate).
pub async fn serve_stream_with_verified_uid<S>(
    stream: S,
    verified_peer_uid: u32,
    allowed_uid: u32,
) -> Result<(), HelperError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    serve_stream_with_verified_peer(
        stream,
        PeerIdentity::UnixUid(verified_peer_uid),
        PeerIdentity::UnixUid(allowed_uid),
        HELPER_FRAME_IDLE_TIMEOUT,
    )
    .await
}

/// Handles an IPC stream AFTER peer identity verification (Unix UID or Windows SID),
/// enforcing a per-frame idle read timeout.
pub async fn serve_stream_with_verified_peer<S>(
    stream: S,
    verified_peer: PeerIdentity,
    expected_peer: PeerIdentity,
    idle_timeout: Duration,
) -> Result<(), HelperError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (read_half, mut write_half) = tokio::io::split(stream);

    if !verified_peer.matches(&expected_peer) {
        let resp = HelperResponse::Rejected {
            code: HelperRejectCode::UnauthorizedPeer,
            message: format!(
                "peer identity {verified_peer:?} is not authorized (expected {expected_peer:?})"
            ),
        };
        drop(write_json_frame(&mut write_half, &resp).await);
        return Err(HelperError::UnauthorizedPeer(format!(
            "peer {verified_peer:?} != {expected_peer:?}"
        )));
    }

    let mut reader = BufReader::new(read_half);
    let mut frame_buf = Vec::with_capacity(4096);
    loop {
        let line = match tokio::time::timeout(
            idle_timeout,
            read_bounded_frame_into(&mut reader, &mut frame_buf),
        )
        .await
        {
            Ok(Ok(Some(line))) => line,
            Ok(Ok(None)) => return Ok(()),
            Ok(Err(HelperError::FrameError(msg))) => {
                let resp = HelperResponse::Rejected {
                    code: HelperRejectCode::BoundsExceeded,
                    message: msg.clone(),
                };
                drop(write_json_frame(&mut write_half, &resp).await);
                return Err(HelperError::FrameError(msg));
            }
            Ok(Err(err)) => return Err(err),
            Err(_elapsed) => {
                return Err(HelperError::FrameError(
                    "helper connection timed out waiting for request frame".to_string(),
                ));
            }
        };

        if line.trim().is_empty() {
            continue;
        }

        let response = match parse_helper_request_frame(line) {
            Ok(req) => dispatch_verified_request_for_peer(req, verified_peer.clone()).await,
            Err((code, message)) => HelperResponse::Rejected { code, message },
        };

        write_json_frame(&mut write_half, &response).await?;
    }
}

/// Dispatches an authenticated, bounds-checked [`HelperRequest`] to its narrow handler.
pub async fn dispatch_verified_request(req: HelperRequest, peer_uid: u32) -> HelperResponse {
    dispatch_verified_request_for_peer(req, PeerIdentity::UnixUid(peer_uid)).await
}

/// Dispatches an authenticated [`HelperRequest`] with a verified [`PeerIdentity`].
pub async fn dispatch_verified_request_for_peer(
    req: HelperRequest,
    peer: PeerIdentity,
) -> HelperResponse {
    if let Err((code, message)) = req.validate_bounds() {
        return HelperResponse::Rejected { code, message };
    }

    match req {
        HelperRequest::Ping => HelperResponse::Pong {
            version: HELPER_PROTOCOL_VERSION,
            capabilities: probe_helper_capabilities(),
        },
        HelperRequest::StreamEbpfEvents {
            filter,
            max_events,
            timeout_ms,
        } => match tokio::task::spawn_blocking(move || {
            stream_ebpf_events(&filter, max_events, timeout_ms)
        })
        .await
        {
            Ok(Ok((mode, events))) => HelperResponse::EbpfEvents { mode, events },
            Ok(Err((code, message))) => HelperResponse::Rejected { code, message },
            Err(err) => HelperResponse::Rejected {
                code: HelperRejectCode::InternalError,
                message: format!("ebpf worker panicked: {err}"),
            },
        },
        HelperRequest::InspectSystemLocks { target_paths } => {
            match tokio::task::spawn_blocking(move || inspect_system_locks(&target_paths)).await {
                Ok(Ok(locks)) => HelperResponse::SystemLocks { locks },
                Ok(Err((code, message))) => HelperResponse::Rejected { code, message },
                Err(err) => HelperResponse::Rejected {
                    code: HelperRejectCode::InternalError,
                    message: format!("lock inspection worker panicked: {err}"),
                },
            }
        }
        HelperRequest::AdjustPrioritySafe {
            pid,
            start_time_secs,
            cpu_nice,
            io_class,
        } => {
            match tokio::task::spawn_blocking(move || {
                adjust_priority_safe_for_peer(pid, start_time_secs, cpu_nice, io_class, &peer)
            })
            .await
            {
                Ok(Ok((applied_nice, applied_io))) => HelperResponse::PriorityAdjusted {
                    pid,
                    applied_nice,
                    applied_io,
                },
                Ok(Err((code, message))) => HelperResponse::Rejected { code, message },
                Err(err) => HelperResponse::Rejected {
                    code: HelperRejectCode::InternalError,
                    message: format!("priority adjustment worker panicked: {err}"),
                },
            }
        }
        HelperRequest::ReadPrivilegedSensors { device_paths } => {
            match tokio::task::spawn_blocking(move || read_privileged_sensors(&device_paths)).await
            {
                Ok(Ok(readings)) => HelperResponse::PrivilegedSensors { readings },
                Ok(Err((code, message))) => HelperResponse::Rejected { code, message },
                Err(err) => HelperResponse::Rejected {
                    code: HelperRejectCode::InternalError,
                    message: format!("sensor read worker panicked: {err}"),
                },
            }
        }
    }
}

#[cfg(any(target_os = "windows", test))]
fn is_transient_accept_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::Interrupted
    ) {
        return true;
    }
    #[cfg(target_os = "windows")]
    if matches!(err.raw_os_error(), Some(232 | 233)) {
        // ERROR_NO_DATA (232), ERROR_PIPE_NOT_CONNECTED (233)
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::is_transient_accept_error;
    use std::io::{Error, ErrorKind};

    #[test]
    fn transient_accept_error_matches_client_disconnects_only() {
        for kind in [
            ErrorKind::NotConnected,
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionReset,
            ErrorKind::BrokenPipe,
            ErrorKind::Interrupted,
        ] {
            assert!(is_transient_accept_error(&Error::new(kind, "transient")));
        }
        assert!(!is_transient_accept_error(&Error::new(
            ErrorKind::PermissionDenied,
            "fatal"
        )));
    }
}
