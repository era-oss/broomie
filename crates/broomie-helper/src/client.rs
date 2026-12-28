use std::fmt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, BufReader, ReadBuf};
use tokio::sync::Mutex;

use crate::peer_auth::resolve_helper_socket_endpoint;
use crate::protocol::{
    EbpfEventFilter, EbpfProbeMode, EbpfRuntimeEvent, HelperCapabilities, HelperError,
    HelperRequest, HelperResponse, MAX_EBPF_TIMEOUT_MS, PrivilegedSensorReading, SafeIoPriority,
    SystemFileLock, read_bounded_frame_into,
};

/// Default client-side RPC read timeout (exceeds `MAX_EBPF_TIMEOUT_MS = 30s` with headroom).
pub const DEFAULT_HELPER_CLIENT_TIMEOUT: Duration =
    Duration::from_millis(MAX_EBPF_TIMEOUT_MS + 10_000);

/// Duplex async stream connected to a `broomie-helper` socket or named pipe.
enum HelperStream {
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    #[cfg(target_os = "windows")]
    Pipe(tokio::net::windows::named_pipe::NamedPipeClient),
}

impl AsyncRead for HelperStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            HelperStream::Unix(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(target_os = "windows")]
            HelperStream::Pipe(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for HelperStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            #[cfg(unix)]
            HelperStream::Unix(s) => Pin::new(s).poll_write(cx, data),
            #[cfg(target_os = "windows")]
            HelperStream::Pipe(s) => Pin::new(s).poll_write(cx, data),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            HelperStream::Unix(s) => Pin::new(s).poll_flush(cx),
            #[cfg(target_os = "windows")]
            HelperStream::Pipe(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            HelperStream::Unix(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(target_os = "windows")]
            HelperStream::Pipe(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Async IPC client for the opt-in `broomie-helper` service.
///
/// Reuses a single verified persistent duplex connection (matching `HelperServer`'s keep-alive
/// loop) with a single coalesced write per request, client-side read timeout, and automatic
/// one-shot reconnect on EOF or transport reset.
///
/// Used ONLY by `broomie-core` / `broomie-cli` — NEVER imported or used by `broomie-mcp`.
#[derive(Clone)]
pub struct HelperClient {
    socket_path: PathBuf,
    read_timeout: Duration,
    conn: Arc<Mutex<Option<BufReader<HelperStream>>>>,
}

impl fmt::Debug for HelperClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HelperClient")
            .field("socket_path", &self.socket_path)
            .field("read_timeout", &self.read_timeout)
            .finish_non_exhaustive()
    }
}

impl HelperClient {
    /// Creates a client targeting an explicit socket or named pipe path.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            read_timeout: DEFAULT_HELPER_CLIENT_TIMEOUT,
            conn: Arc::new(Mutex::new(None)),
        }
    }

    /// Overrides the per-RPC read timeout enforced on responses from `broomie-helper`.
    #[must_use]
    pub fn with_read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Creates a client using `BROOMIE_HELPER_SOCKET` or the OS default endpoint.
    pub fn from_env() -> Result<Self, HelperError> {
        Ok(Self::new(resolve_helper_socket_endpoint()?))
    }

    /// Returns the configured helper endpoint path.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Sends a typed [`HelperRequest`] and returns the raw [`HelperResponse`].
    pub async fn call(&self, request: &HelperRequest) -> Result<HelperResponse, HelperError> {
        let raw = serde_json::to_string(request)?;
        self.send_raw_json(&raw).await
    }

    /// Sends a single raw JSON line frame and decodes the response frame, reusing the persistent
    /// connection and reconnecting once if the server closed an idle socket.
    pub async fn send_raw_json(&self, raw_json: &str) -> Result<HelperResponse, HelperError> {
        use tokio::io::AsyncWriteExt;

        let trimmed = raw_json.trim_end_matches(['\r', '\n']);
        if trimmed.contains(['\r', '\n']) {
            return Err(HelperError::FrameError(
                "helper request JSON must not contain embedded CR/LF characters".to_string(),
            ));
        }
        let mut frame = Vec::with_capacity(trimmed.len() + 1);
        frame.extend_from_slice(trimmed.as_bytes());
        frame.push(b'\n');

        let mut guard = self.conn.lock().await;
        let mut frame_buf = Vec::with_capacity(4096);
        for attempt in 0..2u8 {
            let had_cached = guard.is_some();
            if had_cached {
                #[cfg(unix)]
                if let Err(err) = crate::peer_auth::validate_unix_connect_target(&self.socket_path)
                {
                    *guard = None;
                    return Err(err);
                }
            } else {
                let stream = self.connect_verified().await?;
                *guard = Some(BufReader::new(stream));
            }
            let Some(reader) = guard.as_mut() else {
                break;
            };
            let io_res: Result<Option<HelperResponse>, HelperError> = async {
                reader.get_mut().write_all(&frame).await?;
                reader.get_mut().flush().await?;
                match tokio::time::timeout(
                    self.read_timeout,
                    read_bounded_frame_into(reader, &mut frame_buf),
                )
                .await
                {
                    Ok(Ok(Some(line))) => Ok(Some(serde_json::from_str::<HelperResponse>(line)?)),
                    Ok(Ok(None)) => Ok(None),
                    Ok(Err(err)) => Err(err),
                    Err(_elapsed) => Err(HelperError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "helper RPC timed out waiting for response",
                    ))),
                }
            }
            .await;

            match io_res {
                Ok(Some(resp)) => {
                    return Ok(resp);
                }
                Ok(None) => {
                    *guard = None;
                    if had_cached && attempt == 0 {
                        continue;
                    }
                    return Err(HelperError::FrameError(
                        "helper closed connection without response".to_string(),
                    ));
                }
                Err(HelperError::Io(err)) => {
                    *guard = None;
                    let retryable = matches!(
                        err.kind(),
                        std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::UnexpectedEof
                    );
                    if had_cached && attempt == 0 && retryable {
                        continue;
                    }
                    return Err(HelperError::Io(err));
                }
                Err(other) => {
                    *guard = None;
                    return Err(other);
                }
            }
        }
        Err(HelperError::FrameError(
            "helper closed connection without response".to_string(),
        ))
    }

    /// Performs a `Ping` handshake and returns `(protocol_version, capabilities)`.
    pub async fn ping(&self) -> Result<(u32, HelperCapabilities), HelperError> {
        match self.call(&HelperRequest::Ping).await? {
            HelperResponse::Pong {
                version,
                capabilities,
            } => Ok((version, capabilities)),
            HelperResponse::Rejected { code, message } => {
                Err(HelperError::Rejected { code, message })
            }
            other => Err(HelperError::FrameError(format!(
                "unexpected response to Ping: {other:?}"
            ))),
        }
    }

    /// Requests bounded runtime telemetry events via `StreamEbpfEvents`.
    pub async fn stream_ebpf_events(
        &self,
        filter: EbpfEventFilter,
        max_events: usize,
        timeout_ms: u64,
    ) -> Result<(EbpfProbeMode, Vec<EbpfRuntimeEvent>), HelperError> {
        let req = HelperRequest::StreamEbpfEvents {
            filter,
            max_events,
            timeout_ms,
        };
        match self.call(&req).await? {
            HelperResponse::EbpfEvents { mode, events } => Ok((mode, events)),
            HelperResponse::Rejected { code, message } => {
                Err(HelperError::Rejected { code, message })
            }
            other => Err(HelperError::FrameError(format!(
                "unexpected response to StreamEbpfEvents: {other:?}"
            ))),
        }
    }

    /// Requests read-only file-lock/handle inspection via `InspectSystemLocks`.
    pub async fn inspect_system_locks(
        &self,
        target_paths: Vec<PathBuf>,
    ) -> Result<Vec<SystemFileLock>, HelperError> {
        let req = HelperRequest::InspectSystemLocks { target_paths };
        match self.call(&req).await? {
            HelperResponse::SystemLocks { locks } => Ok(locks),
            HelperResponse::Rejected { code, message } => {
                Err(HelperError::Rejected { code, message })
            }
            other => Err(HelperError::FrameError(format!(
                "unexpected response to InspectSystemLocks: {other:?}"
            ))),
        }
    }

    /// Requests strictly bounded non-boost priority lowering via `AdjustPrioritySafe`.
    pub async fn adjust_priority_safe(
        &self,
        pid: u32,
        start_time_secs: u64,
        cpu_nice: i8,
        io_class: SafeIoPriority,
    ) -> Result<(i8, SafeIoPriority), HelperError> {
        let req = HelperRequest::AdjustPrioritySafe {
            pid,
            start_time_secs,
            cpu_nice,
            io_class,
        };
        match self.call(&req).await? {
            HelperResponse::PriorityAdjusted {
                applied_nice,
                applied_io,
                ..
            } => Ok((applied_nice, applied_io)),
            HelperResponse::Rejected { code, message } => {
                Err(HelperError::Rejected { code, message })
            }
            other => Err(HelperError::FrameError(format!(
                "unexpected response to AdjustPrioritySafe: {other:?}"
            ))),
        }
    }

    /// Requests read-only hardware/thermal sensor values via `ReadPrivilegedSensors`.
    pub async fn read_privileged_sensors(
        &self,
        device_paths: Vec<PathBuf>,
    ) -> Result<Vec<PrivilegedSensorReading>, HelperError> {
        let req = HelperRequest::ReadPrivilegedSensors { device_paths };
        match self.call(&req).await? {
            HelperResponse::PrivilegedSensors { readings } => Ok(readings),
            HelperResponse::Rejected { code, message } => {
                Err(HelperError::Rejected { code, message })
            }
            other => Err(HelperError::FrameError(format!(
                "unexpected response to ReadPrivilegedSensors: {other:?}"
            ))),
        }
    }

    async fn connect_verified(&self) -> Result<HelperStream, HelperError> {
        #[cfg(unix)]
        {
            crate::peer_auth::validate_unix_connect_target(&self.socket_path)?;
            let stream = tokio::net::UnixStream::connect(&self.socket_path).await?;
            let cred = stream.peer_cred()?;
            let euid = nix::unistd::geteuid().as_raw();
            if cred.uid() != euid && cred.uid() != 0 {
                return Err(HelperError::UnauthorizedPeer(format!(
                    "helper server UID {} is neither current UID {euid} nor root",
                    cred.uid()
                )));
            }
            Ok(HelperStream::Unix(stream))
        }

        #[cfg(target_os = "windows")]
        {
            use std::time::Duration;
            use tokio::net::windows::named_pipe::ClientOptions;
            use windows_sys::Win32::Storage::FileSystem::{
                SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
            };

            const ERROR_PIPE_BUSY: i32 = 231;
            let expected_sid = crate::peer_auth::current_user_sid_string().ok_or_else(|| {
                HelperError::UnauthorizedPeer("unable to resolve current user SID".to_string())
            })?;
            let mut opts = ClientOptions::new();
            opts.security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION);

            for attempt in 0..8u32 {
                match opts.open(&self.socket_path) {
                    Ok(client) => {
                        crate::peer_auth::verify_pipe_server_owner(&client, &expected_sid)?;
                        return Ok(HelperStream::Pipe(client));
                    }
                    Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempt < 7 => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(err) => return Err(HelperError::Io(err)),
                }
            }
            Err(HelperError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "helper named pipe remained busy",
            )))
        }

        #[cfg(not(any(unix, target_os = "windows")))]
        {
            Err(HelperError::UnsupportedPlatform(
                "HelperClient is unsupported on this OS".to_string(),
            ))
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::protocol::HELPER_PROTOCOL_VERSION;
    use crate::server::{HelperServerConfig, serve_stream_with_verified_peer};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncWriteExt;
    use tokio::sync::Notify;

    #[tokio::test]
    async fn helper_client_reuses_connection_reconnects_after_eof_and_enforces_timeout()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::Builder::new().prefix("brh-").tempdir_in("/tmp")?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let sock_path = dir.path().join("h.sock");
        let uid = nix::unistd::geteuid().as_raw();
        let config = HelperServerConfig {
            socket_path: sock_path.clone(),
            allowed_uid: uid,
            allowed_sid: None,
        };
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_bg = Arc::clone(&accepted);
        let conn1_closed = Arc::new(Notify::new());
        let conn1_closed_bg = Arc::clone(&conn1_closed);
        let release_stalled = Arc::new(Notify::new());
        let release_stalled_bg = Arc::clone(&release_stalled);
        let listener =
            crate::peer_auth::bind_unix_helper_listener_for_uid(&config.socket_path, uid)?;
        let server_task = tokio::spawn(async move {
            // Connection 1: serve two Ping requests on the same socket, then close after idle.
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            accepted_bg.fetch_add(1, Ordering::SeqCst);
            let peer = crate::server::PeerIdentity::UnixUid(uid);
            drop(
                serve_stream_with_verified_peer(
                    stream,
                    peer.clone(),
                    peer.clone(),
                    Duration::from_millis(100),
                )
                .await,
            );
            conn1_closed_bg.notify_one();
            // Connection 2: serve one Ping after client reconnects.
            if let Ok((stream, _)) = listener.accept().await {
                accepted_bg.fetch_add(1, Ordering::SeqCst);
                drop(
                    serve_stream_with_verified_peer(
                        stream,
                        peer.clone(),
                        peer,
                        Duration::from_secs(5),
                    )
                    .await,
                );
            }
            // Connection 3: accept and stall silently until client times out and releases.
            if let Ok((mut stream, _)) = listener.accept().await {
                accepted_bg.fetch_add(1, Ordering::SeqCst);
                release_stalled_bg.notified().await;
                drop(stream.shutdown().await);
            }
        });

        let client = HelperClient::new(&sock_path).with_read_timeout(Duration::from_secs(2));
        let (v1, _) = client.ping().await?;
        let (v2, _) = client.ping().await?;
        assert_eq!(v1, HELPER_PROTOCOL_VERSION);
        assert_eq!(v2, HELPER_PROTOCOL_VERSION);
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "consecutive RPCs must reuse one persistent connection"
        );

        // Wait deterministically for server idle timeout to close connection 1, then reconnect.
        tokio::time::timeout(Duration::from_secs(2), conn1_closed.notified()).await?;
        let (v3, _) = client.ping().await?;
        assert_eq!(v3, HELPER_PROTOCOL_VERSION);
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            2,
            "client must reconnect transparently after idle EOF"
        );

        // Force a fresh stalled connection and verify read timeout fires instead of hanging.
        let stalled_client =
            HelperClient::new(&sock_path).with_read_timeout(Duration::from_millis(120));
        let err = stalled_client.ping().await;
        assert!(
            matches!(err, Err(HelperError::Io(ref e)) if e.kind() == std::io::ErrorKind::TimedOut),
            "expected TimedOut on stalled helper, got {err:?}"
        );

        release_stalled.notify_one();
        drop(server_task.await);
        Ok(())
    }

    #[tokio::test]
    async fn send_raw_json_rejects_embedded_crlf_before_writing() {
        let client = HelperClient::new("/nonexistent/broomie-helper-should-not-connect.sock");
        for bad in [
            "{\"op\":\"Ping\"}\n{\"op\":\"Ping\"}",
            "{\"op\":\"Ping\"}\r{\"op\":\"Ping\"}",
            "{\"op\":\"Ping\"}\r\n{\"op\":\"Ping\"}\n",
        ] {
            let err = client.send_raw_json(bad).await;
            assert!(
                matches!(err, Err(HelperError::FrameError(_))),
                "expected FrameError for embedded CR/LF in {bad:?}, got {err:?}"
            );
        }
    }
}
