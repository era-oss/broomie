use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, BufReader, ReadBuf};

use crate::peer_auth::resolve_helper_socket_endpoint;
use crate::protocol::{
    EbpfEventFilter, EbpfProbeMode, EbpfRuntimeEvent, HelperCapabilities, HelperError,
    HelperRequest, HelperResponse, PrivilegedSensorReading, SafeIoPriority, SystemFileLock,
    read_bounded_frame,
};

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
/// Used ONLY by `broomie-core` / `broomie-cli` — NEVER imported or used by `broomie-mcp`.
#[derive(Debug, Clone)]
pub struct HelperClient {
    socket_path: PathBuf,
}

impl HelperClient {
    /// Creates a client targeting an explicit socket or named pipe path.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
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

    /// Sends a single raw JSON line frame and decodes the response frame.
    pub async fn send_raw_json(&self, raw_json: &str) -> Result<HelperResponse, HelperError> {
        use tokio::io::AsyncWriteExt;

        let mut stream = self.connect_verified().await?;
        let trimmed = raw_json.trim_end_matches(['\r', '\n']);
        stream.write_all(trimmed.as_bytes()).await?;
        stream.write_all(b"\n").await?;
        stream.flush().await?;
        let mut reader = BufReader::new(stream);
        let line = read_bounded_frame(&mut reader).await?.ok_or_else(|| {
            HelperError::FrameError("helper closed connection without response".to_string())
        })?;
        let resp: HelperResponse = serde_json::from_str(&line)?;
        Ok(resp)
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
