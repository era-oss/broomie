use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Current wire protocol version for the opt-in `broomie-helper` NDJSON IPC channel.
pub const HELPER_PROTOCOL_VERSION: u32 = 1;

/// Maximum permitted size of a single NDJSON helper IPC frame (4 MiB).
pub const MAX_HELPER_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of eBPF runtime events returned in a single `StreamEbpfEvents` call.
pub const MAX_EBPF_EVENTS_PER_CALL: usize = 4096;

/// Maximum polling/collection timeout in milliseconds for `StreamEbpfEvents`.
pub const MAX_EBPF_TIMEOUT_MS: u64 = 30_000;

/// Maximum number of target/device paths permitted in `InspectSystemLocks` / `ReadPrivilegedSensors`.
pub const MAX_LOCK_TARGET_PATHS: usize = 256;

/// Environment variable overriding the `broomie-helper` Unix socket or Windows named pipe path.
pub const BROOMIE_HELPER_SOCKET_ENV: &str = "BROOMIE_HELPER_SOCKET";

/// Crate-level errors returned by `broomie-helper` transport, peer auth, and client/server APIs.
#[derive(Debug, Error)]
pub enum HelperError {
    /// An underlying OS or transport I/O failure occurred.
    #[error("helper I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization/deserialization failed.
    #[error("helper serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    /// Peer authentication (UID/SID or socket/dir permissions) failed.
    #[error("unauthorized helper peer: {0}")]
    UnauthorizedPeer(String),

    /// Invalid socket/pipe configuration or path.
    #[error("invalid helper endpoint: {0}")]
    InvalidEndpoint(String),

    /// Frame exceeded `MAX_HELPER_FRAME_BYTES` or was malformed.
    #[error("invalid helper frame: {0}")]
    FrameError(String),

    /// Remote helper server explicitly rejected the request.
    #[error("helper request rejected ({code:?}): {message}")]
    Rejected {
        /// Structured rejection reason.
        code: HelperRejectCode,
        /// Human-readable rejection detail.
        message: String,
    },

    /// Operation is unsupported on the current platform.
    #[error("unsupported on this platform: {0}")]
    UnsupportedPlatform(String),
}

/// Narrow filter parameters for `StreamEbpfEvents`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EbpfEventFilter {
    /// Optional PID allowlist (empty = all visible PIDs).
    #[serde(default)]
    pub pids: Vec<u32>,
    /// Optional event kind filter (empty = all supported hooks).
    #[serde(default)]
    pub kinds: Vec<EbpfEventKind>,
}

/// Supported eBPF / fallback runtime telemetry event categories.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum EbpfEventKind {
    ProcessExec,
    FileOpen,
    SocketConnect,
}

/// Safe, strictly non-realtime I/O scheduling classes permitted by `AdjustPrioritySafe`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SafeIoPriority {
    /// Leave the process's I/O scheduling class unchanged.
    #[default]
    Unchanged,
    /// Best-effort normal I/O class (lowest priority level 7).
    BestEffortLow,
    /// Idle I/O scheduling class (only scheduled when disk is otherwise idle).
    Idle,
}

/// Client-to-helper typed RPC request (strictly 4 operational RPCs + `Ping`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", deny_unknown_fields)]
pub enum HelperRequest {
    /// Liveness and capability handshake.
    Ping,
    /// Collects bounded runtime kernel/telemetry events using CO-RE eBPF or user-space fallback.
    StreamEbpfEvents {
        filter: EbpfEventFilter,
        max_events: usize,
        timeout_ms: u64,
    },
    /// Read-only inspection of open file descriptors / locks matching `target_paths`.
    InspectSystemLocks { target_paths: Vec<PathBuf> },
    /// Strictly bounded priority lowering (never boosts priority, never targets protected PIDs).
    AdjustPrioritySafe {
        pid: u32,
        start_time_secs: u64,
        cpu_nice: i8,
        io_class: SafeIoPriority,
    },
    /// Read-only inspection of privileged hardware/NVMe/thermal sensors.
    ReadPrivilegedSensors { device_paths: Vec<PathBuf> },
}

impl HelperRequest {
    /// Validates structural RPC bounds before executing any handler.
    pub fn validate_bounds(&self) -> Result<(), (HelperRejectCode, String)> {
        match self {
            Self::Ping => Ok(()),
            Self::StreamEbpfEvents {
                filter,
                max_events,
                timeout_ms,
            } => {
                if *max_events == 0 || *max_events > MAX_EBPF_EVENTS_PER_CALL {
                    return Err((
                        HelperRejectCode::BoundsExceeded,
                        format!(
                            "max_events {max_events} out of bounds (expected 1..={MAX_EBPF_EVENTS_PER_CALL})"
                        ),
                    ));
                }
                if *timeout_ms > MAX_EBPF_TIMEOUT_MS {
                    return Err((
                        HelperRejectCode::BoundsExceeded,
                        format!("timeout_ms {timeout_ms} exceeds maximum {MAX_EBPF_TIMEOUT_MS} ms"),
                    ));
                }
                if filter.pids.len() > MAX_LOCK_TARGET_PATHS {
                    return Err((
                        HelperRejectCode::BoundsExceeded,
                        format!(
                            "filter.pids length {} exceeds maximum {MAX_LOCK_TARGET_PATHS}",
                            filter.pids.len()
                        ),
                    ));
                }
                Ok(())
            }
            Self::InspectSystemLocks { target_paths } => {
                if target_paths.is_empty() || target_paths.len() > MAX_LOCK_TARGET_PATHS {
                    return Err((
                        HelperRejectCode::BoundsExceeded,
                        format!(
                            "target_paths length {} out of bounds (expected 1..={MAX_LOCK_TARGET_PATHS})",
                            target_paths.len()
                        ),
                    ));
                }
                Ok(())
            }
            Self::AdjustPrioritySafe { .. } => Ok(()),
            Self::ReadPrivilegedSensors { device_paths } => {
                if device_paths.len() > MAX_LOCK_TARGET_PATHS {
                    return Err((
                        HelperRejectCode::BoundsExceeded,
                        format!(
                            "device_paths length {} exceeds maximum {MAX_LOCK_TARGET_PATHS}",
                            device_paths.len()
                        ),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Capabilities reported by `broomie-helper` on `Ping`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HelperCapabilities {
    /// OS platform identifier (`"linux"`, `"macos"`, `"windows"`).
    pub platform: String,
    /// Whether CO-RE eBPF probes are active or falling back to user-space.
    pub ebpf_mode: EbpfProbeMode,
    /// Whether safe priority adjustment is supported on this host.
    pub priority_adjust_supported: bool,
    /// Whether system lock inspection is supported on this host.
    pub lock_inspection_supported: bool,
    /// Whether privileged sensor reads are supported on this host.
    pub sensor_read_supported: bool,
}

/// Active telemetry mode reported by `ebpf.rs`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EbpfProbeMode {
    /// Kernel >= 5.8 + BTF + `CAP_BPF`/`CAP_PERFMON` + verified CO-RE eBPF hooks loaded.
    CoreEbpfActive,
    /// Clean unprivileged / cross-OS / verifier-rejected user-space fallback.
    UserSpaceFallback { reason: String },
}

/// Single runtime event returned by `StreamEbpfEvents`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EbpfRuntimeEvent {
    /// Event timestamp in Unix epoch milliseconds.
    pub timestamp_ms: u64,
    /// Event category.
    pub kind: EbpfEventKind,
    /// Process ID that emitted the event.
    pub pid: u32,
    /// Process executable/comm name, if resolved.
    pub comm: String,
    /// Optional target path or socket summary.
    pub detail: String,
}

/// File lock / open descriptor mode observed by `InspectSystemLocks`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LockAccessMode {
    Read,
    Write,
    ReadWrite,
    AdvisoryLock,
    Unknown,
}

/// Read-only open-file / lock observation returned by `InspectSystemLocks`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SystemFileLock {
    /// PID holding the handle/descriptor/lock.
    pub pid: u32,
    /// Process short name.
    pub process_name: String,
    /// Canonical path held open or locked.
    pub path: PathBuf,
    /// Access/lock mode.
    pub mode: LockAccessMode,
}

/// Sensor category returned by `ReadPrivilegedSensors`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SensorKind {
    ThermalCelsius,
    NvmeTemperatureCelsius,
    NvmePowerCycles,
    NvmeMediaErrors,
    FanRpm,
    VoltageMillivolts,
    PowerWatts,
}

/// Single read-only hardware/thermal sensor observation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PrivilegedSensorReading {
    /// Source sysfs/device path.
    pub device_path: PathBuf,
    /// Human-readable sensor label.
    pub label: String,
    /// Normalized sensor category.
    pub kind: SensorKind,
    /// Numeric value in the sensor's canonical unit.
    pub value: f64,
    /// Canonical unit string (`"C"`, `"RPM"`, `"mV"`, `"W"`, `"count"`).
    pub unit: String,
}

/// Structured rejection reasons returned by `HelperResponse::Rejected`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum HelperRejectCode {
    UnauthorizedPeer,
    OutOfScopeRpc,
    BoundsExceeded,
    ProtectedProcess,
    InvalidNiceValue,
    CrossUidDenied,
    PidReuseMismatch,
    InvalidPath,
    UnsupportedPlatform,
    InternalError,
}

/// Helper-to-client typed RPC response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "status", deny_unknown_fields)]
pub enum HelperResponse {
    Pong {
        version: u32,
        capabilities: HelperCapabilities,
    },
    EbpfEvents {
        mode: EbpfProbeMode,
        events: Vec<EbpfRuntimeEvent>,
    },
    SystemLocks {
        locks: Vec<SystemFileLock>,
    },
    PriorityAdjusted {
        pid: u32,
        applied_nice: i8,
        applied_io: SafeIoPriority,
    },
    PrivilegedSensors {
        readings: Vec<PrivilegedSensorReading>,
    },
    Rejected {
        code: HelperRejectCode,
        message: String,
    },
}

/// Threshold above which reusable frame buffers shrink back after a large IPC frame.
pub const REUSABLE_FRAME_BUF_SHRINK_THRESHOLD: usize = 64 * 1024;

/// Parses and validates an incoming JSON frame into [`HelperRequest`] without constructing an
/// intermediate `serde_json::Value` DOM, mapping unknown/out-of-scope `"op"` values and
/// disallowed extra fields deterministically to [`HelperRejectCode::OutOfScopeRpc`].
pub fn parse_helper_request_frame(
    raw_json: &str,
) -> Result<HelperRequest, (HelperRejectCode, String)> {
    let req: HelperRequest = serde_json::from_str(raw_json).map_err(|err| {
        (
            HelperRejectCode::OutOfScopeRpc,
            format!("invalid or out-of-scope helper RPC request: {err}"),
        )
    })?;

    // Serde's internally-tagged enum `deny_unknown_fields` does not reject extra fields on unit
    // variants such as `Ping`, so verify `Ping` frames strictly without building a `Value` DOM.
    if matches!(req, HelperRequest::Ping) {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct StrictPingFrame {
            #[allow(dead_code)]
            op: serde::de::IgnoredAny,
        }
        serde_json::from_str::<StrictPingFrame>(raw_json).map_err(|err| {
            (
                HelperRejectCode::OutOfScopeRpc,
                format!("unexpected extra fields for helper op 'Ping': {err}"),
            )
        })?;
    }

    req.validate_bounds()?;
    Ok(req)
}

/// Reads a single newline-delimited JSON frame into `buf`, bounded by `MAX_HELPER_FRAME_BYTES`.
///
/// Reuses `buf`'s allocation across calls and shrinks it back to
/// [`REUSABLE_FRAME_BUF_SHRINK_THRESHOLD`] after reading an oversized or >64 KiB frame.
/// Returns `Ok(None)` on clean EOF before any bytes were read.
pub async fn read_bounded_frame_into<'a, R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &'a mut Vec<u8>,
) -> Result<Option<&'a str>, HelperError> {
    if buf.capacity() > REUSABLE_FRAME_BUF_SHRINK_THRESHOLD {
        buf.clear();
        buf.shrink_to(REUSABLE_FRAME_BUF_SHRINK_THRESHOLD);
    } else {
        buf.clear();
    }
    let max_read = (MAX_HELPER_FRAME_BYTES + 1) as u64;
    let read_bytes = {
        let mut limited = reader.take(max_read);
        limited.read_until(b'\n', buf).await?
    };
    if read_bytes == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_HELPER_FRAME_BYTES {
        buf.clear();
        buf.shrink_to(REUSABLE_FRAME_BUF_SHRINK_THRESHOLD);
        return Err(HelperError::FrameError(format!(
            "helper IPC frame exceeded {MAX_HELPER_FRAME_BYTES} byte limit"
        )));
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    let text = std::str::from_utf8(buf)
        .map_err(|err| HelperError::FrameError(format!("non-UTF-8 helper IPC frame: {err}")))?;
    Ok(Some(text))
}

/// Reads a single newline-delimited JSON frame bounded by `MAX_HELPER_FRAME_BYTES`.
///
/// Returns `Ok(None)` on clean EOF before any bytes were read.
pub async fn read_bounded_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<String>, HelperError> {
    let mut buf = Vec::new();
    match read_bounded_frame_into(reader, &mut buf).await? {
        Some(text) => Ok(Some(text.to_owned())),
        None => Ok(None),
    }
}

/// Serializes and writes a single newline-delimited JSON frame, rejecting payloads exceeding `MAX_HELPER_FRAME_BYTES`.
pub async fn write_json_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), HelperError> {
    let mut encoded = serde_json::to_vec(value)?;
    if encoded.len() + 1 > MAX_HELPER_FRAME_BYTES {
        return Err(HelperError::FrameError(format!(
            "serialized helper IPC frame ({} bytes) exceeds {MAX_HELPER_FRAME_BYTES} byte limit",
            encoded.len() + 1
        )));
    }
    encoded.push(b'\n');
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn read_bounded_frame_into_reuses_and_shrinks_large_buffers() {
        let mut buf = Vec::with_capacity(128 * 1024);
        assert!(buf.capacity() > REUSABLE_FRAME_BUF_SHRINK_THRESHOLD);
        let mut reader = Cursor::new(b"{\"op\":\"Ping\"}\r\n{\"op\":\"Ping\"}\n");

        let first = read_bounded_frame_into(&mut reader, &mut buf)
            .await
            .expect("read 1")
            .expect("some 1");
        assert_eq!(first, r#"{"op":"Ping"}"#);
        assert!(
            buf.capacity() <= REUSABLE_FRAME_BUF_SHRINK_THRESHOLD,
            "buffer above 64 KiB must shrink on reuse, got {}",
            buf.capacity()
        );

        let second = read_bounded_frame_into(&mut reader, &mut buf)
            .await
            .expect("read 2")
            .expect("some 2");
        assert_eq!(second, r#"{"op":"Ping"}"#);
        assert!(
            read_bounded_frame_into(&mut reader, &mut buf)
                .await
                .expect("eof")
                .is_none()
        );
    }

    #[test]
    fn parse_helper_request_frame_rejects_unknown_ops_and_extra_fields() {
        assert_eq!(
            parse_helper_request_frame(r#"{"op":"Ping"}"#).expect("ping"),
            HelperRequest::Ping
        );
        for bad in [
            r#"{"op":"KillProcess","pid":1}"#,
            r#"{"op":"Ping","extra":true}"#,
            r#"[]"#,
            r#"{}"#,
        ] {
            let err = parse_helper_request_frame(bad).expect_err("must reject invalid request");
            assert_eq!(err.0, HelperRejectCode::OutOfScopeRpc);
        }
    }
}
