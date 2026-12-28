//! Hardened read-only Remote `ssh://` NAS Block-Stream Recovery (`ReadAt`).
//!
//! Enables read-only inspection, filesystem metadata scanning, and raw carving over remote NAS
//! block devices or disk images via `ssh://[user@]host[:port]/path`:
//! - Enforces `StrictHostKeyChecking=yes`, `BatchMode=yes`, `ForwardAgent=no`, `ForwardX11=no`,
//!   and `ClearAllForwardings=yes`.
//! - Strictly allowlists remote path characters (`[A-Za-z0-9/._+-]`, absolute `/` path, no `..`)
//!   and allowlists read-only `dd if=<path> bs=<bs> skip=<skip> count=<count>` commands (zero
//!   shell injection, zero `of=` writes, strictly `O_RDONLY`).
//! - Caches bounded chunk windows (default `1 MiB`, max `4 MiB`) to minimize SSH round-trips.
//! - Hard-blocks remote destinations and enforces `SameDrive` protection on loopback/local targets.

use std::collections::HashMap;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::drives::check_destination;
use crate::io_engine::ReadAt;
use crate::model::{
    ConflictPolicy, DestinationCheck, RecoveryCandidate, RecoveryError, RecoveryExportSummary,
};
use crate::safety::{lexical_normalize, validate_safe_restore_target};

/// Default remote chunk read window (`1 MiB`).
pub const DEFAULT_SSH_CHUNK_BYTES: usize = 1024 * 1024;

/// Hard upper bound on a single remote SSH `dd` read (`4 MiB`).
pub const MAX_SSH_CHUNK_BYTES: usize = 4 * 1024 * 1024;

/// Default SSH connect timeout in seconds.
pub const DEFAULT_SSH_CONNECT_TIMEOUT_SECS: u16 = 15;

/// Number of cached remote windows in [`SshBlockReader`]'s LRU cache.
const SSH_CACHE_SLOTS: usize = 16;
/// Maximum stderr bytes captured from an SSH subprocess.
const SSH_MAX_STDERR_BYTES: usize = 16 * 1024;
/// Post-kill inline reap grace before detaching stuck SSH children.
const SSH_REAP_GRACE: Duration = Duration::from_millis(200);
/// Default SSH ControlPersist idle duration (seconds) for multiplexed read-only sessions.
const SSH_CONTROL_PERSIST_SECS: u16 = 60;

/// Parsed and strictly validated `ssh://` recovery source specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSourceSpec {
    /// Optional SSH username.
    pub user: Option<String>,
    /// Validated hostname or IP literal.
    pub host: String,
    /// Optional SSH port (`1..=65535`).
    pub port: Option<u16>,
    /// Validated absolute remote device or disk-image path (e.g. `/dev/md0` or `/volume1/disk.img`).
    pub remote_path: String,
    /// Optional SSH private key identity file path (`-i`).
    pub identity_file: Option<PathBuf>,
    /// SSH connection timeout in seconds.
    pub connect_timeout_secs: u16,
    /// Bounded read chunk size in bytes (`512..=4 MiB`, multiple of 512).
    pub chunk_size_bytes: usize,
}

impl SshSourceSpec {
    /// Parses and validates an `ssh://[user@]host[:port]/abs/path` URI.
    pub fn parse(uri: &str) -> Result<Self, RecoveryError> {
        let rest = uri.strip_prefix("ssh://").ok_or_else(|| {
            RecoveryError::InvalidFormat(
                "remote URI must start with 'ssh://' (e.g. ssh://admin@nas.local/dev/md0)"
                    .to_string(),
            )
        })?;
        if rest.is_empty() || rest.contains('\0') {
            return Err(RecoveryError::InvalidFormat(
                "empty or invalid ssh:// URI".to_string(),
            ));
        }

        let slash_idx = rest.find('/').ok_or_else(|| {
            RecoveryError::InvalidFormat(
                "ssh:// URI must include an absolute remote path (e.g. ssh://host/dev/sda)"
                    .to_string(),
            )
        })?;
        let authority = &rest[..slash_idx];
        let remote_path = &rest[slash_idx..];

        let (user, host_port) = match authority.rsplit_once('@') {
            Some((u, hp)) => {
                validate_ssh_user(u)?;
                (Some(u.to_string()), hp)
            }
            None => (None, authority),
        };

        let (host, port) = parse_host_port(host_port)?;
        validate_ssh_host(&host)?;
        validate_remote_path(remote_path)?;

        Ok(Self {
            user,
            host,
            port,
            remote_path: remote_path.to_string(),
            identity_file: None,
            connect_timeout_secs: DEFAULT_SSH_CONNECT_TIMEOUT_SECS,
            chunk_size_bytes: DEFAULT_SSH_CHUNK_BYTES,
        })
    }

    /// Returns the SSH target string (`user@host` or `host`).
    #[must_use]
    pub fn target(&self) -> String {
        match &self.user {
            Some(u) => format!("{u}@{}", self.host),
            None => self.host.clone(),
        }
    }

    /// Canonical display URI (`ssh://[user@]host[:port]/path`).
    #[must_use]
    pub fn display_uri(&self) -> String {
        let host_fmt = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let auth = match &self.user {
            Some(u) => format!("{u}@{host_fmt}"),
            None => host_fmt,
        };
        match self.port {
            Some(p) => format!("ssh://{auth}:{p}{}", self.remote_path),
            None => format!("ssh://{auth}{}", self.remote_path),
        }
    }

    /// Returns `true` if `host` refers to the local machine (loopback).
    #[must_use]
    pub fn is_loopback_host(&self) -> bool {
        let lower = self.host.to_ascii_lowercase();
        lower == "localhost"
            || lower == "127.0.0.1"
            || lower == "::1"
            || lower == "0:0:0:0:0:0:0:1"
            || lower.starts_with("127.")
    }

    /// Sets a validated SSH identity file (`-i`).
    pub fn with_identity_file(mut self, path: PathBuf) -> Result<Self, RecoveryError> {
        let norm = lexical_normalize(&path)?;
        self.identity_file = Some(norm);
        Ok(self)
    }

    /// Sets the chunk window size (clamped to `512..=MAX_SSH_CHUNK_BYTES`, aligned to 512 bytes).
    #[must_use]
    pub fn with_chunk_size(mut self, bytes: usize) -> Self {
        let clamped = bytes.clamp(512, MAX_SSH_CHUNK_BYTES);
        self.chunk_size_bytes = (clamped / 512).max(1) * 512;
        self
    }

    /// Sets the SSH connect timeout in seconds (`1..=120`).
    #[must_use]
    pub fn with_connect_timeout(mut self, secs: u16) -> Self {
        self.connect_timeout_secs = secs.clamp(1, 120);
        self
    }
}

fn validate_ssh_user(u: &str) -> Result<(), RecoveryError> {
    if u.is_empty()
        || u.len() > 64
        || u.starts_with('-')
        || !u
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(RecoveryError::InvalidFormat(format!(
            "invalid SSH username '{u}'"
        )));
    }
    Ok(())
}

fn parse_host_port(hp: &str) -> Result<(String, Option<u16>), RecoveryError> {
    if let Some(rest) = hp.strip_prefix('[') {
        let close = rest.find(']').ok_or_else(|| {
            RecoveryError::InvalidFormat("unclosed IPv6 bracket in ssh:// URI".to_string())
        })?;
        let host = &rest[..close];
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(p_str) = after.strip_prefix(':') {
            let p = p_str
                .parse::<u16>()
                .map_err(|_| RecoveryError::InvalidFormat(format!("invalid SSH port '{p_str}'")))?;
            if p == 0 {
                return Err(RecoveryError::InvalidFormat(
                    "SSH port must be 1..=65535".to_string(),
                ));
            }
            Some(p)
        } else {
            return Err(RecoveryError::InvalidFormat(
                "unexpected characters after IPv6 host in ssh:// URI".to_string(),
            ));
        };
        return Ok((host.to_string(), port));
    }

    match hp.rsplit_once(':') {
        Some((h, p_str)) => {
            let p = p_str
                .parse::<u16>()
                .map_err(|_| RecoveryError::InvalidFormat(format!("invalid SSH port '{p_str}'")))?;
            if p == 0 {
                return Err(RecoveryError::InvalidFormat(
                    "SSH port must be 1..=65535".to_string(),
                ));
            }
            Ok((h.to_string(), Some(p)))
        }
        None => Ok((hp.to_string(), None)),
    }
}

fn validate_ssh_host(host: &str) -> Result<(), RecoveryError> {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('-')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return Err(RecoveryError::InvalidFormat(format!(
            "invalid SSH host '{host}'"
        )));
    }
    Ok(())
}

/// Strictly validates the remote device or disk-image path against shell injection and traversal.
pub fn validate_remote_path(path: &str) -> Result<(), RecoveryError> {
    if !path.starts_with('/') || path.len() < 2 || path.len() > 512 {
        return Err(RecoveryError::PathTraversal(format!(
            "remote SSH path must be an absolute path of length 2..=512: '{path}'"
        )));
    }
    if path.split('/').any(|seg| seg == ".." || seg == ".") {
        return Err(RecoveryError::PathTraversal(format!(
            "dot/parent traversal rejected in remote SSH path: '{path}'"
        )));
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'+' | b'-'))
    {
        return Err(RecoveryError::PathTraversal(format!(
            "rejected disallowed character(s) in remote SSH path: '{path}'"
        )));
    }
    Ok(())
}

/// Builds the hardened `ssh` argument list for executing an allowlisted read-only remote command.
#[must_use]
pub fn build_hardened_ssh_args(spec: &SshSourceSpec, remote_cmd: &str) -> Vec<String> {
    build_hardened_ssh_args_with_control_path(spec, remote_cmd, None)
}

/// Builds the hardened `ssh` argument list with optional Unix `ControlMaster` multiplexing socket.
///
/// Preserves `StrictHostKeyChecking=yes`, `BatchMode=yes`, `ForwardAgent=no`, `ForwardX11=no`,
/// and `ClearAllForwardings=yes` unconditionally.
#[must_use]
pub fn build_hardened_ssh_args_with_control_path(
    spec: &SshSourceSpec,
    remote_cmd: &str,
    control_path: Option<&Path>,
) -> Vec<String> {
    let mut args = vec![
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=yes".to_string(),
        "-o".to_string(),
        "ForwardAgent=no".to_string(),
        "-o".to_string(),
        "ForwardX11=no".to_string(),
        "-o".to_string(),
        "ClearAllForwardings=yes".to_string(),
        "-o".to_string(),
        format!("ConnectTimeout={}", spec.connect_timeout_secs),
    ];
    if let Some(ctrl_path) = control_path {
        let path_str = ctrl_path.to_string_lossy();
        // Keep well below Unix sun_path limit (104 bytes on macOS, 108 on Linux).
        if !path_str.is_empty() && path_str.len() < 100 && !path_str.contains('\0') {
            args.push("-o".to_string());
            args.push("ControlMaster=auto".to_string());
            args.push("-o".to_string());
            args.push(format!("ControlPersist={SSH_CONTROL_PERSIST_SECS}"));
            args.push("-o".to_string());
            args.push(format!("ControlPath={path_str}"));
        }
    }
    if let Some(port) = spec.port {
        args.push("-p".to_string());
        args.push(port.to_string());
    }
    if let Some(ref key) = spec.identity_file {
        args.push("-i".to_string());
        args.push(key.display().to_string());
    }
    args.push("--".to_string());
    args.push(spec.target());
    args.push(remote_cmd.to_string());
    args
}

/// Builds the strictly read-only allowlisted remote `dd` command for sector-aligned block reads.
///
/// Never emits `of=` or shell metacharacters; re-validates `remote_path` before formatting.
pub fn build_readonly_dd_command(
    remote_path: &str,
    sector_offset: u64,
    sector_count: u64,
) -> Result<String, RecoveryError> {
    validate_remote_path(remote_path)?;
    if sector_count == 0 || sector_count.saturating_mul(512) > MAX_SSH_CHUNK_BYTES as u64 {
        return Err(RecoveryError::InvalidFormat(format!(
            "SSH dd sector_count {sector_count} out of safe bounds"
        )));
    }
    Ok(format!(
        "dd if={remote_path} bs=512 skip={sector_offset} count={sector_count} status=none"
    ))
}

/// Builds a strictly read-only POSIX `dd` command using the largest power-of-two block size
/// (`512`..=`1 MiB`) that evenly divides both byte offset and byte count, drastically cutting
/// remote `read(2)` syscalls while keeping zero `of=` writes and zero shell metacharacters.
pub fn build_readonly_dd_command_aligned(
    remote_path: &str,
    sector_offset: u64,
    sector_count: u64,
) -> Result<String, RecoveryError> {
    validate_remote_path(remote_path)?;
    let total_bytes = sector_count.saturating_mul(512);
    if sector_count == 0 || total_bytes > MAX_SSH_CHUNK_BYTES as u64 {
        return Err(RecoveryError::InvalidFormat(format!(
            "SSH dd sector_count {sector_count} out of safe bounds"
        )));
    }
    let byte_offset = sector_offset.saturating_mul(512);
    let mut bs: u64 = 512;
    for candidate in [
        1024 * 1024u64,
        256 * 1024,
        64 * 1024,
        32 * 1024,
        16 * 1024,
        4096,
        512,
    ] {
        if byte_offset.is_multiple_of(candidate) && total_bytes.is_multiple_of(candidate) {
            bs = candidate;
            break;
        }
    }
    let skip = byte_offset / bs;
    let count = total_bytes / bs;
    Ok(format!(
        "dd if={remote_path} bs={bs} skip={skip} count={count} status=none"
    ))
}

/// Builds the strictly read-only allowlisted remote size probe command.
///
/// Assumes the remote login shell is POSIX-compatible (`sh`, `bash`, `dash`, `zsh`) for
/// `2>/dev/null || ...` redirection and fallback chaining.
pub fn build_readonly_size_command(remote_path: &str) -> Result<String, RecoveryError> {
    validate_remote_path(remote_path)?;
    if remote_path.starts_with("/dev/") {
        Ok(format!("blockdev --getsize64 {remote_path}"))
    } else {
        Ok(format!(
            "stat -c %s {remote_path} 2>/dev/null || stat -f %z {remote_path}"
        ))
    }
}

/// Pluggable SSH block transport trait (implemented by [`SystemSshTransport`] and mock transports
/// for deterministic unit/integration tests).
pub trait SshTransport: Send + Sync {
    /// Probes total byte size of the remote device/image strictly read-only.
    fn probe_remote_size(&self, spec: &SshSourceSpec) -> Result<u64, RecoveryError>;

    /// Reads `sector_count * 512` bytes starting at `sector_offset * 512` strictly read-only.
    fn read_remote_sectors(
        &self,
        spec: &SshSourceSpec,
        sector_offset: u64,
        sector_count: u64,
    ) -> Result<Vec<u8>, RecoveryError>;
}

struct BoundedCmdOutput {
    success: bool,
    exit_code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

const MAX_SSH_REAPER_THREADS: usize = 8;
static ACTIVE_SSH_REAPERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn reap_ssh_child_bounded(mut child: Child) {
    let deadline = Instant::now() + SSH_REAP_GRACE;
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                std::thread::sleep(
                    deadline
                        .saturating_duration_since(now)
                        .min(Duration::from_millis(10)),
                );
            }
        }
    }
    let prev = ACTIVE_SSH_REAPERS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if prev >= MAX_SSH_REAPER_THREADS {
        ACTIVE_SSH_REAPERS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        tracing::warn!(
            active = prev,
            "SSH reaper thread cap reached; skipping detached wait thread"
        );
        return;
    }
    if let Err(err) = std::thread::Builder::new()
        .name("broomie-ssh-reap".into())
        .spawn(move || {
            drop(child.wait());
            ACTIVE_SSH_REAPERS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        })
    {
        ACTIVE_SSH_REAPERS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        tracing::debug!(%err, "failed to spawn background ssh reaper thread");
    }
}

fn spawn_capped_pipe_reader<R: Read + Send + 'static>(
    mut reader: R,
    max_bytes: usize,
) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let rem = max_bytes.saturating_sub(buf.len());
                    if rem > 0 {
                        buf.extend_from_slice(&chunk[..n.min(rem)]);
                    }
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        drop(tx.send(buf));
    });
    rx
}

fn run_ssh_command_bounded(
    args: &[String],
    timeout: Duration,
    max_stdout: usize,
) -> std::io::Result<BoundedCmdOutput> {
    let mut child = Command::new("ssh")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout_rx = child
        .stdout
        .take()
        .map(|s| spawn_capped_pipe_reader(s, max_stdout));
    let stderr_rx = child
        .stderr
        .take()
        .map(|s| spawn_capped_pipe_reader(s, SSH_MAX_STDERR_BYTES));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    drop(child.kill());
                    reap_ssh_child_bounded(child);
                    return Err(std::io::Error::new(
                        ErrorKind::TimedOut,
                        "ssh command exceeded wall-clock read timeout",
                    ));
                }
                std::thread::sleep(
                    deadline
                        .saturating_duration_since(now)
                        .min(Duration::from_millis(10)),
                );
            }
            Err(err) => {
                drop(child.kill());
                reap_ssh_child_bounded(child);
                return Err(err);
            }
        }
    };

    let drain_wait = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(50));
    let stdout = stdout_rx
        .and_then(|rx| rx.recv_timeout(drain_wait).ok())
        .unwrap_or_default();
    let stderr = stderr_rx
        .and_then(|rx| rx.recv_timeout(Duration::from_millis(50)).ok())
        .unwrap_or_default();

    Ok(BoundedCmdOutput {
        success: status.success(),
        exit_code: status.code(),
        stdout,
        stderr,
    })
}

fn ssh_read_timeout(spec: &SshSourceSpec) -> Duration {
    Duration::from_secs(
        u64::from(spec.connect_timeout_secs)
            .max(15)
            .saturating_add(30),
    )
}

fn exec_ssh_size_probe(
    spec: &SshSourceSpec,
    control_path: Option<&Path>,
) -> Result<u64, RecoveryError> {
    let cmd = build_readonly_size_command(&spec.remote_path)?;
    let args = build_hardened_ssh_args_with_control_path(spec, &cmd, control_path);
    let output = run_ssh_command_bounded(&args, ssh_read_timeout(spec), 256).map_err(|e| {
        RecoveryError::Io(std::io::Error::new(
            e.kind(),
            format!("failed to invoke ssh for {}: {e}", spec.display_uri()),
        ))
    })?;
    if !output.success {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(RecoveryError::Io(std::io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "ssh size probe failed for {} (exit {:?}): {stderr}",
                spec.display_uri(),
                output.exit_code
            ),
        )));
    }
    let raw = String::from_utf8_lossy(&output.stdout).trim().to_string();
    raw.parse::<u64>().map_err(|_| {
        RecoveryError::InvalidFormat(format!(
            "invalid remote size output from {}: '{raw}'",
            spec.display_uri()
        ))
    })
}

fn exec_ssh_read_sectors(
    spec: &SshSourceSpec,
    sector_offset: u64,
    sector_count: u64,
    control_path: Option<&Path>,
) -> Result<Vec<u8>, RecoveryError> {
    let cmd = build_readonly_dd_command_aligned(&spec.remote_path, sector_offset, sector_count)?;
    let args = build_hardened_ssh_args_with_control_path(spec, &cmd, control_path);
    let max_expected = (sector_count as usize).saturating_mul(512);
    let output =
        run_ssh_command_bounded(&args, ssh_read_timeout(spec), max_expected).map_err(|e| {
            RecoveryError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to invoke ssh dd for {}: {e}", spec.display_uri()),
            ))
        })?;
    if !output.success {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(RecoveryError::Io(std::io::Error::new(
            ErrorKind::BrokenPipe,
            format!(
                "ssh read failed at sector {sector_offset} for {} (exit {:?}): {stderr}",
                spec.display_uri(),
                output.exit_code
            ),
        )));
    }
    let mut bytes = output.stdout;
    if bytes.len() > max_expected {
        bytes.truncate(max_expected);
    }
    Ok(bytes)
}

/// Production hardened SSH transport invoking the host `ssh` binary directly (never via `sh -c`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemSshTransport;

impl SshTransport for SystemSshTransport {
    fn probe_remote_size(&self, spec: &SshSourceSpec) -> Result<u64, RecoveryError> {
        exec_ssh_size_probe(spec, None)
    }

    fn read_remote_sectors(
        &self,
        spec: &SshSourceSpec,
        sector_offset: u64,
        sector_count: u64,
    ) -> Result<Vec<u8>, RecoveryError> {
        exec_ssh_read_sectors(spec, sector_offset, sector_count, None)
    }
}

/// Multiplexed SSH transport owning a private `0700` `ControlPath` socket directory for the
/// lifetime of an [`SshBlockReader`].
struct PooledSshTransport {
    #[cfg(unix)]
    _socket_dir: Option<tempfile::TempDir>,
    #[cfg(unix)]
    control_path: Option<PathBuf>,
    #[cfg(unix)]
    control_target: Mutex<Option<SshSourceSpec>>,
}

impl PooledSshTransport {
    fn new() -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::Builder::new()
                .prefix("bssh-")
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .ok();
            let control_path = dir.as_ref().map(|d| d.path().join("c")).filter(|p| {
                let s = p.to_string_lossy();
                s.len() < 100
            });
            Self {
                _socket_dir: dir,
                control_path,
                control_target: Mutex::new(None),
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    fn record_target(&self, spec: &SshSourceSpec) {
        #[cfg(unix)]
        if self.control_path.is_some()
            && let Ok(mut guard) = self.control_target.lock()
            && guard.is_none()
        {
            *guard = Some(spec.clone());
        }
        #[cfg(not(unix))]
        let _ = spec;
    }

    fn control_path(&self) -> Option<&Path> {
        #[cfg(unix)]
        {
            self.control_path.as_deref()
        }
        #[cfg(not(unix))]
        {
            None
        }
    }
}

#[cfg(unix)]
impl Drop for PooledSshTransport {
    fn drop(&mut self) {
        let Some(ref ctrl_path) = self.control_path else {
            return;
        };
        if !ctrl_path.exists() {
            return;
        }
        let Ok(guard) = self.control_target.lock() else {
            return;
        };
        let Some(ref spec) = *guard else {
            return;
        };
        let target = spec.target();
        let mut args = vec![
            "-o".to_string(),
            "BatchMode=yes".to_string(),
            "-o".to_string(),
            "ClearAllForwardings=yes".to_string(),
            "-o".to_string(),
            "ForwardAgent=no".to_string(),
            "-o".to_string(),
            "ForwardX11=no".to_string(),
            "-o".to_string(),
            format!("ControlPath={}", ctrl_path.to_string_lossy()),
            "-O".to_string(),
            "exit".to_string(),
        ];
        if let Some(port) = spec.port {
            args.push("-p".to_string());
            args.push(port.to_string());
        }
        args.push("--".to_string());
        args.push(target);
        drop(run_ssh_command_bounded(&args, Duration::from_secs(2), 1024));
    }
}

impl SshTransport for PooledSshTransport {
    fn probe_remote_size(&self, spec: &SshSourceSpec) -> Result<u64, RecoveryError> {
        self.record_target(spec);
        exec_ssh_size_probe(spec, self.control_path())
    }

    fn read_remote_sectors(
        &self,
        spec: &SshSourceSpec,
        sector_offset: u64,
        sector_count: u64,
    ) -> Result<Vec<u8>, RecoveryError> {
        self.record_target(spec);
        exec_ssh_read_sectors(spec, sector_offset, sector_count, self.control_path())
    }
}

struct SshWindowLru {
    entries: Vec<(u64, Arc<[u8]>)>,
    inflight: HashMap<u64, Arc<(Mutex<bool>, Condvar)>>,
}

impl SshWindowLru {
    fn new() -> Self {
        Self {
            entries: Vec::with_capacity(SSH_CACHE_SLOTS),
            inflight: HashMap::new(),
        }
    }

    fn get(&mut self, key: u64) -> Option<Arc<[u8]>> {
        let pos = self.entries.iter().position(|(k, _)| *k == key)?;
        let last = self.entries.len() - 1;
        if pos != last {
            let entry = self.entries.remove(pos);
            let arc = Arc::clone(&entry.1);
            self.entries.push(entry);
            Some(arc)
        } else {
            Some(Arc::clone(&self.entries[pos].1))
        }
    }

    fn put(&mut self, key: u64, val: Arc<[u8]>) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| *k == key) {
            self.entries.remove(pos);
        } else if self.entries.len() >= SSH_CACHE_SLOTS {
            self.entries.remove(0);
        }
        self.entries.push((key, val));
    }
}

/// Strictly read-only cached block-range [`ReadAt`] reader over an `ssh://` NAS source.
pub struct SshBlockReader {
    spec: SshSourceSpec,
    transport: Arc<dyn SshTransport>,
    total_len: u64,
    cache: Mutex<SshWindowLru>,
}

impl SshBlockReader {
    /// Connects read-only to `spec` using a multiplexed [`PooledSshTransport`] and probes remote
    /// size.
    pub fn connect(spec: SshSourceSpec) -> Result<Self, RecoveryError> {
        Self::connect_with_transport(spec, Arc::new(PooledSshTransport::new()))
    }

    /// Connects read-only to `spec` using a caller-supplied [`SshTransport`] (e.g. mock transport
    /// in deterministic tests).
    pub fn connect_with_transport(
        spec: SshSourceSpec,
        transport: Arc<dyn SshTransport>,
    ) -> Result<Self, RecoveryError> {
        validate_remote_path(&spec.remote_path)?;
        let total_len = transport.probe_remote_size(&spec)?;
        Ok(Self {
            spec,
            transport,
            total_len,
            cache: Mutex::new(SshWindowLru::new()),
        })
    }

    /// Returns the validated [`SshSourceSpec`].
    #[must_use]
    pub const fn spec(&self) -> &SshSourceSpec {
        &self.spec
    }

    fn fetch_window(&self, aligned_off: u64) -> std::io::Result<Arc<[u8]>> {
        // Check cache or coalesce behind an in-flight fetch for the same aligned offset.
        let flight = loop {
            let waiter = {
                let mut guard = self
                    .cache
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(hit) = guard.get(aligned_off) {
                    return Ok(hit);
                }
                if let Some(existing) = guard.inflight.get(&aligned_off) {
                    Err(Arc::clone(existing))
                } else {
                    let flight = Arc::new((Mutex::new(false), Condvar::new()));
                    guard.inflight.insert(aligned_off, Arc::clone(&flight));
                    Ok(flight)
                }
            };
            match waiter {
                Ok(flight) => break flight,
                Err(existing) => {
                    let mut done = existing
                        .0
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    while !*done {
                        done = existing
                            .1
                            .wait(done)
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                    }
                }
            }
        };

        struct InflightGuard<'a> {
            cache: &'a Mutex<SshWindowLru>,
            aligned_off: u64,
            flight: Arc<(Mutex<bool>, Condvar)>,
        }

        impl Drop for InflightGuard<'_> {
            fn drop(&mut self) {
                {
                    let mut guard = self
                        .cache
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard.inflight.remove(&self.aligned_off);
                }
                let mut done = self
                    .flight
                    .0
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                *done = true;
                self.flight.1.notify_all();
            }
        }

        let _inflight_guard = InflightGuard {
            cache: &self.cache,
            aligned_off,
            flight: Arc::clone(&flight),
        };

        let remaining = self.total_len.saturating_sub(aligned_off);
        let chunk_bytes = (self.spec.chunk_size_bytes as u64).min(remaining.div_ceil(512) * 512);
        let sector_offset = aligned_off / 512;
        let sector_count = (chunk_bytes / 512).max(1);

        let fetch_res = self
            .transport
            .read_remote_sectors(&self.spec, sector_offset, sector_count)
            .map(Arc::<[u8]>::from)
            .map_err(|e| std::io::Error::new(ErrorKind::BrokenPipe, e.to_string()));

        if let Ok(ref arc) = fetch_res {
            let mut guard = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.put(aligned_off, Arc::clone(arc));
        }
        fetch_res
    }
}

impl ReadAt for SshBlockReader {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if offset >= self.total_len || buf.is_empty() {
            return Ok(0);
        }
        let max_len = (self.total_len - offset).min(buf.len() as u64) as usize;
        let chunk_sz = self.spec.chunk_size_bytes as u64;
        let mut done = 0usize;

        while done < max_len {
            let cur = offset + done as u64;
            let win_off = (cur / chunk_sz) * chunk_sz;
            let in_win = (cur - win_off) as usize;
            let window = self.fetch_window(win_off)?;
            if in_win >= window.len() {
                break;
            }
            let take = (window.len() - in_win).min(max_len - done);
            buf[done..done + take].copy_from_slice(&window[in_win..in_win + take]);
            done += take;
        }
        Ok(done)
    }

    fn len(&self) -> std::io::Result<u64> {
        Ok(self.total_len)
    }
}

/// Validates that a recovery export destination for a remote SSH stream is strictly a safe LOCAL
/// directory and enforces `SameDrive` blocking whenever the SSH host is loopback/local.
pub fn validate_remote_export_destination(
    spec: &SshSourceSpec,
    local_dest: &Path,
    forbidden_prefixes: &[PathBuf],
) -> Result<PathBuf, RecoveryError> {
    let raw = local_dest.to_string_lossy();
    if raw.contains("://") {
        return Err(RecoveryError::UnsafeTargetPath {
            path: local_dest.to_path_buf(),
            reason: "remote recovery extraction must target a local directory, never a remote URI"
                .to_string(),
        });
    }
    let normalized = validate_safe_restore_target(local_dest, forbidden_prefixes)?;

    // Enforce SameDrive hard-block when scanning a local/loopback SSH target!
    if spec.is_loopback_host() {
        let src_path = Path::new(&spec.remote_path);
        if let DestinationCheck::SameDrive { reason } = check_destination(src_path, &normalized) {
            return Err(RecoveryError::SameDriveDestination {
                source_path: src_path.to_path_buf(),
                dest: normalized,
                reason,
            });
        }
    }

    Ok(normalized)
}

/// Exports candidates recovered from a remote [`SshBlockReader`] strictly to a validated local
/// directory (enforcing local-only extraction, `SameDrive` blocking on loopback hosts,
/// `portable_name` sanitization, and atomic `0o600` no-clobber writes).
pub fn export_remote_candidates(
    reader: &SshBlockReader,
    candidates: &[RecoveryCandidate],
    local_dest: &Path,
    conflict_policy: ConflictPolicy,
    dry_run: bool,
    forbidden_prefixes: &[PathBuf],
) -> Result<RecoveryExportSummary, RecoveryError> {
    let safe_dest =
        validate_remote_export_destination(reader.spec(), local_dest, forbidden_prefixes)?;
    // For genuine remote NAS hosts (non-loopback), local disk is physically separate from the NAS
    // host; for loopback hosts, SameDrive has already been verified and hard-blocked above.
    let allow_unknown = !reader.spec().is_loopback_host();
    let synthetic_source = PathBuf::from(&reader.spec().remote_path);
    crate::carver::export_candidates(
        reader,
        &synthetic_source,
        candidates,
        &safe_dest,
        conflict_policy,
        allow_unknown,
        dry_run,
        forbidden_prefixes,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingMockTransport {
        data: Vec<u8>,
        reads: AtomicUsize,
        gate: Option<Arc<(Mutex<bool>, Condvar)>>,
    }

    impl SshTransport for CountingMockTransport {
        fn probe_remote_size(&self, _spec: &SshSourceSpec) -> Result<u64, RecoveryError> {
            Ok(self.data.len() as u64)
        }

        fn read_remote_sectors(
            &self,
            _spec: &SshSourceSpec,
            sector_offset: u64,
            sector_count: u64,
        ) -> Result<Vec<u8>, RecoveryError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if let Some(ref gate) = self.gate {
                let mut ready = gate.0.lock().unwrap_or_else(|p| p.into_inner());
                while !*ready {
                    ready = gate.1.wait(ready).unwrap_or_else(|p| p.into_inner());
                }
            }
            let start = (sector_offset as usize).saturating_mul(512);
            let len = (sector_count as usize).saturating_mul(512);
            let end = start.saturating_add(len).min(self.data.len());
            Ok(self.data[start..end].to_vec())
        }
    }

    #[test]
    fn mr1_aligned_dd_and_control_path_preserve_hardening() -> Result<(), RecoveryError> {
        let cmd = build_readonly_dd_command_aligned("/volume1/disk.img", 0, 2048)?;
        assert_eq!(
            cmd,
            "dd if=/volume1/disk.img bs=1048576 skip=0 count=1 status=none"
        );
        let unaligned = build_readonly_dd_command_aligned("/volume1/disk.img", 1, 3)?;
        assert_eq!(
            unaligned,
            "dd if=/volume1/disk.img bs=512 skip=1 count=3 status=none"
        );
        let spec = SshSourceSpec::parse("ssh://admin@nas.local/volume1/disk.img")?;
        let argv = build_hardened_ssh_args_with_control_path(
            &spec,
            &cmd,
            Some(Path::new("/tmp/bssh-x/c")),
        );
        assert!(argv.contains(&"StrictHostKeyChecking=yes".to_string()));
        assert!(argv.contains(&"ControlMaster=auto".to_string()));
        assert!(argv.contains(&"ControlPath=/tmp/bssh-x/c".to_string()));
        Ok(())
    }

    #[test]
    fn mr3_lru_avoids_thrashing_and_coalesces_concurrent_misses() -> Result<(), RecoveryError> {
        let spec =
            SshSourceSpec::parse("ssh://admin@nas.local/volume1/disk.img")?.with_chunk_size(512);
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let transport = Arc::new(CountingMockTransport {
            data: (0..(4 * 512)).map(|i| (i % 251) as u8).collect(),
            reads: AtomicUsize::new(0),
            gate: Some(Arc::clone(&gate)),
        });
        let reader = Arc::new(SshBlockReader::connect_with_transport(
            spec,
            transport.clone(),
        )?);

        // Two concurrent reads to the same uncached window coalesce into a single transport call.
        let r1 = Arc::clone(&reader);
        let r2 = Arc::clone(&reader);
        let t1 = std::thread::spawn(move || {
            let mut b = [0u8; 4];
            r1.read_at(0, &mut b).map(|n| (n, b))
        });
        let t2 = std::thread::spawn(move || {
            let mut b = [0u8; 4];
            r2.read_at(0, &mut b).map(|n| (n, b))
        });

        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while transport.reads.load(Ordering::SeqCst) == 0 && Instant::now() < wait_deadline {
            std::thread::yield_now();
        }
        {
            let mut ready = gate.0.lock().unwrap_or_else(|p| p.into_inner());
            *ready = true;
            gate.1.notify_all();
        }
        let res1 = t1
            .join()
            .map_err(|_| RecoveryError::InvalidFormat("t1 panic".into()))??;
        let res2 = t2
            .join()
            .map_err(|_| RecoveryError::InvalidFormat("t2 panic".into()))??;
        assert_eq!(res1, res2);
        assert_eq!(res1.0, 4);

        // Alternating window reads hit the 16-slot LRU without refetching.
        let mut buf = [0u8; 4];
        assert_eq!(reader.read_at(512, &mut buf)?, 4);
        assert_eq!(reader.read_at(0, &mut buf)?, 4);
        assert_eq!(reader.read_at(512, &mut buf)?, 4);
        assert_eq!(transport.reads.load(Ordering::SeqCst), 2);
        Ok(())
    }
}
