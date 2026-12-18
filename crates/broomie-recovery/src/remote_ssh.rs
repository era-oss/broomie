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

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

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

/// Builds the strictly read-only allowlisted remote size probe command.
pub fn build_readonly_size_command(remote_path: &str) -> Result<String, RecoveryError> {
    validate_remote_path(remote_path)?;
    if remote_path.starts_with("/dev/") {
        Ok(format!("blockdev --getsize64 {remote_path}"))
    } else {
        Ok(format!("stat -c %s {remote_path}"))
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

/// Production hardened SSH transport invoking the host `ssh` binary directly (never via `sh -c`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemSshTransport;

impl SshTransport for SystemSshTransport {
    fn probe_remote_size(&self, spec: &SshSourceSpec) -> Result<u64, RecoveryError> {
        let cmd = build_readonly_size_command(&spec.remote_path)?;
        let args = build_hardened_ssh_args(spec, &cmd);
        let output = Command::new("ssh").args(&args).output().map_err(|e| {
            RecoveryError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to invoke ssh for {}: {e}", spec.display_uri()),
            ))
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(RecoveryError::Io(std::io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "ssh size probe failed for {} (exit {:?}): {stderr}",
                    spec.display_uri(),
                    output.status.code()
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

    fn read_remote_sectors(
        &self,
        spec: &SshSourceSpec,
        sector_offset: u64,
        sector_count: u64,
    ) -> Result<Vec<u8>, RecoveryError> {
        let cmd = build_readonly_dd_command(&spec.remote_path, sector_offset, sector_count)?;
        let args = build_hardened_ssh_args(spec, &cmd);
        let output = Command::new("ssh").args(&args).output().map_err(|e| {
            RecoveryError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to invoke ssh dd for {}: {e}", spec.display_uri()),
            ))
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(RecoveryError::Io(std::io::Error::new(
                ErrorKind::BrokenPipe,
                format!(
                    "ssh read failed at sector {sector_offset} for {} (exit {:?}): {stderr}",
                    spec.display_uri(),
                    output.status.code()
                ),
            )));
        }
        let max_expected = (sector_count as usize).saturating_mul(512);
        let mut bytes = output.stdout;
        if bytes.len() > max_expected {
            bytes.truncate(max_expected);
        }
        Ok(bytes)
    }
}

/// Strictly read-only cached block-range [`ReadAt`] reader over an `ssh://` NAS source.
pub struct SshBlockReader {
    spec: SshSourceSpec,
    transport: Arc<dyn SshTransport>,
    total_len: u64,
    cache: Mutex<Option<(u64, Vec<u8>)>>,
}

impl SshBlockReader {
    /// Connects read-only to `spec` using [`SystemSshTransport`] and probes remote size.
    pub fn connect(spec: SshSourceSpec) -> Result<Self, RecoveryError> {
        Self::connect_with_transport(spec, Arc::new(SystemSshTransport))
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
            cache: Mutex::new(None),
        })
    }

    /// Returns the validated [`SshSourceSpec`].
    #[must_use]
    pub const fn spec(&self) -> &SshSourceSpec {
        &self.spec
    }

    fn fetch_window(&self, aligned_off: u64) -> std::io::Result<Vec<u8>> {
        if let Ok(guard) = self.cache.lock()
            && let Some((cached_off, ref cached_data)) = *guard
            && cached_off == aligned_off
        {
            return Ok(cached_data.clone());
        }

        let remaining = self.total_len.saturating_sub(aligned_off);
        let chunk_bytes = (self.spec.chunk_size_bytes as u64).min(remaining.div_ceil(512) * 512);
        let sector_offset = aligned_off / 512;
        let sector_count = (chunk_bytes / 512).max(1);

        let data = self
            .transport
            .read_remote_sectors(&self.spec, sector_offset, sector_count)
            .map_err(|e| std::io::Error::new(ErrorKind::BrokenPipe, e.to_string()))?;

        if let Ok(mut guard) = self.cache.lock() {
            *guard = Some((aligned_off, data.clone()));
        }
        Ok(data)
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
