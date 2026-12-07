//! Read-only remote SSH disk space analyzer (`broomie analyze ssh://`).
//!
//! Strictly validates `ssh://[user@]host:/remote/path` and
//! `ssh://[user@]host[:port]/remote/path` targets against flag/option injection,
//! shell metacharacters, control characters, path traversal (`..`), and port `0`.
//!
//! Executes non-shell `Command::new("ssh")` with `-o BatchMode=yes -o ConnectTimeout=10
//! -o ClearAllForwardings=yes`, preserving strict host-key verification (never passing
//! `StrictHostKeyChecking=no`), with stdout bounded to `<= 64 MiB`.

use std::collections::BTreeMap;
use std::io::Read;
use std::net::Ipv6Addr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::disk_tree::{DiskTreeNode, DiskTreeScanExtras};
use crate::error::AnalyzerError;

/// Maximum remote SSH stdout payload size (`64 MiB`).
pub const MAX_REMOTE_SSH_STDOUT_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_SSH_WALL_TIMEOUT: Duration = Duration::from_secs(60);
const PRECOMPACT_TOP_N: usize = 1000;

const SHELL_METACHARS: &[char] = &[
    ';', '&', '|', '$', '`', '(', ')', '{', '}', '<', '>', '*', '?', '!', '\\', '\'', '"', '~',
    '#', '\0',
];

const PATH_ONLY_FORBIDDEN: &[char] = &['[', ']', '^', '='];

fn posix_shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\"'\"'"))
}

/// Parsed and validated `ssh://` target for read-only remote disk analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteSshTarget {
    /// Optional SSH login username.
    pub user: Option<String>,
    /// Target hostname, IPv4 address, or unbracketed IPv6 address.
    pub host: String,
    /// Whether `host` was parsed as an IPv6 literal (`[...]` in the URI).
    pub is_ipv6: bool,
    /// Optional explicit SSH TCP port (`1..=65535`).
    pub port: Option<u16>,
    /// Absolute remote directory path to inspect.
    pub remote_path: String,
}

fn contains_forbidden_chars(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || c.is_whitespace() || SHELL_METACHARS.contains(&c))
}

fn validate_ssh_user(user: &str) -> Result<(), AnalyzerError> {
    if user.is_empty() {
        return Err(AnalyzerError::ParseError(
            "SSH username must not be empty".to_string(),
        ));
    }
    if user.starts_with('-') {
        return Err(AnalyzerError::ParseError(
            "SSH username must not start with '-' (option injection rejected)".to_string(),
        ));
    }
    if contains_forbidden_chars(user)
        || user.contains('/')
        || user.contains(':')
        || user.contains('@')
        || user.contains('[')
        || user.contains(']')
    {
        return Err(AnalyzerError::ParseError(format!(
            "SSH username '{user}' contains forbidden characters"
        )));
    }
    if !user
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(AnalyzerError::ParseError(format!(
            "SSH username '{user}' contains unsupported characters"
        )));
    }
    Ok(())
}

fn validate_ssh_host(host: &str, is_ipv6: bool) -> Result<(), AnalyzerError> {
    if host.is_empty() {
        return Err(AnalyzerError::ParseError(
            "SSH host must not be empty".to_string(),
        ));
    }
    if host.starts_with('-') {
        return Err(AnalyzerError::ParseError(
            "SSH host must not start with '-' (option injection rejected)".to_string(),
        ));
    }
    if contains_forbidden_chars(host) {
        return Err(AnalyzerError::ParseError(format!(
            "SSH host '{host}' contains forbidden characters"
        )));
    }
    if is_ipv6 {
        host.parse::<Ipv6Addr>()
            .map_err(|_| AnalyzerError::ParseError(format!("invalid IPv6 SSH host '[{host}]'")))?;
        return Ok(());
    }
    if host.starts_with('.')
        || host.contains("..")
        || host.contains('[')
        || host.contains(']')
        || host.contains(':')
        || host.contains('/')
        || host.contains('@')
    {
        return Err(AnalyzerError::ParseError(format!(
            "SSH host '{host}' is malformed"
        )));
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(AnalyzerError::ParseError(format!(
            "SSH host '{host}' contains unsupported characters"
        )));
    }
    Ok(())
}

fn validate_remote_path(path: &str) -> Result<String, AnalyzerError> {
    if path.is_empty() {
        return Err(AnalyzerError::ParseError(
            "SSH remote path must not be empty".to_string(),
        ));
    }
    if contains_forbidden_chars(path) || path.chars().any(|c| PATH_ONLY_FORBIDDEN.contains(&c)) {
        return Err(AnalyzerError::ParseError(
            "SSH remote path contains whitespace, control, or shell metacharacters".to_string(),
        ));
    }
    if !path.starts_with('/') {
        return Err(AnalyzerError::ParseError(format!(
            "SSH remote path '{path}' must be an absolute path starting with '/'"
        )));
    }
    if path.split('/').any(|seg| seg == "..") {
        return Err(AnalyzerError::ParseError(format!(
            "SSH remote path '{path}' must not contain '..' traversal segments"
        )));
    }

    // Collapse redundant trailing slashes while preserving root "/".
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

impl RemoteSshTarget {
    /// Parses both `ssh://[user@]host:/remote/path` and `ssh://[user@]host[:port]/remote/path`
    /// (including IPv6 `[::1]` hosts), strictly rejecting flag injection, whitespace,
    /// shell metacharacters, control characters, `..` traversal, and port `0`.
    pub fn parse(uri: &str) -> Result<Self, AnalyzerError> {
        if uri.is_empty() {
            return Err(AnalyzerError::ParseError(
                "SSH URI must not be empty".to_string(),
            ));
        }
        if contains_forbidden_chars(uri) {
            return Err(AnalyzerError::ParseError(
                "SSH URI contains whitespace, control, or shell metacharacters".to_string(),
            ));
        }
        let rest = uri.strip_prefix("ssh://").ok_or_else(|| {
            AnalyzerError::ParseError("SSH URI must start with 'ssh://'".to_string())
        })?;
        if rest.is_empty() {
            return Err(AnalyzerError::ParseError(
                "SSH URI missing host and remote path".to_string(),
            ));
        }

        // Only consider `@` in the authority segment (before the first `/`).
        let before_first_slash = rest.split('/').next().unwrap_or(rest);
        let (user, host_and_rest) = if before_first_slash.contains('@') {
            let (u, tail) = rest
                .split_once('@')
                .ok_or_else(|| AnalyzerError::ParseError("malformed SSH userinfo".to_string()))?;
            validate_ssh_user(u)?;
            (Some(u.to_string()), tail)
        } else {
            (None, rest)
        };

        let (host, is_ipv6, after_host) = if let Some(after_open) = host_and_rest.strip_prefix('[')
        {
            let close_idx = after_open.find(']').ok_or_else(|| {
                AnalyzerError::ParseError("unclosed '[' in IPv6 SSH host".to_string())
            })?;
            let host_inner = &after_open[..close_idx];
            validate_ssh_host(host_inner, true)?;
            (host_inner.to_string(), true, &after_open[close_idx + 1..])
        } else {
            let delim_idx = host_and_rest.find([':', '/']).ok_or_else(|| {
                AnalyzerError::ParseError(
                    "SSH URI must include '/remote/path' or ':/remote/path'".to_string(),
                )
            })?;
            let host_raw = &host_and_rest[..delim_idx];
            validate_ssh_host(host_raw, false)?;
            (host_raw.to_string(), false, &host_and_rest[delim_idx..])
        };

        let (port, raw_path) = if let Some(after_colon) = after_host.strip_prefix(':') {
            if after_colon.starts_with('/') {
                // `ssh://[user@]host:/remote/path` (empty port before `:/`)
                (None, after_colon)
            } else {
                let slash_idx = after_colon.find('/').ok_or_else(|| {
                    AnalyzerError::ParseError(
                        "SSH URI with port must include '/remote/path'".to_string(),
                    )
                })?;
                let port_str = &after_colon[..slash_idx];
                if port_str.is_empty() {
                    return Err(AnalyzerError::ParseError(
                        "SSH URI port must not be empty".to_string(),
                    ));
                }
                let port_num = port_str.parse::<u16>().map_err(|_| {
                    AnalyzerError::ParseError(format!("invalid SSH port '{port_str}'"))
                })?;
                if port_num == 0 {
                    return Err(AnalyzerError::ParseError(
                        "SSH port 0 is not allowed".to_string(),
                    ));
                }
                (Some(port_num), &after_colon[slash_idx..])
            }
        } else if after_host.starts_with('/') {
            (None, after_host)
        } else {
            return Err(AnalyzerError::ParseError(
                "SSH URI must specify '/remote/path' or ':/remote/path'".to_string(),
            ));
        };

        let remote_path = validate_remote_path(raw_path)?;

        Ok(Self {
            user,
            host,
            is_ipv6,
            port,
            remote_path,
        })
    }

    /// Returns the SSH destination string (`user@host` or `host`) for `ssh` CLI invocation.
    #[must_use]
    pub fn ssh_destination(&self) -> String {
        match &self.user {
            Some(user) => format!("{user}@{}", self.host),
            None => self.host.clone(),
        }
    }

    /// Builds hardened non-shell `ssh` argument vector preserving strict host-key verification.
    ///
    /// Never emits `StrictHostKeyChecking=no` or `UserKnownHostsFile=/dev/null`.
    #[must_use]
    pub fn build_ssh_args(&self, remote_command: &[&str]) -> Vec<String> {
        let mut args = vec![
            "-o".to_string(),
            "BatchMode=yes".to_string(),
            "-o".to_string(),
            "ConnectTimeout=10".to_string(),
            "-o".to_string(),
            "ClearAllForwardings=yes".to_string(),
        ];
        if let Some(port) = self.port {
            args.push("-p".to_string());
            args.push(port.to_string());
        }
        args.push("--".to_string());
        args.push(self.ssh_destination());
        for part in remote_command {
            args.push((*part).to_string());
        }
        args
    }

    /// Returns the read-only remote directory listing command passed to `ssh`.
    #[must_use]
    pub fn build_readonly_listing_args(&self) -> Vec<String> {
        // Probe GNU `find -printf` cleanly without falling through to `du` if `find` fails
        // mid-walk on an unreadable subdir (`if ...; then ...; else du -ak -x ...; fi`).
        let q = posix_shell_single_quote(&self.remote_path);
        let remote_cmd = format!(
            "if LC_ALL=C find {q} -maxdepth 0 -printf '' >/dev/null 2>&1; then LC_ALL=C find {q} -xdev -printf '%y\\t%s\\t%b\\t%T@\\t%p\\n' 2>/dev/null; else LC_ALL=C du -ak -x {q} 2>/dev/null || LC_ALL=C du -ak {q} 2>/dev/null; fi"
        );
        self.build_ssh_args(&[&remote_cmd])
    }
}

/// Output captured from a bounded SSH command invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshCommandOutput {
    /// Process exit status code.
    pub status_code: i32,
    /// Captured stdout bytes (bounded to `<= MAX_REMOTE_SSH_STDOUT_BYTES`).
    pub stdout: Vec<u8>,
    /// Captured stderr text (diagnostic only).
    pub stderr: String,
    /// `true` when stdout hit the configured byte limit and was truncated.
    pub truncated: bool,
}

/// Injectable runner trait for executing `ssh` commands without shell interpolation.
pub trait SshCommandRunner: Send + Sync {
    /// Runs `ssh` with `args`, capping stdout at `max_stdout_bytes` and honoring `cancel`.
    fn run_ssh(
        &self,
        args: &[String],
        max_stdout_bytes: usize,
        cancel: &CancellationToken,
    ) -> Result<SshCommandOutput, AnalyzerError>;
}

/// Production [`SshCommandRunner`] backed by non-shell `std::process::Command::new("ssh")`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemSshRunner {
    /// Maximum wall-clock duration before killing the SSH process.
    pub timeout: Duration,
}

impl SystemSshRunner {
    /// Creates a [`SystemSshRunner`] with the default 60-second wall-clock timeout.
    #[must_use]
    pub fn new() -> Self {
        Self {
            timeout: DEFAULT_SSH_WALL_TIMEOUT,
        }
    }
}

impl SshCommandRunner for SystemSshRunner {
    fn run_ssh(
        &self,
        args: &[String],
        max_stdout_bytes: usize,
        cancel: &CancellationToken,
    ) -> Result<SshCommandOutput, AnalyzerError> {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        let cap = max_stdout_bytes.min(MAX_REMOTE_SSH_STDOUT_BYTES);
        let timeout = if self.timeout.is_zero() {
            DEFAULT_SSH_WALL_TIMEOUT
        } else {
            self.timeout
        };

        let mut child = Command::new("ssh")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| AnalyzerError::CommandFailed {
                program: "ssh".to_string(),
                reason: err.to_string(),
            })?;

        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| AnalyzerError::CommandFailed {
                program: "ssh".to_string(),
                reason: "failed to capture ssh stdout".to_string(),
            })?;
        let mut stderr = child
            .stderr
            .take()
            .ok_or_else(|| AnalyzerError::CommandFailed {
                program: "ssh".to_string(),
                reason: "failed to capture ssh stderr".to_string(),
            })?;

        let (tx_out, rx_out) = mpsc::sync_channel::<(Vec<u8>, bool)>(1);
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let mut truncated = false;
            loop {
                match stdout.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        let remaining = cap.saturating_sub(buf.len());
                        if remaining > 0 {
                            let take = n.min(remaining);
                            buf.extend_from_slice(&chunk[..take]);
                            if take < n {
                                truncated = true;
                                break;
                            }
                        } else {
                            truncated = true;
                            break;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            drop(tx_out.send((buf, truncated)));
        });

        let (tx_err, rx_err) = mpsc::sync_channel::<String>(1);
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            const ERR_CAP: usize = 64 * 1024;
            loop {
                match stderr.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        let remaining = ERR_CAP.saturating_sub(buf.len());
                        if remaining > 0 {
                            buf.extend_from_slice(&chunk[..n.min(remaining)]);
                        }
                        // Drain stderr to EOF after ERR_CAP so child never blocks on a full pipe.
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            drop(tx_err.send(String::from_utf8_lossy(&buf).into_owned()));
        });

        let deadline = Instant::now() + timeout;
        let status = loop {
            if cancel.is_cancelled() {
                drop(child.kill());
                drop(child.wait());
                return Err(AnalyzerError::Cancelled);
            }
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        drop(child.kill());
                        drop(child.wait());
                        return Err(AnalyzerError::CommandFailed {
                            program: "ssh".to_string(),
                            reason: format!("ssh timed out after {}s", timeout.as_secs()),
                        });
                    }
                    let sleep_for = deadline
                        .saturating_duration_since(now)
                        .min(Duration::from_millis(20));
                    std::thread::sleep(sleep_for);
                }
                Err(err) => {
                    drop(child.kill());
                    drop(child.wait());
                    return Err(AnalyzerError::CommandFailed {
                        program: "ssh".to_string(),
                        reason: err.to_string(),
                    });
                }
            }
        };

        let drain_wait = deadline
            .saturating_duration_since(Instant::now())
            .clamp(Duration::from_millis(200), Duration::from_secs(5));
        let (stdout_bytes, truncated) = rx_out.recv_timeout(drain_wait).unwrap_or_default();
        let stderr_str = rx_err
            .recv_timeout(Duration::from_millis(250))
            .unwrap_or_default();
        let status_code = status.code().unwrap_or(-1);

        Ok(SshCommandOutput {
            status_code,
            stdout: stdout_bytes,
            stderr: stderr_str,
            truncated,
        })
    }
}

/// Result returned by [`scan_remote_disk_ssh`] and [`scan_remote_disk_ssh_with_runner`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteSshScanReport {
    /// Parsed SSH target.
    pub target: RemoteSshTarget,
    /// Reconstructed `DiskTreeNode` rooted at `target.remote_path`.
    pub tree: DiskTreeNode,
    /// Companion Space Lens 3.0 indices & metadata.
    pub extras: DiskTreeScanExtras,
    /// Total entries parsed from the remote listing.
    pub entry_count: u64,
}

#[derive(Debug, Clone)]
enum ParsedRemoteLine {
    FindEntry {
        is_dir: bool,
        apparent_bytes: u64,
        allocated_bytes: u64,
        modified_at: Option<DateTime<Utc>>,
        path: String,
    },
    DuEntry {
        size_bytes: u64,
        path: String,
    },
}

#[derive(Debug, Default)]
struct BuildNode {
    name: String,
    path: String,
    is_dir: bool,
    own_size_bytes: u64,
    own_apparent_bytes: u64,
    du_reported_bytes: Option<u64>,
    modified_at: Option<DateTime<Utc>>,
    children: BTreeMap<String, BuildNode>,
}

fn normalize_rel_segments(root: &str, entry_path: &str) -> Option<Vec<String>> {
    let trimmed_root = if root == "/" {
        "/"
    } else {
        root.trim_end_matches('/')
    };
    let trimmed_entry = if entry_path == "/" {
        "/"
    } else {
        entry_path.trim_end_matches('/')
    };

    if trimmed_entry == trimmed_root {
        return Some(Vec::new());
    }

    let rel = if trimmed_root == "/" {
        trimmed_entry.strip_prefix('/')?
    } else {
        let prefix_with_slash = format!("{trimmed_root}/");
        trimmed_entry.strip_prefix(&prefix_with_slash)?
    };

    if rel.is_empty() {
        return Some(Vec::new());
    }

    let mut segs = Vec::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        segs.push(seg.to_string());
    }
    Some(segs)
}

fn parse_epoch_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let secs_str = raw.trim().split('.').next()?;
    let secs = secs_str.parse::<i64>().ok()?;
    DateTime::from_timestamp(secs, 0)
}

fn parse_remote_line(line: &str) -> Option<ParsedRemoteLine> {
    let line = line.trim_end_matches(['\r', '\n']);
    if line.trim().is_empty() {
        return None;
    }

    // Try `find -printf '%y\t%s\t%b\t%T@\t%p\n'` format first.
    let tab_parts: Vec<&str> = line.splitn(5, '\t').collect();
    if tab_parts.len() == 5 && tab_parts[0].len() == 1 {
        let kind = tab_parts[0].chars().next()?;
        if let (Ok(apparent), Ok(blocks)) = (
            tab_parts[1].trim().parse::<u64>(),
            tab_parts[2].trim().parse::<u64>(),
        ) {
            let is_dir = kind == 'd';
            let allocated = if is_dir {
                0
            } else {
                blocks.saturating_mul(512)
            };
            let apparent_bytes = if is_dir { 0 } else { apparent };
            let modified_at = parse_epoch_timestamp(tab_parts[3]);
            let path = tab_parts[4].to_string();
            return Some(ParsedRemoteLine::FindEntry {
                is_dir,
                apparent_bytes,
                allocated_bytes: allocated,
                modified_at,
                path,
            });
        }
    }

    // Fallback: `du -ak` (`<kib>\t<path>` or `<kib> <path>`).
    let (size_str, path_raw) = if let Some((a, b)) = line.split_once('\t') {
        (a.trim(), b.trim())
    } else {
        let mut iter = line.splitn(2, char::is_whitespace);
        let a = iter.next()?.trim();
        let b = iter.next()?.trim();
        (a, b)
    };
    let kib = size_str.parse::<u64>().ok()?;
    if path_raw.is_empty() {
        return None;
    }
    Some(ParsedRemoteLine::DuEntry {
        size_bytes: kib.saturating_mul(1024),
        path: path_raw.to_string(),
    })
}

fn finalize_build_node(root: BuildNode) -> DiskTreeNode {
    enum Work {
        Enter(BuildNode),
        Finish {
            name: String,
            path: String,
            is_dir: bool,
            own_size_bytes: u64,
            own_apparent_bytes: u64,
            du_reported_bytes: Option<u64>,
            modified_at: Option<DateTime<Utc>>,
            child_count: usize,
        },
    }

    let mut work_stack = vec![Work::Enter(root)];
    let mut done_stack: Vec<DiskTreeNode> = Vec::new();

    while let Some(item) = work_stack.pop() {
        match item {
            Work::Enter(mut node) => {
                let children = std::mem::take(&mut node.children);
                let child_count = children.len();
                work_stack.push(Work::Finish {
                    name: node.name,
                    path: node.path,
                    is_dir: node.is_dir,
                    own_size_bytes: node.own_size_bytes,
                    own_apparent_bytes: node.own_apparent_bytes,
                    du_reported_bytes: node.du_reported_bytes,
                    modified_at: node.modified_at,
                    child_count,
                });
                for child in children.into_values() {
                    work_stack.push(Work::Enter(child));
                }
            }
            Work::Finish {
                name,
                path,
                is_dir: raw_is_dir,
                own_size_bytes,
                own_apparent_bytes,
                du_reported_bytes,
                modified_at,
                child_count,
            } => {
                let split_idx = done_stack.len().saturating_sub(child_count);
                let mut children_nodes = done_stack.split_off(split_idx);
                let has_children = !children_nodes.is_empty();
                let is_dir = raw_is_dir || has_children;

                children_nodes.sort_by(|a, b| {
                    b.size_bytes
                        .cmp(&a.size_bytes)
                        .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
                        .then_with(|| a.name.cmp(&b.name))
                });

                let (size_bytes, apparent_bytes, file_count, dir_count) = if is_dir {
                    let child_size_sum = children_nodes
                        .iter()
                        .fold(0u64, |acc, c| acc.saturating_add(c.size_bytes));
                    let child_apparent_sum = children_nodes
                        .iter()
                        .fold(0u64, |acc, c| acc.saturating_add(c.apparent_bytes));
                    let child_files = children_nodes
                        .iter()
                        .fold(0u64, |acc, c| acc.saturating_add(c.file_count));
                    let child_dirs = children_nodes.iter().fold(0u64, |acc, c| {
                        acc.saturating_add(c.dir_count)
                            .saturating_add(u64::from(c.is_dir))
                    });

                    let size_bytes = if let Some(du_total) = du_reported_bytes {
                        du_total.max(child_size_sum)
                    } else {
                        child_size_sum
                    };
                    let apparent_bytes = if let Some(du_total) = du_reported_bytes {
                        du_total.max(child_apparent_sum)
                    } else {
                        child_apparent_sum
                    };
                    (size_bytes, apparent_bytes, child_files, child_dirs)
                } else {
                    let size = du_reported_bytes.unwrap_or(own_size_bytes);
                    let apparent = du_reported_bytes.unwrap_or(own_apparent_bytes);
                    (size, apparent, 1, 0)
                };

                done_stack.push(DiskTreeNode {
                    name,
                    path: PathBuf::from(&path),
                    size_bytes,
                    apparent_bytes,
                    file_count,
                    dir_count,
                    is_dir,
                    modified_at,
                    children: children_nodes,
                });
            }
        }
    }

    done_stack.pop().unwrap_or_else(|| DiskTreeNode {
        name: String::new(),
        path: PathBuf::new(),
        size_bytes: 0,
        apparent_bytes: 0,
        file_count: 0,
        dir_count: 0,
        is_dir: true,
        modified_at: None,
        children: Vec::new(),
    })
}

/// Parses bounded `find -printf` or `du -ak` stdout from a remote SSH host into a
/// [`DiskTreeNode`] and [`DiskTreeScanExtras`].
pub fn parse_remote_ssh_listing(
    target: &RemoteSshTarget,
    stdout: &str,
) -> Result<(DiskTreeNode, DiskTreeScanExtras, u64), AnalyzerError> {
    if stdout.len() > MAX_REMOTE_SSH_STDOUT_BYTES {
        return Err(AnalyzerError::ParseError(format!(
            "remote SSH listing exceeded {} bytes",
            MAX_REMOTE_SSH_STDOUT_BYTES
        )));
    }

    let root_name = if target.remote_path == "/" {
        "/".to_string()
    } else {
        target
            .remote_path
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(&target.remote_path)
            .to_string()
    };

    let mut root = BuildNode {
        name: root_name,
        path: target.remote_path.clone(),
        is_dir: true,
        ..Default::default()
    };

    let mut entry_count: u64 = 0;

    for raw_line in stdout.lines() {
        let Some(parsed) = parse_remote_line(raw_line) else {
            continue;
        };
        let entry_path = match &parsed {
            ParsedRemoteLine::FindEntry { path, .. } => path.as_str(),
            ParsedRemoteLine::DuEntry { path, .. } => path.as_str(),
        };
        let Some(segments) = normalize_rel_segments(&target.remote_path, entry_path) else {
            continue;
        };

        entry_count = entry_count.saturating_add(1);

        let mut cur = &mut root;
        let mut cur_path = target.remote_path.clone();
        for (idx, seg) in segments.iter().enumerate() {
            if cur_path == "/" {
                cur_path = format!("/{seg}");
            } else {
                cur_path = format!("{cur_path}/{seg}");
            }
            let is_last = idx + 1 == segments.len();
            cur = cur
                .children
                .entry(seg.clone())
                .or_insert_with(|| BuildNode {
                    name: seg.clone(),
                    path: cur_path.clone(),
                    is_dir: !is_last,
                    ..Default::default()
                });
            if !is_last {
                cur.is_dir = true;
            }
        }

        match parsed {
            ParsedRemoteLine::FindEntry {
                is_dir,
                apparent_bytes,
                allocated_bytes,
                modified_at,
                ..
            } => {
                cur.is_dir = cur.is_dir || is_dir;
                if !is_dir {
                    cur.own_size_bytes = allocated_bytes;
                    cur.own_apparent_bytes = apparent_bytes;
                }
                if modified_at.is_some() {
                    cur.modified_at = modified_at;
                }
            }
            ParsedRemoteLine::DuEntry { size_bytes, .. } => {
                cur.du_reported_bytes = Some(size_bytes);
            }
        }
    }

    if entry_count == 0 {
        return Err(AnalyzerError::ParseError(format!(
            "remote SSH listing for '{}' produced no valid entries",
            target.remote_path
        )));
    }

    let tree = finalize_build_node(root);
    let mut extras = DiskTreeScanExtras::default();
    extras.populate_precompacted_indices(&tree, PRECOMPACT_TOP_N);

    Ok((tree, extras, entry_count))
}

/// Scans a remote directory read-only over SSH using an injectable [`SshCommandRunner`].
pub fn scan_remote_disk_ssh_with_runner(
    target: &RemoteSshTarget,
    runner: &dyn SshCommandRunner,
    cancel: &CancellationToken,
) -> Result<RemoteSshScanReport, AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    // Re-validate in case `RemoteSshTarget` was constructed directly by a caller.
    validate_ssh_host(&target.host, target.is_ipv6)?;
    if let Some(ref user) = target.user {
        validate_ssh_user(user)?;
    }
    if target.port == Some(0) {
        return Err(AnalyzerError::ParseError(
            "SSH port 0 is not allowed".to_string(),
        ));
    }
    drop(validate_remote_path(&target.remote_path)?);

    let args = target.build_readonly_listing_args();
    let output = runner.run_ssh(&args, MAX_REMOTE_SSH_STDOUT_BYTES, cancel)?;
    if output.truncated || output.stdout.len() > MAX_REMOTE_SSH_STDOUT_BYTES {
        return Err(AnalyzerError::CommandFailed {
            program: "ssh".to_string(),
            reason: format!(
                "remote SSH output exceeded {} byte safety limit",
                MAX_REMOTE_SSH_STDOUT_BYTES
            ),
        });
    }
    if output.status_code != 0 && output.stdout.is_empty() {
        let detail = if output.stderr.trim().is_empty() {
            format!("ssh exited with status {}", output.status_code)
        } else {
            output.stderr.trim().to_string()
        };
        return Err(AnalyzerError::CommandFailed {
            program: "ssh".to_string(),
            reason: detail,
        });
    }

    let stdout_str = String::from_utf8_lossy(&output.stdout);
    let (tree, extras, entry_count) = parse_remote_ssh_listing(target, &stdout_str)?;

    Ok(RemoteSshScanReport {
        target: target.clone(),
        tree,
        extras,
        entry_count,
    })
}

/// Scans a remote directory read-only over SSH using [`SystemSshRunner`].
pub fn scan_remote_disk_ssh(
    target: &RemoteSshTarget,
    cancel: &CancellationToken,
) -> Result<RemoteSshScanReport, AnalyzerError> {
    let runner = SystemSshRunner::new();
    scan_remote_disk_ssh_with_runner(target, &runner, cancel)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn remote_ssh_hardening_quotes_rejects_globs_and_avoids_deep_recursion() {
        assert!(RemoteSshTarget::parse("ssh://host/tmp/[a-z]").is_err());
        assert!(RemoteSshTarget::parse("ssh://host/tmp/^foo").is_err());
        assert!(RemoteSshTarget::parse("ssh://host/tmp/a=b").is_err());

        let t = RemoteSshTarget::parse("ssh://ops@host/srv/data").unwrap();
        let args = t.build_readonly_listing_args();
        let cmd = args.last().unwrap();
        assert!(cmd.contains("'/srv/data'"));
        assert!(cmd.contains("if LC_ALL=C find '/srv/data' -maxdepth 0"));
        assert!(cmd.contains("du -ak -x '/srv/data'"));

        // Deep chain (3000 levels) must finalize iteratively without stack overflow,
        // and file sizes must saturate cleanly instead of wrapping.
        let mut lines = String::new();
        let mut p = String::from("/srv/data");
        for i in 0..3000 {
            p.push_str(&format!("/d{i}"));
        }
        lines.push_str(&format!(
            "f\t18446744073709551615\t10\t1710000000\t{p}/big\n"
        ));
        lines.push_str("f\t18446744073709551615\t10\t1710000000\t/srv/data/extra\n");
        let (tree, _extras, count) = parse_remote_ssh_listing(&t, &lines).unwrap();
        assert_eq!(count, 2);
        assert_eq!(tree.apparent_bytes, u64::MAX);
    }
}
