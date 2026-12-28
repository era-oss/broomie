//! Opt-in read-only `rclone lsjson` remote object-storage sizing (`broomie analyze rclone:<remote>/<path>`).
//!
//! Invokes the user's locally configured `rclone` binary via non-shell `Command::new("rclone")`
//! with `lsjson --recursive --no-mimetype --fast-list`, strictly without storing OAuth tokens,
//! calling cloud REST APIs directly, or issuing any remote mutation/delete commands.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::disk_tree::{DiskTreeNode, DiskTreeScanExtras};
use crate::error::AnalyzerError;

/// Maximum `rclone lsjson` stdout payload size (`64 MiB`).
pub const MAX_RCLONE_STDOUT_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_RCLONE_WALL_TIMEOUT: Duration = Duration::from_secs(60);
const PRECOMPACT_TOP_N: usize = 1000;

const SHELL_METACHARS: &[char] = &[
    ';', '&', '|', '$', '`', '(', ')', '{', '}', '<', '>', '*', '?', '!', '\\', '\'', '"', '~',
    '#', '\0', '=',
];

/// Parsed and validated `rclone:<remote>[/<path>]` target for read-only remote sizing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RcloneTarget {
    /// Configured `rclone` remote name (without trailing `:`).
    pub remote: String,
    /// Optional relative path/bucket/prefix inside the remote (`""` for remote root).
    pub remote_path: String,
}

fn contains_forbidden_chars(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || c.is_whitespace() || SHELL_METACHARS.contains(&c))
}

impl RcloneTarget {
    /// Parses `rclone:<remote>` or `rclone:<remote>/<path>` strictly rejecting flag injection
    /// (`-`), shell metacharacters, control characters, whitespace, and `..` path traversal.
    pub fn parse(uri: &str) -> Result<Self, AnalyzerError> {
        if uri.is_empty() {
            return Err(AnalyzerError::ParseError(
                "rclone target URI must not be empty".to_string(),
            ));
        }
        if contains_forbidden_chars(uri) {
            return Err(AnalyzerError::ParseError(
                "rclone target URI contains whitespace, control, or shell metacharacters"
                    .to_string(),
            ));
        }
        let rest = uri.strip_prefix("rclone:").ok_or_else(|| {
            AnalyzerError::ParseError("rclone URI must start with 'rclone:'".to_string())
        })?;
        if rest.is_empty() {
            return Err(AnalyzerError::ParseError(
                "rclone target missing remote name".to_string(),
            ));
        }

        let (remote_raw, path_raw) = match rest.split_once('/') {
            Some((r, p)) => (r, p),
            None => (rest, ""),
        };
        let remote = remote_raw.trim_end_matches(':');
        if remote.is_empty() {
            return Err(AnalyzerError::ParseError(
                "rclone remote name must not be empty".to_string(),
            ));
        }
        if remote.starts_with('-') {
            return Err(AnalyzerError::ParseError(
                "rclone remote name must not start with '-' (option injection rejected)"
                    .to_string(),
            ));
        }
        if remote.contains(':') || remote.contains("..") {
            return Err(AnalyzerError::ParseError(format!(
                "rclone remote '{remote}' is malformed"
            )));
        }
        if !remote
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            return Err(AnalyzerError::ParseError(format!(
                "rclone remote '{remote}' contains unsupported characters"
            )));
        }

        let trimmed_path = path_raw.trim_matches('/');
        if trimmed_path.split('/').any(|seg| seg == "..") {
            return Err(AnalyzerError::ParseError(format!(
                "rclone remote path '{trimmed_path}' must not contain '..' traversal segments"
            )));
        }

        Ok(Self {
            remote: remote.to_string(),
            remote_path: trimmed_path.to_string(),
        })
    }

    /// Formats the `remote:path` positional argument passed to `rclone lsjson`.
    #[must_use]
    pub fn rclone_spec(&self) -> String {
        if self.remote_path.is_empty() {
            format!("{}:", self.remote)
        } else {
            format!("{}:{}", self.remote, self.remote_path)
        }
    }

    /// Builds the strictly read-only non-shell `rclone` argument vector (`lsjson`).
    #[must_use]
    pub fn build_lsjson_args(&self) -> Vec<String> {
        vec![
            "lsjson".to_string(),
            "--recursive".to_string(),
            "--no-mimetype".to_string(),
            "--fast-list".to_string(),
            self.rclone_spec(),
        ]
    }
}

/// Captured bounded output from an `rclone lsjson` execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RcloneCommandOutput {
    /// Exit status code (`Some(0)` on success).
    pub exit_code: Option<i32>,
    /// Bounded UTF-8 stdout bytes (`<= MAX_RCLONE_STDOUT_BYTES`).
    pub stdout: Vec<u8>,
    /// Bounded stderr snippet.
    pub stderr: String,
    /// Whether stdout hit [`MAX_RCLONE_STDOUT_BYTES`].
    pub truncated: bool,
}

/// Injectable command runner trait for `rclone lsjson` (real binary or deterministic mock).
pub trait RcloneRunner: Sync {
    /// Runs `rclone` with `args` without invoking a shell.
    fn run_lsjson(
        &self,
        args: &[String],
        cancel: &CancellationToken,
    ) -> Result<RcloneCommandOutput, AnalyzerError>;
}

/// Real system `rclone` CLI runner with bounded stdout and cancellation support.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemRcloneRunner {
    /// Wall-clock timeout for `rclone lsjson`.
    pub timeout: Duration,
}

impl SystemRcloneRunner {
    /// Creates a [`SystemRcloneRunner`] with the default 60s timeout.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            timeout: DEFAULT_RCLONE_WALL_TIMEOUT,
        }
    }
}

impl RcloneRunner for SystemRcloneRunner {
    fn run_lsjson(
        &self,
        args: &[String],
        cancel: &CancellationToken,
    ) -> Result<RcloneCommandOutput, AnalyzerError> {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        let mut child = Command::new("rclone")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| AnalyzerError::CommandFailed {
                program: "rclone".to_string(),
                reason: if err.kind() == std::io::ErrorKind::NotFound {
                    "rclone binary not found in PATH; install rclone and configure remotes locally"
                        .to_string()
                } else {
                    err.to_string()
                },
            })?;

        let Some(mut stdout_pipe) = child.stdout.take() else {
            drop(child.kill());
            drop(child.wait());
            return Err(AnalyzerError::CommandFailed {
                program: "rclone".to_string(),
                reason: "failed to capture rclone stdout".to_string(),
            });
        };
        let Some(mut stderr_pipe) = child.stderr.take() else {
            drop(child.kill());
            drop(child.wait());
            return Err(AnalyzerError::CommandFailed {
                program: "rclone".to_string(),
                reason: "failed to capture rclone stderr".to_string(),
            });
        };

        let (out_tx, out_rx) = mpsc::channel::<(Vec<u8>, bool)>();
        let out_handle = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 32 * 1024];
            let mut truncated = false;
            loop {
                match stdout_pipe.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        let remain = MAX_RCLONE_STDOUT_BYTES.saturating_sub(buf.len());
                        if remain == 0 {
                            truncated = true;
                            break;
                        }
                        let take = n.min(remain);
                        buf.extend_from_slice(&chunk[..take]);
                        if take < n {
                            truncated = true;
                            break;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            drop(out_tx.send((buf, truncated)));
        });

        let (err_tx, err_rx) = mpsc::channel::<String>();
        let err_handle = std::thread::spawn(move || {
            const MAX_RCLONE_STDERR_BYTES: usize = 64 * 1024;
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match stderr_pipe.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        let remain = MAX_RCLONE_STDERR_BYTES.saturating_sub(buf.len());
                        if remain > 0 {
                            buf.extend_from_slice(&chunk[..n.min(remain)]);
                        }
                        // Drain stderr to EOF so child never blocks on a full pipe buffer.
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            drop(err_tx.send(String::from_utf8_lossy(&buf).trim().to_string()));
        });

        let timeout = if self.timeout.is_zero() {
            DEFAULT_RCLONE_WALL_TIMEOUT
        } else {
            self.timeout
        };
        let deadline = Instant::now() + timeout;
        let stop_child = |child: &mut std::process::Child,
                          out_h: std::thread::JoinHandle<()>,
                          err_h: std::thread::JoinHandle<()>| {
            drop(child.kill());
            drop(child.wait());
            drop(out_h.join());
            drop(err_h.join());
        };
        let mut poll_ms = 1u64;
        let status = loop {
            if cancel.is_cancelled() {
                stop_child(&mut child, out_handle, err_handle);
                return Err(AnalyzerError::Cancelled);
            }
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        stop_child(&mut child, out_handle, err_handle);
                        return Err(AnalyzerError::CommandFailed {
                            program: "rclone".to_string(),
                            reason: format!("rclone lsjson timed out after {}s", timeout.as_secs()),
                        });
                    }
                    std::thread::sleep(Duration::from_millis(poll_ms));
                    poll_ms = match poll_ms {
                        1 => 2,
                        2 => 5,
                        5 => 10,
                        _ => 20,
                    };
                }
                Err(err) => {
                    stop_child(&mut child, out_handle, err_handle);
                    return Err(AnalyzerError::CommandFailed {
                        program: "rclone".to_string(),
                        reason: err.to_string(),
                    });
                }
            }
        };

        drop(out_handle.join());
        drop(err_handle.join());
        let (stdout, truncated) = out_rx.recv().unwrap_or_default();
        let stderr = err_rx.recv().unwrap_or_default();

        Ok(RcloneCommandOutput {
            exit_code: status.code(),
            stdout,
            stderr,
            truncated,
        })
    }
}

/// Read-only remote `rclone lsjson` disk sizing report rendered in Space Lens & CLI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RcloneScanReport {
    /// Target `rclone` specification (`remote:path`).
    pub remote_spec: String,
    /// Original target URI (`rclone:<remote>/<path>`).
    pub target_uri: String,
    /// Root `DiskTreeNode` built from `lsjson` entries.
    pub tree: DiskTreeNode,
    /// Precomputed scan extras (`flat_top_files`, etc.).
    pub extras: DiskTreeScanExtras,
    /// Total object bytes across the scanned remote prefix.
    pub total_bytes: u64,
    /// Total object file count.
    pub file_count: u64,
    /// Total virtual directory count.
    pub dir_count: u64,
    /// Whether `rclone` output hit [`MAX_RCLONE_STDOUT_BYTES`].
    pub truncated: bool,
    /// Always `true`: `rclone_lens` never performs remote writes or deletes.
    pub read_only: bool,
}

#[derive(Debug, Deserialize)]
struct RcloneJsonEntry {
    #[serde(rename = "Path")]
    path: String,
    #[serde(rename = "Size", default)]
    size: i64,
    #[serde(rename = "ModTime", default)]
    mod_time: Option<String>,
    #[serde(rename = "IsDir", default)]
    is_dir: bool,
}

#[derive(Debug, Default)]
struct DirBuilder {
    name: String,
    path: PathBuf,
    modified_at: Option<DateTime<Utc>>,
    subdirs: BTreeMap<String, DirBuilder>,
    files: Vec<DiskTreeNode>,
}

impl DirBuilder {
    fn new(name: String, path: PathBuf) -> Self {
        Self {
            name,
            path,
            modified_at: None,
            subdirs: BTreeMap::new(),
            files: Vec::new(),
        }
    }

    fn insert_entry(
        &mut self,
        segments: &[&str],
        is_dir: bool,
        size: u64,
        modified_at: Option<DateTime<Utc>>,
        root_prefix: &str,
    ) {
        if segments.is_empty() {
            return;
        }
        if segments.len() == 1 {
            let leaf = segments[0];
            if is_dir {
                let child_path = PathBuf::from(format!("{root_prefix}{leaf}"));
                let sub = self
                    .subdirs
                    .entry(leaf.to_string())
                    .or_insert_with(|| DirBuilder::new(leaf.to_string(), child_path));
                if sub.modified_at.is_none() {
                    sub.modified_at = modified_at;
                }
            } else {
                let file_path = PathBuf::from(format!("{root_prefix}{leaf}"));
                self.files.push(DiskTreeNode {
                    name: leaf.to_string(),
                    path: file_path,
                    size_bytes: size,
                    apparent_bytes: size,
                    file_count: 1,
                    dir_count: 0,
                    is_dir: false,
                    modified_at,
                    children: Vec::new(),
                });
            }
            return;
        }

        let head = segments[0];
        let sub = if let Some(existing) = self.subdirs.get_mut(head) {
            existing
        } else {
            let dir_path = PathBuf::from(format!("{root_prefix}{head}"));
            self.subdirs
                .entry(head.to_string())
                .or_insert_with(|| DirBuilder::new(head.to_string(), dir_path))
        };
        let next_prefix = format!("{root_prefix}{head}/");
        sub.insert_entry(&segments[1..], is_dir, size, modified_at, &next_prefix);
    }

    fn build(self) -> DiskTreeNode {
        let mut children: Vec<DiskTreeNode> =
            self.subdirs.into_values().map(DirBuilder::build).collect();
        children.extend(self.files);
        children.sort_by(|a, b| {
            b.size_bytes
                .cmp(&a.size_bytes)
                .then_with(|| a.name.cmp(&b.name))
        });

        let mut size_bytes = 0u64;
        let mut apparent_bytes = 0u64;
        let mut file_count = 0u64;
        let mut dir_count = 0u64;
        let mut latest_mtime = self.modified_at;

        for child in &children {
            size_bytes = size_bytes.saturating_add(child.size_bytes);
            apparent_bytes = apparent_bytes.saturating_add(child.apparent_bytes);
            if child.is_dir {
                dir_count = dir_count.saturating_add(1).saturating_add(child.dir_count);
                file_count = file_count.saturating_add(child.file_count);
            } else {
                file_count = file_count.saturating_add(1);
            }
            if let Some(cm) = child.modified_at {
                latest_mtime = Some(match latest_mtime {
                    Some(prev) if prev >= cm => prev,
                    _ => cm,
                });
            }
        }

        DiskTreeNode {
            name: self.name,
            path: self.path,
            size_bytes,
            apparent_bytes,
            file_count,
            dir_count,
            is_dir: true,
            modified_at: latest_mtime,
            children,
        }
    }
}

/// Parses `rclone lsjson --recursive` JSON output into a read-only [`DiskTreeNode`].
pub fn parse_rclone_lsjson(
    target: &RcloneTarget,
    raw_json: &str,
) -> Result<DiskTreeNode, AnalyzerError> {
    let trimmed = raw_json.trim();
    let entries: Vec<RcloneJsonEntry> = if trimmed.is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(trimmed).map_err(|err| {
            AnalyzerError::ParseError(format!("invalid rclone lsjson payload: {err}"))
        })?
    };

    let spec = target.rclone_spec();
    let root_uri = format!("rclone:{spec}");
    let root_prefix = if spec.ends_with(':') {
        format!("rclone:{spec}")
    } else {
        format!("rclone:{spec}/")
    };
    let mut builder = DirBuilder::new(spec, PathBuf::from(root_uri));

    for entry in entries {
        let rel = entry.path.trim_matches('/');
        if rel.is_empty() {
            continue;
        }
        let segments: Vec<&str> = rel
            .split('/')
            .filter(|s| !s.is_empty() && *s != "." && *s != "..")
            .collect();
        if segments.is_empty() {
            continue;
        }
        let size = u64::try_from(entry.size.max(0)).unwrap_or(0);
        let modified_at = entry
            .mod_time
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
            .map(|dt| dt.with_timezone(&Utc));
        builder.insert_entry(&segments, entry.is_dir, size, modified_at, &root_prefix);
    }

    Ok(builder.build())
}

/// Runs read-only `rclone lsjson` for `target_uri` using the local `rclone` binary.
pub fn scan_rclone_disk(
    target_uri: &str,
    cancel: &CancellationToken,
) -> Result<RcloneScanReport, AnalyzerError> {
    let runner = SystemRcloneRunner::new();
    scan_rclone_disk_with_runner(target_uri, &runner, cancel)
}

/// Injectable variant of [`scan_rclone_disk`] allowing unit tests to mock `rclone` output.
pub fn scan_rclone_disk_with_runner(
    target_uri: &str,
    runner: &dyn RcloneRunner,
    cancel: &CancellationToken,
) -> Result<RcloneScanReport, AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }
    let target = RcloneTarget::parse(target_uri)?;
    let args = target.build_lsjson_args();
    let out = runner.run_lsjson(&args, cancel)?;

    if out.exit_code != Some(0) {
        let detail = if out.stderr.is_empty() {
            format!("exit code {:?}", out.exit_code)
        } else {
            out.stderr
        };
        return Err(AnalyzerError::CommandFailed {
            program: "rclone".to_string(),
            reason: detail,
        });
    }

    let stdout_str = match std::str::from_utf8(&out.stdout) {
        Ok(s) => std::borrow::Cow::Borrowed(s),
        Err(_) => String::from_utf8_lossy(&out.stdout),
    };
    let tree = parse_rclone_lsjson(&target, &stdout_str)?;
    let total_bytes = tree.size_bytes;
    let file_count = tree.file_count;
    let dir_count = tree.dir_count;
    let mut extras = DiskTreeScanExtras::default();
    extras.populate_precompacted_indices(&tree, PRECOMPACT_TOP_N);

    Ok(RcloneScanReport {
        remote_spec: target.rclone_spec(),
        target_uri: target_uri.to_string(),
        tree,
        extras,
        total_bytes,
        file_count,
        dir_count,
        truncated: out.truncated,
        read_only: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockRcloneRunner {
        stdout: Vec<u8>,
        exit_code: Option<i32>,
    }

    impl RcloneRunner for MockRcloneRunner {
        fn run_lsjson(
            &self,
            args: &[String],
            _cancel: &CancellationToken,
        ) -> Result<RcloneCommandOutput, AnalyzerError> {
            assert_eq!(args[0], "lsjson");
            assert!(args.contains(&"--recursive".to_string()));
            assert!(args.contains(&"--fast-list".to_string()));
            Ok(RcloneCommandOutput {
                exit_code: self.exit_code,
                stdout: self.stdout.clone(),
                stderr: String::new(),
                truncated: false,
            })
        }
    }

    #[test]
    fn validates_rclone_target_and_rejects_injection() {
        let t = RcloneTarget::parse("rclone:my-s3/backups/2025").unwrap();
        assert_eq!(t.remote, "my-s3");
        assert_eq!(t.remote_path, "backups/2025");
        assert_eq!(t.rclone_spec(), "my-s3:backups/2025");
        assert_eq!(
            t.build_lsjson_args(),
            vec![
                "lsjson",
                "--recursive",
                "--no-mimetype",
                "--fast-list",
                "my-s3:backups/2025"
            ]
        );

        let root_t = RcloneTarget::parse("rclone:r2-bucket").unwrap();
        assert_eq!(root_t.rclone_spec(), "r2-bucket:");

        assert!(RcloneTarget::parse("rclone:-rf").is_err());
        assert!(RcloneTarget::parse("rclone:s3/../../etc").is_err());
        assert!(RcloneTarget::parse("rclone:s3;rm -rf /").is_err());
        assert!(RcloneTarget::parse("ssh://host/path").is_err());
    }

    #[test]
    fn parses_rclone_lsjson_into_read_only_disk_tree() {
        let json = serde_json::json!([
            {
                "Path": "2025",
                "Name": "2025",
                "Size": -1,
                "ModTime": "2025-01-10T12:00:00Z",
                "IsDir": true
            },
            {
                "Path": "2025/archive.tar.zst",
                "Name": "archive.tar.zst",
                "Size": 1048576,
                "ModTime": "2025-01-10T12:05:00Z",
                "IsDir": false
            },
            {
                "Path": "readme.txt",
                "Name": "readme.txt",
                "Size": 1024,
                "ModTime": "2025-01-01T00:00:00Z",
                "IsDir": false
            }
        ])
        .to_string();

        let runner = MockRcloneRunner {
            stdout: json.into_bytes(),
            exit_code: Some(0),
        };
        let report = scan_rclone_disk_with_runner(
            "rclone:my-s3/backups",
            &runner,
            &CancellationToken::new(),
        )
        .unwrap();
        assert!(report.read_only);
        assert_eq!(report.total_bytes, 1_049_600);
        assert_eq!(report.file_count, 2);
        assert_eq!(report.dir_count, 1);
        assert_eq!(report.tree.children[0].name, "2025");
        assert_eq!(report.tree.children[0].size_bytes, 1_048_576);
        assert_eq!(report.extras.precompacted_allocated_flat.len(), 2);
    }
}
