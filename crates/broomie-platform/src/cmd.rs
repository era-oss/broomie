//! Bounded read-only subprocess execution with wall-clock timeout and byte-capped output.

use std::ffi::OsStr;
use std::io::Read;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Output captured from a bounded subprocess execution.
#[derive(Debug, Clone)]
pub struct BoundedCommandOutput {
    /// Exit status returned by the child process.
    pub status: ExitStatus,
    /// Captured standard output bytes (capped at `max_bytes`).
    pub stdout: Vec<u8>,
    /// Captured standard error bytes (capped at `max_bytes`).
    pub stderr: Vec<u8>,
}

/// Failure modes for [`run_command_bounded_os`] and [`run_command_bounded`].
#[derive(Debug)]
pub enum BoundedCommandError {
    /// Child process failed to spawn (e.g., binary not found).
    Spawn(std::io::Error),
    /// Child process exceeded the configured wall-clock timeout and was terminated.
    TimedOut,
    /// I/O error while waiting for the child process.
    Wait(std::io::Error),
}

impl std::fmt::Display for BoundedCommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn(err) => write!(f, "failed to spawn command: {err}"),
            Self::TimedOut => write!(f, "command timed out"),
            Self::Wait(err) => write!(f, "failed while waiting for command: {err}"),
        }
    }
}

impl std::error::Error for BoundedCommandError {}

fn spawn_pipe_reader<R: Read + Send + 'static>(
    mut reader: R,
    cap: usize,
) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let remaining = cap.saturating_sub(buf.len());
                    if remaining > 0 {
                        buf.extend_from_slice(&chunk[..n.min(remaining)]);
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        drop(tx.send(buf));
    });
    rx
}

/// Runs an external command with `OsStr` arguments, optional environment overrides, a hard
/// wall-clock `timeout`, and per-stream `max_bytes` caps on stdout and stderr.
///
/// On timeout the child is killed and reaped immediately without blocking on reader threads,
/// preventing orphaned grandchildren holding inherited pipes from hanging past `timeout`.
pub fn run_command_bounded_os(
    program: &str,
    args: &[&OsStr],
    envs: &[(&str, &str)],
    timeout: Duration,
    max_bytes: usize,
) -> Result<BoundedCommandOutput, BoundedCommandError> {
    run_command_bounded_os_in_dir(program, args, envs, None, timeout, max_bytes)
}

/// Variant of [`run_command_bounded_os`] that executes the child process inside `cwd` when
/// provided.
pub fn run_command_bounded_os_in_dir(
    program: &str,
    args: &[&OsStr],
    envs: &[(&str, &str)],
    cwd: Option<&Path>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<BoundedCommandOutput, BoundedCommandError> {
    if timeout.is_zero() {
        return Err(BoundedCommandError::TimedOut);
    }

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for &(k, v) in envs {
        cmd.env(k, v);
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        // `CREATE_NO_WINDOW` suppresses transient console windows on GUI/daemon probes.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().map_err(BoundedCommandError::Spawn)?;
    let stdout_rx = child.stdout.take().map(|s| spawn_pipe_reader(s, max_bytes));
    let stderr_rx = child.stderr.take().map(|s| spawn_pipe_reader(s, max_bytes));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    drop(child.kill());
                    drop(child.wait());
                    return Err(BoundedCommandError::TimedOut);
                }
                let sleep_for = deadline
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(10));
                std::thread::sleep(sleep_for);
            }
            Err(err) => {
                drop(child.kill());
                drop(child.wait());
                return Err(BoundedCommandError::Wait(err));
            }
        }
    };

    let drain_stdout = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(25));
    let stdout = stdout_rx
        .and_then(|rx| rx.recv_timeout(drain_stdout).ok())
        .unwrap_or_default();

    let drain_stderr = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(25));
    let stderr = stderr_rx
        .and_then(|rx| rx.recv_timeout(drain_stderr).ok())
        .unwrap_or_default();

    Ok(BoundedCommandOutput {
        status,
        stdout,
        stderr,
    })
}

/// Convenience wrapper around [`run_command_bounded_os`] for UTF-8 string arguments.
pub fn run_command_bounded(
    program: &str,
    args: &[&str],
    envs: &[(&str, &str)],
    timeout: Duration,
    max_bytes: usize,
) -> Result<BoundedCommandOutput, BoundedCommandError> {
    let os_args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    run_command_bounded_os(program, &os_args, envs, timeout, max_bytes)
}

/// Convenience wrapper around [`run_command_bounded_os_in_dir`] for UTF-8 string arguments.
pub fn run_command_bounded_in_dir(
    program: &str,
    args: &[&str],
    envs: &[(&str, &str)],
    cwd: Option<&Path>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<BoundedCommandOutput, BoundedCommandError> {
    let os_args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    run_command_bounded_os_in_dir(program, &os_args, envs, cwd, timeout, max_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_timeout_immediately_returns_timed_out() {
        let res = run_command_bounded("does-not-matter", &[], &[], Duration::ZERO, 1024);
        assert!(matches!(res, Err(BoundedCommandError::TimedOut)));
    }

    #[cfg(unix)]
    #[test]
    fn run_command_bounded_captures_and_enforces_timeout() {
        let out = run_command_bounded(
            "sh",
            &["-c", "printf 'hello world'; printf 'err!' >&2"],
            &[],
            Duration::from_secs(2),
            5,
        )
        .ok();
        let out = out.unwrap_or_else(|| panic!("expected command output"));
        assert!(out.status.success());
        assert_eq!(out.stdout, b"hello");
        assert_eq!(out.stderr, b"err!");

        let start = Instant::now();
        let timed_out = run_command_bounded(
            "sh",
            &["-c", "sleep 10"],
            &[],
            Duration::from_millis(80),
            4096,
        );
        assert!(matches!(timed_out, Err(BoundedCommandError::TimedOut)));
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
