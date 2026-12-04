use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Runs a read-only external command with a hard wall-clock timeout and stdout byte cap.
///
/// Returns `Some(stdout)` if the process exits before `timeout` (regardless of exit code,
/// because diagnostic tools like `smartctl` encode SMART status flags in non-zero exit codes).
/// Returns `None` if the binary cannot be spawned, times out, or produces an output error.
pub(crate) fn run_command_bounded(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_bytes: u64,
) -> Option<String> {
    if timeout.is_zero() {
        return None;
    }

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let mut stdout = child.stdout.take()?;
    let cap = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    let (tx, rx) = mpsc::sync_channel(1);

    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stdout.read(&mut chunk) {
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

    let deadline = Instant::now() + timeout;
    let exited = loop {
        match child.try_wait() {
            Ok(Some(_status)) => break true,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    drop(child.kill());
                    drop(child.wait());
                    break false;
                }
                let sleep_for = deadline
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(10));
                std::thread::sleep(sleep_for);
            }
            Err(_) => {
                drop(child.kill());
                drop(child.wait());
                break false;
            }
        }
    };

    if !exited {
        // Do not block on thread join: a descendant process that inherited stdout would hang past timeout.
        return None;
    }

    // Bound pipe-drain wait to the remaining timeout budget (plus a tiny grace window for fast exits)
    // so an orphaned grandchild keeping the stdout FD open cannot hang past timeout.
    let drain_wait = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(25));
    let bytes = rx.recv_timeout(drain_wait).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_command_bounded_returns_stdout_within_timeout_and_caps_bytes() {
        #[cfg(windows)]
        let (program, args) = ("cmd", ["/C", "echo hello world"]);
        #[cfg(not(windows))]
        let (program, args) = ("sh", ["-c", "printf 'hello world'"]);
        let out = run_command_bounded(program, &args, Duration::from_secs(10), 5);
        assert_eq!(out.as_deref(), Some("hello"));
    }

    #[test]
    fn run_command_bounded_does_not_hang_on_timeout_or_inherited_stdout() {
        let max_wait = if cfg!(windows) {
            Duration::from_secs(4)
        } else {
            Duration::from_secs(2)
        };
        let start = Instant::now();
        let timed_out =
            run_command_bounded("sh", &["-c", "sleep 10"], Duration::from_millis(80), 4096);
        assert_eq!(timed_out, None);
        assert!(
            start.elapsed() < max_wait,
            "sleep timeout took too long: {:?}",
            start.elapsed()
        );

        // Parent exits immediately while backgrounded child inherits stdout FD.
        let fd_start = Instant::now();
        let inherited = run_command_bounded(
            "sh",
            &["-c", "sleep 10 & echo ok"],
            Duration::from_millis(100),
            4096,
        );
        assert_eq!(inherited, None);
        assert!(
            fd_start.elapsed() < max_wait,
            "inherited stdout FD hung past timeout: {:?}",
            fd_start.elapsed()
        );
    }
}
