use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(not(unix))]
use std::sync::mpsc;
use std::time::{Duration, Instant};

const POST_KILL_REAP_GRACE: Duration = Duration::from_millis(200);
const POST_KILL_POLL_STEP: Duration = Duration::from_millis(10);
const MAX_REAPER_THREADS: usize = 8;
static ACTIVE_REAPERS: AtomicUsize = AtomicUsize::new(0);

/// Polls `child.try_wait()` up to `grace` so normally exiting processes are reaped inline.
/// If the process remains stuck past `grace` (e.g., macOS/Linux uninterruptible `U`/`D` sleep),
/// detaches the blocking `wait()` onto a dedicated `"broomie-reap"` thread so callers (including
/// Tokio `spawn_blocking` workers) cannot wedge indefinitely.
///
/// Returns `true` if reaped inline within `grace`, or `false` if detached for background reaping.
pub(crate) fn reap_child_bounded(mut child: Child, grace: Duration) -> bool {
    let reap_deadline = Instant::now() + grace;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {
                let now = Instant::now();
                if now >= reap_deadline {
                    break;
                }
                let sleep_for = reap_deadline
                    .saturating_duration_since(now)
                    .min(POST_KILL_POLL_STEP);
                std::thread::sleep(sleep_for);
            }
            Err(_) => return true,
        }
    }

    let prev = ACTIVE_REAPERS.fetch_add(1, Ordering::Relaxed);
    if prev >= MAX_REAPER_THREADS {
        ACTIVE_REAPERS.fetch_sub(1, Ordering::Relaxed);
        tracing::warn!(
            active = prev,
            "child reaper thread cap reached; skipping detached wait thread"
        );
        return false;
    }
    if let Err(err) = std::thread::Builder::new()
        .name("broomie-reap".into())
        .spawn(move || {
            drop(child.wait());
            ACTIVE_REAPERS.fetch_sub(1, Ordering::Relaxed);
        })
    {
        ACTIVE_REAPERS.fetch_sub(1, Ordering::Relaxed);
        tracing::debug!(%err, "failed to spawn background child reaper thread");
    }
    false
}

pub(crate) fn kill_and_reap_bounded(mut child: Child, grace: Duration) -> bool {
    drop(child.kill());
    reap_child_bounded(child, grace)
}

/// Runs a read-only external command with a hard wall-clock timeout and stdout byte cap.
///
/// On Unix, drains stdout directly via non-blocking `O_NONBLOCK` + `poll(2)` with zero reader
/// thread and zero idle polling sleeps. On non-Unix targets, falls back to a bounded reader
/// thread and adaptive `try_wait` backoff.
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

    let child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let cap = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    #[cfg(unix)]
    {
        run_command_bounded_unix(child, timeout, cap)
    }
    #[cfg(not(unix))]
    {
        run_command_bounded_threaded(child, timeout, cap)
    }
}

#[cfg(unix)]
fn run_command_bounded_unix(mut child: Child, timeout: Duration, cap: usize) -> Option<String> {
    use std::io::ErrorKind;
    use std::os::fd::AsRawFd;

    let mut stdout = child.stdout.take()?;
    let fd = stdout.as_raw_fd();
    // SAFETY: `fd` is a valid open pipe descriptor owned by `stdout`.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        kill_and_reap_bounded(child, POST_KILL_REAP_GRACE);
        return None;
    }
    // SAFETY: `fd` is a valid open pipe descriptor and `flags` came from `F_GETFL`.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        kill_and_reap_bounded(child, POST_KILL_REAP_GRACE);
        return None;
    }

    let deadline = Instant::now() + timeout;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut eof = false;

    while !eof {
        let now = Instant::now();
        if now >= deadline {
            kill_and_reap_bounded(child, POST_KILL_REAP_GRACE);
            return None;
        }
        let rem = deadline.saturating_duration_since(now);
        let timeout_ms =
            i32::try_from(rem.as_millis().clamp(1, i32::MAX as u128)).unwrap_or(i32::MAX);

        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` points to a valid single `libc::pollfd` entry for the live pipe `fd`.
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            if std::io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            }
            kill_and_reap_bounded(child, POST_KILL_REAP_GRACE);
            return None;
        }
        if rc == 0 {
            continue;
        }
        if (pfd.revents & libc::POLLNVAL) != 0 {
            break;
        }
        if (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
            let saw_hup = (pfd.revents & (libc::POLLHUP | libc::POLLERR)) != 0;
            loop {
                match stdout.read(&mut chunk) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(n) => {
                        let remaining = cap.saturating_sub(buf.len());
                        if remaining > 0 {
                            buf.extend_from_slice(&chunk[..n.min(remaining)]);
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        if saw_hup {
                            eof = true;
                        }
                        break;
                    }
                    Err(_) => {
                        eof = true;
                        break;
                    }
                }
            }
        }
    }

    drop(stdout);
    let mut poll_step = Duration::from_millis(1);
    loop {
        match child.try_wait() {
            Ok(Some(_status)) => return Some(String::from_utf8_lossy(&buf).into_owned()),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    kill_and_reap_bounded(child, POST_KILL_REAP_GRACE);
                    return None;
                }
                std::thread::sleep(deadline.saturating_duration_since(now).min(poll_step));
                poll_step = (poll_step * 2).min(Duration::from_millis(10));
            }
            Err(_) => {
                kill_and_reap_bounded(child, POST_KILL_REAP_GRACE);
                return None;
            }
        }
    }
}

#[cfg(not(unix))]
fn run_command_bounded_threaded(mut child: Child, timeout: Duration, cap: usize) -> Option<String> {
    let mut stdout = child.stdout.take()?;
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
    let mut poll_step = Duration::from_millis(1);
    let exited = loop {
        match child.try_wait() {
            Ok(Some(_status)) => break true,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    kill_and_reap_bounded(child, POST_KILL_REAP_GRACE);
                    break false;
                }
                let sleep_for = deadline.saturating_duration_since(now).min(poll_step);
                std::thread::sleep(sleep_for);
                poll_step = (poll_step * 2).min(Duration::from_millis(10));
            }
            Err(_) => {
                kill_and_reap_bounded(child, POST_KILL_REAP_GRACE);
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

    #[cfg(unix)]
    #[test]
    fn mr8_run_command_bounded_drains_past_cap_without_blocking() {
        // Emit > 128 KiB (exceeds standard 64 KiB pipe buffer) while capping retained output to 16 B.
        let out = run_command_bounded(
            "sh",
            &["-c", "head -c 131072 /dev/zero | tr '\\0' 'A'"],
            Duration::from_secs(5),
            16,
        );
        assert_eq!(out.as_deref(), Some("AAAAAAAAAAAAAAAA"));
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

    #[test]
    fn bounded_reap_reaps_killed_child_inline_and_detaches_stuck_child_within_grace() {
        #[cfg(not(windows))]
        let (kill_prog, kill_args) = ("sh", ["-c", "sleep 10"]);
        #[cfg(windows)]
        let (kill_prog, kill_args) = ("cmd", ["/C", "ping -n 10 127.0.0.1 >NUL"]);

        let killed_child = Command::new(kill_prog)
            .args(kill_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep child");
        let kill_start = Instant::now();
        let _reaped_inline = kill_and_reap_bounded(killed_child, POST_KILL_REAP_GRACE);
        let kill_max_wait = Duration::from_secs(5);
        assert!(
            kill_start.elapsed() < kill_max_wait,
            "kill_and_reap_bounded took too long: {:?}",
            kill_start.elapsed()
        );

        // Simulate a child still alive past grace (e.g., macOS uninterruptible `U`/`D` sleep):
        // `reap_child_bounded` must return `false` near the grace window and detach onto `broomie-reap`.
        #[cfg(not(windows))]
        let (slow_prog, slow_args) = ("sh", ["-c", "sleep 5"]);
        #[cfg(windows)]
        let (slow_prog, slow_args) = ("cmd", ["/C", "ping -n 6 127.0.0.1 >NUL"]);

        let slow_child = Command::new(slow_prog)
            .args(slow_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn slow child");
        let detach_start = Instant::now();
        let reaped_inline = reap_child_bounded(slow_child, Duration::from_millis(20));
        assert!(
            !reaped_inline,
            "still-running child must detach to background reaper after grace window"
        );
        let detach_max_wait = if cfg!(windows) {
            Duration::from_secs(4)
        } else {
            Duration::from_secs(2)
        };
        assert!(
            detach_start.elapsed() < detach_max_wait,
            "bounded reap must return promptly once grace expires: {:?}",
            detach_start.elapsed()
        );
    }
}
