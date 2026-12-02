use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Runs a read-only external command with a hard wall-clock timeout and stdout byte cap.
///
/// Returns `Some(stdout)` if the process exits before `timeout` (regardless of exit code,
/// because diagnostic tools like `smartctl` encode SMART status flags in non-zero exit codes).
/// Returns `None` if the binary cannot be spawned, times out, or produces no output error.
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

    let stdout = child.stdout.take()?;
    let reader_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        drop(stdout.take(max_bytes).read_to_end(&mut buf));
        buf
    });

    let deadline = Instant::now() + timeout;
    let exited = loop {
        match child.try_wait() {
            Ok(Some(_status)) => break true,
            Ok(None) => {
                if Instant::now() >= deadline {
                    drop(child.kill());
                    drop(child.wait());
                    break false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                drop(child.kill());
                drop(child.wait());
                break false;
            }
        }
    };

    let bytes = reader_handle.join().ok()?;
    if !exited {
        return None;
    }

    Some(String::from_utf8_lossy(&bytes).into_owned())
}
