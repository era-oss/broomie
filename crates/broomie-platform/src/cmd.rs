//! Bounded read-only subprocess execution with wall-clock timeout and byte-capped output.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

fn resolve_home_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return Some(PathBuf::from(home));
    }
    #[cfg(windows)]
    if let Some(profile) = std::env::var_os("USERPROFILE")
        && !profile.is_empty()
    {
        return Some(PathBuf::from(profile));
    }
    directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf())
}

/// Candidate user & system toolchain binary directories that may be absent from minimal GUI
/// launcher environments (e.g., macOS `.app` bundles started by `launchd` with
/// `/usr/bin:/bin:/usr/sbin:/sbin`).
pub fn candidate_toolchain_bin_dirs_for_home(home: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut push_unique = |dir: PathBuf| {
        if !dir.as_os_str().is_empty() && !dirs.contains(&dir) {
            dirs.push(dir);
        }
    };

    for env_key in ["NVM_BIN", "PNPM_HOME"] {
        if let Some(val) = std::env::var_os(env_key)
            && !val.is_empty()
        {
            push_unique(PathBuf::from(val));
        }
    }
    for (env_key, sub) in [
        ("CARGO_HOME", "bin"),
        ("GOPATH", "bin"),
        ("BUN_INSTALL", "bin"),
    ] {
        if let Some(val) = std::env::var_os(env_key)
            && !val.is_empty()
        {
            push_unique(PathBuf::from(val).join(sub));
        }
    }

    #[cfg(target_os = "macos")]
    {
        for p in [
            "/opt/homebrew/bin",
            "/opt/homebrew/sbin",
            "/opt/homebrew/opt/go/libexec/bin",
            "/Applications/Docker.app/Contents/Resources/bin",
            "/usr/local/bin",
            "/usr/local/sbin",
            "/usr/local/go/bin",
        ] {
            push_unique(PathBuf::from(p));
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for p in [
            "/usr/local/bin",
            "/usr/local/sbin",
            "/usr/local/go/bin",
            "/home/linuxbrew/.linuxbrew/bin",
            "/snap/bin",
        ] {
            push_unique(PathBuf::from(p));
        }
    }

    #[cfg(unix)]
    if let Some(home) = home {
        for rel in [
            ".cargo/bin",
            ".local/bin",
            ".bun/bin",
            ".local/share/pnpm",
            #[cfg(target_os = "macos")]
            "Library/pnpm",
            ".local/share/mise/shims",
            ".local/share/mise/bin",
            ".asdf/shims",
            ".volta/bin",
            ".pyenv/shims",
            ".yarn/bin",
            "go/bin",
            ".orbstack/bin",
            ".rd/bin",
            ".docker/bin",
        ] {
            push_unique(home.join(rel));
        }
        let nvm_root = home.join(".nvm/versions/node");
        if let Ok(entries) = std::fs::read_dir(&nvm_root) {
            let mut versions: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path().join("bin"))
                .filter(|p| p.is_dir())
                .collect();
            versions.sort();
            versions.reverse();
            for v in versions.into_iter().take(5) {
                push_unique(v);
            }
        }
    }

    #[cfg(windows)]
    {
        if let Some(home) = home {
            for rel in [
                r".cargo\bin",
                r"go\bin",
                r".bun\bin",
                r".volta\bin",
                r".local\bin",
            ] {
                push_unique(home.join(rel));
            }
        }
        if let Some(local) = std::env::var_os("LOCALAPPDATA")
            && !local.is_empty()
        {
            let local_root = PathBuf::from(local);
            push_unique(local_root.join("pnpm"));
            push_unique(local_root.join(r"mise\shims"));
        }
        if let Some(appdata) = std::env::var_os("APPDATA")
            && !appdata.is_empty()
        {
            push_unique(PathBuf::from(appdata).join("npm"));
        }
        if let Some(pf) = std::env::var_os("ProgramFiles")
            && !pf.is_empty()
        {
            let pf_root = PathBuf::from(pf);
            push_unique(pf_root.join(r"Docker\Docker\resources\bin"));
            push_unique(pf_root.join(r"Git\cmd"));
            push_unique(pf_root.join(r"Go\bin"));
            push_unique(pf_root.join("nodejs"));
        }
    }

    dirs
}

/// Existing toolchain and package-manager binary directories not always present in minimal GUI `PATH`.
pub fn extra_toolchain_bin_dirs() -> Vec<PathBuf> {
    let home = resolve_home_dir();
    candidate_toolchain_bin_dirs_for_home(home.as_deref())
        .into_iter()
        .filter(|d| d.is_dir())
        .collect()
}

/// Merges `existing` `PATH` entries (first, preserving caller precedence) with `extra` directories,
/// skipping duplicates.
pub fn merge_path_dirs(existing: Option<&OsStr>, extra: Vec<PathBuf>) -> Option<OsString> {
    let mut merged = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    if let Some(raw) = existing {
        for dir in std::env::split_paths(raw) {
            if !dir.as_os_str().is_empty() && seen.insert(dir.clone()) {
                merged.push(dir);
            }
        }
    }
    for dir in extra {
        if !dir.as_os_str().is_empty() && seen.insert(dir.clone()) {
            merged.push(dir);
        }
    }

    if merged.is_empty() {
        return None;
    }
    std::env::join_paths(merged).ok()
}

/// Returns the current `PATH` enriched with detected Homebrew, Cargo, npm/pnpm/yarn/bun, Go,
/// uv/mise/pyenv, and Docker/OrbStack/Rancher binary directories.
pub fn enriched_path_os() -> Option<OsString> {
    merge_path_dirs(
        std::env::var_os("PATH").as_deref(),
        extra_toolchain_bin_dirs(),
    )
}

/// Applies [`enriched_path_os`] to `cmd` so subprocesses launched from a macOS `.app` bundle
/// or minimal daemon can locate developer CLI tools.
pub fn apply_enriched_path(cmd: &mut Command) {
    if let Some(path) = enriched_path_os() {
        cmd.env("PATH", path);
    }
}

#[cfg(any(windows, test))]
const WINDOWS_RUNNABLE_EXTS: &[&str] = &[".exe", ".cmd", ".bat", ".com"];

#[cfg(any(windows, test))]
fn windows_runnable_extensions(pathext: Option<&OsStr>) -> Vec<String> {
    let mut exts = Vec::new();
    if let Some(raw) = pathext {
        for item in raw.to_string_lossy().split(';') {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            let normalized = if trimmed.starts_with('.') {
                trimmed.to_ascii_lowercase()
            } else {
                format!(".{}", trimmed.to_ascii_lowercase())
            };
            if WINDOWS_RUNNABLE_EXTS.contains(&normalized.as_str()) && !exts.contains(&normalized) {
                exts.push(normalized);
            }
        }
    }
    for &default_ext in WINDOWS_RUNNABLE_EXTS {
        if !exts.iter().any(|ext| ext == default_ext) {
            exts.push(default_ext.to_string());
        }
    }
    exts
}

#[cfg(any(windows, test))]
fn is_windows_runnable_extension(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let dot_ext = format!(".{}", ext.to_ascii_lowercase());
    WINDOWS_RUNNABLE_EXTS.contains(&dot_ext.as_str())
}

#[cfg(any(windows, test))]
fn is_windows_executable_file(path: &Path) -> bool {
    if !is_windows_runnable_extension(path) {
        return false;
    }
    std::fs::metadata(path).is_ok_and(|meta| meta.is_file())
}

#[cfg(any(windows, test))]
fn find_executable_in_dirs_windows(
    program: &str,
    dirs: &[PathBuf],
    pathext: Option<&OsStr>,
) -> Option<PathBuf> {
    if program.is_empty() || program.contains('\0') {
        return None;
    }

    let as_path = Path::new(program);
    let has_runnable_ext = is_windows_runnable_extension(as_path);
    let exts = windows_runnable_extensions(pathext);

    if as_path.components().count() > 1 || as_path.is_absolute() {
        if !has_runnable_ext {
            for ext in &exts {
                let with_ext = PathBuf::from(format!("{program}{ext}"));
                if is_windows_executable_file(&with_ext) {
                    return Some(with_ext);
                }
            }
        }
        if is_windows_executable_file(as_path) {
            return Some(as_path.to_path_buf());
        }
        return None;
    }

    for dir in dirs {
        if !has_runnable_ext {
            for ext in &exts {
                let with_ext = dir.join(format!("{program}{ext}"));
                if is_windows_executable_file(&with_ext) {
                    return Some(with_ext);
                }
            }
        }
        let full = dir.join(program);
        if is_windows_executable_file(&full) {
            return Some(full);
        }
    }
    None
}

/// Checks whether `path` refers to an existing executable file.
pub fn is_executable_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Ok(meta) = std::fs::metadata(path) else {
            return false;
        };
        meta.is_file() && (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(windows)]
    {
        is_windows_executable_file(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::fs::metadata(path).is_ok_and(|meta| meta.is_file())
    }
}

/// Searches `dirs` in order for an executable matching `program`.
pub fn find_executable_in_dirs(program: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    if program.is_empty() || program.contains('\0') {
        return None;
    }

    #[cfg(windows)]
    {
        find_executable_in_dirs_windows(program, dirs, std::env::var_os("PATHEXT").as_deref())
    }

    #[cfg(not(windows))]
    {
        let as_path = Path::new(program);
        if as_path.components().count() > 1 || as_path.is_absolute() {
            if is_executable_file(as_path) {
                return Some(as_path.to_path_buf());
            }
            return None;
        }

        for dir in dirs {
            let full = dir.join(program);
            if is_executable_file(&full) {
                return Some(full);
            }
        }
        None
    }
}

/// Resolves `program` across current `PATH` followed by `extra_dirs`.
fn find_executable_in_enriched_path_with_extra(
    program: &str,
    extra_dirs: &[PathBuf],
) -> Option<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = HashSet::new();
    if let Some(raw) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&raw) {
            if !dir.as_os_str().is_empty() && seen.insert(dir.clone()) {
                dirs.push(dir);
            }
        }
    }
    for dir in extra_dirs {
        if seen.insert(dir.clone()) {
            dirs.push(dir.clone());
        }
    }
    find_executable_in_dirs(program, &dirs)
}

/// Resolves `program` across current `PATH` followed by [`extra_toolchain_bin_dirs`].
pub fn find_executable_in_enriched_path(program: &str) -> Option<PathBuf> {
    let extra = extra_toolchain_bin_dirs();
    find_executable_in_enriched_path_with_extra(program, &extra)
}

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

/// Failure modes for [`run_command_bounded_os`], [`run_command_bounded_os_with_cancel`], and
/// [`run_command_bounded`].
#[derive(Debug)]
pub enum BoundedCommandError {
    /// Child process failed to spawn (e.g., binary not found).
    Spawn(std::io::Error),
    /// Child process exceeded the configured wall-clock timeout and was terminated.
    TimedOut,
    /// Child process was cancelled via the caller cancellation callback and terminated.
    Cancelled,
    /// I/O error while waiting for the child process.
    Wait(std::io::Error),
}

impl std::fmt::Display for BoundedCommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn(err) => write!(f, "failed to spawn command: {err}"),
            Self::TimedOut => write!(f, "command timed out"),
            Self::Cancelled => write!(f, "command cancelled"),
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
    run_command_bounded_os_with_cancel(program, args, envs, cwd, timeout, max_bytes, None)
}

/// Variant of [`run_command_bounded_os_in_dir`] that checks `should_cancel` before spawning and
/// during the wait loop, killing and reaping the child immediately on cancellation.
pub fn run_command_bounded_os_with_cancel(
    program: &str,
    args: &[&OsStr],
    envs: &[(&str, &str)],
    cwd: Option<&Path>,
    timeout: Duration,
    max_bytes: usize,
    should_cancel: Option<&(dyn Fn() -> bool + Sync)>,
) -> Result<BoundedCommandOutput, BoundedCommandError> {
    if should_cancel.is_some_and(|cancel| cancel()) {
        return Err(BoundedCommandError::Cancelled);
    }
    if timeout.is_zero() {
        return Err(BoundedCommandError::TimedOut);
    }

    let has_explicit_path_env = envs.iter().any(|(k, _)| k.eq_ignore_ascii_case("PATH"));
    let (resolved_program, enriched_path) = if has_explicit_path_env {
        (None, None)
    } else {
        let extra = extra_toolchain_bin_dirs();
        let resolved = find_executable_in_enriched_path_with_extra(program, &extra);
        let merged = merge_path_dirs(std::env::var_os("PATH").as_deref(), extra);
        (resolved, merged)
    };
    let mut cmd = match resolved_program.as_deref() {
        Some(exe) => Command::new(exe),
        None => Command::new(program),
    };
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(path) = enriched_path {
        cmd.env("PATH", path);
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for &(k, v) in envs {
        cmd.env(k, v);
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Place the child in its own process group so timeout/cancel can kill descendants too.
        cmd.process_group(0);
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        // `CREATE_NO_WINDOW` suppresses transient console windows on GUI/daemon probes.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().map_err(BoundedCommandError::Spawn)?;
    #[cfg(target_os = "windows")]
    let _job_guard = crate::process::WindowsJobGuard::new()
        .ok()
        .filter(|job| job.assign_child_best_effort(&child));
    let stdout_rx = child.stdout.take().map(|s| spawn_pipe_reader(s, max_bytes));
    let stderr_rx = child.stderr.take().map(|s| spawn_pipe_reader(s, max_bytes));

    let kill_child_group = |child: &mut std::process::Child| {
        #[cfg(unix)]
        if let Ok(pgid) = i32::try_from(child.id())
            && pgid > 0
        {
            nix::sys::signal::killpg(
                nix::unistd::Pid::from_raw(pgid),
                nix::sys::signal::Signal::SIGKILL,
            )
            .ok();
        }
        drop(child.kill());
        drop(child.wait());
    };

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if should_cancel.is_some_and(|cancel| cancel()) {
                    kill_child_group(&mut child);
                    return Err(BoundedCommandError::Cancelled);
                }
                let now = Instant::now();
                if now >= deadline {
                    kill_child_group(&mut child);
                    return Err(BoundedCommandError::TimedOut);
                }
                let sleep_for = deadline
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(10));
                std::thread::sleep(sleep_for);
            }
            Err(err) => {
                kill_child_group(&mut child);
                return Err(BoundedCommandError::Wait(err));
            }
        }
    };

    const POST_EXIT_PIPE_DRAIN_GRACE: Duration = Duration::from_millis(150);

    let drain_stdout = deadline
        .saturating_duration_since(Instant::now())
        .min(POST_EXIT_PIPE_DRAIN_GRACE)
        .max(Duration::from_millis(25));
    let stdout = stdout_rx
        .and_then(|rx| rx.recv_timeout(drain_stdout).ok())
        .unwrap_or_default();

    let drain_stderr = deadline
        .saturating_duration_since(Instant::now())
        .min(POST_EXIT_PIPE_DRAIN_GRACE)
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

/// Convenience wrapper around [`run_command_bounded_os_with_cancel`] for UTF-8 string arguments.
pub fn run_command_bounded_in_dir_with_cancel(
    program: &str,
    args: &[&str],
    envs: &[(&str, &str)],
    cwd: Option<&Path>,
    timeout: Duration,
    max_bytes: usize,
    should_cancel: Option<&(dyn Fn() -> bool + Sync)>,
) -> Result<BoundedCommandOutput, BoundedCommandError> {
    let os_args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    run_command_bounded_os_with_cancel(
        program,
        &os_args,
        envs,
        cwd,
        timeout,
        max_bytes,
        should_cancel,
    )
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
        assert!(start.elapsed() < Duration::from_secs(5));

        // Backgrounded grandchild inheriting pipes must not stall post-exit drain for the full timeout (PLAT-18).
        let grandchild_start = Instant::now();
        let grandchild_out = run_command_bounded(
            "sh",
            &["-c", "printf 'parent-done'; sleep 10 &"],
            &[],
            Duration::from_secs(10),
            4096,
        )
        .expect("parent exited cleanly");
        assert!(grandchild_out.status.success());
        assert!(
            grandchild_start.elapsed() < Duration::from_secs(5),
            "post-exit drain must be bounded even when a grandchild inherits stdio pipes"
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_command_bounded_os_with_cancel_aborts_precancelled_and_running_and_handles_large_output()
    {
        use std::sync::atomic::{AtomicBool, Ordering};

        // Pre-cancelled immediately returns Cancelled without spawning.
        let pre = AtomicBool::new(true);
        let err = run_command_bounded_os_with_cancel(
            "sh",
            &[OsStr::new("-c"), OsStr::new("echo should-not-run")],
            &[],
            None,
            Duration::from_secs(5),
            1024,
            Some(&|| pre.load(Ordering::Relaxed)),
        )
        .expect_err("pre-cancelled command must fail");
        assert!(matches!(err, BoundedCommandError::Cancelled));

        // Mid-run cancellation kills a long-running subprocess promptly.
        let flag = std::sync::Arc::new(AtomicBool::new(false));
        let flag_bg = std::sync::Arc::clone(&flag);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            flag_bg.store(true, Ordering::Relaxed);
        });
        let started = Instant::now();
        let cancelled = run_command_bounded_in_dir_with_cancel(
            "sh",
            &["-c", "sleep 10"],
            &[],
            None,
            Duration::from_secs(10),
            4096,
            Some(&|| flag.load(Ordering::Relaxed)),
        )
        .expect_err("mid-run cancelled command must fail");
        assert!(matches!(cancelled, BoundedCommandError::Cancelled));
        assert!(started.elapsed() < Duration::from_secs(5));

        // Large (>128 KiB) stdout + stderr drains concurrently without pipe-buffer deadlock.
        let out = run_command_bounded_in_dir_with_cancel(
            "sh",
            &[
                "-c",
                "head -c 131072 /dev/zero | tr '\\0' 'A'; head -c 131072 /dev/zero | tr '\\0' 'B' >&2",
            ],
            &[],
            None,
            Duration::from_secs(5),
            2048,
            None,
        )
        .expect("large pipe output must not deadlock");
        assert!(out.status.success());
        assert_eq!(out.stdout.len(), 2048);
        assert_eq!(out.stderr.len(), 2048);
        assert!(out.stdout.iter().all(|&b| b == b'A'));
        assert!(out.stderr.iter().all(|&b| b == b'B'));
    }

    #[test]
    fn merge_path_dirs_preserves_existing_precedence_and_deduplicates() {
        let first = PathBuf::from("/custom/first");
        let shared = PathBuf::from("/usr/local/bin");
        let extra = PathBuf::from("/opt/homebrew/bin");
        let existing = std::env::join_paths([&first, &shared]).expect("join paths");

        let merged = merge_path_dirs(Some(&existing), vec![shared.clone(), extra.clone()])
            .expect("merged path");
        let parsed: Vec<PathBuf> = std::env::split_paths(&merged).collect();
        assert_eq!(parsed, vec![first, shared, extra]);
    }

    #[cfg(unix)]
    #[test]
    fn find_executable_in_dirs_locates_homebrew_or_toolchain_binary() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().expect("tempdir");
        let homebrew_bin = tmp.path().join("opt/homebrew/bin");
        std::fs::create_dir_all(&homebrew_bin).expect("mkdir");
        let tool = homebrew_bin.join("uv");
        std::fs::write(&tool, b"#!/bin/sh\nexit 0\n").expect("write");
        let mut perms = std::fs::metadata(&tool).expect("meta").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&tool, perms).expect("chmod");

        let non_exec = homebrew_bin.join("not-exec");
        std::fs::write(&non_exec, b"plain").expect("write");

        let found = find_executable_in_dirs("uv", std::slice::from_ref(&homebrew_bin));
        assert_eq!(found.as_deref(), Some(tool.as_path()));
        assert!(find_executable_in_dirs("not-exec", &[homebrew_bin]).is_none());
    }

    #[test]
    fn windows_resolution_prefers_cmd_over_extensionless_shim_and_handles_dotted_names() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let npm_bin = tmp.path().join("npm-bin");
        let fallback_bin = tmp.path().join("fallback-bin");
        std::fs::create_dir_all(&npm_bin).expect("mkdir npm_bin");
        std::fs::create_dir_all(&fallback_bin).expect("mkdir fallback_bin");

        // Extensionless POSIX shell shims installed alongside .cmd/.exe on Windows
        let npm_shim = npm_bin.join("npm");
        let npm_cmd = npm_bin.join("npm.cmd");
        std::fs::write(&npm_shim, b"#!/bin/sh\nexec node \"$@\"\n").expect("write shim");
        std::fs::write(&npm_cmd, b"@echo off\r\n").expect("write cmd");

        let py_shim = npm_bin.join("python3.11");
        let py_exe = npm_bin.join("python3.11.exe");
        std::fs::write(&py_shim, b"#!/bin/sh\n").expect("write py shim");
        std::fs::write(&py_exe, b"MZ").expect("write py exe");

        // Only extensionless shim in earlier dir, runnable .cmd in later dir
        let only_shim = npm_bin.join("pnpm");
        let later_pnpm_cmd = fallback_bin.join("pnpm.cmd");
        std::fs::write(&only_shim, b"#!/bin/sh\n").expect("write pnpm shim");
        std::fs::write(&later_pnpm_cmd, b"@echo off\r\n").expect("write pnpm cmd");

        // Non-runnable extensions (.ps1 / extensionless) must not be treated as Windows executables
        let script_ps1 = npm_bin.join("script.ps1");
        std::fs::write(&script_ps1, b"Write-Host hi\n").expect("write ps1");
        let tool_bat = npm_bin.join("tool.bat");
        let tool_cmd = npm_bin.join("tool.cmd");
        std::fs::write(&tool_bat, b"@echo off\r\n").expect("write bat");
        std::fs::write(&tool_cmd, b"@echo off\r\n").expect("write cmd");

        assert!(!is_windows_executable_file(&npm_shim));
        assert!(!is_windows_executable_file(&py_shim));
        assert!(!is_windows_executable_file(&script_ps1));
        assert!(is_windows_executable_file(&npm_cmd));
        assert!(is_windows_executable_file(&py_exe));

        let dirs = vec![npm_bin.clone(), fallback_bin];
        let default_pathext = Some(OsStr::new(".COM;.EXE;.BAT;.CMD;.VBS;.JS"));

        assert_eq!(
            find_executable_in_dirs_windows("npm", &dirs, default_pathext).as_deref(),
            Some(npm_cmd.as_path())
        );
        assert_eq!(
            find_executable_in_dirs_windows("python3.11", &dirs, default_pathext).as_deref(),
            Some(py_exe.as_path())
        );
        assert_eq!(
            find_executable_in_dirs_windows("pnpm", &dirs, default_pathext).as_deref(),
            Some(later_pnpm_cmd.as_path())
        );
        assert!(
            find_executable_in_dirs_windows("script", &dirs, Some(OsStr::new(".PS1;.CMD;.EXE")))
                .is_none()
        );
        assert_eq!(
            find_executable_in_dirs_windows("npm.cmd", &dirs, default_pathext).as_deref(),
            Some(npm_cmd.as_path())
        );

        // Explicit path with directory components also resolves runnable extension first
        let explicit_npm = npm_shim.to_string_lossy().into_owned();
        assert_eq!(
            find_executable_in_dirs_windows(&explicit_npm, &[], default_pathext).as_deref(),
            Some(npm_cmd.as_path())
        );
        let explicit_py = py_shim.to_string_lossy().into_owned();
        assert_eq!(
            find_executable_in_dirs_windows(&explicit_py, &[], default_pathext).as_deref(),
            Some(py_exe.as_path())
        );

        // PATHEXT order is honored among runnable Windows extensions
        assert_eq!(
            find_executable_in_dirs_windows("tool", &dirs, Some(OsStr::new(".CMD;.BAT")))
                .as_deref(),
            Some(tool_cmd.as_path())
        );
        assert_eq!(
            find_executable_in_dirs_windows("tool", &dirs, Some(OsStr::new(".BAT;.CMD")))
                .as_deref(),
            Some(tool_bat.as_path())
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_find_executable_in_dirs_prefers_cmd_over_shim() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let bin = tmp.path().join("bin");
        std::fs::create_dir_all(&bin).expect("mkdir");
        let shim = bin.join("npm");
        let cmd = bin.join("npm.cmd");
        std::fs::write(&shim, b"#!/bin/sh\n").expect("write shim");
        std::fs::write(&cmd, b"@echo off\r\n").expect("write cmd");

        assert!(!is_executable_file(&shim));
        assert!(is_executable_file(&cmd));
        assert_eq!(
            find_executable_in_dirs("npm", &[bin]).as_deref(),
            Some(cmd.as_path())
        );
    }

    #[test]
    fn candidate_toolchain_dirs_include_expected_user_roots() {
        let fake_home = PathBuf::from("/tmp/broomie-test-home");
        let dirs = candidate_toolchain_bin_dirs_for_home(Some(&fake_home));
        assert!(
            dirs.iter()
                .any(|p| p.ends_with(".cargo/bin") || p.ends_with(r".cargo\bin"))
        );
        assert!(
            dirs.iter()
                .any(|p| p.ends_with("go/bin") || p.ends_with(r"go\bin"))
        );
    }
}
