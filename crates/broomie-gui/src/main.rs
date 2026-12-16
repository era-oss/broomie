//! Desktop GUI binary entrypoint for `broomie-gui`.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(feature = "rune-ui")]
use std::fs::OpenOptions;
#[cfg(feature = "rune-ui")]
use std::path::Path;
use std::path::PathBuf;
#[cfg(feature = "rune-ui")]
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(any(feature = "rune-ui", test))]
use broomie_core::daemon::GUI_DAEMON_CHILD_ARG;
#[cfg(feature = "rune-ui")]
use broomie_core::daemon::{
    BROOMIE_DAEMON_CHILD_ENV, DaemonServer, DaemonServerConfig, connect_gui_or_fallback,
    init_startup_exe, resolve_daemon_endpoint,
};
#[cfg(feature = "rune-ui")]
use broomie_core::platform::StandardPaths;
#[cfg(feature = "rune-ui")]
use broomie_core::{
    CoreBackend, DEFAULT_LOG_ROTATE_BYTES, RealCoreBackend, SuppressBenignUpstreamLayer,
    TracingDiagnosticLayer, current_build_target, current_git_sha, current_session_id,
    init_process_session, install_diagnostic_panic_hook, rotate_log_file_if_oversized,
};
#[cfg(feature = "rune-ui")]
use tracing_subscriber::EnvFilter;
#[cfg(feature = "rune-ui")]
use tracing_subscriber::prelude::*;

#[cfg(any(feature = "rune-ui", test))]
fn is_standalone_requested<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    args.into_iter().any(|arg| arg.as_ref() == "--standalone")
}

#[cfg_attr(not(feature = "rune-ui"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum StartupDispatch {
    Normal,
    PostUpdateHandoff,
    DaemonChild(Result<Option<u64>, String>),
    StagedUpdateTrampoline(Result<PathBuf, String>),
}

#[cfg_attr(not(feature = "rune-ui"), allow(dead_code))]
const NORMAL_LAUNCH_LOCK_RETRY_MAX: Duration = Duration::from_secs(3);
#[cfg_attr(not(feature = "rune-ui"), allow(dead_code))]
const POST_UPDATE_LOCK_RETRY_MAX: Duration = Duration::from_secs(5);
#[cfg_attr(not(feature = "rune-ui"), allow(dead_code))]
const LOCK_RETRY_BACKOFF_INITIAL_MS: u64 = 50;
#[cfg_attr(not(feature = "rune-ui"), allow(dead_code))]
const LOCK_RETRY_BACKOFF_MAX_MS: u64 = 250;
#[cfg_attr(not(feature = "rune-ui"), allow(dead_code))]
const LOCK_RETRY_BACKOFF_STEP_MS: u64 = 50;

#[cfg_attr(not(feature = "rune-ui"), allow(dead_code))]
fn classify_startup_args<I, S>(args: I) -> StartupDispatch
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut apply_staged = false;
    let mut post_update_handoff = false;
    let mut manifest_path: Option<PathBuf> = None;
    let mut iter = args.into_iter();
    let _exe = iter.next();
    let mut iter = iter.peekable();
    #[cfg(any(feature = "rune-ui", test))]
    if iter
        .peek()
        .is_some_and(|arg| arg.as_ref() == GUI_DAEMON_CHILD_ARG)
    {
        let _flag = iter.next();
        let idle_timeout = iter.next().and_then(|arg| arg.as_ref().parse::<u64>().ok());
        return StartupDispatch::DaemonChild(match (idle_timeout, iter.next()) {
            (Some(secs), None) => Ok((secs != 0).then_some(secs)),
            _ => Err("invalid internal daemon startup arguments".to_owned()),
        });
    }

    while let Some(arg) = iter.next() {
        let s = arg.as_ref();
        if s == "--apply-staged-update" {
            apply_staged = true;
        } else if s == "--post-update-handoff" {
            post_update_handoff = true;
        } else if s == "--manifest" {
            if let Some(val) = iter.next() {
                let trimmed = val.as_ref().trim();
                if !trimmed.is_empty() {
                    manifest_path = Some(PathBuf::from(trimmed));
                }
            }
        } else if let Some(val) = s.strip_prefix("--manifest=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                manifest_path = Some(PathBuf::from(trimmed));
            }
        }
    }

    if apply_staged {
        return StartupDispatch::StagedUpdateTrampoline(
            manifest_path
                .ok_or_else(|| "--apply-staged-update requires --manifest <PATH>".to_string()),
        );
    }
    if post_update_handoff {
        StartupDispatch::PostUpdateHandoff
    } else {
        StartupDispatch::Normal
    }
}

#[cfg_attr(not(feature = "rune-ui"), allow(dead_code))]
fn single_instance_retry_budget(dispatch: &StartupDispatch) -> Duration {
    match dispatch {
        StartupDispatch::PostUpdateHandoff => POST_UPDATE_LOCK_RETRY_MAX,
        _ => NORMAL_LAUNCH_LOCK_RETRY_MAX,
    }
}

#[cfg_attr(not(feature = "rune-ui"), allow(dead_code))]
fn acquire_single_instance_with_retry<F, S>(
    max_wait: Duration,
    mut try_acquire: F,
    mut sleep_fn: S,
) -> bool
where
    F: FnMut() -> bool,
    S: FnMut(Duration),
{
    if try_acquire() {
        return true;
    }
    if max_wait.is_zero() {
        return false;
    }

    let start = Instant::now();
    let mut delay_ms = LOCK_RETRY_BACKOFF_INITIAL_MS;
    loop {
        let elapsed = start.elapsed();
        if elapsed >= max_wait {
            return false;
        }
        let remaining = max_wait.saturating_sub(elapsed);
        let sleep_dur = Duration::from_millis(delay_ms).min(remaining);
        if sleep_dur.is_zero() {
            return false;
        }
        sleep_fn(sleep_dur);
        if try_acquire() {
            return true;
        }
        delay_ms = (delay_ms + LOCK_RETRY_BACKOFF_STEP_MS).min(LOCK_RETRY_BACKOFF_MAX_MS);
    }
}

#[cfg(feature = "rune-ui")]
fn try_open_log_file(log_path: &Path) -> Option<std::fs::File> {
    if let Some(parent) = log_path.parent()
        && !parent.as_os_str().is_empty()
        && std::fs::create_dir_all(parent).is_err()
    {
        return None;
    }
    if let Err(err) = rotate_log_file_if_oversized(log_path, DEFAULT_LOG_ROTATE_BYTES) {
        eprintln!("broomie-gui log rotation warning: {err}");
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .ok()
}

#[cfg(feature = "rune-ui")]
fn init_tracing(paths: Option<&StandardPaths>) {
    let diag_layer = TracingDiagnosticLayer::global();

    if let Some(p) = paths
        && let Some(file) = try_open_log_file(&p.broomie_log_file())
    {
        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
        let fmt_layer = SuppressBenignUpstreamLayer::new(
            tracing_subscriber::fmt::layer()
                .with_writer(Mutex::new(file))
                .with_ansi(false)
                .with_file(true)
                .with_line_number(true),
        )
        .with_filter(filter);
        if tracing_subscriber::registry()
            .with(fmt_layer)
            .with(diag_layer)
            .try_init()
            .is_err()
        {
            // Subscriber already initialized; ignore.
        }
        return;
    }

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let fmt_layer = SuppressBenignUpstreamLayer::new(
        tracing_subscriber::fmt::layer()
            .with_writer(std::io::stderr)
            .with_file(true)
            .with_line_number(true),
    )
    .with_filter(filter);
    if tracing_subscriber::registry()
        .with(fmt_layer)
        .with(diag_layer)
        .try_init()
        .is_err()
    {
        // Subscriber already initialized; ignore.
    }
}

#[cfg(feature = "rune-ui")]
async fn connect_gui_backend(standalone: bool) -> Arc<dyn CoreBackend> {
    match connect_gui_or_fallback(standalone).await {
        Ok(backend) => backend,
        Err(err) => {
            tracing::warn!(
                %err,
                "backend initialization failed; retrying local standalone backend"
            );
            match RealCoreBackend::new() {
                Ok(local) => Arc::new(local.with_async_staging(true)),
                Err(local_err) => {
                    eprintln!("broomie-gui failed to initialize core backend: {local_err}");
                    std::process::exit(1);
                }
            }
        }
    }
}

#[cfg(feature = "rune-ui")]
fn run_gui_daemon_child(idle_timeout_secs: Option<u64>) -> Result<(), broomie_core::BroomieError> {
    init_startup_exe();
    init_process_session("daemon");
    let paths = StandardPaths::resolve()?;
    init_tracing(Some(&paths));
    install_diagnostic_panic_hook();
    let config = DaemonServerConfig {
        endpoint: resolve_daemon_endpoint(&paths)?,
        idle_timeout_secs,
        embed_sentinel: false,
        headless: false,
    };
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(DaemonServer::run(config))
}

#[cfg(feature = "rune-ui")]
fn main() {
    let startup_dispatch = classify_startup_args(std::env::args());
    match &startup_dispatch {
        StartupDispatch::DaemonChild(Ok(idle_timeout_secs)) => {
            if std::env::var(BROOMIE_DAEMON_CHILD_ENV).as_deref() != Ok("1") {
                eprintln!("broomie-gui daemon mode is internal");
                std::process::exit(2);
            }
            if let Err(err) = run_gui_daemon_child(*idle_timeout_secs) {
                eprintln!("broomie-gui daemon failed: {err}");
                std::process::exit(1);
            }
            return;
        }
        StartupDispatch::DaemonChild(Err(err)) => {
            eprintln!("broomie-gui: {err}");
            std::process::exit(2);
        }
        StartupDispatch::StagedUpdateTrampoline(Ok(manifest_path)) => {
            match broomie_core::update_handoff::run_staged_update_trampoline(manifest_path) {
                Ok(outcome) => {
                    if outcome.state == broomie_core::HandoffState::RolledBack {
                        eprintln!("broomie-gui update rolled back: {}", outcome.detail);
                    }
                    std::process::exit(0);
                }
                Err(err) => {
                    eprintln!("broomie-gui staged update trampoline failed: {err}");
                    std::process::exit(1);
                }
            }
        }
        StartupDispatch::StagedUpdateTrampoline(Err(msg)) => {
            eprintln!("broomie-gui invalid trampoline arguments: {msg}");
            std::process::exit(2);
        }
        StartupDispatch::PostUpdateHandoff | StartupDispatch::Normal => {}
    }

    if rune::is_headless() {
        broomie_gui::run_gui_headless_preview();
    }

    init_startup_exe();
    init_process_session("gui");
    let paths = StandardPaths::resolve().ok();
    init_tracing(paths.as_ref());
    install_diagnostic_panic_hook();

    let lock_retry_max = single_instance_retry_budget(&startup_dispatch);
    if !acquire_single_instance_with_retry(
        lock_retry_max,
        || rune::single_instance("dev.broomie.app"),
        std::thread::sleep,
    ) {
        tracing::info!(
            "another broomie-gui instance is already running; focusing primary instance"
        );
        return;
    }

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        schema = broomie_core::storage::LATEST_SCHEMA_VERSION,
        session_id = %current_session_id(),
        target = current_build_target(),
        git_sha = current_git_sha().as_deref().unwrap_or("unknown"),
        build_id = broomie_core::daemon::build_id(),
        "broomie-gui session started"
    );

    let standalone = is_standalone_requested(std::env::args());

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("broomie-gui failed to initialize async runtime: {err}");
            std::process::exit(1);
        }
    };

    let backend = rt.block_on(connect_gui_backend(standalone));
    let handle = rt.handle().clone();
    // Keep `_rt` alive across `run_gui_with_handle` so all async tasks and daemon IPC tasks
    // share this single multi-threaded Tokio runtime.
    let _rt = rt;
    broomie_gui::run_gui_with_handle(backend, handle);
}

#[cfg(not(feature = "rune-ui"))]
fn main() {
    eprintln!("broomie-gui requires the `rune-ui` feature to launch the desktop UI.");
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::{
        NORMAL_LAUNCH_LOCK_RETRY_MAX, POST_UPDATE_LOCK_RETRY_MAX, StartupDispatch,
        acquire_single_instance_with_retry, classify_startup_args, is_standalone_requested,
        single_instance_retry_budget,
    };

    #[test]
    fn standalone_flag_detection() {
        assert!(!is_standalone_requested(["broomie-gui"]));
        assert!(is_standalone_requested(["broomie-gui", "--standalone"]));
        assert!(!is_standalone_requested(["broomie-gui", "--other"]));
    }

    #[test]
    fn daemon_child_arguments_require_an_exact_invocation() {
        let flag = broomie_core::daemon::GUI_DAEMON_CHILD_ARG;
        assert_eq!(
            classify_startup_args(["broomie-gui", flag, "7"]),
            StartupDispatch::DaemonChild(Ok(Some(7)))
        );
        assert_eq!(
            classify_startup_args(["broomie-gui", flag, "0"]),
            StartupDispatch::DaemonChild(Ok(None))
        );
        for args in [
            vec!["broomie-gui", flag],
            vec!["broomie-gui", flag, "-1"],
            vec!["broomie-gui", flag, "7", "--standalone"],
        ] {
            assert!(matches!(
                classify_startup_args(args),
                StartupDispatch::DaemonChild(Err(_))
            ));
        }
    }

    #[test]
    fn startup_args_classify_trampoline_and_handoff() {
        assert_eq!(
            classify_startup_args(["broomie-gui"]),
            StartupDispatch::Normal
        );
        assert_eq!(
            classify_startup_args(["broomie-gui", "--post-update-handoff"]),
            StartupDispatch::PostUpdateHandoff
        );
        assert_eq!(
            classify_startup_args([
                "broomie-gui",
                "--apply-staged-update",
                "--manifest",
                "/tmp/update_handoff.json"
            ]),
            StartupDispatch::StagedUpdateTrampoline(Ok(PathBuf::from("/tmp/update_handoff.json")))
        );
        assert_eq!(
            classify_startup_args([
                "broomie-gui",
                "--apply-staged-update",
                "--manifest=/tmp/handoff.json"
            ]),
            StartupDispatch::StagedUpdateTrampoline(Ok(PathBuf::from("/tmp/handoff.json")))
        );
        assert!(matches!(
            classify_startup_args(["broomie-gui", "--apply-staged-update"]),
            StartupDispatch::StagedUpdateTrampoline(Err(_))
        ));
    }

    #[test]
    fn single_instance_retries_unconditionally_with_50_to_250ms_backoff() {
        assert_eq!(
            single_instance_retry_budget(&StartupDispatch::Normal),
            NORMAL_LAUNCH_LOCK_RETRY_MAX
        );
        assert_eq!(
            single_instance_retry_budget(&StartupDispatch::PostUpdateHandoff),
            POST_UPDATE_LOCK_RETRY_MAX
        );

        let mut zero_attempts = 0usize;
        let mut zero_sleeps = Vec::new();
        assert!(!acquire_single_instance_with_retry(
            Duration::ZERO,
            || {
                zero_attempts += 1;
                false
            },
            |d| zero_sleeps.push(d),
        ));
        assert_eq!(zero_attempts, 1);
        assert!(zero_sleeps.is_empty());

        let mut normal_attempts = 0usize;
        let mut normal_sleeps = Vec::new();
        assert!(acquire_single_instance_with_retry(
            NORMAL_LAUNCH_LOCK_RETRY_MAX,
            || {
                normal_attempts += 1;
                normal_attempts >= 4
            },
            |d| normal_sleeps.push(d),
        ));
        assert_eq!(normal_attempts, 4);
        assert_eq!(
            normal_sleeps,
            vec![
                Duration::from_millis(50),
                Duration::from_millis(100),
                Duration::from_millis(150),
            ]
        );

        let mut handoff_attempts = 0usize;
        let mut handoff_sleeps = Vec::new();
        assert!(acquire_single_instance_with_retry(
            POST_UPDATE_LOCK_RETRY_MAX,
            || {
                handoff_attempts += 1;
                handoff_attempts >= 7
            },
            |d| handoff_sleeps.push(d),
        ));
        assert_eq!(handoff_attempts, 7);
        assert_eq!(
            handoff_sleeps,
            vec![
                Duration::from_millis(50),
                Duration::from_millis(100),
                Duration::from_millis(150),
                Duration::from_millis(200),
                Duration::from_millis(250),
                Duration::from_millis(250),
            ]
        );
    }
}
