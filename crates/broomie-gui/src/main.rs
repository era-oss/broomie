//! Desktop GUI binary entrypoint for `broomie-gui`.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(feature = "rune-ui")]
use std::fs::OpenOptions;
#[cfg(feature = "rune-ui")]
use std::path::Path;
#[cfg(feature = "rune-ui")]
use std::sync::{Arc, Mutex};

#[cfg(feature = "rune-ui")]
use broomie_core::daemon::{ClientKind, connect_or_fallback, init_startup_exe};
#[cfg(feature = "rune-ui")]
use broomie_core::platform::StandardPaths;
#[cfg(feature = "rune-ui")]
use broomie_core::{
    CoreBackend, DEFAULT_LOG_ROTATE_BYTES, RealCoreBackend, SuppressBenignUpstreamLayer,
    TracingDiagnosticLayer, current_build_target, current_git_sha, current_session_id,
    init_process_session, rotate_log_file_if_oversized,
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
    match connect_or_fallback(standalone, ClientKind::Gui).await {
        Ok(backend) => backend,
        Err(err) => {
            tracing::warn!(
                %err,
                "backend initialization failed; retrying local standalone backend"
            );
            match RealCoreBackend::new() {
                Ok(local) => Arc::new(local),
                Err(local_err) => {
                    eprintln!("broomie-gui failed to initialize core backend: {local_err}");
                    std::process::exit(1);
                }
            }
        }
    }
}

#[cfg(feature = "rune-ui")]
fn main() {
    if rune::is_headless() {
        broomie_gui::run_gui_headless_preview();
    }

    init_startup_exe();
    init_process_session("gui");
    let paths = StandardPaths::resolve().ok();
    init_tracing(paths.as_ref());

    if !rune::single_instance("dev.broomie.app") {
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
    use super::is_standalone_requested;

    #[test]
    fn standalone_flag_detection() {
        assert!(!is_standalone_requested(["broomie-gui"]));
        assert!(is_standalone_requested(["broomie-gui", "--standalone"]));
        assert!(!is_standalone_requested(["broomie-gui", "--other"]));
    }
}
