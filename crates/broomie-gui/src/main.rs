//! Desktop GUI binary entrypoint for `broomie-gui`.

#[cfg(feature = "rune-ui")]
use std::sync::Arc;

#[cfg(feature = "rune-ui")]
use broomie_core::daemon::{ClientKind, connect_or_fallback, init_startup_exe};
#[cfg(feature = "rune-ui")]
use broomie_core::{CoreBackend, RealCoreBackend};

#[cfg(any(feature = "rune-ui", test))]
fn is_standalone_requested<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    args.into_iter().any(|arg| arg.as_ref() == "--standalone")
}

#[cfg(feature = "rune-ui")]
async fn connect_gui_backend(standalone: bool) -> Arc<dyn CoreBackend> {
    match connect_or_fallback(standalone, ClientKind::Gui).await {
        Ok(backend) => backend,
        Err(err) => {
            tracing::warn!(%err, "failed to connect to daemon; falling back to local backend");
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
    init_startup_exe();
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
    // Keep `_rt` alive across `run_gui` so any `DaemonCoreBackend` reader/writer tasks spawned
    // during `connect_or_fallback` continue driving the IPC connection.
    let _rt = rt;
    broomie_gui::run_gui(backend);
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
