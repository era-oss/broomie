mod cli;
mod commands;
mod output;

use std::fs::OpenOptions;
use std::path::Path;
use std::sync::{Arc, Mutex};

use broomie_core::daemon::{ClientKind, connect_or_fallback, init_startup_exe};
use broomie_core::platform::{PlatformProfile, StandardPaths};
use broomie_core::{
    DEFAULT_LOG_ROTATE_BYTES, RealCoreBackend, SuppressBenignUpstreamLayer, TracingDiagnosticLayer,
    init_process_session, rotate_log_file_if_oversized,
};
use clap::{CommandFactory, Parser};
use miette::IntoDiagnostic;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::prelude::*;

use crate::cli::{Cli, Commands, DaemonSubcommand, RecoverSubcommand};
use crate::commands::{execute_cli, execute_detached_scan};

fn init_tracing(paths: Option<&StandardPaths>, stderr_only: bool) {
    let diag_layer = TracingDiagnosticLayer::global();

    if !stderr_only
        && let Some(p) = paths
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

    // Fallback to stderr only (never stdout, preserving --json, TUI, and MCP stdio).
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

fn try_open_log_file(log_path: &Path) -> Option<std::fs::File> {
    if let Some(parent) = log_path.parent()
        && !parent.as_os_str().is_empty()
        && std::fs::create_dir_all(parent).is_err()
    {
        return None;
    }
    drop(rotate_log_file_if_oversized(
        log_path,
        DEFAULT_LOG_ROTATE_BYTES,
    ));
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .ok()
}

fn main() -> miette::Result<()> {
    init_startup_exe();
    let cli = Cli::parse();

    if let Some(Commands::Completions(args)) = cli.command {
        let mut cmd = Cli::command();
        let mut stdout = std::io::stdout();
        clap_complete::generate(args.shell, &mut cmd, "broomie", &mut stdout);
        return Ok(());
    }

    if let Some(Commands::Manpage) = cli.command {
        let mut stdout = std::io::stdout();
        commands::manpage::write_manpage(&mut stdout)?;
        return Ok(());
    }

    if let Some(Commands::SecretRun(args)) = cli.command {
        let status = commands::secret_run::run_secret_run(args)?;
        if status.success() {
            return Ok(());
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            let code = status
                .code()
                .unwrap_or_else(|| status.signal().map_or(1, |sig| 128 + sig));
            std::process::exit(code);
        }
        #[cfg(not(unix))]
        {
            std::process::exit(status.code().unwrap_or(1));
        }
    }

    let is_tui = cli.command.is_none()
        || matches!(&cli.command, Some(Commands::Monitor(m)) if m.locks.is_empty());
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .into_diagnostic()?;
    let res = rt.block_on(async_main(cli));
    if is_tui {
        // After the TUI restores the terminal and exits, do not hang process exit on
        // cancelled background `spawn_blocking` scans or HTTP update checks.
        rt.shutdown_timeout(std::time::Duration::from_millis(200));
    }
    res
}

async fn async_main(cli: Cli) -> miette::Result<()> {
    let is_mcp = matches!(cli.command, Some(Commands::Mcp));
    let is_tui = cli.command.is_none()
        || matches!(&cli.command, Some(Commands::Monitor(m)) if m.locks.is_empty());
    let is_daemon_run = matches!(
        &cli.command,
        Some(Commands::Daemon(d)) if matches!(d.command, DaemonSubcommand::Run { .. })
    );
    let frontend = if is_mcp {
        "mcp"
    } else if is_tui {
        "tui"
    } else if is_daemon_run {
        "daemon"
    } else {
        "cli"
    };
    let sid = init_process_session(frontend);

    let paths = if is_mcp {
        None
    } else {
        StandardPaths::resolve().ok()
    };
    init_tracing(paths.as_ref(), is_mcp);
    if !is_mcp && !is_daemon_run {
        if is_tui {
            tracing::info!(
                session_id = sid,
                version = env!("CARGO_PKG_VERSION"),
                build_id = broomie_core::daemon::build_id(),
                schema = broomie_core::storage::LATEST_SCHEMA_VERSION,
                target = std::env::consts::OS,
                arch = std::env::consts::ARCH,
                "broomie-tui session started"
            );
        } else {
            tracing::info!(
                session_id = sid,
                version = env!("CARGO_PKG_VERSION"),
                build_id = broomie_core::daemon::build_id(),
                schema = broomie_core::storage::LATEST_SCHEMA_VERSION,
                target = std::env::consts::OS,
                arch = std::env::consts::ARCH,
                "broomie-cli session started"
            );
        }
    }
    if !is_mcp && let Some(ref cleanup_paths) = paths {
        let p = cleanup_paths.clone();
        let exe = std::env::current_exe().ok();
        drop(tokio::task::spawn_blocking(move || {
            let _ = broomie_core::cleanup_stale_update_artifacts(&p, exe.as_deref());
        }));
    }

    let mut stdout = std::io::stdout();

    let notify_eligible = commands::command_supports_update_notice(&cli.command);

    if is_mcp {
        let backend: Arc<dyn broomie_core::CoreBackend> =
            Arc::new(RealCoreBackend::new_read_only().into_diagnostic()?);
        return execute_cli(cli, backend, &mut stdout).await;
    }

    if let Some(Commands::Daemon(daemon_args)) = cli.command {
        commands::daemon::run_daemon_command(daemon_args, &mut stdout).await?;
        if notify_eligible && let Some(ref p) = paths {
            commands::status::maybe_emit_cli_update_notice(true, p, &PlatformProfile::detect())
                .await;
        }
        return Ok(());
    }

    let is_detached_scan = matches!(&cli.command, Some(Commands::Analyze(a)) if a.detach)
        || matches!(&cli.command, Some(Commands::Dupes(a)) if a.detach)
        || matches!(&cli.command, Some(Commands::Scan(a)) if a.detach)
        || matches!(
            &cli.command,
            Some(Commands::Recover(r))
                if matches!(&r.command, RecoverSubcommand::Scan(s) if s.detach)
                    || matches!(&r.command, RecoverSubcommand::Image(i) if i.detach)
                    || matches!(&r.command, RecoverSubcommand::Ddrescue(i) if i.detach)
        );
    if is_detached_scan {
        execute_detached_scan(cli, &mut stdout).await?;
        if notify_eligible && let Some(ref p) = paths {
            commands::status::maybe_emit_cli_update_notice(true, p, &PlatformProfile::detect())
                .await;
        }
        return Ok(());
    }

    let client_kind = if cli.command.is_none()
        || matches!(&cli.command, Some(Commands::Monitor(m)) if m.locks.is_empty())
    {
        ClientKind::Tui
    } else {
        ClientKind::Cli
    };
    let force_standalone = cli.standalone
        || matches!(&cli.command, Some(Commands::Helper(_)))
        || matches!(
            &cli.command,
            Some(Commands::Recover(r)) if matches!(&r.command, RecoverSubcommand::Unlock(_))
        );
    let backend = connect_or_fallback(force_standalone, client_kind)
        .await
        .into_diagnostic()?;
    execute_cli(cli, backend.clone(), &mut stdout).await?;
    if notify_eligible {
        let backend_paths = backend.paths();
        let backend_profile = backend.profile();
        commands::status::maybe_emit_cli_update_notice(true, &backend_paths, &backend_profile)
            .await;
    }
    Ok(())
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
