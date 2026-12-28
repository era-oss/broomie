mod cli;
mod commands;
mod help_groups;
mod output;

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};

use broomie_core::daemon::{ClientKind, connect_or_fallback, init_startup_exe};
use broomie_core::platform::{PlatformProfile, StandardPaths};
use broomie_core::{
    DEFAULT_LOG_ROTATE_BYTES, RealCoreBackend, SuppressBenignUpstreamLayer, TracingDiagnosticLayer,
    init_process_session, install_diagnostic_panic_hook, rotate_log_file_if_oversized,
};
use clap::{ColorChoice, CommandFactory, FromArgMatches};
use miette::IntoDiagnostic;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::prelude::*;

use crate::cli::{Cli, Commands, DaemonSubcommand, RecoverSubcommand};
use crate::commands::{command_supports_update_notice, execute_cli, execute_detached_scan};
use crate::output::{
    CLI_LANG, CliExitCode, CliExitError, CliRuntimeOptions, classify_error_report,
    cli_lang_needs_config, effective_no_color, resolve_cli_language, write_json_error_envelope,
};

fn init_tracing(paths: Option<&StandardPaths>, stderr_only: bool, opts: CliRuntimeOptions) {
    let diag_layer = TracingDiagnosticLayer::global();

    if !stderr_only
        && let Some(p) = paths
        && let Some(file) = try_open_log_file(&p.broomie_log_file())
    {
        let level_default = match (opts.quiet, opts.verbose) {
            (true, _) => "error",
            (false, 0) => "info",
            (false, 1) => "info",
            (false, 2) => "debug",
            (false, _) => "trace",
        };
        let filter =
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level_default));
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
    let level_default = match (opts.quiet, opts.verbose) {
        (true, _) => "error",
        (false, 0) => "warn",
        (false, 1) => "info",
        (false, 2) => "debug",
        (false, _) => "trace",
    };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level_default));
    let fmt_layer = SuppressBenignUpstreamLayer::new(
        tracing_subscriber::fmt::layer()
            .with_writer(std::io::stderr)
            .with_ansi(!opts.no_color)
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

fn raw_args_flags() -> (bool, bool, Option<broomie_i18n::Language>) {
    let mut json = false;
    let mut no_color = false;
    let mut lang = None;
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--" {
            break;
        }
        if arg == "--json" {
            json = true;
        } else if arg == "--no-color" {
            no_color = true;
        } else if arg == "--lang" {
            if let Some(next_val) = args.next()
                && let Some(s) = next_val.to_str()
            {
                lang = broomie_i18n::Language::from_code(s);
            }
        } else if let Some(s) = arg.to_str()
            && let Some(raw_lang) = s.strip_prefix("--lang=")
        {
            lang = broomie_i18n::Language::from_code(raw_lang);
        }
    }
    (json, effective_no_color(no_color), lang)
}

fn exit_with_report(report: miette::Report, json: bool, lang: broomie_i18n::Language) -> ! {
    let (code, err_code, message) = classify_error_report(&report);
    let mut stderr = std::io::stderr();
    if json {
        drop(write_json_error_envelope(
            &mut stderr,
            code,
            err_code,
            &message,
        ));
    } else {
        let prefix = broomie_i18n::tr(lang, "cli.common.error_prefix");
        drop(writeln!(stderr, "{prefix}: {report:?}"));
    }
    drop(stderr.flush());
    std::process::exit(code.as_i32());
}

pub(crate) fn parse_staged_update_args<I>(args: I) -> Result<Option<std::path::PathBuf>, String>
where
    I: IntoIterator<Item = std::ffi::OsString>,
{
    let mut apply = false;
    let mut manifest: Option<std::path::PathBuf> = None;
    let mut iter = args.into_iter().skip(1);
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        if arg == "--apply-staged-update" {
            apply = true;
        } else if arg == "--manifest" {
            let val = iter
                .next()
                .ok_or_else(|| "--apply-staged-update requires --manifest <PATH>".to_string())?;
            if val.is_empty() {
                return Err("--manifest path must not be empty".to_string());
            }
            manifest = Some(std::path::PathBuf::from(val));
        } else if let Some(s) = arg.to_str()
            && let Some(raw) = s.strip_prefix("--manifest=")
        {
            if raw.is_empty() {
                return Err("--manifest path must not be empty".to_string());
            }
            manifest = Some(std::path::PathBuf::from(raw));
        }
    }
    if apply {
        let path = manifest
            .ok_or_else(|| "--apply-staged-update requires --manifest <PATH>".to_string())?;
        Ok(Some(path))
    } else {
        Ok(None)
    }
}

fn main() {
    match parse_staged_update_args(std::env::args_os()) {
        Ok(Some(manifest_path)) => {
            match broomie_core::update_handoff::run_staged_update_trampoline(&manifest_path) {
                Ok(outcome) => {
                    if outcome.state == broomie_core::update_handoff::HandoffState::RolledBack {
                        drop(writeln!(std::io::stderr(), "{}", outcome.detail));
                        std::process::exit(1);
                    }
                    return;
                }
                Err(err) => {
                    drop(writeln!(std::io::stderr(), "staged update failed: {err}"));
                    std::process::exit(1);
                }
            }
        }
        Ok(None) => {}
        Err(msg) => {
            drop(writeln!(std::io::stderr(), "Error: {msg}"));
            std::process::exit(CliExitCode::Usage.as_i32());
        }
    }

    init_startup_exe();
    let (pre_json, pre_no_color, pre_lang) = raw_args_flags();
    let fallback_lang = resolve_cli_language(pre_lang, None);

    let mut cmd = help_groups::grouped_command();
    if pre_no_color {
        cmd = cmd.color(ColorChoice::Never);
    }
    let cli = match cmd.try_get_matches() {
        Ok(matches) => match Cli::from_arg_matches(&matches) {
            Ok(cli) => cli,
            Err(err) => {
                if pre_json {
                    let mut stderr = std::io::stderr();
                    drop(write_json_error_envelope(
                        &mut stderr,
                        CliExitCode::Usage,
                        "usage_error",
                        &err.to_string(),
                    ));
                    std::process::exit(CliExitCode::Usage.as_i32());
                }
                err.exit();
            }
        },
        Err(err) => {
            if matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                err.exit();
            }
            if pre_json {
                let mut stderr = std::io::stderr();
                drop(write_json_error_envelope(
                    &mut stderr,
                    CliExitCode::Usage,
                    "usage_error",
                    &err.to_string(),
                ));
                std::process::exit(CliExitCode::Usage.as_i32());
            }
            err.exit();
        }
    };

    let json = cli.json;
    let cli_lang_override: Option<broomie_i18n::Language> = cli.lang.map(Into::into);
    let resolved_lang = resolve_cli_language(cli_lang_override, None);
    let resolve_fast_path_lang = || {
        let config_lang = if cli_lang_needs_config(cli_lang_override) {
            StandardPaths::resolve().ok().and_then(|p| {
                broomie_core::BroomieConfig::load_or_default_read_only(&p)
                    .ok()
                    .map(|c| c.lang)
            })
        } else {
            None
        };
        resolve_cli_language(cli_lang_override, config_lang)
    };
    let runtime_opts = CliRuntimeOptions {
        json: cli.json,
        quiet: cli.quiet,
        verbose: cli.verbose,
        no_color: effective_no_color(cli.no_color),
        lang: resolved_lang,
    };

    if let Some(Commands::Completions(args)) = cli.command {
        let mut cmd = Cli::command();
        let mut stdout = std::io::stdout();
        clap_complete::generate(args.shell, &mut cmd, "broomie", &mut stdout);
        return;
    }

    if let Some(Commands::Manpage) = cli.command {
        let mut stdout = std::io::stdout();
        if let Err(err) = commands::manpage::write_manpage(&mut stdout) {
            exit_with_report(err, json, resolved_lang);
        }
        return;
    }

    if let Some(Commands::SandboxRun(args)) = cli.command {
        let fast_lang = resolve_fast_path_lang();
        let mut stdout = std::io::stdout();
        let status = match CLI_LANG.sync_scope(fast_lang, || {
            commands::sandbox_run::run_sandbox_run(args, json, &mut stdout)
        }) {
            Ok(status) => status,
            Err(err) => exit_with_report(err, json, fast_lang),
        };
        if status.success() {
            return;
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

    if let Some(Commands::McpGuard(args)) = cli.command {
        let fast_lang = resolve_fast_path_lang();
        let code =
            match CLI_LANG.sync_scope(fast_lang, || commands::mcp_guard::run_mcp_guard_cli(args)) {
                Ok(code) => code,
                Err(err) => exit_with_report(err, json, fast_lang),
            };
        if code == 0 {
            return;
        }
        std::process::exit(code);
    }

    if let Some(Commands::SecretRun(args)) = cli.command {
        let fast_lang = resolve_fast_path_lang();
        let status =
            match CLI_LANG.sync_scope(fast_lang, || commands::secret_run::run_secret_run(args)) {
                Ok(status) => status,
                Err(err) => exit_with_report(err, json, fast_lang),
            };
        if status.success() {
            return;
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

    let needs_full_runtime = cli.command.is_none()
        || matches!(&cli.command, Some(Commands::Monitor(m)) if m.locks.is_empty())
        || matches!(
            &cli.command,
            Some(Commands::Daemon(d)) if matches!(d.command, DaemonSubcommand::Run { .. })
        )
        || matches!(
            &cli.command,
            Some(Commands::Mcp(m))
                if m.command.is_none()
                    && matches!(m.transport, cli::McpTransportArg::StreamableHttp)
        );
    let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
    if !needs_full_runtime {
        // Keep single-shot CLI and stdio MCP lightweight instead of spawning one worker per core.
        rt_builder.worker_threads(2);
    }
    let rt = match rt_builder.enable_all().build().into_diagnostic() {
        Ok(rt) => rt,
        Err(err) => exit_with_report(err, json, fallback_lang),
    };
    let res = rt.block_on(async_main(cli, runtime_opts));
    // Flush output streams and bound runtime shutdown so timed-out background `spawn_blocking`
    // tasks (such as HTTP update checks on offline/slow networks or cancelled TUI scans) never
    // hang CLI process exit.
    drop(std::io::Write::flush(&mut std::io::stdout()));
    drop(std::io::Write::flush(&mut std::io::stderr()));
    rt.shutdown_timeout(std::time::Duration::from_millis(200));
    if let Err((err, active_lang)) = res {
        exit_with_report(err, json, active_lang);
    }
}

async fn async_main(
    cli: Cli,
    opts: CliRuntimeOptions,
) -> Result<(), (miette::Report, broomie_i18n::Language)> {
    let is_mcp = matches!(&cli.command, Some(Commands::Mcp(m)) if m.command.is_none());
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
    init_tracing(paths.as_ref(), is_mcp, opts);
    install_diagnostic_panic_hook();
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
    let run_post_update_cleanup = !is_mcp
        && (is_tui
            || is_daemon_run
            || matches!(
                &cli.command,
                Some(Commands::Status(_)) | Some(Commands::Update(_)) | Some(Commands::Upgrade(_))
            ));
    if run_post_update_cleanup && let Some(ref cleanup_paths) = paths {
        let p = cleanup_paths.clone();
        let state_dir = cleanup_paths.state_dir.clone();
        let exe = std::env::current_exe().ok();
        drop(tokio::task::spawn_blocking(move || {
            drop(broomie_core::confirm_post_update_boot(&state_dir));
            let _ = broomie_core::cleanup_stale_update_artifacts(&p, exe.as_deref());
        }));
    }

    let mut stdout = std::io::stdout();

    let notify_eligible = command_supports_update_notice(&cli);

    if is_mcp {
        let backend: Arc<dyn broomie_core::CoreBackend> = Arc::new(
            RealCoreBackend::new_read_only()
                .into_diagnostic()
                .map_err(|e| (e, opts.lang))?,
        );
        return execute_cli(cli, backend, &mut stdout)
            .await
            .map_err(|e| (e, opts.lang));
    }

    let cli_lang_override = cli.lang.map(Into::into);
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

    let resolve_lang_with_optional_config = || {
        let config_lang = if cli_lang_needs_config(cli_lang_override) {
            paths.as_ref().and_then(|p| {
                broomie_core::BroomieConfig::load_or_default_read_only(p)
                    .ok()
                    .map(|c| c.lang)
            })
        } else {
            None
        };
        resolve_cli_language(cli_lang_override, config_lang)
    };

    if let Some(Commands::Daemon(daemon_args)) = cli.command {
        let active_lang = resolve_lang_with_optional_config();
        CLI_LANG
            .scope(active_lang, async {
                commands::daemon::run_daemon_command(daemon_args, opts.json, &mut stdout).await?;
                if notify_eligible && let Some(ref p) = paths {
                    commands::status::maybe_emit_cli_update_notice(
                        true,
                        p,
                        &PlatformProfile::detect(),
                    )
                    .await;
                }
                Ok::<(), miette::Report>(())
            })
            .await
            .map_err(|e| (e, active_lang))?;
        return Ok(());
    }

    if is_detached_scan {
        let active_lang = resolve_lang_with_optional_config();
        CLI_LANG
            .scope(active_lang, async {
                execute_detached_scan(cli, &mut stdout).await?;
                if notify_eligible && let Some(ref p) = paths {
                    commands::status::maybe_emit_cli_update_notice(
                        true,
                        p,
                        &PlatformProfile::detect(),
                    )
                    .await;
                }
                Ok::<(), miette::Report>(())
            })
            .await
            .map_err(|e| (e, active_lang))?;
        return Ok(());
    }

    if cli.json {
        if cli.command.is_none() {
            let active_lang = resolve_lang_with_optional_config();
            return Err((
                CliExitError::usage(
                    "json_requires_subcommand",
                    broomie_i18n::tr(active_lang, "cli.mod.json_requires_subcommand"),
                )
                .into(),
                active_lang,
            ));
        }
        if matches!(&cli.command, Some(Commands::Monitor(m)) if m.locks.is_empty()) {
            let active_lang = resolve_lang_with_optional_config();
            return Err((
                CliExitError::usage(
                    "monitor_json_requires_locks",
                    broomie_i18n::tr(active_lang, "cli.mod.monitor_json_requires_locks"),
                )
                .into(),
                active_lang,
            ));
        }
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
            Some(Commands::Recover(r)) if r.command.uses_unlock_credential()
        );
    let backend = connect_or_fallback(force_standalone, client_kind)
        .await
        .into_diagnostic()
        .map_err(|e| (e, resolve_lang_with_optional_config()))?;
    let active_lang = resolve_cli_language(cli_lang_override, Some(backend.config().lang));
    execute_cli(cli, backend.clone(), &mut stdout)
        .await
        .map_err(|e| (e, active_lang))?;
    if notify_eligible {
        let backend_paths = backend.paths();
        let backend_profile = backend.profile();
        CLI_LANG
            .scope(
                active_lang,
                commands::status::maybe_emit_cli_update_notice(
                    true,
                    &backend_paths,
                    &backend_profile,
                ),
            )
            .await;
    }
    Ok(())
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
