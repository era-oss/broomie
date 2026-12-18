use std::io::Write;
use std::path::PathBuf;
use std::process::ExitStatus;
use std::sync::Arc;

use broomie_core::platform::{
    ProcessSignaler, SandboxBackend, SandboxBackendPreference, SandboxExecutionPlan, SandboxOs,
    SandboxPolicy, SandboxPolicyRequest, SandboxSpawnOptions, SandboxStdio, SandboxedChild,
    SignalKind, StandardPaths, SysProcessBackend, build_sandbox_execution_plan,
    spawn_sandboxed_command,
};
use broomie_core::{SecretRedactor, capture_pre_session_flight_checkpoint, copy_redacted_stream};
use miette::{IntoDiagnostic, miette};
use serde::Serialize;

use crate::cli::SandboxRunArgs;
use crate::output::{cli_tr, cli_tr_fmt};

/// Machine-readable `--dry-run --json` report emitted by `broomie sandbox-run --dry-run`.
#[derive(Debug, Clone, Serialize)]
pub struct SandboxDryRunReport {
    pub dry_run: bool,
    pub backend: SandboxBackend,
    pub target_os: SandboxOs,
    pub flight_checkpoint_enabled: bool,
    pub plan: SandboxExecutionPlan,
}

/// Builds a [`SandboxPolicyRequest`] from host `StandardPaths`, current working directory, and CLI flags.
pub(crate) fn build_sandbox_request_from_host(
    allow_read: Vec<PathBuf>,
    allow_write: Vec<PathBuf>,
    deny_network: bool,
) -> miette::Result<(StandardPaths, SandboxPolicyRequest)> {
    let cwd = std::env::current_dir().map_err(|e| {
        miette!(
            "{}",
            cli_tr_fmt("cli.sandbox_run.cwd_failed", &[("error", &e.to_string())])
        )
    })?;
    let paths = StandardPaths::resolve().map_err(|e| {
        miette!(
            "{}",
            cli_tr_fmt("cli.sandbox_run.paths_failed", &[("error", &e.to_string())])
        )
    })?;
    let req = SandboxPolicyRequest {
        cwd,
        home_dir: paths.home.clone(),
        temp_dir: paths.temp_dir.clone(),
        allow_read,
        allow_write,
        capability_profiles: Vec::new(),
        include_git_worktree_root: true,
        deny_network,
    };
    Ok((paths, req))
}

/// Runs `broomie sandbox-run`, either emitting a dry-run sandbox plan (`--dry-run`) or
/// executing the wrapped command inside the host OS-native unprivileged sandbox with optional
/// pre-session CoW Agent Flight Recorder checkpointing (`--flight`).
pub fn run_sandbox_run(
    args: SandboxRunArgs,
    json: bool,
    out: &mut dyn Write,
) -> miette::Result<ExitStatus> {
    let Some(program) = args.command.first().filter(|p| !p.is_empty()).cloned() else {
        return Err(miette!("{}", cli_tr("cli.sandbox_run.missing_command")));
    };

    let (paths, req) =
        build_sandbox_request_from_host(args.allow_read, args.allow_write, args.deny_network)?;
    let target_os = SandboxOs::current();

    if args.dry_run {
        let plan = build_sandbox_execution_plan(
            &req,
            &args.command,
            target_os,
            SandboxBackendPreference::Auto,
        )
        .map_err(|e| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.sandbox_run.policy_failed",
                    &[("error", &e.to_string())]
                )
            )
        })?;
        let report = SandboxDryRunReport {
            dry_run: true,
            backend: plan.backend,
            target_os: plan.target_os,
            flight_checkpoint_enabled: args.flight,
            plan,
        };
        if json {
            let rendered = serde_json::to_string_pretty(&report).into_diagnostic()?;
            writeln!(out, "{rendered}").into_diagnostic()?;
        } else {
            render_dry_run_human(&report, out)?;
        }
        return Ok(ExitStatus::default());
    }

    let policy = SandboxPolicy::from_request(&req, target_os).map_err(|e| {
        miette!(
            "{}",
            cli_tr_fmt(
                "cli.sandbox_run.policy_failed",
                &[("error", &e.to_string())]
            )
        )
    })?;

    if args.flight {
        capture_pre_session_flight_checkpoint(&paths, &policy.cwd, "sandbox-run", &args.command)
            .map_err(|e| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.sandbox_run.flight_failed",
                        &[("error", &e.to_string())]
                    )
                )
            })?;
    }

    run_sandboxed_child_with_signals(
        move || {
            spawn_sandboxed_command(
                &policy,
                &args.command,
                SandboxSpawnOptions {
                    extra_env: Vec::new(),
                    stdin: SandboxStdio::Inherit,
                    stdout: SandboxStdio::Inherit,
                    stderr: SandboxStdio::Inherit,
                    backend_preference: SandboxBackendPreference::Auto,
                },
            )
            .map_err(|e| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.sandbox_run.spawn_failed",
                        &[("program", &program), ("error", &e.to_string())],
                    )
                )
            })
        },
        "cli.sandbox_run.wait_panicked",
    )
}

fn render_dry_run_human(report: &SandboxDryRunReport, out: &mut dyn Write) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.sandbox_run.dry_run_header",
            &[
                ("backend", report.backend.as_str()),
                ("os", report.target_os.as_str()),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.sandbox_run.dry_run_cwd",
            &[("cwd", &report.plan.policy.cwd.display().to_string())],
        )
    )
    .into_diagnostic()?;
    if let Some(ref wt) = report.plan.policy.worktree_root {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.sandbox_run.dry_run_worktree",
                &[("path", &wt.display().to_string())],
            )
        )
        .into_diagnostic()?;
    }
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.sandbox_run.dry_run_write_paths",
            &[("count", &report.plan.policy.write_paths.len().to_string())],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.sandbox_run.dry_run_read_paths",
            &[("count", &report.plan.policy.read_paths.len().to_string())],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.sandbox_run.dry_run_denied_paths",
            &[("count", &report.plan.policy.denied_paths.len().to_string())],
        )
    )
    .into_diagnostic()?;
    if report.flight_checkpoint_enabled {
        writeln!(out, "{}", cli_tr("cli.sandbox_run.dry_run_flight")).into_diagnostic()?;
    }
    let joined_cmd = report.plan.command.join(" ");
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.sandbox_run.dry_run_command",
            &[("command", &joined_cmd)]
        )
    )
    .into_diagnostic()?;
    Ok(())
}

/// Spawns a [`SandboxedChild`] and forwards host `SIGTERM`/`SIGINT` (or Ctrl-C on Windows)
/// using a lightweight single-threaded Tokio runtime.
pub(crate) fn run_sandboxed_child_with_signals(
    spawn_fn: impl FnOnce() -> miette::Result<SandboxedChild>,
    wait_panicked_key: &'static str,
) -> miette::Result<ExitStatus> {
    run_sandboxed_child_with_signals_and_redactor(spawn_fn, wait_panicked_key, None)
}

/// Spawns a [`SandboxedChild`], optionally pumps and redacts its stdout/stderr through
/// `redactor`, and forwards host `SIGTERM`/`SIGINT` (or Ctrl-C on Windows).
pub(crate) fn run_sandboxed_child_with_signals_and_redactor(
    spawn_fn: impl FnOnce() -> miette::Result<SandboxedChild>,
    wait_panicked_key: &'static str,
    redactor: Option<Arc<SecretRedactor>>,
) -> miette::Result<ExitStatus> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .into_diagnostic()?;

    rt.block_on(async move {
        #[cfg(unix)]
        let (mut sigterm, mut sigint) = {
            use tokio::signal::unix::{SignalKind as TokioSignalKind, signal};
            (
                signal(TokioSignalKind::terminate()).into_diagnostic()?,
                signal(TokioSignalKind::interrupt()).into_diagnostic()?,
            )
        };

        let signaler = SysProcessBackend::new();
        let mut child = spawn_fn()?;
        let child_pid = child.id();
        let (stdout_pump, stderr_pump) = if let Some(red) = redactor.as_ref() {
            let Some(stdout) = child.take_stdout_reader() else {
                drop(signaler.send_signal(child_pid, SignalKind::SigTerm));
                return Err(miette!(
                    "sandbox backend '{}' did not provide a piped stdout reader for --redact-output; refusing to leak unredacted output",
                    child.backend()
                ));
            };
            let Some(stderr) = child.take_stderr_reader() else {
                drop(signaler.send_signal(child_pid, SignalKind::SigTerm));
                return Err(miette!(
                    "sandbox backend '{}' did not provide a piped stderr reader for --redact-output; refusing to leak unredacted output",
                    child.backend()
                ));
            };
            let red_out = Arc::clone(red);
            let red_err = Arc::clone(red);
            (
                Some(tokio::task::spawn_blocking(move || {
                    copy_redacted_stream(&red_out, stdout, std::io::stdout())
                })),
                Some(tokio::task::spawn_blocking(move || {
                    copy_redacted_stream(&red_err, stderr, std::io::stderr())
                })),
            )
        } else {
            (None, None)
        };

        let mut wait_handle = tokio::task::spawn_blocking(move || child.wait());

        #[cfg(unix)]
        let status = loop {
            tokio::select! {
                join_res = &mut wait_handle => {
                    break join_res
                        .map_err(|e| {
                            miette!(
                                "{}",
                                cli_tr_fmt(
                                    wait_panicked_key,
                                    &[("error", &e.to_string())],
                                )
                            )
                        })?
                        .into_diagnostic()?;
                }
                _ = sigterm.recv() => {
                    drop(signaler.send_signal(child_pid, SignalKind::SigTerm));
                }
                _ = sigint.recv() => {
                    drop(signaler.send_signal(child_pid, SignalKind::SigInt));
                }
            }
        };
        #[cfg(not(unix))]
        let status = loop {
            tokio::select! {
                join_res = &mut wait_handle => {
                    break join_res
                        .map_err(|e| {
                            miette!(
                                "{}",
                                cli_tr_fmt(
                                    wait_panicked_key,
                                    &[("error", &e.to_string())],
                                )
                            )
                        })?
                        .into_diagnostic()?;
                }
                _ = tokio::signal::ctrl_c() => {
                    drop(signaler.send_signal(child_pid, SignalKind::SigInt));
                }
            }
        };

        if let Some(pump) = stdout_pump {
            drop(pump.await);
        }
        if let Some(pump) = stderr_pump {
            drop(pump.await);
        }
        Ok(status)
    })
}
