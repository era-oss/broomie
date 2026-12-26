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
use crate::output::{cli_tr, cli_tr_fmt, write_json};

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
            write_json(out, &report)?;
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

    let result = rt.block_on(async move {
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
            let backend_name = child.backend();
            let Some(stdout) = child.take_stdout_reader() else {
                terminate_sandbox_child_on_missing_pipe(&signaler, child_pid, child, "stdout")
                    .await;
                return Err(miette!(
                    "sandbox backend '{backend_name}' did not provide a piped stdout reader for --redact-output; refusing to leak unredacted output"
                ));
            };
            let Some(stderr) = child.take_stderr_reader() else {
                terminate_sandbox_child_on_missing_pipe(&signaler, child_pid, child, "stderr")
                    .await;
                return Err(miette!(
                    "sandbox backend '{backend_name}' did not provide a piped stderr reader for --redact-output; refusing to leak unredacted output"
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

        let out_res = match stdout_pump {
            Some(pump) => await_redaction_pump("stdout", pump).await,
            None => Ok(()),
        };
        let err_res = match stderr_pump {
            Some(pump) => await_redaction_pump("stderr", pump).await,
            None => Ok(()),
        };
        out_res?;
        err_res?;
        Ok(status)
    });
    // Avoid blocking `Runtime::drop` indefinitely if a timed-out child `wait()` is still wedged.
    rt.shutdown_timeout(std::time::Duration::from_millis(500));
    result
}

async fn terminate_sandbox_child_on_missing_pipe(
    signaler: &SysProcessBackend,
    child_pid: u32,
    mut child: SandboxedChild,
    stream_name: &str,
) {
    drop(signaler.send_signal(child_pid, SignalKind::SigTerm));
    let mut wait_handle = tokio::task::spawn_blocking(move || child.wait());
    if let Err(err) =
        tokio::time::timeout(std::time::Duration::from_secs(2), &mut wait_handle).await
    {
        tracing::debug!(
            pid = child_pid,
            stream = stream_name,
            %err,
            "timed out waiting for sandbox child after missing pipe; sending SIGKILL"
        );
        drop(signaler.send_signal(child_pid, SignalKind::SigKill));
        if let Err(kill_err) =
            tokio::time::timeout(std::time::Duration::from_secs(1), wait_handle).await
        {
            tracing::warn!(
                pid = child_pid,
                stream = stream_name,
                %kill_err,
                "sandbox child did not exit within 1s after SIGKILL"
            );
        }
    }
}

/// Awaits a `--redact-output` stream pump task, ignoring benign `BrokenPipe` write errors while
/// logging and propagating task panics and unexpected I/O failures.
pub(crate) async fn await_redaction_pump(
    stream_name: &str,
    pump: tokio::task::JoinHandle<std::io::Result<()>>,
) -> miette::Result<()> {
    match pump.await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) if err.kind() == std::io::ErrorKind::BrokenPipe => {
            tracing::debug!(
                stream = stream_name,
                "redacted output pump closed with BrokenPipe"
            );
            Ok(())
        }
        Ok(Err(err)) => {
            tracing::warn!(stream = stream_name, %err, "redacted output pump failed");
            Err(miette!("failed to pump redacted {stream_name}: {err}"))
        }
        Err(join_err) => {
            tracing::warn!(stream = stream_name, %join_err, "redacted output pump panicked");
            Err(miette!("redacted {stream_name} pump panicked: {join_err}"))
        }
    }
}
