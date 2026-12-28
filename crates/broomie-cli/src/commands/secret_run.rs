use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::time::Duration;

use broomie_core::capture_pre_session_flight_checkpoint;
use broomie_core::platform::{
    KeychainBackend, OsKeychainBackend, ProcessSignaler, SandboxBackendPreference, SandboxOs,
    SandboxPolicy, SandboxSpawnOptions, SandboxStdio, SignalKind, StandardPaths, SysProcessBackend,
    spawn_sandboxed_command, validate_keychain_identifier,
};
use broomie_core::{SecretRedactor, copy_redacted_stream};
use miette::{IntoDiagnostic, miette};
use zeroize::Zeroizing;

use crate::cli::SecretRunArgs;
use crate::commands::sandbox_run::{
    await_redaction_pump, build_sandbox_request_from_host,
    run_sandboxed_child_with_signals_and_redactor,
};
use crate::output::{cli_tr, cli_tr_fmt};

const REDACTION_PUMP_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(500);

async fn await_redaction_pump_bounded(
    stream_name: &str,
    pump: tokio::task::JoinHandle<std::io::Result<()>>,
) -> miette::Result<()> {
    match tokio::time::timeout(
        REDACTION_PUMP_DRAIN_TIMEOUT,
        await_redaction_pump(stream_name, pump),
    )
    .await
    {
        Ok(res) => res,
        Err(_elapsed) => {
            tracing::warn!(
                stream = stream_name,
                timeout_ms = REDACTION_PUMP_DRAIN_TIMEOUT.as_millis() as u64,
                "redacted output pump did not finish draining after child exit; proceeding"
            );
            Ok(())
        }
    }
}

/// Validates an environment variable name against `^[A-Za-z_][A-Za-z0-9_]*$`.
pub fn validate_env_var_name(name: &str) -> miette::Result<()> {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return Err(miette!("{}", cli_tr("cli.secret_run.empty_env_name")));
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return Err(miette!(
            "{}",
            cli_tr_fmt("cli.secret_run.invalid_env_name", &[("name", name)])
        ));
    }
    if !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(miette!(
            "{}",
            cli_tr_fmt("cli.secret_run.invalid_env_name", &[("name", name)])
        ));
    }
    Ok(())
}

/// Resolves and validates `--service`, `--key`, `--env`, and target command, fetches the secret
/// into a `Zeroizing<String>` buffer, optionally captures a pre-session CoW Agent Flight Recorder
/// checkpoint (`--flight`), injects the secret exclusively via child environment, and runs the
/// child process (optionally inside Broomie's OS-native sandbox with `--sandbox`) with inherited
/// raw stdin/stdout/stderr and signal forwarding.
pub fn run_secret_run(args: SecretRunArgs) -> miette::Result<ExitStatus> {
    let keychain = OsKeychainBackend::new();
    run_secret_run_with_backend(args, &keychain)
}

/// Backend-injectable entry point for [`run_secret_run`].
///
/// Registers host signal listeners before spawning the wrapped child process so `SIGTERM`/`SIGINT`
/// are forwarded immediately to the child without orphaning processes holding injected secrets.
pub fn run_secret_run_with_backend(
    args: SecretRunArgs,
    keychain: &dyn KeychainBackend,
) -> miette::Result<ExitStatus> {
    let (env_var, secret, program) = resolve_validated_secret(&args, keychain)?;

    if args.sandbox {
        let (paths, req) = build_sandbox_request_from_host(
            args.allow_read.clone(),
            args.allow_write.clone(),
            false,
        )?;
        let policy = SandboxPolicy::from_request(&req, SandboxOs::current()).map_err(|e| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.sandbox_run.policy_failed",
                    &[("error", &e.to_string())]
                )
            )
        })?;
        if args.flight {
            capture_pre_session_flight_checkpoint(&paths, &policy.cwd, "secret-run", &args.command)
                .map_err(|e| {
                    miette!(
                        "{}",
                        cli_tr_fmt("cli.secret_run.flight_failed", &[("error", &e.to_string())])
                    )
                })?;
        }
        let redactor = args
            .redact_output
            .then(|| Arc::new(SecretRedactor::from_secrets([&secret])));
        let (out_cfg, err_cfg) = if args.redact_output {
            (SandboxStdio::Piped, SandboxStdio::Piped)
        } else {
            (SandboxStdio::Inherit, SandboxStdio::Inherit)
        };
        return run_sandboxed_child_with_signals_and_redactor(
            move || {
                spawn_sandboxed_command(
                    &policy,
                    &args.command,
                    SandboxSpawnOptions {
                        extra_env: vec![(env_var, secret)],
                        stdin: SandboxStdio::Inherit,
                        stdout: out_cfg,
                        stderr: err_cfg,
                        backend_preference: SandboxBackendPreference::Auto,
                    },
                )
                .map_err(|e| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.secret_run.spawn_failed",
                            &[("program", &program), ("error", &e.to_string())],
                        )
                    )
                })
            },
            "cli.secret_run.wait_panicked",
            redactor,
        );
    }

    if args.flight {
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
        capture_pre_session_flight_checkpoint(&paths, &cwd, "secret-run", &args.command).map_err(
            |e| {
                miette!(
                    "{}",
                    cli_tr_fmt("cli.secret_run.flight_failed", &[("error", &e.to_string())])
                )
            },
        )?;
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .into_diagnostic()?;

    let res = rt.block_on(async move {
        // Register SIGTERM/SIGINT handlers BEFORE spawning the child so an early signal
        // arriving right after child startup cannot terminate `secret-run` and orphan the child.
        #[cfg(unix)]
        let signals = {
            use tokio::signal::unix::{SignalKind as TokioSignalKind, signal};
            (
                signal(TokioSignalKind::terminate()).into_diagnostic()?,
                signal(TokioSignalKind::interrupt()).into_diagnostic()?,
            )
        };

        let redact_output = args.redact_output;
        let (out_cfg, err_cfg) = if redact_output {
            (Stdio::piped(), Stdio::piped())
        } else {
            (Stdio::inherit(), Stdio::inherit())
        };
        let (mut child, redactor) = spawn_secret_run_with_resolved_secret_and_redactor(
            &args,
            env_var,
            secret,
            &program,
            Stdio::inherit(),
            out_cfg,
            err_cfg,
        )?;
        let stdout_pump = redactor.as_ref().and_then(|red| {
            child.stdout.take().map(|stdout| {
                let red = Arc::clone(red);
                tokio::task::spawn_blocking(move || {
                    copy_redacted_stream(&red, stdout, std::io::stdout())
                })
            })
        });
        let stderr_pump = redactor.as_ref().and_then(|red| {
            child.stderr.take().map(|stderr| {
                let red = Arc::clone(red);
                tokio::task::spawn_blocking(move || {
                    copy_redacted_stream(&red, stderr, std::io::stderr())
                })
            })
        });
        #[cfg(unix)]
        let status = wait_child_with_signals(child, signals).await?;
        #[cfg(not(unix))]
        let status = wait_child_with_signals(child).await?;
        let out_res = match stdout_pump {
            Some(pump) => await_redaction_pump_bounded("stdout", pump).await,
            None => Ok(()),
        };
        let err_res = match stderr_pump {
            Some(pump) => await_redaction_pump_bounded("stderr", pump).await,
            None => Ok(()),
        };
        out_res?;
        err_res?;
        Ok(status)
    });
    rt.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
    res
}

#[cfg(unix)]
async fn wait_child_with_signals(
    mut child: std::process::Child,
    (mut sigterm, mut sigint): (tokio::signal::unix::Signal, tokio::signal::unix::Signal),
) -> miette::Result<ExitStatus> {
    let child_pid = child.id();
    let mut wait_handle = tokio::task::spawn_blocking(move || child.wait());
    let signaler = SysProcessBackend::new();

    loop {
        tokio::select! {
            join_res = &mut wait_handle => {
                return join_res
                    .map_err(|e| {
                        miette!(
                            "{}",
                            cli_tr_fmt(
                                "cli.secret_run.wait_panicked",
                                &[("error", &e.to_string())],
                            )
                        )
                    })?
                    .into_diagnostic();
            }
            _ = sigterm.recv() => {
                drop(signaler.send_signal(child_pid, SignalKind::SigTerm));
            }
            _ = sigint.recv() => {
                drop(signaler.send_signal(child_pid, SignalKind::SigInt));
            }
        }
    }
}

#[cfg(not(unix))]
async fn wait_child_with_signals(mut child: std::process::Child) -> miette::Result<ExitStatus> {
    let child_pid = child.id();
    let mut wait_handle = tokio::task::spawn_blocking(move || child.wait());
    let signaler = SysProcessBackend::new();

    loop {
        tokio::select! {
            join_res = &mut wait_handle => {
                return join_res
                    .map_err(|e| {
                        miette!(
                            "{}",
                            cli_tr_fmt(
                                "cli.secret_run.wait_panicked",
                                &[("error", &e.to_string())],
                            )
                        )
                    })?
                    .into_diagnostic();
            }
            _ = tokio::signal::ctrl_c() => {
                drop(signaler.send_signal(child_pid, SignalKind::SigInt));
            }
        }
    }
}

fn validate_secret_run_inputs(args: &SecretRunArgs) -> miette::Result<(String, String)> {
    validate_keychain_identifier(&args.service).map_err(|e| {
        miette!(
            "{}",
            cli_tr_fmt(
                "cli.secret_run.invalid_service",
                &[("error", &e.to_string())]
            )
        )
    })?;
    validate_keychain_identifier(&args.key).map_err(|e| {
        miette!(
            "{}",
            cli_tr_fmt("cli.secret_run.invalid_key", &[("error", &e.to_string())])
        )
    })?;

    let env_var = args.env_var.as_deref().unwrap_or(&args.key);
    validate_env_var_name(env_var)?;

    let Some(program) = args.command.first().filter(|p| !p.is_empty()) else {
        return Err(miette!("{}", cli_tr("cli.secret_run.missing_command")));
    };
    Ok((env_var.to_string(), program.clone()))
}

fn resolve_validated_secret(
    args: &SecretRunArgs,
    keychain: &dyn KeychainBackend,
) -> miette::Result<(String, Zeroizing<String>, String)> {
    let (env_var, program) = validate_secret_run_inputs(args)?;
    let secret: Zeroizing<String> = keychain
        .get_secret(&args.service, &args.key)
        .map_err(|e| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.secret_run.lookup_failed",
                    &[
                        ("service", &args.service),
                        ("key", &args.key),
                        ("error", &e.to_string()),
                    ],
                )
            )
        })?
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.secret_run.not_found",
                    &[("service", &args.service), ("key", &args.key)],
                )
            )
        })?;

    if secret.contains('\0') {
        return Err(miette!(
            "{}",
            cli_tr_fmt(
                "cli.secret_run.invalid_nul_byte",
                &[("service", &args.service), ("key", &args.key)],
            )
        ));
    }

    Ok((env_var, secret, program))
}

fn prepare_secret_run_command_with_secret(
    args: &SecretRunArgs,
    env_var: String,
    secret: Zeroizing<String>,
    program: &str,
    stdin_cfg: Stdio,
    stdout_cfg: Stdio,
    stderr_cfg: Stdio,
) -> (Command, Option<Arc<SecretRedactor>>) {
    let cmd_args = &args.command[1..];

    let redactor = if args.redact_output {
        Some(Arc::new(SecretRedactor::from_secrets([&secret])))
    } else {
        None
    };

    let mut cmd = Command::new(program);
    cmd.args(cmd_args)
        .env(&env_var, secret.as_str())
        .stdin(stdin_cfg)
        .stdout(stdout_cfg)
        .stderr(stderr_cfg);
    drop(secret);

    (cmd, redactor)
}

/// Spawns the wrapped child process with explicit `Stdio` handles (used by both live `secret-run`
/// and raw binary/JSON-RPC stdio pass-through tests).
#[allow(dead_code)]
pub(crate) fn spawn_secret_run_with_stdio(
    args: SecretRunArgs,
    keychain: &dyn KeychainBackend,
    stdin_cfg: Stdio,
    stdout_cfg: Stdio,
    stderr_cfg: Stdio,
) -> miette::Result<std::process::Child> {
    let (env_var, secret, program) = resolve_validated_secret(&args, keychain)?;
    spawn_secret_run_with_resolved_secret_and_redactor(
        &args, env_var, secret, &program, stdin_cfg, stdout_cfg, stderr_cfg,
    )
    .map(|(child, _)| child)
}

fn spawn_secret_run_with_resolved_secret_and_redactor(
    args: &SecretRunArgs,
    env_var: String,
    secret: Zeroizing<String>,
    program: &str,
    stdin_cfg: Stdio,
    stdout_cfg: Stdio,
    stderr_cfg: Stdio,
) -> miette::Result<(std::process::Child, Option<Arc<SecretRedactor>>)> {
    let (mut cmd, redactor) = prepare_secret_run_command_with_secret(
        args, env_var, secret, program, stdin_cfg, stdout_cfg, stderr_cfg,
    );
    let child_res = cmd.spawn();
    drop(cmd);

    let child = child_res.map_err(|e| {
        miette!(
            "{}",
            cli_tr_fmt(
                "cli.secret_run.spawn_failed",
                &[("program", program), ("error", &e.to_string())],
            )
        )
    })?;
    Ok((child, redactor))
}
