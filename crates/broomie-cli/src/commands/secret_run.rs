use std::process::{Command, ExitStatus, Stdio};

use broomie_core::platform::{
    KeychainBackend, OsKeychainBackend, ProcessSignaler, SignalKind, SysProcessBackend,
    validate_keychain_identifier,
};
use miette::{IntoDiagnostic, miette};
use zeroize::Zeroizing;

use crate::cli::SecretRunArgs;

/// Validates an environment variable name against `^[A-Za-z_][A-Za-z0-9_]*$`.
pub fn validate_env_var_name(name: &str) -> miette::Result<()> {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return Err(miette!("environment variable name cannot be empty"));
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return Err(miette!(
            "invalid environment variable name '{name}': must match [A-Za-z_][A-Za-z0-9_]*"
        ));
    }
    if !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(miette!(
            "invalid environment variable name '{name}': must match [A-Za-z_][A-Za-z0-9_]*"
        ));
    }
    Ok(())
}

/// Resolves and validates `--service`, `--key`, `--env`, and target command, fetches the secret
/// into a `Zeroizing<String>` buffer, injects it exclusively via child `Command::env`, and runs
/// the child process with inherited raw stdin/stdout/stderr and signal forwarding.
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
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .into_diagnostic()?;

    rt.block_on(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind as TokioSignalKind, signal};

            let mut sigterm = signal(TokioSignalKind::terminate()).into_diagnostic()?;
            let mut sigint = signal(TokioSignalKind::interrupt()).into_diagnostic()?;

            let mut child = spawn_secret_run_with_stdio(
                args,
                keychain,
                Stdio::inherit(),
                Stdio::inherit(),
                Stdio::inherit(),
            )?;
            let child_pid = child.id();
            let mut wait_handle = tokio::task::spawn_blocking(move || child.wait());
            let signaler = SysProcessBackend::new();

            loop {
                tokio::select! {
                    join_res = &mut wait_handle => {
                        return join_res
                            .map_err(|e| miette!("secret-run wait task panicked: {e}"))?
                            .into_diagnostic();
                    }
                    _ = sigterm.recv() => {
                        drop(signaler.send_signal(child_pid, SignalKind::SigTerm));
                    }
                    _ = sigint.recv() => {
                        send_sigint_to_child(child_pid);
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            let mut child = spawn_secret_run_with_stdio(
                args,
                keychain,
                Stdio::inherit(),
                Stdio::inherit(),
                Stdio::inherit(),
            )?;
            let child_pid = child.id();
            let mut wait_handle = tokio::task::spawn_blocking(move || child.wait());
            let signaler = SysProcessBackend::new();

            loop {
                tokio::select! {
                    join_res = &mut wait_handle => {
                        return join_res
                            .map_err(|e| miette!("secret-run wait task panicked: {e}"))?
                            .into_diagnostic();
                    }
                    _ = tokio::signal::ctrl_c() => {
                        drop(signaler.send_signal(child_pid, SignalKind::SigTerm));
                    }
                }
            }
        }
    })
}

#[cfg(unix)]
fn send_sigint_to_child(pid: u32) {
    if pid <= 1 {
        return;
    }
    let Ok(raw_pid) = i32::try_from(pid) else {
        return;
    };
    const SIGINT_NUM: i32 = 2;
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    // SAFETY: `raw_pid` is strictly validated `> 1` and fits in `i32` (`pid_t`), and `SIGINT`
    // (`2` on POSIX/Linux/macOS/BSD) is delivered only to that specific child PID.
    // Once `broomie_platform::SignalKind::SigInt` is available across workspaces, this can
    // delegate directly to `SysProcessBackend::new().send_signal(pid, SignalKind::SigInt)`.
    let rc = unsafe { kill(raw_pid, SIGINT_NUM) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        tracing::debug!(pid = raw_pid, %err, "failed to forward SIGINT to secret-run child");
    }
}

fn prepare_secret_run_command(
    args: &SecretRunArgs,
    keychain: &dyn KeychainBackend,
    stdin_cfg: Stdio,
    stdout_cfg: Stdio,
    stderr_cfg: Stdio,
) -> miette::Result<Command> {
    validate_keychain_identifier(&args.service)
        .map_err(|e| miette!("invalid --service identifier: {e}"))?;
    validate_keychain_identifier(&args.key)
        .map_err(|e| miette!("invalid --key identifier: {e}"))?;

    let env_var = args.env_var.as_deref().unwrap_or(&args.key);
    validate_env_var_name(env_var)?;

    let Some(program) = args.command.first().filter(|p| !p.is_empty()) else {
        return Err(miette!("secret-run requires a target command after `--`"));
    };
    let cmd_args = &args.command[1..];

    let secret: Zeroizing<String> = keychain
        .get_secret(&args.service, &args.key)
        .map_err(|e| {
            miette!(
                "keychain lookup failed for service '{}' key '{}': {e}",
                args.service,
                args.key
            )
        })?
        .ok_or_else(|| {
            miette!(
                "no secret found in keychain for service '{}' key '{}'",
                args.service,
                args.key
            )
        })?;

    if secret.contains('\0') {
        return Err(miette!(
            "keychain secret for service '{}' key '{}' contains an invalid NUL byte",
            args.service,
            args.key
        ));
    }

    let mut cmd = Command::new(program);
    cmd.args(cmd_args)
        .env(env_var, secret.as_str())
        .stdin(stdin_cfg)
        .stdout(stdout_cfg)
        .stderr(stderr_cfg);
    drop(secret);

    Ok(cmd)
}

/// Spawns the wrapped child process with explicit `Stdio` handles (used by both live `secret-run`
/// and raw binary/JSON-RPC stdio pass-through tests).
pub(crate) fn spawn_secret_run_with_stdio(
    args: SecretRunArgs,
    keychain: &dyn KeychainBackend,
    stdin_cfg: Stdio,
    stdout_cfg: Stdio,
    stderr_cfg: Stdio,
) -> miette::Result<std::process::Child> {
    let program = args.command.first().cloned().unwrap_or_default();
    let mut cmd = prepare_secret_run_command(&args, keychain, stdin_cfg, stdout_cfg, stderr_cfg)?;
    let child_res = cmd.spawn();
    drop(cmd);

    child_res.map_err(|e| miette!("failed to spawn wrapped command '{program}': {e}"))
}
