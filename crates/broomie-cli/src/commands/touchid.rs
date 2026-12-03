use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use broomie_core::platform::{
    ElevationCredential, ElevationExecOutcome, ElevationPassword, ElevationPlan, ElevationRunner,
    OsKind, PlatformProfile, PrivilegeLevel,
};
use broomie_core::{
    CoreBackend, TouchIdStatus, build_touchid_elevation_plan, inspect_touchid_status_at,
    render_sudo_local_with_tid,
};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::{TouchIdAction, TouchIdArgs};
use crate::commands::{ConfirmPolicy, PasswordPolicy};
use crate::output::write_json;

const DEFAULT_SUDO_LOCAL_PATH: &str = "/etc/pam.d/sudo_local";
const DEFAULT_LEGACY_SUDO_PATH: &str = "/etc/pam.d/sudo";
const MAX_AUTH_ATTEMPTS: usize = 3;
const ELEVATION_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TouchIdStatusOutput {
    pub supported: bool,
    #[serde(flatten)]
    pub status: TouchIdStatus,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TouchIdActionOutput {
    pub supported: bool,
    pub action: String,
    pub dry_run: bool,
    pub applied: bool,
    pub sudo_local_path: PathBuf,
    pub rendered_content: Option<String>,
    pub diff: Option<String>,
    pub command: Option<String>,
    pub target_command: Option<String>,
    pub message: String,
}

/// Runs `broomie touchid [status|enable|disable]`.
pub async fn run_touchid(
    args: TouchIdArgs,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    password_policy: &PasswordPolicy,
    runner: &Arc<dyn ElevationRunner>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    run_touchid_at(
        args,
        backend,
        confirm,
        password_policy,
        runner,
        Path::new(DEFAULT_SUDO_LOCAL_PATH),
        Path::new(DEFAULT_LEGACY_SUDO_PATH),
        out,
    )
    .await
}

/// Testable implementation of `broomie touchid` accepting explicit PAM paths and an [`ElevationRunner`].
#[allow(clippy::too_many_arguments)]
pub async fn run_touchid_at(
    args: TouchIdArgs,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    password_policy: &PasswordPolicy,
    runner: &Arc<dyn ElevationRunner>,
    sudo_local_path: &Path,
    legacy_sudo_path: &Path,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let profile = backend.profile();
    let action = args.action.unwrap_or(TouchIdAction::Status);

    match action {
        TouchIdAction::Status => {
            let status = inspect_touchid_status_at(&profile, sudo_local_path, legacy_sudo_path);
            let note = (!status.supported_os).then(|| {
                format!(
                    "Touch ID for sudo is macOS-only (current host OS: {:?}).",
                    profile.os
                )
            });
            let output = TouchIdStatusOutput {
                supported: status.supported_os,
                status,
                note,
            };
            if args.json {
                return write_json(out, &output);
            }
            write_status_human(out, &output)
        }
        TouchIdAction::Enable | TouchIdAction::Disable => {
            let enable = matches!(action, TouchIdAction::Enable);
            let action_name = if enable { "enable" } else { "disable" };

            if args.password_stdin && !args.yes && !args.dry_run {
                return Err(miette!(
                    "--password-stdin requires -y/--yes because stdin is consumed for the password"
                ));
            }

            if !matches!(profile.os, OsKind::MacOs { .. }) {
                let output = TouchIdActionOutput {
                    supported: false,
                    action: action_name.to_string(),
                    dry_run: args.dry_run,
                    applied: false,
                    sudo_local_path: sudo_local_path.to_path_buf(),
                    rendered_content: None,
                    diff: None,
                    command: None,
                    target_command: None,
                    message: format!(
                        "Touch ID for sudo is macOS-only (current host OS: {:?}); no changes applied.",
                        profile.os
                    ),
                };
                if args.json {
                    return write_json(out, &output);
                }
                return write_action_human(out, &output);
            }

            let existing = match std::fs::read_to_string(sudo_local_path) {
                Ok(content) => Some(content),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => {
                    return Err(miette!(
                        "refusing to modify {}: failed to read existing PAM file ({err})",
                        sudo_local_path.display()
                    ));
                }
            };
            let rendered = render_sudo_local_with_tid(existing.as_deref(), enable);
            let diff = render_line_diff(
                existing.as_deref().unwrap_or(""),
                &rendered,
                sudo_local_path,
            );
            let plan =
                build_touchid_elevation_plan(&profile, enable, &rendered).ok_or_else(|| {
                    miette!("unable to construct Touch ID elevation plan on this host profile")
                })?;
            let command_preview = plan.display_command();
            let target_command = plan.display_target_command();

            if args.dry_run {
                let output = TouchIdActionOutput {
                    supported: true,
                    action: action_name.to_string(),
                    dry_run: true,
                    applied: false,
                    sudo_local_path: sudo_local_path.to_path_buf(),
                    rendered_content: Some(rendered),
                    diff: Some(diff),
                    command: Some(command_preview),
                    target_command: Some(target_command),
                    message: format!(
                        "Dry-run preview: would {action_name} Touch ID for sudo in {}.",
                        sudo_local_path.display()
                    ),
                };
                if args.json {
                    return write_json(out, &output);
                }
                return write_action_human(out, &output);
            }

            if !args.yes {
                let prompt = format!(
                    "Proceed to {action_name} Touch ID for sudo in {} (`{}`)? [Admin Required]",
                    sudo_local_path.display(),
                    target_command
                );
                if !confirm.confirm_action(&prompt, &format!("touchid {action_name}"))? {
                    return Err(miette!("touchid {action_name} aborted by user"));
                }
            }

            if profile.privilege == PrivilegeLevel::User {
                execute_elevated_touchid_plan(
                    runner,
                    &profile,
                    password_policy,
                    &plan,
                    args.elevate,
                    args.password_stdin,
                    action_name,
                )
                .await?;
            } else {
                let outcome = run_plan_blocking(
                    Arc::clone(runner),
                    plan.clone(),
                    ElevationCredential::NativePrompt,
                )
                .await?;
                if outcome != ElevationExecOutcome::Succeeded {
                    return Err(miette!("failed to {action_name} Touch ID: {outcome:?}"));
                }
            }

            let output = TouchIdActionOutput {
                supported: true,
                action: action_name.to_string(),
                dry_run: false,
                applied: true,
                sudo_local_path: sudo_local_path.to_path_buf(),
                rendered_content: Some(rendered),
                diff: Some(diff),
                command: Some(command_preview),
                target_command: Some(target_command),
                message: format!(
                    "Successfully updated {} ({action_name}d Touch ID for sudo).",
                    sudo_local_path.display()
                ),
            };
            if args.json {
                return write_json(out, &output);
            }
            write_action_human(out, &output)
        }
    }
}

async fn run_plan_blocking(
    runner: Arc<dyn ElevationRunner>,
    plan: ElevationPlan,
    credential: ElevationCredential,
) -> miette::Result<ElevationExecOutcome> {
    tokio::task::spawn_blocking(move || {
        runner.execute(&plan, &credential, ELEVATION_TIMEOUT, &|| false)
    })
    .await
    .into_diagnostic()
}

async fn execute_elevated_touchid_plan(
    runner: &Arc<dyn ElevationRunner>,
    profile: &PlatformProfile,
    password_policy: &PasswordPolicy,
    plan: &ElevationPlan,
    elevate_flag: bool,
    password_stdin_flag: bool,
    action_name: &str,
) -> miette::Result<()> {
    if !profile.supports_password_elevation() {
        let outcome = run_plan_blocking(
            Arc::clone(runner),
            plan.clone(),
            ElevationCredential::NativePrompt,
        )
        .await?;
        return match outcome {
            ElevationExecOutcome::Succeeded => Ok(()),
            ElevationExecOutcome::AuthFailed(msg) => {
                Err(miette!("elevation authentication failed: {msg}"))
            }
            ElevationExecOutcome::Failed(msg) => {
                Err(miette!("failed to {action_name} Touch ID: {msg}"))
            }
        };
    }

    if password_stdin_flag {
        let stdin_policy = match password_policy {
            PasswordPolicy::Interactive => PasswordPolicy::Stdin,
            other => other.clone(),
        };
        let pwd = stdin_policy.read_stdin_password()?;
        let outcome = run_plan_blocking(
            Arc::clone(runner),
            plan.clone(),
            ElevationCredential::Password(pwd),
        )
        .await?;
        return match outcome {
            ElevationExecOutcome::Succeeded => Ok(()),
            ElevationExecOutcome::AuthFailed(msg) => {
                Err(miette!("elevation authentication failed: {msg}"))
            }
            ElevationExecOutcome::Failed(msg) => {
                Err(miette!("failed to {action_name} Touch ID: {msg}"))
            }
        };
    }

    let runner_probe = Arc::clone(runner);
    let has_pwless =
        tokio::task::spawn_blocking(move || runner_probe.has_cached_or_nopasswd_sudo())
            .await
            .into_diagnostic()?;
    if has_pwless {
        match run_plan_blocking(
            Arc::clone(runner),
            plan.clone(),
            ElevationCredential::Password(ElevationPassword::new(String::new())),
        )
        .await?
        {
            ElevationExecOutcome::Succeeded => return Ok(()),
            ElevationExecOutcome::AuthFailed(_) => {
                // Fall through to interactive prompt.
            }
            ElevationExecOutcome::Failed(msg) => {
                return Err(miette!("failed to {action_name} Touch ID: {msg}"));
            }
        }
    }

    if password_policy.is_interactive() {
        let prompt = format!("[sudo] Admin password for Touch ID ({action_name}): ");
        for attempt in 0..MAX_AUTH_ATTEMPTS {
            let policy = password_policy.clone();
            let prompt_owned = prompt.clone();
            let pwd = tokio::task::spawn_blocking(move || policy.prompt_password(&prompt_owned))
                .await
                .into_diagnostic()??;

            match run_plan_blocking(
                Arc::clone(runner),
                plan.clone(),
                ElevationCredential::Password(pwd),
            )
            .await?
            {
                ElevationExecOutcome::Succeeded => return Ok(()),
                ElevationExecOutcome::AuthFailed(msg) => {
                    if attempt + 1 < MAX_AUTH_ATTEMPTS {
                        let mut err = std::io::stderr();
                        if writeln!(err, "Authentication failed ({msg}); please try again.")
                            .is_err()
                        {
                            // Non-fatal stderr notice failure; continue retry loop.
                        }
                    } else {
                        return Err(miette!(
                            "elevation authentication failed after {MAX_AUTH_ATTEMPTS} attempts: {msg}"
                        ));
                    }
                }
                ElevationExecOutcome::Failed(msg) => {
                    return Err(miette!("failed to {action_name} Touch ID: {msg}"));
                }
            }
        }
        return Err(miette!(
            "elevation authentication failed after {MAX_AUTH_ATTEMPTS} attempts"
        ));
    }

    if elevate_flag {
        return Err(miette!(
            "--elevate requires an interactive terminal or --password-stdin"
        ));
    }

    Err(miette!(
        "touchid {action_name} requires administrator privileges; run in an interactive terminal or use --password-stdin -y"
    ))
}

fn render_line_diff(before: &str, after: &str, path: &Path) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    if writeln!(out, "--- {}", path.display()).is_err()
        || writeln!(out, "+++ {}", path.display()).is_err()
    {
        return out;
    }

    let before_lines: Vec<&str> = before.lines().collect();
    let after_lines: Vec<&str> = after.lines().collect();

    if before_lines == after_lines {
        if writeln!(out, "(no changes)").is_err() {
            return out;
        }
        return out;
    }

    for line in &before_lines {
        let res = if !after_lines.contains(line) {
            writeln!(out, "-{line}")
        } else {
            writeln!(out, " {line}")
        };
        if res.is_err() {
            return out;
        }
    }
    for line in &after_lines {
        if !before_lines.contains(line) && writeln!(out, "+{line}").is_err() {
            return out;
        }
    }
    out
}

fn write_status_human(out: &mut dyn Write, output: &TouchIdStatusOutput) -> miette::Result<()> {
    writeln!(out, "Touch ID for sudo").into_diagnostic()?;
    if !output.supported {
        if let Some(ref note) = output.note {
            writeln!(out, "  Status: {note}").into_diagnostic()?;
        } else {
            writeln!(out, "  Status: macOS-only (not supported on this host)").into_diagnostic()?;
        }
        return Ok(());
    }

    writeln!(
        out,
        "  Enabled:              {}",
        if output.status.enabled { "yes" } else { "no" }
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  sudo_local path:      {}",
        output.status.sudo_local_path.display()
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Legacy sudo pam_tid:  {}",
        if output.status.legacy_sudo_has_tid {
            "yes"
        } else {
            "no"
        }
    )
    .into_diagnostic()?;
    Ok(())
}

fn write_action_human(out: &mut dyn Write, output: &TouchIdActionOutput) -> miette::Result<()> {
    writeln!(out, "{}", output.message).into_diagnostic()?;
    if !output.supported {
        return Ok(());
    }
    if let Some(ref diff) = output.diff {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "== PAM Diff ==").into_diagnostic()?;
        write!(out, "{diff}").into_diagnostic()?;
    }
    if let Some(ref cmd) = output.command {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "Elevation Command: {cmd}").into_diagnostic()?;
    }
    Ok(())
}
