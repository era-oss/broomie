use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use broomie_core::platform::{
    ElevationCredential, ElevationExecOutcome, ElevationPlan, ElevationRunner, OsKind,
    PlatformProfile, PrivilegeLevel,
};
use broomie_core::{
    CoreBackend, TouchIdStatus, build_touchid_elevation_plan, inspect_touchid_status_at,
    render_sudo_local_with_tid,
};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::{TouchIdAction, TouchIdArgs};
use crate::commands::{
    ConfirmPolicy, ElevationAttempt, ElevationRetryConfig, ElevationRetryOutcome, PasswordPolicy,
    execute_with_elevation_retries, os_kind_short,
};
use crate::output::{CliExitError, cli_tr, cli_tr_fmt, write_json};

const DEFAULT_SUDO_LOCAL_PATH: &str = "/etc/pam.d/sudo_local";
const DEFAULT_LEGACY_SUDO_PATH: &str = "/etc/pam.d/sudo";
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
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    password_policy: &PasswordPolicy,
    runner: &Arc<dyn ElevationRunner>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    run_touchid_at(
        args,
        json,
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
    json: bool,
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
                cli_tr_fmt(
                    "cli.touchid.unsupported_note",
                    &[("os", os_kind_short(&profile.os))],
                )
            });
            let output = TouchIdStatusOutput {
                supported: status.supported_os,
                status,
                note,
            };
            if json {
                return write_json(out, &output);
            }
            write_status_human(out, &output)
        }
        TouchIdAction::Enable | TouchIdAction::Disable => {
            let enable = matches!(action, TouchIdAction::Enable);
            let action_name = if enable { "enable" } else { "disable" };
            let action_verb = if enable {
                cli_tr("cli.touchid.action_enable")
            } else {
                cli_tr("cli.touchid.action_disable")
            };
            let action_done = if enable {
                cli_tr("cli.touchid.action_done_enable")
            } else {
                cli_tr("cli.touchid.action_done_disable")
            };

            if args.password_stdin && !args.yes && !args.dry_run {
                return Err(CliExitError::usage(
                    "usage_error",
                    cli_tr("cli.common.pass_stdin_requires_y"),
                )
                .into());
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
                    message: cli_tr_fmt(
                        "cli.touchid.unsupported_msg",
                        &[("os", os_kind_short(&profile.os))],
                    ),
                };
                if json {
                    return write_json(out, &output);
                }
                return write_action_human(out, &output);
            }

            let existing = match std::fs::read_to_string(sudo_local_path) {
                Ok(content) => Some(content),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => {
                    return Err(miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.touchid.pam_read_failed",
                            &[
                                ("path", &sudo_local_path.display().to_string()),
                                ("error", &err.to_string()),
                            ],
                        )
                    ));
                }
            };
            let rendered = render_sudo_local_with_tid(existing.as_deref(), enable);
            let diff = render_line_diff(
                existing.as_deref().unwrap_or(""),
                &rendered,
                sudo_local_path,
            );
            let plan = build_touchid_elevation_plan(&profile, enable, &rendered)
                .ok_or_else(|| miette!("{}", cli_tr("cli.touchid.plan_failed")))?;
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
                    message: cli_tr_fmt(
                        "cli.touchid.dry_run_msg",
                        &[
                            ("verb", action_verb),
                            ("path", &sudo_local_path.display().to_string()),
                        ],
                    ),
                };
                if json {
                    return write_json(out, &output);
                }
                return write_action_human(out, &output);
            }

            if !args.yes {
                let prompt = cli_tr_fmt(
                    "cli.touchid.confirm_prompt",
                    &[
                        ("verb", action_verb),
                        ("path", &sudo_local_path.display().to_string()),
                        ("cmd", &target_command),
                    ],
                );
                let confirm_action =
                    cli_tr_fmt("cli.touchid.confirm_action", &[("verb", action_verb)]);
                if !confirm.confirm_action(&prompt, &confirm_action)? {
                    return Err(CliExitError::cancelled(cli_tr_fmt(
                        "cli.touchid.aborted",
                        &[("verb", action_verb)],
                    ))
                    .into());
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
                    action_verb,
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
                    return Err(miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.touchid.failed",
                            &[("verb", action_verb), ("error", &format!("{outcome:?}"))],
                        )
                    ));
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
                message: cli_tr_fmt(
                    "cli.touchid.success_msg",
                    &[
                        ("path", &sudo_local_path.display().to_string()),
                        ("done", action_done),
                    ],
                ),
            };
            if json {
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
    let runner_probe = Arc::clone(runner);
    let has_pwless = profile.supports_password_elevation()
        && !password_stdin_flag
        && tokio::task::spawn_blocking(move || runner_probe.has_cached_or_nopasswd_sudo())
            .await
            .into_diagnostic()?;

    let interactive_prompt = cli_tr_fmt("cli.touchid.sudo_prompt", &[("verb", action_name)]);
    let outcome = execute_with_elevation_retries(
        ElevationRetryConfig {
            profile,
            password_policy,
            password_stdin: password_stdin_flag,
            passwordless_available: has_pwless,
            native_notice: None,
            interactive_prompt: &interactive_prompt,
        },
        |credential| {
            let runner = Arc::clone(runner);
            let plan = plan.clone();
            let action_owned = action_name.to_string();
            async move {
                let exec = run_plan_blocking(runner, plan, credential).await?;
                Ok(match exec {
                    ElevationExecOutcome::Succeeded => ElevationAttempt::Done(()),
                    ElevationExecOutcome::AuthFailed(msg) => ElevationAttempt::AuthFailed(msg),
                    ElevationExecOutcome::Failed(msg) => ElevationAttempt::Failed(miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.touchid.failed",
                            &[("verb", &action_owned), ("error", &msg)],
                        )
                    )),
                })
            }
        },
    )
    .await?;

    match outcome {
        ElevationRetryOutcome::Completed(()) => Ok(()),
        ElevationRetryOutcome::NonInteractive => {
            if elevate_flag {
                Err(CliExitError::usage(
                    "usage_error",
                    cli_tr("cli.mod.elevate_requires_tty_or_stdin"),
                )
                .into())
            } else {
                Err(CliExitError::usage(
                    "usage_error",
                    cli_tr_fmt("cli.touchid.requires_admin", &[("verb", action_name)]),
                )
                .into())
            }
        }
    }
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
        if writeln!(out, "{}", cli_tr("cli.touchid.no_changes")).is_err() {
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
    writeln!(out, "{}", cli_tr("cli.touchid.title")).into_diagnostic()?;
    if !output.supported {
        if let Some(ref note) = output.note {
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.touchid.status_line", &[("note", note)])
            )
            .into_diagnostic()?;
        } else {
            writeln!(out, "{}", cli_tr("cli.touchid.status_macos_only")).into_diagnostic()?;
        }
        return Ok(());
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.touchid.enabled_line",
            &[(
                "value",
                if output.status.enabled {
                    cli_tr("cli.common.yes")
                } else {
                    cli_tr("cli.common.no")
                },
            )],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.touchid.sudo_local_line",
            &[(
                "value",
                &output.status.sudo_local_path.display().to_string()
            )],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.touchid.legacy_tid_line",
            &[(
                "value",
                if output.status.legacy_sudo_has_tid {
                    cli_tr("cli.common.yes")
                } else {
                    cli_tr("cli.common.no")
                },
            )],
        )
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
        writeln!(out, "{}", cli_tr("cli.touchid.pam_diff_heading")).into_diagnostic()?;
        write!(out, "{diff}").into_diagnostic()?;
    }
    if let Some(ref cmd) = output.command {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.touchid.elev_cmd", &[("cmd", cmd)])
        )
        .into_diagnostic()?;
    }
    Ok(())
}
