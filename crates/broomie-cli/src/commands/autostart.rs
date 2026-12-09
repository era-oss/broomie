use std::io::Write;
use std::sync::Arc;

use broomie_core::{
    AutoStartBackend, AutoStartMode, AutoStartStatus, CoreBackend, CoreCommand, CoreEvent,
};
use miette::{IntoDiagnostic, miette};

use crate::cli::{AutostartArgs, AutostartSubcommand};
use crate::commands::{ConfirmPolicy, run_command};
use crate::output::{CliExitError, cli_tr, cli_tr_fmt, write_json};

/// Dispatches `broomie autostart <status|enable|disable>`.
pub async fn run_autostart(
    args: AutostartArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        AutostartSubcommand::Status => {
            let events = run_command(backend, CoreCommand::GetAutoStartStatus).await?;
            let status = extract_autostart_status(events)?;
            write_autostart_status(out, &status, json)
        }
        AutostartSubcommand::Enable { mode, dry_run, yes } => {
            let mapped_mode: AutoStartMode = mode.into();
            if dry_run {
                let events = run_command(backend, CoreCommand::GetAutoStartStatus).await?;
                let mut status = extract_autostart_status(events)?;
                status.enabled = true;
                status.mode = mapped_mode;
                status.detail = cli_tr_fmt(
                    "cli.autostart.dry_run_enable",
                    &[
                        ("mode", format_mode(mapped_mode)),
                        ("detail", &status.detail),
                    ],
                );
                return write_autostart_status(out, &status, json);
            }
            if !yes
                && !confirm.confirm_optional_non_tty(
                    &cli_tr_fmt(
                        "cli.autostart.enable_prompt",
                        &[("mode", format_mode(mapped_mode))],
                    ),
                    cli_tr("cli.autostart.enable_action"),
                )?
            {
                return Err(CliExitError::cancelled(cli_tr("cli.autostart.enable_aborted")).into());
            }
            let events = run_command(
                backend,
                CoreCommand::SetAutoStart {
                    enabled: true,
                    mode: mapped_mode,
                },
            )
            .await?;
            let status = extract_autostart_status(events)?;
            write_autostart_status(out, &status, json)
        }
        AutostartSubcommand::Disable { dry_run, yes } => {
            if dry_run {
                let events = run_command(backend, CoreCommand::GetAutoStartStatus).await?;
                let mut status = extract_autostart_status(events)?;
                status.enabled = false;
                status.detail = cli_tr_fmt(
                    "cli.autostart.dry_run_disable",
                    &[("detail", &status.detail)],
                );
                return write_autostart_status(out, &status, json);
            }
            if !yes
                && !confirm.confirm_optional_non_tty(
                    cli_tr("cli.autostart.disable_prompt"),
                    cli_tr("cli.autostart.disable_action"),
                )?
            {
                return Err(
                    CliExitError::cancelled(cli_tr("cli.autostart.disable_aborted")).into(),
                );
            }
            let events = run_command(
                backend,
                CoreCommand::SetAutoStart {
                    enabled: false,
                    mode: AutoStartMode::Gui,
                },
            )
            .await?;
            let status = extract_autostart_status(events)?;
            write_autostart_status(out, &status, json)
        }
    }
}

fn extract_autostart_status(events: Vec<CoreEvent>) -> miette::Result<AutoStartStatus> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AutoStartStatusReady(status) => Some(status),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "AutoStartStatusReady")],
                )
            )
        })
}

fn format_backend(backend: AutoStartBackend) -> &'static str {
    match backend {
        AutoStartBackend::LinuxXdgAutostart => cli_tr("cli.autostart.backend_linux_xdg"),
        AutoStartBackend::LinuxSystemdUser => cli_tr("cli.autostart.backend_linux_systemd"),
        AutoStartBackend::MacOsLaunchAgent => cli_tr("cli.autostart.backend_macos"),
        AutoStartBackend::WindowsRegistryRun => cli_tr("cli.autostart.backend_windows"),
    }
}

fn format_mode(mode: AutoStartMode) -> &'static str {
    match mode {
        AutoStartMode::Daemon => cli_tr("cli.autostart.mode_daemon"),
        AutoStartMode::Gui => cli_tr("cli.autostart.mode_gui"),
        AutoStartMode::Sentinel => cli_tr("cli.autostart.mode_sentinel"),
    }
}

pub(crate) fn write_autostart_status(
    out: &mut dyn Write,
    status: &AutoStartStatus,
    json: bool,
) -> miette::Result<()> {
    if json {
        return write_json(out, status);
    }

    writeln!(out, "{}", cli_tr("cli.autostart.title")).into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.autostart.field_status",
            &[(
                "value",
                if status.enabled {
                    cli_tr("cli.autostart.status_enabled")
                } else {
                    cli_tr("cli.autostart.status_disabled")
                }
            )],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.autostart.field_backend",
            &[("value", format_backend(status.backend))],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.autostart.field_mode",
            &[("value", format_mode(status.mode))],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.autostart.field_location",
            &[("value", &status.location)]
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.autostart.field_command",
            &[(
                "value",
                status
                    .command
                    .as_deref()
                    .unwrap_or_else(|| cli_tr("cli.autostart.command_none")),
            )],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.autostart.field_detail", &[("value", &status.detail)])
    )
    .into_diagnostic()?;
    Ok(())
}
