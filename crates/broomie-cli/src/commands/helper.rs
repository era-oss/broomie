use std::io::Write;
use std::sync::Arc;

use broomie_core::{CoreBackend, CoreCommand, CoreEvent, HelperServiceStatus};
use miette::{IntoDiagnostic, miette};

use crate::cli::{HelperArgs, HelperSubcommand};
use crate::commands::{ConfirmPolicy, run_command};
use crate::output::{CliExitError, cli_tr, cli_tr_fmt, write_json};

/// Dispatches `broomie helper {install, uninstall, status}`.
pub async fn run_helper(
    args: HelperArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        HelperSubcommand::Status => {
            let events = run_command(backend, CoreCommand::GetHelperStatus).await?;
            let status = extract_helper_status(events)?;
            if json {
                return write_json(out, &status);
            }
            write_helper_status_human(out, &status, false)
        }
        HelperSubcommand::Install { dry_run, yes } => {
            if !dry_run
                && !yes
                && !confirm.confirm_action(
                    cli_tr("cli.helper.install_prompt"),
                    cli_tr("cli.helper.install_action"),
                )?
            {
                return Err(CliExitError::cancelled(cli_tr("cli.helper.install_aborted")).into());
            }
            let events =
                run_command(backend, CoreCommand::InstallHelperService { dry_run }).await?;
            let status = extract_helper_status(events)?;
            if json {
                return write_json(out, &status);
            }
            write_helper_status_human(out, &status, dry_run)
        }
        HelperSubcommand::Uninstall { dry_run, yes } => {
            if !dry_run
                && !yes
                && !confirm.confirm_action(
                    cli_tr("cli.helper.uninstall_prompt"),
                    cli_tr("cli.helper.uninstall_action"),
                )?
            {
                return Err(CliExitError::cancelled(cli_tr("cli.helper.uninstall_aborted")).into());
            }
            let events =
                run_command(backend, CoreCommand::UninstallHelperService { dry_run }).await?;
            let status = extract_helper_status(events)?;
            if json {
                return write_json(out, &status);
            }
            write_helper_status_human(out, &status, dry_run)
        }
    }
}

fn extract_helper_status(events: Vec<CoreEvent>) -> miette::Result<HelperServiceStatus> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::HelperStatusReady(status) => Some(*status),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "HelperStatusReady")],
                )
            )
        })
}

fn write_helper_status_human(
    out: &mut dyn Write,
    status: &HelperServiceStatus,
    show_template: bool,
) -> miette::Result<()> {
    writeln!(out, "{}", cli_tr("cli.helper.title")).into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.helper.opt_in_enabled",
            &[(
                "value",
                if status.opt_in_enabled {
                    cli_tr("cli.common.yes")
                } else {
                    cli_tr("cli.common.no")
                }
            )],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.helper.installed",
            &[(
                "value",
                if status.installed {
                    cli_tr("cli.common.yes")
                } else {
                    cli_tr("cli.common.no")
                }
            )],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.helper.running",
            &[(
                "value",
                if status.running {
                    cli_tr("cli.common.yes")
                } else {
                    cli_tr("cli.common.no")
                }
            )],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.helper.service_name",
            &[("value", &status.service_name)],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.helper.socket_endpoint",
            &[("value", &status.socket_endpoint)],
        )
    )
    .into_diagnostic()?;
    let binary_path = status
        .binary_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| cli_tr("cli.helper.not_found_paren").to_string());
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.helper.binary_path", &[("value", &binary_path)])
    )
    .into_diagnostic()?;
    let proto_ver = status
        .protocol_version
        .map(|v| v.to_string())
        .unwrap_or_else(|| "-".to_string());
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.helper.protocol_version", &[("value", &proto_ver)])
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.helper.ebpf_mode", &[("value", &status.ebpf_mode)])
    )
    .into_diagnostic()?;

    if let Some(ref caps) = status.capabilities {
        let formatted = format_helper_capabilities(caps);
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.helper.capabilities", &[("value", &formatted)])
        )
        .into_diagnostic()?;
    }

    if !status.notes.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "{}", cli_tr("cli.helper.notes_heading")).into_diagnostic()?;
        for note in &status.notes {
            writeln!(out, "  - {note}").into_diagnostic()?;
        }
    }

    if show_template && let Some(ref tpl) = status.rendered_service_template {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "{}", cli_tr("cli.helper.template_heading")).into_diagnostic()?;
        writeln!(out, "{tpl}").into_diagnostic()?;
    }

    Ok(())
}

fn format_helper_capabilities(caps: &broomie_core::HelperServiceCapabilities) -> String {
    let mut enabled = Vec::new();
    if caps.priority_adjust_supported {
        enabled.push("priority");
    }
    if caps.lock_inspection_supported {
        enabled.push("locks");
    }
    if caps.sensor_read_supported {
        enabled.push("sensors");
    }
    let features = if enabled.is_empty() {
        "none".to_string()
    } else {
        enabled.join(", ")
    };
    format!("{} ({features})", caps.platform)
}
