use std::io::Write;
use std::sync::Arc;

use broomie_core::{CoreBackend, CoreCommand, CoreEvent, HelperServiceStatus};
use miette::{IntoDiagnostic, miette};

use crate::cli::{HelperArgs, HelperSubcommand};
use crate::commands::{ConfirmPolicy, run_command};
use crate::output::{CliExitError, write_json};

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
                    "Install and enable the opt-in minimal-privilege broomie-helper service? [Admin Required]",
                    "helper install",
                )?
            {
                return Err(CliExitError::cancelled("helper install aborted by user").into());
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
                    "Disable and remove the broomie-helper privileged service? [Admin Required]",
                    "helper uninstall",
                )?
            {
                return Err(CliExitError::cancelled("helper uninstall aborted by user").into());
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
        .ok_or_else(|| miette!("backend did not emit HelperStatusReady event"))
}

fn write_helper_status_human(
    out: &mut dyn Write,
    status: &HelperServiceStatus,
    show_template: bool,
) -> miette::Result<()> {
    writeln!(out, "Broomie Helper Service (opt-in minimal-privilege)").into_diagnostic()?;
    writeln!(
        out,
        "  Opt-in enabled:    {}",
        if status.opt_in_enabled { "yes" } else { "no" }
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Installed:         {}",
        if status.installed { "yes" } else { "no" }
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Running:           {}",
        if status.running { "yes" } else { "no" }
    )
    .into_diagnostic()?;
    writeln!(out, "  Service name:      {}", status.service_name).into_diagnostic()?;
    writeln!(out, "  Socket endpoint:   {}", status.socket_endpoint).into_diagnostic()?;
    writeln!(
        out,
        "  Binary path:       {}",
        status
            .binary_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "(not found)".to_string())
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Protocol version:  {}",
        status
            .protocol_version
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".to_string())
    )
    .into_diagnostic()?;
    writeln!(out, "  eBPF mode:         {}", status.ebpf_mode).into_diagnostic()?;

    if let Some(ref caps) = status.capabilities {
        writeln!(out, "  Capabilities:      {:?}", caps).into_diagnostic()?;
    }

    if !status.notes.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "== Notes ==").into_diagnostic()?;
        for note in &status.notes {
            writeln!(out, "  - {note}").into_diagnostic()?;
        }
    }

    if show_template && let Some(ref tpl) = status.rendered_service_template {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "== Rendered Service Template ==").into_diagnostic()?;
        writeln!(out, "{tpl}").into_diagnostic()?;
    }

    Ok(())
}
