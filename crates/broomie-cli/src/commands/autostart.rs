use std::io::Write;
use std::sync::Arc;

use broomie_core::{
    AutoStartBackend, AutoStartMode, AutoStartStatus, CoreBackend, CoreCommand, CoreEvent,
};
use miette::{IntoDiagnostic, miette};

use crate::cli::{AutostartArgs, AutostartSubcommand};
use crate::commands::run_command;
use crate::output::write_json;

/// Dispatches `broomie autostart <status|enable|disable>`.
pub async fn run_autostart(
    args: AutostartArgs,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        AutostartSubcommand::Status { json } => {
            let events = run_command(backend, CoreCommand::GetAutoStartStatus).await?;
            let status = extract_autostart_status(events)?;
            write_autostart_status(out, &status, json)
        }
        AutostartSubcommand::Enable { mode, json } => {
            let events = run_command(
                backend,
                CoreCommand::SetAutoStart {
                    enabled: true,
                    mode: mode.into(),
                },
            )
            .await?;
            let status = extract_autostart_status(events)?;
            write_autostart_status(out, &status, json)
        }
        AutostartSubcommand::Disable { json } => {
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
        .ok_or_else(|| miette!("backend did not emit AutoStartStatusReady event"))
}

fn format_backend(backend: AutoStartBackend) -> &'static str {
    match backend {
        AutoStartBackend::LinuxXdgAutostart => "Linux XDG Autostart",
        AutoStartBackend::LinuxSystemdUser => "Linux systemd --user",
        AutoStartBackend::MacOsLaunchAgent => "macOS LaunchAgent",
        AutoStartBackend::WindowsRegistryRun => "Windows Registry Run",
    }
}

fn format_mode(mode: AutoStartMode) -> &'static str {
    match mode {
        AutoStartMode::Daemon => "Daemon (Background)",
        AutoStartMode::Gui => "GUI",
        AutoStartMode::Sentinel => "Sentinel",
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

    writeln!(out, "Broomie Auto-Start Status").into_diagnostic()?;
    writeln!(
        out,
        "  Status:   {}",
        if status.enabled {
            "Enabled"
        } else {
            "Disabled"
        }
    )
    .into_diagnostic()?;
    writeln!(out, "  Backend:  {}", format_backend(status.backend)).into_diagnostic()?;
    writeln!(out, "  Mode:     {}", format_mode(status.mode)).into_diagnostic()?;
    writeln!(out, "  Location: {}", status.location).into_diagnostic()?;
    writeln!(
        out,
        "  Command:  {}",
        status.command.as_deref().unwrap_or("(none)")
    )
    .into_diagnostic()?;
    writeln!(out, "  Detail:   {}", status.detail).into_diagnostic()?;
    Ok(())
}
