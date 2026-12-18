use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::CoreBackend;
use broomie_core::platform::context_menus::{
    ContextMenuOs, ContextMenuStatus, context_menu_status, install_context_menus,
    resolve_broomie_cli_exe, uninstall_context_menus,
};
use miette::IntoDiagnostic;

use crate::cli::{ContextMenuSubcommand, IntegrationsArgs, IntegrationsSubcommand};
use crate::output::{CliExitError, cli_tr, cli_tr_fmt, write_json};

fn resolve_cli_exe() -> PathBuf {
    std::env::current_exe()
        .map(|p| resolve_broomie_cli_exe(&p))
        .unwrap_or_else(|_| PathBuf::from("broomie"))
}

/// Dispatches `broomie integrations ...`.
pub async fn run_integrations(
    args: IntegrationsArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        IntegrationsSubcommand::ContextMenu(ctx_args) => {
            let paths = backend.paths();
            let exe = resolve_cli_exe();
            let status = match ctx_args.command {
                ContextMenuSubcommand::Status => {
                    context_menu_status(&paths, &exe).into_diagnostic()?
                }
                ContextMenuSubcommand::Install { dry_run } => {
                    if !dry_run && backend.is_read_only() {
                        return Err(CliExitError::usage(
                            "read_only_mode",
                            cli_tr("cli.integrations.read_only_refused"),
                        )
                        .into());
                    }
                    install_context_menus(&paths, &exe, dry_run).into_diagnostic()?
                }
                ContextMenuSubcommand::Uninstall { dry_run } => {
                    if !dry_run && backend.is_read_only() {
                        return Err(CliExitError::usage(
                            "read_only_mode",
                            cli_tr("cli.integrations.read_only_refused"),
                        )
                        .into());
                    }
                    uninstall_context_menus(&paths, &exe, dry_run).into_diagnostic()?
                }
            };
            write_context_menu_status(out, &status, json)
        }
    }
}

fn format_context_menu_os(os: ContextMenuOs) -> &'static str {
    match os {
        ContextMenuOs::MacOs => "macOS (Finder Quick Actions)",
        ContextMenuOs::Linux => "Linux (Dolphin ServiceMenus + Nautilus Scripts)",
        ContextMenuOs::Windows => "Windows (Explorer HKCU)",
    }
}

pub(crate) fn write_context_menu_status(
    out: &mut dyn Write,
    status: &ContextMenuStatus,
    json: bool,
) -> miette::Result<()> {
    if json {
        return write_json(out, status);
    }

    let mode_tag = if status.dry_run {
        cli_tr("cli.common.dry_run_tag")
    } else {
        ""
    };
    let status_label = if status.installed {
        cli_tr("cli.integrations.status_installed")
    } else if status.partially_installed {
        cli_tr("cli.integrations.status_partial")
    } else {
        cli_tr("cli.integrations.status_disabled")
    };

    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.integrations.title", &[("mode_tag", mode_tag)])
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.integrations.field_os",
            &[("value", format_context_menu_os(status.os))],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.integrations.field_status", &[("value", status_label)])
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.integrations.field_exe",
            &[("value", &status.broomie_exe)]
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.integrations.field_detail",
            &[("value", &status.detail)]
        )
    )
    .into_diagnostic()?;

    for target in &status.targets {
        let mark = if target.installed { "+" } else { "-" };
        writeln!(
            out,
            "  [{mark}] {} ({}): {}",
            target.backend, target.action, target.location
        )
        .into_diagnostic()?;
    }
    Ok(())
}
