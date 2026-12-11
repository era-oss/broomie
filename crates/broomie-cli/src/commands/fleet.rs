use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::analyzer::{FleetProposalsReport, FleetStatusReport, FleetTransportMode};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent, FleetImportReport, FleetImportSource};
use miette::{IntoDiagnostic, miette};

use crate::cli::{FleetArgs, FleetSubcommand};
use crate::commands::{resolve_cwd_path, run_command};
use crate::output::{
    cli_tr, cli_tr_fmt, cli_tr_plural_fmt, format_bytes, format_number, pad_display, write_json,
};

/// Dispatches `broomie fleet <status|proposals|import-ssh|import-tailscale>`.
pub async fn run_fleet(
    args: FleetArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        FleetSubcommand::Status { inventory, tag } => {
            run_fleet_status(inventory, tag, json, backend, out).await
        }
        FleetSubcommand::Proposals { inventory, tag } => {
            run_fleet_proposals(inventory, tag, json, backend, out).await
        }
        FleetSubcommand::ImportSsh { inventory } => {
            run_fleet_import(
                FleetImportSource::SshConfig { path: None },
                inventory,
                json,
                backend,
                out,
            )
            .await
        }
        FleetSubcommand::ImportTailscale { inventory } => {
            run_fleet_import(
                FleetImportSource::TailscaleStatus { json_path: None },
                inventory,
                json,
                backend,
                out,
            )
            .await
        }
    }
}

async fn run_fleet_status(
    inventory: Option<PathBuf>,
    tag: Option<String>,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let inventory_path = inventory.map(resolve_cwd_path).transpose()?;
    let events = run_command(
        backend,
        CoreCommand::RunFleetStatus {
            inventory_path,
            tag,
        },
    )
    .await?;
    let report: FleetStatusReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::FleetStatusReady(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "FleetStatusReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &report);
    }

    write_fleet_status_human(out, &report)
}

async fn run_fleet_proposals(
    inventory: Option<PathBuf>,
    tag: Option<String>,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let inventory_path = inventory.map(resolve_cwd_path).transpose()?;
    let events = run_command(
        backend,
        CoreCommand::RunFleetProposals {
            inventory_path,
            tag,
        },
    )
    .await?;
    let report: FleetProposalsReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::FleetProposalsReady(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "FleetProposalsReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &report);
    }

    write_fleet_proposals_human(out, &report)
}

async fn run_fleet_import(
    source: FleetImportSource,
    inventory: Option<PathBuf>,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let inventory_path = inventory.map(resolve_cwd_path).transpose()?;
    let events = run_command(
        backend,
        CoreCommand::ImportFleetTargets {
            source,
            inventory_path,
        },
    )
    .await?;
    let report: FleetImportReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::FleetTargetsImported(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "FleetTargetsImported")],
                )
            )
        })?;

    if json {
        return write_json(out, &report);
    }

    write_fleet_import_human(out, &report)
}

fn transport_label(mode: FleetTransportMode) -> &'static str {
    match mode {
        FleetTransportMode::StructuredJson => cli_tr("cli.fleet.transport_json"),
        FleetTransportMode::AgentlessFallback => cli_tr("cli.fleet.transport_agentless"),
    }
}

fn write_fleet_status_human(out: &mut dyn Write, report: &FleetStatusReport) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.fleet.status_header",
            &[
                ("total", &format_number(report.total_hosts)),
                ("reachable", &format_number(report.reachable_hosts)),
                ("json_hosts", &format_number(report.structured_json_hosts)),
                ("fallback", &format_number(report.agentless_fallback_hosts),),
                ("unreachable", &format_number(report.unreachable_hosts)),
            ],
        )
    )
    .into_diagnostic()?;

    if report.nodes.is_empty() {
        writeln!(out, "{}", cli_tr("cli.fleet.status_empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {} {} {} {:>8} {:>6} {}",
        pad_display(cli_tr("cli.fleet.col_host"), 20),
        pad_display(cli_tr("cli.fleet.col_target"), 24),
        pad_display(cli_tr("cli.fleet.col_state"), 12),
        pad_display(cli_tr("cli.fleet.col_transport"), 12),
        cli_tr("cli.fleet.col_health"),
        cli_tr("cli.fleet.col_etas"),
        cli_tr("cli.fleet.col_proposals"),
    )
    .into_diagnostic()?;

    for node in &report.nodes {
        let state = if node.reachable {
            cli_tr("cli.fleet.state_reachable")
        } else {
            cli_tr("cli.fleet.state_unreachable")
        };
        let health = node
            .health_score
            .map(|s| s.to_string())
            .unwrap_or_else(|| "-".to_string());
        writeln!(
            out,
            "{} {} {} {} {:>8} {:>6} {}",
            pad_display(&node.host_id, 20),
            pad_display(&node.ssh_target, 24),
            pad_display(state, 12),
            pad_display(transport_label(node.transport_mode), 12),
            health,
            format_number(node.disk_etas.len()),
            format_number(node.proposals.len()),
        )
        .into_diagnostic()?;
        if let Some(ref err) = node.error {
            writeln!(out, "    ! {err}").into_diagnostic()?;
        }
    }

    Ok(())
}

fn write_fleet_proposals_human(
    out: &mut dyn Write,
    report: &FleetProposalsReport,
) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_plural_fmt(
            "cli.fleet.proposals_header",
            report.proposals.len(),
            &[
                ("count", &format_number(report.proposals.len())),
                ("reachable", &format_number(report.reachable_hosts)),
                ("total", &format_number(report.total_hosts)),
            ],
        )
    )
    .into_diagnostic()?;

    if report.proposals.is_empty() {
        writeln!(out, "{}", cli_tr("cli.fleet.proposals_empty")).into_diagnostic()?;
    } else {
        for np in &report.proposals {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.fleet.proposal_line",
                    &[
                        ("host", &np.host_id),
                        ("reclaim", &format_bytes(np.proposal.total_reclaim_bytes)),
                        ("items", &format_number(np.proposal.item_count)),
                        ("sig", &np.proposal.signature_kind),
                        ("uri", &np.proposal.uri),
                        ("summary", &np.proposal.summary),
                    ],
                )
            )
            .into_diagnostic()?;
        }
    }

    if !report.node_errors.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "{}", cli_tr("cli.fleet.node_errors_header")).into_diagnostic()?;
        for (host_id, err) in &report.node_errors {
            writeln!(out, "  - {host_id}: {err}").into_diagnostic()?;
        }
    }

    Ok(())
}

fn write_fleet_import_human(out: &mut dyn Write, report: &FleetImportReport) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_plural_fmt(
            "cli.fleet.import_header",
            report.imported_count,
            &[
                ("count", &format_number(report.imported_count)),
                ("total", &format_number(report.total_hosts)),
                ("path", &report.inventory_path.display().to_string()),
            ],
        )
    )
    .into_diagnostic()?;

    if report.hosts.is_empty() {
        writeln!(out, "{}", cli_tr("cli.fleet.import_empty")).into_diagnostic()?;
    } else {
        for host in &report.hosts {
            let tags = if host.tags.is_empty() {
                "-".to_string()
            } else {
                host.tags.join(",")
            };
            writeln!(out, "  - {} ({}) [{}]", host.id, host.ssh_target, tags).into_diagnostic()?;
        }
    }
    Ok(())
}
