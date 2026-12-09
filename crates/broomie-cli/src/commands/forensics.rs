use std::io::Write;
use std::sync::Arc;

use broomie_core::monitor::{CausalForensicsGraph, CausalNodeKind};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};

use crate::cli::ForensicsArgs;
use crate::commands::run_command;
use crate::output::{cli_tr, cli_tr_fmt, format_bytes, format_number, pad_display, write_json};

/// Runs `broomie forensics [--since <DUR>]`.
pub async fn run_forensics(
    args: ForensicsArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(
        backend,
        CoreCommand::BuildCausalForensicsGraph {
            since_hours: args.since,
        },
    )
    .await?;

    let graph: CausalForensicsGraph = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::CausalForensicsReady(g) => Some(*g),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "CausalForensicsReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &graph);
    }

    write_forensics_human(out, &graph)
}

fn causal_node_kind_label(kind: CausalNodeKind) -> &'static str {
    match kind {
        CausalNodeKind::Process => cli_tr("cli.forensics.kind_process"),
        CausalNodeKind::Directory => cli_tr("cli.forensics.kind_directory"),
        CausalNodeKind::RemoteHost => cli_tr("cli.forensics.kind_remote_host"),
        CausalNodeKind::AgentSession => cli_tr("cli.forensics.kind_agent_session"),
        CausalNodeKind::DiskVolume => cli_tr("cli.forensics.kind_disk_volume"),
        CausalNodeKind::AuditAction => cli_tr("cli.forensics.kind_audit_action"),
    }
}

fn write_forensics_human(out: &mut dyn Write, graph: &CausalForensicsGraph) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.forensics.header",
            &[
                ("window", &format_number(graph.window_hours)),
                ("nodes", &format_number(graph.nodes.len())),
                ("edges", &format_number(graph.edges.len())),
                ("spikes", &format_number(graph.spikes.len())),
                ("growth", &format_bytes(graph.total_attributed_growth_bytes)),
            ],
        )
    )
    .into_diagnostic()?;

    if !graph.spikes.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.forensics.spikes_heading",
                &[("count", &format_number(graph.spikes.len()))],
            )
        )
        .into_diagnostic()?;
        for spike in &graph.spikes {
            let start = spike.bucket_start.format("%H:%M").to_string();
            let end = spike.bucket_end.format("%H:%M").to_string();
            let conf = format!("{:.0}", spike.confidence * 100.0);
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.forensics.spike_line",
                    &[
                        ("id", &spike.spike_id),
                        ("start", &start),
                        ("end", &end),
                        ("write", &format_bytes(spike.spike_bytes)),
                        ("rx", &format_bytes(spike.network_rx_bytes_per_sec)),
                        ("conf", &conf),
                    ],
                )
            )
            .into_diagnostic()?;
            writeln!(out, "    {}", spike.explanation).into_diagnostic()?;
        }
    }

    if !graph.nodes.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.forensics.nodes_heading",
                &[("count", &format_number(graph.nodes.len()))],
            )
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "{} {} {:>10} {:>12}  {}",
            pad_display(cli_tr("cli.forensics.col_kind"), 14),
            pad_display(cli_tr("cli.forensics.col_label"), 28),
            cli_tr("cli.forensics.col_impact"),
            cli_tr("cli.forensics.col_rate"),
            cli_tr("cli.forensics.col_id"),
        )
        .into_diagnostic()?;
        for node in &graph.nodes {
            writeln!(
                out,
                "{} {} {:>10} {:>12}  {}",
                pad_display(causal_node_kind_label(node.kind), 14),
                pad_display(&node.label, 28),
                format_bytes(node.bytes_impact),
                format_bytes(node.rate_bytes_per_sec),
                node.id
            )
            .into_diagnostic()?;
        }
    } else if graph.spikes.is_empty() {
        writeln!(out, "{}", cli_tr("cli.forensics.empty")).into_diagnostic()?;
    }

    Ok(())
}
