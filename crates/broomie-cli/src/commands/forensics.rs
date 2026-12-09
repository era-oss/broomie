use std::io::Write;
use std::sync::Arc;

use broomie_core::monitor::CausalForensicsGraph;
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};

use crate::cli::ForensicsArgs;
use crate::commands::run_command;
use crate::output::{format_bytes, pad_display, write_json};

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
        .ok_or_else(|| miette!("backend did not emit CausalForensicsReady event"))?;

    if json {
        return write_json(out, &graph);
    }

    write_forensics_human(out, &graph)
}

fn write_forensics_human(out: &mut dyn Write, graph: &CausalForensicsGraph) -> miette::Result<()> {
    writeln!(
        out,
        "Causal Disk & Bandwidth Forensics Graph (window: {}h, nodes: {}, edges: {}, spikes: {}, attributed growth: {})",
        graph.window_hours,
        graph.nodes.len(),
        graph.edges.len(),
        graph.spikes.len(),
        format_bytes(graph.total_attributed_growth_bytes)
    )
    .into_diagnostic()?;

    if !graph.spikes.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "== Attributed Spikes ({}) ==", graph.spikes.len()).into_diagnostic()?;
        for spike in &graph.spikes {
            writeln!(
                out,
                "  [{}] {}..{} | write={} | net_rx={}/s | conf={:.0}%",
                spike.spike_id,
                spike.bucket_start.format("%H:%M"),
                spike.bucket_end.format("%H:%M"),
                format_bytes(spike.spike_bytes),
                format_bytes(spike.network_rx_bytes_per_sec),
                spike.confidence * 100.0
            )
            .into_diagnostic()?;
            writeln!(out, "    {}", spike.explanation).into_diagnostic()?;
        }
    }

    if !graph.nodes.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "== Top Nodes ({}) ==", graph.nodes.len()).into_diagnostic()?;
        writeln!(
            out,
            "{:<14} {:<28} {:>10} {:>12}  ID",
            "KIND", "LABEL", "IMPACT", "RATE/S"
        )
        .into_diagnostic()?;
        for node in &graph.nodes {
            writeln!(
                out,
                "{:<14} {} {:>10} {:>12}  {}",
                format!("{:?}", node.kind),
                pad_display(&node.label, 28),
                format_bytes(node.bytes_impact),
                format_bytes(node.rate_bytes_per_sec),
                node.id
            )
            .into_diagnostic()?;
        }
    } else if graph.spikes.is_empty() {
        writeln!(
            out,
            "(no causal disk or bandwidth anomalies recorded in window)"
        )
        .into_diagnostic()?;
    }

    Ok(())
}
