use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::monitor::{
    AlertSeverity, EcmpProbeConfig, EcmpTracerouteReport, NetworkAnomalyAlert,
    NetworkTimelineReport, PcapInspectReport,
};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};
use serde::Serialize;

use crate::cli::{NetworkArgs, NetworkSubcommand};
use crate::commands::{resolve_cwd_path, run_command};
use crate::output::{format_bytes, pad_display, write_json};

#[derive(Debug, Clone, Serialize)]
struct PcapExportOutput {
    out_path: PathBuf,
    packet_count: usize,
    bytes_written: u64,
}

/// Dispatches `broomie network <timeline|anomalies|pcap-export|pcap-inspect|ecmp>`.
pub async fn run_network(
    args: NetworkArgs,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let json = args.json;
    match args.command {
        NetworkSubcommand::Timeline {
            since,
            country,
            process,
            bucket_secs,
        } => run_timeline(since, bucket_secs, process, country, json, backend, out).await,
        NetworkSubcommand::Anomalies => run_anomalies(json, backend, out).await,
        NetworkSubcommand::PcapExport {
            out_path,
            max_packets,
        } => run_pcap_export(out_path, max_packets, json, backend, out).await,
        NetworkSubcommand::PcapInspect { path, limit } => {
            run_pcap_inspect(path, limit, json, backend, out).await
        }
        NetworkSubcommand::Ecmp {
            target,
            max_hops,
            flows,
            timeout_ms,
        } => run_ecmp(target, max_hops, flows, timeout_ms, json, backend, out).await,
    }
}

async fn run_timeline(
    since_hours: i64,
    bucket_secs: u32,
    process_filter: Option<String>,
    country_filter: Option<String>,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(
        backend,
        CoreCommand::SampleNetworkTimeline {
            since_hours,
            bucket_secs,
            process_filter,
            country_filter,
        },
    )
    .await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::NetworkTimelineReady(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit NetworkTimelineReady event"))?;

    if json {
        return write_json(out, &report);
    }

    write_timeline_human(out, &report)
}

async fn run_anomalies(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::SampleNetworkAnomalies).await?;
    let alerts = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::NetworkAnomaliesReady(list) => Some(list),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit NetworkAnomaliesReady event"))?;

    if json {
        return write_json(out, &alerts);
    }

    write_anomalies_human(out, &alerts)
}

async fn run_pcap_export(
    raw_out_path: PathBuf,
    max_packets: usize,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let out_path = resolve_cwd_path(raw_out_path)?;
    let events = run_command(
        backend,
        CoreCommand::ExportNetworkPcap {
            out_path,
            max_packets,
        },
    )
    .await?;
    let payload = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::NetworkPcapExported {
                out_path,
                packet_count,
                bytes_written,
            } => Some(PcapExportOutput {
                out_path,
                packet_count,
                bytes_written,
            }),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit NetworkPcapExported event"))?;

    if json {
        return write_json(out, &payload);
    }

    writeln!(
        out,
        "Exported PCAP: {} (packets: {}, bytes: {})",
        payload.out_path.display(),
        payload.packet_count,
        format_bytes(payload.bytes_written)
    )
    .into_diagnostic()?;
    Ok(())
}

async fn run_pcap_inspect(
    raw_path: PathBuf,
    limit: usize,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let path = resolve_cwd_path(raw_path)?;
    let events = run_command(backend, CoreCommand::InspectNetworkPcap { path, limit }).await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::NetworkPcapInspected(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit NetworkPcapInspected event"))?;

    if json {
        return write_json(out, &report);
    }

    write_pcap_inspect_human(out, &report)
}

async fn run_ecmp(
    target: String,
    max_hops: u8,
    flows: u8,
    timeout_ms: u64,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let config = EcmpProbeConfig {
        target,
        max_hops,
        flows,
        timeout_ms,
    };
    config.validate().into_diagnostic()?;
    let events = run_command(backend, CoreCommand::RunEcmpTraceroute { config }).await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::EcmpTracerouteReady(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit EcmpTracerouteReady event"))?;

    if json {
        return write_json(out, &report);
    }
    write_ecmp_human(out, &report)
}

fn write_ecmp_human(out: &mut dyn Write, report: &EcmpTracerouteReport) -> miette::Result<()> {
    writeln!(
        out,
        "ECMP Multi-Path Traceroute: {} (tool: {}, flows: {}, distinct paths: {}, ECMP detected: {})",
        report.target,
        report.tool_used,
        report.flows_probed,
        report.distinct_path_count,
        report.ecmp_detected
    )
    .into_diagnostic()?;

    if !report.divergent_hops.is_empty() {
        let hops_list: Vec<String> = report.divergent_hops.iter().map(u8::to_string).collect();
        writeln!(out, "Divergent Hops (TTL): {}", hops_list.join(", ")).into_diagnostic()?;
    }

    if report.hops.is_empty() {
        writeln!(out, "(no hop responses recorded)").into_diagnostic()?;
    } else {
        writeln!(
            out,
            "\n{:<4} {:<6} {:<8} {:>9} {:>6}  RESPONDERS",
            "TTL", "ECMP", "AVG_RTT", "MIN/MAX", "LOSS"
        )
        .into_diagnostic()?;
        for hop in &report.hops {
            let avg = hop
                .avg_rtt_ms
                .map_or_else(|| "-".to_string(), |v| format!("{v:.1}ms"));
            let minmax = match (hop.min_rtt_ms, hop.max_rtt_ms) {
                (Some(mn), Some(mx)) => format!("{mn:.1}/{mx:.1}"),
                _ => "-".to_string(),
            };
            let ecmp_flag = if hop.is_divergent { "YES" } else { "no" };
            let resp = if hop.responders.is_empty() {
                "*".to_string()
            } else {
                hop.responders.join(", ")
            };
            let asn_suffix = if hop.asns.is_empty() {
                String::new()
            } else {
                format!(" [{}]", hop.asns.join(", "))
            };
            writeln!(
                out,
                "{:<4} {:<6} {:<8} {:>9} {:>6}  {}{}",
                hop.hop_ttl, ecmp_flag, avg, minmax, hop.lost_flows, resp, asn_suffix
            )
            .into_diagnostic()?;
        }
    }

    if !report.flow_paths.is_empty() {
        writeln!(
            out,
            "\n== Flow Path Signatures ({}) ==",
            report.flow_paths.len()
        )
        .into_diagnostic()?;
        for fp in &report.flow_paths {
            writeln!(out, "  flow #{}: {}", fp.flow_id, fp.path_signature).into_diagnostic()?;
        }
    }

    for note in &report.notes {
        writeln!(out, "Note: {note}").into_diagnostic()?;
    }

    Ok(())
}

fn write_timeline_human(out: &mut dyn Write, report: &NetworkTimelineReport) -> miette::Result<()> {
    writeln!(
        out,
        "Network Time Machine (window: {}h, bucket: {}s, records: {}, RX: {}, TX: {})",
        report.since_hours,
        report.bucket_secs,
        report.record_count,
        format_bytes(report.total_rx_bytes),
        format_bytes(report.total_tx_bytes)
    )
    .into_diagnostic()?;

    if report.buckets.is_empty() {
        writeln!(out, "(no recorded network flow rollups in window)").into_diagnostic()?;
    } else {
        writeln!(out, "\n== Timeline Buckets ({}) ==", report.buckets.len()).into_diagnostic()?;
        writeln!(
            out,
            "{:<22} {:>12} {:>12} {:>12} {:>7}",
            "BUCKET START", "RX", "TX", "TOTAL", "FLOWS"
        )
        .into_diagnostic()?;
        for b in &report.buckets {
            writeln!(
                out,
                "{:<22} {:>12} {:>12} {:>12} {:>7}",
                b.bucket_start.format("%Y-%m-%d %H:%M UTC"),
                format_bytes(b.rx_bytes),
                format_bytes(b.tx_bytes),
                format_bytes(b.total_bytes),
                b.flow_count
            )
            .into_diagnostic()?;
        }
    }

    if !report.top_apps.is_empty() {
        writeln!(out, "\n== Top Apps ({}) ==", report.top_apps.len()).into_diagnostic()?;
        writeln!(
            out,
            "{:<24} {:<18} {:>12} {:>12}",
            "APP GROUP", "PROCESS", "RX", "TX"
        )
        .into_diagnostic()?;
        for app in &report.top_apps {
            writeln!(
                out,
                "{} {} {:>12} {:>12}",
                pad_display(&app.app_group, 24),
                pad_display(&app.process_name, 18),
                format_bytes(app.rx_bytes),
                format_bytes(app.tx_bytes)
            )
            .into_diagnostic()?;
        }
    }

    if !report.top_countries.is_empty() {
        writeln!(
            out,
            "\n== Top Countries ({}) ==",
            report.top_countries.len()
        )
        .into_diagnostic()?;
        for cc in &report.top_countries {
            writeln!(
                out,
                "  {:<8} RX {:>12} | TX {:>12} | Total {:>12}",
                cc.country_code,
                format_bytes(cc.rx_bytes),
                format_bytes(cc.tx_bytes),
                format_bytes(cc.total_bytes)
            )
            .into_diagnostic()?;
        }
    }

    if !report.top_asns.is_empty() {
        writeln!(out, "\n== Top ASNs ({}) ==", report.top_asns.len()).into_diagnostic()?;
        for asn in &report.top_asns {
            let asn_label = asn
                .asn
                .map(|n| format!("AS{n}"))
                .unwrap_or_else(|| "AS?".to_string());
            writeln!(
                out,
                "  {:<10} {:<28} Total {:>12}",
                asn_label,
                pad_display(&asn.asn_org, 28),
                format_bytes(asn.total_bytes)
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}

fn format_severity(sev: AlertSeverity) -> &'static str {
    match sev {
        AlertSeverity::Info => "Info",
        AlertSeverity::Warning => "Warning",
        AlertSeverity::Critical => "Critical",
    }
}

fn write_anomalies_human(
    out: &mut dyn Write,
    alerts: &[NetworkAnomalyAlert],
) -> miette::Result<()> {
    writeln!(out, "Network Anomaly Alerts ({})", alerts.len()).into_diagnostic()?;
    if alerts.is_empty() {
        writeln!(out, "(no network anomalies detected)").into_diagnostic()?;
        return Ok(());
    }

    for alert in alerts {
        let silent_tag = if alert.suppressed_by_silent_mode {
            " [SilentSuppressed]"
        } else {
            ""
        };
        writeln!(
            out,
            "  [{}]{} {:?}: {} — {}",
            format_severity(alert.severity),
            silent_tag,
            alert.kind,
            alert.title,
            alert.detail
        )
        .into_diagnostic()?;
    }

    Ok(())
}

fn write_pcap_inspect_human(out: &mut dyn Write, report: &PcapInspectReport) -> miette::Result<()> {
    writeln!(
        out,
        "PCAP Inspect: magic={} v{}.{} snaplen={} linktype={} packets={} size={} truncated={}",
        report.magic,
        report.version_major,
        report.version_minor,
        report.snaplen,
        report.linktype,
        report.packet_count,
        format_bytes(report.total_bytes),
        report.truncated
    )
    .into_diagnostic()?;

    if report.packets.is_empty() {
        writeln!(out, "(no packet records)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<14} {:>8} {:<8} {:<22} {:<22}",
        "TIMESTAMP", "LEN", "PROTO", "SRC", "DST"
    )
    .into_diagnostic()?;
    for pkt in &report.packets {
        let src = match (&pkt.src_ip, pkt.src_port) {
            (Some(ip), Some(port)) => format!("{ip}:{port}"),
            (Some(ip), None) => ip.clone(),
            _ => "-".to_string(),
        };
        let dst = match (&pkt.dst_ip, pkt.dst_port) {
            (Some(ip), Some(port)) => format!("{ip}:{port}"),
            (Some(ip), None) => ip.clone(),
            _ => "-".to_string(),
        };
        writeln!(
            out,
            "{}.{:06} {:>8} {:<8} {} {}",
            pkt.ts_sec,
            pkt.ts_usec,
            pkt.incl_len,
            pkt.protocol.as_deref().unwrap_or("-"),
            pad_display(&src, 22),
            pad_display(&dst, 22)
        )
        .into_diagnostic()?;
    }

    Ok(())
}
