use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::monitor::{
    AlertSeverity, EcmpProbeConfig, EcmpTracerouteReport, NetworkAnomalyAlert, NetworkAnomalyKind,
    NetworkTimelineReport, PcapInspectReport,
};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use broomie_i18n::format_datetime;
use miette::{IntoDiagnostic, miette};
use serde::Serialize;

use crate::cli::{NetworkArgs, NetworkSubcommand};
use crate::commands::{resolve_cwd_path, run_command};
use crate::output::{
    cli_tr, cli_tr_fmt, current_cli_lang, format_bytes, format_number, pad_display, write_json,
};

#[derive(Debug, Clone, Serialize)]
struct PcapExportOutput {
    out_path: PathBuf,
    packet_count: usize,
    bytes_written: u64,
}

/// Dispatches `broomie network <timeline|anomalies|pcap-export|pcap-inspect|ecmp>`.
pub async fn run_network(
    args: NetworkArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "NetworkTimelineReady")],
                )
            )
        })?;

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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "NetworkAnomaliesReady")],
                )
            )
        })?;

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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "NetworkPcapExported")],
                )
            )
        })?;

    if json {
        return write_json(out, &payload);
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.network.pcap_exported",
            &[
                ("path", &payload.out_path.display().to_string()),
                ("packets", &format_number(payload.packet_count)),
                ("bytes", &format_bytes(payload.bytes_written)),
            ],
        )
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "NetworkPcapInspected")],
                )
            )
        })?;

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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "EcmpTracerouteReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &report);
    }
    write_ecmp_human(out, &report)
}

fn write_ecmp_human(out: &mut dyn Write, report: &EcmpTracerouteReport) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.network.ecmp_header",
            &[
                ("target", &report.target),
                ("tool", &report.tool_used),
                ("flows", &report.flows_probed.to_string()),
                ("paths", &format_number(report.distinct_path_count)),
                ("detected", &report.ecmp_detected.to_string()),
            ],
        )
    )
    .into_diagnostic()?;

    if !report.divergent_hops.is_empty() {
        let hops_list: Vec<String> = report.divergent_hops.iter().map(u8::to_string).collect();
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.network.divergent_hops",
                &[("hops", &hops_list.join(", "))]
            )
        )
        .into_diagnostic()?;
    }

    if report.hops.is_empty() {
        writeln!(out, "{}", cli_tr("cli.network.no_hops")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "\n{:<4} {} {:<8} {:>9} {:>6}  {}",
            cli_tr("cli.network.col_ttl"),
            pad_display(cli_tr("cli.network.col_ecmp"), 6),
            cli_tr("cli.network.col_avg_rtt"),
            cli_tr("cli.network.col_minmax"),
            cli_tr("cli.network.col_loss"),
            cli_tr("cli.network.col_responders"),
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
            let ecmp_flag = if hop.is_divergent {
                cli_tr("cli.network.ecmp_yes")
            } else {
                cli_tr("cli.common.no")
            };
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
                "{:<4} {} {:<8} {:>9} {:>6}  {}{}",
                hop.hop_ttl,
                pad_display(ecmp_flag, 6),
                avg,
                minmax,
                hop.lost_flows,
                resp,
                asn_suffix
            )
            .into_diagnostic()?;
        }
    }

    if !report.flow_paths.is_empty() {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.network.flow_paths_heading",
                &[("count", &format_number(report.flow_paths.len()))],
            )
        )
        .into_diagnostic()?;
        for fp in &report.flow_paths {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.network.flow_path_line",
                    &[("id", &fp.flow_id.to_string()), ("sig", &fp.path_signature)],
                )
            )
            .into_diagnostic()?;
        }
    }

    for note in &report.notes {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.telemetry.note_line", &[("note", note)])
        )
        .into_diagnostic()?;
    }

    Ok(())
}

fn write_timeline_human(out: &mut dyn Write, report: &NetworkTimelineReport) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.network.timeline_header",
            &[
                ("window", &report.since_hours.to_string()),
                ("bucket", &report.bucket_secs.to_string()),
                ("records", &format_number(report.record_count)),
                ("rx", &format_bytes(report.total_rx_bytes)),
                ("tx", &format_bytes(report.total_tx_bytes)),
            ],
        )
    )
    .into_diagnostic()?;

    if report.buckets.is_empty() {
        writeln!(out, "{}", cli_tr("cli.network.timeline_empty")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.network.buckets_heading",
                &[("count", &format_number(report.buckets.len()))],
            )
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "{} {:>12} {:>12} {:>12} {:>7}",
            pad_display(cli_tr("cli.network.col_bucket_start"), 22),
            cli_tr("cli.network.col_rx"),
            cli_tr("cli.network.col_tx"),
            cli_tr("cli.network.col_total"),
            cli_tr("cli.network.col_flows"),
        )
        .into_diagnostic()?;
        let lang = current_cli_lang();
        for b in &report.buckets {
            writeln!(
                out,
                "{:<22} {:>12} {:>12} {:>12} {:>7}",
                format_datetime(lang, b.bucket_start),
                format_bytes(b.rx_bytes),
                format_bytes(b.tx_bytes),
                format_bytes(b.total_bytes),
                format_number(b.flow_count)
            )
            .into_diagnostic()?;
        }
    }

    if !report.top_apps.is_empty() {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.network.top_apps_heading",
                &[("count", &format_number(report.top_apps.len()))],
            )
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "{} {} {:>12} {:>12}",
            pad_display(cli_tr("cli.network.col_app_group"), 24),
            pad_display(cli_tr("cli.network.col_process"), 18),
            cli_tr("cli.network.col_rx"),
            cli_tr("cli.network.col_tx"),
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
            "{}",
            cli_tr_fmt(
                "cli.network.top_countries_heading",
                &[("count", &format_number(report.top_countries.len()))],
            )
        )
        .into_diagnostic()?;
        for cc in &report.top_countries {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.network.country_line",
                    &[
                        ("code", &format!("{:<8}", cc.country_code)),
                        ("rx", &format!("{:>12}", format_bytes(cc.rx_bytes))),
                        ("tx", &format!("{:>12}", format_bytes(cc.tx_bytes))),
                        ("total", &format!("{:>12}", format_bytes(cc.total_bytes))),
                    ],
                )
            )
            .into_diagnostic()?;
        }
    }

    if !report.top_asns.is_empty() {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.network.top_asns_heading",
                &[("count", &format_number(report.top_asns.len()))],
            )
        )
        .into_diagnostic()?;
        for asn in &report.top_asns {
            let asn_label = asn
                .asn
                .map(|n| format!("AS{n}"))
                .unwrap_or_else(|| "AS?".to_string());
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.network.asn_line",
                    &[
                        ("asn", &format!("{asn_label:<10}")),
                        ("org", &pad_display(&asn.asn_org, 28)),
                        ("total", &format!("{:>12}", format_bytes(asn.total_bytes))),
                    ],
                )
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}

fn format_severity(sev: AlertSeverity) -> &'static str {
    match sev {
        AlertSeverity::Info => cli_tr("cli.common.sev_info"),
        AlertSeverity::Warning => cli_tr("cli.common.sev_warning"),
        AlertSeverity::Critical => cli_tr("cli.common.sev_critical"),
    }
}

fn format_anomaly_kind(kind: NetworkAnomalyKind) -> &'static str {
    match kind {
        NetworkAnomalyKind::FirstSeenBinaryOutbound => cli_tr("cli.network.kind_first_seen_binary"),
        NetworkAnomalyKind::WifiEvilTwinOrDowngrade => cli_tr("cli.network.kind_wifi_evil_twin"),
        NetworkAnomalyKind::NewLanDevice => cli_tr("cli.network.kind_new_lan_device"),
    }
}

fn write_anomalies_human(
    out: &mut dyn Write,
    alerts: &[NetworkAnomalyAlert],
) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.network.anomalies_header",
            &[("count", &format_number(alerts.len()))],
        )
    )
    .into_diagnostic()?;
    if alerts.is_empty() {
        writeln!(out, "{}", cli_tr("cli.network.anomalies_empty")).into_diagnostic()?;
        return Ok(());
    }

    for alert in alerts {
        let silent_tag = if alert.suppressed_by_silent_mode {
            cli_tr("cli.network.silent_suppressed")
        } else {
            ""
        };
        writeln!(
            out,
            "  [{}]{} {}: {} — {}",
            format_severity(alert.severity),
            silent_tag,
            format_anomaly_kind(alert.kind),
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
        "{}",
        cli_tr_fmt(
            "cli.network.pcap_inspect_header",
            &[
                ("magic", &report.magic),
                ("maj", &report.version_major.to_string()),
                ("min", &report.version_minor.to_string()),
                ("snap", &report.snaplen.to_string()),
                ("link", &report.linktype.to_string()),
                ("packets", &format_number(report.packet_count)),
                ("size", &format_bytes(report.total_bytes)),
                ("truncated", &report.truncated.to_string()),
            ],
        )
    )
    .into_diagnostic()?;

    if report.packets.is_empty() {
        writeln!(out, "{}", cli_tr("cli.network.pcap_empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {:>8} {:<8} {:<22} {:<22}",
        pad_display(cli_tr("cli.network.col_timestamp"), 14),
        cli_tr("cli.network.col_len"),
        cli_tr("cli.network.col_proto"),
        cli_tr("cli.network.col_src"),
        cli_tr("cli.network.col_dst"),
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
