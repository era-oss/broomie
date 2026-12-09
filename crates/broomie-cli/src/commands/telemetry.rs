use std::io::Write;
use std::sync::Arc;

use broomie_core::monitor::{
    BandwidthCaptureMode, BootPhaseKind, BootPhaseSpan, BootProfileReport, DeepSensorsSnapshot,
    ProcessBandwidthSnapshot, PsiResourceMetrics,
};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};

use broomie_i18n::format_datetime_secs;

use crate::cli::{TelemetryArgs, TelemetrySubcommand};
use crate::commands::run_command;
use crate::output::{
    cli_tr, cli_tr_fmt, current_cli_lang, format_bytes, format_number, pad_display, write_json,
};

const GANTT_BAR_WIDTH: usize = 32;

/// Runs `broomie telemetry <bandwidth|sensors|boot>`.
pub async fn run_telemetry(
    args: TelemetryArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        TelemetrySubcommand::Bandwidth { packet_probe } => {
            let events = run_command(
                backend,
                CoreCommand::SampleProcessBandwidth {
                    enable_packet_probe: packet_probe.then_some(true),
                },
            )
            .await?;
            let snap = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::ProcessBandwidthReady(s) => Some(*s),
                    _ => None,
                })
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "ProcessBandwidthReady")],
                        )
                    )
                })?;

            if json {
                return write_json(out, &snap);
            }
            write_bandwidth_human(out, &snap)
        }
        TelemetrySubcommand::Sensors => {
            let events = run_command(backend, CoreCommand::SampleDeepSensors).await?;
            let snap = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::DeepSensorsReady(s) => Some(*s),
                    _ => None,
                })
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "DeepSensorsReady")],
                        )
                    )
                })?;

            if json {
                return write_json(out, &snap);
            }
            write_deep_sensors_human(out, &snap)
        }
        TelemetrySubcommand::Boot => {
            let events = run_command(backend, CoreCommand::ProfileBootTime).await?;
            let report = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::BootProfileReady(r) => Some(*r),
                    _ => None,
                })
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "BootProfileReady")],
                        )
                    )
                })?;

            if json {
                return write_json(out, &report);
            }
            write_boot_profile_human(out, &report)
        }
    }
}

fn format_capture_mode(mode: BandwidthCaptureMode) -> &'static str {
    match mode {
        BandwidthCaptureMode::KernelZeroDriver => cli_tr("cli.telemetry.mode_kernel"),
        BandwidthCaptureMode::LinuxPacketCapNetRaw => cli_tr("cli.telemetry.mode_cap_net_raw"),
        BandwidthCaptureMode::Unavailable => cli_tr("cli.telemetry.mode_unavailable"),
    }
}

pub(crate) fn write_bandwidth_human(
    out: &mut dyn Write,
    snap: &ProcessBandwidthSnapshot,
) -> miette::Result<()> {
    let ts = format_datetime_secs(current_cli_lang(), snap.captured_at);
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.telemetry.bandwidth_title",
            &[
                ("ts", &ts),
                ("mode", format_capture_mode(snap.capture_mode))
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.telemetry.throughput_line",
            &[
                ("rx", &format_bytes(snap.total_rx_bytes_per_sec)),
                ("tx", &format_bytes(snap.total_tx_bytes_per_sec)),
            ],
        )
    )
    .into_diagnostic()?;
    if let Some(note) = &snap.fallback_note {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.telemetry.note_line", &[("note", note)])
        )
        .into_diagnostic()?;
    }

    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.telemetry.processes_heading",
            &[("count", &format_number(snap.processes.len()))],
        )
    )
    .into_diagnostic()?;
    if snap.processes.is_empty() {
        writeln!(out, "{}", cli_tr("cli.telemetry.processes_empty")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "  {:<8} {} {:>12} {:>12} {:>10} {:>10} {:>7}  {}",
            cli_tr("cli.telemetry.col_pid"),
            pad_display(cli_tr("cli.telemetry.col_process"), 20),
            cli_tr("cli.telemetry.col_rx_s"),
            cli_tr("cli.telemetry.col_tx_s"),
            cli_tr("cli.telemetry.col_rx_total"),
            cli_tr("cli.telemetry.col_tx_total"),
            cli_tr("cli.telemetry.col_sockets"),
            cli_tr("cli.telemetry.col_top_hosts"),
        )
        .into_diagnostic()?;
        for p in &snap.processes {
            let hosts = if p.top_hosts.is_empty() {
                "-".to_string()
            } else {
                p.top_hosts
                    .iter()
                    .take(2)
                    .map(|h| match h.remote_port {
                        Some(port) => format!("{}:{port}", h.remote_host),
                        None => h.remote_host.clone(),
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            writeln!(
                out,
                "  {:<8} {} {:>12} {:>12} {:>10} {:>10} {:>7}  {}",
                p.pid,
                pad_display(&p.process_name, 20),
                format!("{}/s", format_bytes(p.rx_bytes_per_sec)),
                format!("{}/s", format_bytes(p.tx_bytes_per_sec)),
                format_bytes(p.rx_bytes_total),
                format_bytes(p.tx_bytes_total),
                p.active_sockets,
                hosts,
            )
            .into_diagnostic()?;
        }
    }

    if !snap.top_remote_hosts.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.telemetry.top_hosts_heading",
                &[("count", &format_number(snap.top_remote_hosts.len()))],
            )
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "  {} {:>6} {:>12} {:>12} {:>6}",
            pad_display(cli_tr("cli.telemetry.col_host"), 28),
            cli_tr("cli.telemetry.col_port"),
            cli_tr("cli.telemetry.col_rx_s"),
            cli_tr("cli.telemetry.col_tx_s"),
            cli_tr("cli.telemetry.col_conns"),
        )
        .into_diagnostic()?;
        for h in &snap.top_remote_hosts {
            let port_str = h
                .remote_port
                .map_or_else(|| "-".to_string(), |p| p.to_string());
            writeln!(
                out,
                "  {} {:>6} {:>12} {:>12} {:>6}",
                pad_display(&h.remote_host, 28),
                port_str,
                format!("{}/s", format_bytes(h.rx_bytes_per_sec)),
                format!("{}/s", format_bytes(h.tx_bytes_per_sec)),
                h.connections,
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}

fn write_psi_line_human(
    out: &mut dyn Write,
    subsystem: &str,
    metrics: Option<&PsiResourceMetrics>,
) -> miette::Result<()> {
    let Some(m) = metrics else {
        return Ok(());
    };
    if let Some(some) = &m.some {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.telemetry.psi_some",
                &[
                    ("sub", &format!("{subsystem:<6}")),
                    ("a10", &format!("{:.2}", some.avg10)),
                    ("a60", &format!("{:.2}", some.avg60)),
                    ("a300", &format!("{:.2}", some.avg300)),
                    ("total", &some.total_us.to_string()),
                ],
            )
        )
        .into_diagnostic()?;
    }
    if let Some(full) = &m.full {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.telemetry.psi_full",
                &[
                    ("sub", &format!("{subsystem:<6}")),
                    ("a10", &format!("{:.2}", full.avg10)),
                    ("a60", &format!("{:.2}", full.avg60)),
                    ("a300", &format!("{:.2}", full.avg300)),
                    ("total", &full.total_us.to_string()),
                ],
            )
        )
        .into_diagnostic()?;
    }
    Ok(())
}

pub(crate) fn write_deep_sensors_human(
    out: &mut dyn Write,
    snap: &DeepSensorsSnapshot,
) -> miette::Result<()> {
    let ts = format_datetime_secs(current_cli_lang(), snap.captured_at);
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.telemetry.sensors_title",
            &[("platform", &snap.platform), ("ts", &ts)],
        )
    )
    .into_diagnostic()?;

    if let Some(as_s) = &snap.apple_silicon {
        writeln!(out, "{}", cli_tr("cli.telemetry.apple_silicon_heading")).into_diagnostic()?;
        if let Some(model) = &as_s.soc_model {
            writeln!(out, "  SoC: {model}").into_diagnostic()?;
        }
        let fmt_w = |w: Option<f32>| w.map_or_else(|| "-".to_string(), |v| format!("{v:.2}W"));
        let fmt_c = |c: Option<f32>| c.map_or_else(|| "-".to_string(), |v| format!("{v:.1}°C"));
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.telemetry.power_line",
                &[
                    ("pkg", &fmt_w(as_s.package_power_watts)),
                    ("cpu", &fmt_w(as_s.cpu_power_watts)),
                    ("gpu", &fmt_w(as_s.gpu_power_watts)),
                    ("ane", &fmt_w(as_s.ane_power_watts)),
                ],
            )
        )
        .into_diagnostic()?;
        let wear = as_s
            .nvme_percentage_used
            .map(|u| cli_tr_fmt("cli.telemetry.nvme_wear", &[("pct", &u.to_string())]))
            .unwrap_or_default();
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.telemetry.thermals_line",
                &[
                    ("cpu", &fmt_c(as_s.cpu_temp_celsius)),
                    ("gpu", &fmt_c(as_s.gpu_temp_celsius)),
                    ("nvme", &fmt_c(as_s.nvme_temp_celsius)),
                    ("wear", &wear),
                ],
            )
        )
        .into_diagnostic()?;
        if as_s.memory_pressure_level.is_some() || as_s.memory_free_percent.is_some() {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.telemetry.mem_pressure_line",
                    &[
                        (
                            "level",
                            as_s.memory_pressure_level
                                .as_deref()
                                .unwrap_or_else(|| cli_tr("cli.telemetry.mem_pressure_unknown")),
                        ),
                        (
                            "free",
                            &as_s
                                .memory_free_percent
                                .map_or_else(|| "-".to_string(), |p| format!("{p:.1}%")),
                        ),
                    ],
                )
            )
            .into_diagnostic()?;
        }
        for z in &as_s.thermal_zones {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.telemetry.zone_line",
                    &[("label", &z.label), ("temp", &format!("{:.1}", z.celsius))],
                )
            )
            .into_diagnostic()?;
        }
    }

    if let Some(psi) = &snap.linux_psi {
        writeln!(out, "{}", cli_tr("cli.telemetry.psi_heading")).into_diagnostic()?;
        write_psi_line_human(out, "CPU", psi.cpu.as_ref())?;
        write_psi_line_human(out, "I/O", psi.io.as_ref())?;
        write_psi_line_human(out, "Memory", psi.memory.as_ref())?;
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.telemetry.gpu_heading",
            &[("count", &format_number(snap.gpus.len()))],
        )
    )
    .into_diagnostic()?;
    if snap.gpus.is_empty() {
        writeln!(out, "{}", cli_tr("cli.telemetry.gpu_empty")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "  {} {} {:>7} {} {:>7}",
            pad_display(cli_tr("cli.telemetry.col_card"), 10),
            pad_display(cli_tr("cli.telemetry.col_vendor"), 10),
            cli_tr("cli.telemetry.col_busy"),
            pad_display(cli_tr("cli.telemetry.col_vram"), 24),
            cli_tr("cli.telemetry.col_temp"),
        )
        .into_diagnostic()?;
        for gpu in &snap.gpus {
            let busy = gpu
                .busy_percent
                .map_or_else(|| "-".to_string(), |b| format!("{b:.1}%"));
            let vram = match (gpu.vram_used_bytes, gpu.vram_total_bytes) {
                (Some(u), Some(t)) => format!("{} / {}", format_bytes(u), format_bytes(t)),
                (Some(u), None) => format_bytes(u),
                _ => "-".to_string(),
            };
            let temp = gpu
                .temp_celsius
                .map_or_else(|| "-".to_string(), |c| format!("{c:.1}°C"));
            writeln!(
                out,
                "  {} {} {:>7} {} {:>7}",
                pad_display(&gpu.card, 10),
                pad_display(&gpu.vendor, 10),
                busy,
                pad_display(&vram, 24),
                temp
            )
            .into_diagnostic()?;
        }
    }

    if !snap.process_gpu_usage.is_empty() {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.telemetry.gpu_proc_heading",
                &[("count", &format_number(snap.process_gpu_usage.len()))],
            )
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "  {:<8} {} {} {} {:>10} {:>10} {:>10}",
            cli_tr("cli.telemetry.col_pid"),
            pad_display(cli_tr("cli.telemetry.col_process"), 20),
            pad_display(cli_tr("cli.telemetry.col_driver"), 10),
            pad_display(cli_tr("cli.telemetry.col_engine"), 10),
            cli_tr("cli.telemetry.col_vram"),
            cli_tr("cli.telemetry.col_gtt"),
            cli_tr("cli.telemetry.col_busy"),
        )
        .into_diagnostic()?;
        for pg in &snap.process_gpu_usage {
            let busy_ms = pg.busy_ns as f64 / 1_000_000.0;
            writeln!(
                out,
                "  {:<8} {} {} {} {:>10} {:>10} {:>8.1}ms",
                pg.pid,
                pad_display(&pg.process_name, 20),
                pad_display(&pg.driver, 10),
                pad_display(&pg.engine, 10),
                format_bytes(pg.vram_bytes),
                format_bytes(pg.gtt_bytes),
                busy_ms,
            )
            .into_diagnostic()?;
        }
    }

    for note in &snap.notes {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.telemetry.note_line", &[("note", note)])
        )
        .into_diagnostic()?;
    }

    Ok(())
}

fn format_duration_ms(ms: u64) -> String {
    if ms >= 1000 {
        format!("{:.2}s ({ms}ms)", ms as f64 / 1000.0)
    } else {
        format!("{ms}ms")
    }
}

fn format_boot_kind(kind: BootPhaseKind) -> &'static str {
    match kind {
        BootPhaseKind::Firmware => cli_tr("cli.telemetry.boot_firmware"),
        BootPhaseKind::Bootloader => cli_tr("cli.telemetry.boot_bootloader"),
        BootPhaseKind::Kernel => cli_tr("cli.telemetry.boot_kernel"),
        BootPhaseKind::Initrd => cli_tr("cli.telemetry.boot_initrd"),
        BootPhaseKind::Userspace => cli_tr("cli.telemetry.boot_userspace"),
        BootPhaseKind::Service => cli_tr("cli.telemetry.boot_service"),
        BootPhaseKind::Graphical => cli_tr("cli.telemetry.boot_graphical"),
        BootPhaseKind::Other => cli_tr("cli.telemetry.boot_other"),
    }
}

fn render_gantt_bar(span: &BootPhaseSpan, total_ms: u64) -> String {
    let denom = total_ms.max(1) as f64;
    let start_col = ((span.start_ms as f64 / denom) * GANTT_BAR_WIDTH as f64).floor() as usize;
    let start_col = start_col.min(GANTT_BAR_WIDTH.saturating_sub(1));
    let span_cols = ((span.duration_ms as f64 / denom) * GANTT_BAR_WIDTH as f64).ceil() as usize;
    let width = if span.duration_ms > 0 {
        span_cols.max(1)
    } else {
        0
    };
    let end_col = (start_col + width).min(GANTT_BAR_WIDTH);
    let fill = if span.is_critical_path { '#' } else { '=' };

    let mut bar = String::with_capacity(GANTT_BAR_WIDTH + 2);
    bar.push('[');
    for col in 0..GANTT_BAR_WIDTH {
        if col >= start_col && col < end_col {
            bar.push(fill);
        } else {
            bar.push(' ');
        }
    }
    bar.push(']');
    bar
}

pub(crate) fn write_boot_profile_human(
    out: &mut dyn Write,
    report: &BootProfileReport,
) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.telemetry.boot_title",
            &[
                ("platform", &report.platform),
                ("total", &format_duration_ms(report.total_boot_ms)),
            ],
        )
    )
    .into_diagnostic()?;

    let fmt_opt_ms = |v: Option<u64>| v.map_or_else(|| "-".to_string(), format_duration_ms);
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.telemetry.boot_stages",
            &[
                ("fw", &fmt_opt_ms(report.firmware_ms)),
                ("loader", &fmt_opt_ms(report.loader_ms)),
                ("kernel", &fmt_opt_ms(report.kernel_ms)),
                ("userspace", &fmt_opt_ms(report.userspace_ms)),
            ],
        )
    )
    .into_diagnostic()?;

    if !report.phases.is_empty() {
        writeln!(out, "{}", cli_tr("cli.telemetry.boot_gantt_heading")).into_diagnostic()?;
        for span in &report.phases {
            let crit = if span.is_critical_path { "*" } else { " " };
            let bar = render_gantt_bar(span, report.total_boot_ms);
            writeln!(
                out,
                "  {crit} {} {} {} {:>10} (+{}ms)",
                pad_display(&span.name, 14),
                bar,
                pad_display(format_boot_kind(span.kind), 18),
                format_duration_ms(span.duration_ms),
                span.start_ms,
            )
            .into_diagnostic()?;
        }
    }

    if !report.slowest_services.is_empty() {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.telemetry.slowest_services_heading",
                &[("count", &format_number(report.slowest_services.len()))],
            )
        )
        .into_diagnostic()?;
        for svc in &report.slowest_services {
            let crit = if svc.is_critical_path {
                cli_tr("cli.telemetry.boot_critical_tag")
            } else {
                ""
            };
            writeln!(
                out,
                "  {:>12}  {}{}",
                format_duration_ms(svc.duration_ms),
                svc.name,
                crit
            )
            .into_diagnostic()?;
        }
    }

    if !report.critical_chain.is_empty() {
        writeln!(out, "{}", cli_tr("cli.telemetry.critical_chain_heading")).into_diagnostic()?;
        for line in &report.critical_chain {
            writeln!(out, "  {line}").into_diagnostic()?;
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
