use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::monitor::{
    SmartDegradationVelocity, SmartExtendedDiagnostics, SmartHealthGrade, SmartPredictiveReport,
    SmartProtocol, SmartStoryReport, SmartTrendDelta, SsdTrimAndBenchmarkReport,
};
use broomie_core::recovery::{
    DestinationCheck, EmergencyEvacuationSummary, SurfaceScanOptions, SurfaceScanReport,
};
use broomie_core::storage::SmartHistorySampleRecord;
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::{SmartArgs, SmartSubcommand};
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command};
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, cli_tr_plural_fmt, format_bytes, format_number, pad_display,
    write_json,
};

/// Predictive S.M.A.R.T. health and trend payload emitted by `broomie smart`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartOutput {
    pub reports: Vec<SmartPredictiveReport>,
    pub trends: Vec<SmartTrendDelta>,
}

/// Output emitted by `broomie smart rma-bundle`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RmaBundleExportOutput {
    pub out_path: PathBuf,
    pub device_count: usize,
}

/// Output emitted by `broomie smart history`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartHistoryOutput {
    pub samples: Vec<SmartHistorySampleRecord>,
    pub velocities: Vec<SmartDegradationVelocity>,
    pub extended: Vec<SmartExtendedDiagnostics>,
}

/// Dispatches `broomie smart [story | trim-bench | rma-bundle | evacuate | history | surface-scan]`.
pub async fn run_smart(
    args: SmartArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        None => run_smart_predictive(json, backend, out).await,
        Some(SmartSubcommand::Story { device }) => {
            run_smart_story(device, json, backend, out).await
        }
        Some(SmartSubcommand::TrimBench {
            device,
            benchmark_dir,
        }) => run_smart_trim_bench(device, benchmark_dir, json, backend, out).await,
        Some(SmartSubcommand::RmaBundle { out_path, device }) => {
            run_smart_rma_bundle(out_path, device, json, backend, out).await
        }
        Some(SmartSubcommand::Evacuate {
            source,
            dest,
            device,
            allow_unknown_dest,
            include_disk_image_fallback,
            dry_run,
            yes,
        }) => {
            run_smart_evacuate(
                source,
                dest,
                device,
                allow_unknown_dest,
                include_disk_image_fallback,
                dry_run,
                yes,
                json,
                backend,
                confirm,
                out,
            )
            .await
        }
        Some(SmartSubcommand::History { device, limit }) => {
            run_smart_history(device, limit, json, backend, out).await
        }
        Some(SmartSubcommand::SurfaceScan {
            source,
            chunk_bytes,
            bins,
            max_bytes,
            start_offset,
        }) => {
            run_smart_surface_scan(
                source,
                chunk_bytes,
                bins,
                max_bytes,
                start_offset,
                json,
                backend,
                out,
            )
            .await
        }
    }
}

async fn run_smart_predictive(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::SamplePredictiveSmart).await?;
    let (reports, trends) = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::PredictiveSmartReady { reports, trends } => Some((reports, trends)),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "PredictiveSmartReady")],
                )
            )
        })?;

    let payload = SmartOutput { reports, trends };
    if json {
        return write_json(out, &payload);
    }

    write_smart_human(out, &payload)
}

async fn run_smart_story(
    device_id: Option<String>,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(
        backend,
        CoreCommand::ProbeSmartStoryAndBenchmark {
            device_id,
            run_benchmark: false,
            benchmark_dir: None,
        },
    )
    .await?;
    let mut stories: Option<Vec<SmartStoryReport>> = None;
    let mut alerts = Vec::new();
    for ev in events {
        match ev {
            CoreEvent::SmartStoryAndBenchmarkReady { stories: s, .. } => stories = Some(s),
            CoreEvent::SmartFailureTransitionAlert {
                device_id,
                previous_grade,
                new_grade,
                reasons,
            } => alerts.push((device_id, previous_grade, new_grade, reasons)),
            _ => {}
        }
    }
    let stories = stories.ok_or_else(|| {
        miette!(
            "{}",
            cli_tr_fmt(
                "cli.common.missing_backend_event",
                &[("event", "SmartStoryAndBenchmarkReady")],
            )
        )
    })?;

    if json {
        return write_json(out, &stories);
    }

    for (dev, prev, next, reasons) in alerts {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.smart.grade_degraded_alert",
                &[
                    ("dev", &dev),
                    ("prev", format_smart_grade(prev)),
                    ("next", format_smart_grade(next)),
                    ("reasons", &reasons.join("; ")),
                ],
            )
        )
        .into_diagnostic()?;
    }
    write_smart_story_human(out, &stories)
}

async fn run_smart_trim_bench(
    device_id: Option<String>,
    benchmark_dir: Option<PathBuf>,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let resolved_dir = benchmark_dir.map(resolve_cwd_path).transpose()?;
    // Passing `run_benchmark: true` ensures backend always produces `SsdTrimAndBenchmarkReport`
    // even when `device_id` is None; without `benchmark_dir`, `RealCoreBackend` performs a
    // strictly read-only TRIM probe without writing scratch files.
    let run_benchmark = resolved_dir.is_some() || device_id.is_none();
    let events = run_command(
        backend,
        CoreCommand::ProbeSmartStoryAndBenchmark {
            device_id,
            run_benchmark,
            benchmark_dir: resolved_dir,
        },
    )
    .await?;
    let benchmark: SsdTrimAndBenchmarkReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SmartStoryAndBenchmarkReady { benchmark, .. } => benchmark,
            _ => None,
        })
        .ok_or_else(|| miette!("{}", cli_tr("cli.telemetry.missing_trim_report")))?;

    if json {
        return write_json(out, &benchmark);
    }
    write_trim_bench_human(out, &benchmark)
}

async fn run_smart_rma_bundle(
    raw_out_path: PathBuf,
    device_id: Option<String>,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let out_path = resolve_cwd_path(raw_out_path)?;
    let events = run_command(
        backend,
        CoreCommand::ExportRmaDiagnosticBundle {
            out_path,
            device_id,
        },
    )
    .await?;
    let payload = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::RmaDiagnosticBundleExported {
                out_path,
                device_count,
            } => Some(RmaBundleExportOutput {
                out_path,
                device_count,
            }),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "RmaDiagnosticBundleExported")],
                )
            )
        })?;

    if json {
        return write_json(out, &payload);
    }
    let drives_str = cli_tr_plural_fmt("cli.unit.drives", payload.device_count, &[]);
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.smart.rma_exported",
            &[
                ("path", &payload.out_path.display().to_string()),
                ("drives", &drives_str),
            ],
        )
    )
    .into_diagnostic()?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_smart_evacuate(
    raw_source: PathBuf,
    raw_dest: PathBuf,
    device_id: Option<String>,
    allow_unknown_dest: bool,
    include_disk_image_fallback: bool,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let source_mount = resolve_cwd_path(raw_source)?;
    let dest_dir = resolve_cwd_path(raw_dest)?;
    let dev_id = device_id.unwrap_or_else(|| "auto".to_string());

    let plan_events = run_command(
        backend,
        CoreCommand::PlanEmergencyEvacuation {
            device_id: dev_id,
            source_mount,
            dest_dir: Some(dest_dir.clone()),
        },
    )
    .await?;
    let plan = plan_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::EmergencyEvacuationPlanReady(p) => Some(*p),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "EmergencyEvacuationPlanReady")],
                )
            )
        })?;

    if matches!(
        plan.destination_check,
        Some(DestinationCheck::SameDrive { .. })
    ) {
        return Err(miette!(
            "{}",
            cli_tr_fmt(
                "cli.smart.refused_same_drive",
                &[
                    ("dest", &dest_dir.display().to_string()),
                    ("src", &plan.source_mount.display().to_string()),
                ],
            )
        ));
    }

    if !dry_run && !yes {
        let files_str = cli_tr_plural_fmt("cli.unit.files", plan.items.len(), &[]);
        let prompt = cli_tr_fmt(
            "cli.smart.evacuate_prompt",
            &[
                ("files", &files_str),
                ("bytes", &format_bytes(plan.total_bytes)),
                ("crit", &format_number(plan.critical_count)),
                ("docs", &format_number(plan.documents_count)),
                ("src", &plan.source_mount.display().to_string()),
                ("dest", &dest_dir.display().to_string()),
            ],
        );
        if !confirm.confirm_action(&prompt, cli_tr("cli.smart.evacuate_action"))? {
            return Err(CliExitError::cancelled(cli_tr("cli.smart.evacuate_aborted")).into());
        }
    }

    let exec_events = run_command(
        backend,
        CoreCommand::ExecuteEmergencyEvacuation {
            plan: Box::new(plan),
            dest_dir,
            allow_unknown_destination: allow_unknown_dest,
            include_disk_image_fallback,
            dry_run,
        },
    )
    .await?;
    let summary: EmergencyEvacuationSummary = exec_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::EmergencyEvacuationCompleted(s) => Some(*s),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "EmergencyEvacuationCompleted")],
                )
            )
        })?;

    if json {
        return write_json(out, &summary);
    }
    write_evacuation_human(out, &summary)
}

fn format_smart_protocol(proto: SmartProtocol) -> &'static str {
    match proto {
        SmartProtocol::Nvme => "NVMe",
        SmartProtocol::Sata => "SATA",
        SmartProtocol::Sas => "SAS",
        SmartProtocol::Unknown => cli_tr("monitor.smart_unknown"),
    }
}

fn format_smart_grade(grade: SmartHealthGrade) -> &'static str {
    match grade {
        SmartHealthGrade::Healthy => cli_tr("cli.smart.grade_healthy"),
        SmartHealthGrade::Warning => cli_tr("cli.smart.grade_warning"),
        SmartHealthGrade::Failing => cli_tr("cli.smart.grade_failing"),
        SmartHealthGrade::Unknown => cli_tr("monitor.smart_unknown"),
    }
}

fn fmt_opt_u64(val: Option<u64>) -> String {
    val.map_or_else(|| "-".to_string(), |v| v.to_string())
}

fn write_smart_human(out: &mut dyn Write, payload: &SmartOutput) -> miette::Result<()> {
    let drives_str = cli_tr_plural_fmt("cli.unit.drives", payload.reports.len(), &[]);
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.smart.predictive_title", &[("drives", &drives_str)])
    )
    .into_diagnostic()?;

    if payload.reports.is_empty() {
        writeln!(out, "{}", cli_tr("cli.smart.no_drives")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {} {} {} {:>5} {:>5} {:>7} {:>7} {:>7} {:>7} {:>7} {:>9}  {}",
        pad_display(cli_tr("cli.smart.col_device"), 16),
        pad_display(cli_tr("cli.smart.col_model"), 24),
        pad_display(cli_tr("cli.smart.col_proto"), 8),
        pad_display(cli_tr("cli.smart.col_grade"), 10),
        cli_tr("cli.smart.col_temp"),
        cli_tr("cli.smart.col_wear"),
        cli_tr("cli.smart.col_realloc"),
        cli_tr("cli.smart.col_uncorr"),
        cli_tr("cli.smart.col_tmout"),
        cli_tr("cli.smart.col_pend"),
        cli_tr("cli.smart.col_offline"),
        cli_tr("cli.smart.col_nvme_err"),
        cli_tr("cli.smart.col_trend"),
    )
    .into_diagnostic()?;

    for (idx, r) in payload.reports.iter().enumerate() {
        let temp = r
            .temperature_c
            .map_or_else(|| "-".to_string(), |t| format!("{t}C"));
        let wear = r
            .wear_percent
            .map_or_else(|| "-".to_string(), |w| format!("{w}%"));
        let trend = payload
            .trends
            .get(idx)
            .map(|t| t.summary.as_str())
            .unwrap_or("-");

        writeln!(
            out,
            "{} {} {} {} {:>5} {:>5} {:>7} {:>7} {:>7} {:>7} {:>7} {:>9}  {}",
            pad_display(&r.device_id, 16),
            pad_display(&r.model, 24),
            pad_display(format_smart_protocol(r.protocol), 8),
            pad_display(format_smart_grade(r.grade), 10),
            temp,
            wear,
            fmt_opt_u64(r.reallocated_sectors),
            fmt_opt_u64(r.reported_uncorrect),
            fmt_opt_u64(r.command_timeouts),
            fmt_opt_u64(r.pending_sectors),
            fmt_opt_u64(r.uncorrectable_sectors),
            fmt_opt_u64(r.nvme_media_errors),
            trend
        )
        .into_diagnostic()?;

        if let (Some(warn), Some(spare)) = (r.nvme_critical_warning, r.nvme_available_spare) {
            writeln!(
                out,
                "  NVMe: critical_warning=0x{warn:02x}, available_spare={spare}%"
            )
            .into_diagnostic()?;
        }

        for reason in &r.reasons {
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.smart.reason_line", &[("reason", reason)])
            )
            .into_diagnostic()?;
        }

        if r.recommend_image_first {
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.smart.warn_image_first", &[("dev", &r.device_id)])
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}

fn write_smart_story_human(
    out: &mut dyn Write,
    stories: &[SmartStoryReport],
) -> miette::Result<()> {
    let drives_str = cli_tr_plural_fmt("cli.unit.drives", stories.len(), &[]);
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.smart.story_title", &[("drives", &drives_str)])
    )
    .into_diagnostic()?;
    if stories.is_empty() {
        writeln!(out, "{}", cli_tr("cli.smart.no_drives")).into_diagnostic()?;
        return Ok(());
    }
    for s in stories {
        let wear_str = s
            .wear_percent
            .map_or_else(|| "n/a".to_string(), |w| format!("{w}%"));
        let poh_str = s
            .power_on_hours
            .map_or_else(|| "n/a".to_string(), |h| format!("{h}h"));
        let tbw_str = s
            .tbw_written_tb
            .map_or_else(|| "n/a".to_string(), |tb| format!("{tb:.2} TB"));
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.smart.story_header",
                &[
                    ("dev", &s.device_id),
                    ("model", &s.model),
                    ("grade", format_smart_grade(s.grade)),
                    ("wear", &wear_str),
                    ("poh", &poh_str),
                    ("tbw", &tbw_str),
                    ("life", &s.estimated_lifetime_label),
                ],
            )
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.smart.story_summary", &[("story", &s.summary_story)])
        )
        .into_diagnostic()?;
        for attr in &s.attributes {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.smart.story_attr",
                    &[
                        ("sev", format_smart_grade(attr.severity)),
                        ("name", &attr.name),
                        ("id", &attr.id.to_string()),
                        ("raw", &attr.raw_value),
                        ("meaning", &attr.plain_english_meaning),
                        ("action", &attr.recommended_action),
                    ],
                )
            )
            .into_diagnostic()?;
        }
    }
    Ok(())
}

fn write_trim_bench_human(
    out: &mut dyn Write,
    rep: &SsdTrimAndBenchmarkReport,
) -> miette::Result<()> {
    let trim_label = match rep.trim_supported {
        Some(true) => cli_tr("cli.smart.trim_supported"),
        Some(false) => cli_tr("cli.smart.trim_unsupported"),
        None => cli_tr("monitor.smart_unknown"),
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.smart.trim_header", &[("dev", &rep.device_id)])
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.smart.trim_line",
            &[("label", trim_label), ("detail", &rep.trim_detail)],
        )
    )
    .into_diagnostic()?;
    if let Some(ref dir) = rep.benchmark_dir {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.smart.dir_line", &[("dir", &dir.display().to_string())])
        )
        .into_diagnostic()?;
    }
    if let Some(ref reason) = rep.benchmark_skipped_reason {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.smart.bench_skipped", &[("reason", reason)])
        )
        .into_diagnostic()?;
    } else if let (Some(r), Some(w)) = (
        rep.sequential_read_mb_per_sec,
        rep.sequential_write_mb_per_sec,
    ) {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.smart.bench_line",
                &[("read", &format!("{r:.2}")), ("write", &format!("{w:.2}")),],
            )
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn write_evacuation_human(
    out: &mut dyn Write,
    summary: &EmergencyEvacuationSummary,
) -> miette::Result<()> {
    let mode_tag = if summary.dry_run {
        cli_tr("cli.common.dry_run_tag")
    } else {
        ""
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.smart.evac_header",
            &[
                ("mode_tag", mode_tag),
                ("src", &summary.source_mount.display().to_string()),
                ("dest", &summary.dest_dir.display().to_string()),
                ("dev", &summary.device_id),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.smart.evac_stats",
            &[
                ("copied", &format_number(summary.files_copied)),
                ("skipped", &format_number(summary.files_skipped)),
                ("failed", &format_number(summary.files_failed)),
                ("bytes", &format_bytes(summary.bytes_copied)),
            ],
        )
    )
    .into_diagnostic()?;
    for err in &summary.errors {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.smart.evac_note_err", &[("err", err)])
        )
        .into_diagnostic()?;
    }
    Ok(())
}

async fn run_smart_history(
    device_id: Option<String>,
    limit: usize,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::QuerySmartHistory { device_id, limit }).await?;
    let payload = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SmartHistoryReady {
                samples,
                velocities,
                extended,
            } => Some(SmartHistoryOutput {
                samples,
                velocities,
                extended,
            }),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "SmartHistoryReady")],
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
            "cli.smart.history_header",
            &[
                ("samples", &format_number(payload.samples.len())),
                ("drives", &format_number(payload.velocities.len())),
                ("extended", &format_number(payload.extended.len())),
            ],
        )
    )
    .into_diagnostic()?;

    for vel in &payload.velocities {
        let eta = vel
            .estimated_remaining_days
            .map(|d| format!("{d}d"))
            .unwrap_or_else(|| "-".to_string());
        let wear = vel
            .latest_wear_pct
            .map(|w| format!("{w}%"))
            .unwrap_or_else(|| "-".to_string());
        let temp = vel
            .latest_temp_c
            .map(|t| format!("{t}°C"))
            .unwrap_or_else(|| "-".to_string());
        writeln!(
            out,
            "  {} ({}) · temp {temp} · wear {wear} · ETA {eta}",
            vel.device_id, vel.model,
        )
        .into_diagnostic()?;
    }

    for ext in &payload.extended {
        writeln!(
            out,
            "  [extended] {} · errors={} · selftests={}",
            ext.device_id,
            ext.error_log.total_errors,
            ext.self_test_log.len(),
        )
        .into_diagnostic()?;
        if let Some(ref bridge) = ext.usb_bridge
            && bridge.detected
        {
            writeln!(
                out,
                "    USB bridge hint: {} ({})",
                bridge.remediation_flag.as_deref().unwrap_or("-d sat"),
                bridge.detail
            )
            .into_diagnostic()?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_smart_surface_scan(
    source: PathBuf,
    chunk_bytes: usize,
    bins: usize,
    max_bytes: Option<u64>,
    start_offset: u64,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let source_path = resolve_cwd_path(source)?;
    let options = SurfaceScanOptions {
        chunk_bytes,
        target_bins: bins,
        max_bytes,
        start_offset,
        ..SurfaceScanOptions::default()
    };
    let events = run_command(
        backend,
        CoreCommand::RunSmartSurfaceScan {
            source_path,
            options,
        },
    )
    .await?;

    let report: SurfaceScanReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SmartSurfaceScanReady(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "SmartSurfaceScanReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &report);
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.smart.surface_header",
            &[
                ("source", &report.source_label),
                ("scanned", &format_bytes(report.scanned_bytes)),
                ("total", &format_bytes(report.source_bytes)),
                ("healthy", &format_number(report.healthy_bins)),
                ("moderate", &format_number(report.moderate_bins)),
                ("slow", &format_number(report.slow_weak_bins)),
                ("critical", &format_number(report.critical_bins)),
                ("max_ms", &format!("{:.1}", report.max_latency_ms)),
                ("pauses", &format_number(report.thermal_pauses)),
            ],
        )
    )
    .into_diagnostic()?;
    Ok(())
}
