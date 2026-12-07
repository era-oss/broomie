use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::monitor::{
    SmartHealthGrade, SmartPredictiveReport, SmartProtocol, SmartStoryReport, SmartTrendDelta,
    SsdTrimAndBenchmarkReport,
};
use broomie_core::recovery::{DestinationCheck, EmergencyEvacuationSummary};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::{SmartArgs, SmartSubcommand};
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command};
use crate::output::{format_bytes, pad_display, write_json};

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

/// Dispatches `broomie smart [story | trim-bench | rma-bundle | evacuate]`.
pub async fn run_smart(
    args: SmartArgs,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let json = args.json;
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
        .ok_or_else(|| miette!("backend did not emit PredictiveSmartReady event"))?;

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
    let stories =
        stories.ok_or_else(|| miette!("backend did not emit SmartStoryAndBenchmarkReady event"))?;

    if json {
        return write_json(out, &stories);
    }

    for (dev, prev, next, reasons) in alerts {
        writeln!(
            out,
            "ALERT: `{dev}` SMART grade degraded {prev:?} -> {next:?} ({})",
            reasons.join("; ")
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
        .ok_or_else(|| miette!("backend did not emit SSD TRIM/benchmark report"))?;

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
        .ok_or_else(|| miette!("backend did not emit RmaDiagnosticBundleExported event"))?;

    if json {
        return write_json(out, &payload);
    }
    writeln!(
        out,
        "Exported RMA diagnostic bundle to {} ({} drive(s))",
        payload.out_path.display(),
        payload.device_count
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
        .ok_or_else(|| miette!("backend did not emit EmergencyEvacuationPlanReady event"))?;

    if matches!(
        plan.destination_check,
        Some(DestinationCheck::SameDrive { .. })
    ) {
        return Err(miette!(
            "refused emergency evacuation: destination `{}` is on the same drive as source `{}`",
            dest_dir.display(),
            plan.source_mount.display()
        ));
    }

    if !dry_run && !yes {
        let prompt = format!(
            "Evacuate {} file(s) ({}, critical={}, docs={}) from `{}` to `{}`?",
            plan.items.len(),
            format_bytes(plan.total_bytes),
            plan.critical_count,
            plan.documents_count,
            plan.source_mount.display(),
            dest_dir.display()
        );
        if !confirm.confirm_action(&prompt, "emergency evacuation")? {
            return Err(miette!("emergency evacuation aborted by user"));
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
        .ok_or_else(|| miette!("backend did not emit EmergencyEvacuationCompleted event"))?;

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
        SmartProtocol::Unknown => "Unknown",
    }
}

fn format_smart_grade(grade: SmartHealthGrade) -> &'static str {
    match grade {
        SmartHealthGrade::Healthy => "Healthy",
        SmartHealthGrade::Warning => "Warning",
        SmartHealthGrade::Failing => "FAILING",
        SmartHealthGrade::Unknown => "Unknown",
    }
}

fn fmt_opt_u64(val: Option<u64>) -> String {
    val.map_or_else(|| "-".to_string(), |v| v.to_string())
}

fn write_smart_human(out: &mut dyn Write, payload: &SmartOutput) -> miette::Result<()> {
    writeln!(
        out,
        "Predictive S.M.A.R.T. Health ({} drive(s))",
        payload.reports.len()
    )
    .into_diagnostic()?;

    if payload.reports.is_empty() {
        writeln!(out, "(no S.M.A.R.T.-capable drives detected)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<16} {:<24} {:<6} {:<8} {:>5} {:>5} {:>7} {:>7} {:>7} {:>7} {:>7} {:>9}  TREND",
        "DEVICE",
        "MODEL",
        "PROTO",
        "GRADE",
        "TEMP",
        "WEAR",
        "REALLOC",
        "UNCORR",
        "TMOUT",
        "PEND",
        "OFFLINE",
        "NVME_ERR"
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
            "{} {} {:<6} {:<8} {:>5} {:>5} {:>7} {:>7} {:>7} {:>7} {:>7} {:>9}  {}",
            pad_display(&r.device_id, 16),
            pad_display(&r.model, 24),
            format_smart_protocol(r.protocol),
            format_smart_grade(r.grade),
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
            writeln!(out, "  Reason: {reason}").into_diagnostic()?;
        }

        if r.recommend_image_first {
            writeln!(
                out,
                "  WARNING [IMAGE FIRST]: `{}` shows failing S.M.A.R.T. indicators. Create a byte-to-byte image (`broomie recover image {} --out <separate-drive.img>`) before scanning or attempting recovery.",
                r.device_id, r.device_id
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
    writeln!(out, "DriveDx S.M.A.R.T. Story ({} drive(s))", stories.len()).into_diagnostic()?;
    if stories.is_empty() {
        writeln!(out, "(no S.M.A.R.T.-capable drives detected)").into_diagnostic()?;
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
            "\n{} ({}) — Grade: {} | Wear: {} | POH: {} | TBW: {} | Est. Lifetime: {}",
            s.device_id,
            s.model,
            format_smart_grade(s.grade),
            wear_str,
            poh_str,
            tbw_str,
            s.estimated_lifetime_label
        )
        .into_diagnostic()?;
        writeln!(out, "  Story: {}", s.summary_story).into_diagnostic()?;
        for attr in &s.attributes {
            writeln!(
                out,
                "  - [{}] {} ({}) = {} — {} (Action: {})",
                format_smart_grade(attr.severity),
                attr.name,
                attr.id,
                attr.raw_value,
                attr.plain_english_meaning,
                attr.recommended_action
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
        Some(true) => "Supported / Enabled",
        Some(false) => "Unsupported / Disabled",
        None => "Unknown",
    };
    writeln!(out, "SSD TRIM & Benchmark: {}", rep.device_id).into_diagnostic()?;
    writeln!(out, "  TRIM:   {trim_label} ({})", rep.trim_detail).into_diagnostic()?;
    if let Some(ref dir) = rep.benchmark_dir {
        writeln!(out, "  Dir:    {}", dir.display()).into_diagnostic()?;
    }
    if let Some(ref reason) = rep.benchmark_skipped_reason {
        writeln!(out, "  Bench:  SKIPPED — {reason}").into_diagnostic()?;
    } else if let (Some(r), Some(w)) = (
        rep.sequential_read_mb_per_sec,
        rep.sequential_write_mb_per_sec,
    ) {
        writeln!(
            out,
            "  Bench:  Sequential Read {r:.2} MB/s | Sequential Write {w:.2} MB/s"
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn write_evacuation_human(
    out: &mut dyn Write,
    summary: &EmergencyEvacuationSummary,
) -> miette::Result<()> {
    let mode_tag = if summary.dry_run { " [DRY-RUN]" } else { "" };
    writeln!(
        out,
        "Emergency Pre-Failure Evacuation{mode_tag}: {} -> {} (device: {})",
        summary.source_mount.display(),
        summary.dest_dir.display(),
        summary.device_id
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Files: copied={}, skipped={}, failed={}, bytes={}",
        summary.files_copied,
        summary.files_skipped,
        summary.files_failed,
        format_bytes(summary.bytes_copied)
    )
    .into_diagnostic()?;
    for err in &summary.errors {
        writeln!(out, "  Note/Error: {err}").into_diagnostic()?;
    }
    Ok(())
}
