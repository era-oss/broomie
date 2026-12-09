use std::io::Write;
use std::sync::Arc;

use broomie_core::platform::{ElevationCredential, PlatformProfile, PrivilegeLevel};
use broomie_core::{
    CoreBackend, CoreCommand, CoreEvent, OptimizationAction, OptimizationApplyResult,
    OptimizationOutcome, OptimizationRecommendation, OptimizationReport, WslVhdxCompactReport,
};
use miette::{IntoDiagnostic, miette};

use crate::cli::{OptimizeApplyArgs, OptimizeArgs, OptimizeSubcommand, OptimizeWslCompactArgs};
use crate::commands::{
    ConfirmPolicy, ElevationAttempt, ElevationRetryConfig, ElevationRetryOutcome, PasswordPolicy,
    execute_with_elevation_retries, run_command, run_command_core,
};
use crate::output::{CliExitError, format_bytes, write_json};

/// Builds a human- and JSON-friendly dry-run detail string, enriching Arch Pacman cache rules
/// with live read-only (`paccache -dk1` / `-duk0`, sudo-free) counts when available.
pub(crate) fn format_optimize_dry_run_detail(
    rec_id: &str,
    evidence: &[String],
    cmd_display: &str,
    preview: Option<&broomie_core::PaccacheDryRunSummary>,
) -> String {
    if rec_id == "opt.system.paccache_keep1" || rec_id == "opt.system.paccache_uninstalled" {
        let flag = if rec_id == "opt.system.paccache_uninstalled" {
            "-duk0"
        } else {
            "-dk1"
        };
        if let Some(p) = preview {
            return format!(
                "Dry-run (`paccache {flag}`, no sudo): {} candidate(s), {} reclaimable; live command: `{cmd_display}`",
                p.candidate_count, p.size_display
            );
        }
        if let Some(line) = evidence.iter().find(|item| {
            item.contains("candidate") || item.contains("Dry-run") || item.contains("dry-run")
        }) {
            return format!(
                "Dry-run (`paccache {flag}`, no sudo): {line}; live command: `{cmd_display}`"
            );
        }
        return format!(
            "Dry-run: would execute `{cmd_display}` (`paccache {flag}` runs without sudo)"
        );
    }
    if let Some(rest) = rec_id.strip_prefix("opt.storage.btrfs_metadata_balance")
        && (rest.is_empty() || rest.starts_with(':'))
    {
        let mp = rest.strip_prefix(':').unwrap_or("/");
        return format!(
            "Dry-run (manual-only light metadata balance): would execute `{cmd_display}` after `btrfs balance status {mp}` pre-flight check"
        );
    }
    if let Some(rest) = rec_id.strip_prefix("opt.storage.btrfs_health")
        && (rest.is_empty() || rest.starts_with(':'))
    {
        let mp = rest.strip_prefix(':').unwrap_or("/");
        return format!(
            "Dry-run (heavy-I/O filtered data+metadata balance): would execute `{cmd_display}` after `btrfs balance status {mp}` pre-flight check"
        );
    }
    if let Some(rest) = rec_id.strip_prefix("opt.storage.btrfs_resize_max")
        && (rest.is_empty() || rest.starts_with(':'))
    {
        let mp = rest.strip_prefix(':').unwrap_or("/");
        return format!(
            "Dry-run (online Btrfs resize max): would check `btrfs balance status {mp}`, execute `{cmd_display}`, and follow with discrete `fstrim -v {mp}` if discard is supported"
        );
    }
    format!("Dry-run: would execute `{cmd_display}`")
}

/// Runs `broomie optimize` (scan) or `broomie optimize apply <ID>`.
pub async fn run(
    args: OptimizeArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    password_policy: &PasswordPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        None => run_scan(json, backend, out).await,
        Some(OptimizeSubcommand::Apply(apply_args)) => {
            run_apply(apply_args, json, backend, confirm, password_policy, out).await
        }
        Some(OptimizeSubcommand::WslCompact(wsl_args)) => {
            run_wsl_compact(wsl_args, json, backend, confirm, out).await
        }
    }
}

async fn run_wsl_compact(
    args: OptimizeWslCompactArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if !args.yes {
        let prune_note = if args.prune_docker {
            " (after `docker system prune -f`)"
        } else {
            ""
        };
        let prompt = format!(
            "Shut down WSL2 (`wsl --shutdown`) and compact WSL/Docker `.vhdx` virtual disks{prune_note}?"
        );
        if !confirm.confirm_action(&prompt, "wsl vhdx compact")? {
            return Err(CliExitError::cancelled("WSL VHDX compaction aborted by user").into());
        }
    }

    let events = run_command(
        backend,
        CoreCommand::CompactWslVhdx {
            prune_docker: args.prune_docker,
            distros: args.distros,
        },
    )
    .await?;

    let report: WslVhdxCompactReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::WslVhdxCompacted(rep) => Some(rep),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit WslVhdxCompacted event"))?;

    if json {
        return write_json(out, &report);
    }

    writeln!(out, "WSL2 / Docker VHDX Compaction").into_diagnostic()?;
    writeln!(out, "-----------------------------").into_diagnostic()?;
    writeln!(
        out,
        "Docker Pruned:      {}",
        if report.pruned_docker { "yes" } else { "no" }
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "WSL Shutdown:       {}",
        if report.wsl_shutdown { "yes" } else { "no" }
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "Sparse VHD Config:  {}",
        if report.sparse_vhd_enabled {
            "enabled"
        } else {
            "unchanged"
        }
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "Estimated Savings:  {}",
        format_bytes(report.bytes_reclaimed_estimate)
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "Compacted VHDXs:    {}",
        report.compacted_vhdx_paths.len()
    )
    .into_diagnostic()?;
    for path in &report.compacted_vhdx_paths {
        writeln!(out, "  - {}", path.display()).into_diagnostic()?;
    }
    for note in &report.notes {
        writeln!(out, "Note: {note}").into_diagnostic()?;
    }
    Ok(())
}

async fn run_scan(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::ScanOptimizations).await?;
    let report = extract_optimization_report(events)?;
    if json {
        return write_json(out, &report);
    }

    write_scan_human(out, &report)
}

async fn run_apply(
    args: OptimizeApplyArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    password_policy: &PasswordPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if args.password_stdin && !args.yes && !args.dry_run {
        return Err(miette!(
            "--password-stdin requires -y/--yes because stdin is consumed for the password"
        ));
    }

    let scan_events = run_command(backend, CoreCommand::ScanOptimizations).await?;
    let report = extract_optimization_report(scan_events)?;
    let available_ids: Vec<String> = report
        .recommendations
        .iter()
        .map(|r| r.id.clone())
        .collect();

    let rec = report
        .recommendations
        .into_iter()
        .find(|r| r.id == args.id)
        .ok_or_else(|| {
            if available_ids.is_empty() {
                CliExitError::not_found(
                    "optimization_not_found",
                    format!(
                        "optimization '{}' not found (no actionable recommendations detected)",
                        args.id
                    ),
                )
            } else {
                CliExitError::not_found(
                    "optimization_not_found",
                    format!(
                        "optimization '{}' not found; available IDs: {}",
                        args.id,
                        available_ids.join(", ")
                    ),
                )
            }
        })?;

    match &rec.action {
        OptimizationAction::Advisory {
            manual_steps,
            docs_hint,
        } => {
            let result = if args.dry_run {
                OptimizationApplyResult {
                    id: rec.id.clone(),
                    title: rec.title.clone(),
                    outcome: OptimizationOutcome::Attention,
                    detail:
                        "Advisory optimization requires manual steps; not executed automatically."
                            .to_string(),
                    dry_run: true,
                }
            } else {
                let events = run_command(
                    backend,
                    CoreCommand::ApplyOptimization {
                        recommendation: Box::new(rec.clone()),
                        dry_run: false,
                        credential: ElevationCredential::NativePrompt,
                    },
                )
                .await?;
                extract_apply_result(events)?
            };
            if json {
                return write_json(out, &result);
            }
            write_advisory_human(out, &rec, manual_steps, docs_hint.as_deref(), &result)
        }
        OptimizationAction::Command {
            program,
            args: cmd_args,
            requires_elevation,
        } => {
            let cmd_display = format_command(program, cmd_args);
            let is_elevated = requires_elevation.is_some();

            if args.dry_run {
                let paccache_preview = if rec.id == "opt.system.paccache_keep1" {
                    broomie_core::probe_paccache_dry_run_preview(false)
                } else if rec.id == "opt.system.paccache_uninstalled" {
                    broomie_core::probe_paccache_dry_run_preview(true)
                } else {
                    None
                };
                let detail = format_optimize_dry_run_detail(
                    &rec.id,
                    &rec.summary.evidence,
                    &cmd_display,
                    paccache_preview.as_ref(),
                );
                let result = OptimizationApplyResult {
                    id: rec.id.clone(),
                    title: rec.title.clone(),
                    outcome: OptimizationOutcome::DryRun,
                    detail,
                    dry_run: true,
                };
                if json {
                    return write_json(out, &result);
                }
                return write_apply_result_human(out, &rec, &result);
            }

            if !args.yes {
                write_pre_apply_summary(&mut std::io::stderr(), &rec, &cmd_display, is_elevated)?;
                let elev_note = if is_elevated { " [Admin Required]" } else { "" };
                let prompt = format!(
                    "Proceed to apply optimization '{}' (`{}`){}?",
                    rec.id, cmd_display, elev_note
                );
                if !confirm.confirm_action(&prompt, "optimization apply")? {
                    return Err(CliExitError::cancelled("optimization aborted by user").into());
                }
            }

            let profile_info = backend.profile();
            let apply_events = if is_elevated && profile_info.privilege == PrivilegeLevel::User {
                execute_elevated_optimization(
                    backend,
                    password_policy,
                    rec.clone(),
                    args.elevate,
                    args.password_stdin,
                    &profile_info,
                )
                .await?
            } else {
                run_command(
                    backend,
                    CoreCommand::ApplyOptimization {
                        recommendation: Box::new(rec.clone()),
                        dry_run: false,
                        credential: ElevationCredential::NativePrompt,
                    },
                )
                .await?
            };

            let result = extract_apply_result(apply_events)?;
            if json {
                write_json(out, &result)?;
            } else {
                write_apply_result_human(out, &rec, &result)?;
            }

            if result.outcome == OptimizationOutcome::Failed {
                return Err(miette!(
                    "optimization '{}' failed: {}",
                    result.id,
                    result.detail
                ));
            }
            Ok(())
        }
    }
}

async fn execute_elevated_optimization(
    backend: &Arc<dyn CoreBackend>,
    password_policy: &PasswordPolicy,
    recommendation: OptimizationRecommendation,
    elevate_flag: bool,
    password_stdin_flag: bool,
    profile: &PlatformProfile,
) -> miette::Result<Vec<CoreEvent>> {
    let native_notice = format!(
        "Requesting administrator privileges via system prompt for optimization '{}'...",
        recommendation.id
    );
    let interactive_prompt = format!(
        "[sudo] Admin password for optimization '{}': ",
        recommendation.id
    );
    let rec_id = recommendation.id.clone();
    let outcome = execute_with_elevation_retries(
        ElevationRetryConfig {
            profile,
            password_policy,
            password_stdin: password_stdin_flag,
            passwordless_available: backend.has_passwordless_elevation(),
            native_notice: Some(&native_notice),
            interactive_prompt: &interactive_prompt,
        },
        |credential| {
            let backend = Arc::clone(backend);
            let rec = recommendation.clone();
            async move {
                let res = run_command_core(
                    &backend,
                    CoreCommand::ApplyOptimization {
                        recommendation: Box::new(rec),
                        dry_run: false,
                        credential,
                    },
                )
                .await;
                Ok(ElevationAttempt::from_core_result(res))
            }
        },
    )
    .await?;

    match outcome {
        ElevationRetryOutcome::Completed(events) => Ok(events),
        ElevationRetryOutcome::NonInteractive => {
            if elevate_flag {
                Err(miette!(
                    "--elevate requires an interactive terminal or --password-stdin"
                ))
            } else {
                Err(miette!(
                    "optimization '{rec_id}' requires administrator privileges; run in an interactive terminal or use --password-stdin -y"
                ))
            }
        }
    }
}

fn extract_optimization_report(events: Vec<CoreEvent>) -> miette::Result<OptimizationReport> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::OptimizationsReady(report) => Some(report),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit OptimizationsReady event"))
}

fn extract_apply_result(events: Vec<CoreEvent>) -> miette::Result<OptimizationApplyResult> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::OptimizationApplied(result) => Some(result),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit OptimizationApplied event"))
}

fn format_command(program: &str, args: &[String]) -> String {
    if args.is_empty() {
        program.to_string()
    } else {
        format!("{program} {}", args.join(" "))
    }
}

fn write_four_part_summary(
    out: &mut dyn Write,
    rec: &OptimizationRecommendation,
) -> miette::Result<()> {
    writeln!(out, "  Root Cause:       {}", rec.summary.root_cause).into_diagnostic()?;
    writeln!(out, "  Evidence:").into_diagnostic()?;
    if rec.summary.evidence.is_empty() {
        writeln!(out, "    - (none)").into_diagnostic()?;
    } else {
        for item in &rec.summary.evidence {
            writeln!(out, "    - {item}").into_diagnostic()?;
        }
    }
    writeln!(out, "  Why It Matters:   {}", rec.summary.why_it_matters).into_diagnostic()?;
    writeln!(out, "  Expected Outcome: {}", rec.summary.expected_outcome).into_diagnostic()?;
    if let Some(rollback) = &rec.summary.rollback_note {
        writeln!(out, "  Rollback Note:    {rollback}").into_diagnostic()?;
    }
    Ok(())
}

fn write_scan_human(out: &mut dyn Write, report: &OptimizationReport) -> miette::Result<()> {
    writeln!(
        out,
        "System Optimizations ({} recommendation(s), {} rules scanned in {}ms)",
        report.recommendations.len(),
        report.scanned_rules,
        report.duration_ms
    )
    .into_diagnostic()?;

    if report.recommendations.is_empty() {
        writeln!(out, "(no actionable optimizations detected)").into_diagnostic()?;
        return Ok(());
    }

    for rec in &report.recommendations {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "[{:?}] {}", rec.severity, rec.title).into_diagnostic()?;
        writeln!(out, "  ID:               {}", rec.id).into_diagnostic()?;
        writeln!(
            out,
            "  Category / Risk:  {:?} / {:?} (reversible: {})",
            rec.category,
            rec.risk,
            if rec.reversible { "yes" } else { "no" }
        )
        .into_diagnostic()?;
        write_four_part_summary(out, rec)?;

        match &rec.action {
            OptimizationAction::Command {
                program,
                args,
                requires_elevation,
            } => {
                let cmd = format_command(program, args);
                let admin_tag = if requires_elevation.is_some() {
                    " [Admin Required]"
                } else {
                    ""
                };
                writeln!(out, "  Action:           Command: {cmd}{admin_tag}").into_diagnostic()?;
            }
            OptimizationAction::Advisory {
                manual_steps,
                docs_hint,
            } => {
                writeln!(out, "  Action:           Advisory — Manual Steps:").into_diagnostic()?;
                for (idx, step) in manual_steps.iter().enumerate() {
                    writeln!(out, "    {}. {step}", idx + 1).into_diagnostic()?;
                }
                if let Some(hint) = docs_hint {
                    writeln!(out, "  Docs Hint:        {hint}").into_diagnostic()?;
                }
            }
        }
        writeln!(
            out,
            "  Apply Hint:       Run: broomie optimize apply {}",
            rec.id
        )
        .into_diagnostic()?;
    }

    Ok(())
}

fn write_pre_apply_summary(
    err: &mut dyn Write,
    rec: &OptimizationRecommendation,
    cmd_display: &str,
    is_elevated: bool,
) -> miette::Result<()> {
    writeln!(err, "[{:?}] {} ({})", rec.severity, rec.title, rec.id).into_diagnostic()?;
    write_four_part_summary(err, rec)?;
    let admin_tag = if is_elevated { " [Admin Required]" } else { "" };
    writeln!(err, "  Exact Command:    {cmd_display}{admin_tag}").into_diagnostic()?;
    err.flush().into_diagnostic()?;
    Ok(())
}

fn write_advisory_human(
    out: &mut dyn Write,
    rec: &OptimizationRecommendation,
    manual_steps: &[String],
    docs_hint: Option<&str>,
    result: &OptimizationApplyResult,
) -> miette::Result<()> {
    writeln!(out, "[{:?}] {} ({})", rec.severity, rec.title, rec.id).into_diagnostic()?;
    write_four_part_summary(out, rec)?;
    writeln!(out, "  Manual Steps:").into_diagnostic()?;
    for (idx, step) in manual_steps.iter().enumerate() {
        writeln!(out, "    {}. {step}", idx + 1).into_diagnostic()?;
    }
    if let Some(hint) = docs_hint {
        writeln!(out, "  Docs Hint:        {hint}").into_diagnostic()?;
    }
    writeln!(out, "  Outcome:          {:?}", result.outcome).into_diagnostic()?;
    writeln!(out, "  Detail:           {}", result.detail).into_diagnostic()?;
    Ok(())
}

fn write_apply_result_human(
    out: &mut dyn Write,
    rec: &OptimizationRecommendation,
    result: &OptimizationApplyResult,
) -> miette::Result<()> {
    let mode_tag = if result.dry_run { " (dry-run)" } else { "" };
    writeln!(out, "Optimization Result").into_diagnostic()?;
    writeln!(out, "-------------------").into_diagnostic()?;
    writeln!(out, "ID:               {}", result.id).into_diagnostic()?;
    writeln!(out, "Title:            {}", result.title).into_diagnostic()?;
    writeln!(out, "Outcome:          {:?}{mode_tag}", result.outcome).into_diagnostic()?;
    writeln!(out, "Detail:           {}", result.detail).into_diagnostic()?;
    writeln!(out, "Expected Outcome: {}", rec.summary.expected_outcome).into_diagnostic()?;
    Ok(())
}
