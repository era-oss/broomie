use std::io::Write;
use std::sync::Arc;

use broomie_core::platform::{ElevationCredential, PlatformProfile, PrivilegeLevel};
use broomie_core::{
    CoreBackend, CoreCommand, CoreEvent, OptimizationAction, OptimizationApplyResult,
    OptimizationCategory, OptimizationOutcome, OptimizationRecommendation, OptimizationReport,
    OptimizationRisk, OptimizationSeverity, WslVhdxCompactReport,
};
use miette::{IntoDiagnostic, miette};

use crate::cli::{OptimizeApplyArgs, OptimizeArgs, OptimizeSubcommand, OptimizeWslCompactArgs};
use crate::commands::{
    ConfirmPolicy, ElevationAttempt, ElevationRetryConfig, ElevationRetryOutcome, PasswordPolicy,
    execute_with_elevation_retries, resolve_pre_mutation_mode, run_command, run_command_core,
    run_with_pre_mutation_mode,
};
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, cli_tr_plural_fmt, format_bytes, format_number, write_json,
};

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
            let cands = cli_tr_plural_fmt("cli.unit.candidates", p.candidate_count, &[]);
            return cli_tr_fmt(
                "cli.optimize.paccache_dry_run_preview",
                &[
                    ("flag", flag),
                    ("candidates", &cands),
                    ("size", &p.size_display),
                    ("cmd", cmd_display),
                ],
            );
        }
        if let Some(line) = evidence.iter().find(|item| {
            item.contains("candidate") || item.contains("Dry-run") || item.contains("dry-run")
        }) {
            return cli_tr_fmt(
                "cli.optimize.paccache_dry_run_line",
                &[("flag", flag), ("line", line), ("cmd", cmd_display)],
            );
        }
        return cli_tr_fmt(
            "cli.optimize.paccache_dry_run_would",
            &[("cmd", cmd_display), ("flag", flag)],
        );
    }
    if let Some(rest) = rec_id.strip_prefix("opt.storage.btrfs_metadata_balance")
        && (rest.is_empty() || rest.starts_with(':'))
    {
        let mp = rest.strip_prefix(':').unwrap_or("/");
        return cli_tr_fmt(
            "cli.optimize.btrfs_meta_balance_dry",
            &[("cmd", cmd_display), ("mp", mp)],
        );
    }
    if let Some(rest) = rec_id.strip_prefix("opt.storage.btrfs_health")
        && (rest.is_empty() || rest.starts_with(':'))
    {
        let mp = rest.strip_prefix(':').unwrap_or("/");
        return cli_tr_fmt(
            "cli.optimize.btrfs_health_dry",
            &[("cmd", cmd_display), ("mp", mp)],
        );
    }
    if let Some(rest) = rec_id.strip_prefix("opt.storage.btrfs_resize_max")
        && (rest.is_empty() || rest.starts_with(':'))
    {
        let mp = rest.strip_prefix(':').unwrap_or("/");
        return cli_tr_fmt(
            "cli.optimize.btrfs_resize_dry",
            &[("cmd", cmd_display), ("mp", mp)],
        );
    }
    cli_tr_fmt("cli.optimize.generic_dry", &[("cmd", cmd_display)])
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
            cli_tr("cli.optimize.wsl_prune_note")
        } else {
            ""
        };
        let prompt = cli_tr_fmt("cli.optimize.wsl_prompt", &[("note", prune_note)]);
        if !confirm.confirm_action(&prompt, cli_tr("cli.optimize.wsl_action"))? {
            return Err(CliExitError::cancelled(cli_tr("cli.optimize.wsl_aborted")).into());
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "WslVhdxCompacted")],
                )
            )
        })?;

    if json {
        return write_json(out, &report);
    }

    writeln!(out, "{}", cli_tr("cli.optimize.wsl_title")).into_diagnostic()?;
    writeln!(out, "-----------------------------").into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.optimize.wsl_docker_pruned",
            &[(
                "value",
                if report.pruned_docker {
                    cli_tr("cli.common.yes")
                } else {
                    cli_tr("cli.common.no")
                },
            )],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.optimize.wsl_shutdown",
            &[(
                "value",
                if report.wsl_shutdown {
                    cli_tr("cli.common.yes")
                } else {
                    cli_tr("cli.common.no")
                },
            )],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.optimize.wsl_sparse",
            &[(
                "value",
                if report.sparse_vhd_enabled {
                    cli_tr("cli.common.enabled")
                } else {
                    cli_tr("cli.optimize.unchanged")
                },
            )],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.optimize.wsl_est_savings",
            &[("value", &format_bytes(report.bytes_reclaimed_estimate))],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.optimize.wsl_compacted",
            &[("value", &format_number(report.compacted_vhdx_paths.len()))],
        )
    )
    .into_diagnostic()?;
    for path in &report.compacted_vhdx_paths {
        writeln!(out, "  - {}", path.display()).into_diagnostic()?;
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
        return Err(
            CliExitError::usage("usage_error", cli_tr("cli.common.pass_stdin_requires_y")).into(),
        );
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
                    cli_tr_fmt("cli.optimize.not_found_empty", &[("id", &args.id)]),
                )
            } else {
                CliExitError::not_found(
                    "optimization_not_found",
                    cli_tr_fmt(
                        "cli.optimize.not_found_avail",
                        &[("id", &args.id), ("ids", &available_ids.join(", "))],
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
                    detail: cli_tr("cli.optimize.advisory_detail").to_string(),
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
                let elev_note = if is_elevated {
                    cli_tr("cli.optimize.admin_tag")
                } else {
                    ""
                };
                let prompt = cli_tr_fmt(
                    "cli.optimize.apply_prompt",
                    &[("id", &rec.id), ("cmd", &cmd_display), ("elev", elev_note)],
                );
                if !confirm.confirm_action(&prompt, cli_tr("cli.optimize.apply_action"))? {
                    return Err(CliExitError::cancelled(cli_tr("cli.optimize.aborted")).into());
                }
            }

            let pre_mutation_override = resolve_pre_mutation_mode(args.snapshot, args.no_snapshot)?;
            let profile_info = backend.profile();
            let apply_events = if is_elevated && profile_info.privilege == PrivilegeLevel::User {
                run_with_pre_mutation_mode(
                    backend,
                    pre_mutation_override,
                    false,
                    execute_elevated_optimization(
                        backend,
                        password_policy,
                        rec.clone(),
                        args.elevate,
                        args.password_stdin,
                        &profile_info,
                    ),
                )
                .await?
            } else {
                run_with_pre_mutation_mode(
                    backend,
                    pre_mutation_override,
                    false,
                    run_command(
                        backend,
                        CoreCommand::ApplyOptimization {
                            recommendation: Box::new(rec.clone()),
                            dry_run: false,
                            credential: ElevationCredential::NativePrompt,
                        },
                    ),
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
                    "{}",
                    cli_tr_fmt(
                        "cli.optimize.failed",
                        &[("id", &result.id), ("detail", &result.detail)],
                    )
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
    let native_notice = cli_tr_fmt("cli.optimize.native_notice", &[("id", &recommendation.id)]);
    let interactive_prompt = cli_tr_fmt("cli.optimize.sudo_prompt", &[("id", &recommendation.id)]);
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
                Err(CliExitError::usage(
                    "usage_error",
                    cli_tr("cli.mod.elevate_requires_tty_or_stdin"),
                )
                .into())
            } else {
                Err(CliExitError::usage(
                    "usage_error",
                    cli_tr_fmt("cli.optimize.requires_admin", &[("id", &rec_id)]),
                )
                .into())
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "OptimizationsReady")],
                )
            )
        })
}

fn extract_apply_result(events: Vec<CoreEvent>) -> miette::Result<OptimizationApplyResult> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::OptimizationApplied(result) => Some(result),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "OptimizationApplied")],
                )
            )
        })
}

fn format_command(program: &str, args: &[String]) -> String {
    if args.is_empty() {
        program.to_string()
    } else {
        format!("{program} {}", args.join(" "))
    }
}

fn opt_severity_label(sev: OptimizationSeverity) -> &'static str {
    match sev {
        OptimizationSeverity::Info => cli_tr("cli.common.sev_info"),
        OptimizationSeverity::Warning => cli_tr("cli.common.sev_warning"),
        OptimizationSeverity::Critical => cli_tr("cli.common.sev_critical"),
    }
}

fn opt_category_label(cat: OptimizationCategory) -> &'static str {
    match cat {
        OptimizationCategory::Storage => cli_tr("cli.optimize.cat_storage"),
        OptimizationCategory::Filesystem => cli_tr("cli.optimize.cat_filesystem"),
        OptimizationCategory::Virtualization => cli_tr("cli.optimize.cat_virtualization"),
        OptimizationCategory::System => cli_tr("cli.optimize.cat_system"),
        OptimizationCategory::Memory => cli_tr("cli.optimize.cat_memory"),
        OptimizationCategory::Container => cli_tr("cli.optimize.cat_container"),
        OptimizationCategory::Developer => cli_tr("cli.optimize.cat_developer"),
    }
}

fn opt_risk_label(risk: OptimizationRisk) -> &'static str {
    match risk {
        OptimizationRisk::Safe => cli_tr("cli.common.risk_safe"),
        OptimizationRisk::Moderate => cli_tr("cli.common.risk_moderate"),
        OptimizationRisk::Caution => cli_tr("cli.common.risk_caution"),
    }
}

fn opt_outcome_label(outcome: OptimizationOutcome) -> &'static str {
    match outcome {
        OptimizationOutcome::Applied => cli_tr("cli.optimize.outcome_applied"),
        OptimizationOutcome::DryRun => cli_tr("cli.optimize.outcome_dry_run"),
        OptimizationOutcome::Unchanged => cli_tr("cli.optimize.outcome_unchanged"),
        OptimizationOutcome::Skipped => cli_tr("cli.optimize.outcome_skipped"),
        OptimizationOutcome::Unavailable => cli_tr("cli.optimize.outcome_unavailable"),
        OptimizationOutcome::Attention => cli_tr("cli.optimize.outcome_attention"),
        OptimizationOutcome::Failed => cli_tr("cli.optimize.outcome_failed"),
    }
}

fn write_four_part_summary(
    out: &mut dyn Write,
    rec: &OptimizationRecommendation,
) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.optimize.root_cause",
            &[("value", &rec.summary.root_cause)]
        )
    )
    .into_diagnostic()?;
    writeln!(out, "{}", cli_tr("cli.optimize.evidence")).into_diagnostic()?;
    if rec.summary.evidence.is_empty() {
        writeln!(out, "    - {}", cli_tr("cli.bundle.none_paren")).into_diagnostic()?;
    } else {
        for item in &rec.summary.evidence {
            writeln!(out, "    - {item}").into_diagnostic()?;
        }
    }
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.optimize.why_matters",
            &[("value", &rec.summary.why_it_matters)],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.optimize.expected_outcome",
            &[("value", &rec.summary.expected_outcome)],
        )
    )
    .into_diagnostic()?;
    if let Some(rollback) = &rec.summary.rollback_note {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.optimize.rollback_note", &[("value", rollback)])
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn write_scan_human(out: &mut dyn Write, report: &OptimizationReport) -> miette::Result<()> {
    let recs_str = cli_tr_plural_fmt(
        "cli.unit.recommendations",
        report.recommendations.len(),
        &[],
    );
    let rules_str = cli_tr_plural_fmt("cli.unit.rules", report.scanned_rules, &[]);
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.optimize.scan_header",
            &[
                ("recs", &recs_str),
                ("rules", &rules_str),
                ("ms", &report.duration_ms.to_string()),
            ],
        )
    )
    .into_diagnostic()?;

    if report.recommendations.is_empty() {
        writeln!(out, "{}", cli_tr("cli.optimize.scan_empty")).into_diagnostic()?;
        return Ok(());
    }

    for rec in &report.recommendations {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "[{}] {}", opt_severity_label(rec.severity), rec.title).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.optimize.field_id", &[("value", &rec.id)])
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.optimize.field_cat_risk",
                &[
                    ("cat", opt_category_label(rec.category)),
                    ("risk", opt_risk_label(rec.risk)),
                    (
                        "rev",
                        if rec.reversible {
                            cli_tr("cli.common.yes")
                        } else {
                            cli_tr("cli.common.no")
                        },
                    ),
                ],
            )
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
                    cli_tr("cli.optimize.admin_tag")
                } else {
                    ""
                };
                writeln!(
                    out,
                    "{}",
                    cli_tr_fmt(
                        "cli.optimize.action_cmd",
                        &[("cmd", &cmd), ("admin", admin_tag)],
                    )
                )
                .into_diagnostic()?;
            }
            OptimizationAction::Advisory {
                manual_steps,
                docs_hint,
            } => {
                writeln!(out, "{}", cli_tr("cli.optimize.action_advisory")).into_diagnostic()?;
                for (idx, step) in manual_steps.iter().enumerate() {
                    writeln!(out, "    {}. {step}", idx + 1).into_diagnostic()?;
                }
                if let Some(hint) = docs_hint {
                    writeln!(
                        out,
                        "{}",
                        cli_tr_fmt("cli.optimize.docs_hint", &[("value", hint)])
                    )
                    .into_diagnostic()?;
                }
            }
        }
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.optimize.apply_hint", &[("id", &rec.id)])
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
    writeln!(
        err,
        "[{}] {} ({})",
        opt_severity_label(rec.severity),
        rec.title,
        rec.id
    )
    .into_diagnostic()?;
    write_four_part_summary(err, rec)?;
    let admin_tag = if is_elevated {
        cli_tr("cli.optimize.admin_tag")
    } else {
        ""
    };
    writeln!(
        err,
        "{}",
        cli_tr_fmt(
            "cli.optimize.exact_cmd",
            &[("cmd", cmd_display), ("admin", admin_tag)],
        )
    )
    .into_diagnostic()?;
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
    writeln!(
        out,
        "[{}] {} ({})",
        opt_severity_label(rec.severity),
        rec.title,
        rec.id
    )
    .into_diagnostic()?;
    write_four_part_summary(out, rec)?;
    writeln!(out, "{}", cli_tr("cli.optimize.manual_steps")).into_diagnostic()?;
    for (idx, step) in manual_steps.iter().enumerate() {
        writeln!(out, "    {}. {step}", idx + 1).into_diagnostic()?;
    }
    if let Some(hint) = docs_hint {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.optimize.docs_hint", &[("value", hint)])
        )
        .into_diagnostic()?;
    }
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.optimize.field_outcome",
            &[("value", opt_outcome_label(result.outcome))],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.optimize.field_detail", &[("value", &result.detail)])
    )
    .into_diagnostic()?;
    Ok(())
}

fn write_apply_result_human(
    out: &mut dyn Write,
    rec: &OptimizationRecommendation,
    result: &OptimizationApplyResult,
) -> miette::Result<()> {
    let mode_tag = if result.dry_run {
        cli_tr("cli.optimize.result_dry_tag")
    } else {
        ""
    };
    writeln!(out, "{}", cli_tr("cli.optimize.result_title")).into_diagnostic()?;
    writeln!(out, "-------------------").into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.optimize.res_id", &[("value", &result.id)])
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.optimize.res_title", &[("value", &result.title)])
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.optimize.res_outcome",
            &[
                ("outcome", opt_outcome_label(result.outcome)),
                ("mode_tag", mode_tag),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.optimize.res_detail", &[("value", &result.detail)])
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.optimize.res_expected",
            &[("value", &rec.summary.expected_outcome)],
        )
    )
    .into_diagnostic()?;
    Ok(())
}
