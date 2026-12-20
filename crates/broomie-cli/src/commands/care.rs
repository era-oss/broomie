use std::io::Write;
use std::sync::Arc;

use broomie_core::monitor::{
    HealthGrade, SmartCareContextEvaluation, SmartCareDeferReason, SystemHealthScore, TimerStatus,
};
use broomie_core::{
    CleanSummary, CoreBackend, CoreCommand, CoreEvent, DEV_CACHE_SWEEP_PROFILE_NAME, DeletionMode,
    DevCacheSweepStepInfo, HygieneProfile, SmartCareApplyResult, SmartCareReport,
    inspect_dev_cache_sweep_steps,
};
use broomie_i18n::format_datetime_secs;
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::{CareArgs, HygieneArgs, HygieneSubcommand};
use crate::commands::{
    ConfirmPolicy, clean_outcome_label, cleaner_category_label, deletion_mode_label, run_command,
};
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, cli_tr_plural_fmt, current_cli_lang, format_bytes,
    format_number, pad_display, truncate, write_json,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CareApplyOutput {
    pub pre_health: Option<SystemHealthScore>,
    #[serde(flatten)]
    pub result: SmartCareApplyResult,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HygieneRunOutput {
    pub profile_name: String,
    #[serde(flatten)]
    pub summary: CleanSummary,
}

/// Runs `broomie care [--apply] [--check-context] [--dry-run] [-y] [--json]`.
pub async fn run_care(
    args: CareArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if args.check_context {
        let events = run_command(
            backend,
            CoreCommand::EvaluateSmartCareContext {
                policy_override: None,
            },
        )
        .await?;
        let evaluation = extract_smart_care_context(events)?;
        if json {
            return write_json(out, &evaluation);
        }
        return write_care_context_human(out, &evaluation);
    }

    let scan_events = run_command(backend, CoreCommand::RunSmartCareScan).await?;
    let report = extract_smart_care_report(scan_events)?;

    if !args.apply {
        if json {
            return write_json(out, &report);
        }
        return write_care_scan_human(out, &report);
    }

    if !args.dry_run && !args.yes && !report.safe_clean_items.is_empty() {
        let items_str = cli_tr_plural_fmt("cli.unit.items", report.safe_clean_items.len(), &[]);
        let prompt = cli_tr_fmt(
            "cli.care.safe_clean_prompt",
            &[
                ("items", &items_str),
                ("bytes", &format_bytes(report.safe_reclaimable_bytes)),
            ],
        );
        if !confirm.confirm_destructive(&prompt, DeletionMode::Trash)? {
            return Err(CliExitError::cancelled(cli_tr("cli.care.apply_aborted")).into());
        }
    }

    let apply_events = run_command(
        backend,
        CoreCommand::ApplySmartCareSafe {
            items: report.safe_clean_items,
            dry_run: args.dry_run,
        },
    )
    .await?;
    let result = extract_smart_care_apply_result(apply_events)?;
    let output = CareApplyOutput {
        pre_health: report.pre_health,
        result,
    };

    if json {
        return write_json(out, &output);
    }

    write_care_apply_human(out, &output)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HygieneStatusOutput {
    pub profile: HygieneProfile,
    pub deletion_mode: String,
    pub timer: TimerStatus,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub steps: Vec<DevCacheSweepStepInfo>,
}

/// Runs `broomie hygiene <list|run|install-timer|uninstall-timer|status>`.
pub async fn run_hygiene(
    args: HygieneArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        HygieneSubcommand::List => {
            let profiles = backend.config().hygiene_profiles;
            if json {
                return write_json(out, &profiles);
            }
            write_hygiene_list_human(out, &profiles)
        }
        HygieneSubcommand::Run {
            profile_arg,
            profile,
            dry_run,
            yes,
            scheduled,
        } => {
            let profile_name = profile
                .or(profile_arg)
                .unwrap_or_else(|| "daily-safe".to_string());
            if !dry_run
                && !yes
                && !scheduled
                && !confirm.confirm_optional_non_tty(
                    &cli_tr_fmt("cli.care.hygiene_prompt", &[("profile", &profile_name)]),
                    cli_tr("cli.care.hygiene_action"),
                )?
            {
                return Err(CliExitError::cancelled(cli_tr("cli.care.hygiene_aborted")).into());
            }
            let events = run_command(
                backend,
                CoreCommand::RunHygieneProfile {
                    profile_name,
                    dry_run,
                    scheduled,
                },
            )
            .await?;
            let (completed_profile, summary) = extract_hygiene_completed(events)?;
            let output = HygieneRunOutput {
                profile_name: completed_profile,
                summary,
            };
            if json {
                return write_json(out, &output);
            }
            write_hygiene_run_human(out, &output)
        }
        HygieneSubcommand::InstallTimer {
            profile,
            interval_hours,
            stale_days,
            at_hour,
            weekday,
            dry_run,
            yes,
        } => {
            let profiles = backend.config().hygiene_profiles;
            let matched = profiles.iter().find(|p| p.name == profile).ok_or_else(|| {
                let valid_names: Vec<&str> = profiles.iter().map(|p| p.name.as_str()).collect();
                let available = if valid_names.is_empty() {
                    cli_tr("cli.bundle.none_paren").to_string()
                } else {
                    valid_names.join(", ")
                };
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.care.unknown_profile",
                        &[("profile", &profile), ("avail", &available)],
                    )
                )
            })?;
            let hours = interval_hours.unwrap_or(matched.interval_hours).max(1);
            let run_hour = at_hour.or(matched.run_hour);
            let run_weekday = weekday.or(matched.run_weekday);
            if dry_run {
                let events = run_command(
                    backend,
                    CoreCommand::HygieneTimerStatus {
                        profile_name: profile.clone(),
                    },
                )
                .await?;
                let mut status = extract_hygiene_timer_updated(events)?;
                status.installed = true;
                status.interval_minutes = Some(hours.saturating_mul(60));
                status.detail = cli_tr_fmt(
                    "cli.care.dry_run_install_timer",
                    &[
                        ("hours", &hours.to_string()),
                        ("profile", &profile),
                        ("detail", &status.detail),
                    ],
                );
                if json {
                    return write_json(out, &status);
                }
                return write_hygiene_timer_human(out, &profile, &status);
            }
            if !yes
                && !confirm.confirm_optional_non_tty(
                    &cli_tr_fmt(
                        "cli.care.install_timer_prompt",
                        &[("hours", &hours.to_string()), ("profile", &profile)],
                    ),
                    cli_tr("cli.care.install_timer_action"),
                )?
            {
                return Err(
                    CliExitError::cancelled(cli_tr("cli.care.install_timer_aborted")).into(),
                );
            }
            let events = run_command(
                backend,
                CoreCommand::SetHygieneSchedule {
                    profile_name: profile.clone(),
                    enabled: true,
                    interval_hours: hours,
                    stale_days,
                    run_hour,
                    run_weekday,
                },
            )
            .await?;
            let status = extract_hygiene_timer_updated(events)?;
            if json {
                return write_json(out, &status);
            }
            write_hygiene_timer_human(out, &profile, &status)
        }
        HygieneSubcommand::UninstallTimer {
            profile,
            dry_run,
            yes,
        } => {
            if dry_run {
                let events = run_command(
                    backend,
                    CoreCommand::HygieneTimerStatus {
                        profile_name: profile.clone(),
                    },
                )
                .await?;
                let mut status = extract_hygiene_timer_updated(events)?;
                status.installed = false;
                status.active = Some(false);
                status.detail = cli_tr_fmt(
                    "cli.care.dry_run_uninstall_timer",
                    &[("profile", &profile), ("detail", &status.detail)],
                );
                if json {
                    return write_json(out, &status);
                }
                return write_hygiene_timer_human(out, &profile, &status);
            }
            if !yes
                && !confirm.confirm_optional_non_tty(
                    &cli_tr_fmt("cli.care.uninstall_timer_prompt", &[("profile", &profile)]),
                    cli_tr("cli.care.uninstall_timer_action"),
                )?
            {
                return Err(
                    CliExitError::cancelled(cli_tr("cli.care.uninstall_timer_aborted")).into(),
                );
            }
            let events = run_command(
                backend,
                CoreCommand::UninstallHygieneTimer {
                    profile_name: profile.clone(),
                },
            )
            .await?;
            let status = extract_hygiene_timer_updated(events)?;
            if json {
                return write_json(out, &status);
            }
            write_hygiene_timer_human(out, &profile, &status)
        }
        HygieneSubcommand::Status { profile } => {
            let cfg = backend.config();
            let matched = cfg
                .hygiene_profiles
                .iter()
                .find(|p| p.name == profile)
                .cloned()
                .ok_or_else(|| {
                    let valid_names: Vec<&str> = cfg
                        .hygiene_profiles
                        .iter()
                        .map(|p| p.name.as_str())
                        .collect();
                    let available = if valid_names.is_empty() {
                        cli_tr("cli.bundle.none_paren").to_string()
                    } else {
                        valid_names.join(", ")
                    };
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.care.unknown_profile",
                            &[("profile", &profile), ("avail", &available)],
                        )
                    )
                })?;
            let events = run_command(
                backend,
                CoreCommand::HygieneTimerStatus {
                    profile_name: profile.clone(),
                },
            )
            .await?;
            let timer = extract_hygiene_timer_updated(events)?;
            let steps = if matched.name == DEV_CACHE_SWEEP_PROFILE_NAME {
                inspect_dev_cache_sweep_steps(matched.effective_stale_days(cfg.idle_days))
            } else {
                Vec::new()
            };
            let output = HygieneStatusOutput {
                deletion_mode: format!("{:?}", matched.effective_deletion_mode(false)),
                profile: matched,
                timer,
                steps,
            };
            if json {
                return write_json(out, &output);
            }
            write_hygiene_status_human(out, &output)
        }
    }
}

fn extract_smart_care_context(
    events: Vec<CoreEvent>,
) -> miette::Result<SmartCareContextEvaluation> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SmartCareContextReady(eval) => Some(*eval),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "SmartCareContextReady")],
                )
            )
        })
}

pub(crate) fn write_care_context_human(
    out: &mut dyn Write,
    eval: &SmartCareContextEvaluation,
) -> miette::Result<()> {
    let evaluated_ts = format_datetime_secs(current_cli_lang(), eval.evaluated_at);
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.care.context_header",
            &[
                (
                    "run",
                    if eval.should_run {
                        cli_tr("cli.common.yes")
                    } else {
                        cli_tr("cli.common.no")
                    },
                ),
                ("ts", &evaluated_ts),
            ],
        )
    )
    .into_diagnostic()?;

    let mut battery_status = cli_tr("cli.care.status_ok").to_string();
    let mut quiet_status = cli_tr("cli.care.status_ok").to_string();
    let mut agents_status = cli_tr("cli.care.status_ok").to_string();
    for reason in &eval.defer_reasons {
        match reason {
            SmartCareDeferReason::OnBattery { percent } => {
                battery_status = match percent {
                    Some(pct) => cli_tr_fmt(
                        "cli.care.deferred_battery_pct",
                        &[("pct", &format!("{pct:.1}"))],
                    ),
                    None => cli_tr("cli.care.deferred_battery").to_string(),
                };
            }
            SmartCareDeferReason::QuietHours {
                current_hour,
                start_hour,
                end_hour,
            } => {
                quiet_status = cli_tr_fmt(
                    "cli.care.deferred_quiet",
                    &[
                        ("cur", &current_hour.to_string()),
                        ("start", &start_hour.to_string()),
                        ("end", &end_hour.to_string()),
                    ],
                );
            }
            SmartCareDeferReason::ActiveCodingAgents { count, harnesses } => {
                let list = if harnesses.is_empty() {
                    cli_tr("cli.telemetry.mem_pressure_unknown").to_string()
                } else {
                    harnesses.join(", ")
                };
                agents_status = cli_tr_fmt(
                    "cli.care.deferred_agents",
                    &[("count", &format_number(*count)), ("list", &list)],
                );
            }
        }
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.care.guard_battery", &[("value", &battery_status)])
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.care.guard_quiet", &[("value", &quiet_status)])
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.care.guard_agents", &[("value", &agents_status)])
    )
    .into_diagnostic()?;

    if eval.defer_reasons.is_empty() {
        writeln!(out, "{}", cli_tr("cli.care.deferrals_none")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.care.deferrals_count",
                &[("count", &format_number(eval.defer_reasons.len()))],
            )
        )
        .into_diagnostic()?;
        for reason in &eval.defer_reasons {
            match reason {
                SmartCareDeferReason::OnBattery { percent } => match percent {
                    Some(pct) => writeln!(
                        out,
                        "{}",
                        cli_tr_fmt(
                            "cli.care.reason_battery_pct",
                            &[("pct", &format!("{pct:.1}"))],
                        )
                    )
                    .into_diagnostic()?,
                    None => {
                        writeln!(out, "{}", cli_tr("cli.care.reason_battery")).into_diagnostic()?
                    }
                },
                SmartCareDeferReason::QuietHours {
                    current_hour,
                    start_hour,
                    end_hour,
                } => {
                    writeln!(
                        out,
                        "{}",
                        cli_tr_fmt(
                            "cli.care.reason_quiet",
                            &[
                                ("cur", &format!("{current_hour:02}")),
                                ("start", &format!("{start_hour:02}")),
                                ("end", &format!("{end_hour:02}")),
                            ],
                        )
                    )
                    .into_diagnostic()?;
                }
                SmartCareDeferReason::ActiveCodingAgents { count, harnesses } => {
                    writeln!(
                        out,
                        "{}",
                        cli_tr_plural_fmt(
                            "cli.unit.active_agents",
                            *count,
                            &[("list", &harnesses.join(", "))],
                        )
                    )
                    .into_diagnostic()?;
                }
            }
        }
    }

    if eval.low_disk_alerts.is_empty() {
        writeln!(out, "{}", cli_tr("cli.care.low_disk_none")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.care.low_disk_count",
                &[("count", &format_number(eval.low_disk_alerts.len()))],
            )
        )
        .into_diagnostic()?;
        for alert in &eval.low_disk_alerts {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.care.low_disk_line",
                    &[
                        ("mount", &alert.mount_point),
                        ("free", &format!("{:.1}", alert.free_percent)),
                        ("thresh", &alert.threshold_percent.to_string()),
                        ("avail", &format_bytes(alert.available_bytes)),
                        ("total", &format_bytes(alert.total_bytes)),
                    ],
                )
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}

fn extract_smart_care_report(events: Vec<CoreEvent>) -> miette::Result<SmartCareReport> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SmartCareReady(report) => Some(*report),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "SmartCareReady")],
                )
            )
        })
}

fn extract_smart_care_apply_result(events: Vec<CoreEvent>) -> miette::Result<SmartCareApplyResult> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SmartCareApplied(result) => Some(*result),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "SmartCareApplied")],
                )
            )
        })
}

fn extract_hygiene_completed(events: Vec<CoreEvent>) -> miette::Result<(String, CleanSummary)> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::HygieneProfileCompleted {
                profile_name,
                summary,
            } => Some((profile_name, summary)),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "HygieneProfileCompleted")],
                )
            )
        })
}

fn extract_hygiene_timer_updated(events: Vec<CoreEvent>) -> miette::Result<TimerStatus> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::HygieneTimerUpdated { status, .. } => Some(status),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "HygieneTimerUpdated")],
                )
            )
        })
}

fn health_grade_label(grade: HealthGrade) -> &'static str {
    match grade {
        HealthGrade::Healthy => cli_tr("cli.care.grade_healthy"),
        HealthGrade::Fair => cli_tr("cli.care.grade_fair"),
        HealthGrade::Warning => cli_tr("cli.care.grade_warning"),
        HealthGrade::Critical => cli_tr("cli.care.grade_critical"),
    }
}

fn format_health(health: Option<&SystemHealthScore>) -> String {
    match health {
        Some(h) => format!("{}/100 ({})", h.score, health_grade_label(h.grade)),
        None => cli_tr("cli.common.unavailable").to_string(),
    }
}

fn write_care_scan_human(out: &mut dyn Write, report: &SmartCareReport) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.care.scan_header",
            &[("ms", &report.duration_ms.to_string())],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.care.pre_health",
            &[("value", &format_health(report.pre_health.as_ref()))],
        )
    )
    .into_diagnostic()?;
    let safe_items_str = cli_tr_plural_fmt("cli.unit.items", report.safe_clean_items.len(), &[]);
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.care.safe_reclaimable",
            &[
                ("items", &safe_items_str),
                ("bytes", &format_bytes(report.safe_reclaimable_bytes)),
            ],
        )
    )
    .into_diagnostic()?;
    let skipped_items_str = cli_tr_plural_fmt("cli.unit.items", report.skipped_non_safe_count, &[]);
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.care.skipped_non_safe",
            &[("items", &skipped_items_str)]
        )
    )
    .into_diagnostic()?;
    let recs_str = cli_tr_plural_fmt(
        "cli.unit.recommendations",
        report.optimizations.recommendations.len(),
        &[],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.care.optimizations_line", &[("recs", &recs_str)])
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.care.agent_anomalies",
            &[("value", &format_number(report.agent_anomalies))],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.care.hygiene_items",
            &[("value", &format_number(report.hygiene_count))],
        )
    )
    .into_diagnostic()?;

    if !report.safe_clean_items.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{} {} {:>10}  {}",
            pad_display(cli_tr("cli.care.col_id"), 30),
            pad_display(cli_tr("cli.care.col_category"), 13),
            cli_tr("cli.care.col_size"),
            cli_tr("cli.care.col_path"),
        )
        .into_diagnostic()?;
        for item in &report.safe_clean_items {
            writeln!(
                out,
                "{} {} {:>10}  {}",
                pad_display(&item.id, 30),
                pad_display(cleaner_category_label(item.category), 13),
                format_bytes(item.size_bytes),
                item.path.display()
            )
            .into_diagnostic()?;
        }
        writeln!(out).into_diagnostic()?;
        writeln!(out, "{}", cli_tr("cli.care.apply_hint")).into_diagnostic()?;
    }

    Ok(())
}

fn write_care_apply_human(out: &mut dyn Write, output: &CareApplyOutput) -> miette::Result<()> {
    let summary = &output.result.clean_summary;
    let total_skipped = summary.skipped_count + output.result.skipped_non_safe_or_elevated;

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.care.apply_header",
            &[
                ("mode", deletion_mode_label(summary.mode)),
                ("dry", &output.result.dry_run.to_string()),
                ("session", &summary.session_id),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.care.health_score",
            &[
                ("pre", &format_health(output.pre_health.as_ref())),
                ("post", &format_health(output.result.post_health.as_ref())),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.care.freed_bytes",
            &[("value", &format_bytes(summary.freed_bytes))],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.care.succeeded_failed",
            &[
                ("ok", &format_number(summary.succeeded_count)),
                ("fail", &format_number(summary.failed_count)),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.care.skipped_count",
            &[("value", &format_number(total_skipped))],
        )
    )
    .into_diagnostic()?;

    if !summary.outcomes.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{} {:>10} {} {}",
            pad_display(cli_tr("cli.care.col_outcome"), 12),
            cli_tr("cli.care.col_size"),
            pad_display(cli_tr("cli.care.col_id"), 30),
            cli_tr("cli.care.col_path"),
        )
        .into_diagnostic()?;
        for o in &summary.outcomes {
            let err_suffix = o
                .error
                .as_deref()
                .map(|e| format!(" ({e})"))
                .unwrap_or_default();
            writeln!(
                out,
                "{} {:>10} {:<30} {}{}",
                pad_display(clean_outcome_label(&o.outcome), 12),
                format_bytes(o.size_bytes),
                truncate(&o.item_id, 30),
                o.path.display(),
                err_suffix
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}

fn write_hygiene_list_human(
    out: &mut dyn Write,
    profiles: &[HygieneProfile],
) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.care.hygiene_list_header",
            &[("count", &format_number(profiles.len()))],
        )
    )
    .into_diagnostic()?;
    if profiles.is_empty() {
        writeln!(out, "{}", cli_tr("cli.care.hygiene_list_empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {} {:>8}  {} {} {:>10}  {}",
        pad_display(cli_tr("cli.care.col_name"), 16),
        pad_display(cli_tr("cli.care.col_enabled"), 7),
        cli_tr("cli.care.col_interval"),
        pad_display(cli_tr("cli.care.col_mode"), 10),
        pad_display(cli_tr("cli.care.col_dry_only"), 12),
        cli_tr("cli.care.col_max_bytes"),
        cli_tr("cli.care.col_categories"),
    )
    .into_diagnostic()?;
    for p in profiles {
        let max_bytes = p
            .max_bytes_per_run
            .map(format_bytes)
            .unwrap_or_else(|| cli_tr("cli.care.unlimited").to_string());
        let mode_lbl = deletion_mode_label(p.effective_deletion_mode(false));
        let cats = p
            .categories
            .iter()
            .map(|c| cleaner_category_label(*c))
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(
            out,
            "{} {:<7} {:>7}h  {} {:<12} {:>10}  {}",
            pad_display(&p.name, 16),
            p.enabled,
            p.interval_hours,
            pad_display(mode_lbl, 10),
            p.dry_run_only,
            max_bytes,
            cats
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn write_hygiene_run_human(out: &mut dyn Write, output: &HygieneRunOutput) -> miette::Result<()> {
    let s = &output.summary;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.care.hygiene_run_header",
            &[
                ("name", &output.profile_name),
                ("mode", deletion_mode_label(s.mode)),
                ("freed", &format_bytes(s.freed_bytes)),
                ("ok", &format_number(s.succeeded_count)),
                ("skip", &format_number(s.skipped_count)),
                ("fail", &format_number(s.failed_count)),
            ],
        )
    )
    .into_diagnostic()?;

    if s.outcomes.is_empty() {
        writeln!(out, "{}", cli_tr("cli.care.hygiene_run_empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {:>10} {} {}",
        pad_display(cli_tr("cli.care.col_outcome"), 12),
        cli_tr("cli.care.col_size"),
        pad_display(cli_tr("cli.care.col_id"), 30),
        cli_tr("cli.care.col_path"),
    )
    .into_diagnostic()?;
    for o in &s.outcomes {
        let note = o
            .error
            .as_deref()
            .map(|e| format!(" ({e})"))
            .unwrap_or_default();
        writeln!(
            out,
            "{} {:>10} {:<30} {}{}",
            pad_display(clean_outcome_label(&o.outcome), 12),
            format_bytes(o.size_bytes),
            truncate(&o.item_id, 30),
            o.path.display(),
            note
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn write_hygiene_timer_human(
    out: &mut dyn Write,
    profile_name: &str,
    status: &TimerStatus,
) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.care.timer_header", &[("name", profile_name)])
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.care.field_installed",
            &[("value", &status.installed.to_string())],
        )
    )
    .into_diagnostic()?;
    if let Some(active) = status.active {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.care.field_active", &[("value", &active.to_string())])
        )
        .into_diagnostic()?;
    }
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.care.field_backend", &[("value", &status.backend)])
    )
    .into_diagnostic()?;
    if let Some(mins) = status.interval_minutes {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.care.field_interval",
                &[
                    ("hours", &(mins / 60).to_string()),
                    ("mins", &mins.to_string()),
                ],
            )
        )
        .into_diagnostic()?;
    }
    if let Some(last) = &status.last_run_at {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.care.field_last_run", &[("value", last)])
        )
        .into_diagnostic()?;
    }
    if let Some(next) = &status.next_run_at {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.care.field_next_run", &[("value", next)])
        )
        .into_diagnostic()?;
    }
    if let Some(unit) = &status.unit_path {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.care.field_unit_path",
                &[("value", &unit.display().to_string())],
            )
        )
        .into_diagnostic()?;
    }
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.care.field_detail", &[("value", &status.detail)])
    )
    .into_diagnostic()?;
    Ok(())
}

fn write_hygiene_status_human(
    out: &mut dyn Write,
    status: &HygieneStatusOutput,
) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.care.profile_status_header",
            &[("name", &status.profile.name)],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.care.field_enabled",
            &[("value", &status.profile.enabled.to_string())],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.care.field_cadence",
            &[("hours", &status.profile.interval_hours.to_string())],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.care.field_del_mode",
            &[("value", &status.deletion_mode)]
        )
    )
    .into_diagnostic()?;
    if let Some(days) = status.profile.stale_days {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.care.field_stale_win", &[("days", &days.to_string())])
        )
        .into_diagnostic()?;
    }
    write_hygiene_timer_human(out, &status.profile.name, &status.timer)?;
    if !status.steps.is_empty() {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.care.steps_header",
                &[("count", &format_number(status.steps.len()))],
            )
        )
        .into_diagnostic()?;
        for step in &status.steps {
            let avail = if step.tool_available {
                cli_tr("cli.care.step_ready")
            } else {
                cli_tr("cli.care.step_absent")
            };
            let cmd = step
                .command_hint
                .as_deref()
                .unwrap_or_else(|| cli_tr("cli.care.step_native"));
            writeln!(out, "    - {} [{cmd}] ({avail})", step.id).into_diagnostic()?;
        }
    }
    Ok(())
}
