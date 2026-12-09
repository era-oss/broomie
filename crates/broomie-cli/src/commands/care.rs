use std::io::Write;
use std::sync::Arc;

use broomie_core::monitor::{
    SmartCareContextEvaluation, SmartCareDeferReason, SystemHealthScore, TimerStatus,
};
use broomie_core::{
    CleanSummary, CoreBackend, CoreCommand, CoreEvent, DEV_CACHE_SWEEP_PROFILE_NAME, DeletionMode,
    DevCacheSweepStepInfo, HygieneProfile, SmartCareApplyResult, SmartCareReport,
    inspect_dev_cache_sweep_steps,
};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::{CareArgs, HygieneArgs, HygieneSubcommand};
use crate::commands::{ConfirmPolicy, run_command};
use crate::output::{CliExitError, format_bytes, pad_display, truncate, write_json};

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
        let prompt = format!(
            "Proceed to safely move {} Smart Care item(s) ({}) to Trash?",
            report.safe_clean_items.len(),
            format_bytes(report.safe_reclaimable_bytes)
        );
        if !confirm.confirm_destructive(&prompt, DeletionMode::Trash)? {
            return Err(CliExitError::cancelled("smart care apply aborted by user").into());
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
        } => {
            let profile_name = profile
                .or(profile_arg)
                .unwrap_or_else(|| "daily-safe".to_string());
            if !dry_run
                && !yes
                && !confirm.confirm_optional_non_tty(
                    &format!("Run auto-hygiene profile '{profile_name}'?"),
                    "hygiene run",
                )?
            {
                return Err(CliExitError::cancelled("hygiene run aborted by user").into());
            }
            let events = run_command(
                backend,
                CoreCommand::RunHygieneProfile {
                    profile_name,
                    dry_run,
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
            dry_run,
            yes,
        } => {
            let profiles = backend.config().hygiene_profiles;
            let matched = profiles.iter().find(|p| p.name == profile).ok_or_else(|| {
                let valid_names: Vec<&str> = profiles.iter().map(|p| p.name.as_str()).collect();
                let available = if valid_names.is_empty() {
                    "(none)".to_string()
                } else {
                    valid_names.join(", ")
                };
                miette!(
                    "unknown hygiene profile '{profile}'; valid configured profiles: {available}"
                )
            })?;
            let hours = interval_hours.unwrap_or(matched.interval_hours).max(1);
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
                status.detail = format!(
                    "Dry-run preview: would install {}h timer for profile '{profile}' — {}",
                    hours, status.detail
                );
                if json {
                    return write_json(out, &status);
                }
                return write_hygiene_timer_human(out, &profile, &status);
            }
            if !yes
                && !confirm.confirm_optional_non_tty(
                    &format!("Install auto-hygiene background timer ({hours}h) for '{profile}'?"),
                    "hygiene install-timer",
                )?
            {
                return Err(
                    CliExitError::cancelled("hygiene timer install aborted by user").into(),
                );
            }
            let events = run_command(
                backend,
                CoreCommand::SetHygieneSchedule {
                    profile_name: profile.clone(),
                    enabled: true,
                    interval_hours: hours,
                    stale_days,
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
                status.detail = format!(
                    "Dry-run preview: would uninstall timer for profile '{profile}' — {}",
                    status.detail
                );
                if json {
                    return write_json(out, &status);
                }
                return write_hygiene_timer_human(out, &profile, &status);
            }
            if !yes
                && !confirm.confirm_optional_non_tty(
                    &format!("Uninstall auto-hygiene background timer for '{profile}'?"),
                    "hygiene uninstall-timer",
                )?
            {
                return Err(
                    CliExitError::cancelled("hygiene timer uninstall aborted by user").into(),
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
                        "(none)".to_string()
                    } else {
                        valid_names.join(", ")
                    };
                    miette!(
                        "unknown hygiene profile '{profile}'; valid configured profiles: {available}"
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
        .ok_or_else(|| miette!("backend did not emit SmartCareContextReady event"))
}

pub(crate) fn write_care_context_human(
    out: &mut dyn Write,
    eval: &SmartCareContextEvaluation,
) -> miette::Result<()> {
    writeln!(
        out,
        "Smart Care Context Evaluation (should_run: {}, evaluated_at: {})",
        if eval.should_run { "yes" } else { "no" },
        eval.evaluated_at.to_rfc3339()
    )
    .into_diagnostic()?;

    let mut battery_status = "ok".to_string();
    let mut quiet_status = "ok".to_string();
    let mut agents_status = "ok".to_string();
    for reason in &eval.defer_reasons {
        match reason {
            SmartCareDeferReason::OnBattery { percent } => {
                battery_status = match percent {
                    Some(pct) => format!("deferred ({pct:.1}% battery)"),
                    None => "deferred (on battery)".to_string(),
                };
            }
            SmartCareDeferReason::QuietHours {
                current_hour,
                start_hour,
                end_hour,
            } => {
                quiet_status =
                    format!("deferred (hour {current_hour}:00 in {start_hour}:00..{end_hour}:00)");
            }
            SmartCareDeferReason::ActiveCodingAgents { count, harnesses } => {
                let list = if harnesses.is_empty() {
                    "unknown".to_string()
                } else {
                    harnesses.join(", ")
                };
                agents_status = format!("deferred ({count} active: {list})");
            }
        }
    }

    writeln!(out, "  Battery Guard:          {battery_status}").into_diagnostic()?;
    writeln!(out, "  Quiet Hours Guard:      {quiet_status}").into_diagnostic()?;
    writeln!(out, "  Active Agents Guard:    {agents_status}").into_diagnostic()?;

    if eval.defer_reasons.is_empty() {
        writeln!(out, "  Deferral Reasons:       none").into_diagnostic()?;
    } else {
        writeln!(out, "  Deferral Reasons ({}):", eval.defer_reasons.len()).into_diagnostic()?;
        for reason in &eval.defer_reasons {
            match reason {
                SmartCareDeferReason::OnBattery { percent } => match percent {
                    Some(pct) => {
                        writeln!(out, "    - On battery power ({pct:.1}%)").into_diagnostic()?
                    }
                    None => writeln!(out, "    - On battery power").into_diagnostic()?,
                },
                SmartCareDeferReason::QuietHours {
                    current_hour,
                    start_hour,
                    end_hour,
                } => {
                    writeln!(
                        out,
                        "    - Quiet hours active (current hour {current_hour:02}:00 within {start_hour:02}:00-{end_hour:02}:00)"
                    )
                    .into_diagnostic()?;
                }
                SmartCareDeferReason::ActiveCodingAgents { count, harnesses } => {
                    writeln!(
                        out,
                        "    - {count} active coding agent(s): {}",
                        harnesses.join(", ")
                    )
                    .into_diagnostic()?;
                }
            }
        }
    }

    if eval.low_disk_alerts.is_empty() {
        writeln!(out, "  Low-Disk Alerts:        none").into_diagnostic()?;
    } else {
        writeln!(out, "  Low-Disk Alerts ({}):", eval.low_disk_alerts.len()).into_diagnostic()?;
        for alert in &eval.low_disk_alerts {
            writeln!(
                out,
                "    - {} free={:.1}% (threshold <= {}%, avail={} / {})",
                alert.mount_point,
                alert.free_percent,
                alert.threshold_percent,
                format_bytes(alert.available_bytes),
                format_bytes(alert.total_bytes),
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
        .ok_or_else(|| miette!("backend did not emit SmartCareReady event"))
}

fn extract_smart_care_apply_result(events: Vec<CoreEvent>) -> miette::Result<SmartCareApplyResult> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SmartCareApplied(result) => Some(*result),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit SmartCareApplied event"))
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
        .ok_or_else(|| miette!("backend did not emit HygieneProfileCompleted event"))
}

fn extract_hygiene_timer_updated(events: Vec<CoreEvent>) -> miette::Result<TimerStatus> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::HygieneTimerUpdated { status, .. } => Some(status),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit HygieneTimerUpdated event"))
}

fn format_health(health: Option<&SystemHealthScore>) -> String {
    match health {
        Some(h) => format!("{}/100 ({:?})", h.score, h.grade),
        None => "unavailable".to_string(),
    }
}

fn write_care_scan_human(out: &mut dyn Write, report: &SmartCareReport) -> miette::Result<()> {
    writeln!(
        out,
        "Broomie Smart Care Scan (duration: {}ms)",
        report.duration_ms
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Pre-Health Score:       {}",
        format_health(report.pre_health.as_ref())
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Safe Reclaimable:       {} item(s) ({})",
        report.safe_clean_items.len(),
        format_bytes(report.safe_reclaimable_bytes)
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Skipped (Non-Safe):     {} item(s)",
        report.skipped_non_safe_count
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Optimizations:          {} recommendation(s)",
        report.optimizations.recommendations.len()
    )
    .into_diagnostic()?;
    writeln!(out, "  Agent Anomalies:        {}", report.agent_anomalies).into_diagnostic()?;
    writeln!(out, "  Hygiene Items:          {}", report.hygiene_count).into_diagnostic()?;

    if !report.safe_clean_items.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "{:<30} {:<11} {:>10}  PATH", "ID", "CATEGORY", "SIZE").into_diagnostic()?;
        for item in &report.safe_clean_items {
            writeln!(
                out,
                "{} {:<11} {:>10}  {}",
                pad_display(&item.id, 30),
                format!("{:?}", item.category),
                format_bytes(item.size_bytes),
                item.path.display()
            )
            .into_diagnostic()?;
        }
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "Run `broomie care --apply` to safely move these items to Trash (or `--apply --dry-run` to preview)."
        )
        .into_diagnostic()?;
    }

    Ok(())
}

fn write_care_apply_human(out: &mut dyn Write, output: &CareApplyOutput) -> miette::Result<()> {
    let summary = &output.result.clean_summary;
    let total_skipped = summary.skipped_count + output.result.skipped_non_safe_or_elevated;

    writeln!(
        out,
        "Broomie Smart Care Apply (mode: {:?}, dry-run: {}, session: {})",
        summary.mode, output.result.dry_run, summary.session_id
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Health Score:           {} -> {}",
        format_health(output.pre_health.as_ref()),
        format_health(output.result.post_health.as_ref())
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Freed Bytes:            {}",
        format_bytes(summary.freed_bytes)
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Succeeded / Failed:     {} / {}",
        summary.succeeded_count, summary.failed_count
    )
    .into_diagnostic()?;
    writeln!(out, "  Skipped Count:          {total_skipped}").into_diagnostic()?;

    if !summary.outcomes.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "{:<10} {:>10} {:<30} PATH", "OUTCOME", "SIZE", "ID").into_diagnostic()?;
        for o in &summary.outcomes {
            let err_suffix = o
                .error
                .as_deref()
                .map(|e| format!(" ({e})"))
                .unwrap_or_default();
            writeln!(
                out,
                "{:<10} {:>10} {:<30} {}{}",
                o.outcome,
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
    writeln!(out, "Auto-Hygiene Profiles ({})", profiles.len()).into_diagnostic()?;
    if profiles.is_empty() {
        writeln!(out, "(no hygiene profiles configured)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<16} {:<7} {:>8}  {:<10} {:<12} {:>10}  CATEGORIES",
        "NAME", "ENABLED", "INTERVAL", "MODE", "DRY_RUN_ONLY", "MAX_BYTES"
    )
    .into_diagnostic()?;
    for p in profiles {
        let max_bytes = p
            .max_bytes_per_run
            .map(format_bytes)
            .unwrap_or_else(|| "unlimited".to_string());
        let mode_lbl = format!("{:?}", p.effective_deletion_mode(false));
        let cats = p
            .categories
            .iter()
            .map(|c| format!("{c:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(
            out,
            "{} {:<7} {:>7}h  {:<10} {:<12} {:>10}  {}",
            pad_display(&p.name, 16),
            p.enabled,
            p.interval_hours,
            mode_lbl,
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
        "Hygiene Profile '{}' (mode: {:?}, freed: {}, succeeded: {}, skipped: {}, failed: {})",
        output.profile_name,
        s.mode,
        format_bytes(s.freed_bytes),
        s.succeeded_count,
        s.skipped_count,
        s.failed_count
    )
    .into_diagnostic()?;

    if s.outcomes.is_empty() {
        writeln!(out, "(no matching safe hygiene items found)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(out, "{:<10} {:>10} {:<30} PATH", "OUTCOME", "SIZE", "ID").into_diagnostic()?;
    for o in &s.outcomes {
        let note = o
            .error
            .as_deref()
            .map(|e| format!(" ({e})"))
            .unwrap_or_default();
        writeln!(
            out,
            "{:<10} {:>10} {:<30} {}{}",
            o.outcome,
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
    writeln!(out, "Auto-Hygiene Timer Status ({profile_name})").into_diagnostic()?;
    writeln!(out, "  Installed: {}", status.installed).into_diagnostic()?;
    if let Some(active) = status.active {
        writeln!(out, "  Active:    {active}").into_diagnostic()?;
    }
    writeln!(out, "  Backend:   {}", status.backend).into_diagnostic()?;
    if let Some(mins) = status.interval_minutes {
        writeln!(out, "  Interval:  {}h ({mins}m)", mins / 60).into_diagnostic()?;
    }
    if let Some(last) = &status.last_run_at {
        writeln!(out, "  Last Run:  {last}").into_diagnostic()?;
    }
    if let Some(next) = &status.next_run_at {
        writeln!(out, "  Next Run:  {next}").into_diagnostic()?;
    }
    if let Some(unit) = &status.unit_path {
        writeln!(out, "  Unit Path: {}", unit.display()).into_diagnostic()?;
    }
    writeln!(out, "  Detail:    {}", status.detail).into_diagnostic()?;
    Ok(())
}

fn write_hygiene_status_human(
    out: &mut dyn Write,
    status: &HygieneStatusOutput,
) -> miette::Result<()> {
    writeln!(out, "Auto-Hygiene Profile Status ({})", status.profile.name).into_diagnostic()?;
    writeln!(out, "  Enabled:       {}", status.profile.enabled).into_diagnostic()?;
    writeln!(out, "  Cadence:       {}h", status.profile.interval_hours).into_diagnostic()?;
    writeln!(out, "  Deletion Mode: {}", status.deletion_mode).into_diagnostic()?;
    if let Some(days) = status.profile.stale_days {
        writeln!(out, "  Stale Window:  {days}d").into_diagnostic()?;
    }
    write_hygiene_timer_human(out, &status.profile.name, &status.timer)?;
    if !status.steps.is_empty() {
        writeln!(out, "  Included Steps ({}):", status.steps.len()).into_diagnostic()?;
        for step in &status.steps {
            let avail = if step.tool_available {
                "ready"
            } else {
                "tool absent (skips safely)"
            };
            let cmd = step.command_hint.as_deref().unwrap_or("native scan");
            writeln!(out, "    - {} [{cmd}] ({avail})", step.id).into_diagnostic()?;
        }
    }
    Ok(())
}
