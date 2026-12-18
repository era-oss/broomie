use std::io::Write;
use std::sync::Arc;

use broomie_core::monitor::{BackupCoverageAuditReport, BackupHealthReport};
use broomie_core::{BackupDrillReport, BackupDrillRequest, CoreBackend, CoreCommand, CoreEvent};
use broomie_i18n::{format_datetime, format_decimal};
use miette::{IntoDiagnostic, miette};

use crate::cli::{BackupsArgs, BackupsSubcommand};
use crate::commands::{ConfirmPolicy, run_command};
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, current_cli_lang, format_bytes, format_number, pad_display,
    write_json,
};

/// Dispatches `broomie backups <status | drill | audit> [--json]`.
pub async fn run_backups(
    args: BackupsArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        BackupsSubcommand::Status => run_backups_status(json, backend, out).await,
        BackupsSubcommand::Drill {
            tool,
            repo,
            snapshot,
            dry_run,
            yes,
        } => {
            run_backups_drill(
                tool.into(),
                repo,
                snapshot,
                dry_run,
                yes,
                json,
                backend,
                confirm,
                out,
            )
            .await
        }
        BackupsSubcommand::Audit => run_backups_audit(json, backend, out).await,
    }
}

async fn run_backups_status(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::AuditBackups).await?;
    let report: BackupHealthReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::BackupsAudited(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "BackupsAudited")],
                )
            )
        })?;

    if json {
        return write_json(out, &report);
    }

    write_backups_human(out, &report)
}

fn write_backups_human(out: &mut dyn Write, report: &BackupHealthReport) -> miette::Result<()> {
    let lang = current_cli_lang();
    let freshest_str = report
        .freshest_backup_age_hours
        .map(|h| format!("{}h", format_decimal(lang, h, 1)))
        .unwrap_or_else(|| cli_tr("cli.common.none").to_string());
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.backups.status_header",
            &[
                ("score", &report.readiness_score.to_string()),
                ("freshest", &freshest_str),
                ("stale_locks", &format_number(report.stale_locks.len())),
                (
                    "oversized_caches",
                    &format_number(report.oversized_caches.len()),
                ),
            ],
        )
    )
    .into_diagnostic()?;

    if let Some(ref warn) = report.pre_clean_warning {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.backups.warning_line", &[("warning", warn)])
        )
        .into_diagnostic()?;
    }

    writeln!(
        out,
        "{} {} {} {:>10}  {}",
        pad_display(cli_tr("cli.backups.col_provider"), 24),
        pad_display(cli_tr("cli.backups.col_status"), 14),
        pad_display(cli_tr("cli.backups.col_age"), 10),
        cli_tr("cli.backups.col_cache"),
        cli_tr("cli.backups.col_last_backup"),
    )
    .into_diagnostic()?;

    for p in &report.providers {
        let status = if !p.detected {
            cli_tr("cli.backups.state_not_found")
        } else if p.is_stale {
            cli_tr("cli.backups.state_stale")
        } else {
            cli_tr("cli.backups.state_fresh")
        };
        let age = p
            .latest_backup_age_hours
            .map(|h| format!("{}h", format_decimal(lang, h, 1)))
            .unwrap_or_else(|| "-".to_string());
        let last_ts = p
            .latest_backup_at
            .map(|dt| format_datetime(lang, dt))
            .unwrap_or_else(|| "-".to_string());
        writeln!(
            out,
            "{} {} {} {:>10}  {}",
            pad_display(p.provider.display_name(), 24),
            pad_display(status, 14),
            pad_display(&age, 10),
            format_bytes(p.cache_bytes),
            last_ts,
        )
        .into_diagnostic()?;
    }

    if !report.stale_locks.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.backups.stale_locks_header",
                &[("count", &format_number(report.stale_locks.len()))],
            )
        )
        .into_diagnostic()?;
        for lock in &report.stale_locks {
            writeln!(
                out,
                "  - [{}] {} ({}h)",
                lock.provider.display_name(),
                lock.lock_path.display(),
                format_decimal(lang, lock.age_hours, 1),
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_backups_drill(
    tool: broomie_core::BackupDrillToolKind,
    repo_or_volume: String,
    snapshot_id: Option<String>,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if !dry_run && !yes {
        let prompt = cli_tr_fmt(
            "cli.backups.drill_prompt",
            &[("tool", tool.display_name()), ("repo", &repo_or_volume)],
        );
        if !confirm.confirm_action(&prompt, "backup restore drill")? {
            return Err(CliExitError::cancelled(cli_tr("cli.backups.drill_aborted")).into());
        }
    }

    let events = run_command(
        backend,
        CoreCommand::RunBackupDrill(BackupDrillRequest {
            tool,
            repo_or_volume,
            snapshot_id,
            dry_run,
        }),
    )
    .await?;

    let report: BackupDrillReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::BackupDrillCompleted(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "BackupDrillCompleted")],
                )
            )
        })?;

    if json {
        return write_json(out, &report);
    }

    let mode_tag = if report.dry_run {
        cli_tr("cli.common.dry_run_tag")
    } else {
        ""
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.backups.drill_header",
            &[
                ("mode_tag", mode_tag),
                ("tool", report.tool.display_name()),
                ("repo", &report.repo_label),
                ("status", &report.status),
                ("rto", &format_number(report.rto_ms)),
                ("verified", &format_number(report.files_verified)),
                ("blake3", &format_number(report.blake3_matched)),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  {} ({})",
        if report.decryption_ready {
            cli_tr("cli.backups.key_ready")
        } else {
            cli_tr("cli.backups.key_not_ready")
        },
        report.decryption_detail,
    )
    .into_diagnostic()?;
    for gap in &report.gaps {
        writeln!(out, "  ! {gap}").into_diagnostic()?;
    }
    Ok(())
}

async fn run_backups_audit(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::AuditBackupCoverage).await?;
    let report: BackupCoverageAuditReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::BackupCoverageAudited(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "BackupCoverageAudited")],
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
            "cli.backups.coverage_header",
            &[
                (
                    "status",
                    if report.three_two_one.compliant {
                        cli_tr("cli.backups.compliant")
                    } else {
                        cli_tr("cli.backups.non_compliant")
                    },
                ),
                ("copies", &report.three_two_one.total_copies.to_string()),
                (
                    "media",
                    &report.three_two_one.distinct_media_types.to_string(),
                ),
                ("offsite", &report.three_two_one.offsite_copies.to_string()),
                ("gaps", &format_number(report.gaps.len())),
            ],
        )
    )
    .into_diagnostic()?;

    for gap in &report.gaps {
        writeln!(
            out,
            "  [{:?}] {}: {} -> {}",
            gap.severity,
            gap.asset_path.display(),
            gap.reason,
            gap.remediation
        )
        .into_diagnostic()?;
    }
    Ok(())
}
