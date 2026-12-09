use std::io::Write;
use std::sync::Arc;

use broomie_core::monitor::BackupHealthReport;
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use broomie_i18n::{format_datetime, format_decimal};
use miette::{IntoDiagnostic, miette};

use crate::cli::{BackupsArgs, BackupsSubcommand};
use crate::commands::run_command;
use crate::output::{
    cli_tr, cli_tr_fmt, current_cli_lang, format_bytes, format_number, pad_display, write_json,
};

/// Dispatches `broomie backups status [--json]`.
pub async fn run_backups(
    args: BackupsArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        BackupsSubcommand::Status => run_backups_status(json, backend, out).await,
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
