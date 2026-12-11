use std::io::Write;
use std::sync::Arc;

use broomie_core::storage::{AuditChainVerificationReport, AuditRecord};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};

use broomie_i18n::format_datetime_secs;

use crate::cli::HistoryArgs;
use crate::commands::run_command;
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, cli_tr_plural_fmt, current_cli_lang, format_bytes,
    format_number, pad_display, write_json,
};

/// Runs `broomie history [--limit N] [--verify-chain]` to display audit logs or verify BLAKE3 chain integrity.
pub async fn run(
    args: HistoryArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if args.verify_chain {
        return run_verify_chain(json, backend, out).await;
    }

    let limit = args.limit.clamp(1, 500);
    let events = run_command(backend, CoreCommand::ListAuditLogs { limit }).await?;
    let logs = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AuditLogsReady(records) => Some(records),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "AuditLogsReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &logs);
    }

    write_history_human(out, &logs, limit)
}

async fn run_verify_chain(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::VerifyAuditChain).await?;
    let report: AuditChainVerificationReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AuditChainVerified(rep) => Some(rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "AuditChainVerified")],
                )
            )
        })?;

    if json {
        write_json(out, &report)?;
    } else {
        let status_label = if report.valid {
            cli_tr("cli.history.chain_valid")
        } else {
            cli_tr("cli.history.chain_tampered")
        };
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.history.chain_header",
                &[
                    ("status", status_label),
                    ("verified", &format_number(report.verified_entries)),
                    ("legacy", &format_number(report.legacy_unhashed_entries)),
                ],
            )
        )
        .into_diagnostic()?;
        if let Some(id) = report.first_broken_id {
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.history.chain_broken_id", &[("id", &id.to_string())],)
            )
            .into_diagnostic()?;
        }
        if let Some(ref reason) = report.reason {
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.history.chain_reason", &[("reason", reason)])
            )
            .into_diagnostic()?;
        }
    }

    if !report.valid {
        let reason = report
            .reason
            .unwrap_or_else(|| cli_tr("cli.history.chain_tampered").to_string());
        return Err(CliExitError::findings(
            "audit_chain_tampered",
            cli_tr_fmt("cli.history.chain_failed_err", &[("reason", &reason)]),
        )
        .into());
    }

    Ok(())
}

fn write_history_human(
    out: &mut dyn Write,
    logs: &[AuditRecord],
    limit: usize,
) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_plural_fmt(
            "cli.history.title",
            logs.len(),
            &[("limit", &format_number(limit))],
        )
    )
    .into_diagnostic()?;

    if logs.is_empty() {
        writeln!(out, "{}", cli_tr("cli.history.empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {} {} {:>10}  {}  {}",
        pad_display(cli_tr("cli.history.col_timestamp"), 24),
        pad_display(cli_tr("cli.history.col_mode"), 10),
        pad_display(cli_tr("cli.history.col_outcome"), 9),
        cli_tr("cli.history.col_size"),
        pad_display(cli_tr("cli.history.col_cleaner"), 28),
        cli_tr("cli.history.col_path"),
    )
    .into_diagnostic()?;

    for record in logs {
        let ts = format_datetime_secs(current_cli_lang(), record.timestamp);
        let err_suffix = record
            .error_msg
            .as_deref()
            .map(|e| format!(" ({e})"))
            .unwrap_or_default();
        writeln!(
            out,
            "{} {} {} {:>10}  {}  {}{}",
            pad_display(&ts, 24),
            pad_display(&record.deletion_mode, 10),
            pad_display(&record.outcome, 9),
            format_bytes(record.size_bytes),
            pad_display(&record.cleaner_id, 28),
            record.path,
            err_suffix
        )
        .into_diagnostic()?;
    }

    Ok(())
}
