use std::io::Write;
use std::sync::Arc;

use broomie_core::storage::{AuditChainVerificationReport, AuditLogFilter, AuditRecord, StorageDb};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};

use broomie_i18n::format_datetime_secs;

use crate::cli::HistoryArgs;
use crate::commands::run_command;
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, cli_tr_plural_fmt, current_cli_lang, format_bytes,
    format_number, pad_display, write_json,
};

fn build_history_filter(args: &HistoryArgs) -> Option<AuditLogFilter> {
    let session_id = args
        .session
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let cleaner_id = args
        .cleaner
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let outcome = args
        .outcome
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let deletion_mode = args
        .mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    if session_id.is_none() && cleaner_id.is_none() && outcome.is_none() && deletion_mode.is_none()
    {
        return None;
    }

    Some(AuditLogFilter {
        session_id,
        cleaner_id,
        outcome,
        deletion_mode,
        risk_level: None,
        since: None,
        until: None,
        search: None,
    })
}

fn record_matches_filter(record: &AuditRecord, filter: &AuditLogFilter) -> bool {
    if let Some(ref sid) = filter.session_id
        && record.session_id != *sid
    {
        return false;
    }
    if let Some(ref cid) = filter.cleaner_id
        && record.cleaner_id != *cid
    {
        return false;
    }
    if let Some(ref outcome) = filter.outcome
        && record.outcome != *outcome
    {
        return false;
    }
    if let Some(ref mode) = filter.deletion_mode
        && record.deletion_mode != *mode
    {
        return false;
    }
    true
}

/// Runs `broomie history [--limit N] [--cleaner ID] [--outcome O] [--mode M] [--session S] [--verify-chain]`
/// to display audit logs or verify BLAKE3 chain integrity.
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
    let logs = if let Some(filter) = build_history_filter(&args) {
        let is_standalone = matches!(
            backend.runtime_info().mode,
            broomie_core::BackendMode::Standalone
        );
        let db_rows = if is_standalone {
            let db_path = backend.paths().broomie_telemetry_db();
            let db_filter = filter.clone();
            tokio::task::spawn_blocking(move || -> miette::Result<Option<Vec<AuditRecord>>> {
                let Some(db) = StorageDb::open_read_only(&db_path).into_diagnostic()? else {
                    return Ok(None);
                };
                let rows = db
                    .list_audit_logs_filtered(&db_filter, limit, 0)
                    .into_diagnostic()?;
                Ok(Some(rows))
            })
            .await
            .into_diagnostic()??
        } else {
            None
        };

        if let Some(rows) = db_rows {
            rows
        } else {
            let events = run_command(backend, CoreCommand::ListAuditLogs { limit: 500 }).await?;
            let all = events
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
            all.into_iter()
                .filter(|r| record_matches_filter(r, &filter))
                .take(limit)
                .collect()
        }
    } else {
        let events = run_command(backend, CoreCommand::ListAuditLogs { limit }).await?;
        events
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
            })?
    };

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
