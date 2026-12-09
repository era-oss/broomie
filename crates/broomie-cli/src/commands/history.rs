use std::io::Write;
use std::sync::Arc;

use broomie_core::storage::AuditRecord;
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};

use broomie_i18n::format_datetime_secs;

use crate::cli::HistoryArgs;
use crate::commands::run_command;
use crate::output::{
    cli_tr, cli_tr_fmt, cli_tr_plural_fmt, current_cli_lang, format_bytes, format_number,
    pad_display, write_json,
};

/// Runs `broomie history` to display recent cleaning and optimization audit logs.
pub async fn run(
    args: HistoryArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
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
