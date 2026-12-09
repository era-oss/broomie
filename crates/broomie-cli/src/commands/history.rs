use std::io::Write;
use std::sync::Arc;

use broomie_core::storage::AuditRecord;
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};

use crate::cli::HistoryArgs;
use crate::commands::run_command;
use crate::output::{format_bytes, pad_display, write_json};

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
        .ok_or_else(|| miette!("backend did not emit AuditLogsReady event"))?;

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
        "Audit History ({} record(s), limit: {limit})",
        logs.len()
    )
    .into_diagnostic()?;

    if logs.is_empty() {
        writeln!(out, "(no audit records found)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<20} {:<10} {:<9} {:>10}  {:<28}  PATH",
        "TIMESTAMP", "MODE", "OUTCOME", "SIZE", "CLEANER/RULE"
    )
    .into_diagnostic()?;

    for record in logs {
        let ts = record.timestamp.format("%Y-%m-%d %H:%M:%S").to_string();
        let err_suffix = record
            .error_msg
            .as_deref()
            .map(|e| format!(" ({e})"))
            .unwrap_or_default();
        writeln!(
            out,
            "{:<20} {} {} {:>10}  {}  {}{}",
            ts,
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
