use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::platform::FileLockReport;
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};

use crate::cli::MonitorArgs;
use crate::commands::{resolve_cwd_path, run_command};
use crate::output::{cli_tr, cli_tr_fmt, format_number, pad_display, write_json};

/// Runs `broomie monitor --locks <PATH>... [--json]` headlessly without launching the TUI.
pub async fn run_monitor_locks(
    args: MonitorArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let target_paths: Vec<PathBuf> = args
        .locks
        .into_iter()
        .map(resolve_cwd_path)
        .collect::<miette::Result<Vec<_>>>()?;

    let events = run_command(backend, CoreCommand::InspectFileLocks { target_paths }).await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::FileLocksReady(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "FileLocksReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &report);
    }

    write_file_locks_human(out, &report)
}

fn write_file_locks_human(out: &mut dyn Write, report: &FileLockReport) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.monitor.header",
            &[
                ("targets", &format_number(report.target_paths.len())),
                ("holders", &format_number(report.holders.len())),
                (
                    "helper",
                    if report.used_helper {
                        cli_tr("cli.common.yes")
                    } else {
                        cli_tr("cli.common.no")
                    }
                ),
            ],
        )
    )
    .into_diagnostic()?;

    if let Some(ref warn) = report.partial_permission_warning {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.monitor.warning", &[("warning", warn)])
        )
        .into_diagnostic()?;
    }

    if report.holders.is_empty() {
        writeln!(out, "{}", cli_tr("cli.monitor.empty")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{:<8} {} {} {} {}  {}",
            cli_tr("cli.monitor.col_pid"),
            pad_display(cli_tr("cli.monitor.col_process"), 20),
            pad_display(cli_tr("cli.monitor.col_mode"), 14),
            pad_display(cli_tr("cli.monitor.col_handle"), 10),
            pad_display(cli_tr("cli.monitor.col_elev"), 8),
            cli_tr("cli.monitor.col_matched_path"),
        )
        .into_diagnostic()?;
        for holder in &report.holders {
            writeln!(
                out,
                "{:<8} {} {} {} {}  {}",
                holder.pid,
                pad_display(&holder.process_name, 20),
                pad_display(&holder.access_mode, 14),
                pad_display(&holder.fd_or_handle, 10),
                pad_display(
                    if holder.is_elevated_target {
                        cli_tr("cli.common.yes")
                    } else {
                        cli_tr("cli.common.no")
                    },
                    8,
                ),
                holder.matched_path.display()
            )
            .into_diagnostic()?;
        }
    }

    for note in &report.notes {
        writeln!(out, "{}", cli_tr_fmt("cli.monitor.note", &[("note", note)])).into_diagnostic()?;
    }

    Ok(())
}
