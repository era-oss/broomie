use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::platform::FileLockReport;
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};

use crate::cli::MonitorArgs;
use crate::commands::{resolve_cwd_path, run_command};
use crate::output::{pad_display, write_json};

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
        .ok_or_else(|| miette!("backend did not emit FileLocksReady event"))?;

    if json {
        return write_json(out, &report);
    }

    write_file_locks_human(out, &report)
}

fn write_file_locks_human(out: &mut dyn Write, report: &FileLockReport) -> miette::Result<()> {
    writeln!(
        out,
        "File Locksmith Report (targets: {}, holders: {}, helper: {})",
        report.target_paths.len(),
        report.holders.len(),
        if report.used_helper { "yes" } else { "no" }
    )
    .into_diagnostic()?;

    if let Some(ref warn) = report.partial_permission_warning {
        writeln!(out, "Warning: {warn}").into_diagnostic()?;
    }

    if report.holders.is_empty() {
        writeln!(out, "(no open file handles or locks detected)").into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{:<8} {:<20} {:<14} {:<10} {:<8}  MATCHED PATH",
            "PID", "PROCESS", "MODE", "HANDLE", "ELEV"
        )
        .into_diagnostic()?;
        for holder in &report.holders {
            writeln!(
                out,
                "{:<8} {} {} {} {:<8}  {}",
                holder.pid,
                pad_display(&holder.process_name, 20),
                pad_display(&holder.access_mode, 14),
                pad_display(&holder.fd_or_handle, 10),
                if holder.is_elevated_target {
                    "yes"
                } else {
                    "no"
                },
                holder.matched_path.display()
            )
            .into_diagnostic()?;
        }
    }

    for note in &report.notes {
        writeln!(out, "Note: {note}").into_diagnostic()?;
    }

    Ok(())
}
