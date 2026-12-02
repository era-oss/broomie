use std::io::Write;
use std::sync::Arc;

use broomie_core::monitor::{JunkReport, TimerStatus};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::{RadarArgs, RadarSubcommand, ReportArgs, ReportFormatArg};
use crate::commands::run_command;
use crate::output::write_json;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotSavedOutput {
    pub snapshot_count: usize,
}

pub async fn run_report(
    args: ReportArgs,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(
        backend,
        CoreCommand::GenerateJunkReport {
            since_hours: args.since,
        },
    )
    .await?;

    let report: JunkReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::JunkReportReady(r) => Some(r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit JunkReportReady event"))?;

    match args.format {
        ReportFormatArg::Table => {
            writeln!(out, "{}", report.to_table()).into_diagnostic()?;
        }
        ReportFormatArg::Json => {
            let json = report.to_json().into_diagnostic()?;
            writeln!(out, "{json}").into_diagnostic()?;
        }
        ReportFormatArg::Md => {
            writeln!(out, "{}", report.to_markdown()).into_diagnostic()?;
        }
    }

    Ok(())
}

pub async fn run_radar(
    args: RadarArgs,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        RadarSubcommand::Snapshot { json } => {
            let events = run_command(backend, CoreCommand::TakeJunkSnapshot).await?;
            let count = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::JunkSnapshotSaved { count } => Some(count),
                    _ => None,
                })
                .ok_or_else(|| miette!("backend did not emit JunkSnapshotSaved event"))?;

            if json {
                return write_json(
                    out,
                    &SnapshotSavedOutput {
                        snapshot_count: count,
                    },
                );
            }

            writeln!(out, "Captured {count} hot-directory snapshot(s).").into_diagnostic()?;
            Ok(())
        }
        RadarSubcommand::InstallTimer {
            interval,
            uninstall,
            json,
        } => {
            let cmd = if uninstall {
                CoreCommand::UninstallRadarTimer
            } else {
                CoreCommand::InstallRadarTimer {
                    interval_minutes: interval,
                }
            };
            let events = run_command(backend, cmd).await?;
            let status: TimerStatus = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::RadarTimerUpdated(s) => Some(s),
                    _ => None,
                })
                .ok_or_else(|| miette!("backend did not emit RadarTimerUpdated event"))?;

            if json {
                return write_json(out, &status);
            }

            writeln!(out, "Junk Radar Timer Status").into_diagnostic()?;
            writeln!(out, "  Installed: {}", status.installed).into_diagnostic()?;
            writeln!(out, "  Backend:   {}", status.backend).into_diagnostic()?;
            if let Some(mins) = status.interval_minutes {
                writeln!(out, "  Interval:  {mins}m").into_diagnostic()?;
            }
            if let Some(unit) = &status.unit_path {
                writeln!(out, "  Unit Path: {}", unit.display()).into_diagnostic()?;
            }
            writeln!(out, "  Detail:    {}", status.detail).into_diagnostic()?;
            Ok(())
        }
    }
}
