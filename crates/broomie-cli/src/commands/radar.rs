use std::io::Write;
use std::sync::Arc;

use broomie_core::monitor::{JunkReport, TimerStatus};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::{RadarArgs, RadarSubcommand, ReportArgs, ReportFormatArg};
use crate::commands::{ConfirmPolicy, run_command};
use crate::output::{CliExitError, write_json};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotSavedOutput {
    pub snapshot_count: usize,
}

pub async fn run_report(
    args: ReportArgs,
    json: bool,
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

    let effective_format = if json {
        ReportFormatArg::Json
    } else {
        args.format
    };

    match effective_format {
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
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        RadarSubcommand::Snapshot => {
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
        RadarSubcommand::Status => {
            let events = run_command(backend, CoreCommand::RadarTimerStatus).await?;
            let status = extract_radar_timer_status(events)?;
            if json {
                return write_json(out, &status);
            }
            write_radar_timer_human(out, &status)
        }
        RadarSubcommand::InstallTimer {
            interval,
            uninstall,
            dry_run,
            yes,
        } => {
            if dry_run {
                let events = run_command(backend, CoreCommand::RadarTimerStatus).await?;
                let mut status = extract_radar_timer_status(events)?;
                if uninstall {
                    status.installed = false;
                    status.active = Some(false);
                    status.detail = format!(
                        "Dry-run preview: would uninstall Junk Radar timer — {}",
                        status.detail
                    );
                } else {
                    status.installed = true;
                    status.interval_minutes = Some(interval.clamp(1, 24 * 60));
                    status.detail = format!(
                        "Dry-run preview: would install {}m Junk Radar timer — {}",
                        interval, status.detail
                    );
                }
                if json {
                    return write_json(out, &status);
                }
                return write_radar_timer_human(out, &status);
            }

            if !yes {
                let (prompt, scope) = if uninstall {
                    (
                        "Uninstall the Junk Radar background timer?".to_string(),
                        "radar timer uninstall",
                    )
                } else {
                    (
                        format!("Install the Junk Radar background timer ({interval}m)?"),
                        "radar timer install",
                    )
                };
                if !confirm.confirm_optional_non_tty(&prompt, scope)? {
                    return Err(CliExitError::cancelled(format!("{scope} aborted by user")).into());
                }
            }

            let cmd = if uninstall {
                CoreCommand::UninstallRadarTimer
            } else {
                CoreCommand::InstallRadarTimer {
                    interval_minutes: interval,
                }
            };
            let events = run_command(backend, cmd).await?;
            let status = extract_radar_timer_status(events)?;

            if json {
                return write_json(out, &status);
            }
            write_radar_timer_human(out, &status)
        }
    }
}

fn extract_radar_timer_status(events: Vec<CoreEvent>) -> miette::Result<TimerStatus> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::RadarTimerUpdated(s) => Some(s),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit RadarTimerUpdated event"))
}

fn write_radar_timer_human(out: &mut dyn Write, status: &TimerStatus) -> miette::Result<()> {
    writeln!(out, "Junk Radar Timer Status").into_diagnostic()?;
    writeln!(out, "  Installed: {}", status.installed).into_diagnostic()?;
    if let Some(active) = status.active {
        writeln!(out, "  Active:    {active}").into_diagnostic()?;
    }
    writeln!(out, "  Backend:   {}", status.backend).into_diagnostic()?;
    if let Some(mins) = status.interval_minutes {
        writeln!(out, "  Interval:  {mins}m").into_diagnostic()?;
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
