use std::io::Write;
use std::sync::Arc;

use broomie_core::storage::AppSleepStateRecord;
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};

use crate::cli::{SleepArgs, SleepSubcommand};
use crate::commands::{ConfirmPolicy, run_command};
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, format_bytes, format_number, pad_display, write_json,
};

/// Dispatches `broomie sleep <list|sleep|wake>`.
pub async fn run_sleep(
    args: SleepArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let dry_run = args.dry_run;
    let yes = args.yes;

    match args.command {
        SleepSubcommand::List => run_sleep_list(json, backend, out).await,
        SleepSubcommand::Sleep {
            app_id,
            pids,
            name,
            units,
        } => {
            run_sleep_app(
                app_id, pids, name, units, dry_run, yes, json, backend, confirm, out,
            )
            .await
        }
        SleepSubcommand::Wake { app_id } => {
            run_wake_app(app_id, dry_run, yes, json, backend, confirm, out).await
        }
        SleepSubcommand::RestoreAll => {
            run_restore_all(dry_run, yes, json, backend, confirm, out).await
        }
    }
}

async fn run_sleep_list(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::ListAppSleepStates).await?;
    let states = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AppSleepStatesReady(list) => Some(list),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "AppSleepStatesReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &states);
    }

    write_sleep_states_human(out, &states)
}

#[allow(clippy::too_many_arguments)]
async fn run_sleep_app(
    app_id: String,
    mut pids: Vec<u32>,
    name: Option<String>,
    unit_names: Vec<String>,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let mut display_name = name.unwrap_or_else(|| app_id.clone());

    if pids.is_empty() && unit_names.is_empty() {
        let events = run_command(
            backend,
            CoreCommand::SampleAggregatedApps {
                include_background_services: true,
            },
        )
        .await?;
        let groups = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::AggregatedAppsReady(g) => Some(g),
                _ => None,
            })
            .unwrap_or_default();

        let needle = app_id.to_ascii_lowercase();
        let matched = groups
            .iter()
            .find(|g| g.group_id.eq_ignore_ascii_case(&app_id))
            .or_else(|| {
                groups
                    .iter()
                    .find(|g| g.display_name.eq_ignore_ascii_case(&app_id))
            })
            .or_else(|| {
                groups.iter().find(|g| {
                    g.group_id.to_ascii_lowercase().contains(&needle)
                        || g.display_name.to_ascii_lowercase().contains(&needle)
                })
            });

        if let Some(group) = matched {
            pids = group.pids.clone();
            display_name = group.display_name.clone();
        }
    }

    if !dry_run && !yes {
        let pids_str = format!("{pids:?}");
        let prompt = cli_tr_fmt(
            "cli.sleep.sleep_prompt",
            &[
                ("name", &display_name),
                ("id", &app_id),
                ("pids", &pids_str),
            ],
        );
        if !confirm.confirm_action(&prompt, cli_tr("cli.sleep.sleep_action"))? {
            return Err(CliExitError::cancelled(cli_tr("cli.sleep.sleep_aborted")).into());
        }
    }

    let events = run_command(
        backend,
        CoreCommand::SleepApp {
            app_id,
            display_name,
            pids,
            unit_names,
            dry_run,
        },
    )
    .await?;
    let record = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AppSleepUpdated(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "AppSleepUpdated")],
                )
            )
        })?;

    if json {
        return write_json(out, &record);
    }

    write_sleep_record_human(out, &record)
}

async fn run_wake_app(
    app_id: String,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if !dry_run && !yes {
        let prompt = cli_tr_fmt("cli.sleep.wake_prompt", &[("id", &app_id)]);
        if !confirm.confirm_action(&prompt, cli_tr("cli.sleep.wake_action"))? {
            return Err(CliExitError::cancelled(cli_tr("cli.sleep.wake_aborted")).into());
        }
    }

    let events = run_command(backend, CoreCommand::WakeApp { app_id, dry_run }).await?;
    let record = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AppSleepUpdated(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "AppSleepUpdated")],
                )
            )
        })?;

    if json {
        return write_json(out, &record);
    }

    write_sleep_record_human(out, &record)
}

async fn run_restore_all(
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if !dry_run && !yes {
        let prompt = cli_tr("cli.sleep.restore_all_prompt");
        if !confirm.confirm_action(prompt, cli_tr("cli.sleep.restore_all_action"))? {
            return Err(CliExitError::cancelled(cli_tr("cli.sleep.restore_all_aborted")).into());
        }
    }

    let events = run_command(backend, CoreCommand::RestoreAllAppSleep { dry_run }).await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AppSleepRestoreAllReady(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "AppSleepRestoreAllReady")],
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
            "cli.sleep.restore_all_summary",
            &[
                ("apps", &format_number(report.restored_apps.len())),
                ("units", &format_number(report.restored_units.len())),
                ("failures", &format_number(report.failures.len())),
            ],
        )
    )
    .into_diagnostic()?;
    for failure in &report.failures {
        writeln!(out, "  ! {failure}").into_diagnostic()?;
    }
    Ok(())
}

fn write_sleep_record_human(out: &mut dyn Write, rec: &AppSleepStateRecord) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.sleep.record_line",
            &[
                ("name", &rec.display_name),
                ("id", &rec.app_id),
                ("state", &rec.state),
                ("platform", &rec.platform),
                ("ram", &format_bytes(rec.estimated_ram_bytes)),
                ("pids", &rec.suspended_pids_json),
            ],
        )
    )
    .into_diagnostic()?;
    Ok(())
}

fn write_sleep_states_human(
    out: &mut dyn Write,
    states: &[AppSleepStateRecord],
) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.sleep.list_title",
            &[("count", &format_number(states.len()))],
        )
    )
    .into_diagnostic()?;
    if states.is_empty() {
        writeln!(out, "{}", cli_tr("cli.sleep.list_empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {} {} {:>10}  {}",
        pad_display(cli_tr("cli.sleep.col_app_id"), 24),
        pad_display(cli_tr("cli.sleep.col_display_name"), 20),
        pad_display(cli_tr("cli.sleep.col_state"), 12),
        cli_tr("cli.sleep.col_est_ram"),
        cli_tr("cli.sleep.col_pids"),
    )
    .into_diagnostic()?;
    for rec in states {
        writeln!(
            out,
            "{} {} {} {:>10}  {}",
            pad_display(&rec.app_id, 24),
            pad_display(&rec.display_name, 20),
            pad_display(&rec.state, 12),
            format_bytes(rec.estimated_ram_bytes),
            rec.suspended_pids_json
        )
        .into_diagnostic()?;
    }
    Ok(())
}
