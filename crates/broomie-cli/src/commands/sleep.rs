use std::io::Write;
use std::sync::Arc;

use broomie_core::storage::AppSleepStateRecord;
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};

use crate::cli::{SleepArgs, SleepSubcommand};
use crate::commands::{ConfirmPolicy, run_command};
use crate::output::{format_bytes, pad_display, write_json};

/// Dispatches `broomie sleep <list|sleep|wake>`.
pub async fn run_sleep(
    args: SleepArgs,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let dry_run = args.dry_run;
    let yes = args.yes;
    let json = args.json;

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
        .ok_or_else(|| miette!("backend did not emit AppSleepStatesReady event"))?;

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
        let prompt = format!(
            "Pause application `{display_name}` (app_id: `{app_id}`, pids: {pids:?}) using reversible sleep?"
        );
        if !confirm.confirm_action(&prompt, "app sleep")? {
            return Err(miette!("app sleep aborted by user"));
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
        .ok_or_else(|| miette!("backend did not emit AppSleepUpdated event"))?;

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
        let prompt = format!("Resume sleeping application `{app_id}`?");
        if !confirm.confirm_action(&prompt, "app wake")? {
            return Err(miette!("app wake aborted by user"));
        }
    }

    let events = run_command(backend, CoreCommand::WakeApp { app_id, dry_run }).await?;
    let record = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AppSleepUpdated(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit AppSleepUpdated event"))?;

    if json {
        return write_json(out, &record);
    }

    write_sleep_record_human(out, &record)
}

fn write_sleep_record_human(out: &mut dyn Write, rec: &AppSleepStateRecord) -> miette::Result<()> {
    writeln!(
        out,
        "App Sleep: {} ({}) | state={} | platform={} | est_ram={} | pids={}",
        rec.display_name,
        rec.app_id,
        rec.state,
        rec.platform,
        format_bytes(rec.estimated_ram_bytes),
        rec.suspended_pids_json
    )
    .into_diagnostic()?;
    Ok(())
}

fn write_sleep_states_human(
    out: &mut dyn Write,
    states: &[AppSleepStateRecord],
) -> miette::Result<()> {
    writeln!(out, "Application Sleep States ({})", states.len()).into_diagnostic()?;
    if states.is_empty() {
        writeln!(out, "(no sleeping or woken application records)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<24} {:<20} {:<12} {:>10}  PIDS",
        "APP ID", "DISPLAY NAME", "STATE", "EST RAM"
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
