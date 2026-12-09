use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::monitor::{SentinelStatus, existing_sentinel_watch_paths, run_sentinel_watcher};
use broomie_core::storage::{SentinelEventRecord, StorageDb};
use broomie_core::{
    CleanSummary, CoreBackend, CoreCommand, CoreEvent, DeletionMode, handle_sentinel_candidate,
};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::cli::{SentinelArgs, SentinelSubcommand};
use crate::commands::scan_clean::{
    ensure_clean_did_not_fail_all, evaluate_dry_run_with_safety, extract_clean_summary,
    write_clean_human,
};
use crate::commands::{ConfirmPolicy, CtrlCGuard, run_command};
use crate::output::{CliExitError, format_bytes, pad_display, write_json, write_json_line};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SentinelCleanOutput {
    pub event_id: i64,
    pub item_count: usize,
    #[serde(flatten)]
    pub summary: CleanSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SentinelAckOutput {
    pub id: i64,
    pub acknowledged: bool,
}

/// Dispatches `broomie sentinel <run|status|events|ack|install|uninstall|clean>`.
pub async fn run_sentinel(
    args: SentinelArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let cancel = CancellationToken::new();
    run_sentinel_with_cancel_and_confirm(args, json, backend, cancel, true, confirm, out).await
}

/// Dispatches `broomie sentinel` using an explicit [`CancellationToken`] for deterministic tests.
#[cfg(test)]
pub(crate) async fn run_sentinel_with_cancel(
    args: SentinelArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    listen_ctrl_c: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    run_sentinel_with_cancel_and_confirm(
        args,
        json,
        backend,
        cancel,
        listen_ctrl_c,
        &ConfirmPolicy::Interactive,
        out,
    )
    .await
}

async fn run_sentinel_with_cancel_and_confirm(
    args: SentinelArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    listen_ctrl_c: bool,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        SentinelSubcommand::Run { no_notify } => {
            run_sentinel_daemon(backend, cancel, listen_ctrl_c, no_notify, json, out).await
        }
        SentinelSubcommand::Status => {
            let events = run_command(backend, CoreCommand::SentinelStatus).await?;
            let status = extract_sentinel_status(events)?;
            write_sentinel_status(out, &status, json)
        }
        SentinelSubcommand::Events { limit } => {
            let events = run_command(backend, CoreCommand::ListSentinelEvents { limit }).await?;
            let records = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::SentinelEventsReady(list) => Some(list),
                    _ => None,
                })
                .ok_or_else(|| miette!("backend did not emit SentinelEventsReady event"))?;

            if json {
                return write_json(out, &records);
            }
            write_sentinel_events_human(out, &records, limit)
        }
        SentinelSubcommand::Ack { id } => {
            let events = run_command(backend, CoreCommand::AcknowledgeSentinelEvent { id }).await?;
            let ack_id = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::SentinelEventAcknowledged { id } => Some(id),
                    _ => None,
                })
                .ok_or_else(|| miette!("backend did not emit SentinelEventAcknowledged event"))?;
            let payload = SentinelAckOutput {
                id: ack_id,
                acknowledged: true,
            };
            if json {
                return write_json(out, &payload);
            }
            writeln!(out, "Acknowledged Sentinel event #{}.", payload.id).into_diagnostic()?;
            Ok(())
        }
        SentinelSubcommand::Install { dry_run, yes } => {
            if dry_run {
                let events = run_command(backend, CoreCommand::SentinelStatus).await?;
                let mut status = extract_sentinel_status(events)?;
                status.service_installed = true;
                status.detail = format!(
                    "Dry-run preview: would install Sentinel background service — {}",
                    status.detail
                );
                return write_sentinel_status(out, &status, json);
            }
            if !yes
                && !confirm.confirm_optional_non_tty(
                    "Install and enable the opt-in Sentinel background service?",
                    "sentinel install",
                )?
            {
                return Err(CliExitError::cancelled("sentinel install aborted by user").into());
            }
            let events = run_command(backend, CoreCommand::InstallSentinelService).await?;
            let status = extract_sentinel_status(events)?;
            write_sentinel_status(out, &status, json)
        }
        SentinelSubcommand::Uninstall { dry_run, yes } => {
            if dry_run {
                let events = run_command(backend, CoreCommand::SentinelStatus).await?;
                let mut status = extract_sentinel_status(events)?;
                status.service_installed = false;
                status.detail = format!(
                    "Dry-run preview: would uninstall Sentinel background service — {}",
                    status.detail
                );
                return write_sentinel_status(out, &status, json);
            }
            if !yes
                && !confirm.confirm_optional_non_tty(
                    "Disable and remove the Sentinel background service?",
                    "sentinel uninstall",
                )?
            {
                return Err(CliExitError::cancelled("sentinel uninstall aborted by user").into());
            }
            let events = run_command(backend, CoreCommand::UninstallSentinelService).await?;
            let status = extract_sentinel_status(events)?;
            write_sentinel_status(out, &status, json)
        }
        SentinelSubcommand::Clean {
            event_id,
            dry_run,
            yes,
        } => run_sentinel_clean(event_id, dry_run, yes, json, backend, confirm, out).await,
    }
}

async fn run_sentinel_clean(
    event_id: i64,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(
        backend,
        CoreCommand::BuildSentinelLeftoverItems { event_id },
    )
    .await?;
    let items = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SentinelLeftoverItemsReady { items, .. } => Some(items),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit SentinelLeftoverItemsReady event"))?;

    let item_count = items.len();
    if !dry_run && !yes && !items.is_empty() {
        let total_bytes: u64 = items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
        let prompt = format!(
            "Move {item_count} Sentinel leftover item(s) ({}) for event #{event_id} to Trash?",
            format_bytes(total_bytes)
        );
        if !confirm.confirm_destructive(&prompt, DeletionMode::Trash)? {
            return Err(CliExitError::cancelled("sentinel clean aborted by user").into());
        }
    }

    let summary = if dry_run {
        evaluate_dry_run_with_safety(backend, items, false)?.summary
    } else {
        let clean_events = run_command(
            backend,
            CoreCommand::CleanItems {
                items,
                mode: DeletionMode::Trash,
                allow_active: false,
            },
        )
        .await?;
        extract_clean_summary(clean_events)?
    };

    if json {
        write_json(
            out,
            &SentinelCleanOutput {
                event_id,
                item_count,
                summary: summary.clone(),
            },
        )?;
    } else {
        writeln!(out, "Sentinel Leftover Clean (event #{event_id})").into_diagnostic()?;
        write_clean_human(out, &summary)?;
    }

    ensure_clean_did_not_fail_all(&summary)
}

async fn run_sentinel_daemon(
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    listen_ctrl_c: bool,
    no_notify: bool,
    json: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let paths = backend.paths();
    let watch_paths = existing_sentinel_watch_paths(&paths);
    run_sentinel_daemon_with_paths(
        backend,
        watch_paths,
        cancel,
        listen_ctrl_c,
        no_notify,
        json,
        out,
    )
    .await
}

pub(crate) async fn run_sentinel_daemon_with_paths(
    backend: &Arc<dyn CoreBackend>,
    watch_paths: Vec<PathBuf>,
    cancel: CancellationToken,
    listen_ctrl_c: bool,
    no_notify: bool,
    json: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let paths = backend.paths();
    let has_watch_dirs = watch_paths.iter().any(|p| p.is_dir());
    if !has_watch_dirs && !cancel.is_cancelled() {
        return tokio::task::spawn_blocking(move || {
            run_sentinel_watcher(&watch_paths, &cancel, |_| {})
        })
        .await
        .map_err(|e| miette!("sentinel watcher join error: {e}"))?
        .map_err(|e| match e {
            broomie_core::monitor::MonitorError::Io(io_err) => miette!("{io_err}"),
            other => miette!("{other}"),
        });
    }

    let db_path = paths.broomie_telemetry_db();
    let db = match StorageDb::open(&db_path) {
        Ok(db) => Some(db),
        Err(err) if err.is_newer_schema_version() => {
            tracing::warn!(
                %err,
                path = %db_path.display(),
                supported_schema = broomie_core::storage::LATEST_SCHEMA_VERSION,
                "telemetry database uses a newer schema version than supported by this build; continuing sentinel watcher with local event persistence disabled"
            );
            None
        }
        Err(err) => return Err(err).into_diagnostic(),
    };

    if json {
        let mut err = std::io::stderr();
        if let Err(banner_err) = write_sentinel_banner(&mut err, &watch_paths, no_notify) {
            tracing::warn!(error = %banner_err, "failed to write sentinel startup banner");
        }
    } else {
        write_sentinel_banner(out, &watch_paths, no_notify)?;
    }

    let (tx, mut rx) = mpsc::unbounded_channel::<Result<SentinelEventRecord, String>>();
    let watcher_cancel = cancel.clone();
    let watcher_paths = watch_paths.clone();
    let core_paths = paths.clone();

    let watcher_handle = tokio::task::spawn_blocking(move || {
        run_sentinel_watcher(&watcher_paths, &watcher_cancel, move |candidate| {
            let res = handle_sentinel_candidate(&core_paths, db.as_ref(), &candidate, !no_notify)
                .map_err(|e| e.to_string());
            if tx.send(res).is_err() {
                // Receiver closed during shutdown.
            }
        })
    });

    let _ctrl_c = listen_ctrl_c.then(|| CtrlCGuard::spawn(&cancel));

    while let Some(item) = rx.recv().await {
        match item {
            Ok(record) => write_sentinel_live_event(out, &record, json)?,
            Err(err_msg) => {
                tracing::warn!(error = %err_msg, "failed to handle sentinel candidate");
            }
        }
    }

    watcher_handle
        .await
        .map_err(|e| miette!("sentinel watcher join error: {e}"))?
        .map_err(|e| match e {
            broomie_core::monitor::MonitorError::Io(io_err) => miette!("{io_err}"),
            other => miette!("{other}"),
        })?;

    Ok(())
}

fn extract_sentinel_status(events: Vec<CoreEvent>) -> miette::Result<SentinelStatus> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SentinelStatusReady(status) => Some(status),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit SentinelStatusReady event"))
}

fn write_sentinel_banner(
    out: &mut dyn Write,
    watch_paths: &[PathBuf],
    no_notify: bool,
) -> miette::Result<()> {
    writeln!(
        out,
        "Broomie Sentinel started (strictly read-only: notifications only, never auto-deletes or auto-trashes)."
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Notifications: {}",
        if no_notify {
            "disabled (--no-notify)"
        } else {
            "enabled"
        }
    )
    .into_diagnostic()?;
    writeln!(out, "  Watch Dirs ({}):", watch_paths.len()).into_diagnostic()?;
    if watch_paths.is_empty() {
        writeln!(
            out,
            "    (no existing sentinel watch directories found on this host)"
        )
        .into_diagnostic()?;
    } else {
        for dir in watch_paths {
            writeln!(out, "    - {}", dir.display()).into_diagnostic()?;
        }
    }
    writeln!(out, "  Press Ctrl+C to stop.").into_diagnostic()?;
    out.flush().into_diagnostic()?;
    Ok(())
}

fn write_sentinel_live_event(
    out: &mut dyn Write,
    record: &SentinelEventRecord,
    json: bool,
) -> miette::Result<()> {
    if json {
        return write_json_line(out, record);
    }

    let ts = record.captured_at.format("%Y-%m-%d %H:%M:%S").to_string();
    writeln!(
        out,
        "[{ts}] {} ({}) - {} remnant(s), {} - trigger: {}",
        record.app_name,
        record.event_kind,
        record.remnant_count,
        format_bytes(record.remnant_bytes),
        record.trigger_path
    )
    .into_diagnostic()?;
    if record.remnant_count > 0 {
        writeln!(
            out,
            "  Review with: broomie uninstall \"{}\" --remnants-only",
            record.app_name
        )
        .into_diagnostic()?;
    }
    out.flush().into_diagnostic()?;
    Ok(())
}

pub(crate) fn write_sentinel_status(
    out: &mut dyn Write,
    status: &SentinelStatus,
    json: bool,
) -> miette::Result<()> {
    if json {
        return write_json(out, status);
    }

    writeln!(out, "Sentinel Service Status").into_diagnostic()?;
    writeln!(out, "  Backend:   {}", status.backend).into_diagnostic()?;
    writeln!(out, "  Installed: {}", status.service_installed).into_diagnostic()?;
    if let Some(unit) = &status.unit_path {
        writeln!(out, "  Unit Path: {}", unit.display()).into_diagnostic()?;
    }
    writeln!(out, "  Detail:    {}", status.detail).into_diagnostic()?;
    writeln!(
        out,
        "  Safety:    Opt-in read-only watcher (notifications only, never auto-deletes)"
    )
    .into_diagnostic()?;
    writeln!(out, "  Watch Dirs ({}):", status.watch_paths.len()).into_diagnostic()?;
    if status.watch_paths.is_empty() {
        writeln!(out, "    (none)").into_diagnostic()?;
    } else {
        for dir in &status.watch_paths {
            writeln!(out, "    - {}", dir.display()).into_diagnostic()?;
        }
    }
    Ok(())
}

pub(crate) fn write_sentinel_events_human(
    out: &mut dyn Write,
    events: &[SentinelEventRecord],
    limit: usize,
) -> miette::Result<()> {
    writeln!(
        out,
        "Sentinel Events ({} record(s), limit: {limit})",
        events.len()
    )
    .into_diagnostic()?;

    if events.is_empty() {
        writeln!(out, "(no sentinel events recorded)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<20} {:<18} {:<22} {:>8} {:>10}  TRIGGER PATH",
        "CAPTURED AT", "APP", "EVENT KIND", "REMNANTS", "SIZE"
    )
    .into_diagnostic()?;

    for ev in events {
        let ts = ev.captured_at.format("%Y-%m-%d %H:%M:%S").to_string();
        writeln!(
            out,
            "{:<20} {} {} {:>8} {:>10}  {}",
            ts,
            pad_display(&ev.app_name, 18),
            pad_display(&ev.event_kind, 22),
            ev.remnant_count,
            format_bytes(ev.remnant_bytes),
            ev.trigger_path
        )
        .into_diagnostic()?;
    }

    Ok(())
}
