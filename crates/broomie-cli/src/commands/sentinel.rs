use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::monitor::{SentinelStatus, existing_sentinel_watch_paths, run_sentinel_watcher};
use broomie_core::storage::{SentinelEventRecord, StorageDb};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent, handle_sentinel_candidate};
use miette::{IntoDiagnostic, miette};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::cli::{SentinelArgs, SentinelSubcommand};
use crate::commands::run_command;
use crate::output::{format_bytes, truncate, write_json, write_json_line};

/// Dispatches `broomie sentinel <run|status|events|install|uninstall>`.
pub async fn run_sentinel(
    args: SentinelArgs,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let cancel = CancellationToken::new();
    run_sentinel_with_cancel(args, backend, cancel, true, out).await
}

/// Dispatches `broomie sentinel` using an explicit [`CancellationToken`] for deterministic tests.
pub(crate) async fn run_sentinel_with_cancel(
    args: SentinelArgs,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    listen_ctrl_c: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        SentinelSubcommand::Run { no_notify, json } => {
            run_sentinel_daemon(backend, cancel, listen_ctrl_c, no_notify, json, out).await
        }
        SentinelSubcommand::Status { json } => {
            let events = run_command(backend, CoreCommand::SentinelStatus).await?;
            let status = extract_sentinel_status(events)?;
            write_sentinel_status(out, &status, json)
        }
        SentinelSubcommand::Events { limit, json } => {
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
        SentinelSubcommand::Install { json } => {
            let events = run_command(backend, CoreCommand::InstallSentinelService).await?;
            let status = extract_sentinel_status(events)?;
            write_sentinel_status(out, &status, json)
        }
        SentinelSubcommand::Uninstall { json } => {
            let events = run_command(backend, CoreCommand::UninstallSentinelService).await?;
            let status = extract_sentinel_status(events)?;
            write_sentinel_status(out, &status, json)
        }
    }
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

    let db = StorageDb::open(&paths.broomie_telemetry_db()).into_diagnostic()?;

    if json {
        let mut err = std::io::stderr();
        if let Err(banner_err) = write_sentinel_banner(&mut err, &watch_paths, no_notify) {
            eprintln!("sentinel warning: failed to write startup banner: {banner_err}");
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
            let res = handle_sentinel_candidate(&core_paths, Some(&db), &candidate, !no_notify)
                .map_err(|e| e.to_string());
            if tx.send(res).is_err() {
                // Receiver closed during shutdown.
            }
        })
    });

    if listen_ctrl_c {
        let ctrl_c_cancel = cancel.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                ctrl_c_cancel.cancel();
            }
        });
    }

    while let Some(item) = rx.recv().await {
        match item {
            Ok(record) => write_sentinel_live_event(out, &record, json)?,
            Err(err_msg) => {
                eprintln!("sentinel warning: failed to handle candidate: {err_msg}");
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
            "{:<20} {:<18} {:<22} {:>8} {:>10}  {}",
            ts,
            truncate(&ev.app_name, 18),
            truncate(&ev.event_kind, 22),
            ev.remnant_count,
            format_bytes(ev.remnant_bytes),
            ev.trigger_path
        )
        .into_diagnostic()?;
    }

    Ok(())
}
