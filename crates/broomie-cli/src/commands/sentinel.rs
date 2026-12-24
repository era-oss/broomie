use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::monitor::{
    SentinelStatus, existing_sentinel_watch_paths, run_sentinel_watcher,
    run_sentinel_watcher_with_ready,
};
use broomie_core::storage::{SentinelEventRecord, StorageDb};
use broomie_core::{
    CleanSummary, CoreBackend, CoreCommand, CoreEvent, DeletionMode,
    handle_sentinel_candidate_with_profile,
};
use broomie_i18n::format_datetime_secs;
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
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, cli_tr_plural_fmt, current_cli_lang, format_bytes,
    format_number, pad_display, write_json, write_json_line,
};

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
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "SentinelEventsReady")],
                        )
                    )
                })?;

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
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "SentinelEventAcknowledged")],
                        )
                    )
                })?;
            let payload = SentinelAckOutput {
                id: ack_id,
                acknowledged: true,
            };
            if json {
                return write_json(out, &payload);
            }
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.sentinel.ack_done", &[("id", &payload.id.to_string())])
            )
            .into_diagnostic()?;
            Ok(())
        }
        SentinelSubcommand::Install { dry_run, yes } => {
            if dry_run {
                let events = run_command(backend, CoreCommand::SentinelStatus).await?;
                let mut status = extract_sentinel_status(events)?;
                status.service_installed = true;
                status.detail = cli_tr_fmt(
                    "cli.sentinel.dry_run_install",
                    &[("detail", &status.detail)],
                );
                return write_sentinel_status(out, &status, json);
            }
            if !yes
                && !confirm.confirm_optional_non_tty(
                    cli_tr("cli.sentinel.install_prompt"),
                    cli_tr("cli.sentinel.install_action"),
                )?
            {
                return Err(CliExitError::cancelled(cli_tr("cli.sentinel.install_aborted")).into());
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
                status.detail = cli_tr_fmt(
                    "cli.sentinel.dry_run_uninstall",
                    &[("detail", &status.detail)],
                );
                return write_sentinel_status(out, &status, json);
            }
            if !yes
                && !confirm.confirm_optional_non_tty(
                    cli_tr("cli.sentinel.uninstall_prompt"),
                    cli_tr("cli.sentinel.uninstall_action"),
                )?
            {
                return Err(
                    CliExitError::cancelled(cli_tr("cli.sentinel.uninstall_aborted")).into(),
                );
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "SentinelLeftoverItemsReady")],
                )
            )
        })?;

    let item_count = items.len();
    if !dry_run && !yes && !items.is_empty() {
        let total_bytes: u64 = items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
        let prompt = cli_tr_plural_fmt(
            "cli.sentinel.clean_prompt",
            item_count,
            &[
                ("bytes", &format_bytes(total_bytes)),
                ("id", &event_id.to_string()),
            ],
        );
        if !confirm.confirm_destructive(&prompt, DeletionMode::Trash)? {
            return Err(CliExitError::cancelled(cli_tr("cli.sentinel.clean_aborted")).into());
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
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.sentinel.clean_header",
                &[("id", &event_id.to_string())]
            )
        )
        .into_diagnostic()?;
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
    run_sentinel_daemon_with_paths_and_ready(
        backend,
        watch_paths,
        cancel,
        listen_ctrl_c,
        no_notify,
        json,
        None,
        out,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_sentinel_daemon_with_paths_and_ready(
    backend: &Arc<dyn CoreBackend>,
    watch_paths: Vec<PathBuf>,
    cancel: CancellationToken,
    listen_ctrl_c: bool,
    no_notify: bool,
    json: bool,
    on_ready: Option<tokio::sync::oneshot::Sender<()>>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let paths = backend.paths();
    let has_watch_dirs = watch_paths.iter().any(|p| p.is_dir());
    if !has_watch_dirs && !cancel.is_cancelled() {
        return tokio::task::spawn_blocking(move || {
            run_sentinel_watcher(&watch_paths, &cancel, |_| {})
        })
        .await
        .map_err(|e| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.sentinel.watcher_join_err",
                    &[("error", &e.to_string())]
                )
            )
        })?
        .map_err(|e| match e {
            broomie_core::monitor::MonitorError::Io(io_err) => miette!("{io_err}"),
            other => miette!("{other}"),
        });
    }

    let db_path = paths.broomie_telemetry_db();
    // Single background watcher thread writes sequentially; skip spawning a WAL reader pool.
    let db = match StorageDb::open_single(&db_path) {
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

    struct WatcherCancelGuard {
        cancel: CancellationToken,
    }
    impl Drop for WatcherCancelGuard {
        fn drop(&mut self) {
            self.cancel.cancel();
        }
    }

    let (tx, mut rx) = mpsc::channel::<Result<SentinelEventRecord, String>>(128);
    let watcher_cancel = cancel.clone();
    let _watcher_guard = WatcherCancelGuard {
        cancel: watcher_cancel.clone(),
    };
    let watcher_paths = watch_paths.clone();
    let core_paths = paths.clone();
    let core_profile = backend.profile();

    let watcher_handle = tokio::task::spawn_blocking(move || {
        run_sentinel_watcher_with_ready(
            &watcher_paths,
            &watcher_cancel,
            move || {
                if let Some(ready_tx) = on_ready
                    && ready_tx.send(()).is_err()
                {
                    // Receiver already dropped.
                }
            },
            move |candidate| {
                let res = handle_sentinel_candidate_with_profile(
                    &core_profile,
                    &core_paths,
                    db.as_ref(),
                    &candidate,
                    !no_notify,
                )
                .map_err(|e| e.to_string());
                if tx.blocking_send(res).is_err() {
                    // Receiver closed during shutdown.
                }
            },
        )
    });

    let _ctrl_c = listen_ctrl_c.then(|| CtrlCGuard::spawn(&cancel));

    let mut write_err: Option<miette::Report> = None;
    while let Some(item) = rx.recv().await {
        match item {
            Ok(record) => {
                if let Err(err) = write_sentinel_live_event(out, &record, json) {
                    write_err = Some(err);
                    cancel.cancel();
                    break;
                }
            }
            Err(err_msg) => {
                tracing::warn!(error = %err_msg, "failed to handle sentinel candidate");
            }
        }
    }
    drop(rx);

    let watcher_res = watcher_handle
        .await
        .map_err(|e| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.sentinel.watcher_join_err",
                    &[("error", &e.to_string())]
                )
            )
        })?
        .map_err(|e| match e {
            broomie_core::monitor::MonitorError::Io(io_err) => miette!("{io_err}"),
            other => miette!("{other}"),
        });

    if let Some(err) = write_err {
        return Err(err);
    }
    watcher_res?;

    Ok(())
}

fn extract_sentinel_status(events: Vec<CoreEvent>) -> miette::Result<SentinelStatus> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SentinelStatusReady(status) => Some(status),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "SentinelStatusReady")],
                )
            )
        })
}

fn write_sentinel_banner(
    out: &mut dyn Write,
    watch_paths: &[PathBuf],
    no_notify: bool,
) -> miette::Result<()> {
    writeln!(out, "{}", cli_tr("cli.sentinel.banner_started")).into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.sentinel.banner_notifications",
            &[(
                "value",
                if no_notify {
                    cli_tr("cli.sentinel.notify_disabled")
                } else {
                    cli_tr("cli.common.enabled")
                },
            )],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.sentinel.watch_dirs_header",
            &[("count", &format_number(watch_paths.len()))],
        )
    )
    .into_diagnostic()?;
    if watch_paths.is_empty() {
        writeln!(out, "{}", cli_tr("cli.sentinel.watch_dirs_empty")).into_diagnostic()?;
    } else {
        for dir in watch_paths {
            writeln!(out, "    - {}", dir.display()).into_diagnostic()?;
        }
    }
    writeln!(out, "{}", cli_tr("cli.sentinel.press_ctrl_c")).into_diagnostic()?;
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

    let ts = format_datetime_secs(current_cli_lang(), record.captured_at);
    let rem_count = usize::try_from(record.remnant_count).unwrap_or(usize::MAX);
    let remnants_str = cli_tr_plural_fmt(
        "cli.sentinel.remnants",
        rem_count,
        &[("count", &format_number(record.remnant_count))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.sentinel.live_event_line",
            &[
                ("ts", &ts),
                ("app", &record.app_name),
                ("kind", &record.event_kind),
                ("remnants", &remnants_str),
                ("bytes", &format_bytes(record.remnant_bytes)),
                ("trigger", &record.trigger_path),
            ],
        )
    )
    .into_diagnostic()?;
    if record.remnant_count > 0 {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.sentinel.review_hint", &[("app", &record.app_name)])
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

    writeln!(out, "{}", cli_tr("cli.sentinel.status_title")).into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.sentinel.field_backend", &[("value", &status.backend)])
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.sentinel.field_installed",
            &[("value", &status.service_installed.to_string())],
        )
    )
    .into_diagnostic()?;
    if let Some(unit) = &status.unit_path {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.sentinel.field_unit_path",
                &[("value", &unit.display().to_string())],
            )
        )
        .into_diagnostic()?;
    }
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.sentinel.field_detail", &[("value", &status.detail)])
    )
    .into_diagnostic()?;
    writeln!(out, "{}", cli_tr("cli.sentinel.field_safety")).into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.sentinel.watch_dirs_header",
            &[("count", &format_number(status.watch_paths.len()))],
        )
    )
    .into_diagnostic()?;
    if status.watch_paths.is_empty() {
        writeln!(out, "{}", cli_tr("cli.sentinel.empty_watch")).into_diagnostic()?;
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
        "{}",
        cli_tr_plural_fmt(
            "cli.sentinel.events_title",
            events.len(),
            &[("limit", &format_number(limit))],
        )
    )
    .into_diagnostic()?;

    if events.is_empty() {
        writeln!(out, "{}", cli_tr("cli.sentinel.events_empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {} {} {:>8} {:>10}  {}",
        pad_display(cli_tr("cli.sentinel.col_captured"), 24),
        pad_display(cli_tr("cli.sentinel.col_app"), 18),
        pad_display(cli_tr("cli.sentinel.col_event_kind"), 22),
        cli_tr("cli.sentinel.col_remnants"),
        cli_tr("cli.sentinel.col_size"),
        cli_tr("cli.sentinel.col_trigger_path"),
    )
    .into_diagnostic()?;

    let lang = current_cli_lang();
    for ev in events {
        let ts = format_datetime_secs(lang, ev.captured_at);
        writeln!(
            out,
            "{} {} {} {:>8} {:>10}  {}",
            pad_display(&ts, 24),
            pad_display(&ev.app_name, 18),
            pad_display(&ev.event_kind, 22),
            format_number(ev.remnant_count),
            format_bytes(ev.remnant_bytes),
            ev.trigger_path
        )
        .into_diagnostic()?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use broomie_core::MockCoreBackend;
    use std::future::Future;
    use std::pin::Pin;
    use std::time::Duration;

    #[tokio::test]
    async fn run_sentinel_daemon_cancels_and_joins_watcher_on_write_error() {
        struct TempPathsBackend {
            inner: MockCoreBackend,
            paths: broomie_core::platform::StandardPaths,
        }
        impl CoreBackend for TempPathsBackend {
            fn execute<'life0, 'async_trait>(
                &'life0 self,
                cmd: CoreCommand,
                events: mpsc::Sender<CoreEvent>,
                cancel: CancellationToken,
            ) -> Pin<
                Box<
                    dyn Future<Output = Result<(), broomie_core::BroomieError>>
                        + Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.execute(cmd, events, cancel)
            }
            fn profile(&self) -> broomie_core::platform::PlatformProfile {
                self.inner.profile()
            }
            fn config(&self) -> broomie_core::BroomieConfig {
                self.inner.config()
            }
            fn paths(&self) -> broomie_core::platform::StandardPaths {
                self.paths.clone()
            }
            fn is_read_only(&self) -> bool {
                self.inner.is_read_only()
            }
        }

        struct BrokenPipeWriter;
        impl Write for BrokenPipeWriter {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "broken pipe",
                ))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let apps_dir = dir.path().join("Applications");
        std::fs::create_dir_all(&apps_dir).expect("create Applications dir");
        let app_bundle = apps_dir.join("DummyApp.app");
        std::fs::create_dir_all(&app_bundle).expect("create DummyApp.app");

        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let trigger = tokio::spawn(async move {
            if ready_rx.await.is_ok() {
                drop(std::fs::remove_dir(&app_bundle));
            }
        });

        let backend: Arc<dyn CoreBackend> = Arc::new(TempPathsBackend {
            inner: MockCoreBackend::new(),
            paths: broomie_core::platform::StandardPaths::for_home(dir.path().to_path_buf()),
        });
        let cancel = CancellationToken::new();
        let mut out = BrokenPipeWriter;

        let res = tokio::time::timeout(
            Duration::from_secs(10),
            run_sentinel_daemon_with_paths_and_ready(
                &backend,
                vec![apps_dir],
                cancel.clone(),
                false,
                true,
                true,
                Some(ready_tx),
                &mut out,
            ),
        )
        .await
        .expect("daemon should exit promptly when writer fails");
        drop(trigger.await);
        assert!(res.is_err(), "broken pipe writer should return error");
        assert!(
            cancel.is_cancelled(),
            "watcher cancellation token must be cancelled on early write error"
        );
    }
}
