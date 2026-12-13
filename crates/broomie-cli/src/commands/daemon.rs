use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use broomie_core::daemon::client::connect_or_spawn_with_spawner;
#[cfg(unix)]
use broomie_core::daemon::ensure_secure_socket_dir;
use broomie_core::daemon::{
    BROOMIE_NO_DAEMON_ENV, BackgroundJobInfo, BackgroundJobState, ClientKind, DaemonClientConfig,
    DaemonCoreBackend, DaemonEndpoint, DaemonServer, DaemonServerConfig, DaemonStatusInfo,
    build_id, connect_existing, connect_or_spawn, daemon_protocol_schema, resolve_daemon_endpoint,
    spawn_detached_daemon_with_headless, startup_exe,
};
use broomie_core::platform::StandardPaths;
use broomie_core::{BroomieConfig, BroomieError, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use broomie_i18n::format_datetime;

use crate::cli::{DaemonArgs, DaemonSubcommand};
use crate::commands::CtrlCGuard;
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, cli_tr_plural_fmt, current_cli_lang, format_age_secs,
    format_bytes, format_number, pad_display, write_json, write_json_line,
};

#[cfg(windows)]
const DAEMON_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(not(windows))]
const DAEMON_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatusOutput {
    pub running: bool,
    pub status: Option<DaemonStatusInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStopOutput {
    pub running: bool,
    pub stopped: bool,
    pub accepted: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonCancelOutput {
    pub job_id: String,
    pub cancelled: bool,
}

/// Returns `true` when `BROOMIE_NO_DAEMON` is set to a truthy flag (`1`, `true`, `yes`).
pub(crate) fn is_no_daemon_env_set() -> bool {
    std::env::var(BROOMIE_NO_DAEMON_ENV).is_ok_and(|v| {
        let t = v.trim();
        t == "1" || t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("yes")
    })
}

fn resolve_endpoint_and_config() -> miette::Result<(StandardPaths, BroomieConfig, DaemonEndpoint)> {
    let paths = StandardPaths::resolve().into_diagnostic()?;
    let config = BroomieConfig::load_or_default(&paths).into_diagnostic()?;
    let endpoint = resolve_daemon_endpoint(&paths).into_diagnostic()?;
    Ok((paths, config, endpoint))
}

fn resolve_idle_timeout(
    idle_timeout: Option<u64>,
    no_idle_exit: bool,
    config_default: u64,
) -> Option<u64> {
    if no_idle_exit {
        None
    } else {
        let secs = idle_timeout.unwrap_or(config_default);
        if secs == 0 { None } else { Some(secs) }
    }
}

fn ensure_endpoint_parent_dir(endpoint: &DaemonEndpoint) -> miette::Result<()> {
    #[cfg(unix)]
    if let Some(parent) = endpoint.socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_secure_socket_dir(parent).into_diagnostic()?;
    }
    #[cfg(not(unix))]
    let _ = endpoint;
    Ok(())
}

async fn connect_existing_if_present(
    endpoint: &DaemonEndpoint,
) -> miette::Result<Option<DaemonCoreBackend>> {
    #[cfg(unix)]
    if let Some(parent) = endpoint.socket_path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        return Ok(None);
    }
    connect_existing(endpoint, ClientKind::Cli)
        .await
        .into_diagnostic()
}

/// Connects to or auto-spawns the background daemon using default config & `BROOMIE_DAEMON_SOCKET`.
pub(crate) async fn connect_or_spawn_daemon(
    client_kind: ClientKind,
) -> miette::Result<DaemonCoreBackend> {
    let (_paths, config, endpoint) = resolve_endpoint_and_config()?;
    ensure_endpoint_parent_dir(&endpoint)?;
    let idle_timeout_secs = if config.daemon_idle_timeout_secs == 0 {
        None
    } else {
        Some(config.daemon_idle_timeout_secs)
    };

    let client_cfg = DaemonClientConfig {
        endpoint,
        client_kind,
        auto_spawn: true,
        idle_timeout_secs,
        spawn_exe: None,
        connect_timeout: DAEMON_CONNECT_TIMEOUT,
    };

    connect_or_spawn(client_cfg).await.into_diagnostic()
}

/// Submits a read-only/scan command to the background daemon and prints job metadata.
pub(crate) async fn submit_detached_job(
    standalone: bool,
    label: String,
    cmd: CoreCommand,
    json: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if standalone || is_no_daemon_env_set() {
        return Err(miette!("{}", cli_tr("cli.daemon.detach_requires_daemon")));
    }

    let client = connect_or_spawn_daemon(ClientKind::Cli).await?;
    let job = client
        .submit_background_job(label, cmd)
        .await
        .into_diagnostic()?;
    write_job_submitted(out, &job, json)
}

/// Dispatches `broomie daemon <run|start|stop|status|jobs|attach|cancel|schema>`.
pub async fn run_daemon_command(
    args: DaemonArgs,
    json: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let mut stderr = std::io::stderr();
    run_daemon_command_with_io(args, json, true, out, &mut stderr).await
}

pub(crate) fn daemon_start_flag_mismatch_warnings(
    idle_timeout: Option<u64>,
    no_idle_exit: bool,
    embed_sentinel: bool,
    status: &DaemonStatusInfo,
) -> Vec<String> {
    let mut mismatches = Vec::new();

    if no_idle_exit && !status.persistent {
        let running_idle = status
            .idle_timeout_secs
            .map(|s| format!("{s}s"))
            .unwrap_or_else(|| cli_tr("cli.daemon.idle_disabled").to_string());
        mismatches.push(cli_tr_fmt(
            "cli.daemon.mismatch_no_idle_exit",
            &[("running", &running_idle)],
        ));
    } else if let Some(req_secs) = idle_timeout {
        let expected = if req_secs == 0 { None } else { Some(req_secs) };
        if status.idle_timeout_secs != expected {
            let requested_desc = expected
                .map(|s| format!("{s}s"))
                .unwrap_or_else(|| cli_tr("cli.daemon.idle_disabled_persistent").to_string());
            let running_desc = if status.persistent {
                cli_tr("cli.daemon.idle_persistent_desc").to_string()
            } else {
                status
                    .idle_timeout_secs
                    .map(|s| format!("{s}s"))
                    .unwrap_or_else(|| cli_tr("cli.daemon.idle_disabled").to_string())
            };
            mismatches.push(cli_tr_fmt(
                "cli.daemon.mismatch_idle_timeout",
                &[
                    ("req", &req_secs.to_string()),
                    ("req_desc", &requested_desc),
                    ("running", &running_desc),
                ],
            ));
        }
    }

    if embed_sentinel && !status.sentinel_embedded {
        mismatches.push(cli_tr("cli.daemon.mismatch_sentinel").to_string());
    }

    mismatches
}

pub(crate) async fn run_daemon_command_with_io(
    args: DaemonArgs,
    json: bool,
    listen_ctrl_c: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        DaemonSubcommand::Schema => {
            let schema = daemon_protocol_schema();
            write_json(out, &schema)
        }
        DaemonSubcommand::Run {
            idle_timeout,
            no_idle_exit,
            embed_sentinel,
            headless,
        } => {
            let (_paths, config, endpoint) = resolve_endpoint_and_config()?;
            let idle_timeout_secs = if headless {
                None
            } else {
                resolve_idle_timeout(idle_timeout, no_idle_exit, config.daemon_idle_timeout_secs)
            };
            let server_cfg = DaemonServerConfig {
                endpoint,
                idle_timeout_secs,
                embed_sentinel,
                headless,
            };
            let sid = broomie_core::init_process_session("daemon");
            tracing::info!(
                session_id = sid,
                version = env!("CARGO_PKG_VERSION"),
                build_id = build_id(),
                schema = broomie_core::storage::LATEST_SCHEMA_VERSION,
                target = std::env::consts::OS,
                arch = std::env::consts::ARCH,
                headless,
                "broomie-daemon session started"
            );
            DaemonServer::run(server_cfg).await.into_diagnostic()
        }
        DaemonSubcommand::Start {
            idle_timeout,
            no_idle_exit,
            embed_sentinel,
            headless,
        } => {
            let (_paths, config, endpoint) = resolve_endpoint_and_config()?;
            ensure_endpoint_parent_dir(&endpoint)?;
            let idle_timeout_secs = if headless {
                None
            } else {
                resolve_idle_timeout(idle_timeout, no_idle_exit, config.daemon_idle_timeout_secs)
            };
            let exe = startup_exe();
            let client_cfg = DaemonClientConfig {
                endpoint,
                client_kind: ClientKind::Cli,
                auto_spawn: true,
                idle_timeout_secs,
                spawn_exe: Some(exe.clone()),
                connect_timeout: DAEMON_CONNECT_TIMEOUT,
            };
            let spawned = Arc::new(AtomicBool::new(false));
            let spawned_flag = Arc::clone(&spawned);
            let client = connect_or_spawn_with_spawner(client_cfg, build_id(), move |ep| {
                spawned_flag.store(true, Ordering::Release);
                spawn_detached_daemon_with_headless(
                    &exe,
                    ep,
                    idle_timeout_secs,
                    embed_sentinel,
                    headless,
                )
            })
            .await
            .into_diagnostic()?;

            let status = client.daemon_status().await.into_diagnostic()?;
            if !spawned.load(Ordering::Acquire) {
                let mismatches = daemon_start_flag_mismatch_warnings(
                    idle_timeout,
                    no_idle_exit || headless,
                    embed_sentinel,
                    &status,
                );
                if !mismatches.is_empty()
                    && let Err(write_err) = writeln!(
                        err,
                        "{}",
                        cli_tr_fmt(
                            "cli.daemon.warn_already_running",
                            &[
                                ("pid", &status.pid.to_string()),
                                ("mismatches", &mismatches.join("; ")),
                            ],
                        )
                    )
                    .and_then(|()| err.flush())
                {
                    tracing::debug!(%write_err, "failed to write daemon start flag mismatch warning");
                }
            }
            if json {
                return write_json(out, &status);
            }
            write_daemon_status_details(out, &status)
        }
        DaemonSubcommand::Stop { force } => {
            let (_paths, _config, endpoint) = resolve_endpoint_and_config()?;
            let Some(client) = connect_existing_if_present(&endpoint).await? else {
                let output = DaemonStopOutput {
                    running: false,
                    stopped: false,
                    accepted: false,
                    reason: "daemon is not running".to_string(),
                };
                if json {
                    return write_json(out, &output);
                }
                writeln!(out, "{}", cli_tr("cli.daemon.not_running")).into_diagnostic()?;
                return Ok(());
            };

            let (accepted, reason) = client
                .request_shutdown(true, force)
                .await
                .into_diagnostic()?;
            finish_daemon_stop(accepted, &reason, json, out)
        }
        DaemonSubcommand::Status => {
            let (_paths, _config, endpoint) = resolve_endpoint_and_config()?;
            let maybe_client = connect_existing_if_present(&endpoint).await?;
            let status = match maybe_client {
                Some(client) => Some(client.daemon_status().await.into_diagnostic()?),
                None => None,
            };

            let output = DaemonStatusOutput {
                running: status.is_some(),
                status,
            };
            if json {
                return write_json(out, &output);
            }

            match &output.status {
                Some(info) => write_daemon_status_details(out, info),
                None => {
                    writeln!(out, "{}", cli_tr("cli.daemon.not_running")).into_diagnostic()?;
                    writeln!(
                        out,
                        "{}",
                        cli_tr_fmt(
                            "cli.daemon.socket_line",
                            &[("socket", &endpoint.socket_path.display().to_string())],
                        )
                    )
                    .into_diagnostic()?;
                    Ok(())
                }
            }
        }
        DaemonSubcommand::Jobs => {
            let (_paths, _config, endpoint) = resolve_endpoint_and_config()?;
            let client = require_running_daemon(&endpoint).await?;
            let jobs = client.list_background_jobs().await.into_diagnostic()?;
            if json {
                return write_json(out, &jobs);
            }
            write_jobs_human(out, &jobs)
        }
        DaemonSubcommand::Attach { job_id } => {
            let (_paths, _config, endpoint) = resolve_endpoint_and_config()?;
            let client = require_running_daemon(&endpoint).await?;
            attach_job(&client, &job_id, json, listen_ctrl_c, out).await
        }
        DaemonSubcommand::Cancel { job_id } => {
            let (_paths, _config, endpoint) = resolve_endpoint_and_config()?;
            let client = require_running_daemon(&endpoint).await?;
            let cancelled = client
                .cancel_background_job(&job_id)
                .await
                .into_diagnostic()?;
            let output = DaemonCancelOutput {
                job_id: job_id.clone(),
                cancelled,
            };
            if !cancelled {
                if !json {
                    writeln!(
                        out,
                        "{}",
                        cli_tr_fmt("cli.daemon.job_not_found", &[("job_id", &job_id)])
                    )
                    .into_diagnostic()?;
                }
                return Err(CliExitError::not_found(
                    "job_not_found",
                    cli_tr_fmt("cli.daemon.job_not_found_err", &[("job_id", &job_id)]),
                )
                .into());
            }
            if json {
                return write_json(out, &output);
            }
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.daemon.cancel_requested", &[("job_id", &job_id)])
            )
            .into_diagnostic()?;
            Ok(())
        }
    }
}

async fn require_running_daemon(endpoint: &DaemonEndpoint) -> miette::Result<DaemonCoreBackend> {
    connect_existing_if_present(endpoint).await?.ok_or_else(|| {
        miette!(
            "{}",
            cli_tr_fmt(
                "cli.daemon.not_running_socket",
                &[("socket", &endpoint.socket_path.display().to_string())],
            )
        )
    })
}

async fn attach_job(
    client: &DaemonCoreBackend,
    job_id: &str,
    json: bool,
    listen_ctrl_c: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    attach_job_with_token(
        client,
        job_id,
        json,
        CancellationToken::new(),
        listen_ctrl_c,
        out,
    )
    .await
}

async fn attach_job_with_token(
    client: &DaemonCoreBackend,
    job_id: &str,
    json: bool,
    cancel: CancellationToken,
    listen_ctrl_c: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let (tx, mut rx) = mpsc::channel::<CoreEvent>(128);
    let _ctrl_c = listen_ctrl_c.then(|| CtrlCGuard::spawn(&cancel));

    if !json {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.daemon.attaching", &[("job_id", job_id)])
        )
        .into_diagnostic()?;
        out.flush().into_diagnostic()?;
    }

    let attach_fut = client.attach_background_job(job_id.to_string(), tx, cancel);
    let drain_fut = async {
        while let Some(ev) = rx.recv().await {
            if json {
                let line = serde_json::json!({
                    "type": "event",
                    "event": ev,
                });
                write_json_line(out, &line)?;
            } else {
                write_attach_event_human(out, &ev)?;
            }
        }
        Ok::<(), miette::Report>(())
    };

    let (attach_res, drain_res) = tokio::join!(attach_fut, drain_fut);
    drop(_ctrl_c);
    drain_res?;

    match attach_res {
        Ok(job) => {
            if json {
                return write_json_line(
                    out,
                    &serde_json::json!({
                        "type": "summary",
                        "detached": false,
                        "job": job,
                    }),
                );
            }
            let events_str = cli_tr_plural_fmt(
                "cli.unit.events",
                job.event_count,
                &[("count", &format_number(job.event_count))],
            );
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.daemon.job_finished",
                    &[
                        ("job_id", &job.job_id),
                        ("label", &job.label),
                        ("state", format_job_state(job.state)),
                        ("events", &events_str),
                    ],
                )
            )
            .into_diagnostic()?;
            if let Some(err) = &job.error {
                writeln!(
                    out,
                    "{}",
                    cli_tr_fmt("cli.daemon.error_line", &[("err", err)])
                )
                .into_diagnostic()?;
            }
            Ok(())
        }
        Err(BroomieError::Cancelled) => {
            if json {
                return write_json_line(
                    out,
                    &serde_json::json!({
                        "type": "summary",
                        "detached": true,
                        "job": serde_json::Value::Null,
                    }),
                );
            }
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.daemon.detached", &[("job_id", job_id)])
            )
            .into_diagnostic()?;
            Ok(())
        }
        Err(err) => Err(miette::Report::new(err)),
    }
}

fn write_attach_event_human(out: &mut dyn Write, ev: &CoreEvent) -> miette::Result<()> {
    match ev {
        CoreEvent::ScanProgress {
            module_id,
            scanned_files,
            found_bytes,
        } => {
            let files_str = cli_tr_plural_fmt(
                "cli.unit.files",
                *scanned_files as usize,
                &[("count", &format_number(*scanned_files))],
            );
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.daemon.ev_progress",
                    &[
                        ("module", module_id),
                        ("files", &files_str),
                        ("bytes", &format_bytes(*found_bytes)),
                    ],
                )
            )
            .into_diagnostic()?;
        }
        CoreEvent::ScanCompleted(summary) => {
            let items_str = cli_tr_plural_fmt(
                "cli.unit.items",
                summary.items.len(),
                &[("count", &format_number(summary.items.len()))],
            );
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.daemon.ev_scan_summary",
                    &[
                        (
                            "profile",
                            crate::commands::scan_clean::scan_profile_label(summary.profile)
                        ),
                        ("items", &items_str),
                        ("total", &format_bytes(summary.total_bytes)),
                        ("selected", &format_bytes(summary.selected_bytes)),
                        ("ms", &summary.duration_ms.to_string()),
                    ],
                )
            )
            .into_diagnostic()?;
        }
        CoreEvent::DiskTreeReady(tree) => {
            let files_str = cli_tr_plural_fmt(
                "cli.unit.files",
                tree.file_count as usize,
                &[("count", &format_number(tree.file_count))],
            );
            let dirs_str = cli_tr_plural_fmt(
                "cli.unit.dirs",
                tree.dir_count as usize,
                &[("count", &format_number(tree.dir_count))],
            );
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.daemon.ev_disk_tree",
                    &[
                        ("path", &tree.path.display().to_string()),
                        ("bytes", &format_bytes(tree.size_bytes)),
                        ("files", &files_str),
                        ("dirs", &dirs_str),
                    ],
                )
            )
            .into_diagnostic()?;
        }
        CoreEvent::LargeOldReady(entries) => {
            let matches_str = cli_tr_plural_fmt(
                "cli.unit.matches",
                entries.len(),
                &[("count", &format_number(entries.len()))],
            );
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.daemon.ev_large_old", &[("matches", &matches_str)])
            )
            .into_diagnostic()?;
        }
        CoreEvent::DuplicatesReady {
            duplicates,
            hygiene,
        } => {
            let groups_str = cli_tr_plural_fmt(
                "cli.unit.groups",
                duplicates.groups.len(),
                &[("count", &format_number(duplicates.groups.len()))],
            );
            let files_str = cli_tr_plural_fmt(
                "cli.unit.files",
                duplicates.scanned_files as usize,
                &[("count", &format_number(duplicates.scanned_files))],
            );
            let dirs_str = cli_tr_plural_fmt(
                "cli.unit.empty_dirs",
                hygiene.empty_dirs.len(),
                &[("count", &format_number(hygiene.empty_dirs.len()))],
            );
            let syms_str = cli_tr_plural_fmt(
                "cli.unit.broken_symlinks",
                hygiene.broken_symlinks.len(),
                &[("count", &format_number(hygiene.broken_symlinks.len()))],
            );
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.daemon.ev_duplicates",
                    &[
                        ("groups", &groups_str),
                        ("wasted", &format_bytes(duplicates.total_wasted_bytes)),
                        ("files", &files_str),
                        ("dirs", &dirs_str),
                        ("symlinks", &syms_str),
                    ],
                )
            )
            .into_diagnostic()?;
        }
        CoreEvent::MediaDuplicatesReady(report) => {
            let groups_str = cli_tr_plural_fmt(
                "cli.unit.groups",
                report.groups.len(),
                &[("count", &format_number(report.groups.len()))],
            );
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.daemon.ev_media_dups",
                    &[
                        ("groups", &groups_str),
                        ("wasted", &format_bytes(report.total_wasted_bytes)),
                        ("images", &format_number(report.scanned_images)),
                        ("audio", &format_number(report.scanned_audio)),
                        ("video", &format_number(report.scanned_video)),
                    ],
                )
            )
            .into_diagnostic()?;
        }
        CoreEvent::BrokenFilesReady(report) => {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.daemon.ev_broken",
                    &[
                        ("scanned", &format_number(report.scanned_files)),
                        ("broken", &format_number(report.broken_files.len())),
                        ("mismatched", &format_number(report.bad_extensions.len())),
                    ],
                )
            )
            .into_diagnostic()?;
        }
        CoreEvent::Error(msg) => {
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.daemon.ev_error", &[("msg", msg)])
            )
            .into_diagnostic()?;
        }
        other => {
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.daemon.ev_other", &[("ev", &format!("{other:?}"))])
            )
            .into_diagnostic()?;
        }
    }
    out.flush().into_diagnostic()?;
    Ok(())
}

fn format_job_state(state: BackgroundJobState) -> &'static str {
    match state {
        BackgroundJobState::Running => cli_tr("cli.daemon.state_running"),
        BackgroundJobState::Completed => cli_tr("cli.daemon.state_completed"),
        BackgroundJobState::Failed => cli_tr("cli.daemon.state_failed"),
        BackgroundJobState::Cancelled => cli_tr("cli.daemon.state_cancelled"),
    }
}

fn write_job_submitted(
    out: &mut dyn Write,
    job: &BackgroundJobInfo,
    json: bool,
) -> miette::Result<()> {
    if json {
        return write_json(out, job);
    }

    writeln!(out, "{}", cli_tr("cli.daemon.job_submitted")).into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.daemon.job_id_field", &[("id", &job.job_id)])
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.daemon.job_label_field", &[("label", &job.label)])
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.daemon.job_state_field",
            &[("state", format_job_state(job.state))],
        )
    )
    .into_diagnostic()?;
    writeln!(out).into_diagnostic()?;
    writeln!(out, "{}", cli_tr("cli.daemon.follow_hint")).into_diagnostic()?;
    writeln!(out, "  broomie daemon attach {}", job.job_id).into_diagnostic()?;
    writeln!(out, "  broomie daemon jobs").into_diagnostic()?;
    writeln!(out, "  broomie daemon cancel {}", job.job_id).into_diagnostic()?;
    Ok(())
}

fn write_daemon_status_details(
    out: &mut dyn Write,
    status: &DaemonStatusInfo,
) -> miette::Result<()> {
    let idle_desc = match (status.persistent, status.idle_timeout_secs) {
        (true, _) => cli_tr("cli.daemon.idle_persistent_desc").to_string(),
        (false, Some(secs)) => format!("{secs}s"),
        (false, None) => cli_tr("cli.daemon.idle_disabled").to_string(),
    };

    let cmds_str = cli_tr_plural_fmt(
        "cli.unit.commands",
        status.active_commands,
        &[("count", &format_number(status.active_commands))],
    );
    let jobs_str = cli_tr_plural_fmt(
        "cli.unit.jobs",
        status.active_jobs,
        &[("count", &format_number(status.active_jobs))],
    );

    writeln!(out, "{}", cli_tr("cli.daemon.status_running_header")).into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.daemon.status_pid", &[("pid", &status.pid.to_string())])
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.daemon.status_version",
            &[
                ("ver", &status.binary_version),
                ("proto", &status.protocol_version.to_string()),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.daemon.status_build_id",
            &[("build_id", &status.build_id)]
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.daemon.status_uptime",
            &[("uptime", &format_age_secs(status.uptime_secs))],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.daemon.status_clients",
            &[("clients", &format_number(status.connected_clients))],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.daemon.status_active_work",
            &[
                ("cmds", &cmds_str),
                ("jobs", &jobs_str),
                ("total", &format_number(status.total_jobs)),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.daemon.status_idle", &[("desc", &idle_desc)])
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.daemon.status_warm",
            &[(
                "state",
                cli_tr(if status.warm_telemetry_ready {
                    "cli.daemon.warm_ready"
                } else {
                    "cli.daemon.warm_warming"
                }),
            )],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.daemon.status_sentinel",
            &[(
                "state",
                cli_tr(if status.sentinel_embedded {
                    "cli.daemon.sentinel_embedded"
                } else {
                    "cli.daemon.sentinel_not_embedded"
                }),
            )],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.daemon.status_socket",
            &[("socket", &status.socket_path)]
        )
    )
    .into_diagnostic()?;
    Ok(())
}

fn write_jobs_human(out: &mut dyn Write, jobs: &[BackgroundJobInfo]) -> miette::Result<()> {
    if jobs.is_empty() {
        writeln!(out, "{}", cli_tr("cli.daemon.no_jobs")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{}  {}  {:>7}  {}  {}",
        pad_display(cli_tr("cli.daemon.col_job_id"), 10),
        pad_display(cli_tr("cli.daemon.col_state"), 10),
        cli_tr("cli.daemon.col_events"),
        pad_display(cli_tr("cli.daemon.col_started"), 20),
        cli_tr("cli.daemon.col_label"),
    )
    .into_diagnostic()?;
    let lang = current_cli_lang();
    for job in jobs {
        writeln!(
            out,
            "{}  {}  {:>7}  {}  {}",
            pad_display(&job.job_id, 10),
            pad_display(format_job_state(job.state), 10),
            format_number(job.event_count),
            pad_display(&format_datetime(lang, job.started_at), 20),
            job.label
        )
        .into_diagnostic()?;
        if let Some(err) = &job.error {
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.daemon.jobs_error_line", &[("err", err)])
            )
            .into_diagnostic()?;
        }
    }
    Ok(())
}

fn finish_daemon_stop(
    accepted: bool,
    reason: &str,
    json: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let output = DaemonStopOutput {
        running: true,
        stopped: accepted,
        accepted,
        reason: reason.to_string(),
    };
    if json {
        write_json(out, &output)?;
    } else if accepted {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.daemon.stopped_line", &[("reason", reason)])
        )
        .into_diagnostic()?;
    }
    if accepted {
        Ok(())
    } else {
        Err(miette!(
            "{}",
            cli_tr_fmt("cli.daemon.stop_refused", &[("reason", reason)])
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use broomie_core::daemon::{
        BackgroundJobState, ClientKind, DaemonEndpoint, DaemonServer, DaemonServerConfig,
        connect_existing, ensure_secure_socket_dir,
    };
    use broomie_core::platform::{PlatformProfile, StandardPaths};
    use broomie_core::{BroomieConfig, CoreCommand, CoreEvent, RealCoreBackend};
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;

    use super::attach_job_with_token;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attach_cancel_detaches_without_killing_background_job() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_dir = dir.path().join("s");
        ensure_secure_socket_dir(&sock_dir).expect("secure dir");
        #[cfg(unix)]
        let socket_path = sock_dir.join("d.sock");
        #[cfg(target_os = "windows")]
        let socket_path = {
            use std::sync::atomic::{AtomicU64, Ordering};
            static PIPE_SEQ: AtomicU64 = AtomicU64::new(0);
            let seq = PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
            std::path::PathBuf::from(format!(
                r"\\.\pipe\broomie-attach-test-{}-{seq}",
                std::process::id()
            ))
        };
        let endpoint = DaemonEndpoint {
            socket_path,
            lock_path: sock_dir.join("d.lock"),
        };

        let home = dir.path().join("home");
        let paths = StandardPaths::for_home(home);
        let cfg = BroomieConfig::default();
        // Force User privilege so Windows CI's Administrator token does not invoke a 15s DISM probe.
        let mut profile = PlatformProfile::detect();
        profile.privilege = broomie_core::platform::PrivilegeLevel::User;
        let real = Arc::new(
            RealCoreBackend::with_context(profile, paths, cfg, None).expect("real backend"),
        );

        let shutdown = CancellationToken::new();
        let server = DaemonServer::bind_with_options(
            DaemonServerConfig {
                endpoint: endpoint.clone(),
                idle_timeout_secs: None,
                embed_sentinel: false,
                headless: false,
            },
            real,
            None,
            shutdown.clone(),
        )
        .await
        .expect("bind daemon");
        let server_task = tokio::spawn(async move { server.serve().await });

        let client = connect_existing(&endpoint, ClientKind::Cli)
            .await
            .expect("connect")
            .expect("daemon running");

        let job = client
            .submit_background_job(
                "scan quick",
                CoreCommand::ScanCleaners {
                    profile: broomie_core::ScanProfile::Quick,
                    filter: None,
                    idle_days_override: None,
                    include_recent_projects: false,
                    sweep_days: None,
                },
            )
            .await
            .expect("submit job");

        // Immediately cancel local attach token (simulating Ctrl+C).
        let attach_cancel = CancellationToken::new();
        attach_cancel.cancel();
        let mut out = Vec::new();
        attach_job_with_token(&client, &job.job_id, true, attach_cancel, false, &mut out)
            .await
            .expect("detach cleanly on cancel");

        let val: serde_json::Value = serde_json::from_slice(&out).expect("valid attach json");
        assert_eq!(val["detached"], true);

        // Background job on daemon must NOT be cancelled; wait for completion.
        let mut final_state = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while tokio::time::Instant::now() < deadline {
            let jobs = client.list_background_jobs().await.expect("list jobs");
            if let Some(found) = jobs.iter().find(|j| j.job_id == job.job_id)
                && found.state != BackgroundJobState::Running
            {
                final_state = Some(found.state);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(final_state, Some(BackgroundJobState::Completed));

        // Verify a non-cancelled attach replays events cleanly.
        let (tx, mut rx) = mpsc::channel::<CoreEvent>(64);
        let replay_job = client
            .attach_background_job(&job.job_id, tx, CancellationToken::new())
            .await
            .expect("reattach");
        assert_eq!(replay_job.state, BackgroundJobState::Completed);
        let mut saw_completed = false;
        while let Some(ev) = rx.recv().await {
            if matches!(ev, CoreEvent::ScanCompleted(_)) {
                saw_completed = true;
            }
        }
        assert!(saw_completed);

        shutdown.cancel();
        drop(client);
        drop(server_task.await);
    }

    #[test]
    fn daemon_start_flag_mismatch_warnings_detect_differing_flags() {
        use super::daemon_start_flag_mismatch_warnings;
        use broomie_core::daemon::DaemonStatusInfo;

        let non_persistent = DaemonStatusInfo {
            pid: 4242,
            binary_version: "0.2.0".to_string(),
            build_id: "test".to_string(),
            protocol_version: 1,
            uptime_secs: 10,
            persistent: false,
            idle_timeout_secs: Some(300),
            connected_clients: 1,
            active_commands: 0,
            active_jobs: 0,
            total_jobs: 0,
            sentinel_embedded: false,
            socket_path: "/tmp/d.sock".to_string(),
            warm_telemetry_ready: true,
        };

        // Matching --idle-timeout 300 emits no warnings
        assert!(
            daemon_start_flag_mismatch_warnings(Some(300), false, false, &non_persistent)
                .is_empty()
        );
        // Bare `daemon start` with no flags emits no warnings
        assert!(
            daemon_start_flag_mismatch_warnings(None, false, false, &non_persistent).is_empty()
        );
        // Differing --idle-timeout, --no-idle-exit, and --embed-sentinel all warn
        let w1 = daemon_start_flag_mismatch_warnings(Some(60), false, false, &non_persistent);
        assert_eq!(w1.len(), 1);
        assert!(w1[0].contains("--idle-timeout 60"));

        let w2 = daemon_start_flag_mismatch_warnings(None, true, true, &non_persistent);
        assert_eq!(w2.len(), 2);
        assert!(w2[0].contains("--no-idle-exit"));
        assert!(w2[1].contains("--embed-sentinel"));

        let persistent_with_sentinel = DaemonStatusInfo {
            persistent: true,
            idle_timeout_secs: None,
            sentinel_embedded: true,
            ..non_persistent
        };
        assert!(
            daemon_start_flag_mismatch_warnings(None, true, true, &persistent_with_sentinel)
                .is_empty()
        );
        let w3 =
            daemon_start_flag_mismatch_warnings(Some(60), false, false, &persistent_with_sentinel);
        assert_eq!(w3.len(), 1);
        assert!(w3[0].contains("--idle-timeout 60"));
    }

    #[test]
    fn finish_daemon_stop_exits_nonzero_when_refused_in_human_and_json_modes() {
        let mut out_json = Vec::new();
        let err = super::finish_daemon_stop(false, "active background jobs", true, &mut out_json)
            .expect_err("refused stop in json mode must error");
        assert!(err.to_string().contains("active background jobs"));
        let val: serde_json::Value = serde_json::from_slice(&out_json).expect("valid json");
        assert_eq!(val["stopped"], false);
        assert_eq!(val["accepted"], false);
        assert_eq!(val["running"], true);
        assert_eq!(val["reason"], "active background jobs");

        let mut out_human = Vec::new();
        let err_human =
            super::finish_daemon_stop(false, "active background jobs", false, &mut out_human)
                .expect_err("refused stop in human mode must error");
        assert!(err_human.to_string().contains("active background jobs"));
        assert!(out_human.is_empty());

        let mut out_ok = Vec::new();
        super::finish_daemon_stop(true, "daemon shutting down", true, &mut out_ok)
            .expect("accepted stop should succeed");
        let val_ok: serde_json::Value = serde_json::from_slice(&out_ok).expect("valid json");
        assert_eq!(val_ok["stopped"], true);
    }
}
