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

use crate::cli::{DaemonArgs, DaemonSubcommand};
use crate::commands::CtrlCGuard;
use crate::output::{format_age_secs, format_bytes, write_json};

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonAttachOutput {
    pub detached: bool,
    pub job: Option<BackgroundJobInfo>,
    pub events: Vec<CoreEvent>,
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
        return Err(miette!(
            "--detach requires the background daemon (remove --standalone / BROOMIE_NO_DAEMON)"
        ));
    }

    let client = connect_or_spawn_daemon(ClientKind::Cli).await?;
    let job = client
        .submit_background_job(label, cmd)
        .await
        .into_diagnostic()?;
    write_job_submitted(out, &job, json)
}

/// Dispatches `broomie daemon <run|start|stop|status|jobs|attach|cancel|schema>`.
pub async fn run_daemon_command(args: DaemonArgs, out: &mut dyn Write) -> miette::Result<()> {
    let mut stderr = std::io::stderr();
    run_daemon_command_with_io(args, true, out, &mut stderr).await
}

#[allow(dead_code)]
pub(crate) async fn run_daemon_command_with_options(
    args: DaemonArgs,
    listen_ctrl_c: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let mut stderr = std::io::stderr();
    run_daemon_command_with_io(args, listen_ctrl_c, out, &mut stderr).await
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
            .unwrap_or_else(|| "disabled".to_string());
        mismatches.push(format!(
            "--no-idle-exit requested, but running daemon has idle timeout {running_idle}"
        ));
    } else if let Some(req_secs) = idle_timeout {
        let expected = if req_secs == 0 { None } else { Some(req_secs) };
        if status.idle_timeout_secs != expected {
            let requested_desc = expected
                .map(|s| format!("{s}s"))
                .unwrap_or_else(|| "disabled (persistent)".to_string());
            let running_desc = if status.persistent {
                "persistent (no idle exit)".to_string()
            } else {
                status
                    .idle_timeout_secs
                    .map(|s| format!("{s}s"))
                    .unwrap_or_else(|| "disabled".to_string())
            };
            mismatches.push(format!(
                "--idle-timeout {req_secs} ({requested_desc}) requested, but running daemon is {running_desc}"
            ));
        }
    }

    if embed_sentinel && !status.sentinel_embedded {
        mismatches.push(
            "--embed-sentinel requested, but running daemon does not have sentinel embedded"
                .to_string(),
        );
    }

    mismatches
}

pub(crate) async fn run_daemon_command_with_io(
    args: DaemonArgs,
    listen_ctrl_c: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        DaemonSubcommand::Schema { json: _ } => {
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
            json,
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
                        "Warning: connected to already-running daemon (pid {}); requested flags differ and were not applied: {}. Restart the daemon (`broomie daemon stop && broomie daemon start ...`) to apply new flags.",
                        status.pid,
                        mismatches.join("; ")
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
        DaemonSubcommand::Stop { force, json } => {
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
                writeln!(out, "Broomie daemon is not running.").into_diagnostic()?;
                return Ok(());
            };

            let (accepted, reason) = client
                .request_shutdown(true, force)
                .await
                .into_diagnostic()?;
            finish_daemon_stop(accepted, &reason, json, out)
        }
        DaemonSubcommand::Status { json } => {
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
                    writeln!(out, "Broomie daemon is not running.").into_diagnostic()?;
                    writeln!(out, "  Socket: {}", endpoint.socket_path.display())
                        .into_diagnostic()?;
                    Ok(())
                }
            }
        }
        DaemonSubcommand::Jobs { json } => {
            let (_paths, _config, endpoint) = resolve_endpoint_and_config()?;
            let client = require_running_daemon(&endpoint).await?;
            let jobs = client.list_background_jobs().await.into_diagnostic()?;
            if json {
                return write_json(out, &jobs);
            }
            write_jobs_human(out, &jobs)
        }
        DaemonSubcommand::Attach { job_id, json } => {
            let (_paths, _config, endpoint) = resolve_endpoint_and_config()?;
            let client = require_running_daemon(&endpoint).await?;
            attach_job(&client, &job_id, json, listen_ctrl_c, out).await
        }
        DaemonSubcommand::Cancel { job_id, json } => {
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
            if json {
                return write_json(out, &output);
            }
            if cancelled {
                writeln!(out, "Cancellation requested for background job '{job_id}'.")
                    .into_diagnostic()?;
            } else {
                writeln!(
                    out,
                    "Background job '{job_id}' was not running or does not exist."
                )
                .into_diagnostic()?;
            }
            Ok(())
        }
    }
}

async fn require_running_daemon(endpoint: &DaemonEndpoint) -> miette::Result<DaemonCoreBackend> {
    connect_existing_if_present(endpoint).await?.ok_or_else(|| {
        miette!(
            "Broomie daemon is not running (socket: {})",
            endpoint.socket_path.display()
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
            "Attaching to background job '{job_id}' (press Ctrl+C to detach without cancelling)..."
        )
        .into_diagnostic()?;
        out.flush().into_diagnostic()?;
    }

    let attach_fut = client.attach_background_job(job_id.to_string(), tx, cancel);
    let drain_fut = async {
        let mut events = Vec::new();
        while let Some(ev) = rx.recv().await {
            if json {
                events.push(ev);
            } else {
                write_attach_event_human(out, &ev)?;
            }
        }
        Ok::<Vec<CoreEvent>, miette::Report>(events)
    };

    let (attach_res, drain_res) = tokio::join!(attach_fut, drain_fut);
    drop(_ctrl_c);
    let collected = drain_res?;

    match attach_res {
        Ok(job) => {
            if json {
                return write_json(
                    out,
                    &DaemonAttachOutput {
                        detached: false,
                        job: Some(job),
                        events: collected,
                    },
                );
            }
            writeln!(
                out,
                "Job '{}' ({}) finished: {} ({} event(s))",
                job.job_id,
                job.label,
                format_job_state(job.state),
                job.event_count
            )
            .into_diagnostic()?;
            if let Some(err) = &job.error {
                writeln!(out, "  Error: {err}").into_diagnostic()?;
            }
            Ok(())
        }
        Err(BroomieError::Cancelled) => {
            if json {
                return write_json(
                    out,
                    &DaemonAttachOutput {
                        detached: true,
                        job: None,
                        events: collected,
                    },
                );
            }
            writeln!(
                out,
                "\nDetached from job '{job_id}' (still running in background)."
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
            writeln!(
                out,
                "  [progress] {module_id}: {scanned_files} file(s), {}",
                format_bytes(*found_bytes)
            )
            .into_diagnostic()?;
        }
        CoreEvent::ScanCompleted(summary) => {
            writeln!(
                out,
                "  [summary] Cleaner scan ({:?}): {} item(s), {} total ({} selected) in {}ms",
                summary.profile,
                summary.items.len(),
                format_bytes(summary.total_bytes),
                format_bytes(summary.selected_bytes),
                summary.duration_ms
            )
            .into_diagnostic()?;
        }
        CoreEvent::DiskTreeReady(tree) => {
            writeln!(
                out,
                "  [summary] Disk tree '{}': {} ({} files, {} dirs)",
                tree.path.display(),
                format_bytes(tree.size_bytes),
                tree.file_count,
                tree.dir_count
            )
            .into_diagnostic()?;
        }
        CoreEvent::LargeOldReady(entries) => {
            writeln!(
                out,
                "  [summary] Large/old files: {} match(es)",
                entries.len()
            )
            .into_diagnostic()?;
        }
        CoreEvent::DuplicatesReady {
            duplicates,
            hygiene,
        } => {
            writeln!(
                out,
                "  [summary] Duplicates: {} group(s), {} wasted across {} file(s); {} empty dir(s), {} broken symlink(s)",
                duplicates.groups.len(),
                format_bytes(duplicates.total_wasted_bytes),
                duplicates.scanned_files,
                hygiene.empty_dirs.len(),
                hygiene.broken_symlinks.len()
            )
            .into_diagnostic()?;
        }
        CoreEvent::MediaDuplicatesReady(report) => {
            writeln!(
                out,
                "  [summary] Media duplicates: {} group(s), {} wasted (images: {}, audio: {}, video: {})",
                report.groups.len(),
                format_bytes(report.total_wasted_bytes),
                report.scanned_images,
                report.scanned_audio,
                report.scanned_video
            )
            .into_diagnostic()?;
        }
        CoreEvent::BrokenFilesReady(report) => {
            writeln!(
                out,
                "  [summary] Broken/mismatched files: scanned {}, broken {}, mismatched {}",
                report.scanned_files,
                report.broken_files.len(),
                report.bad_extensions.len()
            )
            .into_diagnostic()?;
        }
        CoreEvent::Error(msg) => {
            writeln!(out, "  [error] {msg}").into_diagnostic()?;
        }
        other => {
            writeln!(out, "  [event] {other:?}").into_diagnostic()?;
        }
    }
    out.flush().into_diagnostic()?;
    Ok(())
}

fn format_job_state(state: BackgroundJobState) -> &'static str {
    match state {
        BackgroundJobState::Running => "running",
        BackgroundJobState::Completed => "completed",
        BackgroundJobState::Failed => "failed",
        BackgroundJobState::Cancelled => "cancelled",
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

    writeln!(out, "Detached background job submitted").into_diagnostic()?;
    writeln!(out, "  Job ID:  {}", job.job_id).into_diagnostic()?;
    writeln!(out, "  Label:   {}", job.label).into_diagnostic()?;
    writeln!(out, "  State:   {}", format_job_state(job.state)).into_diagnostic()?;
    writeln!(out).into_diagnostic()?;
    writeln!(out, "Follow progress or inspect status:").into_diagnostic()?;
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
        (true, _) => "persistent (no idle exit)".to_string(),
        (false, Some(secs)) => format!("{secs}s"),
        (false, None) => "disabled".to_string(),
    };

    writeln!(out, "Broomie Daemon Status (running)").into_diagnostic()?;
    writeln!(out, "  PID:             {}", status.pid).into_diagnostic()?;
    writeln!(
        out,
        "  Version:         {} (protocol v{})",
        status.binary_version, status.protocol_version
    )
    .into_diagnostic()?;
    writeln!(out, "  Build ID:        {}", status.build_id).into_diagnostic()?;
    writeln!(
        out,
        "  Uptime:          {}",
        format_age_secs(status.uptime_secs)
    )
    .into_diagnostic()?;
    writeln!(out, "  Clients:         {}", status.connected_clients).into_diagnostic()?;
    writeln!(
        out,
        "  Active Work:     {} command(s), {} job(s) ({} total retained)",
        status.active_commands, status.active_jobs, status.total_jobs
    )
    .into_diagnostic()?;
    writeln!(out, "  Idle Timeout:    {idle_desc}").into_diagnostic()?;
    writeln!(
        out,
        "  Warm Telemetry:  {}",
        if status.warm_telemetry_ready {
            "ready"
        } else {
            "warming"
        }
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Sentinel:        {}",
        if status.sentinel_embedded {
            "embedded"
        } else {
            "not embedded"
        }
    )
    .into_diagnostic()?;
    writeln!(out, "  Socket:          {}", status.socket_path).into_diagnostic()?;
    Ok(())
}

fn write_jobs_human(out: &mut dyn Write, jobs: &[BackgroundJobInfo]) -> miette::Result<()> {
    if jobs.is_empty() {
        writeln!(out, "No background jobs.").into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<10}  {:<10}  {:<7}  {:<20}  LABEL",
        "JOB ID", "STATE", "EVENTS", "STARTED AT"
    )
    .into_diagnostic()?;
    for job in jobs {
        writeln!(
            out,
            "{:<10}  {:<10}  {:>7}  {:<20}  {}",
            job.job_id,
            format_job_state(job.state),
            job.event_count,
            job.started_at.format("%Y-%m-%d %H:%M:%S"),
            job.label
        )
        .into_diagnostic()?;
        if let Some(err) = &job.error {
            writeln!(out, "            Error: {err}").into_diagnostic()?;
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
        writeln!(out, "Broomie daemon stopped ({reason}).").into_diagnostic()?;
    }
    if accepted {
        Ok(())
    } else {
        Err(miette!(
            "daemon refused shutdown: {reason} (use --force to stop anyway)"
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
