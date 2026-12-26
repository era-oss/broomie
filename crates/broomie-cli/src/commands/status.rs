use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use broomie_core::analyzer::OutdatedReport;
use broomie_core::monitor::{
    AgentTreeSnapshot, BootProfileReport, DeepSensorsSnapshot, HardwareHealthSnapshot, HealthGrade,
    ProcessBandwidthSnapshot, ProcessSocketSummary, PrometheusMetricsSnapshot, ResourceSnapshot,
    SystemHealthScore, compute_health_score_with_hardware, compute_health_score_with_smart_reports,
    normalize_prometheus_bind, serve_prometheus_metrics_on_listener,
};
use broomie_core::platform::http::{execute as http_execute, stream_to_writer};
use broomie_core::platform::{PlatformProfile, StandardPaths, SysProcessBackend};
use broomie_core::update_install::{
    build_update_http_options, is_elf_payload, is_msi_payload, verify_download,
};
use broomie_core::{
    BROOMIE_NO_DAEMON_ENV, BROOMIE_NO_UPDATE_CHECK_ENV, BackendMode, BroomieError, CoreBackend,
    CoreCommand, CoreEvent, DEFAULT_UPDATE_REPO, SelfUpdateRequest, StageUpdateRequest,
    UpdateApplyResult, UpdateChannel, UpdateCheckInfo, UpdateCheckResult, UpdateInstallTarget,
    UpdateMethod, UpdatePackage, UpdateProgress, UpdateStage, check_daemon_busy_for_self_update,
    check_github_release_cached, check_github_release_cached_for_channel,
    detect_update_install_target, ensure_daemon_pid_stopped, extract_binary_from_archive_bytes,
    handoff_manifest_path, host_dist_target_triple, parse_sha256_checksum, plan_update_install,
    prepare_daemon_for_self_update, resolve_daemon_endpoint, run_self_update_with_pre_swap,
    spawn_relaunch_after_exit, stage_and_verify_update, strip_v_prefix, verify_sha256sums_minisig,
};
use broomie_i18n::format_datetime;
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::cli::{OutdatedArgs, StatusArgs, UpdateArgs};
use crate::commands::telemetry::{
    write_bandwidth_human, write_boot_profile_human, write_deep_sensors_human,
};
use crate::commands::{ConfirmPolicy, CtrlCGuard, run_command, run_command_core_with_cancel};
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, cli_tr_plural_fmt, current_cli_lang, format_bytes,
    format_number, pad_display, write_json,
};

fn health_grade_label(grade: HealthGrade) -> &'static str {
    match grade {
        HealthGrade::Healthy => cli_tr("cli.care.grade_healthy"),
        HealthGrade::Fair => cli_tr("cli.care.grade_fair"),
        HealthGrade::Warning => cli_tr("cli.care.grade_warning"),
        HealthGrade::Critical => cli_tr("cli.care.grade_critical"),
    }
}

const MIN_WATCH_INTERVAL_SECS: u64 = 1;
const MAX_WATCH_INTERVAL_SECS: u64 = 3600;
const STATUS_NETWORK_TOP_N: usize = 10;

/// Combined telemetry payload emitted by `broomie status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusOutput {
    pub health: SystemHealthScore,
    pub resources: ResourceSnapshot,
    pub hardware: HardwareHealthSnapshot,
    pub agents: AgentTreeSnapshot,
    pub agent_anomalies: usize,
    pub network: Vec<ProcessSocketSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth: Option<ProcessBandwidthSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deep_sensors: Option<DeepSensorsSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_profile: Option<BootProfileReport>,
}

#[derive(Debug, Clone, Copy, Default)]
struct StatusProbeFlags {
    bandwidth: bool,
    packet_probe: bool,
    sensors: bool,
    boot: bool,
}

/// Runs `broomie status [--json] [--watch] [--interval N] [--count N] [--bandwidth] [--packet-probe] [--sensors] [--boot] [--prometheus [ADDR]]`.
pub async fn run_status(
    args: StatusArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let interval_secs = args
        .interval
        .clamp(MIN_WATCH_INTERVAL_SECS, MAX_WATCH_INTERVAL_SECS);

    if let Some(cli_bind) = args.prometheus {
        if json
            || args.watch
            || args.count.is_some()
            || args.bandwidth
            || args.packet_probe
            || args.sensors
            || args.boot
        {
            return Err(CliExitError::usage(
                "conflicting_flags",
                cli_tr("cli.status.prometheus_conflict"),
            )
            .into());
        }
        let bind_spec = resolve_prometheus_bind_spec(cli_bind, backend.config().prometheus_bind);
        let cancel = CancellationToken::new();
        let _ctrl_c = CtrlCGuard::spawn(&cancel);
        return run_status_prometheus_with_cancel(&bind_spec, interval_secs, backend, cancel, out)
            .await;
    }

    let probes = StatusProbeFlags {
        bandwidth: args.bandwidth || args.packet_probe,
        packet_probe: args.packet_probe,
        sensors: args.sensors,
        boot: args.boot,
    };

    if !args.watch {
        let cancel = CancellationToken::new();
        let _ctrl_c = CtrlCGuard::spawn(&cancel);
        let status = sample_status_once_with_cancel(backend, probes, &cancel).await?;
        if json {
            return write_json(out, &status);
        }
        return write_status_human(out, &status, None);
    }

    if args.count == Some(0) {
        return Ok(());
    }

    let cancel = CancellationToken::new();
    let _ctrl_c = CtrlCGuard::spawn(&cancel);
    let mut tick: usize = 0;
    loop {
        if cancel.is_cancelled() {
            break;
        }
        tick += 1;
        let status = match sample_status_once_with_cancel(backend, probes, &cancel).await {
            Ok(status) => status,
            Err(err) if cancel.is_cancelled() => {
                tracing::debug!(%err, "status watch interrupted by cancellation");
                break;
            }
            Err(err) => return Err(err),
        };

        if json {
            let line = serde_json::to_string(&status).into_diagnostic()?;
            writeln!(out, "{line}").into_diagnostic()?;
            out.flush().into_diagnostic()?;
        } else {
            if tick > 1 {
                writeln!(out).into_diagnostic()?;
            }
            write_status_human(out, &status, Some(tick))?;
            out.flush().into_diagnostic()?;
        }

        if args.count.is_some_and(|max| tick >= max) {
            break;
        }
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_secs(interval_secs)) => {}
        }
    }

    Ok(())
}

async fn sample_status_once_with_cancel(
    backend: &Arc<dyn CoreBackend>,
    probes: StatusProbeFlags,
    cancel: &CancellationToken,
) -> miette::Result<StatusOutput> {
    let bw_fut = async {
        if probes.bandwidth {
            Some(
                run_command_core_with_cancel(
                    backend,
                    CoreCommand::SampleProcessBandwidth {
                        enable_packet_probe: probes.packet_probe.then_some(true),
                    },
                    cancel.clone(),
                    false,
                )
                .await,
            )
        } else {
            None
        }
    };
    let sensors_fut = async {
        if probes.sensors {
            Some(
                run_command_core_with_cancel(
                    backend,
                    CoreCommand::SampleDeepSensors,
                    cancel.clone(),
                    false,
                )
                .await,
            )
        } else {
            None
        }
    };
    let boot_fut = async {
        if probes.boot {
            Some(
                run_command_core_with_cancel(
                    backend,
                    CoreCommand::ProfileBootTime,
                    cancel.clone(),
                    false,
                )
                .await,
            )
        } else {
            None
        }
    };

    let (res_events, hw_events, agent_events, net_events, bw_events, sensors_events, boot_events) = tokio::join!(
        run_command_core_with_cancel(backend, CoreCommand::SampleResources, cancel.clone(), false),
        run_command_core_with_cancel(
            backend,
            CoreCommand::SampleHardwareHealth,
            cancel.clone(),
            false
        ),
        run_command_core_with_cancel(backend, CoreCommand::ScanAgents, cancel.clone(), false),
        run_command_core_with_cancel(
            backend,
            CoreCommand::SampleProcessNetwork {
                top: STATUS_NETWORK_TOP_N,
            },
            cancel.clone(),
            false
        ),
        bw_fut,
        sensors_fut,
        boot_fut,
    );

    let resources = res_events
        .map_err(miette::Report::new)?
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::ResourceTick(snap) => Some(*snap),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "ResourceTick")],
                )
            )
        })?;

    let hardware = match hw_events {
        Ok(events) => events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::HardwareHealthReady(snap) => Some(snap),
                _ => None,
            })
            .unwrap_or_else(|| {
                tracing::debug!(
                    "SampleHardwareHealth did not emit HardwareHealthReady; degrading to empty snapshot"
                );
                HardwareHealthSnapshot {
                    battery: None,
                    smart_disks: Vec::new(),
                    bluetooth_batteries: Vec::new(),
                }
            }),
        Err(err) => {
            tracing::debug!(%err, "SampleHardwareHealth probe failed; degrading to empty snapshot");
            HardwareHealthSnapshot {
                battery: None,
                smart_disks: Vec::new(),
                bluetooth_batteries: Vec::new(),
            }
        }
    };

    let agents = agent_events
        .map_err(miette::Report::new)?
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AgentTick(snap) => Some(snap),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "AgentTick")]
                )
            )
        })?;

    let network = match net_events {
        Ok(events) => events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::ProcessNetworkReady(list) => Some(list),
                _ => None,
            })
            .unwrap_or_else(|| {
                tracing::debug!(
                    "SampleProcessNetwork did not emit ProcessNetworkReady; degrading to empty list"
                );
                Vec::new()
            }),
        Err(err) => {
            tracing::debug!(%err, "SampleProcessNetwork probe failed; degrading to empty list");
            Vec::new()
        }
    };

    let bandwidth = match bw_events {
        Some(res) => {
            let snap = res
                .map_err(miette::Report::new)?
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::ProcessBandwidthReady(s) => Some(*s),
                    _ => None,
                })
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "ProcessBandwidthReady")],
                        )
                    )
                })?;
            Some(snap)
        }
        None => None,
    };

    let deep_sensors = match sensors_events {
        Some(res) => {
            let snap = res
                .map_err(miette::Report::new)?
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::DeepSensorsReady(s) => Some(*s),
                    _ => None,
                })
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "DeepSensorsReady")],
                        )
                    )
                })?;
            Some(snap)
        }
        None => None,
    };

    let boot_profile = match boot_events {
        Some(res) => {
            let report = res
                .map_err(miette::Report::new)?
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::BootProfileReady(r) => Some(*r),
                    _ => None,
                })
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "BootProfileReady")],
                        )
                    )
                })?;
            Some(report)
        }
        None => None,
    };

    let agent_anomalies = agents.zombie_count + agents.orphan_count + agents.runaway_count;
    let health = compute_health_score_with_hardware(&resources, agent_anomalies, Some(&hardware));

    Ok(StatusOutput {
        health,
        resources,
        hardware,
        agents,
        agent_anomalies,
        network,
        bandwidth,
        deep_sensors,
        boot_profile,
    })
}

fn write_status_human(
    out: &mut dyn Write,
    status: &StatusOutput,
    watch_tick: Option<usize>,
) -> miette::Result<()> {
    let tick_suffix = watch_tick
        .map(|t| cli_tr_fmt("cli.status.tick_suffix", &[("tick", &t.to_string())]))
        .unwrap_or_default();
    let ts = format_datetime(current_cli_lang(), status.resources.captured_at);
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.status.header_line",
            &[("tick", &tick_suffix), ("ts", &ts)],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.status.health_score",
            &[
                ("score", &status.health.score.to_string()),
                ("grade", health_grade_label(status.health.grade)),
            ],
        )
    )
    .into_diagnostic()?;

    if !status.health.warnings.is_empty() {
        writeln!(out, "{}", cli_tr("cli.status.warnings_heading")).into_diagnostic()?;
        for warning in &status.health.warnings {
            writeln!(out, "  - {warning}").into_diagnostic()?;
        }
    }

    let r = &status.resources;
    let temp_suffix = match (r.cpu_temp_celsius, r.gpu_temp_celsius) {
        (Some(c), Some(g)) => cli_tr_fmt(
            "cli.status.cpu_temp_both",
            &[("cpu", &format!("{c:.1}")), ("gpu", &format!("{g:.1}"))],
        ),
        (Some(c), None) => cli_tr_fmt("cli.status.cpu_temp_cpu", &[("cpu", &format!("{c:.1}"))]),
        (None, Some(g)) => cli_tr_fmt("cli.status.cpu_temp_gpu", &[("gpu", &format!("{g:.1}"))]),
        (None, None) => String::new(),
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.status.cpu_line",
            &[
                ("pct", &format!("{:.1}", r.cpu_total_percent)),
                ("l1", &format!("{:.2}", r.load_avg[0])),
                ("l2", &format!("{:.2}", r.load_avg[1])),
                ("l3", &format!("{:.2}", r.load_avg[2])),
                ("temp", &temp_suffix),
            ],
        )
    )
    .into_diagnostic()?;

    let mem_pct = if r.mem_total_bytes > 0 {
        (r.mem_used_bytes as f64 / r.mem_total_bytes as f64) * 100.0
    } else {
        0.0
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.status.ram_line",
            &[
                ("used", &format_bytes(r.mem_used_bytes)),
                ("total", &format_bytes(r.mem_total_bytes)),
                ("pct", &format!("{mem_pct:.1}")),
            ],
        )
    )
    .into_diagnostic()?;

    if r.swap_total_bytes > 0 {
        let swap_pct = (r.swap_used_bytes as f64 / r.swap_total_bytes as f64) * 100.0;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.status.swap_line",
                &[
                    ("used", &format_bytes(r.swap_used_bytes)),
                    ("total", &format_bytes(r.swap_total_bytes)),
                    ("pct", &format!("{swap_pct:.1}")),
                ],
            )
        )
        .into_diagnostic()?;
    } else {
        writeln!(out, "{}", cli_tr("cli.status.swap_none")).into_diagnostic()?;
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.status.net_io_line",
            &[
                ("rx", &format_bytes(r.net_rx_bytes_per_sec.max(0.0) as u64)),
                ("tx", &format_bytes(r.net_tx_bytes_per_sec.max(0.0) as u64)),
            ],
        )
    )
    .into_diagnostic()?;

    if let Some(bat) = &status.hardware.battery
        && bat.present
    {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.status.battery_line", &[("detail", &bat.detail)])
        )
        .into_diagnostic()?;
    }

    if !status.hardware.smart_disks.is_empty() {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.status.smart_disks_header",
                &[("count", &format_number(status.hardware.smart_disks.len()))],
            )
        )
        .into_diagnostic()?;
        for disk in &status.hardware.smart_disks {
            let model_suffix = disk
                .model
                .as_deref()
                .map(|m| format!(" ({m})"))
                .unwrap_or_default();
            writeln!(out, "  {}{}: {}", disk.device, model_suffix, disk.detail)
                .into_diagnostic()?;
        }
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.status.agents_line",
            &[
                ("total", &format_number(status.agents.total_agents)),
                ("active", &format_number(status.agents.active_count)),
                ("anomalies", &format_number(status.agent_anomalies)),
                ("zombie", &format_number(status.agents.zombie_count)),
                ("orphan", &format_number(status.agents.orphan_count)),
                ("runaway", &format_number(status.agents.runaway_count)),
            ],
        )
    )
    .into_diagnostic()?;

    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.status.top_net_header",
            &[("count", &format_number(status.network.len()))],
        )
    )
    .into_diagnostic()?;
    if status.network.is_empty() {
        writeln!(out, "{}", cli_tr("cli.status.top_net_empty")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "  {} {} {:>6} {:>6} {:>5}  {}",
            pad_display(cli_tr("cli.status.col_pid"), 8),
            pad_display(cli_tr("cli.status.col_process"), 22),
            cli_tr("cli.status.col_estab"),
            cli_tr("cli.status.col_listen"),
            cli_tr("cli.status.col_udp"),
            cli_tr("cli.status.col_ports_remotes"),
        )
        .into_diagnostic()?;
        for proc_net in &status.network {
            let ports = if proc_net.local_ports.is_empty() {
                "-".to_string()
            } else {
                proc_net
                    .local_ports
                    .iter()
                    .take(4)
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let remotes = if proc_net.remote_endpoints.is_empty() {
                String::new()
            } else {
                let sample = proc_net
                    .remote_endpoints
                    .iter()
                    .take(2)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(" -> {sample}")
            };
            writeln!(
                out,
                "  {:<8} {} {:>6} {:>6} {:>5}  {}{}",
                proc_net.pid,
                pad_display(&proc_net.process_name, 22),
                format_number(proc_net.tcp_established),
                format_number(proc_net.tcp_listen),
                format_number(proc_net.udp_sockets),
                ports,
                remotes
            )
            .into_diagnostic()?;
        }
    }

    if let Some(bw) = &status.bandwidth {
        writeln!(out).into_diagnostic()?;
        write_bandwidth_human(out, bw)?;
    }
    if let Some(ds) = &status.deep_sensors {
        writeln!(out).into_diagnostic()?;
        write_deep_sensors_human(out, ds)?;
    }
    if let Some(bp) = &status.boot_profile {
        writeln!(out).into_diagnostic()?;
        write_boot_profile_human(out, bp)?;
    }

    Ok(())
}

pub(crate) async fn sample_prometheus_snapshot_from_backend(
    backend: &Arc<dyn CoreBackend>,
    cancel: &CancellationToken,
) -> PrometheusMetricsSnapshot {
    let (res_ev, hw_ev, smart_ev, sensors_ev, usage_ev, agent_ev) = tokio::join!(
        run_command_core_with_cancel(backend, CoreCommand::SampleResources, cancel.clone(), false),
        run_command_core_with_cancel(
            backend,
            CoreCommand::SampleHardwareHealth,
            cancel.clone(),
            false
        ),
        run_command_core_with_cancel(
            backend,
            CoreCommand::SamplePredictiveSmart,
            cancel.clone(),
            false
        ),
        run_command_core_with_cancel(
            backend,
            CoreCommand::SampleDeepSensors,
            cancel.clone(),
            false
        ),
        run_command_core_with_cancel(
            backend,
            CoreCommand::ScanAgentUsage {
                persist_offsets: false,
            },
            cancel.clone(),
            false
        ),
        run_command_core_with_cancel(backend, CoreCommand::ScanAgents, cancel.clone(), false),
    );

    let resources = res_ev.ok().and_then(|evs| {
        evs.into_iter().find_map(|ev| match ev {
            CoreEvent::ResourceTick(s) => Some(*s),
            _ => None,
        })
    });
    let hardware = hw_ev.ok().and_then(|evs| {
        evs.into_iter().find_map(|ev| match ev {
            CoreEvent::HardwareHealthReady(s) => Some(s),
            _ => None,
        })
    });
    let smart_reports = smart_ev
        .ok()
        .and_then(|evs| {
            evs.into_iter().find_map(|ev| match ev {
                CoreEvent::PredictiveSmartReady { reports, .. } => Some(reports),
                _ => None,
            })
        })
        .unwrap_or_default();
    let sensors = sensors_ev.ok().and_then(|evs| {
        evs.into_iter().find_map(|ev| match ev {
            CoreEvent::DeepSensorsReady(s) => Some(*s),
            _ => None,
        })
    });
    let agent_usage = usage_ev.ok().and_then(|evs| {
        evs.into_iter().find_map(|ev| match ev {
            CoreEvent::AgentUsageReady(u) => Some(*u),
            _ => None,
        })
    });
    let agent_anomalies = agent_ev
        .ok()
        .and_then(|evs| {
            evs.into_iter().find_map(|ev| match ev {
                CoreEvent::AgentTick(a) => Some(a.zombie_count + a.orphan_count + a.runaway_count),
                _ => None,
            })
        })
        .unwrap_or(0);

    let health_score = resources.as_ref().map(|res| {
        compute_health_score_with_smart_reports(
            res,
            agent_anomalies,
            hardware.as_ref(),
            &smart_reports,
        )
    });

    PrometheusMetricsSnapshot {
        resources,
        hardware,
        smart_reports,
        sensors,
        agent_usage,
        health_score,
    }
}

pub(crate) async fn run_status_prometheus_on_listener(
    listener: tokio::net::TcpListener,
    interval_secs: u64,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> miette::Result<()> {
    let initial = Arc::new(sample_prometheus_snapshot_from_backend(backend, &cancel).await);
    let state = Arc::new(std::sync::RwLock::new(initial));
    let state_reader = Arc::clone(&state);

    let refresh_backend = Arc::clone(backend);
    let refresh_cancel = cancel.clone();
    let refresh_state = Arc::clone(&state);
    let refresh_interval = Duration::from_secs(interval_secs.max(1));
    let refresh_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = refresh_cancel.cancelled() => break,
                _ = tokio::time::sleep(refresh_interval) => {}
            }
            if refresh_cancel.is_cancelled() {
                break;
            }
            let snap = Arc::new(
                sample_prometheus_snapshot_from_backend(&refresh_backend, &refresh_cancel).await,
            );
            if let Ok(mut guard) = refresh_state.write() {
                *guard = snap;
            }
        }
    });

    let serve_res = serve_prometheus_metrics_on_listener(
        listener,
        move || {
            state_reader
                .read()
                .map(|g| Arc::clone(&*g))
                .unwrap_or_default()
        },
        cancel.clone(),
    )
    .await
    .into_diagnostic();

    cancel.cancel();
    refresh_task.abort();
    drop(refresh_task.await);
    serve_res
}

pub(crate) fn resolve_prometheus_bind_spec(
    cli_bind: Option<String>,
    config_bind: Option<String>,
) -> String {
    cli_bind
        .or(config_bind)
        .unwrap_or_else(|| "127.0.0.1:9100".to_string())
}

pub(crate) async fn run_status_prometheus_with_cancel(
    bind_spec: &str,
    interval_secs: u64,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let bind_addr = normalize_prometheus_bind(bind_spec).into_diagnostic()?;
    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .into_diagnostic()?;
    let local_addr = listener.local_addr().into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.status.prometheus_serving",
            &[("addr", &local_addr.to_string())],
        )
    )
    .into_diagnostic()?;
    out.flush().into_diagnostic()?;
    run_status_prometheus_on_listener(listener, interval_secs, backend, cancel).await
}

/// Structured JSON wrapper for `broomie update --apply` / `--stage-only`.
#[derive(Debug, Clone, Serialize)]
pub struct UpdateApplyCliOutput<'a> {
    #[serde(flatten)]
    pub result: &'a UpdateApplyResult,
    pub signature_verified: bool,
    pub handoff_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub staged_manifest: Option<PathBuf>,
}

#[derive(Debug, Default)]
pub(crate) struct CliProgressRenderer {
    pub(crate) is_tty: bool,
    pub(crate) last_stage: Option<UpdateStage>,
    pub(crate) last_bucket: Option<u32>,
    pub(crate) drew_bar: bool,
}

fn update_stage_label(stage: UpdateStage) -> &'static str {
    match stage {
        UpdateStage::Checking => cli_tr("cli.status.update_stage_checking"),
        UpdateStage::Downloading => cli_tr("cli.status.update_stage_downloading"),
        UpdateStage::Verifying => cli_tr("cli.status.update_stage_verifying"),
        UpdateStage::Installing => cli_tr("cli.status.update_stage_installing"),
        UpdateStage::Finalizing => cli_tr("cli.status.update_stage_finalizing"),
        UpdateStage::Completed => cli_tr("cli.status.update_stage_completed"),
    }
}

pub(crate) fn render_update_progress(
    state: &mut CliProgressRenderer,
    p: &UpdateProgress,
    err: &mut dyn Write,
) {
    if state.is_tty {
        if p.stage == UpdateStage::Downloading {
            let pct = p
                .download_fraction()
                .map(|f| (f * 100.0).round() as u32)
                .unwrap_or(0)
                .min(100);
            let width = 24usize;
            let filled = ((pct as usize) * width) / 100;
            let mut bar = String::with_capacity(width);
            for i in 0..width {
                if i < filled {
                    bar.push('=');
                } else if i == filled && pct < 100 {
                    bar.push('>');
                } else {
                    bar.push(' ');
                }
            }
            let total_str = p
                .total_bytes
                .map(format_bytes)
                .unwrap_or_else(|| "?".to_string());
            drop(write!(
                err,
                "\r\x1b[2K[{bar}] {pct:>3}% ({} / {}) {}",
                format_bytes(p.downloaded_bytes),
                total_str,
                p.detail
            ));
            drop(err.flush());
            state.drew_bar = true;
            state.last_stage = Some(p.stage);
            return;
        }
        if state.last_stage != Some(p.stage) {
            if state.drew_bar {
                drop(writeln!(err));
                state.drew_bar = false;
            }
            drop(writeln!(
                err,
                "[{}] {}",
                update_stage_label(p.stage),
                p.detail
            ));
            drop(err.flush());
            state.last_stage = Some(p.stage);
        }
        return;
    }

    let pct = (p.overall_fraction() * 100.0) as u32;
    let bucket = pct / 10;
    if state.last_stage != Some(p.stage) || state.last_bucket != Some(bucket) {
        state.last_stage = Some(p.stage);
        state.last_bucket = Some(bucket);
        tracing::info!(
            stage = ?p.stage,
            progress_pct = pct,
            detail = %p.detail,
            "CLI self-update progress"
        );
    }
}

/// Runs `broomie update [--check] [--force] [--apply] [--channel stable|beta] [--stage-only] [-y] [--repo OWNER/REPO]`.
pub async fn run_update(
    args: UpdateArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let paths = backend.paths();
    let staging_root = paths.cache_dir.join("updates");
    let apply_profile = backend.profile();
    let stage_profile = backend.profile();
    let channel: UpdateChannel = args
        .channel
        .map(Into::into)
        .unwrap_or_else(|| backend.config().update_channel);
    // Explicit `--apply` or `--stage-only` must never be blocked by a stale 12h "up to date" cache.
    let force_check = args.force || args.apply || args.stage_only;
    let paths_for_check = paths.clone();
    let paths_for_stage = paths.clone();
    let stage_root_for_stage = staging_root.clone();
    run_update_with_full_handlers(
        args,
        json,
        backend,
        confirm,
        None,
        true,
        move |repo, current_version, profile| {
            check_github_release_cached_for_channel(
                &paths_for_check,
                repo,
                current_version,
                profile,
                UpdatePackage::Cli,
                channel,
                force_check,
            )
        },
        move |info, exe, pre_swap| {
            cli_self_update_with_pre_swap(info, exe, &apply_profile, &staging_root, pre_swap)
        },
        move |info, exe| {
            cli_stage_update_only(
                info,
                exe,
                &stage_profile,
                &paths_for_stage,
                &stage_root_for_stage,
            )
        },
        spawn_relaunch_after_exit,
        out,
    )
    .await
}

/// Self-updates the running CLI (standalone binary, Homebrew, or the enclosing `Broomie.app` /
/// AppImage when the CLI ships inside a desktop bundle), rendering a live TTY progress bar to
/// stderr and invoking `pre_swap` only after download, Minisign+SHA-256 verification, and staging succeed.
fn cli_self_update_with_pre_swap<F>(
    info: &UpdateCheckInfo,
    exe: &Path,
    profile: &PlatformProfile,
    staging_root: &Path,
    pre_swap: F,
) -> Result<UpdateApplyResult, BroomieError>
where
    F: FnMut() -> Result<(), BroomieError>,
{
    let target = detect_update_install_target(exe, profile);
    let triple = host_dist_target_triple(profile).ok_or_else(|| {
        BroomieError::Other(cli_tr_fmt(
            "cli.status.unsupported_arch",
            &[("arch", &profile.arch)],
        ))
    })?;
    let mut render_state = CliProgressRenderer {
        is_tty: std::io::stderr().is_terminal(),
        ..Default::default()
    };
    let mut stderr = std::io::stderr();
    let mut on_progress = |p: UpdateProgress| {
        render_update_progress(&mut render_state, &p, &mut stderr);
    };
    let res = run_self_update_with_pre_swap(
        &SelfUpdateRequest {
            info,
            target: &target,
            package: UpdatePackage::Cli,
            target_triple: triple,
            staging_root,
        },
        &mut on_progress,
        &CancellationToken::new(),
        pre_swap,
    );
    if render_state.drew_bar {
        drop(writeln!(std::io::stderr()));
    }
    res
}

struct StageHashingWriter<'a, W: Write> {
    inner: &'a mut W,
    hasher: broomie_core::Sha256Hasher,
    total_bytes: u64,
    expected_size: Option<u64>,
    last_emit: Option<std::time::Instant>,
    on_progress: &'a mut dyn FnMut(UpdateProgress),
}

impl<W: Write> Write for StageHashingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write_all(buf)?;
        self.hasher.update(buf);
        self.total_bytes = self.total_bytes.saturating_add(buf.len() as u64);
        if self
            .last_emit
            .is_none_or(|t| t.elapsed() >= Duration::from_millis(120))
        {
            self.last_emit = Some(std::time::Instant::now());
            (self.on_progress)(UpdateProgress {
                stage: UpdateStage::Downloading,
                downloaded_bytes: self.total_bytes,
                total_bytes: self.expected_size,
                detail: String::new(),
            });
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Downloads, verifies (Minisign + SHA-256), extracts, smoke-probes, and stages an update into
/// `state_dir/update_handoff.json` (`PendingSwap`) without swapping the live binary or exiting.
pub(crate) fn cli_stage_update_only(
    info: &UpdateCheckInfo,
    exe: &Path,
    profile: &PlatformProfile,
    paths: &StandardPaths,
    staging_root: &Path,
) -> Result<(UpdateApplyResult, PathBuf), BroomieError> {
    let target = detect_update_install_target(exe, profile);
    let triple = host_dist_target_triple(profile).ok_or_else(|| {
        BroomieError::Other(cli_tr_fmt(
            "cli.status.unsupported_arch",
            &[("arch", &profile.arch)],
        ))
    })?;
    let plan = plan_update_install(info, &target, triple, UpdatePackage::Cli)?;
    if matches!(
        target,
        UpdateInstallTarget::Homebrew { .. }
            | UpdateInstallTarget::ExternalPackageManager { .. }
            | UpdateInstallTarget::MacAppBundle { .. }
    ) {
        return Err(BroomieError::Other(
            "--stage-only is supported for standalone binaries, Linux AppImage, and Windows MSI installers; use --apply for Homebrew or macOS .app bundles".to_string(),
        ));
    }
    let minisig_url = plan.minisig_url.as_deref().ok_or_else(|| {
        BroomieError::Other(format!(
            "release v{} publishes no `SHA256SUMS.minisig` signature for `{}`; refusing unverified update",
            info.latest_version, plan.asset_name
        ))
    })?;

    let mut render_state = CliProgressRenderer {
        is_tty: std::io::stderr().is_terminal(),
        ..Default::default()
    };
    let mut stderr = std::io::stderr();
    let cancel = CancellationToken::new();

    render_update_progress(
        &mut render_state,
        &UpdateProgress::stage(
            UpdateStage::Verifying,
            format!("Verifying Minisign & SHA-256 for {}", plan.asset_name),
        ),
        &mut stderr,
    );

    let sha_opts = build_update_http_options(&plan.sha256_url, 1024 * 1024, "broomie-self-update")?;
    let sha_resp = http_execute(&sha_opts, &cancel)
        .map_err(|e| BroomieError::Other(format!("checksum fetch failed: {e}")))?;
    if !(200..300).contains(&sha_resp.status) {
        return Err(BroomieError::Other(format!(
            "checksum fetch returned HTTP {}",
            sha_resp.status
        )));
    }
    let checksum_text = String::from_utf8_lossy(&sha_resp.body);
    let expected_sha =
        parse_sha256_checksum(&checksum_text, &plan.asset_name).ok_or_else(|| {
            BroomieError::Other(format!(
                "checksum document missing SHA-256 digest for `{}`",
                plan.asset_name
            ))
        })?;

    let sig_opts = build_update_http_options(minisig_url, 64 * 1024, "broomie-self-update")?;
    let sig_resp = http_execute(&sig_opts, &cancel)
        .map_err(|e| BroomieError::Other(format!("minisig fetch failed: {e}")))?;
    if !(200..300).contains(&sig_resp.status) {
        return Err(BroomieError::Other(format!(
            "minisig fetch returned HTTP {}",
            sig_resp.status
        )));
    }
    let sig_text = String::from_utf8(sig_resp.body)
        .map_err(|e| BroomieError::Other(format!("minisig is not UTF-8: {e}")))?;
    verify_sha256sums_minisig(&sha_resp.body, &sig_text, None)?;

    let ver_clean = strip_v_prefix(&info.latest_version);
    let stage_dir = staging_root.join(format!("staged-{ver_clean}"));
    std::fs::create_dir_all(&stage_dir)?;
    let download_path = stage_dir.join(&plan.asset_name);
    if std::fs::symlink_metadata(&download_path).is_ok() {
        std::fs::remove_file(&download_path)?;
    }

    let mut dl_opts = build_update_http_options(
        &plan.asset_url,
        broomie_core::update_install::MAX_SELF_UPDATE_DOWNLOAD_BYTES,
        "broomie-self-update",
    )?;
    dl_opts.timeout = Duration::from_secs(1800);
    let mut dl_file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&download_path)?;
    let (bytes, actual_sha) = {
        let mut on_dl_progress = |p: UpdateProgress| {
            render_update_progress(&mut render_state, &p, &mut stderr);
        };
        let mut hw = StageHashingWriter {
            inner: &mut dl_file,
            hasher: broomie_core::Sha256Hasher::new(),
            total_bytes: 0,
            expected_size: plan.asset_size,
            last_emit: None,
            on_progress: &mut on_dl_progress,
        };
        let summary = stream_to_writer(&dl_opts, &mut hw, &cancel)
            .map_err(|e| BroomieError::Other(format!("update download failed: {e}")))?;
        let digest = hw.hasher.finalize_hex();
        (summary.bytes_written, digest)
    };
    dl_file.sync_all()?;
    if render_state.drew_bar {
        drop(writeln!(stderr));
        render_state.drew_bar = false;
    }

    verify_download(
        &plan.asset_name,
        bytes,
        &actual_sha,
        plan.asset_size,
        &expected_sha,
    )?;

    let (staged_binary, pending_msi, run_smoke_probe) = match &target {
        UpdateInstallTarget::StandaloneBinary { .. } => {
            let archive = std::fs::read(&download_path)?;
            let bin_bytes = extract_binary_from_archive_bytes(
                &archive,
                &plan.asset_name,
                UpdatePackage::Cli.binary_name(),
            )?;
            let staged_bin = stage_dir.join(UpdatePackage::Cli.binary_name());
            std::fs::write(&staged_bin, bin_bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&staged_bin, std::fs::Permissions::from_mode(0o755))?;
            }
            (staged_bin, None, true)
        }
        UpdateInstallTarget::LinuxAppImage { .. } => {
            let mut head = [0u8; 4];
            {
                use std::io::Read;
                let mut f = std::fs::File::open(&download_path)?;
                let n = f.read(&mut head)?;
                if n < 4 || !is_elf_payload(&head) {
                    return Err(BroomieError::Other(format!(
                        "verified asset `{}` is not an ELF AppImage",
                        plan.asset_name
                    )));
                }
            }
            (download_path.clone(), None, true)
        }
        UpdateInstallTarget::WindowsInstaller { .. } => {
            let mut head = [0u8; 8];
            {
                use std::io::Read;
                let mut f = std::fs::File::open(&download_path)?;
                let n = f.read(&mut head)?;
                if n < 8 || !is_msi_payload(&head) {
                    return Err(BroomieError::Other(format!(
                        "verified asset `{}` is not a Windows Installer package",
                        plan.asset_name
                    )));
                }
            }
            (exe.to_path_buf(), Some(download_path.clone()), false)
        }
        _ => unreachable!(),
    };

    stage_and_verify_update(&StageUpdateRequest {
        state_dir: paths.state_dir.clone(),
        previous_version: info.current_version.clone(),
        target_version: info.latest_version.clone(),
        sha256_verified: expected_sha.clone(),
        method: plan.method,
        staged_binary: staged_binary.clone(),
        target_binary: exe.to_path_buf(),
        relaunch_target: Some(exe.to_path_buf()),
        relaunch_args: Vec::new(),
        sibling_cli_staged: None,
        sibling_cli_target: None,
        pending_msi: pending_msi.clone(),
        helper_binary_staged: None,
        helper_binary_target: None,
        macos_app_bundle: None,
        macos_launchctl_label: None,
        run_smoke_probe,
        already_swapped: false,
    })?;

    render_update_progress(
        &mut render_state,
        &UpdateProgress::stage(
            UpdateStage::Completed,
            format!("Staged v{} in {}", info.latest_version, stage_dir.display()),
        ),
        &mut stderr,
    );

    let mpath = handoff_manifest_path(&paths.state_dir);
    let result = UpdateApplyResult {
        previous_version: info.current_version.clone(),
        new_version: info.latest_version.clone(),
        binary_path: exe.to_path_buf(),
        sha256_verified: expected_sha,
        backup_path: None,
        method: plan.method,
        restart_required: true,
        relaunch_path: Some(staged_binary),
        pending_installer: pending_msi,
        macos_signing_outcome: None,
        tcc_regrant_hint: None,
    };
    Ok((result, mpath))
}

fn format_daemon_busy_hint(err: BroomieError) -> BroomieError {
    match err {
        BroomieError::DaemonBusy { .. } => BroomieError::Other(cli_tr_fmt(
            "cli.status.daemon_busy_hint",
            &[("err", &err.to_string())],
        )),
        other => other,
    }
}

async fn pre_check_daemon_busy_before_update(
    backend: &Arc<dyn CoreBackend>,
    probe_standalone_daemon: bool,
    force: bool,
) -> Result<(), BroomieError> {
    if force {
        return Ok(());
    }
    if let Some(ctrl) = backend.daemon_control() {
        if let Some(ep) = ctrl.daemon_endpoint() {
            check_daemon_busy_for_self_update(&ep)
                .await
                .map_err(format_daemon_busy_hint)?;
        } else {
            match ctrl.daemon_status().await {
                Ok(status) if status.active_jobs > 0 => {
                    return Err(format_daemon_busy_hint(BroomieError::DaemonBusy {
                        active_jobs: status.active_jobs,
                        active_mutating_tasks: 0,
                    }));
                }
                Ok(_) => {}
                Err(_) => {
                    let (accepted, reason) = ctrl.request_shutdown(true, false).await?;
                    if !accepted {
                        return Err(BroomieError::Other(cli_tr_fmt(
                            "cli.status.daemon_busy_hint",
                            &[("err", &reason)],
                        )));
                    }
                }
            }
        }
    } else if probe_standalone_daemon
        && std::env::var_os(BROOMIE_NO_DAEMON_ENV).is_none()
        && let Ok(ep) = resolve_daemon_endpoint(&backend.paths())
    {
        check_daemon_busy_for_self_update(&ep)
            .await
            .map_err(format_daemon_busy_hint)?;
    }
    Ok(())
}

async fn stop_daemon_for_update_pre_swap(
    backend: &Arc<dyn CoreBackend>,
    probe_standalone_daemon: bool,
    force: bool,
) -> Result<(), BroomieError> {
    if let Some(ctrl) = backend.daemon_control() {
        let proc_backend = SysProcessBackend::new();
        let ep_opt = ctrl.daemon_endpoint();
        let pid_opt = ctrl
            .daemon_pid()
            .or_else(|| match backend.runtime_info().mode {
                BackendMode::Daemon { pid, .. } => Some(pid),
                BackendMode::Standalone => None,
            });
        if let Some(ep) = ep_opt {
            prepare_daemon_for_self_update(&ep, force, Some(&proc_backend), Some(&proc_backend))
                .await
                .map_err(format_daemon_busy_hint)?;
            if let Some(pid) = pid_opt {
                ensure_daemon_pid_stopped(
                    Some(&ep),
                    pid,
                    force,
                    Some(&proc_backend),
                    Some(&proc_backend),
                )
                .await?;
            }
        } else {
            let (accepted, reason) = ctrl.request_shutdown(true, force).await?;
            if !accepted {
                return Err(BroomieError::Other(cli_tr_fmt(
                    "cli.status.daemon_busy_hint",
                    &[("err", &reason)],
                )));
            }
            if let Some(pid) = pid_opt {
                ensure_daemon_pid_stopped(
                    None,
                    pid,
                    force,
                    Some(&proc_backend),
                    Some(&proc_backend),
                )
                .await?;
            }
        }
    } else if probe_standalone_daemon
        && std::env::var_os(BROOMIE_NO_DAEMON_ENV).is_none()
        && let Ok(ep) = resolve_daemon_endpoint(&backend.paths())
    {
        let proc_backend = SysProcessBackend::new();
        prepare_daemon_for_self_update(&ep, force, Some(&proc_backend), Some(&proc_backend))
            .await
            .map_err(format_daemon_busy_hint)?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) async fn run_update_with_handlers<C, A>(
    args: UpdateArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    exe_override: Option<PathBuf>,
    check_fn: C,
    apply_fn: A,
    out: &mut dyn Write,
) -> miette::Result<()>
where
    C: FnOnce(&str, &str, &PlatformProfile) -> Result<UpdateCheckInfo, BroomieError>
        + Send
        + 'static,
    A: FnOnce(&UpdateCheckInfo, &Path) -> Result<UpdateApplyResult, BroomieError> + Send + 'static,
{
    run_update_with_pre_swap_handlers(
        args,
        json,
        backend,
        confirm,
        exe_override,
        false,
        check_fn,
        move |info, exe, mut pre_swap| {
            pre_swap()?;
            apply_fn(info, exe)
        },
        out,
    )
    .await
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_update_with_pre_swap_handlers<C, A>(
    args: UpdateArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    exe_override: Option<PathBuf>,
    probe_standalone_daemon: bool,
    check_fn: C,
    apply_fn: A,
    out: &mut dyn Write,
) -> miette::Result<()>
where
    C: FnOnce(&str, &str, &PlatformProfile) -> Result<UpdateCheckInfo, BroomieError>
        + Send
        + 'static,
    A: FnOnce(
            &UpdateCheckInfo,
            &Path,
            Box<dyn FnMut() -> Result<(), BroomieError> + Send>,
        ) -> Result<UpdateApplyResult, BroomieError>
        + Send
        + 'static,
{
    let stage_paths = backend.paths();
    let stage_profile = backend.profile();
    let stage_root = stage_paths.cache_dir.join("updates");
    run_update_with_full_handlers(
        args,
        json,
        backend,
        confirm,
        exe_override,
        probe_standalone_daemon,
        check_fn,
        apply_fn,
        move |info, exe| {
            cli_stage_update_only(info, exe, &stage_profile, &stage_paths, &stage_root)
        },
        spawn_relaunch_after_exit,
        out,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_update_with_full_handlers<C, A, S, M>(
    args: UpdateArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    exe_override: Option<PathBuf>,
    probe_standalone_daemon: bool,
    check_fn: C,
    apply_fn: A,
    stage_fn: S,
    msi_trampoline_fn: M,
    out: &mut dyn Write,
) -> miette::Result<()>
where
    C: FnOnce(&str, &str, &PlatformProfile) -> Result<UpdateCheckInfo, BroomieError>
        + Send
        + 'static,
    A: FnOnce(
            &UpdateCheckInfo,
            &Path,
            Box<dyn FnMut() -> Result<(), BroomieError> + Send>,
        ) -> Result<UpdateApplyResult, BroomieError>
        + Send
        + 'static,
    S: FnOnce(&UpdateCheckInfo, &Path) -> Result<(UpdateApplyResult, PathBuf), BroomieError>
        + Send
        + 'static,
    M: FnOnce(&UpdateApplyResult) -> Result<(), BroomieError>,
{
    let should_apply = args.apply || args.stage_only;
    if args.check && should_apply {
        return Err(CliExitError::usage(
            "conflicting_flags",
            cli_tr("cli.status.update_check_apply_conflict"),
        )
        .into());
    }

    let repo = args.repo;
    let profile = backend.profile();
    let info =
        tokio::task::spawn_blocking(move || check_fn(&repo, env!("CARGO_PKG_VERSION"), &profile))
            .await
            .map_err(|e| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.status.update_check_task_failed",
                        &[("err", &e.to_string())],
                    )
                )
            })?
            .map_err(miette::Report::new)?;

    if args.check || !should_apply {
        return write_update_result(out, &info, json);
    }

    if !info.update_available {
        return write_update_result(out, &info, json);
    }

    let current_exe = match exe_override {
        Some(path) => path,
        None => std::env::current_exe().into_diagnostic()?,
    };

    if json {
        write_update_apply_plan(&mut std::io::stderr(), &info, &current_exe)?;
    } else {
        write_update_apply_plan(out, &info, &current_exe)?;
    }

    if !args.yes {
        let prompt = cli_tr_fmt(
            "cli.status.update_prompt",
            &[
                ("cur", &info.current_version),
                ("latest", &info.latest_version),
                ("exe", &current_exe.display().to_string()),
            ],
        );
        if !confirm.confirm_action(&prompt, "self-update")? {
            return Err(CliExitError::cancelled(cli_tr("cli.status.update_aborted")).into());
        }
    }

    if args.stage_only {
        let info_for_stage = info.clone();
        let exe_for_stage = current_exe.clone();
        let (staged, manifest_path) =
            tokio::task::spawn_blocking(move || stage_fn(&info_for_stage, &exe_for_stage))
                .await
                .map_err(|e| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.status.update_apply_task_failed",
                            &[("err", &e.to_string())],
                        )
                    )
                })?
                .map_err(miette::Report::new)?;
        let sig_verified = !staged.sha256_verified.is_empty();
        return write_update_apply_result_with_handoff(
            out,
            &staged,
            sig_verified,
            "staged_pending_swap",
            Some(&manifest_path),
            json,
        );
    }

    pre_check_daemon_busy_before_update(backend, probe_standalone_daemon, args.force)
        .await
        .map_err(miette::Report::new)?;

    let backend_for_pre_swap = Arc::clone(backend);
    let rt_handle = tokio::runtime::Handle::current();
    let force_for_pre_swap = args.force;
    let pre_swap: Box<dyn FnMut() -> Result<(), BroomieError> + Send> = Box::new(move || {
        rt_handle.block_on(stop_daemon_for_update_pre_swap(
            &backend_for_pre_swap,
            probe_standalone_daemon,
            force_for_pre_swap,
        ))
    });

    let info_for_apply = info.clone();
    let exe_for_apply = current_exe.clone();
    let applied =
        tokio::task::spawn_blocking(move || apply_fn(&info_for_apply, &exe_for_apply, pre_swap))
            .await
            .map_err(|e| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.status.update_apply_task_failed",
                        &[("err", &e.to_string())],
                    )
                )
            })?
            .map_err(miette::Report::new)?;

    let handoff_status = if applied.pending_installer.is_some() {
        msi_trampoline_fn(&applied).map_err(miette::Report::new)?;
        "trampoline_spawned_msi"
    } else if applied.method == UpdateMethod::Homebrew {
        "homebrew_upgraded"
    } else {
        "applied_in_place"
    };
    let sig_verified = !applied.sha256_verified.is_empty();

    write_update_apply_result_with_handoff(out, &applied, sig_verified, handoff_status, None, json)
}

fn write_update_apply_plan(
    out: &mut dyn Write,
    info: &UpdateCheckInfo,
    current_exe: &Path,
) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.status.update_plan_header",
            &[
                ("cur", &info.current_version),
                ("latest", &info.latest_version),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.status.update_target_bin",
            &[("path", &current_exe.display().to_string())],
        )
    )
    .into_diagnostic()?;
    if let Some(asset_name) = &info.asset_name {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.status.update_release_asset", &[("name", asset_name)])
        )
        .into_diagnostic()?;
    }
    if let Some(asset_url) = &info.asset_url {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.status.update_download_url", &[("url", asset_url)])
        )
        .into_diagnostic()?;
    }
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.status.update_sha_plan",
            &[(
                "url",
                info.sha256_url
                    .as_deref()
                    .unwrap_or_else(|| cli_tr("cli.status.update_sha_unavailable")),
            )],
        )
    )
    .into_diagnostic()?;
    Ok(())
}

/// Renders an [`UpdateApplyResult`] with explicit signature verification and handoff metadata.
pub fn write_update_apply_result_with_handoff(
    out: &mut dyn Write,
    result: &UpdateApplyResult,
    signature_verified: bool,
    handoff_status: &str,
    staged_manifest: Option<&Path>,
    json: bool,
) -> miette::Result<()> {
    if json {
        return write_json(
            out,
            &UpdateApplyCliOutput {
                result,
                signature_verified,
                handoff_status: handoff_status.to_string(),
                staged_manifest: staged_manifest.map(Path::to_path_buf),
            },
        );
    }

    writeln!(out, "{}", cli_tr("cli.status.update_applied_header")).into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.status.update_prev_ver",
            &[("ver", &result.previous_version)],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.status.update_new_ver", &[("ver", &result.new_version)])
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.status.update_bin_path",
            &[("path", &result.binary_path.display().to_string())],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.status.update_sha_verified",
            &[("verified", &result.sha256_verified)],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.status.update_sig_verified",
            &[(
                "verified",
                if signature_verified {
                    cli_tr("cli.common.yes")
                } else {
                    cli_tr("cli.common.no")
                },
            )],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.status.update_handoff_status",
            &[("status", handoff_status)],
        )
    )
    .into_diagnostic()?;
    if let Some(manifest) = staged_manifest {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.status.update_staged_manifest",
                &[("path", &manifest.display().to_string())],
            )
        )
        .into_diagnostic()?;
    }
    if let Some(backup) = &result.backup_path {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.status.update_backup_path",
                &[("path", &backup.display().to_string())],
            )
        )
        .into_diagnostic()?;
    }
    Ok(())
}

/// Renders an [`UpdateCheckResult`] as JSON or human-readable output.
pub fn write_update_result(
    out: &mut dyn Write,
    result: &UpdateCheckResult,
    json: bool,
) -> miette::Result<()> {
    if json {
        return write_json(out, result);
    }

    writeln!(out, "{}", cli_tr("cli.status.update_check_header")).into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.status.update_cur_ver",
            &[("ver", &result.current_version)],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.status.update_latest_ver",
            &[("ver", &result.latest_version)],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.status.update_status_line",
            &[(
                "status",
                cli_tr(if result.update_available {
                    "cli.status.update_status_avail"
                } else {
                    "cli.status.update_status_uptodate"
                }),
            )],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.status.update_release_url",
            &[("url", &result.release_url)],
        )
    )
    .into_diagnostic()?;

    if let Some(checked_at) = result.checked_at {
        let source_label = cli_tr(if result.from_cache {
            "cli.status.update_src_cached"
        } else {
            "cli.status.update_src_live"
        });
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.status.update_last_checked",
                &[
                    ("ts", &format_datetime(current_cli_lang(), checked_at)),
                    ("source", source_label),
                ],
            )
        )
        .into_diagnostic()?;
    }

    if let Some(next_check_at) = result.next_check_at {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.status.update_next_check",
                &[(
                    "when",
                    &format_duration_until_timestamp(next_check_at.timestamp())
                )],
            )
        )
        .into_diagnostic()?;
    }

    if result.from_cache && !result.update_available {
        writeln!(out, "{}", cli_tr("cli.status.update_force_tip")).into_diagnostic()?;
    }

    match (&result.asset_name, &result.asset_url) {
        (Some(name), Some(url)) => {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.status.update_match_both",
                    &[("name", name), ("url", url)]
                )
            )
            .into_diagnostic()?;
        }
        (Some(name), None) => {
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.status.update_match_one", &[("val", name)])
            )
            .into_diagnostic()?;
        }
        (None, Some(url)) => {
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.status.update_match_one", &[("val", url)])
            )
            .into_diagnostic()?;
        }
        (None, None) => {}
    }

    if let Some(sha_url) = &result.sha256_url {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.status.update_sha_url", &[("url", sha_url)])
        )
        .into_diagnostic()?;
    }

    if let Some(notes) = &result.notes_excerpt
        && !notes.trim().is_empty()
    {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "{}", cli_tr("cli.status.update_release_notes")).into_diagnostic()?;
        writeln!(out, "{notes}").into_diagnostic()?;
    }

    Ok(())
}

fn format_duration_until_timestamp(target_unix_secs: i64) -> String {
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let secs = target_unix_secs.saturating_sub(now_secs);
    if secs <= 0 {
        return cli_tr("cli.status.eta_now").to_string();
    }
    let total_mins = secs / 60;
    let hours = total_mins / 60;
    let mins = total_mins % 60;
    if hours > 0 {
        cli_tr_fmt(
            "cli.status.eta_hm",
            &[("hours", &hours.to_string()), ("mins", &mins.to_string())],
        )
    } else if mins > 0 {
        cli_tr_fmt("cli.status.eta_m", &[("mins", &mins.to_string())])
    } else {
        cli_tr_fmt("cli.status.eta_s", &[("secs", &secs.to_string())])
    }
}

/// Formats the single-line stderr update notification banner.
pub fn format_cli_update_notice(result: &UpdateCheckResult) -> String {
    let latest = result.latest_version.trim_start_matches(['v', 'V']);
    let current = result.current_version.trim_start_matches(['v', 'V']);
    cli_tr_fmt(
        "cli.status.update_notice",
        &[("latest", latest), ("current", current)],
    )
}

/// Returns `true` when `BROOMIE_NO_UPDATE_CHECK` is set to a truthy value (`1`, `true`, `yes`).
pub fn is_no_update_check_disabled() -> bool {
    std::env::var(BROOMIE_NO_UPDATE_CHECK_ENV)
        .ok()
        .is_some_and(|raw| {
            matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        })
}

/// Emits a non-intrusive single-line update banner to `stderr` after interactive CLI commands
/// when all safety guards pass (eligible non-JSON command, TTY stderr, not disabled via env).
pub async fn maybe_emit_cli_update_notice(
    eligible: bool,
    paths: &StandardPaths,
    profile: &PlatformProfile,
) {
    let stderr_is_tty = std::io::stderr().is_terminal();
    let no_update_check = is_no_update_check_disabled();
    let mut stderr = std::io::stderr();
    maybe_emit_cli_update_notice_with(
        eligible,
        stderr_is_tty,
        no_update_check,
        Duration::from_millis(800),
        || {
            let paths_owned = paths.clone();
            let profile_owned = profile.clone();
            async move {
                tokio::task::spawn_blocking(move || {
                    check_github_release_cached(
                        &paths_owned,
                        DEFAULT_UPDATE_REPO,
                        env!("CARGO_PKG_VERSION"),
                        &profile_owned,
                        UpdatePackage::Cli,
                        false,
                    )
                })
                .await
                .map_err(|e| BroomieError::Other(format!("update check join error: {e}")))?
            }
        },
        &mut stderr,
    )
    .await;
}

pub(crate) async fn maybe_emit_cli_update_notice_with<F, Fut>(
    eligible: bool,
    stderr_is_tty: bool,
    no_update_check: bool,
    timeout_dur: Duration,
    fetch_fn: F,
    err_out: &mut dyn Write,
) where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<UpdateCheckResult, BroomieError>>,
{
    if !eligible || !stderr_is_tty || no_update_check {
        return;
    }

    let result = match tokio::time::timeout(timeout_dur, fetch_fn()).await {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => {
            tracing::debug!(%err, "background CLI update check skipped");
            return;
        }
        Err(_) => {
            tracing::debug!("background CLI update check timed out");
            return;
        }
    };

    if result.update_available {
        let line = format_cli_update_notice(&result);
        if let Err(err) = writeln!(err_out, "{line}").and_then(|()| err_out.flush()) {
            tracing::debug!(%err, "failed to write CLI update notice to stderr");
        }
    }
}

/// Runs `broomie outdated [--exit-code]`.
pub async fn run_outdated(
    args: OutdatedArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::ScanOutdatedPackages).await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::OutdatedPackagesReady(report) => Some(report),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "OutdatedPackagesReady")],
                )
            )
        })?;

    if json {
        write_json(out, &report)?;
    } else {
        write_outdated_human(out, &report)?;
    }

    if args.exit_code && !report.packages.is_empty() {
        let pkgs_str = cli_tr_plural_fmt(
            "cli.unit.outdated_packages",
            report.packages.len(),
            &[("count", &format_number(report.packages.len()))],
        );
        return Err(CliExitError::findings(
            "outdated_packages",
            cli_tr_fmt("cli.status.outdated_detected", &[("packages", &pkgs_str)]),
        )
        .into());
    }
    Ok(())
}

fn write_outdated_human(out: &mut dyn Write, report: &OutdatedReport) -> miette::Result<()> {
    let managers = if report.checked_managers.is_empty() {
        cli_tr("cli.common.none").to_string()
    } else {
        report.checked_managers.join(", ")
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.status.outdated_header",
            &[
                ("count", &format_number(report.packages.len())),
                ("managers", &managers),
                ("ms", &report.duration_ms.to_string()),
            ],
        )
    )
    .into_diagnostic()?;

    if report.packages.is_empty() {
        writeln!(out, "{}", cli_tr("cli.status.outdated_empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {} {} {} {}",
        pad_display(cli_tr("cli.status.outdated_col_manager"), 10),
        pad_display(cli_tr("cli.status.outdated_col_package"), 24),
        pad_display(cli_tr("cli.status.outdated_col_current"), 16),
        pad_display(cli_tr("cli.status.outdated_col_latest"), 16),
        cli_tr("cli.status.outdated_col_cmd"),
    )
    .into_diagnostic()?;

    for pkg in &report.packages {
        let current = if pkg.current_version.is_empty() {
            "-"
        } else {
            pkg.current_version.as_str()
        };
        writeln!(
            out,
            "{} {} {} {} {}",
            pad_display(&pkg.manager, 10),
            pad_display(&pkg.name, 24),
            pad_display(current, 16),
            pad_display(&pkg.latest_version, 16),
            pkg.update_command
        )
        .into_diagnostic()?;
    }

    Ok(())
}

#[cfg(all(test, unix))]
#[allow(clippy::expect_used)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use broomie_core::daemon::protocol::{read_frame, write_frame};
    use broomie_core::daemon::transport::DaemonListener;
    use broomie_core::storage::LATEST_SCHEMA_VERSION;
    use broomie_core::{
        BroomieConfig, ClientFrame, ClientKind, DAEMON_PROTOCOL_VERSION, DaemonEndpoint,
        DaemonStatusInfo, ServerFrame, build_id, connect_existing, ensure_secure_socket_dir,
    };
    use clap::Parser;
    use tokio::io::BufReader;

    use super::*;
    use crate::cli::{Cli, Commands};

    async fn spawn_test_daemon(
        ep: DaemonEndpoint,
        home: PathBuf,
        active_jobs: usize,
        pid: u32,
        shutdown_child: Option<Arc<std::sync::Mutex<Option<std::process::Child>>>>,
        shutdown_count: Arc<AtomicUsize>,
    ) -> (CancellationToken, tokio::task::JoinHandle<()>) {
        let mut listener = DaemonListener::bind(&ep).await.expect("bind");
        let sd = CancellationToken::new();
        let sd_loop = sd.clone();
        let handle = tokio::spawn(async move {
            let mut conns = Vec::new();
            loop {
                let stream = tokio::select! {
                    _ = sd_loop.cancelled() => break,
                    res = listener.accept() => match res {
                        Ok(s) => s,
                        Err(_) => break,
                    },
                };
                let ep_conn = ep.clone();
                let home_conn = home.clone();
                let sd_conn = sd_loop.clone();
                let shutdown_cnt = Arc::clone(&shutdown_count);
                let shutdown_child_conn = shutdown_child.clone();
                conns.push(tokio::spawn(async move {
                    let (read_half, mut write_half) = tokio::io::split(stream);
                    let mut reader = BufReader::new(read_half);
                    let Ok(Some(_)) = read_frame::<_, ClientFrame>(&mut reader).await else {
                        return;
                    };
                    if write_frame(
                        &mut write_half,
                        &ServerFrame::Welcome {
                            protocol_version: DAEMON_PROTOCOL_VERSION,
                            binary_version: env!("CARGO_PKG_VERSION").to_string(),
                            build_id: build_id().to_string(),
                            storage_schema_version: Some(LATEST_SCHEMA_VERSION),
                            pid,
                            uptime_secs: 5,
                            persistent: true,
                            idle_timeout_secs: None,
                            active_jobs,
                            active_mutating_tasks: 0,
                            socket_path: ep_conn.socket_path.display().to_string(),
                            profile: Box::new(PlatformProfile::detect()),
                            config: Box::new(BroomieConfig::default()),
                            paths: Box::new(StandardPaths::for_home(home_conn)),
                            passwordless_elevation: false,
                        },
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }
                    loop {
                        let frame = tokio::select! {
                            _ = sd_conn.cancelled() => break,
                            res = read_frame::<_, ClientFrame>(&mut reader) => match res {
                                Ok(Some(f)) => f,
                                _ => break,
                            },
                        };
                        match frame {
                            ClientFrame::DaemonStatus { req_id } => {
                                drop(
                                    write_frame(
                                        &mut write_half,
                                        &ServerFrame::Status {
                                            req_id,
                                            status: DaemonStatusInfo {
                                                pid,
                                                binary_version: env!("CARGO_PKG_VERSION")
                                                    .to_string(),
                                                build_id: build_id().to_string(),
                                                protocol_version: DAEMON_PROTOCOL_VERSION,
                                                uptime_secs: 5,
                                                persistent: true,
                                                idle_timeout_secs: None,
                                                connected_clients: 1,
                                                active_commands: 0,
                                                active_jobs,
                                                total_jobs: active_jobs,
                                                sentinel_embedded: false,
                                                socket_path: ep_conn
                                                    .socket_path
                                                    .display()
                                                    .to_string(),
                                                warm_telemetry_ready: true,
                                            },
                                        },
                                    )
                                    .await,
                                );
                            }
                            ClientFrame::DaemonShutdown { req_id, .. } => {
                                shutdown_cnt.fetch_add(1, Ordering::SeqCst);
                                if let Some(ref child_lock) = shutdown_child_conn
                                    && let Some(mut c) =
                                        child_lock.lock().unwrap_or_else(|e| e.into_inner()).take()
                                {
                                    drop(c.kill());
                                    drop(c.wait());
                                }
                                drop(
                                    write_frame(
                                        &mut write_half,
                                        &ServerFrame::ShutdownAck {
                                            req_id,
                                            accepted: true,
                                            reason: "stopping".to_string(),
                                        },
                                    )
                                    .await,
                                );
                                sd_conn.cancel();
                                break;
                            }
                            _ => {}
                        }
                    }
                }));
            }
            listener.cleanup();
            drop(listener);
            for h in conns {
                drop(h.await);
            }
        });
        (sd, handle)
    }

    #[tokio::test]
    async fn cli_update_apply_does_not_stop_daemon_when_download_or_verify_fails() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let sock_dir = tmp.path().join("sock");
        ensure_secure_socket_dir(&sock_dir).expect("mkdir sock");
        let ep = DaemonEndpoint {
            socket_path: sock_dir.join("daemon.sock"),
            lock_path: sock_dir.join("daemon.lock"),
        };
        let shutdown_count = Arc::new(AtomicUsize::new(0));
        let (sd, srv_task) = spawn_test_daemon(
            ep.clone(),
            home.clone(),
            0,
            std::process::id(),
            None,
            Arc::clone(&shutdown_count),
        )
        .await;

        let backend_conn = connect_existing(&ep, ClientKind::Cli)
            .await
            .expect("connect")
            .expect("running");
        let backend: Arc<dyn CoreBackend> = Arc::new(backend_conn);

        let check_info = UpdateCheckInfo {
            current_version: "0.8.0".to_string(),
            latest_version: "0.9.0".to_string(),
            update_available: true,
            release_url: "https://github.com/era-oss/broomie/releases/tag/v0.9.0".to_string(),
            asset_name: Some("broomie-cli-x86_64-unknown-linux-gnu.tar.xz".to_string()),
            asset_url: Some("https://evil.example/untrusted.tar.xz".to_string()),
            sha256_url: Some("https://evil.example/untrusted.tar.xz.sha256".to_string()),
            ..Default::default()
        };

        let cli = Cli::try_parse_from(["broomie", "update", "--apply", "-y"]).expect("parse");
        let Commands::Update(args) = cli.command.expect("cmd") else {
            panic!("expected Update");
        };

        let staging_root = tmp.path().join("staging");
        let profile = backend.profile();
        let mut out = Vec::new();
        let err = run_update_with_pre_swap_handlers(
            args,
            false,
            &backend,
            &ConfirmPolicy::RefuseNonInteractive,
            Some(tmp.path().join("bin/broomie")),
            false,
            move |_, _, _| Ok(check_info),
            move |info, exe, pre_swap| {
                cli_self_update_with_pre_swap(info, exe, &profile, &staging_root, pre_swap)
            },
            &mut out,
        )
        .await
        .expect_err("non-allowlisted URL must fail before swap");
        assert!(
            !err.to_string().is_empty(),
            "error message should describe failure"
        );
        assert_eq!(
            shutdown_count.load(Ordering::SeqCst),
            0,
            "idle daemon must NOT be stopped before download/verification succeeds"
        );
        assert!(
            connect_existing(&ep, ClientKind::Cli)
                .await
                .expect("reconnect")
                .is_some(),
            "healthy daemon must remain alive after failed self-update"
        );

        sd.cancel();
        srv_task.await.expect("server join");
    }

    #[tokio::test]
    async fn cli_update_apply_prechecks_busy_daemon_before_download_without_stopping_it() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let sock_dir = tmp.path().join("sock");
        ensure_secure_socket_dir(&sock_dir).expect("mkdir sock");
        let ep = DaemonEndpoint {
            socket_path: sock_dir.join("daemon.sock"),
            lock_path: sock_dir.join("daemon.lock"),
        };
        let shutdown_count = Arc::new(AtomicUsize::new(0));
        let (sd, srv_task) = spawn_test_daemon(
            ep.clone(),
            home.clone(),
            2,
            std::process::id(),
            None,
            Arc::clone(&shutdown_count),
        )
        .await;

        let backend_conn = connect_existing(&ep, ClientKind::Cli)
            .await
            .expect("connect")
            .expect("running");
        let backend: Arc<dyn CoreBackend> = Arc::new(backend_conn);

        let check_info = UpdateCheckInfo {
            current_version: "0.8.0".to_string(),
            latest_version: "0.9.0".to_string(),
            update_available: true,
            release_url: "https://github.com/era-oss/broomie/releases/tag/v0.9.0".to_string(),
            ..Default::default()
        };

        let cli = Cli::try_parse_from(["broomie", "update", "--apply", "-y"]).expect("parse");
        let Commands::Update(args) = cli.command.expect("cmd") else {
            panic!("expected Update");
        };

        let apply_ran = Arc::new(AtomicBool::new(false));
        let apply_ran_flag = Arc::clone(&apply_ran);
        let mut out = Vec::new();
        let err = run_update_with_pre_swap_handlers(
            args,
            false,
            &backend,
            &ConfirmPolicy::RefuseNonInteractive,
            Some(tmp.path().join("bin/broomie")),
            false,
            move |_, _, _| Ok(check_info),
            move |_, _, _| {
                apply_ran_flag.store(true, Ordering::SeqCst);
                unreachable!("download/apply must not start when daemon pre-check reports busy")
            },
            &mut out,
        )
        .await
        .expect_err("busy daemon must fail fast before download");
        assert!(
            err.to_string().contains("--force"),
            "expected --force hint, got: {err}"
        );
        assert!(!apply_ran.load(Ordering::SeqCst));
        assert_eq!(shutdown_count.load(Ordering::SeqCst), 0);
        assert!(
            connect_existing(&ep, ClientKind::Cli)
                .await
                .expect("reconnect")
                .is_some()
        );

        sd.cancel();
        srv_task.await.expect("server join");
    }

    #[tokio::test]
    async fn cli_update_apply_stops_daemon_in_pre_swap_only_when_ready_to_swap() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let sock_dir = tmp.path().join("sock");
        ensure_secure_socket_dir(&sock_dir).expect("mkdir sock");
        let ep = DaemonEndpoint {
            socket_path: sock_dir.join("daemon.sock"),
            lock_path: sock_dir.join("daemon.lock"),
        };
        let child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let child_pid = child.id();
        let child_slot = Arc::new(std::sync::Mutex::new(Some(child)));
        let shutdown_count = Arc::new(AtomicUsize::new(0));
        let (_sd, srv_task) = spawn_test_daemon(
            ep.clone(),
            home,
            0,
            child_pid,
            Some(Arc::clone(&child_slot)),
            Arc::clone(&shutdown_count),
        )
        .await;

        let backend_conn = connect_existing(&ep, ClientKind::Cli)
            .await
            .expect("connect")
            .expect("running");
        let backend: Arc<dyn CoreBackend> = Arc::new(backend_conn);

        let check_info = UpdateCheckInfo {
            current_version: "0.8.0".to_string(),
            latest_version: "0.9.0".to_string(),
            update_available: true,
            release_url: "https://github.com/era-oss/broomie/releases/tag/v0.9.0".to_string(),
            ..Default::default()
        };

        let cli = Cli::try_parse_from(["broomie", "update", "--apply", "-y"]).expect("parse");
        let Commands::Update(args) = cli.command.expect("cmd") else {
            panic!("expected Update");
        };

        let ep_in_apply = ep.clone();
        let shutdown_in_apply = Arc::clone(&shutdown_count);
        let mut out = Vec::new();
        run_update_with_pre_swap_handlers(
            args,
            false,
            &backend,
            &ConfirmPolicy::RefuseNonInteractive,
            Some(tmp.path().join("bin/broomie")),
            false,
            move |_, _, _| Ok(check_info),
            move |info, exe, mut pre_swap| {
                // Before pre_swap runs (during simulated download/verify), daemon must still be alive.
                assert_eq!(shutdown_in_apply.load(Ordering::SeqCst), 0);
                assert!(ep_in_apply.socket_path.exists());
                pre_swap()?;
                assert_eq!(shutdown_in_apply.load(Ordering::SeqCst), 1);
                assert!(!ep_in_apply.socket_path.exists());
                Ok(UpdateApplyResult {
                    previous_version: info.current_version.clone(),
                    new_version: info.latest_version.clone(),
                    binary_path: exe.to_path_buf(),
                    sha256_verified: "abcd".repeat(16),
                    backup_path: None,
                    method: broomie_core::UpdateMethod::BinarySwap,
                    restart_required: true,
                    relaunch_path: None,
                    pending_installer: None,
                    ..Default::default()
                })
            },
            &mut out,
        )
        .await
        .expect("update with pre_swap must succeed");

        srv_task.await.expect("server join");
        assert_eq!(shutdown_count.load(Ordering::SeqCst), 1);
    }
}
