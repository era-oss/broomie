use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use broomie_core::analyzer::OutdatedReport;
use broomie_core::monitor::{
    AgentTreeSnapshot, BootProfileReport, DeepSensorsSnapshot, HardwareHealthSnapshot,
    ProcessBandwidthSnapshot, ProcessSocketSummary, ResourceSnapshot, SmartHealthGrade,
    SmartPredictiveReport, SmartProtocol, SmartTrendDelta, SystemHealthScore,
    compute_health_score_with_hardware,
};
use broomie_core::platform::{PlatformProfile, StandardPaths, SysProcessBackend};
use broomie_core::{
    BROOMIE_NO_DAEMON_ENV, BROOMIE_NO_UPDATE_CHECK_ENV, BackendMode, BroomieError, CoreBackend,
    CoreCommand, CoreEvent, DEFAULT_UPDATE_REPO, SelfUpdateRequest, UpdateApplyResult,
    UpdateCheckInfo, UpdateCheckResult, UpdatePackage, UpdateProgress, UpdateStage,
    check_github_release_cached, detect_update_install_target, ensure_daemon_pid_stopped,
    host_dist_target_triple, prepare_daemon_for_self_update, resolve_daemon_endpoint,
    run_self_update,
};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::cli::{OutdatedArgs, SmartArgs, StatusArgs, UpdateArgs};
use crate::commands::telemetry::{
    write_bandwidth_human, write_boot_profile_human, write_deep_sensors_human,
};
use crate::commands::{ConfirmPolicy, CtrlCGuard, run_command, run_command_core_with_cancel};
use crate::output::{format_bytes, pad_display, write_json};

const MIN_WATCH_INTERVAL_SECS: u64 = 1;
const MAX_WATCH_INTERVAL_SECS: u64 = 3600;
const STATUS_NETWORK_TOP_N: usize = 10;

/// Predictive S.M.A.R.T. health and trend payload emitted by `broomie smart`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartOutput {
    pub reports: Vec<SmartPredictiveReport>,
    pub trends: Vec<SmartTrendDelta>,
}

/// Runs `broomie smart [--json]`.
pub async fn run_smart(
    args: SmartArgs,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::SamplePredictiveSmart).await?;
    let (reports, trends) = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::PredictiveSmartReady { reports, trends } => Some((reports, trends)),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit PredictiveSmartReady event"))?;

    let payload = SmartOutput { reports, trends };
    if args.json {
        return write_json(out, &payload);
    }

    write_smart_human(out, &payload)
}

fn format_smart_protocol(proto: SmartProtocol) -> &'static str {
    match proto {
        SmartProtocol::Nvme => "NVMe",
        SmartProtocol::Sata => "SATA",
        SmartProtocol::Sas => "SAS",
        SmartProtocol::Unknown => "Unknown",
    }
}

fn format_smart_grade(grade: SmartHealthGrade) -> &'static str {
    match grade {
        SmartHealthGrade::Healthy => "Healthy",
        SmartHealthGrade::Warning => "Warning",
        SmartHealthGrade::Failing => "FAILING",
        SmartHealthGrade::Unknown => "Unknown",
    }
}

fn fmt_opt_u64(val: Option<u64>) -> String {
    val.map_or_else(|| "-".to_string(), |v| v.to_string())
}

fn write_smart_human(out: &mut dyn Write, payload: &SmartOutput) -> miette::Result<()> {
    writeln!(
        out,
        "Predictive S.M.A.R.T. Health ({} drive(s))",
        payload.reports.len()
    )
    .into_diagnostic()?;

    if payload.reports.is_empty() {
        writeln!(out, "(no S.M.A.R.T.-capable drives detected)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<16} {:<24} {:<6} {:<8} {:>5} {:>5} {:>7} {:>7} {:>7} {:>7} {:>7} {:>9}  TREND",
        "DEVICE",
        "MODEL",
        "PROTO",
        "GRADE",
        "TEMP",
        "WEAR",
        "REALLOC",
        "UNCORR",
        "TMOUT",
        "PEND",
        "OFFLINE",
        "NVME_ERR"
    )
    .into_diagnostic()?;

    for (idx, r) in payload.reports.iter().enumerate() {
        let temp = r
            .temperature_c
            .map_or_else(|| "-".to_string(), |t| format!("{t}C"));
        let wear = r
            .wear_percent
            .map_or_else(|| "-".to_string(), |w| format!("{w}%"));
        let trend = payload
            .trends
            .get(idx)
            .map(|t| t.summary.as_str())
            .unwrap_or("-");

        writeln!(
            out,
            "{} {} {:<6} {:<8} {:>5} {:>5} {:>7} {:>7} {:>7} {:>7} {:>7} {:>9}  {}",
            pad_display(&r.device_id, 16),
            pad_display(&r.model, 24),
            format_smart_protocol(r.protocol),
            format_smart_grade(r.grade),
            temp,
            wear,
            fmt_opt_u64(r.reallocated_sectors),
            fmt_opt_u64(r.reported_uncorrect),
            fmt_opt_u64(r.command_timeouts),
            fmt_opt_u64(r.pending_sectors),
            fmt_opt_u64(r.uncorrectable_sectors),
            fmt_opt_u64(r.nvme_media_errors),
            trend
        )
        .into_diagnostic()?;

        if let (Some(warn), Some(spare)) = (r.nvme_critical_warning, r.nvme_available_spare) {
            writeln!(
                out,
                "  NVMe: critical_warning=0x{warn:02x}, available_spare={spare}%"
            )
            .into_diagnostic()?;
        }

        for reason in &r.reasons {
            writeln!(out, "  Reason: {reason}").into_diagnostic()?;
        }

        if r.recommend_image_first {
            writeln!(
                out,
                "  WARNING [IMAGE FIRST]: `{}` shows failing S.M.A.R.T. indicators. Create a byte-to-byte image (`broomie recover image {} --out <separate-drive.img>`) before scanning or attempting recovery.",
                r.device_id, r.device_id
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}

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

/// Runs `broomie status [--json] [--watch] [--interval N] [--count N] [--bandwidth] [--packet-probe] [--sensors] [--boot]`.
pub async fn run_status(
    args: StatusArgs,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let interval_secs = args
        .interval
        .clamp(MIN_WATCH_INTERVAL_SECS, MAX_WATCH_INTERVAL_SECS);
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
        if args.json {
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

        if args.json {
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
        .ok_or_else(|| miette!("backend did not emit ResourceTick event"))?;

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
                }
            }),
        Err(err) => {
            tracing::debug!(%err, "SampleHardwareHealth probe failed; degrading to empty snapshot");
            HardwareHealthSnapshot {
                battery: None,
                smart_disks: Vec::new(),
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
        .ok_or_else(|| miette!("backend did not emit AgentTick event"))?;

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
                .ok_or_else(|| miette!("backend did not emit ProcessBandwidthReady event"))?;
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
                .ok_or_else(|| miette!("backend did not emit DeepSensorsReady event"))?;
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
                .ok_or_else(|| miette!("backend did not emit BootProfileReady event"))?;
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
        .map(|t| format!(" [tick #{t}]"))
        .unwrap_or_default();
    let ts = status.resources.captured_at.format("%Y-%m-%d %H:%M:%S UTC");
    writeln!(out, "broomie status{tick_suffix}  ({ts})").into_diagnostic()?;
    writeln!(
        out,
        "Health Score:  {}/100 ({:?})",
        status.health.score, status.health.grade
    )
    .into_diagnostic()?;

    if !status.health.warnings.is_empty() {
        writeln!(out, "Warnings:").into_diagnostic()?;
        for warning in &status.health.warnings {
            writeln!(out, "  - {warning}").into_diagnostic()?;
        }
    }

    let r = &status.resources;
    let temp_suffix = match (r.cpu_temp_celsius, r.gpu_temp_celsius) {
        (Some(c), Some(g)) => format!(", CPU {c:.1}°C, GPU {g:.1}°C"),
        (Some(c), None) => format!(", CPU {c:.1}°C"),
        (None, Some(g)) => format!(", GPU {g:.1}°C"),
        (None, None) => String::new(),
    };
    writeln!(
        out,
        "CPU:           {:.1}% (load: {:.2}, {:.2}, {:.2}{})",
        r.cpu_total_percent, r.load_avg[0], r.load_avg[1], r.load_avg[2], temp_suffix
    )
    .into_diagnostic()?;

    let mem_pct = if r.mem_total_bytes > 0 {
        (r.mem_used_bytes as f64 / r.mem_total_bytes as f64) * 100.0
    } else {
        0.0
    };
    writeln!(
        out,
        "RAM:           {} / {} ({mem_pct:.1}%)",
        format_bytes(r.mem_used_bytes),
        format_bytes(r.mem_total_bytes)
    )
    .into_diagnostic()?;

    if r.swap_total_bytes > 0 {
        let swap_pct = (r.swap_used_bytes as f64 / r.swap_total_bytes as f64) * 100.0;
        writeln!(
            out,
            "Swap:          {} / {} ({swap_pct:.1}%)",
            format_bytes(r.swap_used_bytes),
            format_bytes(r.swap_total_bytes)
        )
        .into_diagnostic()?;
    } else {
        writeln!(out, "Swap:          none").into_diagnostic()?;
    }

    writeln!(
        out,
        "Net I/O:       rx {}/s, tx {}/s",
        format_bytes(r.net_rx_bytes_per_sec.max(0.0) as u64),
        format_bytes(r.net_tx_bytes_per_sec.max(0.0) as u64)
    )
    .into_diagnostic()?;

    if let Some(bat) = &status.hardware.battery
        && bat.present
    {
        writeln!(out, "Battery:       {}", bat.detail).into_diagnostic()?;
    }

    if !status.hardware.smart_disks.is_empty() {
        writeln!(out, "SMART Disks ({}):", status.hardware.smart_disks.len()).into_diagnostic()?;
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
        "Agents:        total={}, active={}, anomalies={} (zombie={}, orphan={}, runaway={})",
        status.agents.total_agents,
        status.agents.active_count,
        status.agent_anomalies,
        status.agents.zombie_count,
        status.agents.orphan_count,
        status.agents.runaway_count
    )
    .into_diagnostic()?;

    writeln!(out).into_diagnostic()?;
    writeln!(out, "Top Networked Processes ({}):", status.network.len()).into_diagnostic()?;
    if status.network.is_empty() {
        writeln!(out, "  (no active process sockets detected)").into_diagnostic()?;
    } else {
        writeln!(
            out,
            "  {:<8} {:<22} {:>6} {:>6} {:>5}  PORTS / REMOTES",
            "PID", "PROCESS", "ESTAB", "LISTEN", "UDP"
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
                proc_net.tcp_established,
                proc_net.tcp_listen,
                proc_net.udp_sockets,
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

/// Runs `broomie update [--check] [--force] [--apply] [-y] [--repo OWNER/REPO] [--json]`.
pub async fn run_update(
    args: UpdateArgs,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let paths = backend.paths();
    let daemon_paths = paths.clone();
    let apply_standalone_daemon_force = args.apply && backend.daemon_control().is_none();
    let apply_force_flag = args.force;
    let rt_handle = tokio::runtime::Handle::current();
    let staging_root = paths.cache_dir.join("updates");
    let apply_profile = backend.profile();
    // Explicit `--apply` must never be blocked by a stale 12h "up to date" cache.
    let force_check = args.force || args.apply;
    run_update_with_handlers(
        args,
        backend,
        confirm,
        None,
        move |repo, current_version, profile| {
            check_github_release_cached(
                &paths,
                repo,
                current_version,
                profile,
                UpdatePackage::Cli,
                force_check,
            )
        },
        move |info, exe| {
            if apply_standalone_daemon_force
                && std::env::var_os(BROOMIE_NO_DAEMON_ENV).is_none()
                && let Ok(ep) = resolve_daemon_endpoint(&daemon_paths)
            {
                let proc_backend = SysProcessBackend::new();
                rt_handle
                    .block_on(prepare_daemon_for_self_update(
                        &ep,
                        apply_force_flag,
                        Some(&proc_backend),
                        Some(&proc_backend),
                    ))
                    .map_err(|err| match err {
                        BroomieError::DaemonBusy { .. } => BroomieError::Other(format!(
                            "{err} (re-run `broomie update --apply --force` to stop background daemon work)"
                        )),
                        other => other,
                    })?;
            }
            cli_self_update(info, exe, &apply_profile, &staging_root)
        },
        out,
    )
    .await
}

/// Self-updates the running CLI (standalone binary, Homebrew, or the enclosing `Broomie.app` /
/// AppImage when the CLI ships inside a desktop bundle), printing coarse progress to stderr.
fn cli_self_update(
    info: &UpdateCheckInfo,
    exe: &Path,
    profile: &PlatformProfile,
    staging_root: &Path,
) -> Result<UpdateApplyResult, BroomieError> {
    let target = detect_update_install_target(exe, profile);
    let triple = host_dist_target_triple(profile).ok_or_else(|| {
        BroomieError::Other(format!(
            "unsupported CPU architecture `{}` for self-update",
            profile.arch
        ))
    })?;
    let mut last: Option<(UpdateStage, u32)> = None;
    let mut on_progress = |p: UpdateProgress| {
        let pct = (p.overall_fraction() * 100.0) as u32;
        let bucket = pct / 10;
        if last != Some((p.stage, bucket)) {
            last = Some((p.stage, bucket));
            eprintln!("[self-update] {:?} {pct:>3}% {}", p.stage, p.detail);
        }
    };
    run_self_update(
        &SelfUpdateRequest {
            info,
            target: &target,
            package: UpdatePackage::Cli,
            target_triple: triple,
            staging_root,
        },
        &mut on_progress,
        &CancellationToken::new(),
    )
}

pub(crate) async fn run_update_with_handlers<C, A>(
    args: UpdateArgs,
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
    if args.check && args.apply {
        return Err(miette!("--check and --apply cannot be used together"));
    }

    let repo = args.repo;
    let profile = backend.profile();
    let info =
        tokio::task::spawn_blocking(move || check_fn(&repo, env!("CARGO_PKG_VERSION"), &profile))
            .await
            .map_err(|e| miette!("update check task failed: {e}"))?
            .map_err(miette::Report::new)?;

    if args.check || !args.apply {
        return write_update_result(out, &info, args.json);
    }

    if !info.update_available {
        return write_update_result(out, &info, args.json);
    }

    let current_exe = match exe_override {
        Some(path) => path,
        None => std::env::current_exe().into_diagnostic()?,
    };

    if args.json {
        write_update_apply_plan(&mut std::io::stderr(), &info, &current_exe)?;
    } else {
        write_update_apply_plan(out, &info, &current_exe)?;
    }

    if !args.yes {
        let prompt = format!(
            "Upgrade broomie {} -> {} with SHA-256 verification at {}?",
            info.current_version,
            info.latest_version,
            current_exe.display()
        );
        if !confirm.confirm_action(&prompt, "self-update")? {
            return Err(miette!("update aborted by user"));
        }
    }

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
            prepare_daemon_for_self_update(
                &ep,
                args.force,
                Some(&proc_backend),
                Some(&proc_backend),
            )
            .await
            .map_err(|err| match err {
                BroomieError::DaemonBusy { .. } => miette!(
                    "{err} (re-run `broomie update --apply --force` to stop background daemon jobs and apply update)"
                ),
                other => miette::Report::new(other),
            })?;
            if let Some(pid) = pid_opt {
                ensure_daemon_pid_stopped(
                    Some(&ep),
                    pid,
                    args.force,
                    Some(&proc_backend),
                    Some(&proc_backend),
                )
                .await
                .map_err(miette::Report::new)?;
            }
        } else {
            let (accepted, reason) = ctrl
                .request_shutdown(true, args.force)
                .await
                .map_err(miette::Report::new)?;
            if !accepted {
                return Err(miette!(
                    "{reason} (re-run `broomie update --apply --force` to stop background daemon jobs and apply update)"
                ));
            }
            if let Some(pid) = pid_opt {
                ensure_daemon_pid_stopped(
                    None,
                    pid,
                    args.force,
                    Some(&proc_backend),
                    Some(&proc_backend),
                )
                .await
                .map_err(miette::Report::new)?;
            }
        }
    }

    let info_for_apply = info.clone();
    let exe_for_apply = current_exe.clone();
    let applied = tokio::task::spawn_blocking(move || apply_fn(&info_for_apply, &exe_for_apply))
        .await
        .map_err(|e| miette!("update apply task failed: {e}"))?
        .map_err(miette::Report::new)?;

    write_update_apply_result(out, &applied, args.json)
}

fn write_update_apply_plan(
    out: &mut dyn Write,
    info: &UpdateCheckInfo,
    current_exe: &Path,
) -> miette::Result<()> {
    writeln!(
        out,
        "broomie update plan: {} -> {}",
        info.current_version, info.latest_version
    )
    .into_diagnostic()?;
    writeln!(out, "  Target binary: {}", current_exe.display()).into_diagnostic()?;
    if let Some(asset_name) = &info.asset_name {
        writeln!(out, "  Release asset: {asset_name}").into_diagnostic()?;
    }
    if let Some(asset_url) = &info.asset_url {
        writeln!(out, "  Download URL:  {asset_url}").into_diagnostic()?;
    }
    writeln!(
        out,
        "  SHA-256 plan:  Verify digest from {} before atomic swap",
        info.sha256_url.as_deref().unwrap_or("(unavailable)")
    )
    .into_diagnostic()?;
    Ok(())
}

/// Renders an [`UpdateApplyResult`] as JSON or human-readable output.
pub fn write_update_apply_result(
    out: &mut dyn Write,
    result: &UpdateApplyResult,
    json: bool,
) -> miette::Result<()> {
    if json {
        return write_json(out, result);
    }

    writeln!(out, "broomie update applied").into_diagnostic()?;
    writeln!(out, "Previous version: {}", result.previous_version).into_diagnostic()?;
    writeln!(out, "New version:      {}", result.new_version).into_diagnostic()?;
    writeln!(out, "Binary path:      {}", result.binary_path.display()).into_diagnostic()?;
    writeln!(out, "SHA-256 verified: {}", result.sha256_verified).into_diagnostic()?;
    if let Some(backup) = &result.backup_path {
        writeln!(out, "Backup path:      {}", backup.display()).into_diagnostic()?;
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

    writeln!(out, "broomie update check").into_diagnostic()?;
    writeln!(out, "Current version: {}", result.current_version).into_diagnostic()?;
    writeln!(out, "Latest version:  {}", result.latest_version).into_diagnostic()?;
    writeln!(
        out,
        "Status:          {}",
        if result.update_available {
            "Update available"
        } else {
            "Up to date"
        }
    )
    .into_diagnostic()?;
    writeln!(out, "Release URL:     {}", result.release_url).into_diagnostic()?;

    if let Some(checked_at) = result.checked_at {
        let source_label = if result.from_cache {
            "Cached (12h limit)"
        } else {
            "Checked live"
        };
        writeln!(
            out,
            "Last checked:    {} ({source_label})",
            checked_at.format("%Y-%m-%d %H:%M:%S UTC")
        )
        .into_diagnostic()?;
    }

    if let Some(next_check_at) = result.next_check_at {
        writeln!(
            out,
            "Next auto-check: {}",
            format_duration_until_timestamp(next_check_at.timestamp())
        )
        .into_diagnostic()?;
    }

    if result.from_cache && !result.update_available {
        writeln!(
            out,
            "Tip:             Run `broomie update --force` to query GitHub Releases live now."
        )
        .into_diagnostic()?;
    }

    match (&result.asset_name, &result.asset_url) {
        (Some(name), Some(url)) => {
            writeln!(out, "Matching asset:  {name} ({url})").into_diagnostic()?;
        }
        (Some(name), None) => {
            writeln!(out, "Matching asset:  {name}").into_diagnostic()?;
        }
        (None, Some(url)) => {
            writeln!(out, "Matching asset:  {url}").into_diagnostic()?;
        }
        (None, None) => {}
    }

    if let Some(sha_url) = &result.sha256_url {
        writeln!(out, "SHA-256 URL:     {sha_url}").into_diagnostic()?;
    }

    if let Some(notes) = &result.notes_excerpt
        && !notes.trim().is_empty()
    {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "Release notes:").into_diagnostic()?;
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
        return "now".to_string();
    }
    let total_mins = secs / 60;
    let hours = total_mins / 60;
    let mins = total_mins % 60;
    if hours > 0 {
        format!("in {hours}h {mins}m")
    } else if mins > 0 {
        format!("in {mins}m")
    } else {
        format!("in {secs}s")
    }
}

/// Formats the single-line stderr update notification banner.
pub fn format_cli_update_notice(result: &UpdateCheckResult) -> String {
    let latest = result.latest_version.trim_start_matches(['v', 'V']);
    let current = result.current_version.trim_start_matches(['v', 'V']);
    format!(
        "Update available: broomie v{latest} (current v{current}) — run `broomie update --apply` or open the Update tab."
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
        Duration::from_secs(2),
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

/// Runs `broomie outdated [--json]`.
pub async fn run_outdated(
    args: OutdatedArgs,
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
        .ok_or_else(|| miette!("backend did not emit OutdatedPackagesReady event"))?;

    if args.json {
        return write_json(out, &report);
    }

    write_outdated_human(out, &report)
}

fn write_outdated_human(out: &mut dyn Write, report: &OutdatedReport) -> miette::Result<()> {
    let managers = if report.checked_managers.is_empty() {
        "none".to_string()
    } else {
        report.checked_managers.join(", ")
    };
    writeln!(
        out,
        "Outdated Packages ({} across [{}], {}ms)",
        report.packages.len(),
        managers,
        report.duration_ms
    )
    .into_diagnostic()?;

    if report.packages.is_empty() {
        writeln!(out, "(no outdated packages detected)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<10} {:<24} {:<16} {:<16} UPDATE CMD",
        "MANAGER", "PACKAGE", "CURRENT", "LATEST"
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
