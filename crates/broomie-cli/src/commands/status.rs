use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use broomie_core::analyzer::OutdatedReport;
use broomie_core::monitor::{
    AgentTreeSnapshot, HardwareHealthSnapshot, ProcessSocketSummary, ResourceSnapshot,
    SystemHealthScore, compute_health_score_with_hardware,
};
use broomie_core::platform::PlatformProfile;
use broomie_core::{
    BroomieError, CoreBackend, CoreCommand, CoreEvent, UpdateApplyResult, UpdateCheckInfo,
    UpdateCheckResult, apply_github_release_update, check_github_release,
};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::{OutdatedArgs, StatusArgs, UpdateArgs};
use crate::commands::{ConfirmPolicy, run_command};
use crate::output::{format_bytes, truncate, write_json};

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
}

/// Runs `broomie status [--json] [--watch] [--interval N] [--count N]`.
pub async fn run_status(
    args: StatusArgs,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let interval_secs = args
        .interval
        .clamp(MIN_WATCH_INTERVAL_SECS, MAX_WATCH_INTERVAL_SECS);

    if !args.watch {
        let status = sample_status_once(backend).await?;
        if args.json {
            return write_json(out, &status);
        }
        return write_status_human(out, &status, None);
    }

    if args.count == Some(0) {
        return Ok(());
    }

    let mut tick: usize = 0;
    loop {
        tick += 1;
        let status = sample_status_once(backend).await?;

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
        tokio::time::sleep(Duration::from_secs(interval_secs)).await;
    }

    Ok(())
}

async fn sample_status_once(backend: &Arc<dyn CoreBackend>) -> miette::Result<StatusOutput> {
    let (res_events, hw_events, agent_events, net_events) = tokio::join!(
        run_command(backend, CoreCommand::SampleResources),
        run_command(backend, CoreCommand::SampleHardwareHealth),
        run_command(backend, CoreCommand::ScanAgents),
        run_command(
            backend,
            CoreCommand::SampleProcessNetwork {
                top: STATUS_NETWORK_TOP_N,
            }
        ),
    );

    let resources = res_events?
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::ResourceTick(snap) => Some(snap),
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

    let agents = agent_events?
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

    let agent_anomalies = agents.zombie_count + agents.orphan_count + agents.runaway_count;
    let health = compute_health_score_with_hardware(&resources, agent_anomalies, Some(&hardware));

    Ok(StatusOutput {
        health,
        resources,
        hardware,
        agents,
        agent_anomalies,
        network,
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
                "  {:<8} {:<22} {:>6} {:>6} {:>5}  {}{}",
                proc_net.pid,
                truncate(&proc_net.process_name, 22),
                proc_net.tcp_established,
                proc_net.tcp_listen,
                proc_net.udp_sockets,
                ports,
                remotes
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}

/// Runs `broomie update [--check] [--apply] [-y] [--repo OWNER/REPO] [--json]`.
pub async fn run_update(
    args: UpdateArgs,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    run_update_with_handlers(
        args,
        backend,
        confirm,
        None,
        check_github_release,
        apply_github_release_update,
        out,
    )
    .await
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
            "{:<10} {:<24} {:<16} {:<16} {}",
            truncate(&pkg.manager, 10),
            truncate(&pkg.name, 24),
            truncate(current, 16),
            truncate(&pkg.latest_version, 16),
            pkg.update_command
        )
        .into_diagnostic()?;
    }

    Ok(())
}
