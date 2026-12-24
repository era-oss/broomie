use std::io::Write;
use std::sync::Arc;

use broomie_core::monitor::{
    AgentNode, AgentQuotaReport, AgentQuotaResourceKind, AgentRole, AgentState, AgentTreeSnapshot,
    AgentUsageReport, DuplicateMcpAlert, McpAlertSeverity, McpFirewallReport, McpViolationKind,
    PricingCatalog, ReapAction, ReapReport, UsageTokenTotals,
};
use broomie_core::storage::StorageDb;
use broomie_core::{
    AgentFlightSessionSummary, AgentIngestReport, AgentIngestServerConfig, ContextSaturationLevel,
    CoreBackend, CoreCommand, CoreEvent, FlightRewindReport, parse_loopback_bind_spec,
    serve_agent_ingest_on_listener,
};
use miette::{IntoDiagnostic, miette};
use tokio_util::sync::CancellationToken;

use crate::cli::{AgentsArgs, AgentsFlightArgs, AgentsFlightSubcommand, AgentsSubcommand};
use crate::commands::{ConfirmPolicy, CtrlCGuard, run_command};
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, cli_tr_plural_fmt, format_age_secs, format_bytes,
    format_number, pad_display, write_json,
};

pub async fn run(
    args: AgentsArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        AgentsSubcommand::List {
            anomalies_only,
            duplicates,
        } => run_list(anomalies_only, duplicates, json, backend, out).await,
        AgentsSubcommand::Reap {
            pid,
            dry_run,
            force,
            tree,
            allow_non_agent,
            yes,
        } => {
            run_reap(
                pid,
                dry_run,
                force,
                tree,
                allow_non_agent,
                yes,
                json,
                confirm,
                backend,
                out,
            )
            .await
        }
        AgentsSubcommand::Usage {
            statusline,
            harness,
        } => run_usage(statusline, harness, json, backend, out).await,
        AgentsSubcommand::Flight(flight_args) => {
            run_flight(flight_args, json, confirm, backend, out).await
        }
        AgentsSubcommand::Quotas => run_quotas(json, backend, out).await,
        AgentsSubcommand::Firewall => run_firewall(json, backend, out).await,
        AgentsSubcommand::Ingest { port, bind } => {
            let cancel = CancellationToken::new();
            let _ctrl_c = CtrlCGuard::spawn(&cancel);
            run_ingest(&bind, port, json, backend, cancel, out).await
        }
        AgentsSubcommand::Sessions { limit } => run_sessions(limit, json, backend, out).await,
    }
}

fn firewall_severity_label(severity: McpAlertSeverity) -> &'static str {
    match severity {
        McpAlertSeverity::Medium => cli_tr("cli.common.sev_medium"),
        McpAlertSeverity::High => cli_tr("cli.common.sev_high"),
        McpAlertSeverity::Critical => cli_tr("cli.common.sev_critical"),
    }
}

fn firewall_violation_label(kind: McpViolationKind) -> &'static str {
    match kind {
        McpViolationKind::SensitiveCredentialRead => {
            cli_tr("cli.agents.firewall_kind_credential_read")
        }
        McpViolationKind::UnexpectedPublicOutboundSocket => {
            cli_tr("cli.agents.firewall_kind_public_socket")
        }
        McpViolationKind::UnexpectedShellSpawn => cli_tr("cli.agents.firewall_kind_shell_spawn"),
    }
}

/// `broomie agents firewall`: read-only MCP runtime behavioral firewall sample.
async fn run_firewall(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::SampleMcpFirewall).await?;
    let report: McpFirewallReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::McpFirewallReady(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "McpFirewallReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &report);
    }
    write_firewall_human(out, &report)
}

fn write_firewall_human(out: &mut dyn Write, report: &McpFirewallReport) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.agents.firewall_header",
            &[
                ("inspected", &format_number(report.inspected_mcp_count)),
                ("alerts", &format_number(report.alerts.len())),
                ("mode", &report.telemetry_mode),
            ],
        )
    )
    .into_diagnostic()?;

    if report.alerts.is_empty() {
        writeln!(out, "{}", cli_tr("cli.agents.firewall_no_alerts")).into_diagnostic()?;
        return Ok(());
    }

    for alert in &report.alerts {
        writeln!(
            out,
            "  - {}",
            cli_tr_fmt(
                "cli.agents.firewall_alert_row",
                &[
                    ("severity", firewall_severity_label(alert.severity)),
                    ("server", &alert.server_name),
                    ("pid", &alert.mcp_pid.to_string()),
                    ("offending", &alert.offending_pid.to_string()),
                    ("harness", &alert.harness_id),
                    ("violation", firewall_violation_label(alert.violation_kind)),
                    ("target", &alert.target),
                ],
            )
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "      {}",
            cli_tr_fmt(
                "cli.agents.firewall_alert_detail",
                &[
                    ("detail", &alert.detail),
                    ("hint", &alert.remediation_hint),
                    ("source", &alert.telemetry_source),
                ],
            )
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn quota_kind_label(kind: AgentQuotaResourceKind) -> &'static str {
    match kind {
        AgentQuotaResourceKind::IdleWorktrees => cli_tr("cli.agents.quota_kind_worktrees"),
        AgentQuotaResourceKind::Transcripts => cli_tr("cli.agents.quota_kind_transcripts"),
        AgentQuotaResourceKind::FlightVault => cli_tr("cli.agents.quota_kind_flight_vault"),
        AgentQuotaResourceKind::StoppedSandboxes => cli_tr("cli.agents.quota_kind_sandboxes"),
        AgentQuotaResourceKind::AgentCaches => cli_tr("cli.agents.quota_kind_caches"),
    }
}

async fn run_quotas(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::EvaluateAgentQuotas).await?;
    let report: AgentQuotaReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AgentQuotasEvaluated(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "AgentQuotasEvaluated")],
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
            "cli.agents.quotas_header",
            &[
                ("harnesses", &format_number(report.harness_usages.len())),
                ("violations", &format_number(report.violations.len())),
                (
                    "candidates",
                    &format_number(report.reclaim_candidates.len())
                ),
                ("protected", &format_number(report.protected_items.len())),
                ("reclaimable", &format_bytes(report.total_reclaimable_bytes)),
            ],
        )
    )
    .into_diagnostic()?;

    if let Some(ref summary) = report.alert_summary {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.agents.quotas_alert", &[("summary", summary)])
        )
        .into_diagnostic()?;
    }

    if !report.harness_usages.is_empty() {
        writeln!(
            out,
            "{} {:>10} {:>10} {:>12} {:>12} {:>12}",
            pad_display(cli_tr("cli.agents.col_harness"), 16),
            cli_tr("cli.agents.col_worktrees"),
            cli_tr("cli.agents.col_protected"),
            cli_tr("cli.agents.col_transcripts"),
            cli_tr("cli.agents.col_vault"),
            cli_tr("cli.agents.col_caches"),
        )
        .into_diagnostic()?;
        for h in &report.harness_usages {
            writeln!(
                out,
                "{} {:>10} {:>10} {:>12} {:>12} {:>12}",
                pad_display(&h.harness_id, 16),
                h.total_worktrees,
                h.protected_worktrees,
                format_bytes(h.transcript_bytes),
                format_bytes(h.flight_vault_bytes),
                format_bytes(h.cache_bytes.saturating_add(h.sandbox_bytes)),
            )
            .into_diagnostic()?;
        }
    }

    if !report.violations.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.agents.quotas_violations_header",
                &[("count", &format_number(report.violations.len()))],
            )
        )
        .into_diagnostic()?;
        for v in &report.violations {
            writeln!(
                out,
                "  - [{} / {}] {} (reclaimable {})",
                v.harness_id,
                quota_kind_label(v.resource_kind),
                v.summary,
                format_bytes(v.reclaimable_bytes),
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}

async fn run_list(
    anomalies_only: bool,
    duplicates: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::ScanAgents).await?;
    let mut snapshot = extract_agent_tick(events)?;

    if anomalies_only {
        snapshot.roots = filter_anomalous_nodes(snapshot.roots);
    }

    if json {
        return write_json(out, &snapshot);
    }

    write_agents_human(out, &snapshot, anomalies_only, duplicates)
}

#[allow(clippy::too_many_arguments)]
async fn run_reap(
    pid: Option<u32>,
    dry_run: bool,
    force: bool,
    tree: bool,
    allow_non_agent: bool,
    yes: bool,
    json: bool,
    confirm: &ConfirmPolicy,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let action = if let Some(target_pid) = pid {
        let events = run_command(backend, CoreCommand::ScanAgents).await?;
        let snapshot = extract_agent_tick(events)?;
        let maybe_node = find_node_by_pid(&snapshot.roots, target_pid);
        if maybe_node.is_none() && !allow_non_agent {
            return Err(miette!(
                "{}",
                cli_tr_fmt(
                    "cli.agents.not_detected_pid",
                    &[("pid", &target_pid.to_string())],
                )
            ));
        }

        if let Some(node) = maybe_node
            && node.state == AgentState::TrueZombie
            && let Some(parent_pid) = node.ppid
        {
            ReapAction::ReapZombieParent {
                zombie_pid: target_pid,
                parent_pid,
                force_parent_kill: force,
            }
        } else if tree || force {
            ReapAction::ForceTreeKill { pid: target_pid }
        } else {
            ReapAction::GracefulKill { pid: target_pid }
        }
    } else {
        ReapAction::ReapAllOrphans { force }
    };

    if !dry_run && !yes {
        let prompt = match &action {
            ReapAction::GracefulKill { pid } => {
                cli_tr_fmt("cli.agents.prompt_graceful", &[("pid", &pid.to_string())])
            }
            ReapAction::ForceTreeKill { pid } => {
                cli_tr_fmt("cli.agents.prompt_force_tree", &[("pid", &pid.to_string())])
            }
            ReapAction::ReapZombieParent {
                zombie_pid,
                parent_pid,
                force_parent_kill,
            } => {
                if *force_parent_kill {
                    cli_tr_fmt(
                        "cli.agents.prompt_zombie_force",
                        &[
                            ("parent_pid", &parent_pid.to_string()),
                            ("zombie_pid", &zombie_pid.to_string()),
                        ],
                    )
                } else {
                    cli_tr_fmt(
                        "cli.agents.prompt_zombie_soft",
                        &[
                            ("parent_pid", &parent_pid.to_string()),
                            ("zombie_pid", &zombie_pid.to_string()),
                        ],
                    )
                }
            }
            ReapAction::ReapAllOrphans { force } => {
                if *force {
                    cli_tr("cli.agents.prompt_orphans_force").to_string()
                } else {
                    cli_tr("cli.agents.prompt_orphans_soft").to_string()
                }
            }
        };
        if !confirm.confirm_action(&prompt, "agents reap")? {
            return Err(CliExitError::cancelled(cli_tr("cli.agents.reap_aborted")).into());
        }
    }

    let events = run_command(backend, CoreCommand::ReapAgents { action, dry_run }).await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AgentsReaped(report) => Some(report),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "AgentsReaped")],
                )
            )
        })?;

    if json {
        write_json(out, &report)?;
    } else {
        write_reap_human(out, &report)?;
    }

    if !report.dry_run && !report.failed.is_empty() && report.reaped_pids.is_empty() {
        let pids = cli_tr_plural_fmt(
            "cli.unit.attempted_pids",
            report.failed.len(),
            &[("count", &format_number(report.failed.len()))],
        );
        return Err(miette!(
            "{}",
            cli_tr_fmt("cli.agents.reap_failed_all", &[("pids", &pids)])
        ));
    }

    Ok(())
}

fn extract_agent_tick(events: Vec<CoreEvent>) -> miette::Result<AgentTreeSnapshot> {
    events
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
        })
}

fn filter_anomalous_nodes(nodes: Vec<AgentNode>) -> Vec<AgentNode> {
    let mut out = Vec::new();
    for mut node in nodes {
        let filtered_children = filter_anomalous_nodes(node.children);
        if node.state != AgentState::Active {
            node.children = filtered_children;
            out.push(node);
        } else {
            out.extend(filtered_children);
        }
    }
    out
}

fn find_node_by_pid(nodes: &[AgentNode], pid: u32) -> Option<&AgentNode> {
    for node in nodes {
        if node.pid == pid {
            return Some(node);
        }
        if let Some(found) = find_node_by_pid(&node.children, pid) {
            return Some(found);
        }
    }
    None
}

pub(crate) fn format_agent_role(role: AgentRole) -> &'static str {
    match role {
        AgentRole::Harness => cli_tr("cli.agents.role_harness"),
        AgentRole::McpServer => cli_tr("cli.agents.role_mcp"),
        AgentRole::HeadlessBrowser => cli_tr("cli.agents.role_browser"),
        AgentRole::Lsp => cli_tr("cli.agents.role_lsp"),
        AgentRole::DevServer => cli_tr("cli.agents.role_dev_server"),
        AgentRole::Helper => cli_tr("cli.agents.role_helper"),
        AgentRole::AcpAdapter => cli_tr("cli.agents.role_acp"),
        AgentRole::SandboxRuntime => cli_tr("cli.agents.role_sandbox"),
        AgentRole::AgentDaemon => cli_tr("cli.agents.role_daemon"),
    }
}

fn format_agent_state(state: AgentState) -> &'static str {
    match state {
        AgentState::Active => cli_tr("cli.agents.state_active"),
        AgentState::TrueZombie => cli_tr("cli.agents.state_zombie"),
        AgentState::OrphanedHelper => cli_tr("cli.agents.state_orphan"),
        AgentState::Runaway => cli_tr("cli.agents.state_runaway"),
    }
}

fn write_duplicate_mcp_alerts(
    out: &mut dyn Write,
    alerts: &[DuplicateMcpAlert],
    prominent: bool,
) -> miette::Result<()> {
    if alerts.is_empty() {
        if prominent {
            writeln!(out, "{}", cli_tr("cli.agents.no_mcp_storms")).into_diagnostic()?;
        }
        return Ok(());
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.agents.mcp_storms_header",
            &[("count", &format_number(alerts.len()))],
        )
    )
    .into_diagnostic()?;
    for alert in alerts {
        let harnesses = if alert.harnesses.is_empty() {
            "-".to_string()
        } else {
            alert.harnesses.join(", ")
        };
        let instances = cli_tr_plural_fmt(
            "cli.unit.instances",
            alert.pids.len(),
            &[("count", &format_number(alert.pids.len()))],
        );
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.agents.mcp_storm_line",
                &[
                    ("sig", &alert.server_signature),
                    ("instances", &instances),
                    ("rss", &format_bytes(alert.total_rss_bytes)),
                    ("pids", &format!("{:?}", alert.pids)),
                    ("harnesses", &harnesses),
                ],
            )
        )
        .into_diagnostic()?;
    }
    Ok(())
}

pub(crate) fn write_agents_human(
    out: &mut dyn Write,
    snapshot: &AgentTreeSnapshot,
    anomalies_only: bool,
    duplicates: bool,
) -> miette::Result<()> {
    let filter_tag = if anomalies_only {
        cli_tr("cli.agents.anomalies_only_tag")
    } else {
        ""
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.agents.summary_header",
            &[
                ("total", &format_number(snapshot.total_agents)),
                ("active", &format_number(snapshot.active_count)),
                ("zombie", &format_number(snapshot.zombie_count)),
                ("orphan", &format_number(snapshot.orphan_count)),
                ("runaway", &format_number(snapshot.runaway_count)),
                (
                    "storms",
                    &format_number(snapshot.duplicate_mcp_alerts.len()),
                ),
                ("filter", filter_tag),
            ],
        )
    )
    .into_diagnostic()?;

    if duplicates {
        write_duplicate_mcp_alerts(out, &snapshot.duplicate_mcp_alerts, true)?;
    }

    if snapshot.roots.is_empty() {
        writeln!(out, "{}", cli_tr("cli.agents.no_processes")).into_diagnostic()?;
    } else {
        for root in &snapshot.roots {
            write_agent_node(out, root, 0)?;
        }
    }

    if !duplicates && !snapshot.duplicate_mcp_alerts.is_empty() {
        writeln!(out).into_diagnostic()?;
        write_duplicate_mcp_alerts(out, &snapshot.duplicate_mcp_alerts, false)?;
    }

    Ok(())
}

fn write_agent_node(out: &mut dyn Write, node: &AgentNode, depth: usize) -> miette::Result<()> {
    let indent = "  ".repeat(depth);
    let prefix = if depth == 0 { "" } else { "└─ " };
    let git_info = match (&node.git_branch, node.is_git_worktree) {
        (Some(branch), true) => cli_tr_fmt("cli.agents.git_worktree_suffix", &[("branch", branch)]),
        (Some(branch), false) => cli_tr_fmt("cli.agents.git_suffix", &[("branch", branch)]),
        (None, _) => String::new(),
    };
    let ports_info = if node.listening_ports.is_empty() {
        String::new()
    } else {
        cli_tr_fmt(
            "cli.agents.ports_suffix",
            &[("ports", &format!("{:?}", node.listening_ports))],
        )
    };
    let cwd_info = node
        .cwd
        .as_ref()
        .map(|p| {
            cli_tr_fmt(
                "cli.agents.cwd_suffix",
                &[("cwd", &p.display().to_string())],
            )
        })
        .unwrap_or_default();

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.agents.node_line",
            &[
                ("indent", &indent),
                ("prefix", prefix),
                ("state", format_agent_state(node.state)),
                ("pid", &node.pid.to_string()),
                ("name", &node.name),
                ("harness", &node.harness_id),
                ("role", format_agent_role(node.role)),
                ("cpu", &format!("{:.1}", node.cpu_percent)),
                ("mem", &format_bytes(node.memory_bytes)),
                ("age", &format_age_secs(node.age_secs)),
                ("git", &git_info),
                ("ports", &ports_info),
                ("cwd", &cwd_info),
                ("reason", &node.reason),
            ],
        )
    )
    .into_diagnostic()?;

    for child in &node.children {
        write_agent_node(out, child, depth + 1)?;
    }
    Ok(())
}

fn write_reap_human(out: &mut dyn Write, report: &ReapReport) -> miette::Result<()> {
    let dry_run_label = cli_tr(if report.dry_run {
        "cli.common.yes"
    } else {
        "cli.common.no"
    });
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.agents.reap_report_header",
            &[("dry_run", dry_run_label)],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.agents.reap_attempted",
            &[("pids", &format!("{:?}", report.attempted_pids))],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.agents.reap_reaped",
            &[("pids", &format!("{:?}", report.reaped_pids))],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.agents.reap_skipped_protected",
            &[("pids", &format!("{:?}", report.skipped_protected_pids))],
        )
    )
    .into_diagnostic()?;

    if report.failed.is_empty() {
        writeln!(out, "{}", cli_tr("cli.agents.reap_failures_zero")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.agents.reap_failures_header",
                &[("count", &format_number(report.failed.len()))],
            )
        )
        .into_diagnostic()?;
        for (pid, err) in &report.failed {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.agents.reap_failure_line",
                    &[("pid", &pid.to_string()), ("err", err)],
                )
            )
            .into_diagnostic()?;
        }
    }
    Ok(())
}

const AGENT_USAGE_CROSS_HARNESS_FIELDS: [&str; 4] = [
    "rolling_window",
    "by_day",
    "unpriced_model_count",
    "files_cache_hit",
];

fn agent_usage_filtered_json(
    report: &AgentUsageReport,
    harness_filter: &str,
    statusline_only: bool,
) -> serde_json::Value {
    let mut value = if statusline_only {
        serde_json::json!({
            "statusline_compact": report.statusline_compact,
            "totals": report.totals,
            "rolling_window": serde_json::Value::Null,
        })
    } else {
        serde_json::to_value(report).unwrap_or_else(|_| serde_json::json!({}))
    };

    if let Some(obj) = value.as_object_mut() {
        obj.insert(
            "harness_filter".to_string(),
            serde_json::Value::String(harness_filter.trim().to_string()),
        );
        if statusline_only {
            obj.insert(
                "unavailable_with_harness_filter".to_string(),
                serde_json::json!(["rolling_window"]),
            );
            obj.insert(
                "harness_filter_note".to_string(),
                serde_json::Value::String(
                    "rolling_window is only computed across all harnesses and is omitted (null) when --harness is set; run without --harness to see the 5h window."
                        .to_string(),
                ),
            );
        } else {
            for field in AGENT_USAGE_CROSS_HARNESS_FIELDS {
                obj.insert(field.to_string(), serde_json::Value::Null);
            }
            obj.insert(
                "unavailable_with_harness_filter".to_string(),
                serde_json::json!(AGENT_USAGE_CROSS_HARNESS_FIELDS),
            );
            obj.insert(
                "harness_filter_note".to_string(),
                serde_json::Value::String(
                    "rolling_window, by_day, unpriced_model_count, and files_cache_hit are only computed across all harnesses and are omitted (null) when --harness is set; run without --harness to see them."
                        .to_string(),
                ),
            );
        }
    }
    value
}

async fn run_usage(
    statusline: bool,
    harness: Option<String>,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let persist_offsets = !backend.is_read_only();
    let events = run_command(backend, CoreCommand::ScanAgentUsage { persist_offsets }).await?;
    let mut report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AgentUsageReady(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "AgentUsageReady")],
                )
            )
        })?;

    if let Some(ref target_harness) = harness {
        filter_usage_report_by_harness(&mut report, target_harness);
    }

    if statusline {
        if json {
            if let Some(ref target_harness) = harness {
                let val = agent_usage_filtered_json(&report, target_harness, true);
                return write_json(out, &val);
            }
            return write_json(
                out,
                &serde_json::json!({
                    "statusline_compact": report.statusline_compact,
                    "totals": report.totals,
                    "rolling_window": report.rolling_window,
                }),
            );
        }
        writeln!(out, "{}", report.statusline_compact).into_diagnostic()?;
        return Ok(());
    }

    if json {
        if let Some(ref target_harness) = harness {
            let val = agent_usage_filtered_json(&report, target_harness, false);
            return write_json(out, &val);
        }
        return write_json(out, &report);
    }

    write_usage_human(out, &report, harness.as_deref())
}

fn filter_usage_report_by_harness(report: &mut AgentUsageReport, target_harness: &str) {
    let needle = target_harness.trim().to_ascii_lowercase();
    report
        .by_harness
        .retain(|h| h.harness_id.to_ascii_lowercase() == needle);
    report
        .by_project
        .retain(|p| p.harness_id.to_ascii_lowercase() == needle);
    report
        .mcp_bloat_alerts
        .retain(|a| a.harness_id.to_ascii_lowercase() == needle);
    report
        .mcp_context_tax
        .retain(|m| m.harness_id.to_ascii_lowercase() == needle);
    // `by_day`, `rolling_window`, `unpriced_model_count`, and `files_cache_hit` only carry
    // cross-harness aggregates in `AgentUsageReport`; clear/zero them so filtered reports never
    // present cross-harness figures as single-harness usage.
    report.by_day.clear();
    report.unpriced_model_count = 0;
    report.files_scanned = report.by_harness.iter().map(|h| h.file_count).sum();
    report.files_cache_hit = 0;
    report.rolling_window = broomie_core::monitor::RollingQuotaWindow {
        window_hours: report.rolling_window.window_hours,
        ..Default::default()
    };

    let mut input_tokens = 0u64;
    let mut output_tokens = 0u64;
    let mut cache_create_tokens = 0u64;
    let mut cache_read_tokens = 0u64;
    let mut total_tokens = 0u64;
    let mut estimated_usd = 0.0f64;

    for h in &report.by_harness {
        input_tokens = input_tokens.saturating_add(h.totals.input_tokens);
        output_tokens = output_tokens.saturating_add(h.totals.output_tokens);
        cache_create_tokens = cache_create_tokens.saturating_add(h.totals.cache_create_tokens);
        cache_read_tokens = cache_read_tokens.saturating_add(h.totals.cache_read_tokens);
        total_tokens = total_tokens.saturating_add(h.totals.total_tokens);
        estimated_usd += h.totals.estimated_usd;
    }

    let prompt_denom = input_tokens
        .saturating_add(cache_create_tokens)
        .saturating_add(cache_read_tokens);
    let prompt_cache_hit_ratio_pct = if prompt_denom == 0 {
        0.0
    } else {
        (cache_read_tokens as f64 / prompt_denom as f64) * 100.0
    };

    report.totals = UsageTokenTotals {
        input_tokens,
        output_tokens,
        cache_create_tokens,
        cache_read_tokens,
        total_tokens,
        prompt_cache_hit_ratio_pct,
        estimated_usd,
    };
    report.statusline_compact = format!(
        "{}: {} | ${:.2} | {:.0}% cache",
        target_harness.trim(),
        format_tokens_compact(total_tokens),
        estimated_usd,
        prompt_cache_hit_ratio_pct
    );
}

fn format_tokens_compact(tokens: u64) -> String {
    if tokens >= 1_000_000 {
        format!("{:.2}M", tokens as f64 / 1_000_000.0)
    } else if tokens >= 1_000 {
        format!("{:.1}K", tokens as f64 / 1_000.0)
    } else {
        tokens.to_string()
    }
}

fn write_usage_human(
    out: &mut dyn Write,
    report: &AgentUsageReport,
    harness_filter: Option<&str>,
) -> miette::Result<()> {
    let filter_note = harness_filter
        .map(|h| cli_tr_fmt("cli.agents.usage_filter_tag", &[("harness", h)]))
        .unwrap_or_default();
    let files_str = cli_tr_plural_fmt(
        "cli.unit.files",
        report.files_scanned,
        &[("count", &format_number(report.files_scanned))],
    );
    if harness_filter.is_some() {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.agents.usage_header_filtered",
                &[("filter", &filter_note), ("files", &files_str)],
            )
        )
        .into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.agents.usage_header",
                &[
                    ("files", &files_str),
                    ("hits", &format_number(report.files_cache_hit)),
                    ("unpriced", &format_number(report.unpriced_model_count)),
                ],
            )
        )
        .into_diagnostic()?;
    }
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.agents.usage_totals",
            &[
                ("total", &format_tokens_compact(report.totals.total_tokens)),
                ("in_tok", &format_tokens_compact(report.totals.input_tokens)),
                (
                    "out_tok",
                    &format_tokens_compact(report.totals.output_tokens),
                ),
                (
                    "cc",
                    &format_tokens_compact(report.totals.cache_create_tokens),
                ),
                (
                    "cr",
                    &format_tokens_compact(report.totals.cache_read_tokens)
                ),
                (
                    "hit",
                    &format!("{:.1}", report.totals.prompt_cache_hit_ratio_pct),
                ),
                ("usd", &format!("{:.2}", report.totals.estimated_usd)),
            ],
        )
    )
    .into_diagnostic()?;
    if harness_filter.is_some() {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.agents.usage_window_unavail",
                &[("hours", &report.rolling_window.window_hours.to_string())],
            )
        )
        .into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.agents.usage_window",
                &[
                    ("hours", &report.rolling_window.window_hours.to_string()),
                    (
                        "tokens",
                        &format_tokens_compact(report.rolling_window.window_tokens),
                    ),
                    ("usd", &format!("{:.2}", report.rolling_window.window_usd)),
                    (
                        "burn",
                        &format!("{:.2}", report.rolling_window.burn_rate_usd_per_hour),
                    ),
                    (
                        "rate",
                        &format!("{:.0}", report.rolling_window.burn_rate_tokens_per_min),
                    ),
                ],
            )
        )
        .into_diagnostic()?;
    }
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.agents.usage_statusline",
            &[("line", &report.statusline_compact)],
        )
    )
    .into_diagnostic()?;

    if !report.by_harness.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "{}", cli_tr("cli.agents.usage_by_harness")).into_diagnostic()?;
        writeln!(
            out,
            "  {} {:>10} {:>10} {:>9} {:>10}  {}",
            pad_display(cli_tr("cli.agents.usage_col_harness"), 14),
            cli_tr("cli.agents.usage_col_tokens"),
            cli_tr("cli.agents.usage_col_cache_hit"),
            cli_tr("cli.agents.usage_col_usd"),
            cli_tr("cli.agents.usage_col_cache_rd"),
            cli_tr("cli.agents.usage_col_files"),
        )
        .into_diagnostic()?;
        for h in &report.by_harness {
            writeln!(
                out,
                "  {} {:>10} {:>9.1}% {:>8.2} {:>10}  {}",
                pad_display(&h.harness_id, 14),
                format_tokens_compact(h.totals.total_tokens),
                h.totals.prompt_cache_hit_ratio_pct,
                h.totals.estimated_usd,
                format_tokens_compact(h.totals.cache_read_tokens),
                format_number(h.file_count)
            )
            .into_diagnostic()?;
        }
    }

    if !report.by_project.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "{}", cli_tr("cli.agents.usage_top_projects")).into_diagnostic()?;
        for p in report.by_project.iter().take(15) {
            writeln!(
                out,
                "  [{:<10}] {:>10} tok  ${:<7.2}  {}",
                p.harness_id,
                format_tokens_compact(p.totals.total_tokens),
                p.totals.estimated_usd,
                p.project_path
            )
            .into_diagnostic()?;
        }
    }

    if !report.mcp_bloat_alerts.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.agents.usage_bloat_header",
                &[("count", &format_number(report.mcp_bloat_alerts.len()))],
            )
        )
        .into_diagnostic()?;
        for alert in &report.mcp_bloat_alerts {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.agents.usage_bloat_line",
                    &[
                        ("harness", &alert.harness_id),
                        ("session", &alert.session_id),
                        ("ctx", &format_number(alert.context_tokens)),
                        ("cc", &format_number(alert.cache_create_tokens)),
                        ("reason", &alert.reason),
                    ],
                )
            )
            .into_diagnostic()?;
        }
    }

    if !report.mcp_context_tax.is_empty() {
        writeln!(out).into_diagnostic()?;
        let total_tokens: u64 = report
            .mcp_context_tax
            .iter()
            .map(|m| m.turn1_schema_tokens)
            .sum();
        let total_weekly_usd: f64 = report
            .mcp_context_tax
            .iter()
            .map(|m| m.estimated_weekly_usd)
            .sum();
        writeln!(
            out,
            "{} ({})",
            cli_tr("cli.agents.usage_mcp_tax_header"),
            cli_tr_fmt(
                "mcp_tax.summary_badge",
                &[
                    ("servers", &format_number(report.mcp_context_tax.len())),
                    ("tokens", &format_tokens_compact(total_tokens)),
                    ("usd", &format!("{total_weekly_usd:.2}")),
                ],
            )
        )
        .into_diagnostic()?;
        for srv in &report.mcp_context_tax {
            let mode_tag = if srv.is_projected {
                cli_tr("mcp_tax.projected_badge").to_string()
            } else {
                cli_tr_fmt(
                    "mcp_tax.observed_badge",
                    &[("sessions", &srv.weekly_sessions_observed.to_string())],
                )
            };
            writeln!(
                out,
                "  [{:<11}] {:<20} {} [{}]",
                srv.harness_id,
                srv.server_name,
                cli_tr_fmt(
                    "mcp_tax.row_metrics",
                    &[
                        ("tools", &srv.tools_count.to_string()),
                        ("tokens", &format_tokens_compact(srv.turn1_schema_tokens)),
                        ("share", &format!("{:.0}", srv.share_of_harness_pct)),
                        ("usd", &format!("{:.2}", srv.estimated_weekly_usd)),
                    ],
                ),
                mode_tag
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}

async fn run_flight(
    args: AgentsFlightArgs,
    json: bool,
    confirm: &ConfirmPolicy,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        None => run_flight_list(25, json, backend, out).await,
        Some(AgentsFlightSubcommand::List { limit }) => {
            run_flight_list(limit, json, backend, out).await
        }
        Some(AgentsFlightSubcommand::Rewind {
            session_id,
            terminate,
            dry_run,
            yes,
        }) => {
            run_flight_rewind(
                session_id, terminate, dry_run, yes, json, confirm, backend, out,
            )
            .await
        }
    }
}

async fn run_flight_list(
    limit: usize,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::ListAgentFlightSessions { limit }).await?;
    let sessions = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AgentFlightSessionsReady(s) => Some(s),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "AgentFlightSessionsReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &sessions);
    }
    write_flight_sessions_human(out, &sessions)
}

#[allow(clippy::too_many_arguments)]
async fn run_flight_rewind(
    session_id: String,
    terminate: bool,
    dry_run: bool,
    yes: bool,
    json: bool,
    confirm: &ConfirmPolicy,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if !dry_run && !yes {
        let term_note = if terminate {
            cli_tr("cli.agents.flight_terminate_note")
        } else {
            ""
        };
        let prompt = cli_tr_fmt(
            "cli.agents.flight_rewind_prompt",
            &[("session_id", &session_id), ("term_note", term_note)],
        );
        if !confirm.confirm_action(&prompt, "agents flight rewind")? {
            return Err(CliExitError::cancelled(cli_tr("cli.agents.flight_rewind_aborted")).into());
        }
    }

    let events = run_command(
        backend,
        CoreCommand::RewindAgentFlightSession {
            session_id,
            terminate_agent: terminate,
            dry_run,
        },
    )
    .await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AgentFlightRewound(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "AgentFlightRewound")],
                )
            )
        })?;

    if json {
        return write_json(out, &report);
    }
    write_flight_rewind_human(out, &report)
}

fn write_flight_sessions_human(
    out: &mut dyn Write,
    sessions: &[AgentFlightSessionSummary],
) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.agents.flight_sessions_header",
            &[("count", &format_number(sessions.len()))],
        )
    )
    .into_diagnostic()?;
    if sessions.is_empty() {
        writeln!(out, "{}", cli_tr("cli.agents.flight_sessions_empty")).into_diagnostic()?;
        return Ok(());
    }
    writeln!(
        out,
        "  {} {:>7} {} {} {:>6} {:>10}  {}",
        pad_display(cli_tr("cli.agents.flight_col_session"), 32),
        cli_tr("cli.agents.flight_col_pid"),
        pad_display(cli_tr("cli.agents.flight_col_harness"), 10),
        pad_display(cli_tr("cli.agents.flight_col_status"), 12),
        cli_tr("cli.agents.flight_col_files"),
        cli_tr("cli.agents.flight_col_disk_wr"),
        cli_tr("cli.agents.flight_col_cwd"),
    )
    .into_diagnostic()?;
    for s in sessions {
        let cwd = s
            .cwd
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "-".to_string());
        writeln!(
            out,
            "  {} {:>7} {} {} {:>6} {:>10}  {}",
            pad_display(&s.session_id, 32),
            s.pid,
            pad_display(&s.harness_id, 10),
            pad_display(&s.status, 12),
            format_number(s.checkpoint_file_count),
            format_bytes(s.disk_written_bytes),
            cwd
        )
        .into_diagnostic()?;
        if !s.autonomy_flags.is_empty() {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.agents.flight_flags_line",
                    &[("flags", &s.autonomy_flags.join(" "))],
                )
            )
            .into_diagnostic()?;
        }
    }
    Ok(())
}

fn write_flight_rewind_human(
    out: &mut dyn Write,
    report: &FlightRewindReport,
) -> miette::Result<()> {
    let dry_run_label = cli_tr(if report.dry_run {
        "cli.common.yes"
    } else {
        "cli.common.no"
    });
    let term_label = cli_tr(if report.terminated_agent {
        "cli.common.yes"
    } else {
        "cli.common.no"
    });
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.agents.flight_rewind_header",
            &[
                ("session_id", &report.session_id),
                ("dry_run", dry_run_label),
                ("terminated", term_label),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.agents.flight_restored_files",
            &[("count", &format_number(report.restored_count))],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.agents.flight_skipped_files",
            &[("count", &format_number(report.skipped_count))],
        )
    )
    .into_diagnostic()?;
    for path in &report.restored_paths {
        writeln!(out, "  + {}", path.display()).into_diagnostic()?;
    }
    for blocked in &report.blocked_paths {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.agents.flight_blocked_line", &[("path", blocked)])
        )
        .into_diagnostic()?;
    }
    for note in &report.notes {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.agents.flight_note_line", &[("note", note)])
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn format_bind_host_port(bind: &str, port: u16) -> String {
    let trimmed = bind.trim();
    if trimmed.is_empty() {
        return format!("127.0.0.1:{port}");
    }
    if trimmed.starts_with('[') {
        if trimmed.contains("]:") {
            trimmed.to_string()
        } else {
            format!("{trimmed}:{port}")
        }
    } else if trimmed.matches(':').count() == 1 {
        trimmed.to_string()
    } else if trimmed.contains(':') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

pub(crate) async fn run_ingest(
    bind: &str,
    port: u16,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if backend.is_read_only() {
        return Err(miette!("{}", cli_tr("cli.agents.ingest_readonly_blocked")));
    }

    let bind_spec = format_bind_host_port(bind, port);
    let bind_addr = parse_loopback_bind_spec(&bind_spec, port).into_diagnostic()?;
    let paths = backend.paths();
    let storage = match backend.storage_arc() {
        Some(existing) => existing,
        None => {
            let db_path = paths.data_dir.join("telemetry.db");
            Arc::new(StorageDb::open(&db_path).into_diagnostic()?)
        }
    };
    let pricing = Arc::new(PricingCatalog::load(&paths).unwrap_or_default());

    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .into_diagnostic()?;
    let local_addr = listener.local_addr().into_diagnostic()?;

    if json {
        write_json(
            out,
            &serde_json::json!({
                "status": "listening",
                "bind": local_addr.to_string(),
                "loopback_only": true,
                "endpoints": ["/v1/traces", "/v1/hooks", "/healthz"],
            }),
        )?;
    } else {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.agents.ingest_listening",
                &[("addr", &local_addr.to_string())],
            )
        )
        .into_diagnostic()?;
        writeln!(out, "{}", cli_tr("cli.agents.ingest_endpoints")).into_diagnostic()?;
    }
    out.flush().into_diagnostic()?;

    let cfg = AgentIngestServerConfig {
        bind_addr: local_addr,
        daemon_endpoint: broomie_core::daemon::resolve_daemon_endpoint(&paths).ok(),
        ..AgentIngestServerConfig::default()
    };
    serve_agent_ingest_on_listener(listener, cfg, storage, pricing, None, None, None, cancel)
        .await
        .into_diagnostic()
}

async fn run_sessions(
    limit: usize,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::ListAgentIngestSessions { limit }).await?;
    let report: AgentIngestReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AgentIngestSessionsReady(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "AgentIngestSessionsReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &report);
    }
    write_ingest_sessions_human(out, &report)
}

fn write_ingest_sessions_human(
    out: &mut dyn Write,
    report: &AgentIngestReport,
) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.agents.sessions_header",
            &[
                ("sessions", &format_number(report.sessions.len())),
                ("tokens", &format_number(report.total_tokens)),
                ("usd", &format!("{:.4}", report.total_estimated_usd)),
                ("alerts", &format_number(report.stuck_loop_alerts.len())),
            ],
        )
    )
    .into_diagnostic()?;

    if report.sessions.is_empty() {
        writeln!(out, "{}", cli_tr("cli.agents.sessions_empty")).into_diagnostic()?;
        return Ok(());
    }

    for sess in &report.sessions {
        let repo_branch = match (&sess.repo, &sess.branch) {
            (Some(r), Some(b)) => format!("{r}@{b}"),
            (Some(r), None) => r.clone(),
            _ => "-".to_string(),
        };
        let sat_tag = match sess.context_saturation_level {
            ContextSaturationLevel::Critical => "CRIT",
            ContextSaturationLevel::Warning => "WARN",
            ContextSaturationLevel::Normal => "OK",
        };
        writeln!(
            out,
            "  {} [{}] {} | repo={} | tok={} | ${:.4} | ctx={:.0}% ({})",
            pad_display(&sess.session_id, 28),
            sess.harness_id,
            sess.status,
            repo_branch,
            format_number(sess.total_tokens),
            sess.estimated_usd,
            sess.context_saturation_pct,
            sat_tag,
        )
        .into_diagnostic()?;
    }

    if !report.repo_attribution.is_empty() {
        writeln!(out, "\n{}", cli_tr("cli.agents.sessions_repo_header")).into_diagnostic()?;
        for attr in &report.repo_attribution {
            writeln!(
                out,
                "  {}/{} — {} session(s), {} tok, ${:.4}",
                attr.repo,
                attr.branch,
                attr.session_count,
                format_number(attr.total_tokens),
                attr.estimated_usd,
            )
            .into_diagnostic()?;
        }
    }

    if !report.stuck_loop_alerts.is_empty() {
        writeln!(out, "\n{}", cli_tr("cli.agents.sessions_alerts_header")).into_diagnostic()?;
        for alert in &report.stuck_loop_alerts {
            writeln!(out, "  [LOOP] {}", alert.detail).into_diagnostic()?;
        }
    }

    Ok(())
}
