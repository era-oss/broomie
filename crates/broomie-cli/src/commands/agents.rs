use std::io::Write;
use std::sync::Arc;

use broomie_core::monitor::{
    AgentNode, AgentRole, AgentState, AgentTreeSnapshot, DuplicateMcpAlert, ReapAction, ReapReport,
};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};

use crate::cli::{AgentsArgs, AgentsSubcommand};
use crate::commands::{ConfirmPolicy, run_command};
use crate::output::{format_age_secs, format_bytes, write_json};

pub async fn run(
    args: AgentsArgs,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        AgentsSubcommand::List {
            anomalies_only,
            duplicates,
            json,
        } => run_list(anomalies_only, duplicates, json, backend, out).await,
        AgentsSubcommand::Reap {
            pid,
            dry_run,
            force,
            tree,
            allow_non_agent,
            yes,
            json,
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
    }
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
                "PID {target_pid} is not a detected coding-agent process; pass --allow-non-agent to target it anyway"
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
            ReapAction::GracefulKill { pid } => format!("Gracefully terminate PID {pid}?"),
            ReapAction::ForceTreeKill { pid } => {
                format!("Forcefully terminate PID {pid} and its descendant subtree?")
            }
            ReapAction::ReapZombieParent {
                zombie_pid,
                parent_pid,
                force_parent_kill,
            } => {
                if *force_parent_kill {
                    format!(
                        "Signal parent PID {parent_pid} (and terminate if needed) to reap zombie PID {zombie_pid}?"
                    )
                } else {
                    format!(
                        "Send SIGCHLD to parent PID {parent_pid} to reap zombie PID {zombie_pid}?"
                    )
                }
            }
            ReapAction::ReapAllOrphans { force } => {
                if *force {
                    "Forcefully terminate all orphaned coding-agent helper subtrees?".to_string()
                } else {
                    "Gracefully terminate all orphaned coding-agent helper processes?".to_string()
                }
            }
        };
        if !confirm.confirm_action(&prompt, "agents reap")? {
            return Err(miette!("agent reap aborted by user"));
        }
    }

    let events = run_command(backend, CoreCommand::ReapAgents { action, dry_run }).await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AgentsReaped(report) => Some(report),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit AgentsReaped event"))?;

    if json {
        write_json(out, &report)?;
    } else {
        write_reap_human(out, &report)?;
    }

    if !report.dry_run && !report.failed.is_empty() && report.reaped_pids.is_empty() {
        return Err(miette!(
            "agent reap failed for all {} attempted PID(s)",
            report.failed.len()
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
        .ok_or_else(|| miette!("backend did not emit AgentTick event"))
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
        AgentRole::Harness => "Harness",
        AgentRole::McpServer => "MCP Server",
        AgentRole::HeadlessBrowser => "Headless Browser",
        AgentRole::Lsp => "LSP",
        AgentRole::DevServer => "Dev Server",
        AgentRole::Helper => "Helper",
        AgentRole::AcpAdapter => "ACP Adapter",
        AgentRole::SandboxRuntime => "Sandbox Runtime",
        AgentRole::AgentDaemon => "Agent Daemon",
    }
}

fn write_duplicate_mcp_alerts(
    out: &mut dyn Write,
    alerts: &[DuplicateMcpAlert],
    prominent: bool,
) -> miette::Result<()> {
    if alerts.is_empty() {
        if prominent {
            writeln!(out, "(no duplicate MCP server storms detected)").into_diagnostic()?;
        }
        return Ok(());
    }

    writeln!(
        out,
        "== Duplicate MCP Server Storm Alerts ({}) ==",
        alerts.len()
    )
    .into_diagnostic()?;
    for alert in alerts {
        let harnesses = if alert.harnesses.is_empty() {
            "-".to_string()
        } else {
            alert.harnesses.join(", ")
        };
        writeln!(
            out,
            "  [STORM] {} ({} instances, rss={}, pids={:?}, harnesses={})",
            alert.server_signature,
            alert.pids.len(),
            format_bytes(alert.total_rss_bytes),
            alert.pids,
            harnesses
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
    writeln!(
        out,
        "Coding Agents (total: {}, active: {}, zombie: {}, orphan: {}, runaway: {}, dup_mcp_storms: {}){}",
        snapshot.total_agents,
        snapshot.active_count,
        snapshot.zombie_count,
        snapshot.orphan_count,
        snapshot.runaway_count,
        snapshot.duplicate_mcp_alerts.len(),
        if anomalies_only {
            " [anomalies only]"
        } else {
            ""
        }
    )
    .into_diagnostic()?;

    if duplicates {
        write_duplicate_mcp_alerts(out, &snapshot.duplicate_mcp_alerts, true)?;
    }

    if snapshot.roots.is_empty() {
        writeln!(out, "(no matching coding-agent processes detected)").into_diagnostic()?;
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
        (Some(branch), true) => format!(" git={branch} [worktree]"),
        (Some(branch), false) => format!(" git={branch}"),
        (None, _) => String::new(),
    };
    let ports_info = if node.listening_ports.is_empty() {
        String::new()
    } else {
        format!(" ports={:?}", node.listening_ports)
    };
    let cwd_info = node
        .cwd
        .as_ref()
        .map(|p| format!(" cwd={}", p.display()))
        .unwrap_or_default();

    writeln!(
        out,
        "{indent}{prefix}[{:?}] pid={} {} ({}, {}) cpu={:.1}% mem={} age={}{}{}{} — {}",
        node.state,
        node.pid,
        node.name,
        node.harness_id,
        format_agent_role(node.role),
        node.cpu_percent,
        format_bytes(node.memory_bytes),
        format_age_secs(node.age_secs),
        git_info,
        ports_info,
        cwd_info,
        node.reason
    )
    .into_diagnostic()?;

    for child in &node.children {
        write_agent_node(out, child, depth + 1)?;
    }
    Ok(())
}

fn write_reap_human(out: &mut dyn Write, report: &ReapReport) -> miette::Result<()> {
    writeln!(out, "Agent Reap Report (dry_run: {})", report.dry_run).into_diagnostic()?;
    writeln!(out, "Attempted PIDs:         {:?}", report.attempted_pids).into_diagnostic()?;
    writeln!(out, "Reaped PIDs:            {:?}", report.reaped_pids).into_diagnostic()?;
    writeln!(
        out,
        "Skipped Protected PIDs: {:?}",
        report.skipped_protected_pids
    )
    .into_diagnostic()?;

    if report.failed.is_empty() {
        writeln!(out, "Failures:               0").into_diagnostic()?;
    } else {
        writeln!(out, "Failures ({}):", report.failed.len()).into_diagnostic()?;
        for (pid, err) in &report.failed {
            writeln!(out, "  - pid {pid}: {err}").into_diagnostic()?;
        }
    }
    Ok(())
}
