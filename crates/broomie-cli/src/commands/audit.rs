use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::analyzer::{
    McpSecurityReport, PersistenceAuditReport, PersistenceCategory, PrivacyPermissionsReport,
    SecretFindingKind, SecretHygieneReport,
};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent, VirusTotalHashVerdict};
use miette::{IntoDiagnostic, miette};
use serde::Serialize;

use crate::cli::{AuditArgs, AuditSubcommand};
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command};
use crate::output::{CliExitError, pad_display, write_json};

#[derive(Debug, Serialize)]
struct PersistenceAuditJsonOutput<'a> {
    #[serde(flatten)]
    report: &'a PersistenceAuditReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    virustotal: Option<&'a VirusTotalHashVerdict>,
}

#[derive(Debug, Serialize)]
struct SshKeyPermissionsOutput {
    path: PathBuf,
    previous_mode: Option<u32>,
    new_mode: Option<u32>,
    dry_run: bool,
    detail: String,
}

/// Dispatches `broomie audit` subcommands (`persistence`, `secrets`, `mcp`, `permissions`).
pub async fn run_audit(
    args: AuditArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let fail_on_findings = args.fail_on_findings;
    match args.command {
        AuditSubcommand::Persistence { all, vt_lookup } => {
            run_audit_persistence(all, vt_lookup, fail_on_findings, json, backend, out).await
        }
        AuditSubcommand::Secrets {
            max_files,
            fix_ssh,
            filter,
            verify_live,
            dry_run,
            yes,
        } => {
            run_audit_secrets(
                max_files,
                fix_ssh,
                filter,
                verify_live,
                dry_run,
                yes,
                fail_on_findings,
                json,
                backend,
                confirm,
                out,
            )
            .await
        }
        AuditSubcommand::Mcp {
            probe_live,
            pin,
            project_roots,
        } => {
            run_audit_mcp(
                probe_live,
                pin,
                project_roots,
                fail_on_findings,
                json,
                backend,
                out,
            )
            .await
        }
        AuditSubcommand::Permissions => {
            run_audit_permissions(fail_on_findings, json, backend, out).await
        }
    }
}

async fn run_audit_persistence(
    all: bool,
    vt_lookup: Option<String>,
    fail_on_findings: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let verdict = if let Some(sha256) = vt_lookup {
        let vt_events = run_command(backend, CoreCommand::LookupVirusTotalHash { sha256 }).await?;
        let v = vt_events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::VirusTotalHashReady(v) => Some(v),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit VirusTotalHashReady event"))?;
        Some(v)
    } else {
        None
    };

    let events = run_command(
        backend,
        CoreCommand::AuditPersistence {
            hide_verified_os: !all,
        },
    )
    .await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::PersistenceAuditReady(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit PersistenceAuditReady event"))?;

    if json {
        write_json(
            out,
            &PersistenceAuditJsonOutput {
                report: &report,
                virustotal: verdict.as_ref(),
            },
        )?;
    } else {
        write_persistence_human(out, &report, verdict.as_ref(), all)?;
    }

    if fail_on_findings && (report.unsigned_count > 0 || report.invalid_sig_count > 0) {
        return Err(CliExitError::findings(
            "audit_persistence_findings",
            format!(
                "persistence audit detected {} unsigned and {} invalid-signature entry(ies)",
                report.unsigned_count, report.invalid_sig_count
            ),
        )
        .into());
    }
    Ok(())
}

pub(crate) fn format_persistence_category(category: PersistenceCategory) -> &'static str {
    match category {
        PersistenceCategory::LoginItem => "LoginItem",
        PersistenceCategory::LaunchAgent => "LaunchAgent",
        PersistenceCategory::LaunchDaemon => "LaunchDaemon",
        PersistenceCategory::SystemExtension => "SystemExtension",
        PersistenceCategory::BackgroundTaskBtm => "BackgroundTaskBtm",
        PersistenceCategory::WindowsRunKey => "WindowsRunKey",
        PersistenceCategory::WindowsScheduledTask => "WindowsScheduledTask",
        PersistenceCategory::WindowsService => "WindowsService",
        PersistenceCategory::WindowsShellContextMenu => "WindowsShellContextMenu",
        PersistenceCategory::SystemdUserUnit => "SystemdUserUnit",
        PersistenceCategory::SystemdSystemUnit => "SystemdSystemUnit",
        PersistenceCategory::SystemdTimer => "SystemdTimer",
        PersistenceCategory::XdgAutostart => "XdgAutostart",
        PersistenceCategory::CronJob => "CronJob",
        PersistenceCategory::AgentHook => "AgentHook",
    }
}

pub(crate) fn format_secret_finding_kind(kind: SecretFindingKind) -> &'static str {
    match kind {
        SecretFindingKind::ShellHistoryToken => "ShellHistoryToken",
        SecretFindingKind::WeakSshKeyPermissions => "WeakSshKeyPerms",
        SecretFindingKind::StaleEnvBackup => "StaleEnvBackup",
        SecretFindingKind::PlaintextCloudCredentialCache => "CloudCredCache",
        SecretFindingKind::AgentMcpPlaintextSecret => "AgentMcpSecret",
        SecretFindingKind::WeakAgentAuthPermissions => "WeakAgentAuthPerms",
        SecretFindingKind::AgentDangerousAutoApprove => "AgentAutoApprove",
        SecretFindingKind::UntrustedAgentMcpOrHook => "UntrustedAgentMcpHook",
    }
}

pub(crate) fn write_persistence_human(
    out: &mut dyn Write,
    report: &PersistenceAuditReport,
    verdict: Option<&VirusTotalHashVerdict>,
    all: bool,
) -> miette::Result<()> {
    writeln!(
        out,
        "Persistence & Signature Audit (shown: {}, total: {}, verified_os: {}, third_party: {}, unsigned: {}, invalid_sig: {}, missing_bin: {}{})",
        report.entries.len(),
        report.total_count,
        report.verified_os_count,
        report.verified_third_party_count,
        report.unsigned_count,
        report.invalid_sig_count,
        report.missing_binary_count,
        if all {
            ""
        } else {
            "; VerifiedOs hidden, pass --all to show"
        }
    )
    .into_diagnostic()?;

    if report.entries.is_empty() {
        writeln!(out, "(no persistence entries to display)").into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{:<8} {:<20} {:<18} {:<22} {:<28} RISK NOTES",
            "SCOPE", "CATEGORY", "TRUST", "NAME", "EXECUTABLE"
        )
        .into_diagnostic()?;
        for e in &report.entries {
            let exe = e
                .executable_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "-".to_string());
            let notes = if e.risk_notes.is_empty() {
                "-".to_string()
            } else {
                e.risk_notes.join("; ")
            };
            writeln!(
                out,
                "{:<8} {} {} {} {} {}",
                format!("{:?}", e.scope),
                pad_display(format_persistence_category(e.category), 20),
                pad_display(&format!("{:?}", e.trust.status), 18),
                pad_display(&e.name, 22),
                pad_display(&exe, 28),
                notes
            )
            .into_diagnostic()?;
        }
    }

    if let Some(vt) = verdict {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "== VirusTotal SHA-256 Lookup ==").into_diagnostic()?;
        writeln!(out, "  SHA-256:    {}", vt.sha256).into_diagnostic()?;
        writeln!(
            out,
            "  Verdict:    malicious={}, suspicious={}, harmless={}, undetected={}",
            vt.malicious, vt.suspicious, vt.harmless, vt.undetected
        )
        .into_diagnostic()?;
        writeln!(out, "  Detail:     {}", vt.detail).into_diagnostic()?;
        writeln!(out, "  Permalink:  {}", vt.permalink).into_diagnostic()?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_audit_secrets(
    max_files: usize,
    fix_ssh: Option<PathBuf>,
    filter: Option<String>,
    verify_live: bool,
    dry_run: bool,
    yes: bool,
    fail_on_findings: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if let Some(raw_path) = fix_ssh {
        if filter.is_some() || verify_live {
            return Err(miette!(
                "--fix-ssh cannot be combined with --max-files, --filter, or --verify-live"
            ));
        }
        let path = resolve_cwd_path(raw_path)?;
        if !dry_run && !yes {
            let prompt = format!(
                "Set permissions to 0600 on private SSH key '{}'?",
                path.display()
            );
            if !confirm.confirm_action(&prompt, "ssh key permission fix")? {
                return Err(
                    CliExitError::cancelled("ssh key permission fix aborted by user").into(),
                );
            }
        }
        let events =
            run_command(backend, CoreCommand::FixSshKeyPermissions { path, dry_run }).await?;
        let output = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::SshKeyPermissionsFixed {
                    path,
                    previous_mode,
                    new_mode,
                    dry_run,
                    detail,
                } => Some(SshKeyPermissionsOutput {
                    path,
                    previous_mode,
                    new_mode,
                    dry_run,
                    detail,
                }),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit SshKeyPermissionsFixed event"))?;

        if json {
            return write_json(out, &output);
        }
        writeln!(out, "{}", output.detail).into_diagnostic()?;
        return Ok(());
    }

    let cmd = if filter.is_some() || verify_live {
        CoreCommand::AuditSecretHygieneAdvanced {
            max_files,
            cel_filter: filter,
            verify_live,
        }
    } else {
        CoreCommand::AuditSecretHygiene { max_files }
    };
    let events = run_command(backend, cmd).await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SecretHygieneReady(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit SecretHygieneReady event"))?;

    if json {
        write_json(out, &report)?;
    } else {
        write_secret_hygiene_human(out, &report)?;
    }

    if fail_on_findings && !report.findings.is_empty() {
        return Err(CliExitError::findings(
            "audit_secret_findings",
            format!(
                "secret hygiene audit detected {} finding(s)",
                report.findings.len()
            ),
        )
        .into());
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct McpPinOutput {
    server_id: String,
    pinned: bool,
}

async fn run_audit_mcp(
    probe_live: bool,
    pin: Option<String>,
    project_roots: Vec<PathBuf>,
    fail_on_findings: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if let Some(server_id) = pin {
        let events = run_command(
            backend,
            CoreCommand::PinMcpBaseline {
                server_id,
                approve: true,
            },
        )
        .await?;
        let output = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::McpBaselineUpdated { server_id, pinned } => {
                    Some(McpPinOutput { server_id, pinned })
                }
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit McpBaselineUpdated event"))?;

        if json {
            return write_json(out, &output);
        }
        writeln!(
            out,
            "MCP baseline {}: {}",
            if output.pinned { "pinned" } else { "unpinned" },
            output.server_id
        )
        .into_diagnostic()?;
        return Ok(());
    }

    let resolved_roots = project_roots
        .into_iter()
        .map(resolve_cwd_path)
        .collect::<miette::Result<Vec<_>>>()?;

    let events = run_command(
        backend,
        CoreCommand::AuditMcpSecurity {
            probe_live_schemas: probe_live,
            project_roots: resolved_roots,
        },
    )
    .await?;

    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::McpSecurityAuditReady(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit McpSecurityAuditReady event"))?;

    if json {
        write_json(out, &report)?;
    } else {
        write_mcp_security_human(out, &report)?;
    }

    if fail_on_findings && (!report.findings.is_empty() || !report.toxic_flows.is_empty()) {
        return Err(CliExitError::findings(
            "audit_mcp_findings",
            format!(
                "MCP security audit detected {} finding(s) and {} toxic flow(s)",
                report.findings.len(),
                report.toxic_flows.len()
            ),
        )
        .into());
    }
    Ok(())
}

fn write_mcp_security_human(out: &mut dyn Write, report: &McpSecurityReport) -> miette::Result<()> {
    writeln!(
        out,
        "MCP Supply-Chain Security Audit (configs: {}, servers: {}, skill_files: {}, findings: {} [crit={}, high={}, med={}, low={}], toxic_flows: {})",
        report.discovered_configs.len(),
        report.servers.len(),
        report.scanned_skill_files,
        report.findings.len(),
        report.critical_count,
        report.high_count,
        report.medium_count,
        report.low_count,
        report.toxic_flows.len()
    )
    .into_diagnostic()?;

    if !report.servers.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "== Discovered MCP Servers ({}) ==",
            report.servers.len()
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "  {:<24} {:<10} {:<12} {:<12} {:>5}  ENTRYPOINT",
            "SERVER_ID", "HARNESS", "TRANSPORT", "BASELINE", "TOOLS"
        )
        .into_diagnostic()?;
        for s in &report.servers {
            writeln!(
                out,
                "  {} {} {} {} {:>5}  {}",
                pad_display(&s.server_id, 24),
                pad_display(&s.harness_source, 10),
                pad_display(&s.transport, 12),
                pad_display(&format!("{:?}", s.baseline_status), 12),
                s.tools_count,
                s.entrypoint_cmd
            )
            .into_diagnostic()?;
        }
    }

    if !report.findings.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "== Security Findings ({}) ==", report.findings.len()).into_diagnostic()?;
        for f in &report.findings {
            writeln!(
                out,
                "  [{:?}] {:?} ({}) {} — {} (fix: {})",
                f.severity,
                f.category,
                f.rule_id,
                f.path.display(),
                f.detail,
                f.remediation
            )
            .into_diagnostic()?;
        }
    } else {
        writeln!(out, "(no MCP supply-chain security findings detected)").into_diagnostic()?;
    }

    if !report.toxic_flows.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "== Toxic Data-Flow Alerts ({}) ==",
            report.toxic_flows.len()
        )
        .into_diagnostic()?;
        for flow in &report.toxic_flows {
            writeln!(
                out,
                "  [{:?}] scope={} — {} (fix: {})",
                flow.severity, flow.profile_scope, flow.attack_chain_summary, flow.remediation
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}

pub(crate) fn write_secret_hygiene_human(
    out: &mut dyn Write,
    report: &SecretHygieneReport,
) -> miette::Result<()> {
    writeln!(
        out,
        "Secret & Credential Hygiene Audit (scanned_files: {}, findings: {}, high: {}, medium: {}, low: {})",
        report.scanned_files,
        report.findings.len(),
        report.high_count,
        report.medium_count,
        report.low_count
    )
    .into_diagnostic()?;

    if report.findings.is_empty() {
        writeln!(out, "(no secret hygiene issues detected)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<8} {:<22} {:<24} {:<16} {:<30} REMEDIATION",
        "SEVERITY", "KIND", "RULE", "PREVIEW", "LOCATION"
    )
    .into_diagnostic()?;
    for f in &report.findings {
        let loc = match f.line_number {
            Some(line) => format!("{}:{line}", f.path.display()),
            None => f.path.display().to_string(),
        };
        writeln!(
            out,
            "{:<8} {} {} {} {} {}",
            format!("{:?}", f.severity),
            pad_display(format_secret_finding_kind(f.kind), 22),
            pad_display(&f.rule_id, 24),
            pad_display(&f.redacted_preview, 16),
            pad_display(&loc, 30),
            f.remediation
        )
        .into_diagnostic()?;
    }

    Ok(())
}

async fn run_audit_permissions(
    fail_on_findings: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::AuditPrivacyPermissions).await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::PrivacyPermissionsReady(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit PrivacyPermissionsReady event"))?;

    if json {
        write_json(out, &report)?;
    } else {
        write_privacy_permissions_human(out, &report)?;
    }

    let granted_count = report.entries.iter().filter(|e| e.granted).count();
    if fail_on_findings && granted_count > 0 {
        return Err(CliExitError::findings(
            "audit_permissions_findings",
            format!("privacy permissions audit found {granted_count} granted permission(s)"),
        )
        .into());
    }
    Ok(())
}

fn write_privacy_permissions_human(
    out: &mut dyn Write,
    report: &PrivacyPermissionsReport,
) -> miette::Result<()> {
    writeln!(
        out,
        "Application Privacy Permissions ({} entry/entries)",
        report.entries.len()
    )
    .into_diagnostic()?;

    if report.entries.is_empty() {
        writeln!(out, "(no application privacy permissions detected)").into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{:<22} {:<18} {:<8} {:<22} DETAIL",
            "APP", "CATEGORY", "GRANTED", "SOURCE"
        )
        .into_diagnostic()?;
        for e in &report.entries {
            writeln!(
                out,
                "{} {} {:<8} {} {}",
                pad_display(&e.app_name, 22),
                pad_display(&format!("{:?}", e.category), 18),
                if e.granted { "yes" } else { "no" },
                pad_display(&e.source, 22),
                e.detail
            )
            .into_diagnostic()?;
        }
    }

    if !report.source_notes.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "== Source Notes ==").into_diagnostic()?;
        for note in &report.source_notes {
            writeln!(out, "  - {note}").into_diagnostic()?;
        }
    }

    Ok(())
}
