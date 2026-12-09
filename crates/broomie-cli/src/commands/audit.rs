use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::analyzer::{
    McpBaselineStatus, McpFindingCategory, McpSecurityReport, McpSecuritySeverity,
    PermissionCategory, PersistenceAuditReport, PersistenceCategory, PersistenceScope,
    PrivacyPermissionsReport, SecretFindingKind, SecretHygieneReport, SecretSeverity,
};
use broomie_core::platform::TrustStatus;
use broomie_core::{CoreBackend, CoreCommand, CoreEvent, VirusTotalHashVerdict};
use miette::{IntoDiagnostic, miette};
use serde::Serialize;

use crate::cli::{AuditArgs, AuditSubcommand};
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command};
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, cli_tr_plural_fmt, format_number, pad_display, write_json,
};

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
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "VirusTotalHashReady")],
                    )
                )
            })?;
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "PersistenceAuditReady")],
                )
            )
        })?;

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
        let invalid_str = cli_tr_plural_fmt(
            "cli.audit.invalid_sig_entries",
            report.invalid_sig_count,
            &[],
        );
        return Err(CliExitError::findings(
            "audit_persistence_findings",
            cli_tr_fmt(
                "cli.audit.persistence_findings",
                &[
                    ("unsigned", &format_number(report.unsigned_count)),
                    ("invalid", &invalid_str),
                ],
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

fn persistence_scope_label(scope: PersistenceScope) -> &'static str {
    match scope {
        PersistenceScope::User => cli_tr("cli.audit.scope_user"),
        PersistenceScope::System => cli_tr("cli.audit.scope_system"),
    }
}

fn trust_status_label(status: TrustStatus) -> &'static str {
    match status {
        TrustStatus::VerifiedOs => cli_tr("cli.audit.trust_verified_os"),
        TrustStatus::VerifiedThirdParty => cli_tr("cli.audit.trust_verified_3p"),
        TrustStatus::Unsigned => cli_tr("cli.audit.trust_unsigned"),
        TrustStatus::InvalidSignature => cli_tr("cli.audit.trust_invalid"),
        TrustStatus::MissingBinary => cli_tr("cli.audit.trust_missing"),
        TrustStatus::Unknown => cli_tr("monitor.smart_unknown"),
    }
}

fn mcp_baseline_label(status: McpBaselineStatus) -> &'static str {
    match status {
        McpBaselineStatus::Unpinned => cli_tr("cli.audit.baseline_unpinned"),
        McpBaselineStatus::PinnedMatch => cli_tr("cli.audit.baseline_pinned"),
        McpBaselineStatus::Drifted => cli_tr("cli.audit.baseline_drifted"),
    }
}

fn mcp_severity_label(sev: McpSecuritySeverity) -> &'static str {
    match sev {
        McpSecuritySeverity::Low => cli_tr("cli.common.sev_low"),
        McpSecuritySeverity::Medium => cli_tr("cli.common.sev_medium"),
        McpSecuritySeverity::High => cli_tr("cli.common.sev_high"),
        McpSecuritySeverity::Critical => cli_tr("cli.common.sev_critical"),
    }
}

fn mcp_category_label(cat: McpFindingCategory) -> &'static str {
    match cat {
        McpFindingCategory::RugPullDrift => cli_tr("cli.audit.mcp_cat_rug_pull"),
        McpFindingCategory::UnpinnedDynamicLauncher => cli_tr("cli.audit.mcp_cat_unpinned"),
        McpFindingCategory::ToolPoisoning => cli_tr("cli.audit.mcp_cat_tool_poison"),
        McpFindingCategory::UnicodeSteganography => cli_tr("cli.audit.mcp_cat_unicode_steg"),
        McpFindingCategory::SkillPoisoning => cli_tr("cli.audit.mcp_cat_skill_poison"),
        McpFindingCategory::ToxicDataFlowAlert => cli_tr("cli.audit.mcp_cat_toxic_flow"),
        McpFindingCategory::PlaintextSecretInConfig => cli_tr("cli.audit.mcp_cat_plaintext"),
    }
}

fn secret_severity_label(sev: SecretSeverity) -> &'static str {
    match sev {
        SecretSeverity::High => cli_tr("cli.common.sev_high"),
        SecretSeverity::Medium => cli_tr("cli.common.sev_medium"),
        SecretSeverity::Low => cli_tr("cli.common.sev_low"),
    }
}

fn permission_category_label(cat: PermissionCategory) -> &'static str {
    match cat {
        PermissionCategory::FullDiskAccess => cli_tr("cli.audit.perm_fda"),
        PermissionCategory::Camera => cli_tr("cli.audit.perm_camera"),
        PermissionCategory::Microphone => cli_tr("cli.audit.perm_mic"),
        PermissionCategory::ScreenRecording => cli_tr("cli.audit.perm_screen"),
        PermissionCategory::Accessibility => cli_tr("cli.audit.perm_access"),
        PermissionCategory::Location => cli_tr("cli.audit.perm_location"),
        PermissionCategory::FilesAndFolders => cli_tr("cli.audit.perm_files"),
        PermissionCategory::Network => cli_tr("cli.audit.perm_network"),
        PermissionCategory::Background => cli_tr("cli.audit.perm_bg"),
    }
}

pub(crate) fn write_persistence_human(
    out: &mut dyn Write,
    report: &PersistenceAuditReport,
    verdict: Option<&VirusTotalHashVerdict>,
    all: bool,
) -> miette::Result<()> {
    let hidden = if all {
        ""
    } else {
        cli_tr("cli.audit.pers_all_hidden")
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.audit.pers_header",
            &[
                ("shown", &format_number(report.entries.len())),
                ("total", &format_number(report.total_count)),
                ("vos", &format_number(report.verified_os_count)),
                ("tp", &format_number(report.verified_third_party_count)),
                ("unsigned", &format_number(report.unsigned_count)),
                ("invalid", &format_number(report.invalid_sig_count)),
                ("missing", &format_number(report.missing_binary_count)),
                ("hidden", hidden),
            ],
        )
    )
    .into_diagnostic()?;

    if report.entries.is_empty() {
        writeln!(out, "{}", cli_tr("cli.audit.pers_empty")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{} {} {} {} {} {}",
            pad_display(cli_tr("cli.audit.col_scope"), 10),
            pad_display(cli_tr("cli.audit.col_category"), 20),
            pad_display(cli_tr("cli.audit.col_trust"), 18),
            pad_display(cli_tr("cli.audit.col_name"), 22),
            pad_display(cli_tr("cli.audit.col_executable"), 28),
            cli_tr("cli.audit.col_risk_notes"),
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
                "{} {} {} {} {} {}",
                pad_display(persistence_scope_label(e.scope), 10),
                pad_display(format_persistence_category(e.category), 20),
                pad_display(trust_status_label(e.trust.status), 18),
                pad_display(&e.name, 22),
                pad_display(&exe, 28),
                notes
            )
            .into_diagnostic()?;
        }
    }

    if let Some(vt) = verdict {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "{}", cli_tr("cli.audit.vt_heading")).into_diagnostic()?;
        writeln!(out, "  SHA-256:    {}", vt.sha256).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.audit.vt_verdict",
                &[
                    ("mal", &vt.malicious.to_string()),
                    ("susp", &vt.suspicious.to_string()),
                    ("harm", &vt.harmless.to_string()),
                    ("undetected", &vt.undetected.to_string()),
                ],
            )
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.audit.vt_detail", &[("value", &vt.detail)])
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.audit.vt_permalink", &[("value", &vt.permalink)])
        )
        .into_diagnostic()?;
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
            return Err(miette!("{}", cli_tr("cli.audit.fix_ssh_conflict")));
        }
        let path = resolve_cwd_path(raw_path)?;
        if !dry_run && !yes {
            let prompt = cli_tr_fmt(
                "cli.audit.fix_ssh_prompt",
                &[("path", &path.display().to_string())],
            );
            if !confirm.confirm_action(&prompt, cli_tr("cli.audit.fix_ssh_action"))? {
                return Err(CliExitError::cancelled(cli_tr("cli.audit.fix_ssh_aborted")).into());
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
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "SshKeyPermissionsFixed")],
                    )
                )
            })?;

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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "SecretHygieneReady")],
                )
            )
        })?;

    if json {
        write_json(out, &report)?;
    } else {
        write_secret_hygiene_human(out, &report)?;
    }

    if fail_on_findings && !report.findings.is_empty() {
        let findings_str = cli_tr_plural_fmt("cli.unit.findings", report.findings.len(), &[]);
        return Err(CliExitError::findings(
            "audit_secret_findings",
            cli_tr_fmt(
                "cli.audit.secrets_findings_err",
                &[("findings", &findings_str)],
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
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "McpBaselineUpdated")],
                    )
                )
            })?;

        if json {
            return write_json(out, &output);
        }
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.audit.mcp_baseline_line",
                &[
                    (
                        "state",
                        if output.pinned {
                            cli_tr("cli.audit.mcp_pinned")
                        } else {
                            cli_tr("cli.audit.mcp_unpinned")
                        },
                    ),
                    ("id", &output.server_id),
                ],
            )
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "McpSecurityAuditReady")],
                )
            )
        })?;

    if json {
        write_json(out, &report)?;
    } else {
        write_mcp_security_human(out, &report)?;
    }

    if fail_on_findings && (!report.findings.is_empty() || !report.toxic_flows.is_empty()) {
        let findings_str = cli_tr_plural_fmt("cli.unit.findings", report.findings.len(), &[]);
        let flows_str = cli_tr_plural_fmt("cli.unit.toxic_flows", report.toxic_flows.len(), &[]);
        return Err(CliExitError::findings(
            "audit_mcp_findings",
            cli_tr_fmt(
                "cli.audit.mcp_findings_err",
                &[("findings", &findings_str), ("flows", &flows_str)],
            ),
        )
        .into());
    }
    Ok(())
}

fn write_mcp_security_human(out: &mut dyn Write, report: &McpSecurityReport) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.audit.mcp_header",
            &[
                ("configs", &format_number(report.discovered_configs.len())),
                ("servers", &format_number(report.servers.len())),
                ("skills", &format_number(report.scanned_skill_files)),
                ("findings", &format_number(report.findings.len())),
                ("crit", &format_number(report.critical_count)),
                ("high", &format_number(report.high_count)),
                ("med", &format_number(report.medium_count)),
                ("low", &format_number(report.low_count)),
                ("flows", &format_number(report.toxic_flows.len())),
            ],
        )
    )
    .into_diagnostic()?;

    if !report.servers.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.audit.mcp_servers_heading",
                &[("count", &format_number(report.servers.len()))],
            )
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "  {} {} {} {} {:>5}  {}",
            pad_display(cli_tr("cli.audit.col_server_id"), 24),
            pad_display(cli_tr("cli.audit.col_harness"), 10),
            pad_display(cli_tr("cli.audit.col_transport"), 12),
            pad_display(cli_tr("cli.audit.col_baseline"), 12),
            cli_tr("cli.audit.col_tools"),
            cli_tr("cli.audit.col_entrypoint"),
        )
        .into_diagnostic()?;
        for s in &report.servers {
            writeln!(
                out,
                "  {} {} {} {} {:>5}  {}",
                pad_display(&s.server_id, 24),
                pad_display(&s.harness_source, 10),
                pad_display(&s.transport, 12),
                pad_display(mcp_baseline_label(s.baseline_status), 12),
                format_number(s.tools_count),
                s.entrypoint_cmd
            )
            .into_diagnostic()?;
        }
    }

    if !report.findings.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.audit.mcp_findings_heading",
                &[("count", &format_number(report.findings.len()))],
            )
        )
        .into_diagnostic()?;
        for f in &report.findings {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.audit.mcp_finding_line",
                    &[
                        ("sev", mcp_severity_label(f.severity)),
                        ("cat", mcp_category_label(f.category)),
                        ("rule", &f.rule_id),
                        ("path", &f.path.display().to_string()),
                        ("detail", &f.detail),
                        ("fix", &f.remediation),
                    ],
                )
            )
            .into_diagnostic()?;
        }
    } else {
        writeln!(out, "{}", cli_tr("cli.audit.mcp_findings_empty")).into_diagnostic()?;
    }

    if !report.toxic_flows.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.audit.toxic_flows_heading",
                &[("count", &format_number(report.toxic_flows.len()))],
            )
        )
        .into_diagnostic()?;
        for flow in &report.toxic_flows {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.audit.toxic_flow_line",
                    &[
                        ("sev", mcp_severity_label(flow.severity)),
                        ("scope", &flow.profile_scope),
                        ("summary", &flow.attack_chain_summary),
                        ("fix", &flow.remediation),
                    ],
                )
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
        "{}",
        cli_tr_fmt(
            "cli.audit.secrets_header",
            &[
                ("scanned", &format_number(report.scanned_files)),
                ("findings", &format_number(report.findings.len())),
                ("high", &format_number(report.high_count)),
                ("med", &format_number(report.medium_count)),
                ("low", &format_number(report.low_count)),
            ],
        )
    )
    .into_diagnostic()?;

    if report.findings.is_empty() {
        writeln!(out, "{}", cli_tr("cli.audit.secrets_empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {} {} {} {} {}",
        pad_display(cli_tr("cli.audit.col_sev"), 10),
        pad_display(cli_tr("cli.audit.col_kind"), 22),
        pad_display(cli_tr("cli.audit.col_rule"), 24),
        pad_display(cli_tr("cli.audit.col_preview"), 16),
        pad_display(cli_tr("cli.audit.col_location"), 30),
        cli_tr("cli.audit.col_remediation"),
    )
    .into_diagnostic()?;
    for f in &report.findings {
        let loc = match f.line_number {
            Some(line) => format!("{}:{line}", f.path.display()),
            None => f.path.display().to_string(),
        };
        writeln!(
            out,
            "{} {} {} {} {} {}",
            pad_display(secret_severity_label(f.severity), 10),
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "PrivacyPermissionsReady")],
                )
            )
        })?;

    if json {
        write_json(out, &report)?;
    } else {
        write_privacy_permissions_human(out, &report)?;
    }

    let granted_count = report.entries.iter().filter(|e| e.granted).count();
    if fail_on_findings && granted_count > 0 {
        let granted_str = cli_tr_plural_fmt("cli.unit.granted_perms", granted_count, &[]);
        return Err(CliExitError::findings(
            "audit_permissions_findings",
            cli_tr_fmt("cli.audit.perm_findings_err", &[("granted", &granted_str)]),
        )
        .into());
    }
    Ok(())
}

fn write_privacy_permissions_human(
    out: &mut dyn Write,
    report: &PrivacyPermissionsReport,
) -> miette::Result<()> {
    let entries_str = cli_tr_plural_fmt("cli.unit.entries", report.entries.len(), &[]);
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.audit.perm_header", &[("entries", &entries_str)])
    )
    .into_diagnostic()?;

    if report.entries.is_empty() {
        writeln!(out, "{}", cli_tr("cli.audit.perm_empty")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{} {} {} {} {}",
            pad_display(cli_tr("cli.audit.col_app"), 22),
            pad_display(cli_tr("cli.audit.col_category"), 18),
            pad_display(cli_tr("cli.audit.col_granted"), 8),
            pad_display(cli_tr("cli.audit.col_source"), 22),
            cli_tr("cli.audit.col_detail"),
        )
        .into_diagnostic()?;
        for e in &report.entries {
            writeln!(
                out,
                "{} {} {} {} {}",
                pad_display(&e.app_name, 22),
                pad_display(permission_category_label(e.category), 18),
                pad_display(
                    if e.granted {
                        cli_tr("cli.common.yes")
                    } else {
                        cli_tr("cli.common.no")
                    },
                    8,
                ),
                pad_display(&e.source, 22),
                e.detail
            )
            .into_diagnostic()?;
        }
    }

    if !report.source_notes.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "{}", cli_tr("cli.audit.source_notes_heading")).into_diagnostic()?;
        for note in &report.source_notes {
            writeln!(out, "  - {note}").into_diagnostic()?;
        }
    }

    Ok(())
}
