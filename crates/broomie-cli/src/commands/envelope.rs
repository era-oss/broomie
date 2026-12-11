use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::{
    CoreBackend, CoreCommand, CoreEvent, PolicyEnvelopeDraft, PolicyEnvelopeEvalReport,
    PolicyEnvelopeListReport, PolicyEnvelopeStatus, PolicyEnvelopeSummary, SignedPolicyEnvelope,
    verify_policy_envelope_file,
};
use miette::{IntoDiagnostic, miette};
use serde_json::json;

use crate::cli::{EnvelopeArgs, EnvelopeSubcommand};
use crate::commands::{resolve_cwd_path, risk_level_label, run_command};
use crate::output::{CliExitError, cli_tr, cli_tr_fmt, format_bytes, pad_display, write_json};

fn envelope_status_label(status: PolicyEnvelopeStatus) -> &'static str {
    match status {
        PolicyEnvelopeStatus::Active => cli_tr("cli.envelope.status_active"),
        PolicyEnvelopeStatus::Disabled => cli_tr("cli.envelope.status_disabled"),
        PolicyEnvelopeStatus::Expired => cli_tr("cli.envelope.status_expired"),
        PolicyEnvelopeStatus::Revoked => cli_tr("cli.envelope.status_revoked"),
        PolicyEnvelopeStatus::SignatureInvalid => cli_tr("cli.envelope.status_sig_invalid"),
        PolicyEnvelopeStatus::PolicyViolation => cli_tr("cli.envelope.status_policy_violation"),
    }
}

/// Dispatches `broomie envelope <list|sign|verify|dry-run|revoke>`.
pub async fn run_envelope(
    args: EnvelopeArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        EnvelopeSubcommand::List => run_envelope_list(json, backend, out).await,
        EnvelopeSubcommand::Sign {
            id,
            categories,
            max_gb_per_day,
            expires_days,
            require_snapshot,
            description,
        } => {
            run_envelope_sign(
                id,
                categories,
                max_gb_per_day,
                expires_days,
                require_snapshot,
                description,
                json,
                backend,
                out,
            )
            .await
        }
        EnvelopeSubcommand::Verify { path } => run_envelope_verify(path, json, backend, out),
        EnvelopeSubcommand::DryRun { id } => run_envelope_dry_run(id, json, backend, out).await,
        EnvelopeSubcommand::Revoke { id } => run_envelope_revoke(id, json, backend, out).await,
    }
}

async fn run_envelope_list(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::InspectPolicyEnvelopes).await?;
    let report: PolicyEnvelopeListReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::PolicyEnvelopesListed(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "PolicyEnvelopesListed")],
                )
            )
        })?;

    if json {
        write_json(out, &report)?;
    } else {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.envelope.list_header",
                &[
                    ("mode", &report.default_mode),
                    ("active", &report.active_autonomous_enabled.to_string()),
                    ("reclaimed", &format_bytes(report.reclaimed_today_bytes)),
                ],
            )
        )
        .into_diagnostic()?;

        if report.envelopes.is_empty() {
            writeln!(out, "{}", cli_tr("cli.envelope.list_empty")).into_diagnostic()?;
        } else {
            writeln!(
                out,
                "{} {} {} {} {} {}",
                pad_display(cli_tr("cli.envelope.col_id"), 20),
                pad_display(cli_tr("cli.envelope.col_status"), 14),
                pad_display(cli_tr("cli.envelope.col_risk"), 8),
                pad_display(cli_tr("cli.envelope.col_budget"), 14),
                pad_display(cli_tr("cli.envelope.col_expires"), 22),
                cli_tr("cli.envelope.col_categories"),
            )
            .into_diagnostic()?;
            for env in &report.envelopes {
                writeln!(
                    out,
                    "{} {} {} {} {} {}",
                    pad_display(&env.envelope_id, 20),
                    pad_display(envelope_status_label(env.status), 14),
                    pad_display(risk_level_label(env.risk_ceiling), 8),
                    pad_display(&format_bytes(env.max_bytes_per_day), 14),
                    pad_display(&env.expires_at_utc.to_rfc3339(), 22),
                    env.allowed_categories.join(", "),
                )
                .into_diagnostic()?;
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_envelope_sign(
    id: String,
    categories: Vec<String>,
    max_gb_per_day: f64,
    expires_days: Option<u32>,
    require_snapshot: bool,
    description: Option<String>,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if !max_gb_per_day.is_finite() || max_gb_per_day <= 0.0 || max_gb_per_day > 1_048_576.0 {
        return Err(CliExitError::usage(
            "invalid_max_gb_per_day",
            cli_tr_fmt(
                "cli.envelope.invalid_max_gb",
                &[("val", &max_gb_per_day.to_string())],
            ),
        )
        .into());
    }
    let bytes_f64 = (max_gb_per_day * 1024.0 * 1024.0 * 1024.0).round();
    let max_bytes_per_day = if bytes_f64 >= 1.0 && bytes_f64 <= (u64::MAX as f64) {
        bytes_f64 as u64
    } else {
        u64::MAX
    };

    let draft = PolicyEnvelopeDraft {
        envelope_id: id,
        enabled: true,
        allowed_categories: categories,
        max_bytes_per_day,
        expires_at_utc: None,
        expires_days,
        require_snapshot,
        description,
    };

    let events = run_command(backend, CoreCommand::SignPolicyEnvelope(draft)).await?;
    let signed: SignedPolicyEnvelope = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::PolicyEnvelopeSigned(env) => Some(*env),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "PolicyEnvelopeSigned")],
                )
            )
        })?;

    if json {
        write_json(out, &signed)?;
    } else {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.envelope.signed",
                &[
                    ("id", &signed.payload.envelope_id),
                    ("budget", &format_bytes(signed.payload.max_bytes_per_day)),
                    ("snapshot", &signed.payload.require_snapshot.to_string()),
                    ("expires", &signed.payload.expires_at_utc.to_rfc3339()),
                    ("pubkey", &signed.signer_public_key_hex),
                ],
            )
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn run_envelope_verify(
    path: PathBuf,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let resolved = resolve_cwd_path(path)?;
    let summary: PolicyEnvelopeSummary =
        verify_policy_envelope_file(&backend.paths(), &resolved).map_err(|e| miette!("{e}"))?;

    if json {
        write_json(out, &summary)?;
    } else {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.envelope.verify_header",
                &[
                    ("id", &summary.envelope_id),
                    ("status", envelope_status_label(summary.status)),
                    ("sig", &summary.signature_valid.to_string()),
                    ("expired", &summary.expired.to_string()),
                    ("revoked", &summary.revoked.to_string()),
                ],
            )
        )
        .into_diagnostic()?;
        for err in &summary.validation_errors {
            writeln!(out, "  x {err}").into_diagnostic()?;
        }
    }

    if summary.status != PolicyEnvelopeStatus::Active {
        return Err(CliExitError::findings(
            "envelope_invalid",
            cli_tr_fmt(
                "cli.envelope.verify_failed",
                &[
                    ("id", &summary.envelope_id),
                    ("status", envelope_status_label(summary.status)),
                ],
            ),
        )
        .into());
    }
    Ok(())
}

async fn run_envelope_dry_run(
    id: String,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(
        backend,
        CoreCommand::EvaluatePolicyEnvelopeDryRun { envelope_id: id },
    )
    .await?;
    let report: PolicyEnvelopeEvalReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::PolicyEnvelopeDryRunReady(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "PolicyEnvelopeDryRunReady")],
                )
            )
        })?;

    if json {
        write_json(out, &report)?;
    } else {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.envelope.dry_run_header",
                &[
                    ("id", &report.envelope_id),
                    ("status", envelope_status_label(report.envelope_status)),
                    ("candidates", &report.candidate_count.to_string()),
                    ("eligible", &report.eligible_count.to_string()),
                    ("rejected", &report.rejected_count.to_string()),
                    ("budget", &format_bytes(report.remaining_budget_bytes)),
                ],
            )
        )
        .into_diagnostic()?;
        for fail in &report.invariant_failures {
            writeln!(out, "  x {fail}").into_diagnostic()?;
        }
        if report.items.is_empty() {
            writeln!(out, "{}", cli_tr("cli.envelope.dry_run_empty")).into_diagnostic()?;
        } else {
            for item in &report.items {
                if item.eligible {
                    writeln!(
                        out,
                        "{}",
                        cli_tr_fmt(
                            "cli.envelope.item_eligible",
                            &[
                                ("id", &item.item_id),
                                ("cat", &item.category),
                                ("size", &format_bytes(item.size_bytes)),
                                ("path", &item.path.display().to_string()),
                            ],
                        )
                    )
                    .into_diagnostic()?;
                } else {
                    let reason = item.rejection_reason.as_deref().unwrap_or("rejected");
                    writeln!(
                        out,
                        "{}",
                        cli_tr_fmt(
                            "cli.envelope.item_rejected",
                            &[
                                ("id", &item.item_id),
                                ("cat", &item.category),
                                ("size", &format_bytes(item.size_bytes)),
                                ("path", &item.path.display().to_string()),
                                ("reason", reason),
                            ],
                        )
                    )
                    .into_diagnostic()?;
                }
            }
        }
    }
    Ok(())
}

async fn run_envelope_revoke(
    id: String,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(
        backend,
        CoreCommand::RevokePolicyEnvelope { envelope_id: id },
    )
    .await?;
    let revoked_id: String = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::PolicyEnvelopeRevoked { envelope_id } => Some(envelope_id),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "PolicyEnvelopeRevoked")],
                )
            )
        })?;

    if json {
        write_json(
            out,
            &json!({
                "revoked": true,
                "envelope_id": revoked_id,
            }),
        )?;
    } else {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.envelope.revoked", &[("id", &revoked_id)])
        )
        .into_diagnostic()?;
    }
    Ok(())
}
