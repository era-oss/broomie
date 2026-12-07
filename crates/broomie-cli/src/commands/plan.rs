use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::{
    BroomieError, CleanSummary, CoreBackend, CoreCommand, CoreEvent, ProposalVerifyStatus,
    VerifiedProposalInspection,
};
use miette::{IntoDiagnostic, miette};

use crate::cli::PlanSubcommand;
use crate::commands::scan_clean::{
    ensure_clean_did_not_fail_all, evaluate_dry_run_with_safety, extract_clean_summary,
    write_clean_human,
};
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command, run_command_core};
use crate::output::{format_bytes, write_json};

/// Dispatches `broomie plan {verify, apply}`.
pub async fn run_plan_subcommand(
    sub: PlanSubcommand,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match sub {
        PlanSubcommand::Verify { target, file, json } => {
            run_plan_verify(target, file, json, backend, out).await
        }
        PlanSubcommand::Apply {
            target,
            dry_run,
            yes,
            json,
        } => run_plan_apply(target, dry_run, yes, json, backend, confirm, out).await,
    }
}

struct ResolvedProposalInput {
    uri_or_hash: String,
    raw_json: Option<String>,
    from_file: bool,
}

fn resolve_proposal_input(
    target: &str,
    explicit_file: Option<PathBuf>,
) -> miette::Result<ResolvedProposalInput> {
    if let Some(file_path) = explicit_file {
        let resolved = resolve_cwd_path(file_path)?;
        let raw = std::fs::read_to_string(&resolved).map_err(|e| {
            miette!(
                "failed to read proposal JSON file '{}': {e}",
                resolved.display()
            )
        })?;
        return Ok(ResolvedProposalInput {
            uri_or_hash: target.to_string(),
            raw_json: Some(raw),
            from_file: true,
        });
    }

    let trimmed = target.trim();
    if trimmed.starts_with('{') {
        return Ok(ResolvedProposalInput {
            uri_or_hash: String::new(),
            raw_json: Some(trimmed.to_string()),
            from_file: true,
        });
    }

    if !trimmed.starts_with("broomie://") {
        let candidate = resolve_cwd_path(PathBuf::from(trimmed))?;
        if candidate.is_file() {
            let raw = std::fs::read_to_string(&candidate).map_err(|e| {
                miette!(
                    "failed to read proposal JSON file '{}': {e}",
                    candidate.display()
                )
            })?;
            return Ok(ResolvedProposalInput {
                uri_or_hash: String::new(),
                raw_json: Some(raw),
                from_file: true,
            });
        }
        if trimmed.ends_with(".json") {
            return Err(miette!(
                "proposal JSON file '{}' does not exist",
                candidate.display()
            ));
        }
    }

    Ok(ResolvedProposalInput {
        uri_or_hash: trimmed.to_string(),
        raw_json: None,
        from_file: false,
    })
}

async fn run_plan_verify(
    target: String,
    file: Option<PathBuf>,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let resolved = resolve_proposal_input(&target, file)?;
    let events = run_command(
        backend,
        CoreCommand::VerifySignedCleanupProposal {
            uri_or_hash: resolved.uri_or_hash,
            raw_json: resolved.raw_json,
        },
    )
    .await?;

    let inspection = extract_verified_proposal(events)?;
    if json {
        return write_json(out, &inspection);
    }
    write_verified_proposal_human(out, &inspection)
}

async fn run_plan_apply(
    target: String,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let resolved = resolve_proposal_input(&target, None)?;
    let verify_events = run_command(
        backend,
        CoreCommand::VerifySignedCleanupProposal {
            uri_or_hash: resolved.uri_or_hash,
            raw_json: resolved.raw_json,
        },
    )
    .await?;
    let inspection = extract_verified_proposal(verify_events)?;

    if matches!(
        inspection.status,
        ProposalVerifyStatus::HashMismatch
            | ProposalVerifyStatus::SignatureMismatch
            | ProposalVerifyStatus::Expired
    ) {
        return Err(miette!(
            "refusing to apply cleanup proposal '{}': status={:?} ({})",
            inspection.proposal.proposal_hash,
            inspection.status,
            inspection.warnings.join("; ")
        ));
    }

    if !dry_run && (!inspection.can_apply || inspection.status != ProposalVerifyStatus::Verified) {
        return Err(miette!(
            "refusing to apply cleanup proposal '{}': status={:?}, hard_blocked={}, warnings=[{}]",
            inspection.proposal.proposal_hash,
            inspection.status,
            inspection.hard_blocked_count,
            inspection.warnings.join("; ")
        ));
    }

    if !dry_run && !yes {
        let prompt = format!(
            "Apply signed cleanup proposal {} ({} item(s), {}, mode={:?})?",
            inspection.proposal.uri,
            inspection.proposal.plan.items.len(),
            format_bytes(inspection.proposal.plan.selected_bytes),
            inspection.proposal.deletion_mode
        );
        if !confirm.confirm_destructive(&prompt, inspection.proposal.deletion_mode)? {
            return Err(miette!("proposal apply aborted by user"));
        }
    }

    let summary = match run_command_core(
        backend,
        CoreCommand::ApplySignedCleanupProposal {
            proposal_hash: inspection.proposal.proposal_hash.clone(),
            dry_run,
        },
    )
    .await
    {
        Ok(events) => extract_applied_summary(events)?,
        Err(BroomieError::NotFound(_)) if resolved.from_file => {
            if dry_run {
                evaluate_dry_run_with_safety(backend, inspection.proposal.plan.items, false)?
                    .summary
            } else {
                let clean_events = run_command(
                    backend,
                    CoreCommand::CleanItems {
                        items: inspection.proposal.plan.items,
                        mode: inspection.proposal.deletion_mode,
                        allow_active: false,
                    },
                )
                .await?;
                extract_clean_summary(clean_events)?
            }
        }
        Err(err) => return Err(miette::Report::new(err)),
    };

    if json {
        write_json(out, &summary)?;
    } else {
        write_clean_human(out, &summary)?;
    }
    ensure_clean_did_not_fail_all(&summary)
}

fn extract_verified_proposal(events: Vec<CoreEvent>) -> miette::Result<VerifiedProposalInspection> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SignedCleanupProposalVerified(insp) => Some(*insp),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit SignedCleanupProposalVerified event"))
}

fn extract_applied_summary(events: Vec<CoreEvent>) -> miette::Result<CleanSummary> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SignedCleanupProposalApplied(summary) => Some(*summary),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit SignedCleanupProposalApplied event"))
}

fn write_verified_proposal_human(
    out: &mut dyn Write,
    insp: &VerifiedProposalInspection,
) -> miette::Result<()> {
    writeln!(
        out,
        "Signed Cleanup Proposal Inspection (status: {:?}, mac_verified: {}, expired: {}, can_apply: {})",
        insp.status, insp.mac_verified, insp.expired, insp.can_apply
    )
    .into_diagnostic()?;
    writeln!(out, "  URI:           {}", insp.proposal.uri).into_diagnostic()?;
    writeln!(out, "  Proposal Hash: {}", insp.proposal.proposal_hash).into_diagnostic()?;
    writeln!(out, "  Plan SHA-256:  {}", insp.proposal.plan.plan_sha256).into_diagnostic()?;
    writeln!(out, "  Source Tool:   {}", insp.proposal.source_tool).into_diagnostic()?;
    writeln!(out, "  Signature:     {}", insp.proposal.signature_kind).into_diagnostic()?;
    writeln!(out, "  Deletion Mode: {:?}", insp.proposal.deletion_mode).into_diagnostic()?;
    writeln!(
        out,
        "  Items:         {} ({} selected)",
        insp.proposal.plan.items.len(),
        format_bytes(insp.proposal.plan.selected_bytes)
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  SafetyGuard:   hard_blocked={}, nested_markers={}",
        insp.hard_blocked_count, insp.nested_marker_count
    )
    .into_diagnostic()?;
    writeln!(out, "  Summary:       {}", insp.proposal.summary).into_diagnostic()?;

    if !insp.warnings.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "== Warnings ==").into_diagnostic()?;
        for w in &insp.warnings {
            writeln!(out, "  - {w}").into_diagnostic()?;
        }
    }

    Ok(())
}
