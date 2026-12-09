use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use broomie_core::analyzer::{PupScanReport, PupSeverity};
use broomie_core::recovery::{ConflictPolicy, QuarantineRestoreOutcome};
use broomie_core::storage::QuarantineEntryRecord;
use broomie_core::{CoreBackend, CoreCommand, CoreEvent, DeletionMode, SafetyGuard};
use miette::{IntoDiagnostic, miette};
use serde::Serialize;

use crate::cli::{QuarantineArgs, QuarantineSubcommand};
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command};
use crate::output::{CliExitError, format_bytes, pad_display, write_json};

#[derive(Debug, Clone, Serialize)]
struct QuarantinePurgedOutput {
    entry_id: String,
    purged: bool,
}

#[derive(Debug, Clone, Serialize)]
struct QuarantineAddPreviewOutput {
    dry_run: bool,
    path: PathBuf,
    reason: String,
    rule_id: String,
    severity: String,
    size_bytes: u64,
}

/// Dispatches `broomie quarantine <list|scan|add|restore|purge>`.
pub async fn run_quarantine(
    args: QuarantineArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        QuarantineSubcommand::List { status, limit } => {
            run_quarantine_list(status, limit, json, backend, out).await
        }
        QuarantineSubcommand::Scan { paths } => {
            run_quarantine_scan(paths, json, backend, out).await
        }
        QuarantineSubcommand::Add {
            path,
            reason,
            rule,
            severity,
            dry_run,
            yes,
        } => {
            run_quarantine_add(
                path, reason, rule, severity, dry_run, yes, json, backend, confirm, out,
            )
            .await
        }
        QuarantineSubcommand::Restore {
            id,
            dest,
            conflict,
            dry_run,
            yes,
        } => {
            run_quarantine_restore(
                id,
                dest,
                conflict.into(),
                dry_run,
                yes,
                json,
                backend,
                confirm,
                out,
            )
            .await
        }
        QuarantineSubcommand::Purge { id, yes } => {
            run_quarantine_purge(id, yes, json, backend, confirm, out).await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_quarantine_add(
    path: PathBuf,
    reason: String,
    rule_id: String,
    severity: String,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let resolved = resolve_cwd_path(path)?;
    let meta = std::fs::symlink_metadata(&resolved).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            miette::Report::new(CliExitError::not_found(
                "quarantine_source_not_found",
                format!("quarantine target `{}` does not exist", resolved.display()),
            ))
        } else {
            miette!("failed to stat `{}`: {err}", resolved.display())
        }
    })?;
    let size_bytes = if meta.is_file() { meta.len() } else { 0 };

    if dry_run {
        let paths = backend.paths();
        let profile = backend.profile();
        SafetyGuard::new(&paths, profile.privilege)
            .validate_path(&resolved, None)
            .map_err(miette::Report::new)?;
        let preview = QuarantineAddPreviewOutput {
            dry_run: true,
            path: resolved,
            reason,
            rule_id,
            severity,
            size_bytes,
        };
        if json {
            return write_json(out, &preview);
        }
        writeln!(
            out,
            "Quarantine Add [DRY-RUN]: `{}` ({}, rule: {}, severity: {}, reason: {})",
            preview.path.display(),
            format_bytes(preview.size_bytes),
            preview.rule_id,
            preview.severity,
            preview.reason
        )
        .into_diagnostic()?;
        return Ok(());
    }

    if !yes {
        let prompt = format!(
            "Encrypt and quarantine `{}` ({}, severity: {}) into vault?",
            resolved.display(),
            format_bytes(size_bytes),
            severity
        );
        if !confirm.confirm_destructive(&prompt, DeletionMode::Trash)? {
            return Err(CliExitError::cancelled("quarantine add aborted by user").into());
        }
    }

    let events = run_command(
        backend,
        CoreCommand::QuarantineFile {
            path: resolved,
            reason,
            rule_id,
            severity,
        },
    )
    .await?;
    let record = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::QuarantineUpdated(rec) => Some(*rec),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit QuarantineUpdated event"))?;

    if json {
        return write_json(out, &record);
    }

    writeln!(
        out,
        "Quarantined `{}` -> entry '{}' (vault: {}, sha/blake3: {})",
        record.original_path, record.id, record.quarantine_path, record.blake3_hex
    )
    .into_diagnostic()?;
    Ok(())
}

async fn run_quarantine_list(
    status_filter: Option<String>,
    limit: usize,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(
        backend,
        CoreCommand::ListQuarantineEntries {
            status_filter,
            limit,
        },
    )
    .await?;
    let entries = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::QuarantineEntriesReady(list) => Some(list),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit QuarantineEntriesReady event"))?;

    if json {
        return write_json(out, &entries);
    }

    write_quarantine_list_human(out, &entries)
}

async fn run_quarantine_scan(
    paths: Vec<PathBuf>,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let custom_roots = paths
        .into_iter()
        .map(resolve_cwd_path)
        .collect::<miette::Result<Vec<_>>>()?;

    let events = run_command(backend, CoreCommand::ScanPupThreats { custom_roots }).await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::PupScanReady(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit PupScanReady event"))?;

    if json {
        return write_json(out, &report);
    }

    write_pup_scan_human(out, &report)
}

#[allow(clippy::too_many_arguments)]
async fn run_quarantine_restore(
    entry_id: String,
    dest: Option<PathBuf>,
    conflict_policy: ConflictPolicy,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let dest_override = match dest {
        Some(raw_dest) => {
            let resolved = resolve_cwd_path(raw_dest)?;
            if resolved.is_dir() {
                let list_events = run_command(
                    backend,
                    CoreCommand::ListQuarantineEntries {
                        status_filter: None,
                        limit: 500,
                    },
                )
                .await?;
                let original_name = list_events
                    .into_iter()
                    .find_map(|ev| match ev {
                        CoreEvent::QuarantineEntriesReady(list) => {
                            list.into_iter().find(|e| e.id == entry_id).and_then(|e| {
                                Path::new(&e.original_path)
                                    .file_name()
                                    .map(|n| n.to_os_string())
                            })
                        }
                        _ => None,
                    })
                    .unwrap_or_else(|| format!("{entry_id}.restored").into());
                Some(resolved.join(original_name))
            } else {
                Some(resolved)
            }
        }
        None => None,
    };

    if !dry_run && !yes {
        let dest_label = dest_override
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "original location".to_string());
        let prompt =
            format!("Decrypt and restore quarantined entry `{entry_id}` to `{dest_label}`?");
        if !confirm.confirm_action(&prompt, "quarantine restore")? {
            return Err(CliExitError::cancelled("quarantine restore aborted by user").into());
        }
    }

    let events = run_command(
        backend,
        CoreCommand::RestoreQuarantinedFile {
            entry_id,
            dest_override,
            conflict_policy,
            dry_run,
        },
    )
    .await?;
    let outcome: QuarantineRestoreOutcome = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::QuarantineRestored(o) => Some(*o),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit QuarantineRestored event"))?;

    if json {
        return write_json(out, &outcome);
    }

    let mode_tag = if outcome.dry_run { " [DRY-RUN]" } else { "" };
    if outcome.skipped {
        writeln!(
            out,
            "Quarantine Restore{mode_tag}: {} skipped (destination {} already exists)",
            outcome.entry_id,
            outcome.destination.display()
        )
        .into_diagnostic()?;
    } else {
        writeln!(
            out,
            "Quarantine Restore{mode_tag}: {} -> {} ({})",
            outcome.entry_id,
            outcome.destination.display(),
            format_bytes(outcome.bytes_written)
        )
        .into_diagnostic()?;
    }
    Ok(())
}

async fn run_quarantine_purge(
    entry_id: String,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if !yes {
        let prompt = format!(
            "Permanently purge encrypted quarantine entry `{entry_id}`? This cannot be undone."
        );
        if !confirm.confirm_action(&prompt, "quarantine purge")? {
            return Err(CliExitError::cancelled("quarantine purge aborted by user").into());
        }
    }

    let events = run_command(backend, CoreCommand::PurgeQuarantinedFile { entry_id }).await?;
    let purged_id = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::QuarantinePurged { entry_id } => Some(entry_id),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit QuarantinePurged event"))?;

    let payload = QuarantinePurgedOutput {
        entry_id: purged_id,
        purged: true,
    };
    if json {
        return write_json(out, &payload);
    }

    writeln!(out, "Purged quarantine entry '{}'.", payload.entry_id).into_diagnostic()?;
    Ok(())
}

fn write_quarantine_list_human(
    out: &mut dyn Write,
    entries: &[QuarantineEntryRecord],
) -> miette::Result<()> {
    writeln!(out, "Quarantine Vault Entries ({})", entries.len()).into_diagnostic()?;
    if entries.is_empty() {
        writeln!(out, "(no quarantine entries recorded)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<24} {:<12} {:<10} {:>10} {:<20} ORIGINAL PATH",
        "ID", "STATUS", "SEVERITY", "SIZE", "RULE"
    )
    .into_diagnostic()?;
    for entry in entries {
        writeln!(
            out,
            "{} {} {} {:>10} {} {}",
            pad_display(&entry.id, 24),
            pad_display(&entry.status, 12),
            pad_display(&entry.severity, 10),
            format_bytes(entry.size_bytes),
            pad_display(&entry.rule_id, 20),
            entry.original_path
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn format_pup_severity(sev: PupSeverity) -> &'static str {
    match sev {
        PupSeverity::Low => "Low",
        PupSeverity::Medium => "Medium",
        PupSeverity::High => "High",
        PupSeverity::Critical => "Critical",
    }
}

fn write_pup_scan_human(out: &mut dyn Write, report: &PupScanReport) -> miette::Result<()> {
    writeln!(
        out,
        "Local PUP/Adware Scan (rules: {}, files: {}, extensions: {}, findings: {}, cancelled: {})",
        report.rules_loaded,
        report.scanned_files,
        report.scanned_extensions,
        report.findings.len(),
        report.cancelled
    )
    .into_diagnostic()?;

    if report.findings.is_empty() {
        writeln!(out, "(no PUP, adware, or dropper findings detected)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<10} {:<20} {:<24} PATH",
        "SEVERITY", "RULE ID", "NAME"
    )
    .into_diagnostic()?;
    for f in &report.findings {
        writeln!(
            out,
            "{:<10} {} {} {}",
            format_pup_severity(f.severity),
            pad_display(&f.rule_id, 20),
            pad_display(&f.name, 24),
            f.path.display()
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "  Reason: {} | Action: {}",
            f.reason, f.recommended_action
        )
        .into_diagnostic()?;
    }
    Ok(())
}
