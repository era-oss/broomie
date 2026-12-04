use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::recovery::{
    ConflictPolicy, VaultProtectOutcome, VaultPruneSummary, VaultRestoreOutcome,
};
use broomie_core::storage::VaultEntryRecord;
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};

use crate::cli::{VaultArgs, VaultSubcommand};
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command};
use crate::output::{format_bytes, pad_display, write_json};

/// Dispatches `broomie vault <protect|list|restore|prune>`.
pub async fn run_vault(
    args: VaultArgs,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        VaultSubcommand::Protect {
            path,
            watched_root,
            json,
        } => run_vault_protect(path, watched_root, json, backend, out).await,
        VaultSubcommand::List { limit, json } => run_vault_list(limit, json, backend, out).await,
        VaultSubcommand::Restore {
            entry_id,
            dest,
            conflict,
            dry_run,
            yes,
            json,
        } => {
            run_vault_restore(
                entry_id,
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
        VaultSubcommand::Prune { yes, json } => {
            run_vault_prune(yes, json, backend, confirm, out).await
        }
    }
}

fn cow_badge(used_cow_clone: bool) -> &'static str {
    if used_cow_clone {
        "[CoW Reflink]"
    } else {
        "[Copy Fallback]"
    }
}

async fn run_vault_protect(
    path: PathBuf,
    watched_root: Option<PathBuf>,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let resolved_path = resolve_cwd_path(path)?;
    let resolved_root = watched_root.map(resolve_cwd_path).transpose()?;

    let events = run_command(
        backend,
        CoreCommand::ProtectFileInVault {
            path: resolved_path,
            watched_root: resolved_root,
        },
    )
    .await?;
    let outcome: VaultProtectOutcome = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::VaultProtected(o) => Some(*o),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit VaultProtected event"))?;

    if json {
        return write_json(out, &outcome);
    }

    writeln!(
        out,
        "Vault Protected {} -> id={} ({}, {})",
        cow_badge(outcome.entry.used_cow_clone),
        outcome.entry.id,
        format_bytes(outcome.entry.size_bytes),
        outcome.entry.original_path.display()
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Vault Path: {} | Expires: {}",
        outcome.entry.vault_path.display(),
        outcome.entry.expires_at.to_rfc3339()
    )
    .into_diagnostic()?;
    if outcome.evicted_count > 0 {
        writeln!(
            out,
            "  Quota Eviction: {} entry/entries ({})",
            outcome.evicted_count,
            format_bytes(outcome.evicted_bytes)
        )
        .into_diagnostic()?;
    }
    Ok(())
}

async fn run_vault_list(
    limit: usize,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::ListVaultEntries { limit }).await?;
    let entries: Vec<VaultEntryRecord> = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::VaultEntriesReady(list) => Some(list),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit VaultEntriesReady event"))?;

    if json {
        return write_json(out, &entries);
    }

    writeln!(out, "Recovery Vault Entries ({})", entries.len()).into_diagnostic()?;
    if entries.is_empty() {
        writeln!(out, "(no vault snapshots stored)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<24} {:<15} {:>10} {:<20} ORIGINAL PATH",
        "ID", "MODE", "SIZE", "EXPIRES"
    )
    .into_diagnostic()?;
    for entry in &entries {
        writeln!(
            out,
            "{} {} {:>10} {:<20} {}",
            pad_display(&entry.id, 24),
            pad_display(cow_badge(entry.used_cow_clone), 15),
            format_bytes(entry.size_bytes),
            entry.expires_at.format("%Y-%m-%d %H:%M"),
            entry.original_path
        )
        .into_diagnostic()?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_vault_restore(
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
    let dest_override = dest.map(resolve_cwd_path).transpose()?;
    if !dry_run && !yes {
        let dest_label = dest_override
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "original location".to_string());
        let prompt = format!("Restore recovery vault entry `{entry_id}` to `{dest_label}`?");
        if !confirm.confirm_action(&prompt, "vault restore")? {
            return Err(miette!("vault restore aborted by user"));
        }
    }

    let events = run_command(
        backend,
        CoreCommand::RestoreVaultEntry {
            entry_id,
            dest_override,
            conflict_policy,
            dry_run,
        },
    )
    .await?;
    let outcome: VaultRestoreOutcome = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::VaultRestored(o) => Some(*o),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit VaultRestored event"))?;

    if json {
        return write_json(out, &outcome);
    }

    let mode_tag = if outcome.dry_run { " [DRY-RUN]" } else { "" };
    writeln!(
        out,
        "Vault Restore{mode_tag}: {} -> {} ({})",
        outcome.entry_id,
        outcome.destination.display(),
        format_bytes(outcome.bytes_written)
    )
    .into_diagnostic()?;
    Ok(())
}

async fn run_vault_prune(
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if !yes {
        let prompt = "Prune expired and over-quota recovery vault snapshots?";
        if !confirm.confirm_action(prompt, "vault prune")? {
            return Err(miette!("vault prune aborted by user"));
        }
    }

    let events = run_command(backend, CoreCommand::PruneVaultExpired).await?;
    let summary: VaultPruneSummary = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::VaultPruned(s) => Some(s),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit VaultPruned event"))?;

    if json {
        return write_json(out, &summary);
    }

    writeln!(
        out,
        "Vault Pruned: removed {} snapshot(s), freed {}",
        summary.removed_count,
        format_bytes(summary.freed_bytes)
    )
    .into_diagnostic()?;
    Ok(())
}
