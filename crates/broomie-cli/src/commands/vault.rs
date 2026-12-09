use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::recovery::{
    ConflictPolicy, VaultProtectOutcome, VaultPruneSummary, VaultRestoreOutcome,
};
use broomie_core::storage::VaultEntryRecord;
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};

use broomie_i18n::format_datetime;

use crate::cli::{VaultArgs, VaultSubcommand};
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command};
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, cli_tr_plural_fmt, current_cli_lang, format_bytes,
    format_number, pad_display, write_json,
};

/// Dispatches `broomie vault <protect|list|restore|prune>`.
pub async fn run_vault(
    args: VaultArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        VaultSubcommand::Protect { path, watched_root } => {
            run_vault_protect(path, watched_root, json, backend, out).await
        }
        VaultSubcommand::List { limit } => run_vault_list(limit, json, backend, out).await,
        VaultSubcommand::Restore {
            entry_id,
            dest,
            conflict,
            dry_run,
            yes,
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
        VaultSubcommand::Prune { yes } => run_vault_prune(yes, json, backend, confirm, out).await,
    }
}

fn cow_badge(used_cow_clone: bool) -> &'static str {
    if used_cow_clone {
        cli_tr("cli.vault.cow_reflink")
    } else {
        cli_tr("cli.vault.copy_fallback")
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "VaultProtected")],
                )
            )
        })?;

    if json {
        return write_json(out, &outcome);
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.vault.protected",
            &[
                ("badge", cow_badge(outcome.entry.used_cow_clone)),
                ("id", &outcome.entry.id),
                ("bytes", &format_bytes(outcome.entry.size_bytes)),
                ("path", &outcome.entry.original_path.display().to_string()),
            ],
        )
    )
    .into_diagnostic()?;
    let expires_str = format_datetime(current_cli_lang(), outcome.entry.expires_at);
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.vault.path_expires",
            &[
                ("path", &outcome.entry.vault_path.display().to_string()),
                ("expires", &expires_str),
            ],
        )
    )
    .into_diagnostic()?;
    if outcome.evicted_count > 0 {
        writeln!(
            out,
            "{}",
            cli_tr_plural_fmt(
                "cli.vault.quota_eviction",
                outcome.evicted_count,
                &[("bytes", &format_bytes(outcome.evicted_bytes))],
            )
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "VaultEntriesReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &entries);
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.vault.list_title",
            &[("count", &format_number(entries.len()))],
        )
    )
    .into_diagnostic()?;
    if entries.is_empty() {
        writeln!(out, "{}", cli_tr("cli.vault.list_empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {} {:>10} {} {}",
        pad_display(cli_tr("cli.vault.col_id"), 24),
        pad_display(cli_tr("cli.vault.col_mode"), 18),
        cli_tr("cli.vault.col_size"),
        pad_display(cli_tr("cli.vault.col_expires"), 22),
        cli_tr("cli.vault.col_original_path"),
    )
    .into_diagnostic()?;
    let lang = current_cli_lang();
    for entry in &entries {
        writeln!(
            out,
            "{} {} {:>10} {} {}",
            pad_display(&entry.id, 24),
            pad_display(cow_badge(entry.used_cow_clone), 18),
            format_bytes(entry.size_bytes),
            pad_display(&format_datetime(lang, entry.expires_at), 22),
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
            .unwrap_or_else(|| cli_tr("cli.vault.original_location").to_string());
        let prompt = cli_tr_fmt(
            "cli.vault.restore_prompt",
            &[("id", &entry_id), ("dest", &dest_label)],
        );
        if !confirm.confirm_action(&prompt, cli_tr("cli.vault.restore_action"))? {
            return Err(CliExitError::cancelled(cli_tr("cli.vault.restore_aborted")).into());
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "VaultRestored")],
                )
            )
        })?;

    if json {
        return write_json(out, &outcome);
    }

    let mode_tag = if outcome.dry_run {
        cli_tr("cli.common.dry_run_tag")
    } else {
        ""
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.vault.restore_line",
            &[
                ("mode_tag", mode_tag),
                ("id", &outcome.entry_id),
                ("dest", &outcome.destination.display().to_string()),
                ("bytes", &format_bytes(outcome.bytes_written)),
            ],
        )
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
        let prompt = cli_tr("cli.vault.prune_prompt");
        if !confirm.confirm_action(prompt, cli_tr("cli.vault.prune_action"))? {
            return Err(CliExitError::cancelled(cli_tr("cli.vault.prune_aborted")).into());
        }
    }

    let events = run_command(backend, CoreCommand::PruneVaultExpired).await?;
    let summary: VaultPruneSummary = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::VaultPruned(s) => Some(s),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "VaultPruned")],
                )
            )
        })?;

    if json {
        return write_json(out, &summary);
    }

    writeln!(
        out,
        "{}",
        cli_tr_plural_fmt(
            "cli.vault.pruned",
            summary.removed_count,
            &[("bytes", &format_bytes(summary.freed_bytes))],
        )
    )
    .into_diagnostic()?;
    Ok(())
}
