use std::io::Write;
use std::sync::Arc;

use broomie_core::cleaners::{CleanItem, CleanMethod, CloudStorageSummary, ScanFilter};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent, DeletionMode, ScanProfile};
use miette::{IntoDiagnostic, miette};

use crate::cli::{CloudArgs, CloudSubcommand};
use crate::commands::scan_clean::{
    ensure_clean_did_not_fail_all, evaluate_dry_run_with_safety, extract_clean_summary,
    extract_scan_summary, write_clean_human,
};
use crate::commands::{ConfirmPolicy, run_command};
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, cli_tr_plural_fmt, format_bytes, format_number, pad_display,
    write_json,
};

/// Dispatches `broomie cloud <summary|dehydrate>`.
pub async fn run_cloud(
    args: CloudArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        CloudSubcommand::Summary => run_cloud_summary(json, backend, out).await,
        CloudSubcommand::Dehydrate { dry_run, yes } => {
            run_cloud_dehydrate(dry_run, yes, json, backend, confirm, out).await
        }
    }
}

async fn run_cloud_summary(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::ScanCloudStorage).await?;
    let summary = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::CloudStorageReady(summary) => Some(*summary),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "CloudStorageReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &summary);
    }

    write_cloud_summary_human(out, &summary)
}

async fn run_cloud_dehydrate(
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let scan_events = run_command(
        backend,
        CoreCommand::ScanCleaners {
            profile: ScanProfile::Deep,
            filter: Some(ScanFilter {
                categories: None,
                only_ids: Some(vec!["system.cloud_dehydrate".to_string()]),
                include_elevation_locked: false,
            }),
            idle_days_override: None,
            include_recent_projects: false,
            sweep_days: None,
        },
    )
    .await?;

    let scan_summary = extract_scan_summary(scan_events)?;
    let cloud_items: Vec<CleanItem> = scan_summary
        .items
        .into_iter()
        .filter(|item| item.method == CleanMethod::CloudDehydrate)
        .collect();

    if !dry_run && !yes && !cloud_items.is_empty() {
        let total_bytes: u64 = cloud_items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
        let prompt = cli_tr_plural_fmt(
            "cli.cloud.dehydrate_prompt",
            cloud_items.len(),
            &[("bytes", &format_bytes(total_bytes))],
        );
        if !confirm.confirm_action(&prompt, cli_tr("cli.cloud.dehydrate_action"))? {
            return Err(CliExitError::cancelled(cli_tr("cli.cloud.dehydrate_aborted")).into());
        }
    }

    let clean_summary = if dry_run {
        evaluate_dry_run_with_safety(backend, cloud_items, false)?.summary
    } else {
        let clean_events = run_command(
            backend,
            CoreCommand::CleanItems {
                items: cloud_items,
                mode: DeletionMode::Trash,
                allow_active: false,
            },
        )
        .await?;
        extract_clean_summary(clean_events)?
    };

    if json {
        write_json(out, &clean_summary)?;
    } else {
        write_clean_human(out, &clean_summary)?;
    }

    ensure_clean_did_not_fail_all(&clean_summary)
}

fn write_cloud_summary_human(
    out: &mut dyn Write,
    summary: &CloudStorageSummary,
) -> miette::Result<()> {
    let hydrated_count = usize::try_from(summary.total_hydrated_files).unwrap_or(usize::MAX);
    let files_str = cli_tr_plural_fmt(
        "cli.unit.files",
        hydrated_count,
        &[("count", &format_number(summary.total_hydrated_files))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.cloud.summary_header",
            &[
                ("providers", &format_number(summary.providers.len())),
                ("hydrated", &format_bytes(summary.total_hydrated_bytes)),
                ("files", &files_str),
                (
                    "placeholders",
                    &format_number(summary.total_dataless_placeholders),
                ),
                ("cache", &format_bytes(summary.total_cache_bytes)),
            ],
        )
    )
    .into_diagnostic()?;

    if summary.providers.is_empty() {
        writeln!(out, "{}", cli_tr("cli.cloud.empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {:>12} {:>8} {:>12} {:>12}  {}",
        pad_display(cli_tr("cli.cloud.col_provider"), 16),
        cli_tr("cli.cloud.col_hydrated"),
        cli_tr("cli.cloud.col_files"),
        cli_tr("cli.cloud.col_placeholders"),
        cli_tr("cli.cloud.col_cache"),
        cli_tr("cli.cloud.col_roots"),
    )
    .into_diagnostic()?;
    for p in &summary.providers {
        let roots = if p.roots.is_empty() {
            "-".to_string()
        } else {
            p.roots
                .iter()
                .map(|r| r.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        writeln!(
            out,
            "{} {:>12} {:>8} {:>12} {:>12}  {}",
            pad_display(p.provider.display_name(), 16),
            format_bytes(p.hydrated_bytes),
            format_number(p.hydrated_files),
            format_number(p.dataless_placeholders),
            format_bytes(p.cache_bytes),
            roots
        )
        .into_diagnostic()?;
    }

    Ok(())
}
