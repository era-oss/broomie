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
use crate::output::{CliExitError, format_bytes, pad_display, write_json};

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
        .ok_or_else(|| miette!("backend did not emit CloudStorageReady event"))?;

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
        let prompt = format!(
            "Dehydrate {} local cloud file(s) ({}) to evict local SSD blocks while keeping cloud copies intact?",
            cloud_items.len(),
            format_bytes(total_bytes)
        );
        if !confirm.confirm_action(&prompt, "cloud dehydration")? {
            return Err(CliExitError::cancelled("cloud dehydration aborted by user").into());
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
    writeln!(
        out,
        "Cloud Storage Summary (providers: {}, hydrated: {} across {} file(s), placeholders: {}, internal caches: {})",
        summary.providers.len(),
        format_bytes(summary.total_hydrated_bytes),
        summary.total_hydrated_files,
        summary.total_dataless_placeholders,
        format_bytes(summary.total_cache_bytes)
    )
    .into_diagnostic()?;

    if summary.providers.is_empty() {
        writeln!(out, "(no cloud storage sync roots detected)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<16} {:>12} {:>8} {:>12} {:>12}  ROOTS",
        "PROVIDER", "HYDRATED", "FILES", "PLACEHOLDERS", "CACHE"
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
            p.hydrated_files,
            p.dataless_placeholders,
            format_bytes(p.cache_bytes),
            roots
        )
        .into_diagnostic()?;
    }

    Ok(())
}
