use std::io::Write;
use std::sync::Arc;

use broomie_core::monitor::{PoolHealthReport, PoolKind};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use broomie_i18n::format_decimal;
use miette::{IntoDiagnostic, miette};

use crate::cli::{PoolsArgs, PoolsSubcommand};
use crate::commands::run_command;
use crate::output::{
    cli_tr, cli_tr_fmt, current_cli_lang, format_bytes, format_number, write_json,
};

/// Dispatches `broomie pools [status]`.
pub async fn run_pools(
    args: PoolsArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.subcommand {
        None | Some(PoolsSubcommand::Status) => run_pools_status(json, backend, out).await,
    }
}

async fn run_pools_status(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::InspectStoragePools).await?;
    let report: PoolHealthReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::StoragePoolsInspected(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "StoragePoolsInspected")],
                )
            )
        })?;

    if json {
        return write_json(out, &report);
    }

    write_pools_human(out, &report)
}

pub(crate) fn write_pools_human(
    out: &mut dyn Write,
    report: &PoolHealthReport,
) -> miette::Result<()> {
    let lang = current_cli_lang();
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.pools.header",
            &[
                ("count", &format_number(report.pools.len())),
                (
                    "advisories",
                    &format_number(report.retention_advisories.len()),
                ),
            ],
        )
    )
    .into_diagnostic()?;

    if let Some(ref arc) = report.zfs_arc {
        let max_str = arc
            .max_bytes
            .map(format_bytes)
            .unwrap_or_else(|| cli_tr("cli.common.unavailable").to_string());
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.pools.arc_line",
                &[
                    ("hit_ratio", &format_decimal(lang, arc.hit_ratio_percent, 1)),
                    ("hits", &format_number(arc.hits)),
                    ("misses", &format_number(arc.misses)),
                    ("size", &format_bytes(arc.size_bytes)),
                    ("max", &max_str),
                ],
            )
        )
        .into_diagnostic()?;
    }

    if report.pools.is_empty() {
        writeln!(out, "{}", cli_tr("cli.pools.empty")).into_diagnostic()?;
    } else {
        for pool in &report.pools {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.pools.pool_line",
                    &[
                        ("name", &pool.name),
                        ("kind", pool.kind.as_str()),
                        ("status", pool.status.as_str()),
                        ("used", &format_bytes(pool.used_bytes)),
                        ("total", &format_bytes(pool.total_bytes)),
                        ("free", &format_bytes(pool.free_bytes)),
                        ("errors", &format_number(pool.total_errors())),
                    ],
                )
            )
            .into_diagnostic()?;

            let age = pool
                .scrub_age_days
                .map(|d| format!("{}d", format_decimal(lang, d, 1)))
                .unwrap_or_else(|| "-".to_string());
            let state = if pool.scrub_in_progress {
                cli_tr("cli.pools.scrub_active")
            } else {
                cli_tr("cli.pools.scrub_idle")
            };
            let errs = pool
                .scrub_errors
                .map(format_number)
                .unwrap_or_else(|| "-".to_string());
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.pools.scrub_line",
                    &[("age", &age), ("state", state), ("errs", &errs)],
                )
            )
            .into_diagnostic()?;

            match pool.kind {
                PoolKind::Zfs => {
                    if pool.fragmentation_percent.is_some() || pool.dedup_ratio.is_some() {
                        let frag = pool
                            .fragmentation_percent
                            .map(|f| format!("{}%", format_decimal(lang, f, 1)))
                            .unwrap_or_else(|| "-".to_string());
                        let dedup = pool
                            .dedup_ratio
                            .map(|d| format!("{}x", format_decimal(lang, d, 2)))
                            .unwrap_or_else(|| "-".to_string());
                        writeln!(
                            out,
                            "{}",
                            cli_tr_fmt(
                                "cli.pools.zfs_metrics_line",
                                &[("frag", &frag), ("dedup", &dedup)],
                            )
                        )
                        .into_diagnostic()?;
                    }
                }
                PoolKind::Btrfs => {
                    if let Some(unalloc) = pool.unallocated_bytes {
                        let pct = pool
                            .unallocated_percent
                            .map(|p| format!("{}%", format_decimal(lang, p, 1)))
                            .unwrap_or_else(|| "-".to_string());
                        let warn = if pool.unallocated_space_warning {
                            cli_tr("cli.pools.unalloc_warn_tag")
                        } else {
                            ""
                        };
                        writeln!(
                            out,
                            "{}",
                            cli_tr_fmt(
                                "cli.pools.btrfs_unalloc_line",
                                &[
                                    ("bytes", &format_bytes(unalloc)),
                                    ("pct", &pct),
                                    ("warn", warn)
                                ],
                            )
                        )
                        .into_diagnostic()?;
                    }
                    if pool.data_ratio.is_some()
                        || pool.metadata_ratio.is_some()
                        || pool.metadata_data_ratio.is_some()
                    {
                        let data = pool
                            .data_ratio
                            .map(|r| format_decimal(lang, r, 2))
                            .unwrap_or_else(|| "-".to_string());
                        let meta = pool
                            .metadata_ratio
                            .map(|r| format_decimal(lang, r, 2))
                            .unwrap_or_else(|| "-".to_string());
                        let ratio = pool
                            .metadata_data_ratio
                            .map(|r| format_decimal(lang, r, 2))
                            .unwrap_or_else(|| "-".to_string());
                        writeln!(
                            out,
                            "{}",
                            cli_tr_fmt(
                                "cli.pools.btrfs_ratios_line",
                                &[("data", &data), ("meta", &meta), ("ratio", &ratio)],
                            )
                        )
                        .into_diagnostic()?;
                    }
                }
            }

            for warning in &pool.warnings {
                writeln!(out, "    ! {warning}").into_diagnostic()?;
            }
        }
    }

    if !report.retention_advisories.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "{}", cli_tr("cli.pools.advisories_header")).into_diagnostic()?;
        for adv in &report.retention_advisories {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.pools.advisory_line",
                    &[
                        ("pool", &adv.pool_name),
                        ("count", &format_number(adv.snapshot_count)),
                        ("excess", &format_number(adv.excess_snapshot_count)),
                        ("policy", &adv.recommended_policy),
                        ("summary", &adv.summary),
                    ],
                )
            )
            .into_diagnostic()?;
        }
    }

    if !report.notes.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "{}", cli_tr("cli.pools.notes_header")).into_diagnostic()?;
        for note in &report.notes {
            writeln!(out, "  - {note}").into_diagnostic()?;
        }
    }

    Ok(())
}
