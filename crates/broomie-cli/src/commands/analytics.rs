use std::io::Write;
use std::sync::Arc;

use broomie_core::storage::SpaceReclaimedAnalytics;
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};

use crate::cli::AnalyticsArgs;
use crate::commands::run_command;
use crate::output::{
    cli_tr, cli_tr_fmt, cli_tr_plural_fmt, format_bytes, format_number, pad_display, write_json,
};

/// Runs `broomie analytics [--days N] [--json]`.
pub async fn run_analytics(
    args: AnalyticsArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(
        backend,
        CoreCommand::GetSpaceReclaimedAnalytics { days: args.days },
    )
    .await?;
    let analytics = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SpaceReclaimedAnalyticsReady(a) => Some(*a),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "SpaceReclaimedAnalyticsReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &analytics);
    }

    write_analytics_human(out, &analytics)
}

pub(crate) fn write_analytics_human(
    out: &mut dyn Write,
    analytics: &SpaceReclaimedAnalytics,
) -> miette::Result<()> {
    let window_str = cli_tr_plural_fmt("cli.unit.days", analytics.days as usize, &[]);
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.analytics.title",
            &[
                ("window", &window_str),
                ("total", &format_bytes(analytics.total_bytes)),
                ("items", &format_number(analytics.total_items)),
            ],
        )
    )
    .into_diagnostic()?;

    writeln!(out).into_diagnostic()?;
    writeln!(out, "{}", cli_tr("cli.analytics.daily_heading")).into_diagnostic()?;
    if analytics.daily.is_empty() {
        writeln!(out, "{}", cli_tr("cli.analytics.daily_empty")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{} {:>8} {:>12}",
            pad_display(cli_tr("cli.analytics.col_date"), 12),
            cli_tr("cli.analytics.col_items"),
            cli_tr("cli.analytics.col_reclaimed"),
        )
        .into_diagnostic()?;
        for bucket in &analytics.daily {
            writeln!(
                out,
                "{:<12} {:>8} {:>12}",
                bucket.date,
                format_number(bucket.item_count),
                format_bytes(bucket.bytes)
            )
            .into_diagnostic()?;
        }
    }

    writeln!(out).into_diagnostic()?;
    writeln!(out, "{}", cli_tr("cli.analytics.cleaner_heading")).into_diagnostic()?;
    if analytics.by_cleaner.is_empty() {
        writeln!(out, "{}", cli_tr("cli.analytics.cleaner_empty")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{} {:>8} {:>12}",
            pad_display(cli_tr("cli.analytics.col_cleaner"), 32),
            cli_tr("cli.analytics.col_items"),
            cli_tr("cli.analytics.col_reclaimed"),
        )
        .into_diagnostic()?;
        for bucket in &analytics.by_cleaner {
            writeln!(
                out,
                "{} {:>8} {:>12}",
                pad_display(&bucket.cleaner_id, 32),
                format_number(bucket.item_count),
                format_bytes(bucket.bytes)
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}
