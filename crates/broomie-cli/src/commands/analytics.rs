use std::io::Write;
use std::sync::Arc;

use broomie_core::storage::SpaceReclaimedAnalytics;
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};

use crate::cli::AnalyticsArgs;
use crate::commands::run_command;
use crate::output::{format_bytes, pad_display, write_json};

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
        .ok_or_else(|| miette!("backend did not emit SpaceReclaimedAnalyticsReady event"))?;

    if json {
        return write_json(out, &analytics);
    }

    write_analytics_human(out, &analytics)
}

pub(crate) fn write_analytics_human(
    out: &mut dyn Write,
    analytics: &SpaceReclaimedAnalytics,
) -> miette::Result<()> {
    writeln!(
        out,
        "Space Reclaimed Analytics (window: {} day(s), total: {}, items: {})",
        analytics.days,
        format_bytes(analytics.total_bytes),
        analytics.total_items
    )
    .into_diagnostic()?;

    writeln!(out).into_diagnostic()?;
    writeln!(out, "== Daily Reclaimed Breakdown ==").into_diagnostic()?;
    if analytics.daily.is_empty() {
        writeln!(out, "(no reclaimed entries in this window)").into_diagnostic()?;
    } else {
        writeln!(out, "{:<12} {:>8} {:>12}", "DATE", "ITEMS", "RECLAIMED").into_diagnostic()?;
        for bucket in &analytics.daily {
            writeln!(
                out,
                "{:<12} {:>8} {:>12}",
                bucket.date,
                bucket.item_count,
                format_bytes(bucket.bytes)
            )
            .into_diagnostic()?;
        }
    }

    writeln!(out).into_diagnostic()?;
    writeln!(out, "== Per-Cleaner Breakdown ==").into_diagnostic()?;
    if analytics.by_cleaner.is_empty() {
        writeln!(out, "(no cleaner activity recorded)").into_diagnostic()?;
    } else {
        writeln!(out, "{:<32} {:>8} {:>12}", "CLEANER", "ITEMS", "RECLAIMED").into_diagnostic()?;
        for bucket in &analytics.by_cleaner {
            writeln!(
                out,
                "{} {:>8} {:>12}",
                pad_display(&bucket.cleaner_id, 32),
                bucket.item_count,
                format_bytes(bucket.bytes)
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}
