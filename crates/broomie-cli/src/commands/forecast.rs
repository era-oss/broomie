use std::io::Write;
use std::sync::Arc;

use broomie_core::monitor::{DiskForecastReport, ForecastConfidence};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use broomie_i18n::format_decimal;
use miette::{IntoDiagnostic, miette};

use crate::cli::ForecastArgs;
use crate::commands::run_command;
use crate::output::{
    cli_tr, cli_tr_fmt, current_cli_lang, format_bytes, format_number, write_json,
};

fn confidence_label(conf: ForecastConfidence) -> &'static str {
    match conf {
        ForecastConfidence::Low => cli_tr("cli.forecast.conf_low"),
        ForecastConfidence::Medium => cli_tr("cli.forecast.conf_medium"),
        ForecastConfidence::High => cli_tr("cli.forecast.conf_high"),
    }
}

fn format_signed_rate(bytes_per_day: f64) -> String {
    let abs = bytes_per_day.abs().round() as u64;
    let formatted = format_bytes(abs);
    if bytes_per_day < 0.0 {
        format!("-{formatted}/d")
    } else if bytes_per_day > 0.0 {
        format!("+{formatted}/d")
    } else {
        format!("{formatted}/d")
    }
}

fn format_signed_delta(delta_bytes: i64) -> String {
    let abs = delta_bytes.unsigned_abs();
    let formatted = format_bytes(abs);
    if delta_bytes < 0 {
        format!("-{formatted}")
    } else if delta_bytes > 0 {
        format!("+{formatted}")
    } else {
        formatted
    }
}

/// Dispatches `broomie forecast [--mount <path>] [--lookback-days <N>]`.
pub async fn run_forecast(
    args: ForecastArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(
        backend,
        CoreCommand::ForecastDiskExhaustion {
            mount: args.mount,
            lookback_days: args.lookback_days,
        },
    )
    .await?;
    let report: DiskForecastReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::DiskForecastReady(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "DiskForecastReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &report);
    }

    write_forecast_human(out, &report)
}

pub(crate) fn write_forecast_human(
    out: &mut dyn Write,
    report: &DiskForecastReport,
) -> miette::Result<()> {
    let lang = current_cli_lang();
    let soonest = report
        .soonest_exhaustion_mount
        .as_deref()
        .unwrap_or_else(|| cli_tr("cli.common.none"));
    let min_days = report
        .min_days_remaining
        .map(|d| format!("{}d", format_decimal(lang, d, 1)))
        .unwrap_or_else(|| cli_tr("cli.forecast.stable").to_string());

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.forecast.header",
            &[
                ("count", &format_number(report.volumes.len())),
                ("soonest", soonest),
                ("min_days", &min_days),
            ],
        )
    )
    .into_diagnostic()?;

    if report.volumes.is_empty() {
        writeln!(out, "{}", cli_tr("cli.forecast.empty")).into_diagnostic()?;
        return Ok(());
    }

    for vol in &report.volumes {
        let eta = vol
            .days_remaining
            .map(|d| format!("{}d", format_decimal(lang, d, 1)))
            .unwrap_or_else(|| cli_tr("cli.forecast.stable").to_string());
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.forecast.vol_line",
                &[
                    ("mount", &vol.mount_point),
                    ("used", &format_bytes(vol.used_bytes)),
                    ("total", &format_bytes(vol.total_bytes)),
                    ("free", &format_bytes(vol.free_bytes)),
                    ("growth", &format_signed_rate(vol.daily_growth_bytes)),
                    ("eta", &eta),
                    ("conf", confidence_label(vol.confidence)),
                    ("samples", &format_number(vol.sample_count)),
                    ("span", &format_decimal(lang, vol.span_days, 1)),
                ],
            )
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.forecast.slopes_line",
                &[
                    ("theil", &format_signed_rate(vol.theil_sen_daily_bytes)),
                    ("ewma", &format_signed_rate(vol.ewma_daily_bytes)),
                ],
            )
        )
        .into_diagnostic()?;

        if let Some(ref est) = vol.buy_days_reclaim_estimate {
            match (est.extra_days_gained, est.projected_days_remaining) {
                (Some(extra), Some(projected)) => {
                    writeln!(
                        out,
                        "{}",
                        cli_tr_fmt(
                            "cli.forecast.buy_days_line",
                            &[
                                ("reclaim", &format_bytes(est.candidate_reclaim_bytes)),
                                ("extra", &format_decimal(lang, extra, 1)),
                                ("projected", &format_decimal(lang, projected, 1)),
                            ],
                        )
                    )
                    .into_diagnostic()?;
                }
                _ => {
                    writeln!(
                        out,
                        "{}",
                        cli_tr_fmt(
                            "cli.forecast.buy_days_stable",
                            &[("reclaim", &format_bytes(est.candidate_reclaim_bytes))],
                        )
                    )
                    .into_diagnostic()?;
                }
            }
        }

        if !vol.top_culprits.is_empty() {
            writeln!(out, "{}", cli_tr("cli.forecast.culprits_header")).into_diagnostic()?;
            for culprit in &vol.top_culprits {
                let share = culprit
                    .share_of_growth_percent
                    .map(|p| format!("{}%", format_decimal(lang, p, 1)))
                    .unwrap_or_else(|| "-".to_string());
                writeln!(
                    out,
                    "{}",
                    cli_tr_fmt(
                        "cli.forecast.culprit_line",
                        &[
                            ("path", &culprit.dir_path),
                            ("cat", &culprit.category),
                            ("size", &format_bytes(culprit.current_bytes)),
                            ("delta", &format_signed_delta(culprit.delta_bytes)),
                            ("rate", &format_signed_rate(culprit.daily_growth_bytes)),
                            ("share", &share),
                        ],
                    )
                )
                .into_diagnostic()?;
            }
        }
    }

    Ok(())
}
