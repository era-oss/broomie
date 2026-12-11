use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use broomie_core::{CiCleanReport, CiCleanRequest, CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};

use crate::cli::CiCleanArgs;
use crate::commands::{cleaner_category_label, risk_level_label, run_command};
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, format_bytes, format_number, pad_display, write_json,
};

fn append_github_step_summary(path: &Path, markdown: &str) -> miette::Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .into_diagnostic()?;
    file.write_all(markdown.as_bytes()).into_diagnostic()?;
    if !markdown.ends_with('\n') {
        file.write_all(b"\n").into_diagnostic()?;
    }
    Ok(())
}

/// Dispatches `broomie ci-clean --target-free-gb <N> [--dry-run] [--github-summary] [--category <cat>...]`.
pub async fn run_ci_clean(
    args: CiCleanArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if !args.target_free_gb.is_finite() || args.target_free_gb < 0.0 {
        return Err(CliExitError::usage(
            "invalid_target_free_gb",
            cli_tr_fmt(
                "cli.ci_clean.invalid_target_gb",
                &[("val", &args.target_free_gb.to_string())],
            ),
        )
        .into());
    }

    let request = CiCleanRequest {
        target_free_gb: args.target_free_gb,
        dry_run: args.dry_run,
        github_summary: args.github_summary,
        categories: args.categories,
        ..CiCleanRequest::default()
    };

    let events = run_command(backend, CoreCommand::RunCiClean(request)).await?;
    let report: CiCleanReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::CiCleanCompleted(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "CiCleanCompleted")],
                )
            )
        })?;

    let summary_env = std::env::var_os("GITHUB_STEP_SUMMARY").filter(|v| !v.is_empty());
    let mut wrote_summary_path = None;
    if args.github_summary
        && let Some(ref md) = report.github_step_summary
        && let Some(ref summary_path) = summary_env
    {
        let target = Path::new(summary_path);
        append_github_step_summary(target, md)?;
        wrote_summary_path = Some(target.display().to_string());
    }

    if json {
        return write_json(out, &report);
    }

    write_ci_clean_human(out, &report, wrote_summary_path.as_deref())
}

fn write_ci_clean_human(
    out: &mut dyn Write,
    report: &CiCleanReport,
    wrote_summary_path: Option<&str>,
) -> miette::Result<()> {
    let mode_tag = if report.dry_run {
        cli_tr("cli.common.dry_run_tag")
    } else {
        ""
    };
    let met = if report.target_met {
        cli_tr("cli.common.yes")
    } else {
        cli_tr("cli.common.no")
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.ci_clean.header",
            &[
                ("mode_tag", mode_tag),
                ("target", &format_bytes(report.target_free_bytes)),
                ("initial", &format_bytes(report.initial_free_bytes)),
                ("final_free", &format_bytes(report.final_free_bytes)),
                ("reclaimed", &format_bytes(report.reclaimed_bytes)),
                ("met", met),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.ci_clean.counts_line",
            &[
                ("scanned", &format_number(report.items_scanned)),
                ("cleaned", &format_number(report.items_cleaned.len())),
                ("skipped", &format_number(report.skipped_count)),
                ("failed", &format_number(report.failed_count)),
                ("risk", risk_level_label(report.max_risk)),
            ],
        )
    )
    .into_diagnostic()?;

    if report.items_cleaned.is_empty() {
        writeln!(out, "{}", cli_tr("cli.ci_clean.empty")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{} {} {:>10}  {}",
            pad_display(cli_tr("cli.ci_clean.col_cleaner"), 24),
            pad_display(cli_tr("cli.ci_clean.col_category"), 14),
            cli_tr("cli.ci_clean.col_reclaimed"),
            cli_tr("cli.ci_clean.col_path"),
        )
        .into_diagnostic()?;
        for item in &report.items_cleaned {
            writeln!(
                out,
                "{} {} {:>10}  {}",
                pad_display(&item.cleaner_id, 24),
                pad_display(cleaner_category_label(item.category), 14),
                format_bytes(item.reclaimed_bytes),
                item.path.display(),
            )
            .into_diagnostic()?;
        }
    }

    if let Some(path) = wrote_summary_path {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.ci_clean.summary_written", &[("path", path)])
        )
        .into_diagnostic()?;
    } else if let Some(ref md) = report.github_step_summary {
        writeln!(out).into_diagnostic()?;
        write!(out, "{md}").into_diagnostic()?;
        if !md.ends_with('\n') {
            writeln!(out).into_diagnostic()?;
        }
    }

    Ok(())
}
