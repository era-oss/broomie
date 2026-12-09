use std::io::Write;
use std::sync::Arc;

use broomie_core::monitor::ProBalancePassReport;
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};

use crate::cli::ProbalanceArgs;
use crate::commands::{ConfirmPolicy, run_command};
use crate::output::{CliExitError, cli_tr, cli_tr_fmt, format_number, pad_display, write_json};

/// Runs `broomie probalance [--dry-run] [-y]`.
pub async fn run_probalance(
    args: ProbalanceArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if !args.dry_run && !args.yes {
        let prompt = cli_tr("cli.probalance.confirm_prompt");
        if !confirm.confirm_action(prompt, cli_tr("cli.probalance.confirm_action"))? {
            return Err(CliExitError::cancelled(cli_tr("cli.probalance.aborted")).into());
        }
    }

    let events = run_command(
        backend,
        CoreCommand::RunProBalancePass {
            dry_run: args.dry_run,
        },
    )
    .await?;
    let report: ProBalancePassReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::ProBalancePassReady(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "ProBalancePassReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &report);
    }

    write_probalance_human(out, &report)
}

fn write_probalance_human(
    out: &mut dyn Write,
    report: &ProBalancePassReport,
) -> miette::Result<()> {
    let mode_tag = if report.dry_run {
        cli_tr("cli.probalance.dry_run_tag")
    } else {
        ""
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.probalance.header",
            &[
                ("mode_tag", mode_tag),
                ("enabled", &report.enabled.to_string()),
                ("candidates", &format_number(report.candidates.len())),
                ("outcomes", &format_number(report.outcomes.len())),
                ("skipped", &format_number(report.skipped_protected_count)),
            ],
        )
    )
    .into_diagnostic()?;

    if !report.candidates.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{:>8}  {} {:>7}  {:>6}  {:>5}  {}",
            cli_tr("cli.probalance.col_pid"),
            pad_display(cli_tr("cli.probalance.col_process"), 24),
            cli_tr("cli.probalance.col_cpu"),
            cli_tr("cli.probalance.col_sust"),
            cli_tr("cli.probalance.col_nice"),
            cli_tr("cli.probalance.col_reason"),
        )
        .into_diagnostic()?;
        for c in &report.candidates {
            writeln!(
                out,
                "{:>8}  {} {:>6.1}%  {:>6}  {:>5}  {}",
                c.pid,
                pad_display(&c.process_name, 24),
                c.cpu_percent,
                c.sustained_secs,
                c.target_nice,
                c.reason
            )
            .into_diagnostic()?;
        }
    }

    if !report.outcomes.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "{}", cli_tr("cli.probalance.outcomes_heading")).into_diagnostic()?;
        for o in &report.outcomes {
            let status = if o.applied {
                let nice_str = o
                    .applied_nice
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".to_string());
                cli_tr_fmt("cli.probalance.status_restrained", &[("nice", &nice_str)])
            } else if o.dry_run {
                cli_tr("cli.probalance.status_dry_run").to_string()
            } else {
                cli_tr("cli.probalance.status_unchanged").to_string()
            };
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.probalance.outcome_line",
                    &[
                        ("pid", &o.pid.to_string()),
                        ("process", &o.process_name),
                        ("status", &status),
                        ("note", &o.note),
                    ],
                )
            )
            .into_diagnostic()?;
        }
    } else if report.candidates.is_empty() {
        writeln!(out, "{}", cli_tr("cli.probalance.empty")).into_diagnostic()?;
    }

    Ok(())
}
