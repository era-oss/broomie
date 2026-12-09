use std::io::Write;
use std::sync::Arc;

use broomie_core::monitor::ProBalancePassReport;
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};

use crate::cli::ProbalanceArgs;
use crate::commands::{ConfirmPolicy, run_command};
use crate::output::{CliExitError, pad_display, write_json};

/// Runs `broomie probalance [--dry-run] [-y]`.
pub async fn run_probalance(
    args: ProbalanceArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if !args.dry_run && !args.yes {
        let prompt = "Run a live ProBalance-Lite CPU/nice restraint pass against sustained background CPU hogs?";
        if !confirm.confirm_action(prompt, "ProBalance restraint pass")? {
            return Err(
                CliExitError::cancelled("ProBalance restraint pass aborted by user").into(),
            );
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
        .ok_or_else(|| miette!("backend did not emit ProBalancePassReady event"))?;

    if json {
        return write_json(out, &report);
    }

    write_probalance_human(out, &report)
}

fn write_probalance_human(
    out: &mut dyn Write,
    report: &ProBalancePassReport,
) -> miette::Result<()> {
    let mode_tag = if report.dry_run { " [DRY-RUN]" } else { "" };
    writeln!(
        out,
        "ProBalance-Lite Pass{mode_tag} (enabled: {}, candidates: {}, outcomes: {}, skipped_protected: {})",
        report.enabled,
        report.candidates.len(),
        report.outcomes.len(),
        report.skipped_protected_count
    )
    .into_diagnostic()?;

    if !report.candidates.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{:>8}  {:<24} {:>7}  {:>6}  {:>5}  REASON",
            "PID", "PROCESS", "CPU%", "SUST_S", "NICE"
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
        writeln!(out, "== Outcomes ==").into_diagnostic()?;
        for o in &report.outcomes {
            let status = if o.applied {
                format!(
                    "restrained nice={}",
                    o.applied_nice
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "-".to_string())
                )
            } else if o.dry_run {
                "dry-run".to_string()
            } else {
                "unchanged".to_string()
            };
            writeln!(
                out,
                "  pid={} {} [{}]: {}",
                o.pid, o.process_name, status, o.note
            )
            .into_diagnostic()?;
        }
    } else if report.candidates.is_empty() {
        writeln!(out, "(no sustained CPU hogs requiring restraint detected)").into_diagnostic()?;
    }

    Ok(())
}
