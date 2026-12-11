use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::{
    CoreBackend, CoreCommand, CoreEvent, PolicyDiffReport, PolicyScope, PolicyValidationReport,
};
use miette::{IntoDiagnostic, miette};

use crate::cli::{PolicyArgs, PolicySubcommand};
use crate::commands::{cleaner_category_label, resolve_cwd_path, risk_level_label, run_command};
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, cli_tr_plural_fmt, format_number, pad_display, write_json,
};

fn policy_scope_label(scope: PolicyScope) -> &'static str {
    match scope {
        PolicyScope::Machine => cli_tr("cli.policy.scope_machine"),
        PolicyScope::Repo => cli_tr("cli.policy.scope_repo"),
    }
}

/// Dispatches `broomie policy <validate|diff>`.
pub async fn run_policy(
    args: PolicyArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        PolicySubcommand::Validate { path, repo_root } => {
            run_policy_validate(path, repo_root, json, backend, out).await
        }
        PolicySubcommand::Diff { path, repo_root } => {
            run_policy_diff(path, repo_root, json, backend, out).await
        }
    }
}

async fn run_policy_validate(
    path: PathBuf,
    repo_root: Option<PathBuf>,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let resolved_path = resolve_cwd_path(path)?;
    let resolved_root = repo_root.map(resolve_cwd_path).transpose()?;

    let events = run_command(
        backend,
        CoreCommand::ValidatePolicyCode {
            path: resolved_path,
            repo_root: resolved_root,
        },
    )
    .await?;
    let report: PolicyValidationReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::PolicyCodeValidated(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "PolicyCodeValidated")],
                )
            )
        })?;

    if json {
        write_json(out, &report)?;
    } else {
        write_policy_validation_human(out, &report)?;
    }

    if !report.valid {
        let err_count = cli_tr_plural_fmt(
            "cli.unit.errors",
            report.errors.len(),
            &[("count", &format_number(report.errors.len()))],
        );
        return Err(CliExitError::findings(
            "policy_invalid",
            cli_tr_fmt("cli.policy.validate_failed", &[("errors", &err_count)]),
        )
        .into());
    }
    Ok(())
}

async fn run_policy_diff(
    path: PathBuf,
    repo_root: Option<PathBuf>,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let resolved_path = resolve_cwd_path(path)?;
    let resolved_root = repo_root.map(resolve_cwd_path).transpose()?;

    let events = run_command(
        backend,
        CoreCommand::DiffPolicyCode {
            path: resolved_path,
            repo_root: resolved_root,
        },
    )
    .await?;
    let report: PolicyDiffReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::PolicyCodeDiffed(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "PolicyCodeDiffed")],
                )
            )
        })?;

    if json {
        write_json(out, &report)?;
    } else {
        write_policy_diff_human(out, &report)?;
    }

    if !report.validation.valid {
        let err_count = cli_tr_plural_fmt(
            "cli.unit.errors",
            report.validation.errors.len(),
            &[("count", &format_number(report.validation.errors.len()))],
        );
        return Err(CliExitError::findings(
            "policy_invalid",
            cli_tr_fmt("cli.policy.diff_invalid", &[("errors", &err_count)]),
        )
        .into());
    }

    Ok(())
}

fn write_policy_validation_human(
    out: &mut dyn Write,
    report: &PolicyValidationReport,
) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.policy.validate_header",
            &[
                ("scope", policy_scope_label(report.scope)),
                ("path", &report.path.display().to_string()),
                (
                    "status",
                    cli_tr(if report.valid {
                        "cli.policy.status_valid"
                    } else {
                        "cli.policy.status_invalid"
                    }),
                ),
            ],
        )
    )
    .into_diagnostic()?;

    if let Some(ref eff) = report.effective {
        let cats: Vec<&str> = eff
            .effective_categories
            .iter()
            .copied()
            .map(cleaner_category_label)
            .collect();
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.policy.effective_summary",
                &[
                    ("version", &eff.version.to_string()),
                    ("risk", risk_level_label(eff.risk_ceiling)),
                    ("cats", &cats.join(", ")),
                ],
            )
        )
        .into_diagnostic()?;
    }

    for w in &report.warnings {
        writeln!(out, "  ! {w}").into_diagnostic()?;
    }
    for e in &report.errors {
        writeln!(out, "  x {e}").into_diagnostic()?;
    }
    Ok(())
}

fn write_policy_diff_human(out: &mut dyn Write, report: &PolicyDiffReport) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_plural_fmt(
            "cli.policy.diff_header",
            report.changes.len(),
            &[
                ("scope", policy_scope_label(report.scope)),
                ("path", &report.path.display().to_string()),
                ("count", &format_number(report.changes.len())),
            ],
        )
    )
    .into_diagnostic()?;

    if !report.has_changes || report.changes.is_empty() {
        writeln!(out, "{}", cli_tr("cli.policy.diff_none")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{} {} {}",
            pad_display(cli_tr("cli.policy.col_field"), 28),
            pad_display(cli_tr("cli.policy.col_current"), 24),
            cli_tr("cli.policy.col_proposed"),
        )
        .into_diagnostic()?;
        for change in &report.changes {
            writeln!(
                out,
                "{} {} {}",
                pad_display(&change.field, 28),
                pad_display(&change.current_value, 24),
                change.proposed_value,
            )
            .into_diagnostic()?;
        }
    }

    for w in &report.validation.warnings {
        writeln!(out, "  ! {w}").into_diagnostic()?;
    }
    for e in &report.validation.errors {
        writeln!(out, "  x {e}").into_diagnostic()?;
    }
    Ok(())
}
