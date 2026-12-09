use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::cleaners::{CleanerMlImportReport, Winapp2ImportReport};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};
use serde::Serialize;

use crate::cli::{RulesArgs, RulesSubcommand};
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command};
use crate::output::{CliExitError, pad_display, write_json};

#[derive(Debug, Clone, Serialize)]
struct CommunityRuleInstalledOutput {
    path: PathBuf,
    rule_id: String,
    warnings: Vec<String>,
    dry_run: bool,
}

/// Dispatches `broomie rules <import-cleanerml|install>`.
pub async fn run_rules(
    args: RulesArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        RulesSubcommand::ImportCleanerml { xml_file } => {
            run_import_cleanerml(xml_file, json, backend, out).await
        }
        RulesSubcommand::Install {
            toml_file,
            dry_run,
            yes,
        } => run_install_rule(toml_file, dry_run, yes, json, backend, confirm, out).await,
        RulesSubcommand::ImportWinapp2 {
            ini_file,
            sha256,
            dry_run,
            yes,
        } => run_import_winapp2(ini_file, sha256, dry_run, yes, json, backend, confirm, out).await,
    }
}

async fn run_import_cleanerml(
    xml_file: PathBuf,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let resolved = resolve_cwd_path(xml_file)?;
    let xml = std::fs::read_to_string(&resolved).into_diagnostic()?;
    let source_label = resolved
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| resolved.display().to_string());

    let events = run_command(
        backend,
        CoreCommand::ImportCleanerMlXml { source_label, xml },
    )
    .await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::CleanerMlImported(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit CleanerMlImported event"))?;

    if json {
        return write_json(out, &report);
    }

    write_cleanerml_human(out, &report)
}

async fn run_install_rule(
    toml_file: PathBuf,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let resolved = resolve_cwd_path(toml_file)?;
    let raw_toml = std::fs::read_to_string(&resolved).into_diagnostic()?;
    let filename = resolved
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string)
        .ok_or_else(|| {
            miette!(
                "rule pack path '{}' has no valid UTF-8 filename",
                resolved.display()
            )
        })?;

    if !dry_run && !yes {
        let prompt = format!("Validate and install community rule pack `{filename}`?");
        if !confirm.confirm_action(&prompt, "community rule install")? {
            return Err(CliExitError::cancelled("community rule install aborted by user").into());
        }
    }

    let events = run_command(
        backend,
        CoreCommand::InstallCommunityRulePack {
            filename,
            raw_toml,
            dry_run,
        },
    )
    .await?;
    let installed = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::CommunityRuleInstalled {
                path,
                rule_id,
                warnings,
                dry_run,
            } => Some(CommunityRuleInstalledOutput {
                path,
                rule_id,
                warnings,
                dry_run,
            }),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit CommunityRuleInstalled event"))?;

    if json {
        return write_json(out, &installed);
    }

    let mode_tag = if installed.dry_run { " [DRY-RUN]" } else { "" };
    writeln!(
        out,
        "Community Rule Pack{mode_tag}: {} -> {}",
        installed.rule_id,
        installed.path.display()
    )
    .into_diagnostic()?;
    if installed.warnings.is_empty() {
        writeln!(out, "Lint Warnings: 0").into_diagnostic()?;
    } else {
        writeln!(out, "Lint Warnings ({}):", installed.warnings.len()).into_diagnostic()?;
        for w in &installed.warnings {
            writeln!(out, "  - {w}").into_diagnostic()?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_import_winapp2(
    ini_file: PathBuf,
    expected_sha256: Option<String>,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let resolved = resolve_cwd_path(ini_file)?;
    let ini_content = std::fs::read_to_string(&resolved).into_diagnostic()?;
    let source_label = resolved
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| resolved.display().to_string());

    if !dry_run && !yes {
        let prompt =
            format!("Transpile, lint, and install Winapp2.ini rule pack `{source_label}`?");
        if !confirm.confirm_action(&prompt, "winapp2 import")? {
            return Err(CliExitError::cancelled("winapp2 import aborted by user").into());
        }
    }

    let events = run_command(
        backend,
        CoreCommand::ImportWinapp2Ini {
            source_label,
            ini_content,
            expected_sha256,
            dry_run,
        },
    )
    .await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::Winapp2ImportReady(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit Winapp2ImportReady event"))?;

    if json {
        return write_json(out, &report);
    }

    write_winapp2_human(out, &report, dry_run)
}

fn write_winapp2_human(
    out: &mut dyn Write,
    report: &Winapp2ImportReport,
    dry_run: bool,
) -> miette::Result<()> {
    let mode_tag = if dry_run { " [DRY-RUN]" } else { "" };
    writeln!(
        out,
        "Winapp2.ini Import ({}){mode_tag}: rules={}, skipped_regkeys={}, warnings={}, rejected={}",
        report.source_label,
        report.imported_rules.len(),
        report.skipped_regkeys_count,
        report.warnings.len(),
        report.rejected_entries.len()
    )
    .into_diagnostic()?;
    writeln!(out, "  sha256: {}", report.sha256).into_diagnostic()?;

    if report.imported_rules.is_empty() {
        writeln!(out, "(no valid rules imported)").into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{:<30} {:<24} {:<10} {:>7}",
            "RULE ID", "NAME", "RISK", "TARGETS"
        )
        .into_diagnostic()?;
        for rule in &report.imported_rules {
            writeln!(
                out,
                "{} {} {:<10} {:>7}",
                pad_display(&rule.id, 30),
                pad_display(&rule.name, 24),
                format!("{:?}", rule.risk),
                rule.targets.len()
            )
            .into_diagnostic()?;
        }
    }

    if !report.warnings.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "== Lint Warnings ({}) ==", report.warnings.len()).into_diagnostic()?;
        for w in &report.warnings {
            writeln!(out, "  - {w}").into_diagnostic()?;
        }
    }

    if !report.rejected_entries.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "== Rejected Patterns / Entries ({}) ==",
            report.rejected_entries.len()
        )
        .into_diagnostic()?;
        for rej in &report.rejected_entries {
            writeln!(out, "  - {rej}").into_diagnostic()?;
        }
    }

    Ok(())
}

pub(crate) fn write_cleanerml_human(
    out: &mut dyn Write,
    report: &CleanerMlImportReport,
) -> miette::Result<()> {
    writeln!(
        out,
        "CleanerML Import ({}): parsed={}, warnings={}, rejected={}",
        report.source_label,
        report.imported_rules.len(),
        report.warnings.len(),
        report.rejected_entries.len()
    )
    .into_diagnostic()?;

    if report.imported_rules.is_empty() {
        writeln!(out, "(no valid rules imported)").into_diagnostic()?;
    } else {
        writeln!(out, "{:<28} {:<24} {:>7}", "RULE ID", "NAME", "TARGETS").into_diagnostic()?;
        for rule in &report.imported_rules {
            writeln!(
                out,
                "{} {} {:>7}",
                pad_display(&rule.id, 28),
                pad_display(&rule.name, 24),
                rule.targets.len()
            )
            .into_diagnostic()?;
        }
    }

    if !report.warnings.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "== Lint Warnings ({}) ==", report.warnings.len()).into_diagnostic()?;
        for w in &report.warnings {
            writeln!(out, "  - {w}").into_diagnostic()?;
        }
    }

    if !report.rejected_entries.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "== Rejected Patterns / Entries ({}) ==",
            report.rejected_entries.len()
        )
        .into_diagnostic()?;
        for rej in &report.rejected_entries {
            writeln!(out, "  - {rej}").into_diagnostic()?;
        }
    }

    Ok(())
}
