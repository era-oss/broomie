use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::cleaners::{CleanerMlImportReport, Winapp2ImportReport};
use broomie_core::{CommunityRulePackSyncReport, CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};
use serde::Serialize;

use crate::cli::{RulesArgs, RulesRepoSubcommand, RulesSubcommand};
use crate::commands::{ConfirmPolicy, resolve_cwd_path, risk_level_label, run_command};
use crate::output::{CliExitError, cli_tr, cli_tr_fmt, format_number, pad_display, write_json};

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
            trim_installed,
            yes,
        } => {
            run_import_winapp2(
                ini_file,
                sha256,
                dry_run,
                trim_installed,
                yes,
                json,
                backend,
                confirm,
                out,
            )
            .await
        }
        RulesSubcommand::Repo(repo_args) => match repo_args.command {
            RulesRepoSubcommand::Sync {
                source,
                pubkey,
                dry_run,
            } => run_rules_repo_sync(source, pubkey, dry_run, json, backend, out).await,
        },
    }
}

async fn run_rules_repo_sync(
    source: String,
    pinned_pubkey_hex: Option<String>,
    dry_run: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let trimmed = source.trim();
    let resolved_source = if !trimmed.is_empty()
        && !trimmed.starts_with("https://")
        && !trimmed.starts_with("http://")
    {
        resolve_cwd_path(PathBuf::from(trimmed))?
            .to_string_lossy()
            .into_owned()
    } else {
        source
    };

    let events = run_command(
        backend,
        CoreCommand::SyncCommunityRulePack {
            source: resolved_source,
            pinned_pubkey_hex,
            dry_run,
        },
    )
    .await?;
    let report: CommunityRulePackSyncReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::CommunityRulePackSynced(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "CommunityRulePackSynced")],
                )
            )
        })?;

    if json {
        return write_json(out, &report);
    }

    write_rules_repo_sync_human(out, &report)
}

fn write_rules_repo_sync_human(
    out: &mut dyn Write,
    report: &CommunityRulePackSyncReport,
) -> miette::Result<()> {
    let mode_tag = if report.dry_run {
        cli_tr("cli.common.dry_run_tag")
    } else {
        ""
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.rules.repo_sync_header",
            &[
                ("mode_tag", mode_tag),
                ("id", &report.manifest.id),
                ("name", &report.manifest.name),
                ("version", &report.manifest.version),
                ("rules", &format_number(report.rules_installed)),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.rules.repo_sync_verify",
            &[
                ("author", &report.manifest.author),
                ("license", &report.manifest.license),
                ("sha256", &report.manifest.sha256),
            ],
        )
    )
    .into_diagnostic()?;
    if let Some(ref path) = report.installed_path {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.rules.repo_sync_installed",
                &[("path", &path.display().to_string())],
            )
        )
        .into_diagnostic()?;
    } else if report.dry_run {
        writeln!(out, "{}", cli_tr("cli.rules.repo_sync_dry_run")).into_diagnostic()?;
    }
    if !report.warnings.is_empty() {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.rules.warnings_heading",
                &[("count", &format_number(report.warnings.len()))],
            )
        )
        .into_diagnostic()?;
        for w in &report.warnings {
            writeln!(out, "  - {w}").into_diagnostic()?;
        }
    }
    Ok(())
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "CleanerMlImported")],
                )
            )
        })?;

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
                "{}",
                cli_tr_fmt(
                    "cli.rules.invalid_utf8_filename",
                    &[("path", &resolved.display().to_string())],
                )
            )
        })?;

    if !dry_run && !yes {
        let prompt = cli_tr_fmt("cli.rules.install_prompt", &[("filename", &filename)]);
        if !confirm.confirm_action(&prompt, cli_tr("cli.rules.install_action"))? {
            return Err(CliExitError::cancelled(cli_tr("cli.rules.install_aborted")).into());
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "CommunityRuleInstalled")],
                )
            )
        })?;

    if json {
        return write_json(out, &installed);
    }

    let mode_tag = if installed.dry_run {
        cli_tr("cli.common.dry_run_tag")
    } else {
        ""
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.rules.community_installed",
            &[
                ("mode_tag", mode_tag),
                ("rule_id", &installed.rule_id),
                ("path", &installed.path.display().to_string()),
            ],
        )
    )
    .into_diagnostic()?;
    if installed.warnings.is_empty() {
        writeln!(out, "{}", cli_tr("cli.rules.lint_warnings_zero")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.rules.lint_warnings_count",
                &[("count", &format_number(installed.warnings.len()))],
            )
        )
        .into_diagnostic()?;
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
    trim_installed: bool,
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
        let prompt = cli_tr_fmt("cli.rules.winapp2_prompt", &[("label", &source_label)]);
        if !confirm.confirm_action(&prompt, cli_tr("cli.rules.winapp2_action"))? {
            return Err(CliExitError::cancelled(cli_tr("cli.rules.winapp2_aborted")).into());
        }
    }

    let events = run_command(
        backend,
        CoreCommand::ImportWinapp2Ini {
            source_label,
            ini_content,
            expected_sha256,
            dry_run,
            trim_installed,
        },
    )
    .await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::Winapp2ImportReady(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "Winapp2ImportReady")],
                )
            )
        })?;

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
    let mode_tag = if dry_run {
        cli_tr("cli.common.dry_run_tag")
    } else {
        ""
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.rules.winapp2_header",
            &[
                ("source", &report.source_label),
                ("mode_tag", mode_tag),
                ("rules", &format_number(report.imported_rules.len())),
                ("skipped", &format_number(report.skipped_regkeys_count)),
                ("warnings", &format_number(report.warnings.len())),
                ("rejected", &format_number(report.rejected_entries.len())),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(out, "  sha256: {}", report.sha256).into_diagnostic()?;
    if report.trimmed_not_installed_count > 0 {
        writeln!(
            out,
            "  {}",
            cli_tr_fmt(
                "cli.rules.winapp2_trimmed",
                &[("count", &format_number(report.trimmed_not_installed_count))],
            )
        )
        .into_diagnostic()?;
    }

    if report.imported_rules.is_empty() {
        writeln!(out, "{}", cli_tr("cli.rules.empty_imported")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{} {} {} {:>7}",
            pad_display(cli_tr("cli.rules.col_rule_id"), 30),
            pad_display(cli_tr("cli.rules.col_name"), 24),
            pad_display(cli_tr("cli.rules.col_risk"), 10),
            cli_tr("cli.rules.col_targets"),
        )
        .into_diagnostic()?;
        for rule in &report.imported_rules {
            writeln!(
                out,
                "{} {} {} {:>7}",
                pad_display(&rule.id, 30),
                pad_display(&rule.name, 24),
                pad_display(risk_level_label(rule.risk), 10),
                format_number(rule.targets.len())
            )
            .into_diagnostic()?;
        }
    }

    if !report.warnings.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.rules.warnings_heading",
                &[("count", &format_number(report.warnings.len()))],
            )
        )
        .into_diagnostic()?;
        for w in &report.warnings {
            writeln!(out, "  - {w}").into_diagnostic()?;
        }
    }

    if !report.rejected_entries.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.rules.rejected_heading",
                &[("count", &format_number(report.rejected_entries.len()))],
            )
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
        "{}",
        cli_tr_fmt(
            "cli.rules.cleanerml_header",
            &[
                ("source", &report.source_label),
                ("parsed", &format_number(report.imported_rules.len())),
                ("warnings", &format_number(report.warnings.len())),
                ("rejected", &format_number(report.rejected_entries.len())),
            ],
        )
    )
    .into_diagnostic()?;

    if report.imported_rules.is_empty() {
        writeln!(out, "{}", cli_tr("cli.rules.empty_imported")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{} {} {:>7}",
            pad_display(cli_tr("cli.rules.col_rule_id"), 28),
            pad_display(cli_tr("cli.rules.col_name"), 24),
            cli_tr("cli.rules.col_targets"),
        )
        .into_diagnostic()?;
        for rule in &report.imported_rules {
            writeln!(
                out,
                "{} {} {:>7}",
                pad_display(&rule.id, 28),
                pad_display(&rule.name, 24),
                format_number(rule.targets.len())
            )
            .into_diagnostic()?;
        }
    }

    if !report.warnings.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.rules.warnings_heading",
                &[("count", &format_number(report.warnings.len()))],
            )
        )
        .into_diagnostic()?;
        for w in &report.warnings {
            writeln!(out, "  - {w}").into_diagnostic()?;
        }
    }

    if !report.rejected_entries.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.rules.rejected_heading",
                &[("count", &format_number(report.rejected_entries.len()))],
            )
        )
        .into_diagnostic()?;
        for rej in &report.rejected_entries {
            writeln!(out, "  - {rej}").into_diagnostic()?;
        }
    }

    Ok(())
}
