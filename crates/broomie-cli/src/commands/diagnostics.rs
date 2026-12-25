use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use broomie_core::{
    BreadcrumbKind, BreadcrumbStore, CoreBackend, CoreCommand, CoreEvent, DiagnosticEnvironment,
    DiagnosticLevel, current_build_target, current_git_sha, current_session_id,
    diagnostic_reports_dir, format_bundle_report, global_breadcrumbs, redact_diagnostic_text,
    save_diagnostic_report_to_dir,
};
use broomie_i18n::format_datetime_secs;
use miette::{IntoDiagnostic, miette};
use serde::Serialize;

use crate::cli::{DiagnosticsArgs, DiagnosticsSubcommand};
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command};
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, cli_tr_plural_fmt, current_cli_lang, format_number,
    pad_display, write_json,
};

#[derive(Debug, Clone, Serialize)]
struct DiagnosticsClearOutput {
    dry_run: bool,
    cleared: bool,
}

#[derive(Debug, Clone, Serialize)]
struct DiagnosticsBundleOutput {
    saved_path: PathBuf,
    entry_count: usize,
    bytes_written: usize,
    report: String,
}

/// Dispatches `broomie diagnostics <list|clear|bundle>`.
pub async fn run_diagnostics(
    args: DiagnosticsArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        DiagnosticsSubcommand::List { limit, level } => {
            run_diagnostics_list(limit, level, json, backend, out).await
        }
        DiagnosticsSubcommand::Clear { dry_run, yes } => {
            run_diagnostics_clear(dry_run, yes, json, backend, confirm, out).await
        }
        DiagnosticsSubcommand::Bundle {
            out: out_path,
            limit,
        } => run_diagnostics_bundle(out_path, limit, json, backend, out).await,
    }
}

fn parse_level_filter(raw: &str) -> miette::Result<DiagnosticLevel> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "error" | "err" => Ok(DiagnosticLevel::Error),
        "warn" | "warning" => Ok(DiagnosticLevel::Warn),
        "info" => Ok(DiagnosticLevel::Info),
        other => Err(CliExitError::usage(
            "invalid_diagnostic_level",
            cli_tr_fmt("cli.diagnostics.invalid_level", &[("value", other)]),
        )
        .into()),
    }
}

async fn fetch_diagnostic_logs(
    backend: &Arc<dyn CoreBackend>,
    limit: usize,
) -> miette::Result<Vec<broomie_core::DiagnosticEntry>> {
    let events = run_command(backend, CoreCommand::ListDiagnosticLogs { limit }).await?;
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::DiagnosticLogsReady(list) => Some(list),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "DiagnosticLogsReady")],
                )
            )
        })
}

async fn run_diagnostics_list(
    limit: usize,
    level: Option<String>,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let mut entries = fetch_diagnostic_logs(backend, limit).await?;
    if let Some(ref raw_level) = level {
        let target = parse_level_filter(raw_level)?;
        entries.retain(|e| e.level == target);
    }

    if json {
        return write_json(out, &entries);
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.diagnostics.list_title",
            &[("count", &format_number(entries.len()))],
        )
    )
    .into_diagnostic()?;
    if entries.is_empty() {
        writeln!(out, "{}", cli_tr("cli.diagnostics.empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {} {} {}",
        pad_display(cli_tr("cli.diagnostics.col_timestamp"), 24),
        pad_display(cli_tr("cli.diagnostics.col_level"), 7),
        pad_display(cli_tr("cli.diagnostics.col_source"), 24),
        cli_tr("cli.diagnostics.col_message"),
    )
    .into_diagnostic()?;
    let lang = current_cli_lang();
    for entry in &entries {
        writeln!(
            out,
            "{} {:<7} {} {}",
            pad_display(&format_datetime_secs(lang, entry.timestamp), 24),
            entry.level,
            pad_display(&entry.source, 24),
            entry.message
        )
        .into_diagnostic()?;
    }
    Ok(())
}

async fn run_diagnostics_clear(
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if !dry_run && !yes {
        let prompt = cli_tr("cli.diagnostics.clear_prompt");
        if !confirm.confirm_action(prompt, cli_tr("cli.diagnostics.clear_action"))? {
            return Err(CliExitError::cancelled(cli_tr("cli.diagnostics.clear_aborted")).into());
        }
    }

    if !dry_run {
        let _ = run_command(
            backend,
            CoreCommand::ClearDiagnosticLogs {
                cleared_after: None,
            },
        )
        .await?;
    }

    let payload = DiagnosticsClearOutput {
        dry_run,
        cleared: !dry_run,
    };
    if json {
        return write_json(out, &payload);
    }
    if dry_run {
        writeln!(out, "{}", cli_tr("cli.diagnostics.clear_dry_run")).into_diagnostic()?;
    } else {
        writeln!(out, "{}", cli_tr("cli.diagnostics.cleared")).into_diagnostic()?;
    }
    Ok(())
}

fn write_bundle_file_atomic(dest: &Path, report: &str) -> miette::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(dest)
        && meta.file_type().is_symlink()
    {
        return Err(miette!(
            "{}",
            cli_tr_fmt(
                "cli.diagnostics.refuse_symlink",
                &[("path", &dest.display().to_string())],
            )
        ));
    }
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).into_diagnostic()?;
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        dest.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("diagnostic-bundle.md"),
        std::process::id()
    );
    let tmp_path = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join(tmp_name);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path).into_diagnostic()?;
    file.write_all(report.as_bytes()).into_diagnostic()?;
    file.flush().into_diagnostic()?;
    file.sync_all().into_diagnostic()?;
    drop(file);
    std::fs::rename(&tmp_path, dest).into_diagnostic()?;
    Ok(())
}

async fn run_diagnostics_bundle(
    out_path: Option<PathBuf>,
    limit: usize,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let entries = fetch_diagnostic_logs(backend, limit).await?;
    let refs: Vec<&_> = entries.iter().collect();
    let profile = backend.profile();
    let cfg = backend.config();
    let paths = backend.paths();
    let (macos_signing_mode, tcc_fda_status) =
        if matches!(profile.os, broomie_core::platform::OsKind::MacOs { .. }) {
            let signing = broomie_core::inspect_current_app_signature().map(|info| {
                crate::commands::permissions::signing_mode_label(&info.kind).to_string()
            });
            let perms = broomie_core::platform::permissions::probe_system_permissions(
                &profile, &paths, false, false, None, cfg.lang,
            );
            let fda = perms
                .entry(broomie_core::platform::permissions::PermissionId::FullDiskAccess)
                .map(|entry| format!("{:?}", entry.status));
            (signing, fda)
        } else {
            (None, None)
        };
    let env = DiagnosticEnvironment {
        ui_frontend: "CLI".to_string(),
        build_id: broomie_core::daemon::build_id().to_string(),
        git_sha: current_git_sha(),
        build_target: current_build_target(),
        session_id: current_session_id().to_string(),
        schema_version: broomie_core::storage::LATEST_SCHEMA_VERSION,
        runtime_mode: format!("{:?}", backend.runtime_info().mode),
        install_source: "Cli".to_string(),
        macos_signing_mode,
        tcc_fda_status,
        ui_mode: format!("{:?}", cfg.ui_mode),
        active_view: "cli diagnostics bundle".to_string(),
        locale: format!("{:?}", cfg.lang),
        breadcrumbs: global_breadcrumbs()
            .snapshot()
            .into_iter()
            .rev()
            .take(15)
            .collect(),
    };

    let filter_summary = format!("limit={limit}");
    let raw = format_bundle_report(&refs, &profile, Some(&env), Some(&filter_summary));
    let redacted = redact_diagnostic_text(&raw, true);

    let now = BreadcrumbStore::new(1)
        .record(BreadcrumbKind::Action, "diagnostics.bundle")
        .timestamp;

    let saved_path = match out_path {
        Some(raw_dest) => {
            let resolved = resolve_cwd_path(raw_dest)?;
            if resolved.is_dir() {
                save_diagnostic_report_to_dir(&resolved, &redacted, now).into_diagnostic()?
            } else {
                write_bundle_file_atomic(&resolved, &redacted)?;
                resolved
            }
        }
        None => {
            let dir = diagnostic_reports_dir(&paths);
            save_diagnostic_report_to_dir(&dir, &redacted, now).into_diagnostic()?
        }
    };

    let bytes_written = redacted.len();
    let entry_count = entries.len();
    let payload = DiagnosticsBundleOutput {
        saved_path,
        entry_count,
        bytes_written,
        report: redacted,
    };

    if json {
        return write_json(out, &payload);
    }

    let entries_str = cli_tr_plural_fmt("cli.unit.entries", payload.entry_count, &[]);
    let bytes_str = cli_tr_plural_fmt("cli.unit.bytes", payload.bytes_written, &[]);
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.diagnostics.bundle_saved",
            &[
                ("entries", &entries_str),
                ("bytes", &bytes_str),
                ("path", &payload.saved_path.display().to_string()),
            ],
        )
    )
    .into_diagnostic()?;
    Ok(())
}
