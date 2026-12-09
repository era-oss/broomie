use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::analyzer::{
    AppRemnant, AppSource, BrowserExtensionInfo, ConfigReference, InstallDiffReport,
    InstallSnapshot, InstalledApp, OrphanedAppEntry, RemnantConfidence, StartupEntry,
    official_uninstaller_warning,
};
use broomie_core::cleaners::privacy::{
    FileMetadataReport, MetadataScrubResult, OsTraceEntry, os_traces_to_clean_items,
};
use broomie_core::cleaners::{CleanItem, DomainStorageEntry};
use broomie_core::platform::VolumeSanitizationProfile;
use broomie_core::storage::InstallTraceRecord;
use broomie_core::{
    CleanSummary, CoreBackend, CoreCommand, CoreEvent, DeletionMode, clean_item_from_remnant,
};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::{
    ExtensionsArgs, ExtensionsSubcommand, PrivacyArgs, PrivacySubcommand, SanitizeArgs,
    SanitizeSubcommand, ScrubArgs, StartupArgs, StartupSubcommand, UninstallArgs,
    UninstallSubcommand, UninstallTraceSubcommand,
};
use crate::commands::scan_clean::{
    ensure_clean_did_not_fail_all, evaluate_dry_run_with_safety, extract_clean_summary,
    write_clean_human,
};
use crate::commands::{ConfirmPolicy, load_paths_from_source, resolve_cwd_path, run_command};
use crate::output::{CliExitError, format_bytes, pad_display, write_json};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupUpdatedOutput {
    pub id: String,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UninstallerListOutput {
    pub apps: Vec<InstalledApp>,
    pub remnants: Vec<AppRemnant>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UninstallOutput {
    #[serde(flatten)]
    pub summary: CleanSummary,
    pub official_warning: Option<String>,
    pub config_refs: Vec<ConfigReference>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemnantCleanOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app: Option<InstalledApp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<PathBuf>,
    pub remnants: Vec<AppRemnant>,
    #[serde(flatten)]
    pub summary: CleanSummary,
}

pub async fn run_startup(
    args: StartupArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        StartupSubcommand::List => {
            let entries = fetch_startup_entries(backend).await?;
            if json {
                return write_json(out, &entries);
            }
            write_startup_human(out, &entries)
        }
        StartupSubcommand::Enable { id, dry_run, yes } => {
            set_startup_state(id, true, dry_run, yes, json, backend, confirm, out).await
        }
        StartupSubcommand::Disable { id, dry_run, yes } => {
            set_startup_state(id, false, dry_run, yes, json, backend, confirm, out).await
        }
    }
}

async fn fetch_startup_entries(
    backend: &Arc<dyn CoreBackend>,
) -> miette::Result<Vec<StartupEntry>> {
    let events = run_command(backend, CoreCommand::ListStartup).await?;
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::StartupListReady(entries) => Some(entries),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit StartupListReady event"))
}

#[allow(clippy::too_many_arguments)]
async fn set_startup_state(
    id: String,
    enabled: bool,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let entries = fetch_startup_entries(backend).await?;
    let entry = entries
        .iter()
        .find(|e| e.id == id)
        .or_else(|| entries.iter().find(|e| e.id.eq_ignore_ascii_case(&id)))
        .or_else(|| entries.iter().find(|e| e.name.eq_ignore_ascii_case(&id)))
        .cloned()
        .ok_or_else(|| {
            CliExitError::not_found(
                "startup_entry_not_found",
                format!("startup entry '{id}' not found"),
            )
        })?;

    if dry_run {
        if json {
            return write_json(
                out,
                &StartupUpdatedOutput {
                    id: entry.id,
                    enabled,
                    dry_run: true,
                },
            );
        }
        let target_state = if enabled { "enabled" } else { "disabled" };
        writeln!(
            out,
            "Dry-run preview: startup entry '{}' would be {}.",
            entry.id, target_state
        )
        .into_diagnostic()?;
        return Ok(());
    }

    let action_label = if enabled { "Enable" } else { "Disable" };
    let scope_label = if enabled {
        "startup enable"
    } else {
        "startup disable"
    };
    if !yes
        && !confirm.confirm_optional_non_tty(
            &format!(
                "{action_label} startup entry '{}' ({})?",
                entry.name, entry.id
            ),
            scope_label,
        )?
    {
        return Err(CliExitError::cancelled(format!("{scope_label} aborted by user")).into());
    }

    let events = run_command(backend, CoreCommand::SetStartupEnabled { entry, enabled }).await?;

    let (updated_id, updated_enabled) = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::StartupUpdated { id, enabled } => Some((id, enabled)),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit StartupUpdated event"))?;

    if json {
        return write_json(
            out,
            &StartupUpdatedOutput {
                id: updated_id,
                enabled: updated_enabled,
                dry_run: false,
            },
        );
    }

    writeln!(
        out,
        "Startup entry '{updated_id}' is now {}.",
        if updated_enabled {
            "enabled"
        } else {
            "disabled"
        }
    )
    .into_diagnostic()?;
    Ok(())
}

pub async fn run_uninstall(
    args: UninstallArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if let Some(sub) = args.command {
        return match sub {
            UninstallSubcommand::Trace(trace_args) => {
                run_uninstall_trace(trace_args.command, json, backend, out).await
            }
        };
    }

    if args.orphans {
        let events = run_command(backend, CoreCommand::ScanOrphanedAppData).await?;
        let mut entries = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::OrphanedAppDataReady(entries) => Some(entries),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit OrphanedAppDataReady event"))?;

        if let Some(ref filter) = args.app {
            let needle = filter.to_ascii_lowercase();
            entries.retain(|e| {
                e.app_guess.to_ascii_lowercase().contains(&needle)
                    || e.id.to_ascii_lowercase().contains(&needle)
                    || e.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            });
        }

        if json {
            return write_json(out, &entries);
        }
        return write_orphaned_app_data_human(out, &entries);
    }

    if args.reset {
        let app_identifier = args
            .app
            .ok_or_else(|| miette!("--reset requires an application name or identifier"))?;
        return run_app_factory_reset(
            app_identifier,
            args.dry_run,
            args.yes,
            json,
            backend,
            confirm,
            out,
        )
        .await;
    }

    if let Some(raw_target) = args.force {
        let target = resolve_cwd_path(raw_target)?;
        return run_forced_uninstall(target, args.dry_run, args.yes, json, backend, confirm, out)
            .await;
    }

    let Some(app_identifier) = args.app else {
        let events =
            run_command(backend, CoreCommand::FindAppRemnants { app_filter: None }).await?;
        let (apps, remnants) = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::UninstallerReady { apps, remnants } => Some((apps, remnants)),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit UninstallerReady event"))?;

        let output = UninstallerListOutput { apps, remnants };
        if json {
            return write_json(out, &output);
        }
        return write_uninstaller_list_human(out, &output);
    };

    let mode = if args.dry_run {
        DeletionMode::DryRun
    } else {
        DeletionMode::Trash
    };

    if official_uninstaller_warning(&app_identifier, Some(&app_identifier)).is_none() {
        let probe_events = run_command(
            backend,
            CoreCommand::FindAppRemnants {
                app_filter: Some(app_identifier.clone()),
            },
        )
        .await?;
        let (apps, remnants) = probe_events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::UninstallerReady { apps, remnants } => Some((apps, remnants)),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit UninstallerReady event"))?;

        let has_matching_app = !args.remnants_only
            && apps.iter().any(|a| {
                a.identifier.eq_ignore_ascii_case(&app_identifier)
                    || a.name.eq_ignore_ascii_case(&app_identifier)
            });

        if !has_matching_app && remnants.is_empty() {
            if json {
                return write_json(
                    out,
                    &UninstallOutput {
                        summary: CleanSummary {
                            session_id: String::new(),
                            mode,
                            freed_bytes: 0,
                            succeeded_count: 0,
                            failed_count: 0,
                            skipped_count: 0,
                            outcomes: Vec::new(),
                        },
                        official_warning: None,
                        config_refs: Vec::new(),
                    },
                );
            }
            writeln!(
                out,
                "No matching app or remnants found for '{app_identifier}'."
            )
            .into_diagnostic()?;
            return Ok(());
        }
    }

    if mode != DeletionMode::DryRun && !args.yes {
        let scope = match (args.remnants_only, args.keep_data) {
            (true, true) => "remnants only, keeping personal data",
            (true, false) => "remnants only",
            (false, true) => "application and remnants, keeping personal data",
            (false, false) => "application and remnants",
        };
        let prompt = format!("Proceed to uninstall '{app_identifier}' ({scope})?");
        if !confirm.confirm_destructive(&prompt, mode)? {
            return Err(CliExitError::cancelled("uninstall aborted by user").into());
        }
    }

    let events = run_command(
        backend,
        CoreCommand::UninstallApp {
            app_identifier,
            remnants_only: args.remnants_only,
            mode,
            keep_data: args.keep_data,
            selected_remnant_paths: None,
        },
    )
    .await?;

    let mut summary: Option<CleanSummary> = None;
    let mut config_refs: Vec<ConfigReference> = Vec::new();
    let mut official_warning: Option<String> = None;

    for ev in events {
        match ev {
            CoreEvent::CleanCompleted(s) => summary = Some(s),
            CoreEvent::UninstallConfigRefsReady {
                refs,
                official_warning: warning,
                ..
            } => {
                config_refs = refs;
                official_warning = warning;
            }
            _ => {}
        }
    }

    let summary = summary.ok_or_else(|| miette!("backend did not emit CleanCompleted event"))?;

    if json {
        write_json(
            out,
            &UninstallOutput {
                summary: summary.clone(),
                official_warning,
                config_refs,
            },
        )?;
        return ensure_clean_did_not_fail_all(&summary);
    }

    if let Some(ref warning) = official_warning {
        writeln!(out, "WARNING: {warning}").into_diagnostic()?;
    }

    writeln!(
        out,
        "Uninstall Summary (session: {}, mode: {:?}, freed: {}, succeeded: {}, skipped: {}, failed: {})",
        summary.session_id,
        summary.mode,
        format_bytes(summary.freed_bytes),
        summary.succeeded_count,
        summary.skipped_count,
        summary.failed_count
    )
    .into_diagnostic()?;

    for o in &summary.outcomes {
        let err_suffix = o
            .error
            .as_deref()
            .map(|e| format!(" ({e})"))
            .unwrap_or_default();
        writeln!(
            out,
            "  [{:<7}] {:>10}  {} -> {}{}",
            o.outcome,
            format_bytes(o.size_bytes),
            o.item_id,
            o.path.display(),
            err_suffix
        )
        .into_diagnostic()?;
    }

    if !config_refs.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "== Post-Uninstall Config References ({}) ==",
            config_refs.len()
        )
        .into_diagnostic()?;
        for r in &config_refs {
            writeln!(
                out,
                "  {}:{} (matched: {})",
                r.file.display(),
                r.line,
                r.matched_token
            )
            .into_diagnostic()?;
        }
    }

    ensure_clean_did_not_fail_all(&summary)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InstallTraceDeletedOutput {
    id: String,
    deleted: bool,
}

async fn run_uninstall_trace(
    cmd: UninstallTraceSubcommand,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match cmd {
        UninstallTraceSubcommand::Start {
            label,
            roots,
            out: out_file,
        } => {
            let resolved_roots = if roots.is_empty() {
                None
            } else {
                Some(
                    roots
                        .into_iter()
                        .map(resolve_cwd_path)
                        .collect::<miette::Result<Vec<_>>>()?,
                )
            };
            let out_path = out_file.map(resolve_cwd_path).transpose()?;
            let events = run_command(
                backend,
                CoreCommand::CaptureInstallBaseline {
                    label,
                    roots: resolved_roots,
                },
            )
            .await?;
            let snapshot: InstallSnapshot = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::InstallBaselineReady(s) => Some(*s),
                    _ => None,
                })
                .ok_or_else(|| miette!("backend did not emit InstallBaselineReady event"))?;

            if let Some(ref path) = out_path {
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent).into_diagnostic()?;
                }
                let raw = serde_json::to_string_pretty(&snapshot).into_diagnostic()?;
                std::fs::write(path, format!("{raw}\n")).into_diagnostic()?;
            }

            if json {
                return write_json(out, &snapshot);
            }

            writeln!(
                out,
                "Install Baseline Captured: id={} label={} entries={} roots={} truncated={}",
                snapshot.id,
                snapshot.label,
                snapshot.entries.len(),
                snapshot.roots.len(),
                snapshot.truncated
            )
            .into_diagnostic()?;
            if let Some(path) = out_path {
                writeln!(out, "  Saved baseline JSON: {}", path.display()).into_diagnostic()?;
            }
            Ok(())
        }
        UninstallTraceSubcommand::Diff { app_name, baseline } => {
            let baseline_path = resolve_cwd_path(baseline)?;
            let raw = std::fs::read_to_string(&baseline_path).into_diagnostic()?;
            let before: InstallSnapshot = serde_json::from_str(&raw).into_diagnostic()?;
            let events = run_command(
                backend,
                CoreCommand::DiffAndSaveInstallTrace {
                    app_name,
                    before: Box::new(before),
                },
            )
            .await?;
            let report: InstallDiffReport = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::InstallDiffReady(r) => Some(*r),
                    _ => None,
                })
                .ok_or_else(|| miette!("backend did not emit InstallDiffReady event"))?;

            if json {
                return write_json(out, &report);
            }

            write_install_diff_human(out, &report)
        }
        UninstallTraceSubcommand::List { limit } => {
            let events = run_command(backend, CoreCommand::ListInstallTraces { limit }).await?;
            let traces: Vec<InstallTraceRecord> = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::InstallTracesReady(list) => Some(list),
                    _ => None,
                })
                .ok_or_else(|| miette!("backend did not emit InstallTracesReady event"))?;

            if json {
                return write_json(out, &traces);
            }

            write_install_traces_list_human(out, &traces)
        }
        UninstallTraceSubcommand::Delete { id } => {
            let events = run_command(backend, CoreCommand::DeleteInstallTrace { id }).await?;
            let (id, deleted) = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::InstallTraceDeleted { id, deleted } => Some((id, deleted)),
                    _ => None,
                })
                .ok_or_else(|| miette!("backend did not emit InstallTraceDeleted event"))?;

            let payload = InstallTraceDeletedOutput { id, deleted };
            if !payload.deleted {
                if !json {
                    writeln!(out, "Install trace '{}' was not found.", payload.id)
                        .into_diagnostic()?;
                }
                return Err(CliExitError::not_found(
                    "install_trace_not_found",
                    format!("install trace '{}' was not found", payload.id),
                )
                .into());
            }
            if json {
                return write_json(out, &payload);
            }
            writeln!(out, "Deleted install trace '{}'.", payload.id).into_diagnostic()?;
            Ok(())
        }
    }
}

fn write_install_diff_human(out: &mut dyn Write, report: &InstallDiffReport) -> miette::Result<()> {
    writeln!(
        out,
        "Install Trace Diff: {} (trace_id: {}, added: {}, modified: {}, total_added: {})",
        report.app_name,
        report.trace_id,
        report.added_paths.len(),
        report.modified_paths.len(),
        format_bytes(report.total_added_bytes)
    )
    .into_diagnostic()?;

    if !report.added_paths.is_empty() {
        writeln!(out, "  Added Paths ({}):", report.added_paths.len()).into_diagnostic()?;
        for entry in report.added_paths.iter().take(50) {
            let kind = if entry.is_dir { "DIR " } else { "FILE" };
            writeln!(
                out,
                "    [{kind}] {:>10}  {}",
                format_bytes(entry.size_bytes),
                entry.path.display()
            )
            .into_diagnostic()?;
        }
    }

    if !report.modified_paths.is_empty() {
        writeln!(out, "  Modified Paths ({}):", report.modified_paths.len()).into_diagnostic()?;
        for entry in report.modified_paths.iter().take(50) {
            let kind = if entry.is_dir { "DIR " } else { "FILE" };
            writeln!(
                out,
                "    [{kind}] {:>10}  {}",
                format_bytes(entry.size_bytes),
                entry.path.display()
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}

fn write_install_traces_list_human(
    out: &mut dyn Write,
    traces: &[InstallTraceRecord],
) -> miette::Result<()> {
    writeln!(out, "Saved Install Traces ({})", traces.len()).into_diagnostic()?;
    if traces.is_empty() {
        writeln!(out, "(no install traces recorded)").into_diagnostic()?;
        return Ok(());
    }
    writeln!(
        out,
        "{:<24} {:<20} {:>7} {:>8} {:>12}  CREATED",
        "TRACE ID", "APP NAME", "ADDED", "MODIFIED", "ADDED BYTES"
    )
    .into_diagnostic()?;
    for t in traces {
        writeln!(
            out,
            "{} {} {:>7} {:>8} {:>12}  {}",
            pad_display(&t.id, 24),
            pad_display(&t.app_name, 20),
            t.added_paths.len(),
            t.modified_paths.len(),
            format_bytes(t.total_added_bytes),
            t.created_at.format("%Y-%m-%d %H:%M")
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn write_startup_human(out: &mut dyn Write, entries: &[StartupEntry]) -> miette::Result<()> {
    writeln!(out, "Startup Applications & Services ({})", entries.len()).into_diagnostic()?;
    if entries.is_empty() {
        writeln!(out, "(no startup entries detected)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<8} {:<24} {:<22} {:<16} COMMAND",
        "STATE", "ID", "NAME", "BACKEND"
    )
    .into_diagnostic()?;

    for entry in entries {
        writeln!(
            out,
            "{:<8} {} {} {:<16} {}",
            if entry.enabled { "enabled" } else { "disabled" },
            pad_display(&entry.id, 24),
            pad_display(&entry.name, 22),
            format!("{:?}", entry.backend),
            entry.command
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn write_uninstaller_list_human(
    out: &mut dyn Write,
    output: &UninstallerListOutput,
) -> miette::Result<()> {
    writeln!(out, "== Installed Applications ({}) ==", output.apps.len()).into_diagnostic()?;
    if output.apps.is_empty() {
        writeln!(out, "(none detected)").into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{:<26} {:<24} {:<12} {:<10} VERSION",
            "NAME", "IDENTIFIER", "SOURCE", "SIZE"
        )
        .into_diagnostic()?;
        for app in &output.apps {
            let size = app
                .estimated_size_bytes
                .map(format_bytes)
                .unwrap_or_else(|| "-".to_string());
            writeln!(
                out,
                "{} {} {:<12} {:<10} {}",
                pad_display(&app.name, 26),
                pad_display(&app.identifier, 24),
                format!("{:?}", app.source),
                size,
                app.version.as_deref().unwrap_or("-")
            )
            .into_diagnostic()?;
        }
    }

    writeln!(out).into_diagnostic()?;
    writeln!(out, "== Detected Remnants ({}) ==", output.remnants.len()).into_diagnostic()?;
    if output.remnants.is_empty() {
        writeln!(out, "(none detected)").into_diagnostic()?;
    } else {
        writeln!(out, "{:<20} {:<12} {:>10}  PATH", "APP", "KIND", "SIZE").into_diagnostic()?;
        for rem in &output.remnants {
            writeln!(
                out,
                "{} {:<12} {:>10}  {}",
                pad_display(&rem.app_name, 20),
                format!("{:?}", rem.kind),
                format_bytes(rem.size_bytes),
                rem.path.display()
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}

pub(crate) fn format_confidence_tag(confidence: RemnantConfidence) -> &'static str {
    match confidence {
        RemnantConfidence::Definite => "[Definite]",
        RemnantConfidence::High => "[High]",
        RemnantConfidence::Medium => "[Medium]",
        RemnantConfidence::Low => "[Low]",
    }
}

fn write_orphaned_app_data_human(
    out: &mut dyn Write,
    entries: &[OrphanedAppEntry],
) -> miette::Result<()> {
    let total_bytes: u64 = entries.iter().map(|e| e.size_bytes).sum();
    writeln!(
        out,
        "== Orphaned App Data ({}, total: {}) ==",
        entries.len(),
        format_bytes(total_bytes)
    )
    .into_diagnostic()?;

    if entries.is_empty() {
        writeln!(out, "(no orphaned app data detected)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<10} {:<20} {:<12} {:>10}  {:<36}  REASON",
        "CONFIDENCE", "APP", "KIND", "SIZE", "PATH"
    )
    .into_diagnostic()?;

    for entry in entries {
        writeln!(
            out,
            "{:<10} {} {:<12} {:>10}  {}  {}",
            format_confidence_tag(entry.confidence),
            pad_display(&entry.app_guess, 20),
            format!("{:?}", entry.kind),
            format_bytes(entry.size_bytes),
            pad_display(&entry.path.display().to_string(), 36),
            entry.reason
        )
        .into_diagnostic()?;
    }

    Ok(())
}

async fn run_app_factory_reset(
    app_identifier: String,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let apps_events = run_command(backend, CoreCommand::ListInstalledApps).await?;
    let apps = apps_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::UninstallerReady { apps, .. } => Some(apps),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit UninstallerReady event"))?;

    let matched_app = apps
        .into_iter()
        .find(|a| {
            a.identifier.eq_ignore_ascii_case(&app_identifier)
                || a.name.eq_ignore_ascii_case(&app_identifier)
        })
        .unwrap_or_else(|| InstalledApp {
            name: app_identifier.clone(),
            identifier: app_identifier,
            version: None,
            install_path: None,
            estimated_size_bytes: None,
            installed_at: None,
            source: AppSource::Other,
            icon_path: None,
        });

    let reset_events = run_command(
        backend,
        CoreCommand::ScanAppFactoryReset {
            app: Box::new(matched_app),
        },
    )
    .await?;
    let (app, remnants) = reset_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AppFactoryResetReady { app, remnants } => Some((*app, remnants)),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit AppFactoryResetReady event"))?;

    let scope = format!("factory-reset '{}' remnants", app.name);
    let summary = execute_remnant_trash(&remnants, dry_run, yes, &scope, backend, confirm).await?;

    if json {
        write_json(
            out,
            &RemnantCleanOutput {
                app: Some(app),
                target: None,
                remnants,
                summary: summary.clone(),
            },
        )?;
    } else {
        writeln!(
            out,
            "App Factory Reset: {} (remnants: {})",
            app.name,
            remnants.len()
        )
        .into_diagnostic()?;
        write_remnant_preview_human(out, &remnants)?;
        writeln!(out).into_diagnostic()?;
        write_clean_human(out, &summary)?;
    }

    ensure_clean_did_not_fail_all(&summary)
}

async fn run_forced_uninstall(
    target: PathBuf,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let forced_events = run_command(
        backend,
        CoreCommand::ScanForcedUninstall {
            target: target.clone(),
        },
    )
    .await?;
    let (resolved_target, remnants) = forced_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::ForcedUninstallReady { target, remnants } => Some((target, remnants)),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit ForcedUninstallReady event"))?;

    let scope = format!("force-uninstall '{}'", resolved_target.display());
    let summary = execute_remnant_trash(&remnants, dry_run, yes, &scope, backend, confirm).await?;

    if json {
        write_json(
            out,
            &RemnantCleanOutput {
                app: None,
                target: Some(resolved_target),
                remnants,
                summary: summary.clone(),
            },
        )?;
    } else {
        writeln!(
            out,
            "Forced Uninstall: {} (targets: {})",
            resolved_target.display(),
            remnants.len()
        )
        .into_diagnostic()?;
        write_remnant_preview_human(out, &remnants)?;
        writeln!(out).into_diagnostic()?;
        write_clean_human(out, &summary)?;
    }

    ensure_clean_did_not_fail_all(&summary)
}

async fn execute_remnant_trash(
    remnants: &[AppRemnant],
    dry_run: bool,
    yes: bool,
    scope: &str,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
) -> miette::Result<CleanSummary> {
    let items: Vec<CleanItem> = remnants.iter().map(clean_item_from_remnant).collect();
    if !dry_run && !yes && !items.is_empty() {
        let total_bytes: u64 = items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
        let prompt = format!(
            "Proceed to {scope} — move {} item(s) ({}) to Trash?",
            items.len(),
            format_bytes(total_bytes)
        );
        if !confirm.confirm_destructive(&prompt, DeletionMode::Trash)? {
            return Err(miette!("{scope} aborted by user"));
        }
    }

    if dry_run {
        return Ok(evaluate_dry_run_with_safety(backend, items, false)?.summary);
    }

    let clean_events = run_command(
        backend,
        CoreCommand::CleanItems {
            items,
            mode: DeletionMode::Trash,
            allow_active: false,
        },
    )
    .await?;
    extract_clean_summary(clean_events)
}

fn write_remnant_preview_human(out: &mut dyn Write, remnants: &[AppRemnant]) -> miette::Result<()> {
    if remnants.is_empty() {
        writeln!(out, "(no matching remnants found)").into_diagnostic()?;
        return Ok(());
    }
    writeln!(out, "{:<20} {:<12} {:>10}  PATH", "APP", "KIND", "SIZE").into_diagnostic()?;
    for rem in remnants {
        writeln!(
            out,
            "{} {:<12} {:>10}  {}",
            pad_display(&rem.app_name, 20),
            format!("{:?}", rem.kind),
            format_bytes(rem.size_bytes),
            rem.path.display()
        )
        .into_diagnostic()?;
    }
    Ok(())
}

/// Runs `broomie privacy <domains|traces>`.
pub async fn run_privacy(
    args: PrivacyArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        PrivacySubcommand::Domains => {
            let events = run_command(backend, CoreCommand::InspectBrowserDomainStorage).await?;
            let entries = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::BrowserDomainStorageReady(list) => Some(list),
                    _ => None,
                })
                .ok_or_else(|| miette!("backend did not emit BrowserDomainStorageReady event"))?;

            if json {
                return write_json(out, &entries);
            }
            write_privacy_domains_human(out, &entries)
        }
        PrivacySubcommand::Traces {
            clean,
            dry_run,
            yes,
        } => {
            let events = run_command(backend, CoreCommand::ScanOsTraces).await?;
            let entries = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::OsTracesReady(list) => Some(list),
                    _ => None,
                })
                .ok_or_else(|| miette!("backend did not emit OsTracesReady event"))?;

            if !clean {
                if json {
                    return write_json(out, &entries);
                }
                return write_os_traces_human(out, &entries);
            }

            let mode = if dry_run {
                DeletionMode::DryRun
            } else {
                DeletionMode::Trash
            };
            let items = os_traces_to_clean_items(&entries);

            if mode != DeletionMode::DryRun && !yes && !items.is_empty() {
                let total_bytes: u64 = items
                    .iter()
                    .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
                let prompt = format!(
                    "Move {} OS activity trace item(s) ({}) to Trash?",
                    items.len(),
                    format_bytes(total_bytes)
                );
                if !confirm.confirm_destructive(&prompt, mode)? {
                    return Err(miette!("privacy traces clean aborted by user"));
                }
            }

            let summary = if mode == DeletionMode::DryRun {
                evaluate_dry_run_with_safety(backend, items, false)?.summary
            } else {
                let clean_events = run_command(
                    backend,
                    CoreCommand::CleanItems {
                        items,
                        mode,
                        allow_active: false,
                    },
                )
                .await?;
                extract_clean_summary(clean_events)?
            };

            if json {
                write_json(out, &summary)?;
            } else {
                write_clean_human(out, &summary)?;
            }
            ensure_clean_did_not_fail_all(&summary)
        }
    }
}

fn write_os_traces_human(out: &mut dyn Write, entries: &[OsTraceEntry]) -> miette::Result<()> {
    writeln!(out, "OS Activity Traces ({} entry/entries)", entries.len()).into_diagnostic()?;
    if entries.is_empty() {
        writeln!(out, "(no OS activity traces detected)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<10} {:<22} {:>10} {:<28} PATH",
        "CLEANABLE", "KIND", "SIZE", "NAME"
    )
    .into_diagnostic()?;
    for entry in entries {
        writeln!(
            out,
            "{:<10} {} {:>10} {} {}",
            if entry.safe_to_clean {
                "yes"
            } else {
                "audit-only"
            },
            pad_display(&format!("{:?}", entry.kind), 22),
            format_bytes(entry.size_bytes),
            pad_display(&entry.name, 28),
            entry.path.display()
        )
        .into_diagnostic()?;
        if !entry.note.is_empty() {
            writeln!(out, "           Note: {}", entry.note).into_diagnostic()?;
        }
    }
    Ok(())
}

/// Runs `broomie scrub [PATHS...] [--paths-from FILE|-] [-0] [--inspect] [--dry-run] [-y/--yes]`.
pub async fn run_scrub(
    args: ScrubArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let mut raw_paths = args.paths;
    if let Some(ref source) = args.paths_from {
        raw_paths.extend(load_paths_from_source(source, args.null_delimited)?);
    }

    let mut seen = std::collections::HashSet::new();
    let mut resolved_paths = Vec::with_capacity(raw_paths.len());
    for raw in raw_paths {
        let resolved = resolve_cwd_path(raw)?;
        if seen.insert(resolved.clone()) {
            resolved_paths.push(resolved);
        }
    }

    if resolved_paths.is_empty() {
        return Err(CliExitError::usage(
            "scrub_missing_paths",
            "no target paths provided (pass positional <PATHS>... or non-empty --paths-from)",
        )
        .into());
    }

    if args.inspect {
        let mut reports = Vec::with_capacity(resolved_paths.len());
        for path in resolved_paths {
            let events = run_command(backend, CoreCommand::InspectFileMetadata { path }).await?;
            let report = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::FileMetadataReady(r) => Some(*r),
                    _ => None,
                })
                .ok_or_else(|| miette!("backend did not emit FileMetadataReady event"))?;
            reports.push(report);
        }

        if json {
            return write_json(out, &reports);
        }
        return write_metadata_inspect_human(out, &reports);
    }

    if !args.dry_run && !args.yes {
        let prompt = format!(
            "Losslessly scrub embedded metadata from {} file(s)?",
            resolved_paths.len()
        );
        if !confirm.confirm_action(&prompt, "metadata scrub")? {
            return Err(CliExitError::cancelled("metadata scrub aborted by user").into());
        }
    }

    let events = run_command(
        backend,
        CoreCommand::ScrubFileMetadata {
            paths: resolved_paths,
            dry_run: args.dry_run,
        },
    )
    .await?;
    let results = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::MetadataScrubCompleted(res) => Some(res),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit MetadataScrubCompleted event"))?;

    if json {
        return write_json(out, &results);
    }
    write_metadata_scrub_human(out, &results)
}

fn write_metadata_inspect_human(
    out: &mut dyn Write,
    reports: &[FileMetadataReport],
) -> miette::Result<()> {
    writeln!(
        out,
        "Embedded File Metadata Inspection ({} file(s))",
        reports.len()
    )
    .into_diagnostic()?;
    for report in reports {
        writeln!(
            out,
            "  {} [{:?}, gps={}, removable={}, scrub_supported={}]",
            report.path.display(),
            report.format,
            if report.has_gps { "yes" } else { "no" },
            format_bytes(report.removable_bytes),
            if report.supported_for_scrub {
                "yes"
            } else {
                "no"
            }
        )
        .into_diagnostic()?;
        if report.findings.is_empty() {
            writeln!(out, "    (no embedded metadata findings)").into_diagnostic()?;
        } else {
            for f in &report.findings {
                let tag = if f.sensitive { "[SENSITIVE] " } else { "" };
                writeln!(out, "    - {tag}{}: {}", f.key, f.summary).into_diagnostic()?;
            }
        }
    }
    Ok(())
}

fn write_metadata_scrub_human(
    out: &mut dyn Write,
    results: &[MetadataScrubResult],
) -> miette::Result<()> {
    writeln!(out, "File Metadata Scrub ({} file(s))", results.len()).into_diagnostic()?;
    for res in results {
        let status = if res.dry_run {
            "DryRun"
        } else if res.scrubbed {
            "Scrubbed"
        } else {
            "Skipped"
        };
        writeln!(
            out,
            "  [{:<8}] [{:?}] {} -> {} (chunks removed: {}) {} ({})",
            status,
            res.format,
            format_bytes(res.bytes_before),
            format_bytes(res.bytes_after),
            res.chunks_removed,
            res.path.display(),
            res.note
        )
        .into_diagnostic()?;
    }
    Ok(())
}

/// Runs `broomie sanitize <probe>`.
pub async fn run_sanitize(
    args: SanitizeArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        SanitizeSubcommand::Probe { path } => {
            let resolved = resolve_cwd_path(path)?;
            let events = run_command(
                backend,
                CoreCommand::ProbeVolumeSanitization {
                    path: resolved.clone(),
                },
            )
            .await?;
            let profile = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::VolumeSanitizationReady(p) => Some(p),
                    _ => None,
                })
                .ok_or_else(|| miette!("backend did not emit VolumeSanitizationReady event"))?;

            if json {
                return write_json(out, &profile);
            }
            write_sanitize_probe_human(out, &resolved, &profile)
        }
    }
}

fn write_sanitize_probe_human(
    out: &mut dyn Write,
    path: &std::path::Path,
    profile: &VolumeSanitizationProfile,
) -> miette::Result<()> {
    let ssd_str = match profile.is_ssd {
        Some(true) => "yes (SSD/NVMe)",
        Some(false) => "no (rotational HDD)",
        None => "unknown",
    };
    writeln!(out, "Volume Sanitization Probe: {}", path.display()).into_diagnostic()?;
    writeln!(
        out,
        "  Filesystem:    {}",
        profile.filesystem.as_deref().unwrap_or("unknown")
    )
    .into_diagnostic()?;
    writeln!(out, "  Solid-State:   {ssd_str}").into_diagnostic()?;
    writeln!(
        out,
        "  Copy-on-Write: {}",
        if profile.is_cow_fs { "yes" } else { "no" }
    )
    .into_diagnostic()?;
    writeln!(out, "  NIST Guidance: {}", profile.nist_guidance).into_diagnostic()?;
    Ok(())
}

fn write_privacy_domains_human(
    out: &mut dyn Write,
    entries: &[DomainStorageEntry],
) -> miette::Result<()> {
    writeln!(out, "Browser Domain Storage ({} domain(s))", entries.len()).into_diagnostic()?;
    if entries.is_empty() {
        writeln!(out, "(no browser domain storage found)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<28} {:<20} {:>8} {:>12} {:<12} SUGGESTED LOGIN",
        "DOMAIN", "BROWSERS", "COOKIES", "STORAGE", "ALLOWLISTED"
    )
    .into_diagnostic()?;
    for entry in entries {
        let browsers = if entry.browsers.is_empty() {
            "-".to_string()
        } else {
            entry.browsers.join(", ")
        };
        writeln!(
            out,
            "{} {} {:>8} {:>12} {:<12} {}",
            pad_display(&entry.domain, 28),
            pad_display(&browsers, 20),
            entry.cookie_count,
            format_bytes(entry.total_bytes),
            if entry.is_allowlisted { "yes" } else { "no" },
            if entry.is_suggested_login {
                "yes"
            } else {
                "no"
            }
        )
        .into_diagnostic()?;
    }
    Ok(())
}

/// Runs `broomie extensions <list>`.
pub async fn run_extensions(
    args: ExtensionsArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        ExtensionsSubcommand::List => {
            let events = run_command(backend, CoreCommand::ListBrowserExtensions).await?;
            let extensions = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::BrowserExtensionsReady(list) => Some(list),
                    _ => None,
                })
                .ok_or_else(|| miette!("backend did not emit BrowserExtensionsReady event"))?;

            if json {
                return write_json(out, &extensions);
            }
            write_extensions_human(out, &extensions)
        }
    }
}

fn write_extensions_human(
    out: &mut dyn Write,
    extensions: &[BrowserExtensionInfo],
) -> miette::Result<()> {
    writeln!(
        out,
        "Browser Extensions ({} extension(s))",
        extensions.len()
    )
    .into_diagnostic()?;
    if extensions.is_empty() {
        writeln!(out, "(no browser extensions detected)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<10} {:<16} {:<28} {:<12} {:>10} {:<9} HIGH-RISK FLAGS",
        "BROWSER", "PROFILE", "NAME", "VERSION", "SIZE", "STATE"
    )
    .into_diagnostic()?;
    for ext in extensions {
        let state = match ext.enabled {
            Some(true) => "enabled",
            Some(false) => "disabled",
            None => "unknown",
        };
        let flags = if ext.risk_flags.is_empty() {
            "-".to_string()
        } else {
            ext.risk_flags.join(", ")
        };
        writeln!(
            out,
            "{} {} {} {} {:>10} {:<9} {}",
            pad_display(&ext.browser, 10),
            pad_display(&ext.profile, 16),
            pad_display(&ext.name, 28),
            pad_display(&ext.version, 12),
            format_bytes(ext.size_bytes),
            state,
            flags
        )
        .into_diagnostic()?;
    }
    Ok(())
}
