use std::io::Write;
use std::sync::Arc;

use broomie_core::analyzer::{
    AppRemnant, ConfigReference, InstalledApp, OrphanedAppEntry, RemnantConfidence, StartupEntry,
    official_uninstaller_warning,
};
use broomie_core::{CleanSummary, CoreBackend, CoreCommand, CoreEvent, DeletionMode};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::{StartupArgs, StartupSubcommand, UninstallArgs};
use crate::commands::{ConfirmPolicy, run_command};
use crate::output::{format_bytes, truncate, write_json};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupUpdatedOutput {
    pub id: String,
    pub enabled: bool,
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

pub async fn run_startup(
    args: StartupArgs,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        StartupSubcommand::List { json } => {
            let entries = fetch_startup_entries(backend).await?;
            if json {
                return write_json(out, &entries);
            }
            write_startup_human(out, &entries)
        }
        StartupSubcommand::Enable { id, json } => {
            set_startup_state(id, true, json, backend, out).await
        }
        StartupSubcommand::Disable { id, json } => {
            set_startup_state(id, false, json, backend, out).await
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

async fn set_startup_state(
    id: String,
    enabled: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let entries = fetch_startup_entries(backend).await?;
    let entry = entries
        .iter()
        .find(|e| e.id == id)
        .or_else(|| entries.iter().find(|e| e.id.eq_ignore_ascii_case(&id)))
        .or_else(|| entries.iter().find(|e| e.name.eq_ignore_ascii_case(&id)))
        .cloned()
        .ok_or_else(|| miette!("startup entry '{id}' not found"))?;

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
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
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

        if args.json {
            return write_json(out, &entries);
        }
        return write_orphaned_app_data_human(out, &entries);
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
        if args.json {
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
            if args.json {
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
            return Err(miette!("uninstall aborted by user"));
        }
    }

    let events = run_command(
        backend,
        CoreCommand::UninstallApp {
            app_identifier,
            remnants_only: args.remnants_only,
            mode,
            keep_data: args.keep_data,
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

    if args.json {
        return write_json(
            out,
            &UninstallOutput {
                summary,
                official_warning,
                config_refs,
            },
        );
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
            "{:<8} {:<24} {:<22} {:<16} {}",
            if entry.enabled { "enabled" } else { "disabled" },
            truncate(&entry.id, 24),
            truncate(&entry.name, 22),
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
                "{:<26} {:<24} {:<12} {:<10} {}",
                truncate(&app.name, 26),
                truncate(&app.identifier, 24),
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
                "{:<20} {:<12} {:>10}  {}",
                truncate(&rem.app_name, 20),
                format!("{:?}", rem.kind),
                format_bytes(rem.size_bytes),
                rem.path.display()
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}

fn format_confidence_tag(confidence: RemnantConfidence) -> &'static str {
    match confidence {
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
            "{:<10} {:<20} {:<12} {:>10}  {:<36}  {}",
            format_confidence_tag(entry.confidence),
            truncate(&entry.app_guess, 20),
            format!("{:?}", entry.kind),
            format_bytes(entry.size_bytes),
            truncate(&entry.path.display().to_string(), 36),
            entry.reason
        )
        .into_diagnostic()?;
    }

    Ok(())
}
