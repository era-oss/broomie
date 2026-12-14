use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::analyzer::{
    AppRemnant, AppSource, BrowserExtensionInfo, ConfigReference, InstallDiffReport,
    InstallSnapshot, InstalledApp, OrphanedAppEntry, RemnantConfidence, RemnantKind,
    StartupBackend, StartupEntry, official_uninstaller_warning,
};
use broomie_core::cleaners::privacy::{
    FileMetadataReport, MetadataScrubResult, OsTraceEntry, OsTraceKind, os_traces_to_clean_items,
};
use broomie_core::cleaners::{CleanItem, DomainStorageEntry};
use broomie_core::platform::VolumeSanitizationProfile;
use broomie_core::storage::InstallTraceRecord;
use broomie_core::{
    CleanSummary, CoreBackend, CoreCommand, CoreEvent, DeletionMode, clean_item_from_remnant,
};
use broomie_i18n::format_datetime;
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
use crate::commands::{
    ConfirmPolicy, clean_outcome_label, deletion_mode_label, load_paths_from_source,
    resolve_cwd_path, resolve_pre_mutation_mode, run_command, run_with_pre_mutation_mode,
};
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, cli_tr_plural_fmt, current_cli_lang, format_bytes,
    format_number, pad_display, write_json,
};

fn app_source_label(source: AppSource) -> &'static str {
    match source {
        AppSource::Pacman => cli_tr("cli.tools.src_pacman"),
        AppSource::Apt => cli_tr("cli.tools.src_apt"),
        AppSource::Dnf => cli_tr("cli.tools.src_dnf"),
        AppSource::Flatpak => cli_tr("cli.tools.src_flatpak"),
        AppSource::Brew => cli_tr("cli.tools.src_brew"),
        AppSource::MacAppBundle => cli_tr("cli.tools.src_mac_app"),
        AppSource::WindowsUninstall => cli_tr("cli.tools.src_win_uninst"),
        AppSource::Other => cli_tr("cli.tools.src_other"),
    }
}

fn remnant_kind_label(kind: RemnantKind) -> &'static str {
    match kind {
        RemnantKind::Config => cli_tr("cli.tools.rem_config"),
        RemnantKind::Cache => cli_tr("cli.tools.rem_cache"),
        RemnantKind::Data => cli_tr("cli.tools.rem_data"),
        RemnantKind::Log => cli_tr("cli.tools.rem_log"),
        RemnantKind::LaunchAgent => cli_tr("cli.tools.rem_launch_agent"),
    }
}

fn os_trace_kind_label(kind: OsTraceKind) -> &'static str {
    match kind {
        OsTraceKind::RecentFilesXbel => cli_tr("cli.tools.trace_xbel"),
        OsTraceKind::MacOsRecentItems => cli_tr("cli.tools.trace_mac_recent"),
        OsTraceKind::WindowsJumpLists => cli_tr("cli.tools.trace_win_jump"),
        OsTraceKind::WindowsRecentDocs => cli_tr("cli.tools.trace_win_docs"),
        OsTraceKind::ShellHistoryAuditNote => cli_tr("cli.tools.trace_shell"),
    }
}

fn startup_backend_label(backend: StartupBackend) -> &'static str {
    match backend {
        StartupBackend::SystemdUser => cli_tr("cli.tools.startup_systemd"),
        StartupBackend::XdgAutostart => cli_tr("cli.tools.startup_xdg"),
        StartupBackend::LaunchAgent => cli_tr("cli.tools.startup_launch"),
        StartupBackend::WindowsRunKey => cli_tr("cli.tools.startup_win_run"),
        StartupBackend::WindowsStartupFolder => cli_tr("cli.tools.startup_win_folder"),
    }
}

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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "StartupListReady")],
                )
            )
        })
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
                cli_tr_fmt("cli.tools.startup_not_found", &[("id", &id)]),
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
        let target_state = cli_tr(if enabled {
            "cli.common.enabled"
        } else {
            "cli.common.disabled"
        });
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.tools.startup_dry_preview",
                &[("id", &entry.id), ("state", target_state)],
            )
        )
        .into_diagnostic()?;
        return Ok(());
    }

    let prompt = cli_tr_fmt(
        if enabled {
            "cli.tools.startup_enable_prompt"
        } else {
            "cli.tools.startup_disable_prompt"
        },
        &[("name", &entry.name), ("id", &entry.id)],
    );
    let scope_label = if enabled {
        "startup enable"
    } else {
        "startup disable"
    };
    if !yes && !confirm.confirm_optional_non_tty(&prompt, scope_label)? {
        return Err(CliExitError::cancelled(cli_tr(if enabled {
            "cli.tools.startup_enable_aborted"
        } else {
            "cli.tools.startup_disable_aborted"
        }))
        .into());
    }

    let events = run_command(backend, CoreCommand::SetStartupEnabled { entry, enabled }).await?;

    let (updated_id, updated_enabled) = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::StartupUpdated { id, enabled } => Some((id, enabled)),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "StartupUpdated")],
                )
            )
        })?;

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
        "{}",
        cli_tr_fmt(
            "cli.tools.startup_now_state",
            &[
                ("id", &updated_id),
                (
                    "state",
                    cli_tr(if updated_enabled {
                        "cli.common.enabled"
                    } else {
                        "cli.common.disabled"
                    }),
                ),
            ],
        )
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

    let pre_mutation_override = resolve_pre_mutation_mode(args.snapshot, args.no_snapshot)?;

    if args.orphans {
        let events = run_command(backend, CoreCommand::ScanOrphanedAppData).await?;
        let mut entries = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::OrphanedAppDataReady(entries) => Some(entries),
                _ => None,
            })
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "OrphanedAppDataReady")],
                    )
                )
            })?;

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
        let app_identifier = args.app.ok_or_else(|| {
            CliExitError::usage("missing_app", cli_tr("cli.tools.reset_requires_app"))
        })?;
        return run_with_pre_mutation_mode(
            backend,
            pre_mutation_override,
            args.dry_run,
            run_app_factory_reset(
                app_identifier,
                args.dry_run,
                args.yes,
                json,
                backend,
                confirm,
                out,
            ),
        )
        .await;
    }

    if let Some(raw_target) = args.force {
        let target = resolve_cwd_path(raw_target)?;
        return run_with_pre_mutation_mode(
            backend,
            pre_mutation_override,
            args.dry_run,
            run_forced_uninstall(target, args.dry_run, args.yes, json, backend, confirm, out),
        )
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
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "UninstallerReady")],
                    )
                )
            })?;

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
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "UninstallerReady")],
                    )
                )
            })?;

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
                "{}",
                cli_tr_fmt("cli.tools.no_matching_app", &[("app", &app_identifier)])
            )
            .into_diagnostic()?;
            return Ok(());
        }
    }

    if mode != DeletionMode::DryRun && !args.yes {
        let scope = cli_tr(match (args.remnants_only, args.keep_data) {
            (true, true) => "cli.tools.scope_remnants_keep",
            (true, false) => "cli.tools.scope_remnants",
            (false, true) => "cli.tools.scope_app_keep",
            (false, false) => "cli.tools.scope_app",
        });
        let prompt = cli_tr_fmt(
            "cli.tools.uninstall_prompt",
            &[("app", &app_identifier), ("scope", scope)],
        );
        if !confirm.confirm_destructive(&prompt, mode)? {
            return Err(CliExitError::cancelled(cli_tr("cli.tools.uninstall_aborted")).into());
        }
    }

    let events = run_with_pre_mutation_mode(
        backend,
        pre_mutation_override,
        mode == DeletionMode::DryRun,
        run_command(
            backend,
            CoreCommand::UninstallApp {
                app_identifier,
                remnants_only: args.remnants_only,
                mode,
                keep_data: args.keep_data,
                selected_remnant_paths: None,
                credential: broomie_core::platform::ElevationCredential::NativePrompt,
                allow_permanent_for_elevated: false,
            },
        ),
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

    let summary = summary.ok_or_else(|| {
        miette!(
            "{}",
            cli_tr_fmt(
                "cli.common.missing_backend_event",
                &[("event", "CleanCompleted")],
            )
        )
    })?;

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
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.tools.warning_prefix", &[("warning", warning)])
        )
        .into_diagnostic()?;
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.tools.uninstall_summary",
            &[
                ("session", &summary.session_id),
                ("mode", deletion_mode_label(summary.mode)),
                ("freed", &format_bytes(summary.freed_bytes)),
                ("succeeded", &format_number(summary.succeeded_count)),
                ("skipped", &format_number(summary.skipped_count)),
                ("failed", &format_number(summary.failed_count)),
            ],
        )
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
            "  [{}] {:>10}  {} -> {}{}",
            pad_display(clean_outcome_label(&o.outcome), 7),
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
            "{}",
            cli_tr_fmt(
                "cli.tools.post_uninstall_refs",
                &[("count", &format_number(config_refs.len()))],
            )
        )
        .into_diagnostic()?;
        for r in &config_refs {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.tools.ref_matched_line",
                    &[
                        ("file", &r.file.display().to_string()),
                        ("line", &r.line.to_string()),
                        ("token", &r.matched_token),
                    ],
                )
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
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "InstallBaselineReady")],
                        )
                    )
                })?;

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
                "{}",
                cli_tr_fmt(
                    "cli.tools.baseline_captured",
                    &[
                        ("id", &snapshot.id),
                        ("label", &snapshot.label),
                        ("entries", &format_number(snapshot.entries.len())),
                        ("roots", &format_number(snapshot.roots.len())),
                        (
                            "truncated",
                            cli_tr(if snapshot.truncated {
                                "cli.common.yes"
                            } else {
                                "cli.common.no"
                            }),
                        ),
                    ],
                )
            )
            .into_diagnostic()?;
            if let Some(path) = out_path {
                writeln!(
                    out,
                    "{}",
                    cli_tr_fmt(
                        "cli.tools.saved_baseline_json",
                        &[("path", &path.display().to_string())],
                    )
                )
                .into_diagnostic()?;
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
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "InstallDiffReady")],
                        )
                    )
                })?;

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
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "InstallTracesReady")],
                        )
                    )
                })?;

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
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "InstallTraceDeleted")],
                        )
                    )
                })?;

            let payload = InstallTraceDeletedOutput { id, deleted };
            if !payload.deleted {
                if !json {
                    writeln!(
                        out,
                        "{}",
                        cli_tr_fmt("cli.tools.trace_not_found", &[("id", &payload.id)])
                    )
                    .into_diagnostic()?;
                }
                return Err(CliExitError::not_found(
                    "install_trace_not_found",
                    cli_tr_fmt("cli.tools.trace_not_found_err", &[("id", &payload.id)]),
                )
                .into());
            }
            if json {
                return write_json(out, &payload);
            }
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.tools.trace_deleted", &[("id", &payload.id)])
            )
            .into_diagnostic()?;
            Ok(())
        }
    }
}

fn write_install_diff_human(out: &mut dyn Write, report: &InstallDiffReport) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.tools.install_diff_header",
            &[
                ("app", &report.app_name),
                ("id", &report.trace_id),
                ("added", &format_number(report.added_paths.len())),
                ("modified", &format_number(report.modified_paths.len())),
                ("bytes", &format_bytes(report.total_added_bytes)),
            ],
        )
    )
    .into_diagnostic()?;

    let dir_tag = cli_tr("cli.tools.tag_dir");
    let file_tag = cli_tr("cli.tools.tag_file");
    if !report.added_paths.is_empty() {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.tools.added_paths_header",
                &[("count", &format_number(report.added_paths.len()))],
            )
        )
        .into_diagnostic()?;
        for entry in report.added_paths.iter().take(50) {
            let kind = if entry.is_dir { dir_tag } else { file_tag };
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
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.tools.modified_paths_header",
                &[("count", &format_number(report.modified_paths.len()))],
            )
        )
        .into_diagnostic()?;
        for entry in report.modified_paths.iter().take(50) {
            let kind = if entry.is_dir { dir_tag } else { file_tag };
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
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.tools.traces_list_header",
            &[("count", &format_number(traces.len()))],
        )
    )
    .into_diagnostic()?;
    if traces.is_empty() {
        writeln!(out, "{}", cli_tr("cli.tools.traces_empty")).into_diagnostic()?;
        return Ok(());
    }
    writeln!(
        out,
        "{} {} {:>7} {:>8} {:>12}  {}",
        pad_display(cli_tr("cli.tools.col_trace_id"), 24),
        pad_display(cli_tr("cli.tools.col_app_name"), 20),
        cli_tr("cli.tools.col_added"),
        cli_tr("cli.tools.col_modified"),
        cli_tr("cli.tools.col_added_bytes"),
        cli_tr("cli.tools.col_created"),
    )
    .into_diagnostic()?;
    let lang = current_cli_lang();
    for t in traces {
        writeln!(
            out,
            "{} {} {:>7} {:>8} {:>12}  {}",
            pad_display(&t.id, 24),
            pad_display(&t.app_name, 20),
            format_number(t.added_paths.len()),
            format_number(t.modified_paths.len()),
            format_bytes(t.total_added_bytes),
            format_datetime(lang, t.created_at)
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn write_startup_human(out: &mut dyn Write, entries: &[StartupEntry]) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.tools.startup_header",
            &[("count", &format_number(entries.len()))],
        )
    )
    .into_diagnostic()?;
    if entries.is_empty() {
        writeln!(out, "{}", cli_tr("cli.tools.startup_empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {} {} {} {}",
        pad_display(cli_tr("cli.tools.col_state"), 8),
        pad_display(cli_tr("cli.scan.col_id"), 24),
        pad_display(cli_tr("cli.tools.col_name"), 22),
        pad_display(cli_tr("cli.tools.col_backend"), 16),
        cli_tr("cli.tools.col_command"),
    )
    .into_diagnostic()?;

    for entry in entries {
        let state = cli_tr(if entry.enabled {
            "cli.common.enabled"
        } else {
            "cli.common.disabled"
        });
        writeln!(
            out,
            "{} {} {} {} {}",
            pad_display(state, 8),
            pad_display(&entry.id, 24),
            pad_display(&entry.name, 22),
            pad_display(startup_backend_label(entry.backend), 16),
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
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.tools.apps_header",
            &[("count", &format_number(output.apps.len()))],
        )
    )
    .into_diagnostic()?;
    if output.apps.is_empty() {
        writeln!(out, "{}", cli_tr("cli.tools.none_detected")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{} {} {} {} {}",
            pad_display(cli_tr("cli.tools.col_name"), 26),
            pad_display(cli_tr("cli.tools.col_identifier"), 24),
            pad_display(cli_tr("cli.tools.col_source"), 12),
            pad_display(cli_tr("cli.scan.col_size"), 10),
            cli_tr("cli.tools.col_version"),
        )
        .into_diagnostic()?;
        for app in &output.apps {
            let size = app
                .estimated_size_bytes
                .map(format_bytes)
                .unwrap_or_else(|| "-".to_string());
            writeln!(
                out,
                "{} {} {} {} {}",
                pad_display(&app.name, 26),
                pad_display(&app.identifier, 24),
                pad_display(app_source_label(app.source), 12),
                pad_display(&size, 10),
                app.version.as_deref().unwrap_or("-")
            )
            .into_diagnostic()?;
        }
    }

    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.tools.remnants_header",
            &[("count", &format_number(output.remnants.len()))],
        )
    )
    .into_diagnostic()?;
    if output.remnants.is_empty() {
        writeln!(out, "{}", cli_tr("cli.tools.none_detected")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{} {} {:>10}  {}",
            pad_display(cli_tr("cli.tools.col_app"), 20),
            pad_display(cli_tr("cli.tools.col_kind"), 12),
            cli_tr("cli.scan.col_size"),
            cli_tr("cli.scan.col_path"),
        )
        .into_diagnostic()?;
        for rem in &output.remnants {
            writeln!(
                out,
                "{} {} {:>10}  {}",
                pad_display(&rem.app_name, 20),
                pad_display(remnant_kind_label(rem.kind), 12),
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
        RemnantConfidence::Definite => cli_tr("cli.tools.conf_definite"),
        RemnantConfidence::High => cli_tr("cli.tools.conf_high"),
        RemnantConfidence::Medium => cli_tr("cli.tools.conf_medium"),
        RemnantConfidence::Low => cli_tr("cli.tools.conf_low"),
    }
}

fn write_orphaned_app_data_human(
    out: &mut dyn Write,
    entries: &[OrphanedAppEntry],
) -> miette::Result<()> {
    let total_bytes: u64 = entries.iter().map(|e| e.size_bytes).sum();
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.tools.orphaned_header",
            &[
                ("count", &format_number(entries.len())),
                ("total", &format_bytes(total_bytes)),
            ],
        )
    )
    .into_diagnostic()?;

    if entries.is_empty() {
        writeln!(out, "{}", cli_tr("cli.tools.orphaned_empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {} {} {:>10}  {}  {}",
        pad_display(cli_tr("cli.tools.col_confidence"), 10),
        pad_display(cli_tr("cli.tools.col_app"), 20),
        pad_display(cli_tr("cli.tools.col_kind"), 12),
        cli_tr("cli.scan.col_size"),
        pad_display(cli_tr("cli.scan.col_path"), 36),
        cli_tr("cli.tools.col_reason"),
    )
    .into_diagnostic()?;

    for entry in entries {
        writeln!(
            out,
            "{} {} {} {:>10}  {}  {}",
            pad_display(format_confidence_tag(entry.confidence), 10),
            pad_display(&entry.app_guess, 20),
            pad_display(remnant_kind_label(entry.kind), 12),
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "UninstallerReady")],
                )
            )
        })?;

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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "AppFactoryResetReady")],
                )
            )
        })?;

    let scope = cli_tr_fmt("cli.tools.scope_factory_reset", &[("app", &app.name)]);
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
        let rems_str = cli_tr_plural_fmt(
            "cli.unit.remnants",
            remnants.len(),
            &[("count", &format_number(remnants.len()))],
        );
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.tools.factory_reset_header",
                &[("app", &app.name), ("remnants", &rems_str)],
            )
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "ForcedUninstallReady")],
                )
            )
        })?;

    let scope = cli_tr_fmt(
        "cli.tools.scope_force_uninstall",
        &[("target", &resolved_target.display().to_string())],
    );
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
            "{}",
            cli_tr_fmt(
                "cli.tools.forced_uninstall_header",
                &[
                    ("target", &resolved_target.display().to_string()),
                    ("count", &format_number(remnants.len())),
                ],
            )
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
        let items_str = cli_tr_plural_fmt(
            "cli.unit.items",
            items.len(),
            &[("count", &format_number(items.len()))],
        );
        let prompt = cli_tr_fmt(
            "cli.tools.remnant_trash_prompt",
            &[
                ("scope", scope),
                ("items", &items_str),
                ("bytes", &format_bytes(total_bytes)),
            ],
        );
        if !confirm.confirm_destructive(&prompt, DeletionMode::Trash)? {
            return Err(CliExitError::cancelled(cli_tr_fmt(
                "cli.tools.scope_aborted",
                &[("scope", scope)],
            ))
            .into());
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
        writeln!(out, "{}", cli_tr("cli.tools.remnant_preview_empty")).into_diagnostic()?;
        return Ok(());
    }
    writeln!(
        out,
        "{} {} {:>10}  {}",
        pad_display(cli_tr("cli.tools.col_app"), 20),
        pad_display(cli_tr("cli.tools.col_kind"), 12),
        cli_tr("cli.scan.col_size"),
        cli_tr("cli.scan.col_path"),
    )
    .into_diagnostic()?;
    for rem in remnants {
        writeln!(
            out,
            "{} {} {:>10}  {}",
            pad_display(&rem.app_name, 20),
            pad_display(remnant_kind_label(rem.kind), 12),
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
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "BrowserDomainStorageReady")],
                        )
                    )
                })?;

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
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "OsTracesReady")],
                        )
                    )
                })?;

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
                let items_str = cli_tr_plural_fmt(
                    "cli.unit.items",
                    items.len(),
                    &[("count", &format_number(items.len()))],
                );
                let prompt = cli_tr_fmt(
                    "cli.tools.traces_clean_prompt",
                    &[("items", &items_str), ("bytes", &format_bytes(total_bytes))],
                );
                if !confirm.confirm_destructive(&prompt, mode)? {
                    return Err(CliExitError::cancelled(cli_tr("cli.tools.traces_aborted")).into());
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
    let entries_str = cli_tr_plural_fmt(
        "cli.unit.entries",
        entries.len(),
        &[("count", &format_number(entries.len()))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.tools.os_traces_header", &[("entries", &entries_str)])
    )
    .into_diagnostic()?;
    if entries.is_empty() {
        writeln!(out, "{}", cli_tr("cli.tools.os_traces_empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {} {:>10} {} {}",
        pad_display(cli_tr("cli.tools.col_cleanable"), 10),
        pad_display(cli_tr("cli.tools.col_kind"), 22),
        cli_tr("cli.scan.col_size"),
        pad_display(cli_tr("cli.tools.col_name"), 28),
        cli_tr("cli.scan.col_path"),
    )
    .into_diagnostic()?;
    for entry in entries {
        writeln!(
            out,
            "{} {} {:>10} {} {}",
            pad_display(
                cli_tr(if entry.safe_to_clean {
                    "cli.common.yes"
                } else {
                    "cli.tools.audit_only"
                }),
                10,
            ),
            pad_display(os_trace_kind_label(entry.kind), 22),
            format_bytes(entry.size_bytes),
            pad_display(&entry.name, 28),
            entry.path.display()
        )
        .into_diagnostic()?;
        if !entry.note.is_empty() {
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.tools.note_indent", &[("note", &entry.note)])
            )
            .into_diagnostic()?;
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
            cli_tr("cli.tools.scrub_missing_paths"),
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
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "FileMetadataReady")],
                        )
                    )
                })?;
            reports.push(report);
        }

        if json {
            return write_json(out, &reports);
        }
        return write_metadata_inspect_human(out, &reports);
    }

    if !args.dry_run && !args.yes {
        let files_str = cli_tr_plural_fmt(
            "cli.unit.files",
            resolved_paths.len(),
            &[("count", &format_number(resolved_paths.len()))],
        );
        let prompt = cli_tr_fmt("cli.tools.scrub_prompt", &[("files", &files_str)]);
        if !confirm.confirm_action(&prompt, "metadata scrub")? {
            return Err(CliExitError::cancelled(cli_tr("cli.tools.scrub_aborted")).into());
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "MetadataScrubCompleted")],
                )
            )
        })?;

    if json {
        return write_json(out, &results);
    }
    write_metadata_scrub_human(out, &results)
}

fn write_metadata_inspect_human(
    out: &mut dyn Write,
    reports: &[FileMetadataReport],
) -> miette::Result<()> {
    let files_str = cli_tr_plural_fmt(
        "cli.unit.files",
        reports.len(),
        &[("count", &format_number(reports.len()))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.tools.inspect_header", &[("files", &files_str)])
    )
    .into_diagnostic()?;
    for report in reports {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.tools.inspect_file_line",
                &[
                    ("path", &report.path.display().to_string()),
                    ("format", &format!("{:?}", report.format)),
                    (
                        "gps",
                        cli_tr(if report.has_gps {
                            "cli.common.yes"
                        } else {
                            "cli.common.no"
                        }),
                    ),
                    ("removable", &format_bytes(report.removable_bytes)),
                    (
                        "supported",
                        cli_tr(if report.supported_for_scrub {
                            "cli.common.yes"
                        } else {
                            "cli.common.no"
                        }),
                    ),
                ],
            )
        )
        .into_diagnostic()?;
        if report.findings.is_empty() {
            writeln!(out, "{}", cli_tr("cli.tools.inspect_empty")).into_diagnostic()?;
        } else {
            for f in &report.findings {
                let tag = if f.sensitive {
                    cli_tr("cli.tools.tag_sensitive")
                } else {
                    ""
                };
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
    let files_str = cli_tr_plural_fmt(
        "cli.unit.files",
        results.len(),
        &[("count", &format_number(results.len()))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.tools.scrub_header", &[("files", &files_str)])
    )
    .into_diagnostic()?;
    for res in results {
        let status = cli_tr(if res.dry_run {
            "cli.tools.scrub_status_dry"
        } else if res.scrubbed {
            "cli.tools.scrub_status_ok"
        } else {
            "cli.tools.scrub_status_skip"
        });
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.tools.scrub_result_line",
                &[
                    ("status", status),
                    ("format", &format!("{:?}", res.format)),
                    ("before", &format_bytes(res.bytes_before)),
                    ("after", &format_bytes(res.bytes_after)),
                    ("chunks", &format_number(res.chunks_removed)),
                    ("path", &res.path.display().to_string()),
                    ("note", &res.note),
                ],
            )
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
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "VolumeSanitizationReady")],
                        )
                    )
                })?;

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
        Some(true) => cli_tr("cli.tools.ssd_yes"),
        Some(false) => cli_tr("cli.tools.ssd_no"),
        None => cli_tr("monitor.smart_unknown"),
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.tools.sanitize_header",
            &[("path", &path.display().to_string())],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.tools.sanitize_fs",
            &[(
                "fs",
                profile
                    .filesystem
                    .as_deref()
                    .unwrap_or_else(|| cli_tr("monitor.smart_unknown")),
            )],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.tools.sanitize_ssd", &[("ssd", ssd_str)])
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.tools.sanitize_cow",
            &[(
                "cow",
                cli_tr(if profile.is_cow_fs {
                    "cli.common.yes"
                } else {
                    "cli.common.no"
                }),
            )],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.tools.sanitize_nist",
            &[("guidance", &profile.nist_guidance)],
        )
    )
    .into_diagnostic()?;
    Ok(())
}

fn write_privacy_domains_human(
    out: &mut dyn Write,
    entries: &[DomainStorageEntry],
) -> miette::Result<()> {
    let domains_str = cli_tr_plural_fmt(
        "cli.unit.domains",
        entries.len(),
        &[("count", &format_number(entries.len()))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.tools.domains_header", &[("domains", &domains_str)])
    )
    .into_diagnostic()?;
    if entries.is_empty() {
        writeln!(out, "{}", cli_tr("cli.tools.domains_empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {} {:>8} {:>12} {} {}",
        pad_display(cli_tr("cli.tools.col_domain"), 28),
        pad_display(cli_tr("cli.tools.col_browsers"), 20),
        cli_tr("cli.tools.col_cookies"),
        cli_tr("cli.tools.col_storage"),
        pad_display(cli_tr("cli.tools.col_allowlisted"), 12),
        cli_tr("cli.tools.col_login"),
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
            "{} {} {:>8} {:>12} {} {}",
            pad_display(&entry.domain, 28),
            pad_display(&browsers, 20),
            format_number(entry.cookie_count),
            format_bytes(entry.total_bytes),
            pad_display(
                cli_tr(if entry.is_allowlisted {
                    "cli.common.yes"
                } else {
                    "cli.common.no"
                }),
                12,
            ),
            cli_tr(if entry.is_suggested_login {
                "cli.common.yes"
            } else {
                "cli.common.no"
            }),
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
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "BrowserExtensionsReady")],
                        )
                    )
                })?;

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
    let exts_str = cli_tr_plural_fmt(
        "cli.unit.extensions",
        extensions.len(),
        &[("count", &format_number(extensions.len()))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.tools.extensions_header", &[("extensions", &exts_str)])
    )
    .into_diagnostic()?;
    if extensions.is_empty() {
        writeln!(out, "{}", cli_tr("cli.tools.extensions_empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {} {} {} {:>10} {} {}",
        pad_display(cli_tr("cli.tools.col_browser"), 10),
        pad_display(cli_tr("cli.tools.col_profile"), 16),
        pad_display(cli_tr("cli.tools.col_name"), 28),
        pad_display(cli_tr("cli.tools.col_version"), 12),
        cli_tr("cli.scan.col_size"),
        pad_display(cli_tr("cli.tools.col_state"), 9),
        cli_tr("cli.tools.col_risk_flags"),
    )
    .into_diagnostic()?;
    for ext in extensions {
        let state = match ext.enabled {
            Some(true) => cli_tr("cli.common.enabled"),
            Some(false) => cli_tr("cli.common.disabled"),
            None => cli_tr("monitor.smart_unknown"),
        };
        let flags = if ext.risk_flags.is_empty() {
            "-".to_string()
        } else {
            ext.risk_flags.join(", ")
        };
        writeln!(
            out,
            "{} {} {} {} {:>10} {} {}",
            pad_display(&ext.browser, 10),
            pad_display(&ext.profile, 16),
            pad_display(&ext.name, 28),
            pad_display(&ext.version, 12),
            format_bytes(ext.size_bytes),
            pad_display(state, 9),
            flags
        )
        .into_diagnostic()?;
    }
    Ok(())
}
