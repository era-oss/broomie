use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use broomie_core::cleaners::dev::docker::deduplicate_overlapping_prune_items;
use broomie_core::cleaners::{
    CleanItem, CleanMethod, CleanerCategory, ProjectActivityStatus, RiskLevel, ScanFilter,
    scan_external_volume,
};
use broomie_core::platform::{
    PlatformProfile, PrivilegeLevel, SysProcessBackend, is_cloud_placeholder,
};
use broomie_core::{
    BroomieError, CleanItemOutcome, CleanSummary, CleanupPlan, CoreBackend, CoreCommand, CoreEvent,
    DeletionMode, SafetyError, SafetyGuard, ScanProfile, ScanSummary, ScriptFormat,
    clean_items_to_script_actions, emit_script, verify_cleanup_plan, write_clean_report_ledger,
};
use miette::{IntoDiagnostic, miette};
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::cli::{CleanArgs, DevArgs, InstallersArgs, PlanArgs, ScanArgs};
use crate::commands::daemon::submit_detached_job;
use crate::commands::{
    ConfirmPolicy, CtrlCGuard, ElevationAttempt, ElevationRetryConfig, ElevationRetryOutcome,
    PasswordPolicy, clean_outcome_label, cleaner_category_label, deletion_mode_label,
    execute_with_elevation_retries, load_paths_from_source, resolve_cwd_path,
    resolve_pre_mutation_mode, risk_level_label, run_command, run_command_core,
    run_with_pre_mutation_mode,
};
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, cli_tr_plural_fmt, format_bytes, format_number, pad_display,
    truncate, write_json,
};

pub(crate) fn scan_profile_label(profile: ScanProfile) -> &'static str {
    match profile {
        ScanProfile::Quick => cli_tr("cli.scan.profile_quick"),
        ScanProfile::Dev => cli_tr("cli.scan.profile_dev"),
        ScanProfile::Deep => cli_tr("cli.scan.profile_deep"),
    }
}

fn categories_for_profile(profile: ScanProfile) -> Option<Vec<CleanerCategory>> {
    match profile {
        ScanProfile::Quick => Some(vec![
            CleanerCategory::System,
            CleanerCategory::Browser,
            CleanerCategory::App,
            CleanerCategory::Privacy,
        ]),
        ScanProfile::Dev => Some(vec![
            CleanerCategory::DevGlobal,
            CleanerCategory::DevProject,
            CleanerCategory::AiAgent,
        ]),
        ScanProfile::Deep => None,
    }
}

pub async fn run_scan_detached(
    args: ScanArgs,
    json: bool,
    standalone: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let profile: ScanProfile = args.profile.into();
    let cmd = CoreCommand::ScanCleaners {
        profile,
        filter: None,
        idle_days_override: None,
        include_recent_projects: false,
        sweep_days: None,
    };
    let label = format!("scan ({profile:?})");
    submit_detached_job(standalone, label, cmd, json, out).await
}

pub async fn run_scan(
    args: ScanArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    standalone: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if args.detach {
        return run_scan_detached(args, json, standalone, out).await;
    }

    let profile: ScanProfile = args.profile.into();
    let cmd = CoreCommand::ScanCleaners {
        profile,
        filter: None,
        idle_days_override: None,
        include_recent_projects: false,
        sweep_days: None,
    };
    let events = run_command(backend, cmd).await?;

    let summary = extract_scan_summary(events)?;
    if json {
        return write_json(out, &summary);
    }

    write_scan_human(out, &summary, cli_tr("cli.scan.heading_summary"))
}

pub async fn run_plan(
    args: PlanArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let profile: ScanProfile = args.profile.into();
    let deletion_mode: DeletionMode = args.mode.into();
    let events = run_command(
        backend,
        CoreCommand::GenerateCleanupPlan {
            profile,
            deletion_mode,
            filter: None,
        },
    )
    .await?;

    let plan = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::CleanupPlanReady(plan) => Some(*plan),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "CleanupPlanReady")],
                )
            )
        })?;

    verify_cleanup_plan(&plan, None).map_err(miette::Report::new)?;

    let saved_path = if let Some(raw_out) = args.out {
        let resolved = resolve_cwd_path(raw_out)?;
        let json_bytes = serde_json::to_vec_pretty(&plan).into_diagnostic()?;
        write_file_atomic(&resolved, &json_bytes)?;
        Some(resolved)
    } else {
        None
    };

    if json {
        return write_json(out, &plan);
    }

    write_plan_human(out, &plan, saved_path.as_deref())
}

pub(crate) fn script_format_for_path(path: &Path) -> ScriptFormat {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("ps1") => ScriptFormat::Ps1,
        _ => ScriptFormat::Sh,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CleanEmitScriptOutput {
    pub emitted_script: PathBuf,
    pub format: ScriptFormat,
    pub action_count: usize,
    #[serde(flatten)]
    pub summary: CleanSummary,
}

pub(crate) fn write_file_atomic(target: &std::path::Path, bytes: &[u8]) -> miette::Result<()> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).into_diagnostic()?;
    }
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("cleanup-plan.json");
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{nanos}"));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .into_diagnostic()?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        if std::fs::remove_file(&tmp_path).is_err() {
            // Best-effort cleanup of temp file.
        }
        return Err(err).into_diagnostic();
    }
    drop(file);
    if let Err(err) = std::fs::rename(&tmp_path, target) {
        if std::fs::remove_file(&tmp_path).is_err() {
            // Best-effort cleanup of temp file.
        }
        return Err(err).into_diagnostic();
    }
    Ok(())
}

fn write_plan_human(
    out: &mut dyn Write,
    plan: &CleanupPlan,
    saved_path: Option<&std::path::Path>,
) -> miette::Result<()> {
    let items_str = cli_tr_plural_fmt(
        "cli.unit.items",
        plan.items.len(),
        &[("count", &format_number(plan.items.len()))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.scan.plan_header",
            &[
                ("ver", &plan.version.to_string()),
                ("profile", scan_profile_label(plan.profile)),
                ("mode", deletion_mode_label(plan.deletion_mode)),
                ("items", &items_str),
                ("total", &format_bytes(plan.total_bytes)),
                ("selected", &format_bytes(plan.selected_bytes)),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(out, "  plan_sha256: {}", plan.plan_sha256).into_diagnostic()?;
    if let Some(path) = saved_path {
        writeln!(out, "  written_to:  {}", path.display()).into_diagnostic()?;
    }

    let file_arg = saved_path
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "<plan.json>".to_string());
    writeln!(
        out,
        "  apply_cmd:   broomie clean --apply-plan {} --verify-sha256 {}",
        file_arg, plan.plan_sha256
    )
    .into_diagnostic()?;

    if plan.items.is_empty() {
        writeln!(out, "{}", cli_tr("cli.scan.plan_empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {} {} {} {:>10}  {}",
        pad_display(cli_tr("cli.scan.col_sel"), 3),
        pad_display(cli_tr("cli.scan.col_id"), 30),
        pad_display(cli_tr("cli.scan.col_category"), 11),
        pad_display(cli_tr("cli.scan.col_risk"), 8),
        cli_tr("cli.scan.col_size"),
        cli_tr("cli.scan.col_path"),
    )
    .into_diagnostic()?;
    for item in &plan.items {
        let sel = if item.selected_by_default {
            "[x]"
        } else {
            "[ ]"
        };
        writeln!(
            out,
            "{:<3} {} {} {} {:>10}  {}",
            sel,
            pad_display(&item.id, 30),
            pad_display(cleaner_category_label(item.category), 11),
            pad_display(risk_level_label(item.risk), 8),
            format_bytes(item.size_bytes),
            item.path.display()
        )
        .into_diagnostic()?;
    }

    Ok(())
}

pub async fn run_clean(
    args: CleanArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    password_policy: &PasswordPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let pre_mutation_override = resolve_pre_mutation_mode(args.snapshot, args.no_snapshot)?;
    let mut mode = if args.dry_run {
        DeletionMode::DryRun
    } else if args.shred {
        DeletionMode::Shred
    } else if args.permanent {
        DeletionMode::Permanent
    } else {
        DeletionMode::Trash
    };

    if args.paths_from.is_some() && (args.apply_plan.is_some() || args.external.is_some()) {
        return Err(CliExitError::usage(
            "conflicting_flags",
            cli_tr("cli.scan.err_conflicting_paths_from"),
        )
        .into());
    }

    if matches!(args.paths_from.as_deref(), Some(p) if p == Path::new("-"))
        && args.password_stdin
        && mode != DeletionMode::DryRun
    {
        return Err(CliExitError::usage(
            "conflicting_stdin",
            cli_tr("cli.scan.err_conflicting_stdin"),
        )
        .into());
    }

    if args.apply_plan.is_none() && args.password_stdin && !args.yes && mode != DeletionMode::DryRun
    {
        return Err(CliExitError::usage(
            "password_stdin_requires_yes",
            cli_tr("cli.common.pass_stdin_requires_y"),
        )
        .into());
    }

    let only_ids: Vec<String> = args
        .only
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !args.only.is_empty() && only_ids.is_empty() {
        return Err(CliExitError::usage("invalid_only", cli_tr("cli.scan.err_only_empty")).into());
    }

    let report_file = args.report_file.clone().map(resolve_cwd_path).transpose()?;

    let has_only = !only_ids.is_empty();
    let mut selected_items: Vec<CleanItem> = if let Some(ref paths_source) = args.paths_from {
        let raw_paths = load_paths_from_source(paths_source, args.null_delimited)?;
        let mut seen = HashSet::new();
        let mut items = Vec::with_capacity(raw_paths.len());
        for raw_path in raw_paths {
            let resolved = resolve_cwd_path(raw_path)?;
            if !seen.insert(resolved.clone()) {
                continue;
            }
            let meta = std::fs::symlink_metadata(&resolved);
            let is_broken_symlink = meta
                .as_ref()
                .map(|m| m.file_type().is_symlink() && !resolved.exists())
                .unwrap_or(false);
            let size_bytes = meta
                .as_ref()
                .map(|m| if m.is_file() { m.len() } else { 0 })
                .unwrap_or(0);
            let item = CleanItem {
                id: format!("paths_from:{}", resolved.display()),
                cleaner_id: "cli.paths_from".to_string(),
                label: format!("Explicit path: {}", resolved.display()),
                allowed_root: if is_broken_symlink {
                    None
                } else {
                    resolved.parent().map(Path::to_path_buf)
                },
                path: resolved,
                size_bytes,
                file_count: 1,
                category: CleanerCategory::Disk,
                risk: RiskLevel::Moderate,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: Some("Provided via --paths-from".to_string()),
            };
            if !has_only
                || only_ids
                    .iter()
                    .any(|id| id == &item.cleaner_id || id == &item.id)
            {
                items.push(item);
            }
        }
        items
    } else if let Some(ref raw_plan_path) = args.apply_plan {
        let plan_path = resolve_cwd_path(raw_plan_path.clone())?;
        let raw_bytes = std::fs::read(&plan_path).into_diagnostic()?;
        let plan: CleanupPlan = serde_json::from_slice(&raw_bytes).into_diagnostic()?;
        verify_cleanup_plan(&plan, args.verify_sha256.as_deref()).map_err(miette::Report::new)?;

        if !args.dry_run && !args.shred && !args.permanent {
            mode = plan.deletion_mode;
        }

        if args.elevate {
            plan.items
                .into_iter()
                .filter(|i| {
                    i.selected_by_default
                        || (i.requires_elevation.is_some()
                            && matches!(i.risk, RiskLevel::Safe | RiskLevel::Moderate))
                })
                .collect()
        } else {
            plan.items
                .into_iter()
                .filter(|i| i.selected_by_default)
                .collect()
        }
    } else if let Some(ref ext_root) = args.external {
        let root_owned = resolve_cwd_path(ext_root.clone())?;
        let cancel = CancellationToken::new();
        let _ctrl_c = CtrlCGuard::spawn(&cancel);
        let cancel_bg = cancel.clone();
        let ext_items =
            tokio::task::spawn_blocking(move || scan_external_volume(&root_owned, &cancel_bg))
                .await
                .into_diagnostic()?
                .map_err(|e| miette!("{e}"))?;
        drop(_ctrl_c);

        if has_only {
            ext_items
                .into_iter()
                .filter(|item| {
                    only_ids
                        .iter()
                        .any(|id| id == &item.cleaner_id || id == &item.id)
                })
                .collect()
        } else {
            ext_items
                .into_iter()
                .filter(|item| item.selected_by_default)
                .collect()
        }
    } else {
        let profile = match args.profile {
            Some(p) => p.into(),
            None if has_only => ScanProfile::Deep,
            None => backend.config().default_profile,
        };

        let categories_for_explicit_profile = args
            .profile
            .map(ScanProfile::from)
            .and_then(categories_for_profile);

        let filter = if has_only {
            Some(ScanFilter {
                categories: categories_for_explicit_profile,
                only_ids: Some(only_ids),
                include_elevation_locked: true,
            })
        } else if args.elevate {
            Some(ScanFilter {
                categories: categories_for_profile(profile),
                only_ids: None,
                include_elevation_locked: true,
            })
        } else {
            None
        };

        let scan_events = run_command(
            backend,
            CoreCommand::ScanCleaners {
                profile,
                filter,
                idle_days_override: None,
                include_recent_projects: has_only,
                sweep_days: None,
            },
        )
        .await?;

        let scan_summary = extract_scan_summary(scan_events)?;
        if has_only {
            scan_summary.items
        } else if args.elevate {
            scan_summary
                .items
                .into_iter()
                .filter(|i| {
                    i.selected_by_default
                        || (i.requires_elevation.is_some()
                            && matches!(i.risk, RiskLevel::Safe | RiskLevel::Moderate))
                })
                .collect()
        } else {
            scan_summary
                .items
                .into_iter()
                .filter(|i| i.selected_by_default)
                .collect()
        }
    };
    deduplicate_overlapping_prune_items(&mut selected_items);

    if args.password_stdin && !args.yes && mode != DeletionMode::DryRun {
        return Err(CliExitError::usage(
            "password_stdin_requires_yes",
            cli_tr("cli.common.pass_stdin_requires_y"),
        )
        .into());
    }

    let items_for_report = report_file.as_ref().map(|_| selected_items.clone());

    let wants_elevation = args.elevate || args.password_stdin || has_only;
    let allow_elevated_dry_run = wants_elevation;

    if let Some(ref raw_script_path) = args.emit_script {
        let script_path = resolve_cwd_path(raw_script_path.clone())?;
        let script_mode = if args.shred {
            DeletionMode::Shred
        } else if args.permanent {
            DeletionMode::Permanent
        } else if args.apply_plan.is_some() {
            mode
        } else if args.dry_run {
            DeletionMode::DryRun
        } else {
            DeletionMode::Trash
        };
        let eval = evaluate_dry_run_with_safety(backend, selected_items, allow_elevated_dry_run)?;
        let actions = clean_items_to_script_actions(&eval.scriptable_items, script_mode);
        let format = script_format_for_path(&script_path);
        let script_text =
            emit_script(format, "broomie clean", &actions).map_err(miette::Report::new)?;
        write_file_atomic(&script_path, script_text.as_bytes())?;

        let clean_summary = eval.summary;
        if let Some(ref report_path) = report_file {
            let items_snapshot = items_for_report.as_deref().unwrap_or(&[]);
            write_clean_report_ledger(report_path, &clean_summary, items_snapshot)
                .map_err(miette::Report::new)?;
        }

        if json {
            return write_json(
                out,
                &CleanEmitScriptOutput {
                    emitted_script: script_path,
                    format,
                    action_count: actions.len(),
                    summary: clean_summary,
                },
            );
        }

        write_clean_human(out, &clean_summary)?;
        let actions_str = cli_tr_plural_fmt(
            "cli.unit.actions",
            actions.len(),
            &[("count", &format_number(actions.len()))],
        );
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.scan.emitted_script",
                &[
                    ("path", &script_path.display().to_string()),
                    ("actions", &actions_str),
                    ("format", &format!("{format:?}")),
                ],
            )
        )
        .into_diagnostic()?;
        return Ok(());
    }

    let elevated_count = selected_items
        .iter()
        .filter(|item| item.requires_elevation.is_some())
        .count();

    if mode != DeletionMode::DryRun && !args.yes && !selected_items.is_empty() {
        let total_bytes: u64 = selected_items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
        let elev_note = if elevated_count > 0 {
            let admin_str = cli_tr_plural_fmt(
                "cli.unit.admin_items",
                elevated_count,
                &[("count", &format_number(elevated_count))],
            );
            cli_tr_fmt("cli.scan.includes_admin", &[("items", &admin_str)])
        } else {
            String::new()
        };
        let trash_elev_suffix = if elevated_count > 0 && mode == DeletionMode::Trash {
            cli_tr("cli.scan.trash_elev_suffix")
        } else {
            ""
        };
        let items_str = cli_tr_plural_fmt(
            "cli.unit.items",
            selected_items.len(),
            &[("count", &format_number(selected_items.len()))],
        );
        let prompt = cli_tr_fmt(
            "cli.scan.clean_confirm_prompt",
            &[
                ("items", &items_str),
                ("bytes", &format_bytes(total_bytes)),
                ("elev", &elev_note),
                ("mode", deletion_mode_label(mode)),
                ("trash_elev", trash_elev_suffix),
            ],
        );
        if !confirm.confirm_destructive(&prompt, mode)? {
            return Err(CliExitError::cancelled(cli_tr("cli.scan.clean_aborted")).into());
        }
    }

    let profile_info = backend.profile();
    let clean_summary = if mode == DeletionMode::DryRun {
        evaluate_dry_run_with_safety(backend, selected_items, allow_elevated_dry_run)?.summary
    } else if profile_info.privilege == PrivilegeLevel::User
        && elevated_count > 0
        && wants_elevation
    {
        let allow_permanent_for_elevated =
            !args.yes && mode == DeletionMode::Trash && elevated_count > 0;
        let clean_events = run_with_pre_mutation_mode(
            backend,
            pre_mutation_override,
            false,
            execute_elevated_clean(
                backend,
                password_policy,
                selected_items,
                mode,
                elevated_count,
                args.elevate,
                args.password_stdin,
                allow_permanent_for_elevated,
                &profile_info,
            ),
        )
        .await?;
        extract_clean_summary(clean_events)?
    } else {
        let clean_events = run_with_pre_mutation_mode(
            backend,
            pre_mutation_override,
            false,
            run_command(
                backend,
                CoreCommand::CleanItems {
                    items: selected_items,
                    mode,
                    allow_active: false,
                },
            ),
        )
        .await?;
        extract_clean_summary(clean_events)?
    };
    if let Some(ref report_path) = report_file {
        let items_snapshot = items_for_report.as_deref().unwrap_or(&[]);
        write_clean_report_ledger(report_path, &clean_summary, items_snapshot)
            .map_err(miette::Report::new)?;
    }

    if json {
        write_json(out, &clean_summary)?;
    } else {
        write_clean_human(out, &clean_summary)?;
    }

    ensure_clean_did_not_fail_all(&clean_summary)
}

#[allow(clippy::too_many_arguments)]
async fn execute_elevated_clean(
    backend: &Arc<dyn CoreBackend>,
    password_policy: &PasswordPolicy,
    selected_items: Vec<CleanItem>,
    mode: DeletionMode,
    elevated_count: usize,
    elevate_flag: bool,
    password_stdin_flag: bool,
    allow_permanent_for_elevated: bool,
    profile: &PlatformProfile,
) -> miette::Result<Vec<CoreEvent>> {
    let elev_items_str = cli_tr_plural_fmt(
        "cli.unit.elevated_items",
        elevated_count,
        &[("count", &format_number(elevated_count))],
    );
    let native_notice = cli_tr_fmt("cli.scan.native_notice", &[("items", &elev_items_str)]);
    let interactive_prompt = cli_tr_fmt("cli.scan.sudo_prompt", &[("items", &elev_items_str)]);
    let outcome = execute_with_elevation_retries(
        ElevationRetryConfig {
            profile,
            password_policy,
            password_stdin: password_stdin_flag,
            passwordless_available: backend.has_passwordless_elevation(),
            native_notice: Some(&native_notice),
            interactive_prompt: &interactive_prompt,
        },
        |credential| {
            let backend = Arc::clone(backend);
            let items = selected_items.clone();
            async move {
                let res = run_command_core(
                    &backend,
                    CoreCommand::CleanItemsElevated {
                        items,
                        mode,
                        allow_active: false,
                        credential,
                        allow_permanent_for_elevated,
                    },
                )
                .await;
                Ok(ElevationAttempt::from_core_result(res))
            }
        },
    )
    .await?;

    match outcome {
        ElevationRetryOutcome::Completed(events) => Ok(events),
        ElevationRetryOutcome::NonInteractive => {
            if elevate_flag {
                return Err(CliExitError::usage(
                    "elevate_requires_tty",
                    cli_tr("cli.scan.elevate_requires_tty"),
                )
                .into());
            }
            run_command(
                backend,
                CoreCommand::CleanItems {
                    items: selected_items,
                    mode,
                    allow_active: false,
                },
            )
            .await
        }
    }
}

pub async fn run_dev(
    args: DevArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let sweep_days = args.sweep_days;
    let scan_events = run_command(
        backend,
        CoreCommand::ScanCleaners {
            profile: ScanProfile::Dev,
            filter: None,
            idle_days_override: args.idle_days,
            include_recent_projects: args.all || sweep_days.is_some(),
            sweep_days,
        },
    )
    .await?;

    let mut summary = extract_scan_summary(scan_events)?;

    if sweep_days.is_some() && !args.all {
        summary
            .items
            .retain(|i| !matches!(i.activity, Some(ProjectActivityStatus::Recent { .. })));
        summary.total_bytes = summary
            .items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
        summary.selected_bytes = summary
            .items
            .iter()
            .filter(|item| item.selected_by_default)
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
    }

    if !args.clean {
        if json {
            return write_json(out, &summary);
        }
        return write_scan_human(out, &summary, cli_tr("cli.scan.heading_dev"));
    }

    let mode = if args.dry_run {
        DeletionMode::DryRun
    } else {
        DeletionMode::Trash
    };

    let selected_target_dirs: HashSet<PathBuf> = summary
        .items
        .iter()
        .filter(|i| i.selected_by_default && i.category == CleanerCategory::DevProject)
        .map(|i| i.path.clone())
        .collect();

    let mut selected_items: Vec<CleanItem> = summary
        .items
        .into_iter()
        .filter(|i| {
            i.selected_by_default
                || (sweep_days.is_some()
                    && i.cleaner_id == "dev.rust.sweep"
                    && i.active_pids.is_empty()
                    && !i
                        .allowed_root
                        .as_ref()
                        .is_some_and(|root| selected_target_dirs.contains(root)))
        })
        .collect();
    deduplicate_overlapping_prune_items(&mut selected_items);

    if mode != DeletionMode::DryRun && !args.yes && !selected_items.is_empty() {
        let total_bytes: u64 = selected_items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
        let items_str = cli_tr_plural_fmt(
            "cli.unit.items",
            selected_items.len(),
            &[("count", &format_number(selected_items.len()))],
        );
        let prompt = cli_tr_fmt(
            "cli.scan.dev_clean_prompt",
            &[("items", &items_str), ("bytes", &format_bytes(total_bytes))],
        );
        if !confirm.confirm_destructive(&prompt, mode)? {
            return Err(CliExitError::cancelled(cli_tr("cli.scan.dev_clean_aborted")).into());
        }
    }

    let clean_summary = if mode == DeletionMode::DryRun {
        evaluate_dry_run_with_safety(backend, selected_items, false)?.summary
    } else {
        let clean_events = run_command(
            backend,
            CoreCommand::CleanItems {
                items: selected_items,
                mode,
                allow_active: false,
            },
        )
        .await?;
        extract_clean_summary(clean_events)?
    };
    if json {
        write_json(out, &clean_summary)?;
    } else {
        write_clean_human(out, &clean_summary)?;
    }

    ensure_clean_did_not_fail_all(&clean_summary)
}

pub async fn run_installers(
    args: InstallersArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let scan_events = run_command(
        backend,
        CoreCommand::ScanCleaners {
            profile: ScanProfile::Deep,
            filter: Some(ScanFilter {
                categories: None,
                only_ids: Some(vec!["system.installers".to_string()]),
                include_elevation_locked: false,
            }),
            idle_days_override: None,
            include_recent_projects: false,
            sweep_days: None,
        },
    )
    .await?;

    let summary = extract_scan_summary(scan_events)?;

    if !args.clean {
        if json {
            return write_json(out, &summary);
        }
        return write_scan_human(out, &summary, cli_tr("cli.scan.heading_installers"));
    }

    let mode = if args.dry_run {
        DeletionMode::DryRun
    } else {
        DeletionMode::Trash
    };

    let selected_items = summary.items;
    if mode != DeletionMode::DryRun && !args.yes && !selected_items.is_empty() {
        let total_bytes: u64 = selected_items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
        let pkgs_str = cli_tr_plural_fmt(
            "cli.unit.packages_dev",
            selected_items.len(),
            &[("count", &format_number(selected_items.len()))],
        );
        let prompt = cli_tr_fmt(
            "cli.scan.installers_clean_prompt",
            &[("items", &pkgs_str), ("bytes", &format_bytes(total_bytes))],
        );
        if !confirm.confirm_destructive(&prompt, mode)? {
            return Err(
                CliExitError::cancelled(cli_tr("cli.scan.installers_clean_aborted")).into(),
            );
        }
    }

    let clean_summary = if mode == DeletionMode::DryRun {
        evaluate_dry_run_with_safety(backend, selected_items, false)?.summary
    } else {
        let clean_events = run_command(
            backend,
            CoreCommand::CleanItems {
                items: selected_items,
                mode,
                allow_active: false,
            },
        )
        .await?;
        extract_clean_summary(clean_events)?
    };
    if json {
        write_json(out, &clean_summary)?;
    } else {
        write_clean_human(out, &clean_summary)?;
    }

    ensure_clean_did_not_fail_all(&clean_summary)
}

pub(crate) struct DryRunEvaluation {
    pub(crate) summary: CleanSummary,
    pub(crate) scriptable_items: Vec<CleanItem>,
}

/// Evaluates `items` in dry-run mode through [`SafetyGuard`] and active-process checks without
/// mutating files or SQLite audit logs, returning both the summary and the subset safe to emit.
pub(crate) fn evaluate_dry_run_with_safety(
    backend: &Arc<dyn CoreBackend>,
    items: Vec<CleanItem>,
    allow_elevated: bool,
) -> miette::Result<DryRunEvaluation> {
    let ts_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let session_id = format!("dry-run-{ts_ms}");
    let paths = backend.paths();
    let profile = backend.profile();
    let guard = SafetyGuard::new(&paths, profile.privilege);
    let inspector = SysProcessBackend::new();
    let is_synthetic_mock_env = profile.hostname == "broomie-mock" && !paths.home.exists();

    let mut freed_bytes = 0u64;
    let mut succeeded_count = 0usize;
    let mut failed_count = 0usize;
    let mut skipped_count = 0usize;
    let mut outcomes = Vec::with_capacity(items.len());
    let mut scriptable_items = Vec::with_capacity(items.len());
    let mut first_safety_violation: Option<SafetyError> = None;

    for item in items {
        if item.requires_elevation.is_some()
            && profile.privilege == PrivilegeLevel::User
            && !allow_elevated
        {
            skipped_count += 1;
            outcomes.push(CleanItemOutcome {
                item_id: item.id,
                path: item.path,
                size_bytes: item.size_bytes,
                outcome: "Skipped".to_string(),
                error: Some("Requires elevation".to_string()),
            });
            continue;
        }

        match guard.check_active_process(&item, &inspector, false) {
            Ok(()) => {}
            Err(SafetyError::ActiveProcess { pids, .. }) => {
                skipped_count += 1;
                outcomes.push(CleanItemOutcome {
                    item_id: item.id,
                    path: item.path,
                    size_bytes: item.size_bytes,
                    outcome: "Skipped".to_string(),
                    error: Some(format!("Active process running (PIDs: {pids:?})")),
                });
                continue;
            }
            Err(SafetyError::ProcessProbeInconclusive { .. }) => {
                skipped_count += 1;
                outcomes.push(CleanItemOutcome {
                    item_id: item.id,
                    path: item.path,
                    size_bytes: item.size_bytes,
                    outcome: "Skipped".to_string(),
                    error: Some("Process probe inconclusive (fail-closed)".to_string()),
                });
                continue;
            }
            Err(err) => {
                skipped_count += 1;
                outcomes.push(CleanItemOutcome {
                    item_id: item.id,
                    path: item.path,
                    size_bytes: item.size_bytes,
                    outcome: "Skipped".to_string(),
                    error: Some(err.to_string()),
                });
                continue;
            }
        }

        // Preserve static active markers reported by scanners if present on synthetic items.
        if is_synthetic_mock_env
            && (!item.active_pids.is_empty()
                || matches!(item.activity, Some(ProjectActivityStatus::Active { .. })))
        {
            skipped_count += 1;
            outcomes.push(CleanItemOutcome {
                item_id: item.id,
                path: item.path,
                size_bytes: item.size_bytes,
                outcome: "Skipped".to_string(),
                error: Some("Active process running".to_string()),
            });
            continue;
        }

        let needs_path_validation = matches!(
            item.method,
            CleanMethod::FileDelete
                | CleanMethod::CloudDehydrate
                | CleanMethod::SqliteVacuum
                | CleanMethod::SqliteDomainPrune { .. }
        );
        if needs_path_validation {
            // In synthetic `MockCoreBackend` environments (`!paths.home.exists()`), mock items
            // use virtual POSIX paths under `paths.home` (e.g. `/home/mock-user/...`). On macOS
            // `/home` symlinks into `/System/Volumes/Data/home`, so host-resolving nonexistent
            // synthetic children triggers false `/System` blocks. Enforce protected-path,
            // whitelist, traversal, and lexical `allowed_root` checks without resolving host
            // root symlinks when both `paths.home` and `item.path` are virtual/absent.
            let is_virtual_mock_target = is_synthetic_mock_env
                && item.path.starts_with(&paths.home)
                && std::fs::symlink_metadata(&item.path)
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);

            if is_virtual_mock_target {
                let path_str = item.path.to_string_lossy();
                let has_parent_traversal = item
                    .path
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir));
                let has_nul = item.path.as_os_str().is_empty() || path_str.contains('\0');
                let safety_err = if guard.is_protected_path(&item.path) {
                    Some(SafetyError::ProtectedPath {
                        path: item.path.clone(),
                        reason: "matches protected OS, home, credential, .git, or .env path"
                            .to_string(),
                    })
                } else if guard.is_whitelisted_path(&item.path) {
                    Some(SafetyError::ProtectedPath {
                        path: item.path.clone(),
                        reason: "matches user whitelist entry in <config_dir>/whitelist"
                            .to_string(),
                    })
                } else if has_nul || has_parent_traversal {
                    Some(SafetyError::InvalidPath {
                        path: item.path.clone(),
                        reason: "synthetic path contains invalid or parent-traversal component"
                            .to_string(),
                    })
                } else if let Some(root) = item.allowed_root.as_deref()
                    && !item.path.starts_with(root)
                {
                    Some(SafetyError::SymlinkEscape {
                        path: item.path.clone(),
                        target: item.path.clone(),
                        allowed_root: root.to_path_buf(),
                    })
                } else {
                    None
                };
                if let Some(err) = safety_err {
                    let is_hard_safety = matches!(
                        err,
                        SafetyError::ProtectedPath { .. } | SafetyError::SymlinkEscape { .. }
                    );
                    failed_count += 1;
                    outcomes.push(CleanItemOutcome {
                        item_id: item.id,
                        path: item.path,
                        size_bytes: item.size_bytes,
                        outcome: "Failed".to_string(),
                        error: Some(if is_hard_safety {
                            format!("safety violation: {err}")
                        } else {
                            err.to_string()
                        }),
                    });
                    if is_hard_safety && first_safety_violation.is_none() {
                        first_safety_violation = Some(err);
                    }
                    continue;
                }
            } else {
                match guard.validate_path(&item.path, item.allowed_root.as_deref()) {
                    Ok(()) => {}
                    Err(SafetyError::Io { ref source, .. })
                        if source.kind() == std::io::ErrorKind::NotFound =>
                    {
                        if !is_synthetic_mock_env {
                            skipped_count += 1;
                            outcomes.push(CleanItemOutcome {
                                item_id: item.id,
                                path: item.path,
                                size_bytes: item.size_bytes,
                                outcome: "Skipped".to_string(),
                                error: Some(
                                    "Target no longer exists (vanished after scan)".to_string(),
                                ),
                            });
                            continue;
                        }
                    }
                    Err(
                        err @ (SafetyError::ProtectedPath { .. }
                        | SafetyError::SymlinkEscape { .. }),
                    ) => {
                        failed_count += 1;
                        outcomes.push(CleanItemOutcome {
                            item_id: item.id,
                            path: item.path,
                            size_bytes: item.size_bytes,
                            outcome: "Failed".to_string(),
                            error: Some(format!("safety violation: {err}")),
                        });
                        if first_safety_violation.is_none() {
                            first_safety_violation = Some(err);
                        }
                        continue;
                    }
                    Err(err) => {
                        failed_count += 1;
                        outcomes.push(CleanItemOutcome {
                            item_id: item.id,
                            path: item.path,
                            size_bytes: item.size_bytes,
                            outcome: "Failed".to_string(),
                            error: Some(err.to_string()),
                        });
                        continue;
                    }
                }
            }
        }

        if matches!(item.method, CleanMethod::FileDelete)
            && !is_synthetic_mock_env
            && is_cloud_placeholder(&item.path)
        {
            skipped_count += 1;
            outcomes.push(CleanItemOutcome {
                item_id: item.id,
                path: item.path,
                size_bytes: item.size_bytes,
                outcome: "Skipped".to_string(),
                error: Some("Cloud-only dataless placeholder skipped (0 local bytes)".to_string()),
            });
            continue;
        }

        if matches!(
            item.method,
            CleanMethod::SqliteVacuum | CleanMethod::SqliteDomainPrune { .. }
        ) && let Err(err) = guard.check_sqlite_wal_in_use(&item.path, false)
        {
            skipped_count += 1;
            outcomes.push(CleanItemOutcome {
                item_id: item.id,
                path: item.path,
                size_bytes: item.size_bytes,
                outcome: "Skipped".to_string(),
                error: Some(err.to_string()),
            });
            continue;
        }

        succeeded_count += 1;
        freed_bytes = freed_bytes.saturating_add(item.size_bytes);
        outcomes.push(CleanItemOutcome {
            item_id: item.id.clone(),
            path: item.path.clone(),
            size_bytes: item.size_bytes,
            outcome: "DryRun".to_string(),
            error: None,
        });
        scriptable_items.push(item);
    }

    if succeeded_count == 0
        && skipped_count == 0
        && let Some(err) = first_safety_violation
    {
        return Err(miette::Report::new(BroomieError::SafetyViolation(err)));
    }

    Ok(DryRunEvaluation {
        summary: CleanSummary {
            session_id,
            mode: DeletionMode::DryRun,
            freed_bytes,
            succeeded_count,
            failed_count,
            skipped_count,
            outcomes,
        },
        scriptable_items,
    })
}

pub(crate) fn ensure_clean_did_not_fail_all(summary: &CleanSummary) -> miette::Result<()> {
    if summary.mode != DeletionMode::DryRun
        && summary.failed_count > 0
        && summary.succeeded_count == 0
    {
        let items_str = cli_tr_plural_fmt(
            "cli.unit.attempted_items",
            summary.failed_count,
            &[("count", &format_number(summary.failed_count))],
        );
        return Err(miette!(
            "{}",
            cli_tr_fmt(
                "cli.scan.clean_failed_all",
                &[("items", &items_str), ("session", &summary.session_id)],
            )
        ));
    }
    Ok(())
}

pub(crate) fn extract_scan_summary(events: Vec<CoreEvent>) -> miette::Result<ScanSummary> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::ScanCompleted(summary) => Some(summary),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "ScanCompleted")],
                )
            )
        })
}

pub(crate) fn extract_clean_summary(events: Vec<CoreEvent>) -> miette::Result<CleanSummary> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::CleanCompleted(summary) => Some(summary),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "CleanCompleted")],
                )
            )
        })
}

fn activity_badge(item: &CleanItem) -> String {
    let mut tags = Vec::new();
    if let Some(activity) = &item.activity {
        match activity {
            ProjectActivityStatus::Stale { idle_days } => {
                tags.push(cli_tr_fmt(
                    "cli.scan.badge_stale",
                    &[("days", &idle_days.to_string())],
                ));
            }
            ProjectActivityStatus::Recent { idle_days } => {
                tags.push(cli_tr_fmt(
                    "cli.scan.badge_recent",
                    &[("days", &idle_days.to_string())],
                ));
            }
            ProjectActivityStatus::Active { pids } => {
                tags.push(cli_tr_fmt(
                    "cli.scan.badge_active",
                    &[("pids", &format!("{pids:?}"))],
                ));
            }
        }
    }
    if !item.active_pids.is_empty() {
        tags.push(cli_tr_fmt(
            "cli.scan.badge_running",
            &[("pids", &format!("{:?}", item.active_pids))],
        ));
    }
    if item.requires_elevation.is_some() {
        tags.push(cli_tr("cli.scan.badge_elevated").to_string());
    }
    if tags.is_empty() {
        "-".to_string()
    } else {
        tags.join(", ")
    }
}

fn write_scan_human(
    out: &mut dyn Write,
    summary: &ScanSummary,
    heading: &str,
) -> miette::Result<()> {
    let items_str = cli_tr_plural_fmt(
        "cli.unit.items",
        summary.items.len(),
        &[("count", &format_number(summary.items.len()))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.scan.scan_header",
            &[
                ("heading", heading),
                ("profile", scan_profile_label(summary.profile)),
                ("items", &items_str),
                ("total", &format_bytes(summary.total_bytes)),
                ("selected", &format_bytes(summary.selected_bytes)),
                ("ms", &summary.duration_ms.to_string()),
            ],
        )
    )
    .into_diagnostic()?;

    if summary.items.is_empty() {
        writeln!(out, "{}", cli_tr("cli.scan.scan_empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {} {} {} {:>10}  {}  {}",
        pad_display(cli_tr("cli.scan.col_sel"), 3),
        pad_display(cli_tr("cli.scan.col_id"), 30),
        pad_display(cli_tr("cli.scan.col_category"), 11),
        pad_display(cli_tr("cli.scan.col_risk"), 8),
        cli_tr("cli.scan.col_size"),
        pad_display(cli_tr("cli.scan.col_status"), 18),
        cli_tr("cli.scan.col_path"),
    )
    .into_diagnostic()?;

    for item in &summary.items {
        let sel = if item.selected_by_default {
            "[x]"
        } else {
            "[ ]"
        };
        writeln!(
            out,
            "{:<3} {} {} {} {:>10}  {}  {}",
            sel,
            pad_display(&item.id, 30),
            pad_display(cleaner_category_label(item.category), 11),
            pad_display(risk_level_label(item.risk), 8),
            format_bytes(item.size_bytes),
            pad_display(&activity_badge(item), 18),
            item.path.display()
        )
        .into_diagnostic()?;
    }

    Ok(())
}

pub(crate) fn write_clean_human(out: &mut dyn Write, summary: &CleanSummary) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.scan.clean_summary_header",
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

    if summary.outcomes.is_empty() {
        writeln!(out, "{}", cli_tr("cli.scan.clean_empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {:>10} {} {}",
        pad_display(cli_tr("cli.scan.col_outcome"), 10),
        cli_tr("cli.scan.col_size"),
        pad_display(cli_tr("cli.scan.col_id"), 30),
        cli_tr("cli.scan.col_path"),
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
            "{} {:>10} {} {}{}",
            pad_display(clean_outcome_label(&o.outcome), 10),
            format_bytes(o.size_bytes),
            pad_display(&truncate(&o.item_id, 30), 30),
            o.path.display(),
            err_suffix
        )
        .into_diagnostic()?;
    }

    Ok(())
}
