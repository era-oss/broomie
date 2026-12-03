use std::collections::HashSet;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::cleaners::dev::docker::deduplicate_overlapping_prune_items;
use broomie_core::cleaners::{
    CleanItem, CleanerCategory, ProjectActivityStatus, RiskLevel, ScanFilter, scan_external_volume,
};
use broomie_core::platform::{
    ElevationCredential, ElevationPassword, PlatformProfile, PrivilegeLevel,
};
use broomie_core::{
    BroomieError, CleanItemOutcome, CleanSummary, CoreBackend, CoreCommand, CoreEvent,
    DeletionMode, ScanProfile, ScanSummary, write_clean_report_ledger,
};
use miette::{IntoDiagnostic, miette};
use tokio_util::sync::CancellationToken;

use crate::cli::{CleanArgs, DevArgs, InstallersArgs, ScanArgs};
use crate::commands::daemon::submit_detached_job;
use crate::commands::{ConfirmPolicy, CtrlCGuard, PasswordPolicy, run_command, run_command_core};
use crate::output::{format_bytes, pad_display, truncate, write_json};

const MAX_AUTH_ATTEMPTS: usize = 3;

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
    submit_detached_job(standalone, label, cmd, args.json, out).await
}

pub async fn run_scan(
    args: ScanArgs,
    backend: &Arc<dyn CoreBackend>,
    standalone: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if args.detach {
        return run_scan_detached(args, standalone, out).await;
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
    if args.json {
        return write_json(out, &summary);
    }

    write_scan_human(out, &summary, "Scan Summary")
}

pub async fn run_clean(
    args: CleanArgs,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    password_policy: &PasswordPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let mode = if args.dry_run {
        DeletionMode::DryRun
    } else if args.shred {
        DeletionMode::Shred
    } else if args.permanent {
        DeletionMode::Permanent
    } else {
        DeletionMode::Trash
    };

    if args.password_stdin && !args.yes && mode != DeletionMode::DryRun {
        return Err(miette!(
            "--password-stdin requires -y/--yes because stdin is consumed for the password"
        ));
    }

    let only_ids: Vec<String> = args
        .only
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !args.only.is_empty() && only_ids.is_empty() {
        return Err(miette!(
            "--only requires at least one non-empty item or cleaner ID"
        ));
    }

    let has_only = !only_ids.is_empty();
    let mut selected_items: Vec<CleanItem> = if let Some(ref ext_root) = args.external {
        let root_owned = ext_root.clone();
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

    let items_for_report = args.report_file.as_ref().map(|_| selected_items.clone());

    let elevated_count = selected_items
        .iter()
        .filter(|item| item.requires_elevation.is_some())
        .count();

    if mode != DeletionMode::DryRun && !args.yes && !selected_items.is_empty() {
        let total_bytes: u64 = selected_items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
        let elev_note = if elevated_count > 0 {
            format!(" (includes {elevated_count} admin-required item(s))")
        } else {
            String::new()
        };
        let prompt = format!(
            "Proceed to clean {} item(s) ({}){} using {mode:?} mode?",
            selected_items.len(),
            format_bytes(total_bytes),
            elev_note
        );
        if !confirm.confirm_destructive(&prompt, mode)? {
            return Err(miette!("clean aborted by user"));
        }
    }

    let profile_info = backend.profile();
    let wants_elevation = args.elevate || args.password_stdin || has_only;
    let clean_summary = if mode == DeletionMode::DryRun {
        build_dry_run_clean_summary(selected_items)
    } else if profile_info.privilege == PrivilegeLevel::User
        && elevated_count > 0
        && wants_elevation
    {
        let clean_events = execute_elevated_clean(
            backend,
            password_policy,
            selected_items,
            mode,
            elevated_count,
            args.elevate,
            args.password_stdin,
            &profile_info,
        )
        .await?;
        extract_clean_summary(clean_events)?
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
    if let Some(ref report_path) = args.report_file {
        let items_snapshot = items_for_report.as_deref().unwrap_or(&[]);
        write_clean_report_ledger(report_path, &clean_summary, items_snapshot)
            .map_err(miette::Report::new)?;
    }

    if args.json {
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
    profile: &PlatformProfile,
) -> miette::Result<Vec<CoreEvent>> {
    if !profile.supports_password_elevation() {
        let mut err = std::io::stderr();
        if writeln!(
            err,
            "Requesting administrator privileges via system prompt for {elevated_count} elevated item(s)..."
        )
        .is_err()
        {
            // Non-fatal stderr notice failure; proceed with native elevation prompt.
        }
        return run_command(
            backend,
            CoreCommand::CleanItemsElevated {
                items: selected_items,
                mode,
                allow_active: false,
                credential: ElevationCredential::NativePrompt,
            },
        )
        .await;
    }

    if password_stdin_flag {
        let stdin_policy = match password_policy {
            PasswordPolicy::Interactive => PasswordPolicy::Stdin,
            other => other.clone(),
        };
        let pwd = stdin_policy.read_stdin_password()?;
        return run_command_core(
            backend,
            CoreCommand::CleanItemsElevated {
                items: selected_items,
                mode,
                allow_active: false,
                credential: ElevationCredential::Password(pwd),
            },
        )
        .await
        .map_err(miette::Report::new);
    }

    if backend.has_passwordless_elevation() {
        match run_command_core(
            backend,
            CoreCommand::CleanItemsElevated {
                items: selected_items.clone(),
                mode,
                allow_active: false,
                credential: ElevationCredential::Password(ElevationPassword::new(String::new())),
            },
        )
        .await
        {
            Ok(events) => return Ok(events),
            Err(BroomieError::ElevationAuthFailed(_)) => {
                // Cached/passwordless sudo unavailable or expired; fall through to interactive prompt.
            }
            Err(err) => return Err(miette::Report::new(err)),
        }
    }

    if password_policy.is_interactive() {
        let prompt =
            format!("[sudo] Admin password for cleaning {elevated_count} elevated item(s): ");
        for attempt in 0..MAX_AUTH_ATTEMPTS {
            let policy = password_policy.clone();
            let prompt_owned = prompt.clone();
            let pwd = tokio::task::spawn_blocking(move || policy.prompt_password(&prompt_owned))
                .await
                .into_diagnostic()??;

            match run_command_core(
                backend,
                CoreCommand::CleanItemsElevated {
                    items: selected_items.clone(),
                    mode,
                    allow_active: false,
                    credential: ElevationCredential::Password(pwd),
                },
            )
            .await
            {
                Ok(events) => return Ok(events),
                Err(BroomieError::ElevationAuthFailed(msg)) => {
                    if attempt + 1 < MAX_AUTH_ATTEMPTS {
                        let mut err = std::io::stderr();
                        if writeln!(err, "Authentication failed ({msg}); please try again.")
                            .is_err()
                        {
                            // Non-fatal stderr notice failure; continue retry loop.
                        }
                    } else {
                        return Err(miette!(
                            "elevation authentication failed after {MAX_AUTH_ATTEMPTS} attempts: {msg}"
                        ));
                    }
                }
                Err(err) => return Err(miette::Report::new(err)),
            }
        }
        return Err(miette!(
            "elevation authentication failed after {MAX_AUTH_ATTEMPTS} attempts"
        ));
    }

    if elevate_flag {
        return Err(miette!(
            "--elevate requires an interactive terminal or --password-stdin"
        ));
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

pub async fn run_dev(
    args: DevArgs,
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
        if args.json {
            return write_json(out, &summary);
        }
        return write_scan_human(out, &summary, "Developer Cache Scan");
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
        let prompt = format!(
            "Move {} selected developer cache item(s) ({}) to Trash?",
            selected_items.len(),
            format_bytes(total_bytes)
        );
        if !confirm.confirm_destructive(&prompt, mode)? {
            return Err(miette!("dev clean aborted by user"));
        }
    }

    let clean_summary = if mode == DeletionMode::DryRun {
        build_dry_run_clean_summary(selected_items)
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
    if args.json {
        write_json(out, &clean_summary)?;
    } else {
        write_clean_human(out, &clean_summary)?;
    }

    ensure_clean_did_not_fail_all(&clean_summary)
}

pub async fn run_installers(
    args: InstallersArgs,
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
        if args.json {
            return write_json(out, &summary);
        }
        return write_scan_human(out, &summary, "Installer Packages Scan");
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
        let prompt = format!(
            "Move {} installer package(s) ({}) to Trash?",
            selected_items.len(),
            format_bytes(total_bytes)
        );
        if !confirm.confirm_destructive(&prompt, mode)? {
            return Err(miette!("installers clean aborted by user"));
        }
    }

    let clean_summary = if mode == DeletionMode::DryRun {
        build_dry_run_clean_summary(selected_items)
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
    if args.json {
        write_json(out, &clean_summary)?;
    } else {
        write_clean_human(out, &clean_summary)?;
    }

    ensure_clean_did_not_fail_all(&clean_summary)
}

pub(crate) fn build_dry_run_clean_summary(items: Vec<CleanItem>) -> CleanSummary {
    let ts_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let session_id = format!("dry-run-{ts_ms}");
    let mut freed_bytes = 0u64;
    let mut succeeded_count = 0usize;
    let mut skipped_count = 0usize;
    let mut outcomes = Vec::with_capacity(items.len());

    for item in items {
        let is_active = !item.active_pids.is_empty()
            || matches!(item.activity, Some(ProjectActivityStatus::Active { .. }));
        if is_active {
            skipped_count += 1;
            outcomes.push(CleanItemOutcome {
                item_id: item.id,
                path: item.path,
                size_bytes: item.size_bytes,
                outcome: "Skipped".to_string(),
                error: Some("Active process running".to_string()),
            });
        } else {
            succeeded_count += 1;
            freed_bytes = freed_bytes.saturating_add(item.size_bytes);
            outcomes.push(CleanItemOutcome {
                item_id: item.id,
                path: item.path,
                size_bytes: item.size_bytes,
                outcome: "DryRun".to_string(),
                error: None,
            });
        }
    }

    CleanSummary {
        session_id,
        mode: DeletionMode::DryRun,
        freed_bytes,
        succeeded_count,
        failed_count: 0,
        skipped_count,
        outcomes,
    }
}

pub(crate) fn ensure_clean_did_not_fail_all(summary: &CleanSummary) -> miette::Result<()> {
    if summary.mode != DeletionMode::DryRun
        && summary.failed_count > 0
        && summary.succeeded_count == 0
    {
        return Err(miette!(
            "clean failed for all {} attempted item(s) (session: {})",
            summary.failed_count,
            summary.session_id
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
        .ok_or_else(|| miette!("backend did not emit ScanCompleted event"))
}

pub(crate) fn extract_clean_summary(events: Vec<CoreEvent>) -> miette::Result<CleanSummary> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::CleanCompleted(summary) => Some(summary),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit CleanCompleted event"))
}

fn activity_badge(item: &CleanItem) -> String {
    let mut tags = Vec::new();
    if let Some(activity) = &item.activity {
        match activity {
            ProjectActivityStatus::Stale { idle_days } => tags.push(format!("Stale {idle_days}d")),
            ProjectActivityStatus::Recent { idle_days } => {
                tags.push(format!("Recent {idle_days}d"))
            }
            ProjectActivityStatus::Active { pids } => tags.push(format!("Active pids={pids:?}")),
        }
    }
    if !item.active_pids.is_empty() {
        tags.push(format!("Running pids={:?}", item.active_pids));
    }
    if item.requires_elevation.is_some() {
        tags.push("Elevated".to_string());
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
    writeln!(
        out,
        "{heading} (profile: {:?}, items: {}, total: {}, selected: {}, duration: {}ms)",
        summary.profile,
        summary.items.len(),
        format_bytes(summary.total_bytes),
        format_bytes(summary.selected_bytes),
        summary.duration_ms
    )
    .into_diagnostic()?;

    if summary.items.is_empty() {
        writeln!(out, "(no reclaimable items found)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<3} {:<30} {:<11} {:<8} {:>10}  {:<18}  PATH",
        "SEL", "ID", "CATEGORY", "RISK", "SIZE", "STATUS"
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
            "{:<3} {} {:<11} {:<8} {:>10}  {}  {}",
            sel,
            pad_display(&item.id, 30),
            format!("{:?}", item.category),
            format!("{:?}", item.risk),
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
        "Clean Summary (session: {}, mode: {:?}, freed: {}, succeeded: {}, skipped: {}, failed: {})",
        summary.session_id,
        summary.mode,
        format_bytes(summary.freed_bytes),
        summary.succeeded_count,
        summary.skipped_count,
        summary.failed_count
    )
    .into_diagnostic()?;

    if summary.outcomes.is_empty() {
        writeln!(out, "(no items selected for cleaning)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(out, "{:<10} {:>10} {:<30} PATH", "OUTCOME", "SIZE", "ID").into_diagnostic()?;

    for o in &summary.outcomes {
        let err_suffix = o
            .error
            .as_deref()
            .map(|e| format!(" ({e})"))
            .unwrap_or_default();
        writeln!(
            out,
            "{:<10} {:>10} {:<30} {}{}",
            o.outcome,
            format_bytes(o.size_bytes),
            truncate(&o.item_id, 30),
            o.path.display(),
            err_suffix
        )
        .into_diagnostic()?;
    }

    Ok(())
}
