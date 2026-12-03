use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use broomie_core::cleaners::dev::docker::deduplicate_overlapping_prune_items;
use broomie_core::cleaners::{
    CleanItem, CleanerCategory, ProjectActivityStatus, RiskLevel, ScanFilter,
    cargo_sweep_items_for_target, scan_external_volume,
};
use broomie_core::platform::{
    ElevationCredential, ElevationPassword, PlatformProfile, PrivilegeLevel,
};
use broomie_core::{
    BroomieError, CleanSummary, CoreBackend, CoreCommand, CoreEvent, DeletionMode, ScanProfile,
    ScanSummary,
};
use miette::{IntoDiagnostic, miette};
use tokio_util::sync::CancellationToken;

use crate::cli::{CleanArgs, DevArgs, InstallersArgs, ScanArgs};
use crate::commands::daemon::submit_detached_job;
use crate::commands::{ConfirmPolicy, PasswordPolicy, run_command, run_command_core};
use crate::output::{format_bytes, truncate, write_json};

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
        let ext_items = tokio::task::spawn_blocking(move || {
            let cancel = CancellationToken::new();
            scan_external_volume(&root_owned, &cancel)
        })
        .await
        .into_diagnostic()?
        .map_err(|e| miette!("{e}"))?;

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
    let clean_events = if mode == DeletionMode::DryRun
        && profile_info.privilege == PrivilegeLevel::User
        && elevated_count > 0
        && wants_elevation
    {
        run_command(
            backend,
            CoreCommand::CleanItemsElevated {
                items: selected_items,
                mode,
                allow_active: false,
                credential: ElevationCredential::NativePrompt,
            },
        )
        .await?
    } else if mode != DeletionMode::DryRun
        && profile_info.privilege == PrivilegeLevel::User
        && elevated_count > 0
        && wants_elevation
    {
        execute_elevated_clean(
            backend,
            password_policy,
            selected_items,
            mode,
            elevated_count,
            args.elevate,
            args.password_stdin,
            &profile_info,
        )
        .await?
    } else {
        run_command(
            backend,
            CoreCommand::CleanItems {
                items: selected_items,
                mode,
                allow_active: false,
            },
        )
        .await?
    };

    let clean_summary = extract_clean_summary(clean_events)?;
    if let Some(ref report_path) = args.report_file {
        let items_snapshot = items_for_report.as_deref().unwrap_or(&[]);
        write_clean_report_ledger(report_path, &clean_summary, items_snapshot)?;
    }

    if args.json {
        return write_json(out, &clean_summary);
    }

    write_clean_human(out, &clean_summary)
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
        },
    )
    .await?;

    let mut summary = extract_scan_summary(scan_events)?;

    if let Some(max_age_days) = sweep_days {
        let rust_roots = detect_rust_project_roots(&summary.items);
        if !args.all {
            summary
                .items
                .retain(|i| !matches!(i.activity, Some(ProjectActivityStatus::Recent { .. })));
        }

        if !rust_roots.is_empty() {
            let sweep_items = tokio::task::spawn_blocking(move || {
                let mut collected = Vec::new();
                for root in rust_roots {
                    collected.extend(cargo_sweep_items_for_target(&root, max_age_days));
                }
                collected
            })
            .await
            .into_diagnostic()?;

            let mut seen: HashSet<(String, PathBuf)> = summary
                .items
                .iter()
                .map(|i| (i.id.clone(), i.path.clone()))
                .collect();
            for item in sweep_items {
                if seen.insert((item.id.clone(), item.path.clone())) {
                    summary.items.push(item);
                }
            }
        }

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

    let clean_events = run_command(
        backend,
        CoreCommand::CleanItems {
            items: selected_items,
            mode,
            allow_active: false,
        },
    )
    .await?;

    let clean_summary = extract_clean_summary(clean_events)?;
    if args.json {
        return write_json(out, &clean_summary);
    }

    write_clean_human(out, &clean_summary)
}

fn detect_rust_project_roots(items: &[CleanItem]) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut roots = Vec::new();

    for item in items {
        if item.category != CleanerCategory::DevProject {
            continue;
        }
        let mut candidates: Vec<&Path> = Vec::new();
        if item.path.file_name().and_then(|n| n.to_str()) == Some("target")
            && let Some(parent) = item.path.parent()
        {
            candidates.push(parent);
        }
        if let Some(ref allowed) = item.allowed_root {
            candidates.push(allowed.as_path());
        }
        for root in candidates {
            if root.join("Cargo.toml").is_file() && seen.insert(root.to_path_buf()) {
                roots.push(root.to_path_buf());
            }
        }
    }

    roots.sort();
    roots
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

    let clean_events = run_command(
        backend,
        CoreCommand::CleanItems {
            items: selected_items,
            mode,
            allow_active: false,
        },
    )
    .await?;

    let clean_summary = extract_clean_summary(clean_events)?;
    if args.json {
        return write_json(out, &clean_summary);
    }

    write_clean_human(out, &clean_summary)
}

fn write_clean_report_ledger(
    report_path: &Path,
    summary: &CleanSummary,
    selected_items: &[CleanItem],
) -> miette::Result<()> {
    use std::fmt::Write as _;

    if let Some(parent) = report_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).into_diagnostic()?;
    }

    let mut risk_by_pair: HashMap<(&str, &Path), RiskLevel> = HashMap::new();
    let mut risk_by_id: HashMap<&str, RiskLevel> = HashMap::new();
    for item in selected_items {
        risk_by_pair.insert((item.id.as_str(), item.path.as_path()), item.risk);
        risk_by_id.insert(item.id.as_str(), item.risk);
    }

    let mut seen: HashSet<(String, PathBuf)> = HashSet::new();
    let mut rows = Vec::new();
    for outcome in &summary.outcomes {
        let key = (outcome.item_id.clone(), outcome.path.clone());
        if !seen.insert(key) {
            continue;
        }
        let risk = risk_by_pair
            .get(&(outcome.item_id.as_str(), outcome.path.as_path()))
            .or_else(|| risk_by_id.get(outcome.item_id.as_str()))
            .map(|r| format!("{r:?}"))
            .unwrap_or_else(|| "Unknown".to_string());
        rows.push((outcome, risk));
    }

    let mut buf = String::new();
    writeln!(buf, "Broomie Clean Ledger").into_diagnostic()?;
    writeln!(buf, "Session: {}", summary.session_id).into_diagnostic()?;
    writeln!(buf, "Mode: {:?}", summary.mode).into_diagnostic()?;
    writeln!(
        buf,
        "Items: {} | Total Size: {} | Succeeded: {} | Skipped: {} | Failed: {}",
        rows.len(),
        format_bytes(summary.freed_bytes),
        summary.succeeded_count,
        summary.skipped_count,
        summary.failed_count
    )
    .into_diagnostic()?;
    writeln!(buf).into_diagnostic()?;

    if rows.is_empty() {
        writeln!(buf, "(no items selected)").into_diagnostic()?;
    } else {
        writeln!(
            buf,
            "{:<36} {:>10} {:<8} {:<10} PATH",
            "ID", "SIZE", "RISK", "OUTCOME"
        )
        .into_diagnostic()?;
        for (o, risk) in rows {
            writeln!(
                buf,
                "{:<36} {:>10} {:<8} {:<10} {}",
                o.item_id,
                format_bytes(o.size_bytes),
                risk,
                o.outcome,
                o.path.display()
            )
            .into_diagnostic()?;
        }
    }

    std::fs::write(report_path, buf).into_diagnostic()?;
    Ok(())
}

fn extract_scan_summary(events: Vec<CoreEvent>) -> miette::Result<ScanSummary> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::ScanCompleted(summary) => Some(summary),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit ScanCompleted event"))
}

fn extract_clean_summary(events: Vec<CoreEvent>) -> miette::Result<CleanSummary> {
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
            "{:<3} {:<30} {:<11} {:<8} {:>10}  {:<18}  {}",
            sel,
            truncate(&item.id, 30),
            format!("{:?}", item.category),
            format!("{:?}", item.risk),
            format_bytes(item.size_bytes),
            truncate(&activity_badge(item), 18),
            item.path.display()
        )
        .into_diagnostic()?;
    }

    Ok(())
}

fn write_clean_human(out: &mut dyn Write, summary: &CleanSummary) -> miette::Result<()> {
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
