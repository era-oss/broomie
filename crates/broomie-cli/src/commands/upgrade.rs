use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use broomie_core::analyzer::{
    MachineBundle, MachineBundleDiff, UpgradeDecision, UpgradePlan, UpgradePolicy,
};
use broomie_core::{
    CoreBackend, CoreCommand, CoreEvent, RemoteUpgradeHostSpec, RemoteUpgradePlan,
    RemoteUpgradeReport, UniversalUpgradeApplyResult, validate_remote_hook,
};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::{BundleArgs, BundleSubcommand, UpgradeArgs};
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command};
use crate::output::{CliExitError, pad_display, write_json};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpgradeOutput {
    pub plan: UpgradePlan,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply_result: Option<UniversalUpgradeApplyResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteUpgradeOutput {
    pub plan: RemoteUpgradePlan,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<RemoteUpgradeReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleExportOutput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_path: Option<PathBuf>,
    #[serde(flatten)]
    pub bundle: MachineBundle,
}

/// Runs `broomie upgrade [--apply] [--dry-run] [-y] [--manager ...] [--exclude-manager ...] [--pin ...] [--min-age-days N] [--snapshot] [--remote ... --pre-hook ... --post-hook ...] [--json]`.
pub async fn run_upgrade(
    args: UpgradeArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if !args.remote.is_empty() {
        return run_remote_upgrade(args, json, backend, confirm, out).await;
    }

    let has_policy_override = !args.manager.is_empty()
        || !args.exclude_manager.is_empty()
        || !args.pin.is_empty()
        || args.min_age_days.is_some()
        || args.snapshot;

    let policy_override = has_policy_override.then(|| UpgradePolicy {
        pinned_packages: args.pin,
        min_release_age_days: args.min_age_days.unwrap_or(0),
        pre_upgrade_snapshot: args.snapshot,
        included_managers: args.manager,
        excluded_managers: args.exclude_manager,
    });

    let plan_events = run_command(
        backend,
        CoreCommand::PlanUniversalUpgrade { policy_override },
    )
    .await?;
    let plan = plan_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::UniversalUpgradePlanReady(p) => Some(*p),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit UniversalUpgradePlanReady event"))?;

    if !args.apply {
        if json {
            return write_json(
                out,
                &UpgradeOutput {
                    plan,
                    apply_result: None,
                },
            );
        }
        return write_upgrade_plan_human(out, &plan, false);
    }

    if !json {
        write_upgrade_plan_human(out, &plan, true)?;
    }

    if !args.dry_run && !args.yes {
        let prompt = format!(
            "Apply {} ready upgrade(s) (checked managers: {})?",
            plan.ready_count,
            if plan.checked_managers.is_empty() {
                "none".to_string()
            } else {
                plan.checked_managers.join(", ")
            }
        );
        if !confirm.confirm_action(&prompt, "universal upgrade")? {
            return Err(CliExitError::cancelled("universal upgrade aborted by user").into());
        }
    }

    let apply_events = run_command(
        backend,
        CoreCommand::ApplyUniversalUpgrade {
            plan: Box::new(plan.clone()),
            dry_run: args.dry_run,
        },
    )
    .await?;
    let result = apply_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::UniversalUpgradeApplied(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit UniversalUpgradeApplied event"))?;

    if json {
        write_json(
            out,
            &UpgradeOutput {
                plan,
                apply_result: Some(result.clone()),
            },
        )?;
    } else {
        writeln!(out).into_diagnostic()?;
        write_upgrade_apply_human(out, &result)?;
    }

    if !result.dry_run && result.failed > 0 && result.succeeded == 0 {
        return Err(miette!(
            "universal upgrade failed for all {} attempted item(s) (failed={}, skipped={})",
            result.attempted,
            result.failed,
            result.skipped
        ));
    }

    Ok(())
}

async fn run_remote_upgrade(
    args: UpgradeArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    for host in &args.remote {
        RemoteUpgradeHostSpec::parse(host).map_err(miette::Report::new)?;
    }
    if let Some(ref pre) = args.pre_hook {
        validate_remote_hook(pre).map_err(miette::Report::new)?;
    }
    if let Some(ref post) = args.post_hook {
        validate_remote_hook(post).map_err(miette::Report::new)?;
    }

    let plan_events = run_command(
        backend,
        CoreCommand::PlanRemoteUpgrade {
            hosts: args.remote.clone(),
            pre_hook: args.pre_hook.clone(),
            post_hook: args.post_hook.clone(),
        },
    )
    .await?;
    let plan = plan_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::RemoteUpgradePlanReady(p) => Some(*p),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit RemoteUpgradePlanReady event"))?;

    if !args.apply {
        if json {
            return write_json(out, &RemoteUpgradeOutput { plan, report: None });
        }
        return write_remote_upgrade_plan_human(out, &plan, false);
    }

    if !json {
        write_remote_upgrade_plan_human(out, &plan, true)?;
    }

    if !args.dry_run && !args.yes {
        let prompt = format!(
            "Apply cascading remote upgrade across {} host(s)?",
            plan.hosts.len()
        );
        if !confirm.confirm_action(&prompt, "remote upgrade")? {
            return Err(CliExitError::cancelled("remote upgrade aborted by user").into());
        }
    }

    let apply_events = run_command(
        backend,
        CoreCommand::ApplyRemoteUpgrade {
            hosts: args.remote,
            pre_hook: args.pre_hook,
            post_hook: args.post_hook,
            confirmed: !args.dry_run,
            dry_run: args.dry_run,
        },
    )
    .await?;
    let report = apply_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::RemoteUpgradeApplied(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit RemoteUpgradeApplied event"))?;

    if json {
        write_json(
            out,
            &RemoteUpgradeOutput {
                plan,
                report: Some(report.clone()),
            },
        )?;
    } else {
        writeln!(out).into_diagnostic()?;
        write_remote_upgrade_apply_human(out, &report)?;
    }

    if !report.dry_run && report.failed_hosts > 0 {
        return Err(miette!(
            "remote upgrade failed on {}/{} host(s) (succeeded={}, skipped={})",
            report.failed_hosts,
            report.total_hosts,
            report.succeeded_hosts,
            report.skipped_hosts
        ));
    }

    Ok(())
}

fn write_remote_upgrade_plan_human(
    out: &mut dyn Write,
    plan: &RemoteUpgradePlan,
    will_apply: bool,
) -> miette::Result<()> {
    let mode_label = if will_apply {
        "Plan"
    } else {
        "Preview (read-only)"
    };
    writeln!(
        out,
        "Remote Cascading Upgrade {mode_label}: {} host(s)",
        plan.hosts.len()
    )
    .into_diagnostic()?;
    if let Some(ref pre) = plan.pre_hook {
        writeln!(out, "Pre-hook:  {pre}").into_diagnostic()?;
    }
    if let Some(ref post) = plan.post_hook {
        writeln!(out, "Post-hook: {post}").into_diagnostic()?;
    }
    for w in &plan.warnings {
        writeln!(out, "WARNING: {w}").into_diagnostic()?;
    }

    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "{:<24} {:<10} {:<10} {:>8}  COMMAND",
        "HOST", "REACHABLE", "MANAGER", "PENDING"
    )
    .into_diagnostic()?;
    for h in &plan.hosts {
        writeln!(
            out,
            "{} {:<10} {:<10} {:>8}  {}",
            pad_display(&h.host_spec, 24),
            if h.reachable { "yes" } else { "no" },
            h.package_manager,
            h.pending_updates,
            h.preview_command
        )
        .into_diagnostic()?;
    }

    if !will_apply {
        writeln!(
            out,
            "\nRun with `--apply -y` (or `--apply --dry-run`) to execute cascading remote upgrades."
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn write_remote_upgrade_apply_human(
    out: &mut dyn Write,
    report: &RemoteUpgradeReport,
) -> miette::Result<()> {
    let mode_tag = if report.dry_run { " [DRY-RUN]" } else { "" };
    writeln!(
        out,
        "== Remote Upgrade Execution{mode_tag}: total={}, succeeded={}, failed={}, skipped={} ==",
        report.total_hosts, report.succeeded_hosts, report.failed_hosts, report.skipped_hosts
    )
    .into_diagnostic()?;
    for o in &report.outcomes {
        let status = if let Some(ref reason) = o.skipped_reason {
            format!("SKIPPED: {reason}")
        } else if o.dry_run {
            "DRY-RUN".to_string()
        } else if o.succeeded {
            "OK".to_string()
        } else {
            "FAILED".to_string()
        };
        writeln!(
            out,
            "  [{}] ({}) {} -> {}",
            o.host_spec, o.package_manager, status, o.command_preview
        )
        .into_diagnostic()?;
        if let Some(ref pre) = o.pre_hook_output
            && !pre.is_empty()
        {
            writeln!(out, "    pre-hook: {pre}").into_diagnostic()?;
        }
        if let Some(ref up) = o.upgrade_output
            && !up.is_empty()
        {
            writeln!(out, "    upgrade:  {up}").into_diagnostic()?;
        }
        if let Some(ref post) = o.post_hook_output
            && !post.is_empty()
        {
            writeln!(out, "    post-hook: {post}").into_diagnostic()?;
        }
    }
    for note in &report.notes {
        writeln!(out, "Note: {note}").into_diagnostic()?;
    }
    Ok(())
}

fn format_upgrade_decision(decision: &UpgradeDecision) -> String {
    match decision {
        UpgradeDecision::Ready => "Ready".to_string(),
        UpgradeDecision::SkippedPinned => "Pinned".to_string(),
        UpgradeDecision::SkippedCooldown {
            age_days,
            required_days,
        } => format!("Cooldown({age_days}d/{required_days}d)"),
        UpgradeDecision::SkippedFiltered => "Filtered".to_string(),
        UpgradeDecision::ManualOnly { .. } => "ManualOnly".to_string(),
    }
}

fn write_upgrade_plan_human(
    out: &mut dyn Write,
    plan: &UpgradePlan,
    will_apply: bool,
) -> miette::Result<()> {
    let mode_label = if will_apply {
        "Plan"
    } else {
        "Preview (read-only)"
    };
    writeln!(
        out,
        "Universal Upgrade {mode_label}: {} item(s) (ready={}, pinned={}, cooldown={}, manual_only={})",
        plan.items.len(),
        plan.ready_count,
        plan.skipped_pinned_count,
        plan.skipped_cooldown_count,
        plan.manual_only_count,
    )
    .into_diagnostic()?;

    if !plan.checked_managers.is_empty() {
        writeln!(
            out,
            "Checked managers: {}",
            plan.checked_managers.join(", ")
        )
        .into_diagnostic()?;
    }
    writeln!(
        out,
        "Policy: min_release_age_days={}, pre_upgrade_snapshot={}, pinned={}",
        plan.policy.min_release_age_days,
        plan.policy.pre_upgrade_snapshot,
        if plan.policy.pinned_packages.is_empty() {
            "none".to_string()
        } else {
            plan.policy.pinned_packages.join(", ")
        }
    )
    .into_diagnostic()?;

    if plan.items.is_empty() {
        writeln!(out, "(no outdated packages or Sparkle app updates found)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "{:<10} {:<22} {:<24} {:<18} COMMAND",
        "MANAGER", "PACKAGE", "VERSION", "DECISION"
    )
    .into_diagnostic()?;
    for item in &plan.items {
        let c = &item.candidate;
        let version = format!("{} -> {}", c.current_version, c.latest_version);
        let decision = format_upgrade_decision(&item.decision);
        writeln!(
            out,
            "{} {} {} {} {}",
            pad_display(&c.manager, 10),
            pad_display(&c.name, 22),
            pad_display(&version, 24),
            pad_display(&decision, 18),
            c.update_command
        )
        .into_diagnostic()?;
        if let UpgradeDecision::ManualOnly { reason } = &item.decision {
            writeln!(out, "  Note: {reason}").into_diagnostic()?;
        }
    }

    if !will_apply && plan.ready_count > 0 {
        writeln!(
            out,
            "\nRun `broomie upgrade --apply` (or `--apply --dry-run`) to execute {} Ready upgrade(s).",
            plan.ready_count
        )
        .into_diagnostic()?;
    }

    Ok(())
}

fn write_upgrade_apply_human(
    out: &mut dyn Write,
    result: &UniversalUpgradeApplyResult,
) -> miette::Result<()> {
    let mode_tag = if result.dry_run { " [DRY-RUN]" } else { "" };
    writeln!(
        out,
        "== Upgrade Execution{mode_tag}: attempted={}, succeeded={}, failed={}, skipped={} ==",
        result.attempted, result.succeeded, result.failed, result.skipped
    )
    .into_diagnostic()?;

    if let Some(snap) = &result.snapshot {
        writeln!(
            out,
            "Pre-upgrade snapshot ({}): attempted={}, succeeded={} — {}",
            snap.provider, snap.attempted, snap.succeeded, snap.detail
        )
        .into_diagnostic()?;
    }

    for outcome in &result.outcomes {
        let status = if let Some(reason) = &outcome.skipped_reason {
            format!("SKIPPED: {reason}")
        } else if outcome.dry_run {
            "DRY-RUN".to_string()
        } else if outcome.succeeded {
            "OK".to_string()
        } else {
            "FAILED".to_string()
        };
        writeln!(
            out,
            "  [{}:{}] {} -> {}",
            outcome.manager, outcome.name, status, outcome.command
        )
        .into_diagnostic()?;
        if !outcome.output_snippet.is_empty() {
            writeln!(out, "    {}", outcome.output_snippet).into_diagnostic()?;
        }
    }

    Ok(())
}

/// Runs `broomie bundle <export|diff>`.
pub async fn run_bundle(
    args: BundleArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        BundleSubcommand::Export { out: out_file } => {
            let out_path = out_file.map(resolve_cwd_path).transpose()?;
            let events =
                run_command(backend, CoreCommand::ExportMachineBundle { out_path }).await?;
            let (bundle, saved_path) = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::MachineBundleReady { bundle, saved_path } => {
                        Some((*bundle, saved_path))
                    }
                    _ => None,
                })
                .ok_or_else(|| miette!("backend did not emit MachineBundleReady event"))?;

            if json {
                return write_json(out, &BundleExportOutput { saved_path, bundle });
            }
            write_bundle_export_human(out, &bundle, saved_path.as_deref())
        }
        BundleSubcommand::Diff { baseline } => {
            let baseline_path = resolve_cwd_path(baseline)?;
            let events =
                run_command(backend, CoreCommand::DiffMachineBundles { baseline_path }).await?;
            let diff = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::MachineBundleDiffReady(d) => Some(*d),
                    _ => None,
                })
                .ok_or_else(|| miette!("backend did not emit MachineBundleDiffReady event"))?;

            if json {
                return write_json(out, &diff);
            }
            write_bundle_diff_human(out, &diff)
        }
        BundleSubcommand::Verify { baseline } => {
            let baseline_path = resolve_cwd_path(baseline)?;
            let events =
                run_command(backend, CoreCommand::VerifyMachineBundle { baseline_path }).await?;
            let diff = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::MachineBundleVerified(d) => Some(*d),
                    _ => None,
                })
                .ok_or_else(|| miette!("backend did not emit MachineBundleVerified event"))?;

            if json {
                write_json(out, &diff)?;
            } else {
                write_bundle_verify_human(out, &diff)?;
            }

            if !diff.added.is_empty() || !diff.removed.is_empty() || !diff.changed.is_empty() {
                return Err(CliExitError::findings(
                    "bundle_drift",
                    format!(
                        "machine bundle drift detected: {} added, {} removed, {} changed",
                        diff.added.len(),
                        diff.removed.len(),
                        diff.changed.len()
                    ),
                )
                .into());
            }
            Ok(())
        }
    }
}

fn write_bundle_verify_human(out: &mut dyn Write, diff: &MachineBundleDiff) -> miette::Result<()> {
    let status = if diff.added.is_empty() && diff.removed.is_empty() && diff.changed.is_empty() {
        "CLEAN (matches baseline)"
    } else {
        "DRIFT DETECTED"
    };
    writeln!(out, "Machine Bundle Verify: {status}").into_diagnostic()?;
    write_bundle_diff_human(out, diff)
}

fn write_bundle_export_human(
    out: &mut dyn Write,
    bundle: &MachineBundle,
    saved_path: Option<&Path>,
) -> miette::Result<()> {
    writeln!(
        out,
        "Machine Bundle (schema v{}, host={}, os={}, arch={})",
        bundle.schema_version, bundle.hostname, bundle.os, bundle.arch
    )
    .into_diagnostic()?;
    if let Some(path) = saved_path {
        writeln!(out, "Saved to: {}", path.display()).into_diagnostic()?;
    }
    writeln!(
        out,
        "Managers ({}): {}",
        bundle.managers.len(),
        if bundle.managers.is_empty() {
            "none".to_string()
        } else {
            bundle.managers.join(", ")
        }
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "Packages: {} | Sparkle Apps: {}",
        bundle.packages.len(),
        bundle.sparkle_apps.len()
    )
    .into_diagnostic()?;

    if !bundle.packages.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "{:<12} {:<28} VERSION", "MANAGER", "PACKAGE").into_diagnostic()?;
        for pkg in &bundle.packages {
            writeln!(
                out,
                "{} {} {}",
                pad_display(&pkg.manager, 12),
                pad_display(&pkg.name, 28),
                pkg.version
            )
            .into_diagnostic()?;
        }
    }

    if !bundle.sparkle_apps.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "== Sparkle Apps ({}) ==", bundle.sparkle_apps.len()).into_diagnostic()?;
        for app in &bundle.sparkle_apps {
            writeln!(
                out,
                "  {} ({}) — {}",
                app.app_name, app.current_version, app.feed_url
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}

fn write_bundle_diff_human(out: &mut dyn Write, diff: &MachineBundleDiff) -> miette::Result<()> {
    writeln!(
        out,
        "Machine Bundle Diff: added={}, removed={}, changed={}, unchanged={}",
        diff.added.len(),
        diff.removed.len(),
        diff.changed.len(),
        diff.unchanged_count
    )
    .into_diagnostic()?;

    writeln!(out, "\n== Added ({}) ==", diff.added.len()).into_diagnostic()?;
    if diff.added.is_empty() {
        writeln!(out, "(none)").into_diagnostic()?;
    } else {
        for pkg in &diff.added {
            writeln!(out, "  + [{}:{}] {}", pkg.manager, pkg.name, pkg.version)
                .into_diagnostic()?;
        }
    }

    writeln!(out, "\n== Removed ({}) ==", diff.removed.len()).into_diagnostic()?;
    if diff.removed.is_empty() {
        writeln!(out, "(none)").into_diagnostic()?;
    } else {
        for pkg in &diff.removed {
            writeln!(out, "  - [{}:{}] {}", pkg.manager, pkg.name, pkg.version)
                .into_diagnostic()?;
        }
    }

    writeln!(out, "\n== Version Changed ({}) ==", diff.changed.len()).into_diagnostic()?;
    if diff.changed.is_empty() {
        writeln!(out, "(none)").into_diagnostic()?;
    } else {
        for chg in &diff.changed {
            writeln!(
                out,
                "  ~ [{}:{}] {} -> {}",
                chg.manager, chg.name, chg.before_version, chg.after_version
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}
