use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use broomie_core::analyzer::{
    MachineBundle, MachineBundleDiff, UpgradeDecision, UpgradePlan, UpgradePolicy,
};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent, UniversalUpgradeApplyResult};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::{BundleArgs, BundleSubcommand, UpgradeArgs};
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command};
use crate::output::{pad_display, write_json};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpgradeOutput {
    pub plan: UpgradePlan,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply_result: Option<UniversalUpgradeApplyResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleExportOutput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_path: Option<PathBuf>,
    #[serde(flatten)]
    pub bundle: MachineBundle,
}

/// Runs `broomie upgrade [--apply] [--dry-run] [-y] [--manager ...] [--exclude-manager ...] [--pin ...] [--min-age-days N] [--snapshot] [--json]`.
pub async fn run_upgrade(
    args: UpgradeArgs,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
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
        if args.json {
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

    if !args.json {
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
            return Err(miette!("universal upgrade aborted by user"));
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

    if args.json {
        return write_json(
            out,
            &UpgradeOutput {
                plan,
                apply_result: Some(result),
            },
        );
    }

    writeln!(out).into_diagnostic()?;
    write_upgrade_apply_human(out, &result)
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
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        BundleSubcommand::Export {
            out: out_file,
            json,
        } => {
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
        BundleSubcommand::Diff { baseline, json } => {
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
    }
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
