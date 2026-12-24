use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use broomie_core::analyzer::{
    MachineBundle, MachineBundleDiff, UpgradeDecision, UpgradePlan, UpgradePolicy,
    normalize_version_for_skip,
};
use broomie_core::{
    CoreBackend, CoreCommand, CoreEvent, RemoteUpgradeHostSpec, RemoteUpgradePlan,
    RemoteUpgradeReport, UniversalUpgradeApplyResult, validate_remote_hook,
};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::{BundleArgs, BundleSubcommand, UpgradeArgs};
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command};
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, cli_tr_plural_fmt, format_number, pad_display, write_json,
};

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

/// Parses `--skip-version` spec (`pkg@version` or `manager:pkg@version`) into `(key, normalized_version)`.
fn parse_skip_version_spec(spec: &str) -> Result<(String, String), CliExitError> {
    let trimmed = spec.trim();
    let Some((pkg_part, raw_ver)) = trimmed.rsplit_once('@') else {
        return Err(CliExitError::usage(
            "invalid_skip_version_spec",
            cli_tr_fmt("cli.upgrade.invalid_skip_spec", &[("spec", spec)]),
        ));
    };
    let pkg_part = pkg_part.trim();
    let norm_ver = normalize_version_for_skip(raw_ver);
    if pkg_part.is_empty() || norm_ver.is_empty() {
        return Err(CliExitError::usage(
            "invalid_skip_version_spec",
            cli_tr_fmt("cli.upgrade.invalid_skip_spec", &[("spec", spec)]),
        ));
    }
    let key = if let Some((mgr, pkg)) = pkg_part.split_once(':') {
        let mgr = mgr.trim();
        let pkg = pkg.trim();
        if mgr.is_empty() || pkg.is_empty() {
            return Err(CliExitError::usage(
                "invalid_skip_version_spec",
                cli_tr_fmt("cli.upgrade.invalid_skip_spec", &[("spec", spec)]),
            ));
        }
        format!("{}:{}", mgr.to_ascii_lowercase(), pkg.to_ascii_lowercase())
    } else {
        pkg_part.to_ascii_lowercase()
    };
    Ok((key, norm_ver))
}

/// Runs `broomie upgrade [--apply] [--dry-run] [-y] [--manager ...] [--exclude-manager ...] [--pin ...] [--skip-version ...] [--include-skipped] [--min-age-days N] [--snapshot] [--remote ... --pre-hook ... --post-hook ...] [--json]`.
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

    let mut persisted_skips: BTreeMap<String, String> = BTreeMap::new();
    if !args.skip_version.is_empty() {
        for spec in &args.skip_version {
            let (k, v) = parse_skip_version_spec(spec)?;
            persisted_skips.insert(k, v);
        }
        let mut cfg = backend.config();
        for (k, v) in &persisted_skips {
            cfg.skipped_package_versions.insert(k.clone(), v.clone());
        }
        if !args.dry_run {
            let _ = run_command(backend, CoreCommand::SaveConfig(Box::new(cfg))).await?;
        }
        if !json {
            for (k, v) in &persisted_skips {
                let spec_disp = format!("{k}@{v}");
                writeln!(
                    out,
                    "{}",
                    cli_tr_fmt("cli.upgrade.skipped_version_saved", &[("spec", &spec_disp)])
                )
                .into_diagnostic()?;
            }
        }
    }

    let has_policy_override = !args.manager.is_empty()
        || !args.exclude_manager.is_empty()
        || !args.pin.is_empty()
        || !persisted_skips.is_empty()
        || args.include_skipped
        || args.min_age_days.is_some()
        || args.snapshot;

    let policy_override = has_policy_override.then(|| UpgradePolicy {
        pinned_packages: args.pin,
        min_release_age_days: args.min_age_days.unwrap_or(0),
        pre_upgrade_snapshot: args.snapshot,
        included_managers: args.manager,
        excluded_managers: args.exclude_manager,
        skipped_versions: persisted_skips,
        include_skipped: args.include_skipped,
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "UniversalUpgradePlanReady")],
                )
            )
        })?;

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
        let managers = if plan.checked_managers.is_empty() {
            cli_tr("cli.common.none").to_string()
        } else {
            plan.checked_managers.join(", ")
        };
        let prompt = cli_tr_plural_fmt(
            "cli.upgrade.confirm_prompt",
            plan.ready_count,
            &[("managers", &managers)],
        );
        if !confirm.confirm_action(&prompt, cli_tr("cli.upgrade.confirm_action"))? {
            return Err(CliExitError::cancelled(cli_tr("cli.upgrade.aborted")).into());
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "UniversalUpgradeApplied")],
                )
            )
        })?;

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
        let items_str = cli_tr_plural_fmt("cli.unit.attempted_items", result.attempted, &[]);
        return Err(miette!(
            "{}",
            cli_tr_fmt(
                "cli.upgrade.failed_all",
                &[
                    ("items", &items_str),
                    ("failed", &format_number(result.failed)),
                    ("skipped", &format_number(result.skipped)),
                ],
            )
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "RemoteUpgradePlanReady")],
                )
            )
        })?;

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
        let prompt = cli_tr_plural_fmt("cli.upgrade.remote_confirm_prompt", plan.hosts.len(), &[]);
        if !confirm.confirm_action(&prompt, cli_tr("cli.upgrade.remote_action"))? {
            return Err(CliExitError::cancelled(cli_tr("cli.upgrade.remote_aborted")).into());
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "RemoteUpgradeApplied")],
                )
            )
        })?;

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
        let hosts_str = cli_tr_plural_fmt("cli.unit.hosts", report.total_hosts, &[]);
        return Err(miette!(
            "{}",
            cli_tr_fmt(
                "cli.upgrade.remote_failed",
                &[
                    ("failed", &format_number(report.failed_hosts)),
                    ("hosts", &hosts_str),
                    ("succeeded", &format_number(report.succeeded_hosts)),
                    ("skipped", &format_number(report.skipped_hosts)),
                ],
            )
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
        cli_tr("cli.upgrade.mode_plan")
    } else {
        cli_tr("cli.upgrade.mode_preview")
    };
    let hosts_str = cli_tr_plural_fmt("cli.unit.hosts", plan.hosts.len(), &[]);
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.upgrade.remote_plan_header",
            &[("mode", mode_label), ("hosts", &hosts_str)],
        )
    )
    .into_diagnostic()?;
    if let Some(ref pre) = plan.pre_hook {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.upgrade.pre_hook", &[("value", pre)])
        )
        .into_diagnostic()?;
    }
    if let Some(ref post) = plan.post_hook {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.upgrade.post_hook", &[("value", post)])
        )
        .into_diagnostic()?;
    }
    for w in &plan.warnings {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.upgrade.warning", &[("value", w)])
        )
        .into_diagnostic()?;
    }

    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "{} {} {} {:>8}  {}",
        pad_display(cli_tr("cli.upgrade.col_host"), 24),
        pad_display(cli_tr("cli.upgrade.col_reachable"), 12),
        pad_display(cli_tr("cli.upgrade.col_manager"), 12),
        cli_tr("cli.upgrade.col_pending"),
        cli_tr("cli.upgrade.col_command"),
    )
    .into_diagnostic()?;
    for h in &plan.hosts {
        writeln!(
            out,
            "{} {} {} {:>8}  {}",
            pad_display(&h.host_spec, 24),
            pad_display(
                if h.reachable {
                    cli_tr("cli.common.yes")
                } else {
                    cli_tr("cli.common.no")
                },
                12,
            ),
            pad_display(&h.package_manager, 12),
            format_number(h.pending_updates),
            h.preview_command
        )
        .into_diagnostic()?;
    }

    if !will_apply {
        writeln!(out, "{}", cli_tr("cli.upgrade.remote_apply_hint")).into_diagnostic()?;
    }
    Ok(())
}

fn write_remote_upgrade_apply_human(
    out: &mut dyn Write,
    report: &RemoteUpgradeReport,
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
            "cli.upgrade.remote_exec_header",
            &[
                ("mode_tag", mode_tag),
                ("total", &format_number(report.total_hosts)),
                ("succeeded", &format_number(report.succeeded_hosts)),
                ("failed", &format_number(report.failed_hosts)),
                ("skipped", &format_number(report.skipped_hosts)),
            ],
        )
    )
    .into_diagnostic()?;
    for o in &report.outcomes {
        let status = if let Some(ref reason) = o.skipped_reason {
            cli_tr_fmt("cli.upgrade.status_skipped", &[("reason", reason)])
        } else if o.dry_run {
            cli_tr("cli.upgrade.status_dry_run").to_string()
        } else if o.succeeded {
            cli_tr("cli.upgrade.status_ok").to_string()
        } else {
            cli_tr("cli.upgrade.status_failed").to_string()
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
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.upgrade.note_line", &[("note", note)])
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn format_upgrade_decision(decision: &UpgradeDecision) -> String {
    match decision {
        UpgradeDecision::Ready => cli_tr("cli.upgrade.dec_ready").to_string(),
        UpgradeDecision::SkippedPinned => cli_tr("cli.upgrade.dec_pinned").to_string(),
        UpgradeDecision::SkippedCooldown {
            age_days,
            required_days,
        } => cli_tr_fmt(
            "cli.upgrade.dec_cooldown",
            &[
                ("age", &age_days.to_string()),
                ("req", &required_days.to_string()),
            ],
        ),
        UpgradeDecision::SkippedFiltered => cli_tr("cli.upgrade.dec_filtered").to_string(),
        UpgradeDecision::SkippedVersion { skipped_version } => cli_tr_fmt(
            "cli.upgrade.dec_skipped_version",
            &[("version", skipped_version)],
        ),
        UpgradeDecision::ManualOnly { .. } => cli_tr("cli.upgrade.dec_manual").to_string(),
    }
}

fn write_upgrade_plan_human(
    out: &mut dyn Write,
    plan: &UpgradePlan,
    will_apply: bool,
) -> miette::Result<()> {
    let mode_label = if will_apply {
        cli_tr("cli.upgrade.mode_plan")
    } else {
        cli_tr("cli.upgrade.mode_preview")
    };
    let items_str = cli_tr_plural_fmt("cli.unit.items", plan.items.len(), &[]);
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.upgrade.plan_header",
            &[
                ("mode", mode_label),
                ("items", &items_str),
                ("ready", &format_number(plan.ready_count)),
                ("pinned", &format_number(plan.skipped_pinned_count)),
                ("cooldown", &format_number(plan.skipped_cooldown_count)),
                ("manual", &format_number(plan.manual_only_count)),
            ],
        )
    )
    .into_diagnostic()?;

    if !plan.checked_managers.is_empty() {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.upgrade.checked_managers",
                &[("list", &plan.checked_managers.join(", "))],
            )
        )
        .into_diagnostic()?;
    }
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.upgrade.policy_line",
            &[
                ("age", &plan.policy.min_release_age_days.to_string()),
                ("snap", &plan.policy.pre_upgrade_snapshot.to_string()),
                (
                    "pinned",
                    &if plan.policy.pinned_packages.is_empty() {
                        cli_tr("cli.common.none").to_string()
                    } else {
                        plan.policy.pinned_packages.join(", ")
                    },
                ),
            ],
        )
    )
    .into_diagnostic()?;

    if plan.items.is_empty() {
        writeln!(out, "{}", cli_tr("cli.upgrade.plan_empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "{} {} {} {} {}",
        pad_display(cli_tr("cli.upgrade.col_manager"), 12),
        pad_display(cli_tr("cli.upgrade.col_package"), 22),
        pad_display(cli_tr("cli.upgrade.col_version"), 24),
        pad_display(cli_tr("cli.upgrade.col_decision"), 18),
        cli_tr("cli.upgrade.col_command"),
    )
    .into_diagnostic()?;
    for item in &plan.items {
        let c = &item.candidate;
        let version = format!("{} -> {}", c.current_version, c.latest_version);
        let decision = format_upgrade_decision(&item.decision);
        writeln!(
            out,
            "{} {} {} {} {}",
            pad_display(&c.manager, 12),
            pad_display(&c.name, 22),
            pad_display(&version, 24),
            pad_display(&decision, 18),
            c.update_command
        )
        .into_diagnostic()?;
        if let Some(ref notes) = c.release_notes
            && !notes.is_empty()
        {
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.upgrade.release_notes_line", &[("notes", notes)])
            )
            .into_diagnostic()?;
        }
        if let UpgradeDecision::ManualOnly { reason } = &item.decision {
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.upgrade.note_line", &[("note", reason)])
            )
            .into_diagnostic()?;
        }
    }

    if !will_apply && plan.ready_count > 0 {
        let ready_str = cli_tr_plural_fmt("cli.unit.ready_upgrades_cap", plan.ready_count, &[]);
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.upgrade.local_apply_hint", &[("items", &ready_str)])
        )
        .into_diagnostic()?;
    }

    Ok(())
}

fn write_upgrade_apply_human(
    out: &mut dyn Write,
    result: &UniversalUpgradeApplyResult,
) -> miette::Result<()> {
    let mode_tag = if result.dry_run {
        cli_tr("cli.common.dry_run_tag")
    } else {
        ""
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.upgrade.exec_header",
            &[
                ("mode_tag", mode_tag),
                ("attempted", &format_number(result.attempted)),
                ("succeeded", &format_number(result.succeeded)),
                ("failed", &format_number(result.failed)),
                ("skipped", &format_number(result.skipped)),
            ],
        )
    )
    .into_diagnostic()?;

    if let Some(snap) = &result.snapshot {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.upgrade.pre_snapshot_line",
                &[
                    ("provider", &snap.provider),
                    (
                        "attempted",
                        cli_tr(if snap.attempted {
                            "cli.common.yes"
                        } else {
                            "cli.common.no"
                        }),
                    ),
                    (
                        "succeeded",
                        cli_tr(if snap.succeeded {
                            "cli.common.yes"
                        } else {
                            "cli.common.no"
                        }),
                    ),
                    ("detail", &snap.detail),
                ],
            )
        )
        .into_diagnostic()?;
    }

    for outcome in &result.outcomes {
        let status = if let Some(reason) = &outcome.skipped_reason {
            cli_tr_fmt("cli.upgrade.status_skipped", &[("reason", reason)])
        } else if outcome.dry_run {
            cli_tr("cli.upgrade.status_dry_run").to_string()
        } else if outcome.succeeded {
            cli_tr("cli.upgrade.status_ok").to_string()
        } else {
            cli_tr("cli.upgrade.status_failed").to_string()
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

    for diag in &result.lock_diagnostics {
        let holders = diag
            .lock_report
            .holders
            .iter()
            .map(|h| format!("{} (pid {})", h.process_name, h.pid))
            .collect::<Vec<_>>()
            .join(", ");
        let holder_summary = if holders.is_empty() {
            cli_tr("cli.common.none").to_string()
        } else {
            holders
        };
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.upgrade.locksmith_line",
                &[
                    ("manager", &diag.manager),
                    ("name", &diag.name),
                    ("holders", &holder_summary),
                ],
            )
        )
        .into_diagnostic()?;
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
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "MachineBundleReady")],
                        )
                    )
                })?;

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
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "MachineBundleDiffReady")],
                        )
                    )
                })?;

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
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "MachineBundleVerified")],
                        )
                    )
                })?;

            if json {
                write_json(out, &diff)?;
            } else {
                write_bundle_verify_human(out, &diff)?;
            }

            if !diff.added.is_empty() || !diff.removed.is_empty() || !diff.changed.is_empty() {
                return Err(CliExitError::findings(
                    "bundle_drift",
                    cli_tr_fmt(
                        "cli.bundle.drift_err",
                        &[
                            ("added", &format_number(diff.added.len())),
                            ("removed", &format_number(diff.removed.len())),
                            ("changed", &format_number(diff.changed.len())),
                        ],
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
        cli_tr("cli.bundle.verify_clean")
    } else {
        cli_tr("cli.bundle.verify_drift")
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.bundle.verify_header", &[("status", status)])
    )
    .into_diagnostic()?;
    write_bundle_diff_human(out, diff)
}

fn write_bundle_export_human(
    out: &mut dyn Write,
    bundle: &MachineBundle,
    saved_path: Option<&Path>,
) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.bundle.export_header",
            &[
                ("ver", &bundle.schema_version.to_string()),
                ("host", &bundle.hostname),
                ("os", &bundle.os),
                ("arch", &bundle.arch),
            ],
        )
    )
    .into_diagnostic()?;
    if let Some(path) = saved_path {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.bundle.saved_to",
                &[("path", &path.display().to_string())],
            )
        )
        .into_diagnostic()?;
    }
    let mgr_list = if bundle.managers.is_empty() {
        cli_tr("cli.common.none").to_string()
    } else {
        bundle.managers.join(", ")
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.bundle.managers_line",
            &[
                ("count", &format_number(bundle.managers.len())),
                ("list", &mgr_list),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.bundle.counts_line",
            &[
                ("pkgs", &format_number(bundle.packages.len())),
                ("apps", &format_number(bundle.sparkle_apps.len())),
            ],
        )
    )
    .into_diagnostic()?;

    if !bundle.packages.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{} {} {}",
            pad_display(cli_tr("cli.upgrade.col_manager"), 12),
            pad_display(cli_tr("cli.upgrade.col_package"), 28),
            cli_tr("cli.upgrade.col_version"),
        )
        .into_diagnostic()?;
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
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.bundle.sparkle_heading",
                &[("count", &format_number(bundle.sparkle_apps.len()))],
            )
        )
        .into_diagnostic()?;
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
        "{}",
        cli_tr_fmt(
            "cli.bundle.diff_header",
            &[
                ("added", &format_number(diff.added.len())),
                ("removed", &format_number(diff.removed.len())),
                ("changed", &format_number(diff.changed.len())),
                ("unchanged", &format_number(diff.unchanged_count)),
            ],
        )
    )
    .into_diagnostic()?;

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.bundle.added_heading",
            &[("count", &format_number(diff.added.len()))],
        )
    )
    .into_diagnostic()?;
    if diff.added.is_empty() {
        writeln!(out, "{}", cli_tr("cli.bundle.none_paren")).into_diagnostic()?;
    } else {
        for pkg in &diff.added {
            writeln!(out, "  + [{}:{}] {}", pkg.manager, pkg.name, pkg.version)
                .into_diagnostic()?;
        }
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.bundle.removed_heading",
            &[("count", &format_number(diff.removed.len()))],
        )
    )
    .into_diagnostic()?;
    if diff.removed.is_empty() {
        writeln!(out, "{}", cli_tr("cli.bundle.none_paren")).into_diagnostic()?;
    } else {
        for pkg in &diff.removed {
            writeln!(out, "  - [{}:{}] {}", pkg.manager, pkg.name, pkg.version)
                .into_diagnostic()?;
        }
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.bundle.changed_heading",
            &[("count", &format_number(diff.changed.len()))],
        )
    )
    .into_diagnostic()?;
    if diff.changed.is_empty() {
        writeln!(out, "{}", cli_tr("cli.bundle.none_paren")).into_diagnostic()?;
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
