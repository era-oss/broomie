use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::analyzer::WorktreeReflinkReport;
use broomie_core::cleaners::dev::git_hygiene::{
    AgentWorktreeCreateOutcome, AgentWorktreeCreateRequest, AgentWorktreePrunePlan,
    GitOptimizeSummary, GitRepoOptimizePreset, GitRepoOptimizeRequest, create_agent_worktree_plan,
    execute_create_agent_worktree, prune_stale_agent_worktrees_plan,
};
use broomie_core::cleaners::{
    AgentStorageReport, AiModelInventory, CleanItem, GitHygieneReport, agent_storage_to_clean_items,
};
use broomie_core::platform::{ProcessInspector, SysProcessBackend};
use broomie_core::{
    CleanSummary, CoreBackend, CoreCommand, CoreEvent, DeletionMode, DevInfraInventory,
};
use miette::{IntoDiagnostic, miette};
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::cli::{DevSubcommand, GitOptimizePresetArg};
use crate::commands::scan_clean::{
    ensure_clean_did_not_fail_all, evaluate_dry_run_with_safety, extract_clean_summary,
    write_clean_human,
};
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command};
use crate::output::{CliExitError, format_bytes, pad_display, truncate, write_json};

/// Dispatches `broomie dev` v0.4.0 subcommands (`models`, `agent-storage`, `git`, `infra`).
pub async fn run_dev_subcommand(
    sub: DevSubcommand,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match sub {
        DevSubcommand::Models => run_dev_models(json, backend, out).await,
        DevSubcommand::AgentStorage {
            clean,
            dry_run,
            yes,
        } => run_dev_agent_storage(clean, dry_run, yes, json, backend, confirm, out).await,
        DevSubcommand::Git {
            root,
            optimize,
            preset,
            dry_run,
            yes,
        } => {
            run_dev_git(
                root, optimize, preset, dry_run, yes, json, backend, confirm, out,
            )
            .await
        }
        DevSubcommand::Infra => run_dev_infra(json, backend, out).await,
        DevSubcommand::WorktreeDedupe { repo, dry_run, yes } => {
            run_dev_worktree_dedupe(repo, dry_run, yes, json, backend, confirm, out).await
        }
        DevSubcommand::WorktreeCreate {
            repo,
            branch,
            path,
            base,
            existing_branch,
            no_cow,
        } => {
            run_dev_worktree_create(repo, branch, path, base, existing_branch, no_cow, json, out)
                .await
        }
        DevSubcommand::WorktreePrune { repo, dry_run, yes } => {
            run_dev_worktree_prune(repo, dry_run, yes, json, backend, confirm, out).await
        }
    }
}

async fn run_dev_models(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::ScanAiModels).await?;
    let inventory = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AiModelsReady(inv) => Some(*inv),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit AiModelsReady event"))?;

    if json {
        return write_json(out, &inventory);
    }
    write_ai_models_human(out, &inventory)
}

pub(crate) fn write_ai_models_human(
    out: &mut dyn Write,
    inv: &AiModelInventory,
) -> miette::Result<()> {
    writeln!(
        out,
        "Local AI/LLM Models ({} model(s), total: {}, orphans: {} [{}], duplicate reclaimable: {})",
        inv.models.len(),
        format_bytes(inv.total_bytes),
        inv.orphan_blobs.len(),
        format_bytes(inv.orphan_bytes),
        format_bytes(inv.duplicate_reclaimable_bytes)
    )
    .into_diagnostic()?;

    if inv.models.is_empty() && inv.orphan_blobs.is_empty() {
        writeln!(out, "(no local AI models or blobs detected)").into_diagnostic()?;
        return Ok(());
    }

    if !inv.models.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{:<16} {:<32} {:<10} {:>10}  PATH",
            "RUNTIME", "MODEL", "QUANT", "SIZE"
        )
        .into_diagnostic()?;
        for m in &inv.models {
            writeln!(
                out,
                "{} {} {} {:>10}  {}",
                pad_display(m.runtime.display_name(), 16),
                pad_display(&m.model_name, 32),
                pad_display(m.quant.as_deref().unwrap_or("-"), 10),
                format_bytes(m.size_bytes),
                m.path.display()
            )
            .into_diagnostic()?;
        }
    }

    if !inv.orphan_blobs.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "== Orphaned Model Blobs ({}, {}) ==",
            inv.orphan_blobs.len(),
            format_bytes(inv.orphan_bytes)
        )
        .into_diagnostic()?;
        writeln!(out, "{:<16} {:<32} {:>10}  PATH", "RUNTIME", "BLOB", "SIZE").into_diagnostic()?;
        for b in &inv.orphan_blobs {
            writeln!(
                out,
                "{} {} {:>10}  {}",
                pad_display(b.runtime.display_name(), 16),
                pad_display(&b.model_name, 32),
                format_bytes(b.size_bytes),
                b.path.display()
            )
            .into_diagnostic()?;
        }
    }

    if !inv.duplicate_clusters.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "== Cross-Runtime Duplicate Clusters ({}, reclaimable: {}) ==",
            inv.duplicate_clusters.len(),
            format_bytes(inv.duplicate_reclaimable_bytes)
        )
        .into_diagnostic()?;
        for cluster in &inv.duplicate_clusters {
            writeln!(
                out,
                "  Cluster {} ({} copies, {} each, reclaimable: {})",
                truncate(&cluster.sha256_or_key, 16),
                cluster.entries.len(),
                format_bytes(cluster.size_bytes),
                format_bytes(cluster.reclaimable_bytes)
            )
            .into_diagnostic()?;
            for entry in &cluster.entries {
                writeln!(
                    out,
                    "    - [{}] {} -> {}",
                    entry.runtime.display_name(),
                    entry.model_name,
                    entry.path.display()
                )
                .into_diagnostic()?;
            }
        }
    }

    Ok(())
}

async fn run_dev_agent_storage(
    clean: bool,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::ScanAgentStorage).await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AgentStorageReady(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit AgentStorageReady event"))?;

    if !clean {
        if json {
            return write_json(out, &report);
        }
        return write_agent_storage_human(out, &report);
    }

    let mode = if dry_run {
        DeletionMode::DryRun
    } else {
        DeletionMode::Trash
    };
    let items = agent_storage_to_clean_items(&report);

    if mode != DeletionMode::DryRun && !yes && !items.is_empty() {
        let total_bytes: u64 = items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
        let prompt = format!(
            "Proceed to clean/vacuum {} AI coding agent storage item(s) ({})?",
            items.len(),
            format_bytes(total_bytes)
        );
        if !confirm.confirm_destructive(&prompt, mode)? {
            return Err(miette!("agent-storage clean aborted by user"));
        }
    }

    let clean_summary = if mode == DeletionMode::DryRun {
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
        write_json(out, &clean_summary)?;
    } else {
        write_clean_human(out, &clean_summary)?;
    }
    ensure_clean_did_not_fail_all(&clean_summary)
}

fn write_agent_storage_human(
    out: &mut dyn Write,
    report: &AgentStorageReport,
) -> miette::Result<()> {
    writeln!(
        out,
        "AI Coding Agent Storage ({} entry/entries, total: {})",
        report.entries.len(),
        format_bytes(report.total_bytes)
    )
    .into_diagnostic()?;

    if report.entries.is_empty() {
        writeln!(out, "(no AI coding agent storage artifacts detected)").into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{:<14} {:<18} {:>10} {:>6} {:<32} PATH",
            "AGENT", "KIND", "SIZE", "AGE", "SAFE ACTION"
        )
        .into_diagnostic()?;
        for entry in &report.entries {
            writeln!(
                out,
                "{} {} {:>10} {:>5}d {} {}",
                pad_display(&entry.agent_name, 14),
                pad_display(&format!("{:?}", entry.kind), 18),
                format_bytes(entry.size_bytes),
                entry.age_days,
                pad_display(&entry.safe_action_hint, 32),
                entry.path.display()
            )
            .into_diagnostic()?;
        }
    }

    if !report.advisories.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "== Advisories ==").into_diagnostic()?;
        for adv in &report.advisories {
            writeln!(out, "  - {adv}").into_diagnostic()?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_dev_git(
    roots: Vec<PathBuf>,
    optimize: bool,
    preset: GitOptimizePresetArg,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let resolved_roots = roots
        .into_iter()
        .map(resolve_cwd_path)
        .collect::<miette::Result<Vec<_>>>()?;

    let events = run_command(
        backend,
        CoreCommand::ScanGitHygiene {
            roots: resolved_roots,
        },
    )
    .await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::GitHygieneReady(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit GitHygieneReady event"))?;

    if !optimize {
        if json {
            return write_json(out, &report);
        }
        return write_git_hygiene_human(out, &report);
    }

    let mapped_preset: GitRepoOptimizePreset = preset.into();
    let targets: Vec<GitRepoOptimizeRequest> = report
        .repos
        .iter()
        .map(|repo| GitRepoOptimizeRequest {
            repo_root: repo.repo_root.clone(),
            preset: mapped_preset,
        })
        .collect();

    if !dry_run && !yes && !targets.is_empty() {
        let prompt = format!(
            "Optimize {} Git repository(ies) using {:?} preset?",
            targets.len(),
            mapped_preset
        );
        if !confirm.confirm_action(&prompt, "dev git optimize")? {
            return Err(CliExitError::cancelled("git optimize aborted by user").into());
        }
    }

    let opt_events =
        run_command(backend, CoreCommand::OptimizeGitRepos { targets, dry_run }).await?;
    let summary = opt_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::GitReposOptimized(s) => Some(s),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit GitReposOptimized event"))?;

    if json {
        return write_json(out, &summary);
    }
    write_git_optimize_human(out, &summary)
}

fn write_git_optimize_human(
    out: &mut dyn Write,
    summary: &GitOptimizeSummary,
) -> miette::Result<()> {
    let mode_tag = if summary.dry_run { " [DRY-RUN]" } else { "" };
    writeln!(
        out,
        "Git Repository Optimization{mode_tag}: attempted={}, succeeded={}, skipped={}, failed={}, before={}, after={}, reclaimed={}",
        summary.attempted,
        summary.succeeded,
        summary.skipped,
        summary.failed,
        format_bytes(summary.total_before_bytes),
        format_bytes(summary.total_after_bytes),
        format_bytes(summary.total_reclaimed_bytes),
    )
    .into_diagnostic()?;

    for o in &summary.outcomes {
        let status = if let Some(ref reason) = o.skipped_reason {
            format!("skipped: {reason}")
        } else if let Some(ref err) = o.error {
            format!("failed: {err}")
        } else if o.succeeded {
            format!("reclaimed {}", format_bytes(o.reclaimed_bytes))
        } else {
            "unchanged".to_string()
        };
        writeln!(
            out,
            "  - {} ({:?}) [{}]",
            o.repo_root.display(),
            o.preset,
            status
        )
        .into_diagnostic()?;
        for cmd in &o.commands_run {
            writeln!(out, "      git {cmd}").into_diagnostic()?;
        }
    }
    Ok(())
}

pub(crate) fn write_git_hygiene_human(
    out: &mut dyn Write,
    report: &GitHygieneReport,
) -> miette::Result<()> {
    writeln!(
        out,
        "Git Repository & Worktree Hygiene (repos: {}, bloated .git: {}, worktrees: {}, orphaned worktrees: {})",
        report.repos.len(),
        format_bytes(report.total_bloated_git_bytes),
        report.worktrees.len(),
        format_bytes(report.total_orphaned_worktree_bytes)
    )
    .into_diagnostic()?;

    if report.repos.is_empty() && report.worktrees.is_empty() {
        writeln!(out, "(no bloated repositories or worktrees detected)").into_diagnostic()?;
        return Ok(());
    }

    if !report.worktrees.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "== Git Worktrees ({}) ==", report.worktrees.len()).into_diagnostic()?;
        writeln!(
            out,
            "{:<10} {:<20} {:<18} {:>10}  WORKTREE PATH",
            "STATUS", "NAME", "BRANCH", "SIZE"
        )
        .into_diagnostic()?;
        for wt in &report.worktrees {
            let status = if wt.is_orphaned {
                "ORPHANED"
            } else if wt.is_prunable {
                "PRUNABLE"
            } else {
                "active"
            };
            let agent_badge = if wt.is_stale_agent_worktree {
                " [stale-agent]"
            } else {
                ""
            };
            writeln!(
                out,
                "{:<10} {} {} {:>10}  {}{}",
                status,
                pad_display(&wt.worktree_name, 20),
                pad_display(wt.branch.as_deref().unwrap_or("-"), 18),
                format_bytes(wt.size_bytes),
                wt.worktree_path.display(),
                agent_badge
            )
            .into_diagnostic()?;
        }
    }

    if !report.repos.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "== Git Repositories ({}) ==", report.repos.len()).into_diagnostic()?;
        writeln!(
            out,
            "{:<16} {:<8} {:>10} {:>10} {:>8}  REPO ROOT",
            "BRANCH", "STATE", ".GIT", "OBJECTS", "LOOSE"
        )
        .into_diagnostic()?;
        for repo in &report.repos {
            let state = if repo.is_dirty { "dirty" } else { "clean" };
            writeln!(
                out,
                "{} {:<8} {:>10} {:>10} {:>8}  {}",
                pad_display(repo.branch.as_deref().unwrap_or("-"), 16),
                state,
                format_bytes(repo.git_dir_bytes),
                format_bytes(repo.objects_bytes),
                repo.loose_objects_estimate,
                repo.repo_root.display()
            )
            .into_diagnostic()?;
            for rec in &repo.recommendations {
                writeln!(out, "  -> {rec}").into_diagnostic()?;
            }
        }
    }

    Ok(())
}

async fn run_dev_infra(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::ScanDevInfra).await?;
    let inventory = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::DevInfraReady(inv) => Some(*inv),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit DevInfraReady event"))?;

    if json {
        return write_json(out, &inventory);
    }
    write_dev_infra_human(out, &inventory)
}

pub(crate) fn write_dev_infra_human(
    out: &mut dyn Write,
    inv: &DevInfraInventory,
) -> miette::Result<()> {
    writeln!(out, "Developer Infrastructure Inventory").into_diagnostic()?;

    // 1. Xcode
    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "== Xcode & CoreSimulator (total: {}, reclaimable: {}, unavailable sims: {}, runtime DMGs: {}) ==",
        format_bytes(inv.xcode.total_bytes),
        format_bytes(inv.xcode.reclaimable_bytes),
        inv.xcode.unavailable_simulator_count,
        inv.xcode.runtime_dmg_count
    )
    .into_diagnostic()?;
    if inv.xcode.entries.is_empty() {
        writeln!(out, "(no Xcode artifacts detected)").into_diagnostic()?;
    } else {
        for e in &inv.xcode.entries {
            writeln!(
                out,
                "  [{:?}] {} {:>10}  {} ({})",
                e.kind,
                pad_display(&e.name, 26),
                format_bytes(e.size_bytes),
                e.path.display(),
                e.note
            )
            .into_diagnostic()?;
        }
    }

    // 2. Android / Gradle
    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "== Android SDK / NDK / AVD / Gradle (total: {}, NDK count: {}, AVD count: {}, Gradle dists: {}) ==",
        format_bytes(inv.android_gradle.total_bytes),
        inv.android_gradle.ndk_versions.len(),
        inv.android_gradle.avd_names.len(),
        inv.android_gradle.gradle_dist_count
    )
    .into_diagnostic()?;
    if inv.android_gradle.entries.is_empty() {
        writeln!(out, "(no Android/Gradle artifacts detected)").into_diagnostic()?;
    } else {
        for e in &inv.android_gradle.entries {
            writeln!(
                out,
                "  [{:?}] {} {:>10}  {} ({})",
                e.kind,
                pad_display(&e.name, 28),
                format_bytes(e.size_bytes),
                e.path.display(),
                e.note
            )
            .into_diagnostic()?;
        }
    }

    // 3. Toolchains & CAS
    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "== Toolchains & Hardlink CAS (apparent: {}, dedup: {}, hardlink saved: {}) ==",
        format_bytes(inv.toolchains.total_apparent_bytes),
        format_bytes(inv.toolchains.total_dedup_bytes),
        format_bytes(inv.toolchains.total_hardlink_saved_bytes)
    )
    .into_diagnostic()?;
    if inv.toolchains.entries.is_empty() {
        writeln!(out, "(no toolchain stores detected)").into_diagnostic()?;
    } else {
        writeln!(
            out,
            "  {:<32} {:>10} {:>10} {:>10} {:<5} PATH",
            "STORE", "APPARENT", "DEDUP", "SAVED", "CAS"
        )
        .into_diagnostic()?;
        for t in &inv.toolchains.entries {
            writeln!(
                out,
                "  {} {:>10} {:>10} {:>10} {:<5} {}",
                pad_display(&t.name, 32),
                format_bytes(t.apparent_bytes),
                format_bytes(t.dedup_bytes),
                format_bytes(t.hardlink_saved_bytes),
                if t.uses_hardlink_cas { "yes" } else { "no" },
                t.path.display()
            )
            .into_diagnostic()?;
        }
    }

    // 4. Containers
    writeln!(out).into_diagnostic()?;
    let runtime_label = inv
        .containers
        .runtime
        .map(|r| format!("{r:?}"))
        .unwrap_or_else(|| "None".to_string());
    writeln!(
        out,
        "== Containers (runtime: {runtime_label}, total reclaimable: {}) ==",
        format_bytes(inv.containers.total_reclaimable_bytes)
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Images: {} | Containers: {} | Volumes: {} | BuildKit: {} | Inactive builders: {}",
        format_bytes(inv.containers.images_reclaimable_bytes),
        format_bytes(inv.containers.containers_reclaimable_bytes),
        format_bytes(inv.containers.volumes_reclaimable_bytes),
        format_bytes(inv.containers.buildx_reclaimable_bytes),
        if inv.containers.inactive_buildx_builders.is_empty() {
            "none".to_string()
        } else {
            inv.containers.inactive_buildx_builders.join(", ")
        }
    )
    .into_diagnostic()?;
    for note in &inv.containers.notes {
        writeln!(out, "  Note: {note}").into_diagnostic()?;
    }

    // 5. VM Virtual Disks & Compaction Guidance
    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "== VM Virtual Disks (apparent: {}, physical: {}) ==",
        format_bytes(inv.vm_disks.total_apparent_bytes),
        format_bytes(inv.vm_disks.total_physical_bytes)
    )
    .into_diagnostic()?;
    if inv.vm_disks.disks.is_empty() {
        writeln!(out, "(no VM virtual disk images detected)").into_diagnostic()?;
    } else {
        for d in &inv.vm_disks.disks {
            writeln!(
                out,
                "  [{:?}] {} apparent={} physical={} reclaimable~={}",
                d.runtime,
                d.label,
                format_bytes(d.apparent_bytes),
                format_bytes(d.physical_bytes),
                format_bytes(d.reclaimable_estimate_bytes)
            )
            .into_diagnostic()?;
            writeln!(out, "    Path: {}", d.path.display()).into_diagnostic()?;
            writeln!(
                out,
                "    Compaction ({}, shutdown_required={}): {}",
                d.compaction_plan.tool, d.compaction_plan.requires_shutdown, d.compaction_plan.note
            )
            .into_diagnostic()?;
            for cmd in &d.compaction_plan.commands {
                writeln!(out, "      $ {cmd}").into_diagnostic()?;
            }
        }
    }
    for adv in &inv.vm_disks.advisories {
        writeln!(out, "  Advisory: {adv}").into_diagnostic()?;
    }

    Ok(())
}

async fn run_dev_worktree_dedupe(
    repo: Option<PathBuf>,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let repo_root = repo.map(resolve_cwd_path).transpose()?;

    if !dry_run && !yes {
        let scope = repo_root
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "discovered Git repositories".to_string());
        let prompt = format!(
            "CoW-reflink deduplicate identical node_modules/.venv/target files across sibling worktrees in {scope}?"
        );
        if !confirm.confirm_action(&prompt, "dev worktree-dedupe")? {
            return Err(miette!("worktree-dedupe aborted by user"));
        }
    }

    let events = run_command(
        backend,
        CoreCommand::DeduplicateWorktreeReflinks { repo_root, dry_run },
    )
    .await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::WorktreeReflinkDedupeCompleted(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit WorktreeReflinkDedupeCompleted event"))?;

    if json {
        return write_json(out, &report);
    }
    write_worktree_dedupe_human(out, &report)
}

fn write_worktree_dedupe_human(
    out: &mut dyn Write,
    report: &WorktreeReflinkReport,
) -> miette::Result<()> {
    writeln!(
        out,
        "Worktree CoW Reflink Deduplication (dry_run: {}, worktrees_scanned: {}, deduped_files: {}, already_shared: {}, unsupported: {}, failed: {}, reclaimed: {})",
        report.dry_run,
        report.scanned_worktrees,
        report.files_deduplicated,
        report.files_already_shared,
        report.files_skipped_unsupported,
        report.files_failed,
        format_bytes(report.total_reclaimed_bytes)
    )
    .into_diagnostic()?;

    for cluster in &report.clusters {
        writeln!(
            out,
            "  Repo: {} (worktrees: {}, eligible: {}, deduped: {}, reclaimed: {})",
            cluster.repo_root.display(),
            cluster.worktrees_inspected,
            cluster.eligible_worktrees.len(),
            cluster.files_deduplicated,
            format_bytes(cluster.reclaimed_bytes)
        )
        .into_diagnostic()?;
        for (wt, reason) in &cluster.skipped_worktrees {
            writeln!(out, "    skipped {}: {reason}", wt.display()).into_diagnostic()?;
        }
    }

    for (wt, reason) in &report.skipped_reasons {
        if report
            .clusters
            .iter()
            .all(|c| !c.skipped_worktrees.iter().any(|(p, _)| p == wt))
        {
            writeln!(out, "  skipped {}: {reason}", wt.display()).into_diagnostic()?;
        }
    }

    for warn in &report.warnings {
        writeln!(out, "  warning: {warn}").into_diagnostic()?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_dev_worktree_create(
    repo: PathBuf,
    branch: String,
    path: Option<PathBuf>,
    base: Option<String>,
    existing_branch: bool,
    no_cow: bool,
    json: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let repo_root = resolve_cwd_path(repo)?;
    let target_path = path.map(resolve_cwd_path).transpose()?;

    let req = AgentWorktreeCreateRequest {
        repo_root,
        branch,
        target_path,
        base_ref: base,
        create_branch: !existing_branch,
        cow_seed_dependencies: !no_cow,
    };

    let outcome: AgentWorktreeCreateOutcome = tokio::task::spawn_blocking(move || {
        let plan = create_agent_worktree_plan(&req);
        execute_create_agent_worktree(&plan)
    })
    .await
    .into_diagnostic()?
    .map_err(|e| miette!("{e}"))?;

    if json {
        write_json(out, &outcome)?;
    } else {
        write_worktree_create_human(out, &outcome)?;
    }

    if !outcome.succeeded {
        return Err(miette!(
            "{}",
            outcome
                .error
                .unwrap_or_else(|| "worktree creation failed".to_string())
        ));
    }
    Ok(())
}

fn write_worktree_create_human(
    out: &mut dyn Write,
    outcome: &AgentWorktreeCreateOutcome,
) -> miette::Result<()> {
    writeln!(
        out,
        "Agent Git Worktree Create (succeeded: {}, branch: {})",
        outcome.succeeded, outcome.plan.branch
    )
    .into_diagnostic()?;
    writeln!(out, "  Repo:        {}", outcome.plan.repo_root.display()).into_diagnostic()?;
    writeln!(out, "  Target:      {}", outcome.plan.target_path.display()).into_diagnostic()?;
    writeln!(
        out,
        "  CoW seeded:  {} file(s), {}",
        outcome.cow_seeded_files,
        format_bytes(outcome.cow_seeded_bytes)
    )
    .into_diagnostic()?;
    if let Some(ref err) = outcome.error {
        writeln!(out, "  Error:       {err}").into_diagnostic()?;
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct WorktreePruneOutput {
    #[serde(flatten)]
    plan: AgentWorktreePrunePlan,
    dry_run: bool,
    clean_summary: Option<CleanSummary>,
}

async fn run_dev_worktree_prune(
    repo: PathBuf,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let repo_root = resolve_cwd_path(repo)?;
    let plan = tokio::task::spawn_blocking(move || {
        let inspector = SysProcessBackend::new();
        let procs = inspector.list_processes().unwrap_or_default();
        prune_stale_agent_worktrees_plan(&repo_root, &procs, &CancellationToken::new())
    })
    .await
    .into_diagnostic()?;

    let clean_items: Vec<CleanItem> = plan
        .candidates
        .iter()
        .filter_map(|c| c.clean_item.clone())
        .collect();

    if dry_run || clean_items.is_empty() {
        let output = WorktreePruneOutput {
            clean_summary: Some(evaluate_dry_run_with_safety(backend, clean_items, false)?.summary),
            plan,
            dry_run,
        };
        if json {
            return write_json(out, &output);
        }
        return write_worktree_prune_human(out, &output);
    }

    if !yes {
        let prompt = format!(
            "Prune {} stale/orphaned Git worktree(s) ({})?",
            clean_items.len(),
            format_bytes(plan.reclaimable_bytes)
        );
        if !confirm.confirm_destructive(&prompt, DeletionMode::Trash)? {
            return Err(miette!("worktree-prune aborted by user"));
        }
    }

    let events = run_command(
        backend,
        CoreCommand::CleanItems {
            items: clean_items,
            mode: DeletionMode::Trash,
            allow_active: false,
        },
    )
    .await?;
    let summary = extract_clean_summary(events)?;
    let output = WorktreePruneOutput {
        plan,
        dry_run: false,
        clean_summary: Some(summary.clone()),
    };

    if json {
        write_json(out, &output)?;
    } else {
        write_worktree_prune_human(out, &output)?;
    }
    ensure_clean_did_not_fail_all(&summary)
}

fn write_worktree_prune_human(
    out: &mut dyn Write,
    output: &WorktreePruneOutput,
) -> miette::Result<()> {
    writeln!(
        out,
        "Agent Git Worktree Prune (repo: {}, dry_run: {}, prunable: {}, protected: {}, reclaimable: {})",
        output.plan.repo_root.display(),
        output.dry_run,
        output.plan.prunable_count,
        output.plan.protected_count,
        format_bytes(output.plan.reclaimable_bytes)
    )
    .into_diagnostic()?;

    for cand in &output.plan.candidates {
        let tag = if cand.prune_eligible {
            "[PRUNE]"
        } else {
            "[KEEP]"
        };
        let note = if cand.protection_reasons.is_empty() {
            "eligible".to_string()
        } else {
            cand.protection_reasons.join("; ")
        };
        writeln!(
            out,
            "  {tag:<7} {} ({}) — {note}",
            cand.worktree.worktree_name,
            cand.worktree.worktree_path.display()
        )
        .into_diagnostic()?;
    }

    if let Some(ref summary) = output.clean_summary
        && !output.dry_run
        && (summary.succeeded_count > 0 || summary.failed_count > 0)
    {
        writeln!(out).into_diagnostic()?;
        write_clean_human(out, summary)?;
    }

    Ok(())
}
