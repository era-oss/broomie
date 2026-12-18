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
    AgentStorageKind, AgentStorageReport, AiModelInventory, AiModelReflinkDedupeReport,
    AiModelReflinkStatus, CleanItem, GitHygieneReport, KvCacheQuant, NixGcRootPinKind,
    NixGcRootPinReport, VramCalculationOptions, VramFitStatus, agent_storage_to_clean_items,
};
use broomie_core::monitor::{LiveLocalLlmSnapshot, LlmUnloadOutcome};
use broomie_core::platform::{ProcessInspector, SysProcessBackend};
use broomie_core::{
    AiModelsVramReport, CleanSummary, CoreBackend, CoreCommand, CoreEvent, DeletionMode,
    DevInfraInventory,
};
use miette::{IntoDiagnostic, miette};
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::cli::{DevModelsArgs, DevSubcommand, GitOptimizePresetArg};
use crate::commands::scan_clean::{
    ensure_clean_did_not_fail_all, evaluate_dry_run_with_safety, extract_clean_summary,
    write_clean_human,
};
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command};
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, cli_tr_plural_fmt, format_bytes, format_number, pad_display,
    truncate, write_json,
};

/// Dispatches `broomie dev` v0.4.0 subcommands (`models`, `agent-storage`, `git`, `infra`).
pub async fn run_dev_subcommand(
    sub: DevSubcommand,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match sub {
        DevSubcommand::Models(models_args) => {
            run_dev_models(models_args, json, backend, confirm, out).await
        }
        DevSubcommand::AgentStorage {
            clean,
            dry_run,
            trash,
            yes,
        } => run_dev_agent_storage(clean, dry_run, trash, yes, json, backend, confirm, out).await,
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
        DevSubcommand::NixPins => run_dev_nix_pins(json, backend, out).await,
        DevSubcommand::LlmStatus => run_dev_llm_status(json, backend, out).await,
        DevSubcommand::LlmUnload {
            runtime,
            model,
            dry_run,
        } => run_dev_llm_unload(runtime.into(), model, dry_run, json, backend, out).await,
        DevSubcommand::VramAdvisor {
            path,
            ctx,
            kv_quant,
            parallel,
        } => run_dev_vram_advisor(path, ctx, kv_quant.into(), parallel, json, backend, out).await,
    }
}

async fn run_dev_models(
    args: DevModelsArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if args.vram_fit {
        let events = run_command(backend, CoreCommand::AssessAiModelsVramFit).await?;
        let report: AiModelsVramReport = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::AiModelsVramAssessed(rep) => Some(*rep),
                _ => None,
            })
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "AiModelsVramAssessed")],
                    )
                )
            })?;
        if json {
            return write_json(out, &report);
        }
        return write_ai_models_vram_human(out, &report);
    }

    if args.dedupe {
        let _action = args.action;
        if !args.dry_run && !args.yes {
            let prompt = cli_tr("cli.dev.models_dedupe_prompt");
            if !confirm.confirm_action(prompt, "dedupe ai model weights")? {
                return Err(
                    CliExitError::cancelled(cli_tr("cli.dev.models_dedupe_aborted")).into(),
                );
            }
        }
        let events = run_command(
            backend,
            CoreCommand::DedupeAiModelWeights {
                clusters: None,
                dry_run: args.dry_run,
            },
        )
        .await?;
        let report: AiModelReflinkDedupeReport = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::AiModelWeightsDeduped(rep) => Some(*rep),
                _ => None,
            })
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "AiModelWeightsDeduped")],
                    )
                )
            })?;
        if json {
            return write_json(out, &report);
        }
        return write_ai_models_dedupe_human(out, &report);
    }

    let events = run_command(backend, CoreCommand::ScanAiModels).await?;
    let inventory = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AiModelsReady(inv) => Some(*inv),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "AiModelsReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &inventory);
    }
    write_ai_models_human(out, &inventory)
}

fn vram_fit_label(status: VramFitStatus) -> &'static str {
    match status {
        VramFitStatus::FitsInVram => cli_tr("cli.dev.vram_fit_ok"),
        VramFitStatus::PartialCpuOffload => cli_tr("cli.dev.vram_fit_partial"),
        VramFitStatus::Oversized => cli_tr("cli.dev.vram_fit_oversized"),
        VramFitStatus::Unknown => cli_tr("cli.dev.vram_fit_unknown"),
    }
}

fn write_ai_models_vram_human(
    out: &mut dyn Write,
    report: &AiModelsVramReport,
) -> miette::Result<()> {
    let vram_str = report
        .budget
        .effective_vram_bytes()
        .map(format_bytes)
        .unwrap_or_else(|| cli_tr("cli.common.unavailable").to_string());
    let ram_str = report
        .budget
        .system_ram_bytes
        .map(format_bytes)
        .unwrap_or_else(|| cli_tr("cli.common.unavailable").to_string());
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.dev.vram_header",
            &[
                ("vram", &vram_str),
                ("ram", &ram_str),
                (
                    "unified",
                    if report.budget.is_unified_memory {
                        cli_tr("cli.common.yes")
                    } else {
                        cli_tr("cli.common.no")
                    },
                ),
                ("count", &format_number(report.assessments.len())),
            ],
        )
    )
    .into_diagnostic()?;

    if report.assessments.is_empty() {
        writeln!(out, "{}", cli_tr("cli.dev.vram_empty")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{} {} {:>10} {:>10}  {}",
            pad_display(cli_tr("cli.dev.col_fit"), 18),
            pad_display(cli_tr("cli.dev.col_model"), 28),
            cli_tr("cli.dev.col_weights"),
            cli_tr("cli.dev.col_est_mem"),
            cli_tr("cli.dev.col_path"),
        )
        .into_diagnostic()?;
        for a in &report.assessments {
            let model_label = a
                .metadata
                .model_name
                .as_deref()
                .or(a.metadata.base_name.as_deref())
                .or(a.metadata.architecture.as_deref())
                .unwrap_or("gguf");
            writeln!(
                out,
                "{} {} {:>10} {:>10}  {}",
                pad_display(vram_fit_label(a.fit_status), 18),
                pad_display(model_label, 28),
                format_bytes(a.footprint.weights_bytes),
                format_bytes(a.footprint.total_estimated_bytes),
                a.path.display(),
            )
            .into_diagnostic()?;
        }
    }

    if !report.redundant_groups.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.dev.redundant_quants_header",
                &[("count", &format_number(report.redundant_groups.len()))],
            )
        )
        .into_diagnostic()?;
        for g in &report.redundant_groups {
            writeln!(
                out,
                "  - {} ({}, reclaimable {})",
                g.base_model_key,
                format_bytes(g.total_bytes),
                format_bytes(g.reclaimable_bytes),
            )
            .into_diagnostic()?;
        }
    }
    Ok(())
}

async fn run_dev_llm_status(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::InspectLiveLocalLlms).await?;
    let snapshot: LiveLocalLlmSnapshot = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::LiveLocalLlmsReady(s) => Some(*s),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "LiveLocalLlmsReady")],
                )
            )
        })?;
    if json {
        return write_json(out, &snapshot);
    }

    writeln!(
        out,
        "Live Local LLMs ({} resident, {} idle, VRAM {}, RAM {})",
        snapshot.models.len(),
        snapshot.idle_models_count,
        format_bytes(snapshot.total_resident_vram_bytes),
        format_bytes(snapshot.total_resident_ram_bytes),
    )
    .into_diagnostic()?;
    if snapshot.models.is_empty() {
        writeln!(out, "  No resident local LLM models detected.").into_diagnostic()?;
        return Ok(());
    }
    writeln!(
        out,
        "{} {} {:>10} {:>16} {:>12} IDLE",
        pad_display("RUNTIME", 16),
        pad_display("MODEL", 30),
        "VRAM",
        "SPLIT",
        "KEEP_ALIVE",
    )
    .into_diagnostic()?;
    for m in &snapshot.models {
        let vram = m
            .resident_vram_bytes
            .map(format_bytes)
            .unwrap_or_else(|| "-".to_string());
        let split = m.layer_split_label.as_deref().unwrap_or("-");
        let ttl = m.keep_alive_ttl.as_deref().unwrap_or("-");
        let idle = m
            .idle_duration_secs
            .map(|s| format!("{s}s"))
            .unwrap_or_else(|| "-".to_string());
        writeln!(
            out,
            "{} {} {:>10} {:>16} {:>12} {}",
            pad_display(m.runtime.display_name(), 16),
            pad_display(&truncate(&m.model_name, 30), 30),
            vram,
            truncate(split, 16),
            truncate(ttl, 12),
            idle,
        )
        .into_diagnostic()?;
    }
    Ok(())
}

async fn run_dev_llm_unload(
    runtime: broomie_core::monitor::LocalLlmRuntimeKind,
    model: String,
    dry_run: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(
        backend,
        CoreCommand::UnloadLocalLlmModel {
            runtime,
            model_name: model,
            dry_run,
        },
    )
    .await?;
    let outcome: LlmUnloadOutcome = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::LocalLlmModelUnloaded(res) => Some(*res),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "LocalLlmModelUnloaded")],
                )
            )
        })?;
    if json {
        return write_json(out, &outcome);
    }
    writeln!(
        out,
        "{} [{}] {} -> {}",
        if outcome.dry_run {
            "[dry-run]"
        } else if outcome.unloaded {
            "[unloaded]"
        } else {
            "[failed]"
        },
        outcome.runtime.display_name(),
        outcome.model_name,
        outcome.command_preview,
    )
    .into_diagnostic()?;
    if !outcome.detail.is_empty() {
        writeln!(out, "  {}", outcome.detail).into_diagnostic()?;
    }
    Ok(())
}

async fn run_dev_vram_advisor(
    path: PathBuf,
    ctx: Option<u64>,
    kv_quant: KvCacheQuant,
    parallel: u64,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let resolved = resolve_cwd_path(path)?;
    let options = VramCalculationOptions {
        context_length: ctx,
        kv_cache_quant: kv_quant,
        parallel_slots: parallel.max(1),
    };
    let events = run_command(
        backend,
        CoreCommand::AssessAiModelsVramFitWithOptions {
            options,
            model_path: Some(resolved),
        },
    )
    .await?;
    let report: AiModelsVramReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AiModelsVramAssessed(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "AiModelsVramAssessed")],
                )
            )
        })?;
    if json {
        return write_json(out, &report);
    }
    write_ai_models_vram_human(out, &report)?;
    for a in &report.assessments {
        writeln!(
            out,
            "  [{}] {} | KV {} @ {} ctx x {} slots = {} | overhead {} | total {}",
            a.metadata.model_format.display_name(),
            a.metadata.quantization.as_deref().unwrap_or("unknown"),
            a.footprint.kv_cache_quant.display_name(),
            a.footprint.effective_context_length,
            a.footprint.parallel_slots,
            format_bytes(a.footprint.kv_cache_bytes),
            format_bytes(a.footprint.runtime_overhead_bytes),
            format_bytes(a.footprint.total_estimated_bytes),
        )
        .into_diagnostic()?;
    }
    if let Some(headroom) = report.budget.wired_headroom_bytes() {
        writeln!(
            out,
            "  Apple Silicon unified-memory wired headroom: {}",
            format_bytes(headroom),
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn reflink_status_label(status: AiModelReflinkStatus) -> &'static str {
    match status {
        AiModelReflinkStatus::CowCloned => cli_tr("cli.dev.reflink_cloned"),
        AiModelReflinkStatus::DryRunVerified => cli_tr("cli.dev.reflink_dry_run"),
        AiModelReflinkStatus::SkippedAlreadyLinked => cli_tr("cli.dev.reflink_already_linked"),
        AiModelReflinkStatus::SkippedDigestMismatch => cli_tr("cli.dev.reflink_digest_mismatch"),
        AiModelReflinkStatus::SkippedCowUnsupported => cli_tr("cli.dev.reflink_unsupported"),
        AiModelReflinkStatus::SkippedProtected => cli_tr("cli.dev.reflink_protected"),
        AiModelReflinkStatus::SkippedCancelled => cli_tr("cli.dev.reflink_cancelled"),
        AiModelReflinkStatus::Failed => cli_tr("cli.common.outcome_failed"),
    }
}

fn write_ai_models_dedupe_human(
    out: &mut dyn Write,
    report: &AiModelReflinkDedupeReport,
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
            "cli.dev.models_dedupe_header",
            &[
                ("mode_tag", mode_tag),
                ("clusters", &format_number(report.clusters_inspected)),
                ("cloned", &format_number(report.cloned_files)),
                ("verified", &format_number(report.dry_run_verified_files)),
                ("skipped", &format_number(report.skipped_files)),
                ("failed", &format_number(report.failed_files)),
                ("reclaimed", &format_bytes(report.reclaimed_bytes)),
            ],
        )
    )
    .into_diagnostic()?;
    for o in &report.outcomes {
        writeln!(
            out,
            "  [{}] {:>10} {} -> {} ({})",
            pad_display(reflink_status_label(o.status), 16),
            format_bytes(o.size_bytes),
            o.source_path.display(),
            o.target_path.display(),
            o.detail,
        )
        .into_diagnostic()?;
    }
    Ok(())
}

pub(crate) fn write_ai_models_human(
    out: &mut dyn Write,
    inv: &AiModelInventory,
) -> miette::Result<()> {
    let models_str = cli_tr_plural_fmt(
        "cli.unit.models",
        inv.models.len(),
        &[("count", &format_number(inv.models.len()))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.dev.models_header",
            &[
                ("models", &models_str),
                ("total", &format_bytes(inv.total_bytes)),
                ("orphans", &format_number(inv.orphan_blobs.len())),
                ("orphan_bytes", &format_bytes(inv.orphan_bytes)),
                ("dup_bytes", &format_bytes(inv.duplicate_reclaimable_bytes)),
            ],
        )
    )
    .into_diagnostic()?;

    if inv.models.is_empty() && inv.orphan_blobs.is_empty() {
        writeln!(out, "{}", cli_tr("cli.dev.models_empty")).into_diagnostic()?;
        return Ok(());
    }

    if !inv.models.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{} {} {} {:>10}  {}",
            pad_display(cli_tr("cli.dev.col_runtime"), 16),
            pad_display(cli_tr("cli.dev.col_model"), 32),
            pad_display(cli_tr("cli.dev.col_quant"), 10),
            cli_tr("cli.dev.col_size"),
            cli_tr("cli.dev.col_path"),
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
            "{}",
            cli_tr_fmt(
                "cli.dev.orphan_blobs_header",
                &[
                    ("count", &format_number(inv.orphan_blobs.len())),
                    ("bytes", &format_bytes(inv.orphan_bytes)),
                ],
            )
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "{} {} {:>10}  {}",
            pad_display(cli_tr("cli.dev.col_runtime"), 16),
            pad_display(cli_tr("cli.dev.col_blob"), 32),
            cli_tr("cli.dev.col_size"),
            cli_tr("cli.dev.col_path"),
        )
        .into_diagnostic()?;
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
            "{}",
            cli_tr_fmt(
                "cli.dev.dup_clusters_header",
                &[
                    ("count", &format_number(inv.duplicate_clusters.len())),
                    ("bytes", &format_bytes(inv.duplicate_reclaimable_bytes)),
                ],
            )
        )
        .into_diagnostic()?;
        for cluster in &inv.duplicate_clusters {
            let copies_str = cli_tr_plural_fmt(
                "cli.unit.copies",
                cluster.entries.len(),
                &[("count", &format_number(cluster.entries.len()))],
            );
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.dev.dup_cluster_line",
                    &[
                        ("key", &truncate(&cluster.sha256_or_key, 16)),
                        ("copies", &copies_str),
                        ("each", &format_bytes(cluster.size_bytes)),
                        ("reclaimable", &format_bytes(cluster.reclaimable_bytes)),
                    ],
                )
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

#[allow(clippy::too_many_arguments)]
async fn run_dev_agent_storage(
    clean: bool,
    dry_run: bool,
    trash: bool,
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "AgentStorageReady")],
                )
            )
        })?;

    if !clean {
        if json {
            return write_json(out, &report);
        }
        return write_agent_storage_human(out, &report);
    }

    let mode = if dry_run {
        DeletionMode::DryRun
    } else if trash {
        DeletionMode::Trash
    } else {
        DeletionMode::Permanent
    };
    let items = agent_storage_to_clean_items(&report);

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
            "cli.dev.agent_storage_clean_prompt",
            &[("items", &items_str), ("bytes", &format_bytes(total_bytes))],
        );
        if !confirm.confirm_destructive(&prompt, mode)? {
            return Err(CliExitError::cancelled(cli_tr("cli.dev.agent_storage_aborted")).into());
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

fn agent_storage_kind_label(kind: AgentStorageKind) -> &'static str {
    match kind {
        AgentStorageKind::CursorStateDb => cli_tr("cli.dev.kind_cursor"),
        AgentStorageKind::ClaudeTranscripts => cli_tr("cli.dev.kind_claude_transcripts"),
        AgentStorageKind::ClaudeFileHistory => cli_tr("cli.dev.kind_claude_history"),
        AgentStorageKind::ClineCheckpoints => cli_tr("cli.dev.kind_cline"),
        AgentStorageKind::RooCheckpoints => cli_tr("cli.dev.kind_roo"),
        AgentStorageKind::CodexLogs => cli_tr("cli.dev.kind_codex"),
        AgentStorageKind::AiderCache => cli_tr("cli.dev.kind_aider"),
        AgentStorageKind::Other => cli_tr("cli.dev.kind_other"),
    }
}

fn git_preset_label(preset: GitRepoOptimizePreset) -> &'static str {
    match preset {
        GitRepoOptimizePreset::StandardSafe => cli_tr("cli.dev.preset_safe"),
        GitRepoOptimizePreset::DeepRepack => cli_tr("cli.dev.preset_deep"),
        GitRepoOptimizePreset::LfsPrune => cli_tr("cli.dev.preset_lfs"),
    }
}

fn write_agent_storage_human(
    out: &mut dyn Write,
    report: &AgentStorageReport,
) -> miette::Result<()> {
    let entries_str = cli_tr_plural_fmt(
        "cli.unit.entries",
        report.entries.len(),
        &[("count", &format_number(report.entries.len()))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.dev.agent_storage_header",
            &[
                ("entries", &entries_str),
                ("total", &format_bytes(report.total_bytes)),
            ],
        )
    )
    .into_diagnostic()?;

    if report.entries.is_empty() {
        writeln!(out, "{}", cli_tr("cli.dev.agent_storage_empty")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{} {} {:>10} {:>6} {} {}",
            pad_display(cli_tr("cli.dev.col_agent"), 14),
            pad_display(cli_tr("cli.dev.col_kind"), 18),
            cli_tr("cli.dev.col_size"),
            cli_tr("cli.dev.col_age"),
            pad_display(cli_tr("cli.dev.col_safe_action"), 32),
            cli_tr("cli.dev.col_path"),
        )
        .into_diagnostic()?;
        for entry in &report.entries {
            writeln!(
                out,
                "{} {} {:>10} {:>6} {} {}",
                pad_display(&entry.agent_name, 14),
                pad_display(agent_storage_kind_label(entry.kind), 18),
                format_bytes(entry.size_bytes),
                format_age_days_compact(entry.age_days),
                pad_display(&entry.safe_action_hint, 32),
                entry.path.display()
            )
            .into_diagnostic()?;
        }
    }

    if !report.advisories.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "{}", cli_tr("cli.dev.advisories_header")).into_diagnostic()?;
        for adv in &report.advisories {
            writeln!(out, "  - {adv}").into_diagnostic()?;
        }
    }

    Ok(())
}

fn format_age_days_compact(days: u64) -> String {
    cli_tr_fmt("cli.dev.age_days_compact", &[("days", &days.to_string())])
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "GitHygieneReady")],
                )
            )
        })?;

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
        let repos_str = cli_tr_plural_fmt(
            "cli.unit.repos",
            targets.len(),
            &[("count", &format_number(targets.len()))],
        );
        let prompt = cli_tr_fmt(
            "cli.dev.git_optimize_prompt",
            &[
                ("repos", &repos_str),
                ("preset", git_preset_label(mapped_preset)),
            ],
        );
        if !confirm.confirm_action(&prompt, "dev git optimize")? {
            return Err(CliExitError::cancelled(cli_tr("cli.dev.git_optimize_aborted")).into());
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "GitReposOptimized")],
                )
            )
        })?;

    if json {
        return write_json(out, &summary);
    }
    write_git_optimize_human(out, &summary)
}

fn write_git_optimize_human(
    out: &mut dyn Write,
    summary: &GitOptimizeSummary,
) -> miette::Result<()> {
    let mode_tag = if summary.dry_run {
        cli_tr("cli.common.dry_run_tag")
    } else {
        ""
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.dev.git_opt_header",
            &[
                ("mode_tag", mode_tag),
                ("attempted", &format_number(summary.attempted)),
                ("succeeded", &format_number(summary.succeeded)),
                ("skipped", &format_number(summary.skipped)),
                ("failed", &format_number(summary.failed)),
                ("before", &format_bytes(summary.total_before_bytes)),
                ("after", &format_bytes(summary.total_after_bytes)),
                ("reclaimed", &format_bytes(summary.total_reclaimed_bytes)),
            ],
        )
    )
    .into_diagnostic()?;

    for o in &summary.outcomes {
        let status = if let Some(ref reason) = o.skipped_reason {
            cli_tr_fmt("cli.dev.git_opt_skipped", &[("reason", reason)])
        } else if let Some(ref err) = o.error {
            cli_tr_fmt("cli.dev.git_opt_failed", &[("err", err)])
        } else if o.succeeded {
            cli_tr_fmt(
                "cli.dev.git_opt_reclaimed",
                &[("bytes", &format_bytes(o.reclaimed_bytes))],
            )
        } else {
            cli_tr("cli.dev.git_opt_unchanged").to_string()
        };
        writeln!(
            out,
            "  - {} ({}) [{}]",
            o.repo_root.display(),
            git_preset_label(o.preset),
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
        "{}",
        cli_tr_fmt(
            "cli.dev.git_hygiene_header",
            &[
                ("repos", &format_number(report.repos.len())),
                ("bloated", &format_bytes(report.total_bloated_git_bytes)),
                ("worktrees", &format_number(report.worktrees.len())),
                (
                    "orphans",
                    &format_bytes(report.total_orphaned_worktree_bytes),
                ),
            ],
        )
    )
    .into_diagnostic()?;

    if report.repos.is_empty() && report.worktrees.is_empty() {
        writeln!(out, "{}", cli_tr("cli.dev.git_hygiene_empty")).into_diagnostic()?;
        return Ok(());
    }

    if !report.worktrees.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.dev.worktrees_header",
                &[("count", &format_number(report.worktrees.len()))],
            )
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "{} {} {} {:>10}  {}",
            pad_display(cli_tr("cli.dev.col_status"), 10),
            pad_display(cli_tr("cli.dev.col_name"), 20),
            pad_display(cli_tr("cli.dev.col_branch"), 18),
            cli_tr("cli.dev.col_size"),
            cli_tr("cli.dev.col_wt_path"),
        )
        .into_diagnostic()?;
        for wt in &report.worktrees {
            let status = if wt.is_orphaned {
                cli_tr("cli.dev.wt_orphaned")
            } else if wt.is_prunable {
                cli_tr("cli.dev.wt_prunable")
            } else {
                cli_tr("cli.dev.wt_active")
            };
            let agent_badge = if wt.is_stale_agent_worktree {
                cli_tr("cli.dev.wt_stale_agent")
            } else {
                ""
            };
            writeln!(
                out,
                "{} {} {} {:>10}  {}{}",
                pad_display(status, 10),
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
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.dev.repos_header",
                &[("count", &format_number(report.repos.len()))],
            )
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "{} {} {:>10} {:>10} {:>8}  {}",
            pad_display(cli_tr("cli.dev.col_branch"), 16),
            pad_display(cli_tr("cli.dev.col_state"), 8),
            ".GIT",
            cli_tr("cli.dev.col_objects"),
            cli_tr("cli.dev.col_loose"),
            cli_tr("cli.dev.col_repo_root"),
        )
        .into_diagnostic()?;
        for repo in &report.repos {
            let state = cli_tr(if repo.is_dirty {
                "cli.dev.repo_dirty"
            } else {
                "cli.dev.repo_clean"
            });
            writeln!(
                out,
                "{} {} {:>10} {:>10} {:>8}  {}",
                pad_display(repo.branch.as_deref().unwrap_or("-"), 16),
                pad_display(state, 8),
                format_bytes(repo.git_dir_bytes),
                format_bytes(repo.objects_bytes),
                format_number(repo.loose_objects_estimate),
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "DevInfraReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &inventory);
    }
    write_dev_infra_human(out, &inventory)
}

pub(crate) fn write_dev_infra_human(
    out: &mut dyn Write,
    inv: &DevInfraInventory,
) -> miette::Result<()> {
    writeln!(out, "{}", cli_tr("cli.dev.infra_header")).into_diagnostic()?;

    // 1. Xcode
    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.dev.xcode_header",
            &[
                ("total", &format_bytes(inv.xcode.total_bytes)),
                ("reclaimable", &format_bytes(inv.xcode.reclaimable_bytes)),
                (
                    "sims",
                    &format_number(inv.xcode.unavailable_simulator_count),
                ),
                ("dmgs", &format_number(inv.xcode.runtime_dmg_count)),
            ],
        )
    )
    .into_diagnostic()?;
    if inv.xcode.entries.is_empty() {
        writeln!(out, "{}", cli_tr("cli.dev.xcode_empty")).into_diagnostic()?;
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
        "{}",
        cli_tr_fmt(
            "cli.dev.android_header",
            &[
                ("total", &format_bytes(inv.android_gradle.total_bytes)),
                (
                    "ndks",
                    &format_number(inv.android_gradle.ndk_versions.len()),
                ),
                ("avds", &format_number(inv.android_gradle.avd_names.len())),
                (
                    "gradle",
                    &format_number(inv.android_gradle.gradle_dist_count),
                ),
            ],
        )
    )
    .into_diagnostic()?;
    if inv.android_gradle.entries.is_empty() {
        writeln!(out, "{}", cli_tr("cli.dev.android_empty")).into_diagnostic()?;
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
        "{}",
        cli_tr_fmt(
            "cli.dev.toolchains_header",
            &[
                (
                    "apparent",
                    &format_bytes(inv.toolchains.total_apparent_bytes),
                ),
                ("dedup", &format_bytes(inv.toolchains.total_dedup_bytes)),
                (
                    "saved",
                    &format_bytes(inv.toolchains.total_hardlink_saved_bytes),
                ),
            ],
        )
    )
    .into_diagnostic()?;
    if inv.toolchains.entries.is_empty() {
        writeln!(out, "{}", cli_tr("cli.dev.toolchains_empty")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "  {} {:>10} {:>10} {:>10} {} {}",
            pad_display(cli_tr("cli.dev.col_store"), 32),
            cli_tr("cli.dev.col_apparent"),
            cli_tr("cli.dev.col_dedup"),
            cli_tr("cli.dev.col_saved"),
            pad_display(cli_tr("cli.dev.col_cas"), 5),
            cli_tr("cli.dev.col_path"),
        )
        .into_diagnostic()?;
        for t in &inv.toolchains.entries {
            writeln!(
                out,
                "  {} {:>10} {:>10} {:>10} {} {}",
                pad_display(&t.name, 32),
                format_bytes(t.apparent_bytes),
                format_bytes(t.dedup_bytes),
                format_bytes(t.hardlink_saved_bytes),
                pad_display(
                    cli_tr(if t.uses_hardlink_cas {
                        "cli.common.yes"
                    } else {
                        "cli.common.no"
                    }),
                    5,
                ),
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
        .unwrap_or_else(|| cli_tr("cli.common.none").to_string());
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.dev.containers_header",
            &[
                ("runtime", &runtime_label),
                (
                    "reclaimable",
                    &format_bytes(inv.containers.total_reclaimable_bytes),
                ),
            ],
        )
    )
    .into_diagnostic()?;
    let builders_str = if inv.containers.inactive_buildx_builders.is_empty() {
        cli_tr("cli.common.none").to_string()
    } else {
        inv.containers.inactive_buildx_builders.join(", ")
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.dev.containers_breakdown",
            &[
                (
                    "images",
                    &format_bytes(inv.containers.images_reclaimable_bytes),
                ),
                (
                    "containers",
                    &format_bytes(inv.containers.containers_reclaimable_bytes),
                ),
                (
                    "volumes",
                    &format_bytes(inv.containers.volumes_reclaimable_bytes),
                ),
                (
                    "buildkit",
                    &format_bytes(inv.containers.buildx_reclaimable_bytes),
                ),
                ("builders", &builders_str),
            ],
        )
    )
    .into_diagnostic()?;
    for note in &inv.containers.notes {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.dev.note_line", &[("note", note)])
        )
        .into_diagnostic()?;
    }

    // 5. VM Virtual Disks & Compaction Guidance
    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.dev.vm_header",
            &[
                ("apparent", &format_bytes(inv.vm_disks.total_apparent_bytes)),
                ("physical", &format_bytes(inv.vm_disks.total_physical_bytes)),
            ],
        )
    )
    .into_diagnostic()?;
    if inv.vm_disks.disks.is_empty() {
        writeln!(out, "{}", cli_tr("cli.dev.vm_empty")).into_diagnostic()?;
    } else {
        for d in &inv.vm_disks.disks {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.dev.vm_disk_line",
                    &[
                        ("runtime", &format!("{:?}", d.runtime)),
                        ("label", &d.label),
                        ("apparent", &format_bytes(d.apparent_bytes)),
                        ("physical", &format_bytes(d.physical_bytes)),
                        ("reclaimable", &format_bytes(d.reclaimable_estimate_bytes),),
                    ],
                )
            )
            .into_diagnostic()?;
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.dev.vm_path_line",
                    &[("path", &d.path.display().to_string())],
                )
            )
            .into_diagnostic()?;
            let shutdown_label = cli_tr(if d.compaction_plan.requires_shutdown {
                "cli.common.yes"
            } else {
                "cli.common.no"
            });
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.dev.vm_compaction_line",
                    &[
                        ("tool", &d.compaction_plan.tool),
                        ("shutdown", shutdown_label),
                        ("note", &d.compaction_plan.note),
                    ],
                )
            )
            .into_diagnostic()?;
            for cmd in &d.compaction_plan.commands {
                writeln!(out, "      $ {cmd}").into_diagnostic()?;
            }
        }
    }
    for adv in &inv.vm_disks.advisories {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.dev.advisory_line", &[("adv", adv)])
        )
        .into_diagnostic()?;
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
            .unwrap_or_else(|| cli_tr("cli.dev.dedupe_scope_discovered").to_string());
        let prompt = cli_tr_fmt("cli.dev.dedupe_prompt", &[("scope", &scope)]);
        if !confirm.confirm_action(&prompt, "dev worktree-dedupe")? {
            return Err(CliExitError::cancelled(cli_tr("cli.dev.dedupe_aborted")).into());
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "WorktreeReflinkDedupeCompleted")],
                )
            )
        })?;

    if json {
        return write_json(out, &report);
    }
    write_worktree_dedupe_human(out, &report)
}

fn write_worktree_dedupe_human(
    out: &mut dyn Write,
    report: &WorktreeReflinkReport,
) -> miette::Result<()> {
    let dry_run_label = cli_tr(if report.dry_run {
        "cli.common.yes"
    } else {
        "cli.common.no"
    });
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.dev.dedupe_header",
            &[
                ("dry_run", dry_run_label),
                ("scanned", &format_number(report.scanned_worktrees)),
                ("deduped", &format_number(report.files_deduplicated)),
                ("shared", &format_number(report.files_already_shared)),
                (
                    "unsupported",
                    &format_number(report.files_skipped_unsupported),
                ),
                ("failed", &format_number(report.files_failed)),
                ("reclaimed", &format_bytes(report.total_reclaimed_bytes)),
            ],
        )
    )
    .into_diagnostic()?;

    for cluster in &report.clusters {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.dev.dedupe_repo_line",
                &[
                    ("repo", &cluster.repo_root.display().to_string()),
                    ("inspected", &format_number(cluster.worktrees_inspected)),
                    ("eligible", &format_number(cluster.eligible_worktrees.len()),),
                    ("deduped", &format_number(cluster.files_deduplicated)),
                    ("reclaimed", &format_bytes(cluster.reclaimed_bytes)),
                ],
            )
        )
        .into_diagnostic()?;
        for (wt, reason) in &cluster.skipped_worktrees {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.dev.dedupe_skipped_wt",
                    &[("path", &wt.display().to_string()), ("reason", reason)],
                )
            )
            .into_diagnostic()?;
        }
    }

    for (wt, reason) in &report.skipped_reasons {
        if report
            .clusters
            .iter()
            .all(|c| !c.skipped_worktrees.iter().any(|(p, _)| p == wt))
        {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.dev.dedupe_skipped_top",
                    &[("path", &wt.display().to_string()), ("reason", reason)],
                )
            )
            .into_diagnostic()?;
        }
    }

    for warn in &report.warnings {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.dev.dedupe_warning", &[("warn", warn)])
        )
        .into_diagnostic()?;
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
                .unwrap_or_else(|| cli_tr("cli.dev.wt_create_failed").to_string())
        ));
    }
    Ok(())
}

fn write_worktree_create_human(
    out: &mut dyn Write,
    outcome: &AgentWorktreeCreateOutcome,
) -> miette::Result<()> {
    let succeeded_label = cli_tr(if outcome.succeeded {
        "cli.common.yes"
    } else {
        "cli.common.no"
    });
    let files_str = cli_tr_plural_fmt(
        "cli.unit.files",
        usize::try_from(outcome.cow_seeded_files).unwrap_or(usize::MAX),
        &[("count", &format_number(outcome.cow_seeded_files))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.dev.wt_create_header",
            &[
                ("succeeded", succeeded_label),
                ("branch", &outcome.plan.branch),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.dev.wt_create_repo",
            &[("repo", &outcome.plan.repo_root.display().to_string())],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.dev.wt_create_target",
            &[("target", &outcome.plan.target_path.display().to_string())],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.dev.wt_create_cow",
            &[
                ("files", &files_str),
                ("bytes", &format_bytes(outcome.cow_seeded_bytes)),
            ],
        )
    )
    .into_diagnostic()?;
    if let Some(ref err) = outcome.error {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.dev.wt_create_err", &[("err", err)])
        )
        .into_diagnostic()?;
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
        let wts_str = cli_tr_plural_fmt(
            "cli.unit.worktrees",
            clean_items.len(),
            &[("count", &format_number(clean_items.len()))],
        );
        let prompt = cli_tr_fmt(
            "cli.dev.wt_prune_prompt",
            &[
                ("worktrees", &wts_str),
                ("bytes", &format_bytes(plan.reclaimable_bytes)),
            ],
        );
        if !confirm.confirm_destructive(&prompt, DeletionMode::Trash)? {
            return Err(CliExitError::cancelled(cli_tr("cli.dev.wt_prune_aborted")).into());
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
    let dry_run_label = cli_tr(if output.dry_run {
        "cli.common.yes"
    } else {
        "cli.common.no"
    });
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.dev.wt_prune_header",
            &[
                ("repo", &output.plan.repo_root.display().to_string()),
                ("dry_run", dry_run_label),
                ("prunable", &format_number(output.plan.prunable_count)),
                ("protected", &format_number(output.plan.protected_count)),
                ("reclaimable", &format_bytes(output.plan.reclaimable_bytes)),
            ],
        )
    )
    .into_diagnostic()?;

    for cand in &output.plan.candidates {
        let tag = cli_tr(if cand.prune_eligible {
            "cli.dev.wt_tag_prune"
        } else {
            "cli.dev.wt_tag_keep"
        });
        let note = if cand.protection_reasons.is_empty() {
            cli_tr("cli.dev.wt_eligible").to_string()
        } else {
            cand.protection_reasons.join("; ")
        };
        writeln!(
            out,
            "  {} {} ({}) — {note}",
            pad_display(tag, 7),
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

fn nix_pin_kind_label(kind: NixGcRootPinKind) -> &'static str {
    match kind {
        NixGcRootPinKind::Direnv => ".direnv",
        NixGcRootPinKind::Devenv => ".devenv",
        NixGcRootPinKind::Devbox => ".devbox",
        NixGcRootPinKind::Lorri => "lorri",
        NixGcRootPinKind::ResultSymlink => "result",
        NixGcRootPinKind::Other => "other",
    }
}

async fn run_dev_nix_pins(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::InspectNixGcRoots).await?;
    let report: NixGcRootPinReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::NixGcRootsInspected(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "NixGcRootsInspected")],
                )
            )
        })?;

    if json {
        return write_json(out, &report);
    }

    write_dev_nix_pins_human(out, &report)
}

fn write_dev_nix_pins_human(
    out: &mut dyn Write,
    report: &NixGcRootPinReport,
) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.dev.nix_pins_header",
            &[
                ("dir", &report.gcroots_dir.display().to_string()),
                ("count", &format_number(report.pins.len())),
                ("bytes", &format_bytes(report.total_pinned_store_bytes)),
                ("dangling", &format_number(report.dangling_pins)),
            ],
        )
    )
    .into_diagnostic()?;

    if report.pins.is_empty() {
        writeln!(out, "{}", cli_tr("cli.dev.nix_pins_empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {:>10} {}  {}",
        pad_display(cli_tr("cli.dev.nix_col_kind"), 10),
        cli_tr("cli.dev.nix_col_size"),
        pad_display(cli_tr("cli.dev.nix_col_project"), 32),
        cli_tr("cli.dev.nix_col_store"),
    )
    .into_diagnostic()?;

    for pin in &report.pins {
        let project = pin
            .project_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| pin.target_path.display().to_string());
        let store = pin
            .store_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "-".to_string());
        let dangling_tag = if pin.target_exists {
            ""
        } else {
            cli_tr("cli.dev.nix_pin_dangling_tag")
        };
        writeln!(
            out,
            "{} {:>10} {}  {}{}",
            pad_display(nix_pin_kind_label(pin.pin_kind), 10),
            format_bytes(pin.store_bytes),
            pad_display(&project, 32),
            store,
            dangling_tag,
        )
        .into_diagnostic()?;
    }

    Ok(())
}
