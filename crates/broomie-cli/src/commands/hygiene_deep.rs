use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::analyzer::{
    FilenameSanitizeApplyResult, FilenameSanitizeReport, MediaElfHygieneReport,
};
use broomie_core::cleaners::{
    DEFAULT_WIPE_RESERVE_FREE_BYTES, WipeFreeSpaceOptions, WipeFreeSpaceReport,
};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};
use serde::Serialize;

use crate::cli::{HygieneDeepArgs, HygieneDeepSubcommand};
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command};
use crate::output::{format_bytes, pad_display, write_json};

#[derive(Debug, Clone, Serialize)]
struct SanitizeNamesOutput {
    #[serde(flatten)]
    scan: FilenameSanitizeReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    apply: Option<FilenameSanitizeApplyResult>,
}

/// Dispatches `broomie hygiene-deep <sanitize-names|scan-media-elf|wipe-free>`.
pub async fn run_hygiene_deep(
    args: HygieneDeepArgs,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let json = args.json;
    match args.command {
        HygieneDeepSubcommand::SanitizeNames {
            path,
            apply,
            dry_run,
            yes,
        } => run_sanitize_names(path, apply, dry_run, yes, json, backend, confirm, out).await,
        HygieneDeepSubcommand::ScanMediaElf {
            path,
            min_elf_bytes,
        } => run_scan_media_elf(path, min_elf_bytes, json, backend, out).await,
        HygieneDeepSubcommand::WipeFree {
            dir,
            max_mb,
            zero_fill,
            dry_run,
            yes,
        } => {
            run_wipe_free(
                dir, max_mb, zero_fill, dry_run, yes, json, backend, confirm, out,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_sanitize_names(
    path: PathBuf,
    apply: bool,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let root = resolve_cwd_path(path)?;
    let scan_events = run_command(backend, CoreCommand::ScanFilenameSanitize { root }).await?;
    let report = scan_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::FilenameSanitizeReady(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit FilenameSanitizeReady event"))?;

    if !apply {
        if json {
            return write_json(
                out,
                &SanitizeNamesOutput {
                    scan: report,
                    apply: None,
                },
            );
        }
        return write_sanitize_scan_human(out, &report);
    }

    let safe_rename_count = report.candidates.iter().filter(|c| !c.collision).count();
    if !dry_run && !yes && safe_rename_count > 0 {
        let prompt = format!(
            "Rename {safe_rename_count} non-colliding file(s) under `{}`?",
            report.root.display()
        );
        if !confirm.confirm_action(&prompt, "filename sanitization")? {
            return Err(miette!("filename sanitization aborted by user"));
        }
    }

    let apply_events = run_command(
        backend,
        CoreCommand::ApplyFilenameSanitize {
            report: Box::new(report.clone()),
            dry_run,
        },
    )
    .await?;
    let apply_result = apply_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::FilenameSanitizeApplied(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit FilenameSanitizeApplied event"))?;

    let output = SanitizeNamesOutput {
        scan: report,
        apply: Some(apply_result),
    };
    if json {
        return write_json(out, &output);
    }

    write_sanitize_scan_human(out, &output.scan)?;
    if let Some(ref res) = output.apply {
        writeln!(out).into_diagnostic()?;
        write_sanitize_apply_human(out, res)?;
    }
    Ok(())
}

async fn run_scan_media_elf(
    path: PathBuf,
    min_elf_bytes: u64,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let root = resolve_cwd_path(path)?;
    let events = run_command(
        backend,
        CoreCommand::ScanCorruptedVideosAndElf {
            root,
            min_elf_bytes,
        },
    )
    .await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::MediaElfHygieneReady(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit MediaElfHygieneReady event"))?;

    if json {
        return write_json(out, &report);
    }

    write_media_elf_human(out, &report)
}

#[allow(clippy::too_many_arguments)]
async fn run_wipe_free(
    dir: PathBuf,
    max_mb: Option<u64>,
    zero_fill: bool,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let target_dir = resolve_cwd_path(dir)?;
    let max_bytes = max_mb.map(|mb| mb.saturating_mul(1024 * 1024));

    if !dry_run && !yes {
        let cap_label = max_bytes
            .map(format_bytes)
            .unwrap_or_else(|| "available - 512 MiB headroom".to_string());
        let prompt = format!(
            "Wipe free space in `{}` (cap: {cap_label}, zero_fill: {zero_fill})?",
            target_dir.display()
        );
        if !confirm.confirm_action(&prompt, "wipe free space")? {
            return Err(miette!("free-space wipe aborted by user"));
        }
    }

    let options = WipeFreeSpaceOptions {
        target_dir,
        max_bytes,
        reserve_free_bytes: DEFAULT_WIPE_RESERVE_FREE_BYTES,
        zero_fill,
        dry_run,
    };
    let events = run_command(backend, CoreCommand::WipeFreeSpace { options }).await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::WipeFreeSpaceCompleted(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit WipeFreeSpaceCompleted event"))?;

    if json {
        return write_json(out, &report);
    }

    write_wipe_free_human(out, &report)
}

fn write_sanitize_scan_human(
    out: &mut dyn Write,
    report: &FilenameSanitizeReport,
) -> miette::Result<()> {
    writeln!(
        out,
        "Filename Sanitize Scan: {} (scanned: {}, candidates: {}, collisions: {})",
        report.root.display(),
        report.scanned_files,
        report.candidates.len(),
        report.collision_count
    )
    .into_diagnostic()?;
    if report.candidates.is_empty() {
        writeln!(out, "(no filenames needing sanitization)").into_diagnostic()?;
        return Ok(());
    }

    for cand in &report.candidates {
        let tag = if cand.collision {
            "[COLLISION]"
        } else {
            "[READY]"
        };
        writeln!(
            out,
            "  {tag} '{}' -> '{}' ({})",
            cand.original_name,
            cand.sanitized_name,
            cand.reasons.join(", ")
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn write_sanitize_apply_human(
    out: &mut dyn Write,
    res: &FilenameSanitizeApplyResult,
) -> miette::Result<()> {
    let mode_tag = if res.dry_run { " [DRY-RUN]" } else { "" };
    writeln!(
        out,
        "Filename Sanitize Apply{mode_tag}: renamed={}, skipped_collisions={}, failed={}",
        res.renamed_count, res.skipped_collision_count, res.failed_count
    )
    .into_diagnostic()?;
    for o in &res.outcomes {
        let status = if o.applied {
            "RENAMED"
        } else if res.dry_run && o.skipped_reason.is_none() {
            "DRY-RUN"
        } else {
            "SKIPPED"
        };
        let reason = o
            .skipped_reason
            .as_deref()
            .map(|r| format!(" ({r})"))
            .unwrap_or_default();
        writeln!(
            out,
            "  [{status}] {} -> {}{reason}",
            o.original_path.display(),
            o.sanitized_path.display()
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn write_media_elf_human(
    out: &mut dyn Write,
    report: &MediaElfHygieneReport,
) -> miette::Result<()> {
    writeln!(
        out,
        "Corrupted Video Scan: {} (ffprobe: {}, scanned: {}, corrupted: {})",
        report.videos.root.display(),
        if report.videos.ffprobe_available {
            "available"
        } else {
            "unavailable"
        },
        report.videos.scanned_videos,
        report.videos.corrupted_videos.len()
    )
    .into_diagnostic()?;
    if let Some(ref note) = report.videos.note {
        writeln!(out, "  Note: {note}").into_diagnostic()?;
    }
    for v in &report.videos.corrupted_videos {
        writeln!(
            out,
            "  [{}] {:>10}  {} ({})",
            v.extension,
            format_bytes(v.size_bytes),
            v.path.display(),
            v.reason
        )
        .into_diagnostic()?;
    }

    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "Non-Stripped ELF Scan: {} (elf_files: {}, non_stripped: {}, strippable: {})",
        report.elf.root.display(),
        report.elf.scanned_elf_files,
        report.elf.non_stripped_binaries.len(),
        format_bytes(report.elf.total_strippable_bytes)
    )
    .into_diagnostic()?;
    if !report.elf.non_stripped_binaries.is_empty() {
        writeln!(
            out,
            "{:<7} {:>10} {:>12}  {:<24} PATH",
            "ARCH", "SIZE", "STRIPPABLE", "SECTIONS"
        )
        .into_diagnostic()?;
        for bin in &report.elf.non_stripped_binaries {
            writeln!(
                out,
                "{:<7} {:>10} {:>12}  {} {}",
                if bin.is_elf64 { "ELF64" } else { "ELF32" },
                format_bytes(bin.size_bytes),
                format_bytes(bin.strippable_bytes),
                pad_display(&bin.debug_sections.join(","), 24),
                bin.path.display()
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}

fn write_wipe_free_human(out: &mut dyn Write, report: &WipeFreeSpaceReport) -> miette::Result<()> {
    let mode_tag = if report.dry_run { " [DRY-RUN]" } else { "" };
    writeln!(
        out,
        "Wipe Free Space{mode_tag}: {} (fs={}, ssd_or_trim={}, bytes_written={}, cancelled={}, temp_cleaned={})",
        report.target_dir.display(),
        report.filesystem,
        report.is_solid_state_or_trim,
        format_bytes(report.bytes_written),
        report.aborted_or_cancelled,
        report.cleaned_up_temp_file
    )
    .into_diagnostic()?;
    if let Some(ref warn) = report.ssd_wear_warning {
        writeln!(out, "WARNING: {warn}").into_diagnostic()?;
    }
    Ok(())
}
