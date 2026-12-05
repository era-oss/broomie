use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::analyzer::{
    BrokenFilesReport, DedupeAction, DiskColorMode, DiskPathDelta, DiskSnapshotDiff, DiskTreeNode,
    DuplicateReport, FileAgeBucket, FileVisualCategory, HiddenSpaceInsight, HygieneScanReport,
    LargeFileEntry, LargeOldFilter, MediaDuplicateReport, MediaItem, MediaKind,
    PackageOwnershipReport, VolumeSpaceBreakdown, ZeroLossDedupeReport, classify_file_age_bucket,
    classify_file_visual_category, format_btrfs_binary_bytes,
};
use broomie_core::storage::DiskSnapshotSummary;
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::{AnalyzeArgs, DupesArgs};
use crate::commands::daemon::submit_detached_job;
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command};
use crate::output::{format_bytes, pad_display, write_json};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColoredDiskEntry {
    pub path: PathBuf,
    pub name: String,
    pub size_bytes: u64,
    pub is_dir: bool,
    pub category: FileVisualCategory,
    pub age_bucket: FileAgeBucket,
    pub tag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyzeOutput {
    pub root: PathBuf,
    pub disk_tree: DiskTreeNode,
    pub large_files: Vec<LargeFileEntry>,
    pub hidden_space_insights: Vec<HiddenSpaceInsight>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_breakdown: Option<VolumeSpaceBreakdown>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color_by: Option<DiskColorMode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub colored_entries: Vec<ColoredDiskEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZeroLossDedupeBatchOutput {
    pub action: DedupeAction,
    pub dry_run: bool,
    pub groups_processed: usize,
    pub total_attempted: usize,
    pub succeeded_count: usize,
    pub skipped_unsupported_count: usize,
    pub failed_count: usize,
    pub total_reclaimed_bytes: u64,
    pub reports: Vec<ZeroLossDedupeReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DupesOutput {
    pub root: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplicates: Option<DuplicateReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hygiene: Option<HygieneScanReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_duplicates: Option<MediaDuplicateReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub broken_files: Option<BrokenFilesReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dedupe_execution: Option<ZeroLossDedupeBatchOutput>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskSnapshotDeletedOutput {
    pub id: String,
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskSnapshotExportedOutput {
    pub out_path: PathBuf,
    pub bytes_written: u64,
}

fn resolve_target_path(path: Option<PathBuf>) -> miette::Result<PathBuf> {
    match path {
        Some(p) => resolve_cwd_path(p),
        None => Ok(std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))),
    }
}

pub async fn run_analyze_detached(
    args: AnalyzeArgs,
    standalone: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if args.save_snapshot.is_some()
        || args.list_snapshots
        || args.diff.is_some()
        || args.delete_snapshot.is_some()
        || args.export_ncdu.is_some()
        || args.packages
    {
        return Err(miette!(
            "--detach cannot be combined with snapshot, --export-ncdu, or --packages flags"
        ));
    }
    let root = resolve_target_path(args.path)?;
    let label = format!("analyze {}", root.display());
    let cmd = CoreCommand::ScanDisk {
        root,
        max_depth: Some(3),
    };
    submit_detached_job(standalone, label, cmd, args.json, out).await
}

pub async fn run_analyze(
    args: AnalyzeArgs,
    backend: &Arc<dyn CoreBackend>,
    standalone: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let snapshot_mode_count = usize::from(args.save_snapshot.is_some())
        + usize::from(args.list_snapshots)
        + usize::from(args.diff.is_some())
        + usize::from(args.delete_snapshot.is_some())
        + usize::from(args.export_ncdu.is_some())
        + usize::from(args.packages);

    if snapshot_mode_count > 1 {
        return Err(miette!(
            "use only one mode at a time (--save-snapshot, --list-snapshots, --diff, --delete-snapshot, --export-ncdu, or --packages)"
        ));
    }

    if args.detach {
        return run_analyze_detached(args, standalone, out).await;
    }

    if args.packages {
        let root = resolve_target_path(args.path)?;
        let events = run_command(
            backend,
            CoreCommand::InspectPackageDiskOwnership {
                root,
                max_files: args.max_files,
            },
        )
        .await?;
        let report = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::PackageOwnershipReady(r) => Some(*r),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit PackageOwnershipReady event"))?;
        if args.json {
            return write_json(out, &report);
        }
        return write_package_ownership_human(out, &report);
    }

    if let Some(label_opt) = args.save_snapshot {
        let root = resolve_target_path(args.path)?;
        let label = label_opt.and_then(|s| (!s.trim().is_empty()).then_some(s));
        let events = run_command(
            backend,
            CoreCommand::SaveDiskSnapshot {
                root,
                label,
                max_depth: None,
            },
        )
        .await?;
        let summary = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::DiskSnapshotSaved(s) => Some(s),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit DiskSnapshotSaved event"))?;
        if args.json {
            return write_json(out, &summary);
        }
        return write_snapshot_saved_human(out, &summary);
    }

    if args.list_snapshots {
        let root = args.path.map(resolve_cwd_path).transpose()?;
        let events = run_command(
            backend,
            CoreCommand::ListDiskSnapshots {
                root,
                limit: args.top.max(50),
            },
        )
        .await?;
        let snapshots = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::DiskSnapshotsReady(list) => Some(list),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit DiskSnapshotsReady event"))?;
        if args.json {
            return write_json(out, &snapshots);
        }
        return write_snapshots_list_human(out, &snapshots);
    }

    if let Some(before_id) = args.diff {
        let root = args.path.map(resolve_cwd_path).transpose()?;
        let events = run_command(
            backend,
            CoreCommand::DiffDiskSnapshots {
                before_id,
                after_id: args.after,
                root,
                max_entries: args.top,
            },
        )
        .await?;
        let diff = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::DiskSnapshotDiffReady(d) => Some(*d),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit DiskSnapshotDiffReady event"))?;
        if args.json {
            return write_json(out, &diff);
        }
        return write_snapshot_diff_human(out, &diff);
    }

    if let Some(id) = args.delete_snapshot {
        let events = run_command(backend, CoreCommand::DeleteDiskSnapshot { id }).await?;
        let (id, deleted) = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::DiskSnapshotDeleted { id, deleted } => Some((id, deleted)),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit DiskSnapshotDeleted event"))?;
        let payload = DiskSnapshotDeletedOutput { id, deleted };
        if args.json {
            return write_json(out, &payload);
        }
        if payload.deleted {
            writeln!(out, "Deleted disk snapshot '{}'.", payload.id).into_diagnostic()?;
        } else {
            writeln!(out, "Disk snapshot '{}' was not found.", payload.id).into_diagnostic()?;
        }
        return Ok(());
    }

    if let Some(raw_out_path) = args.export_ncdu {
        let out_path = resolve_cwd_path(raw_out_path)?;
        let (snapshot_id, root) = if let Some(sid) = args.snapshot {
            (Some(sid), None)
        } else {
            (None, Some(resolve_target_path(args.path)?))
        };
        let events = run_command(
            backend,
            CoreCommand::ExportDiskSnapshotNcdu {
                snapshot_id,
                root,
                out_path,
            },
        )
        .await?;
        let (out_path, bytes_written) = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::DiskSnapshotExported {
                    out_path,
                    bytes_written,
                } => Some((out_path, bytes_written)),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit DiskSnapshotExported event"))?;
        let payload = DiskSnapshotExportedOutput {
            out_path,
            bytes_written,
        };
        if args.json {
            return write_json(out, &payload);
        }
        writeln!(
            out,
            "Exported ncdu JSON to {} ({})",
            payload.out_path.display(),
            format_bytes(payload.bytes_written)
        )
        .into_diagnostic()?;
        return Ok(());
    }

    let root = resolve_target_path(args.path)?;

    let disk_events = run_command(
        backend,
        CoreCommand::ScanDisk {
            root: root.clone(),
            max_depth: Some(3),
        },
    )
    .await?;
    let disk_tree = disk_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::DiskTreeReady(tree) => Some(tree),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit DiskTreeReady event"))?;

    let large_events = run_command(
        backend,
        CoreCommand::FindLargeOld {
            root: root.clone(),
            filter: LargeOldFilter {
                min_size_bytes: args.large,
                min_age_days: args.age_days,
                top: args.top,
            },
        },
    )
    .await?;
    let large_files = large_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::LargeOldReady(entries) => Some(entries),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit LargeOldReady event"))?;

    let insights_events = run_command(backend, CoreCommand::ListHiddenSpaceInsights).await?;
    let hidden_space_insights = insights_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::HiddenSpaceInsightsReady(insights) => Some(insights),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit HiddenSpaceInsightsReady event"))?;

    let volume_breakdown = if args.breakdown {
        let breakdown_events = run_command(
            backend,
            CoreCommand::InspectVolumeSpaceBreakdown {
                root: root.clone(),
                scanned_bytes: disk_tree.size_bytes,
                cloud_apparent_bytes: 0,
            },
        )
        .await?;
        let breakdown = breakdown_events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::VolumeSpaceBreakdownReady(b) => Some(*b),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit VolumeSpaceBreakdownReady event"))?;
        Some(breakdown)
    } else {
        None
    };

    let color_by = args.color_by.map(Into::into);
    let colored_entries = if let Some(mode) = color_by {
        build_colored_entries(&disk_tree, args.top, mode)
    } else {
        Vec::new()
    };

    let output = AnalyzeOutput {
        root,
        disk_tree,
        large_files,
        hidden_space_insights,
        volume_breakdown,
        color_by,
        colored_entries,
    };

    if args.json {
        return write_json(out, &output);
    }

    write_analyze_human(out, &output, args.top, args.large)
}

fn format_visual_category(category: FileVisualCategory) -> &'static str {
    match category {
        FileVisualCategory::Media => "Media",
        FileVisualCategory::Archive => "Archive",
        FileVisualCategory::Code => "Code",
        FileVisualCategory::Document => "Document",
        FileVisualCategory::AppOrBinary => "App/Bin",
        FileVisualCategory::SystemOrCache => "System/Cache",
        FileVisualCategory::Other => "Other",
    }
}

fn format_age_bucket(bucket: FileAgeBucket) -> &'static str {
    match bucket {
        FileAgeBucket::FreshLt30d => "<30d",
        FileAgeBucket::Recent30To180d => "30-180d",
        FileAgeBucket::Aging180To365d => "180-365d",
        FileAgeBucket::StaleGt1y => ">1y",
        FileAgeBucket::Unknown => "Unknown",
    }
}

fn format_size_tier(size_bytes: u64, total_bytes: u64) -> String {
    let pct = if total_bytes > 0 {
        (size_bytes as f64 / total_bytes as f64) * 100.0
    } else {
        0.0
    };
    let tier = if pct >= 25.0 {
        "Heavy"
    } else if pct >= 5.0 {
        "Medium"
    } else {
        "Light"
    };
    format!("{tier} {pct:.1}%")
}

fn build_colored_entries(
    tree: &DiskTreeNode,
    top: usize,
    mode: DiskColorMode,
) -> Vec<ColoredDiskEntry> {
    let now = std::time::SystemTime::now().into();
    tree.children
        .iter()
        .take(top)
        .map(|child| {
            let category = classify_file_visual_category(&child.path);
            let age_bucket = classify_file_age_bucket(child.modified_at, now);
            let tag = match mode {
                DiskColorMode::ByType => {
                    if child.is_dir && category == FileVisualCategory::Other {
                        "Directory".to_string()
                    } else {
                        format_visual_category(category).to_string()
                    }
                }
                DiskColorMode::ByAge => format_age_bucket(age_bucket).to_string(),
                DiskColorMode::BySize => format_size_tier(child.size_bytes, tree.size_bytes),
            };
            ColoredDiskEntry {
                path: child.path.clone(),
                name: child.name.clone(),
                size_bytes: child.size_bytes,
                is_dir: child.is_dir,
                category,
                age_bucket,
                tag,
            }
        })
        .collect()
}

pub async fn run_dupes_detached(
    args: DupesArgs,
    standalone: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if args.clean || args.action.is_some() {
        return Err(miette!(
            "--detach cannot be combined with --clean or --action"
        ));
    }
    let root = resolve_target_path(args.path)?;
    let run_media = args.media;
    let run_broken = args.broken_files || args.bad_extensions;
    let run_exact = (!run_media && !run_broken) || args.empty || args.broken_symlinks;

    let mode_count = usize::from(run_exact) + usize::from(run_media) + usize::from(run_broken);
    if mode_count > 1 {
        return Err(miette!(
            "--detach supports one scan mode per job (use exact/hygiene, --media, or --broken-files/--bad-extensions separately)"
        ));
    }

    let (label, cmd) = if run_media {
        (
            format!("dupes --media {}", root.display()),
            CoreCommand::FindMediaDuplicates {
                root,
                max_hamming_distance: args.max_distance.unwrap_or(6),
                include_video: args.include_video,
            },
        )
    } else if run_broken {
        (
            format!("dupes --broken-files {}", root.display()),
            CoreCommand::ScanBrokenFiles {
                root,
                check_bad_extensions: args.bad_extensions,
            },
        )
    } else {
        (
            format!("dupes {}", root.display()),
            CoreCommand::FindDuplicates {
                root,
                min_size_bytes: args.min_size,
                include_empty_broken: args.empty || args.broken_symlinks,
            },
        )
    };
    submit_detached_job(standalone, label, cmd, args.json, out).await
}

pub async fn run_dupes(
    args: DupesArgs,
    backend: &Arc<dyn CoreBackend>,
    standalone: bool,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if args.detach {
        return run_dupes_detached(args, standalone, out).await;
    }

    let effective_action: Option<DedupeAction> = args
        .action
        .map(Into::into)
        .or_else(|| args.clean.then_some(DedupeAction::Trash));

    let root = resolve_target_path(args.path)?;
    let run_media = args.media;
    let run_broken = args.broken_files || args.bad_extensions;
    let run_exact = (!run_media && !run_broken) || args.empty || args.broken_symlinks;

    if effective_action.is_some() && !run_exact {
        return Err(miette!(
            "--clean/--action only applies to exact duplicate groups (omit --media/--broken-files/--bad-extensions)"
        ));
    }

    let (min_size_bytes, duplicates, hygiene) = if run_exact {
        let include_empty_broken = args.empty || args.broken_symlinks;
        let events = run_command(
            backend,
            CoreCommand::FindDuplicates {
                root: root.clone(),
                min_size_bytes: args.min_size,
                include_empty_broken,
            },
        )
        .await?;

        let (duplicates, mut hygiene) = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::DuplicatesReady {
                    duplicates,
                    hygiene,
                } => Some((duplicates, hygiene)),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit DuplicatesReady event"))?;

        if !args.empty {
            hygiene.empty_dirs.clear();
        }
        if !args.broken_symlinks {
            hygiene.broken_symlinks.clear();
        }

        (Some(args.min_size), Some(duplicates), Some(hygiene))
    } else {
        (None, None, None)
    };

    let media_duplicates = if run_media {
        let events = run_command(
            backend,
            CoreCommand::FindMediaDuplicates {
                root: root.clone(),
                max_hamming_distance: args.max_distance.unwrap_or(6),
                include_video: args.include_video,
            },
        )
        .await?;

        let report = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::MediaDuplicatesReady(report) => Some(report),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit MediaDuplicatesReady event"))?;
        Some(report)
    } else {
        None
    };

    let broken_files = if run_broken {
        let events = run_command(
            backend,
            CoreCommand::ScanBrokenFiles {
                root: root.clone(),
                check_bad_extensions: args.bad_extensions,
            },
        )
        .await?;

        let report = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::BrokenFilesReady(report) => Some(report),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit BrokenFilesReady event"))?;
        Some(report)
    } else {
        None
    };

    let dedupe_execution = if let (Some(action), Some(dup_report)) = (effective_action, &duplicates)
    {
        let eligible_groups: Vec<(&PathBuf, Vec<PathBuf>)> = dup_report
            .groups
            .iter()
            .filter(|g| g.paths.len() >= 2)
            .map(|g| (&g.paths[0], g.paths[1..].to_vec()))
            .collect();

        let total_targets: usize = eligible_groups.iter().map(|(_, t)| t.len()).sum();

        if !args.dry_run && !args.yes && total_targets > 0 {
            let prompt = match action {
                DedupeAction::Hardlink => format!(
                    "WARNING: Hardlinking merges duplicate files onto a single shared inode (editing one path mutates all hardlinked copies). Replace {total_targets} duplicate file(s) ({}) across {} group(s) with hardlinks?",
                    format_bytes(dup_report.total_wasted_bytes),
                    eligible_groups.len()
                ),
                DedupeAction::Reflink => format!(
                    "Replace {total_targets} duplicate file(s) ({}) across {} group(s) with copy-on-write reflinks?",
                    format_bytes(dup_report.total_wasted_bytes),
                    eligible_groups.len()
                ),
                DedupeAction::Trash => format!(
                    "Move {total_targets} duplicate file(s) ({}) across {} group(s) to Trash?",
                    format_bytes(dup_report.total_wasted_bytes),
                    eligible_groups.len()
                ),
            };
            let action_label = match action {
                DedupeAction::Trash => "duplicate trash",
                DedupeAction::Reflink => "zero-loss reflink dedupe",
                DedupeAction::Hardlink => "zero-loss hardlink dedupe",
            };
            if !confirm.confirm_action(&prompt, action_label)? {
                return Err(miette!("duplicate cleanup aborted by user"));
            }
        }

        let mut reports = Vec::with_capacity(eligible_groups.len());
        let mut total_attempted = 0usize;
        let mut succeeded_count = 0usize;
        let mut skipped_unsupported_count = 0usize;
        let mut failed_count = 0usize;
        let mut total_reclaimed_bytes = 0u64;

        for (keep, targets) in eligible_groups {
            let evs = run_command(
                backend,
                CoreCommand::DeduplicateGroupZeroLoss {
                    keep: keep.clone(),
                    targets,
                    action,
                    dry_run: args.dry_run,
                },
            )
            .await?;
            let rep = evs
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::ZeroLossDedupeCompleted(r) => Some(*r),
                    _ => None,
                })
                .ok_or_else(|| miette!("backend did not emit ZeroLossDedupeCompleted event"))?;

            total_attempted += rep.results.len();
            succeeded_count += rep.succeeded_count;
            skipped_unsupported_count += rep.skipped_unsupported_count;
            failed_count += rep.failed_count;
            total_reclaimed_bytes = total_reclaimed_bytes.saturating_add(rep.total_reclaimed_bytes);
            reports.push(rep);
        }

        Some(ZeroLossDedupeBatchOutput {
            action,
            dry_run: args.dry_run,
            groups_processed: reports.len(),
            total_attempted,
            succeeded_count,
            skipped_unsupported_count,
            failed_count,
            total_reclaimed_bytes,
            reports,
        })
    } else {
        None
    };

    let output = DupesOutput {
        root,
        min_size_bytes,
        duplicates,
        hygiene,
        media_duplicates,
        broken_files,
        dedupe_execution,
    };

    if args.json {
        write_json(out, &output)?;
    } else {
        write_dupes_human(
            out,
            &output,
            args.empty,
            args.broken_symlinks,
            args.broken_files,
            args.bad_extensions,
        )?;
    }

    if let Some(ref batch) = output.dedupe_execution
        && !batch.dry_run
        && batch.total_attempted > 0
        && batch.succeeded_count == 0
    {
        return Err(miette!(
            "deduplication ({:?}) failed for all {} attempted target(s) (skipped unsupported: {}, failed: {})",
            batch.action,
            batch.total_attempted,
            batch.skipped_unsupported_count,
            batch.failed_count
        ));
    }

    Ok(())
}

pub(crate) fn write_analyze_human(
    out: &mut dyn Write,
    output: &AnalyzeOutput,
    top: usize,
    large_threshold: u64,
) -> miette::Result<()> {
    let tree = &output.disk_tree;
    writeln!(
        out,
        "Disk Analysis: {} (total: {}, apparent: {}, files: {}, dirs: {})",
        output.root.display(),
        format_bytes(tree.size_bytes),
        format_bytes(tree.apparent_bytes),
        tree.file_count,
        tree.dir_count
    )
    .into_diagnostic()?;

    writeln!(out).into_diagnostic()?;
    let color_suffix = match output.color_by {
        Some(DiskColorMode::ByType) => ", color-by: type",
        Some(DiskColorMode::ByAge) => ", color-by: age",
        Some(DiskColorMode::BySize) => ", color-by: size",
        None => "",
    };
    writeln!(out, "== Top Entries (limit {top}{color_suffix}) ==").into_diagnostic()?;
    if tree.children.is_empty() {
        writeln!(out, "(no child entries)").into_diagnostic()?;
    } else if !output.colored_entries.is_empty() {
        writeln!(
            out,
            "{:>12}  {:<5}  {:>8}  {:<14}  PATH",
            "SIZE", "TYPE", "FILES", "TAG"
        )
        .into_diagnostic()?;
        for (child, colored) in tree.children.iter().take(top).zip(&output.colored_entries) {
            let kind = if child.is_dir { "dir" } else { "file" };
            let tag = format!("[{}]", colored.tag);
            writeln!(
                out,
                "{:>12}  {:<5}  {:>8}  {}  {}",
                format_bytes(child.size_bytes),
                kind,
                child.file_count,
                pad_display(&tag, 14),
                child.path.display()
            )
            .into_diagnostic()?;
        }
    } else {
        writeln!(out, "{:>12}  {:<5}  {:>8}  PATH", "SIZE", "TYPE", "FILES").into_diagnostic()?;
        for child in tree.children.iter().take(top) {
            let kind = if child.is_dir { "dir" } else { "file" };
            writeln!(
                out,
                "{:>12}  {:<5}  {:>8}  {}",
                format_bytes(child.size_bytes),
                kind,
                child.file_count,
                child.path.display()
            )
            .into_diagnostic()?;
        }
    }

    if let Some(vb) = &output.volume_breakdown {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "== Volume Space Breakdown ==").into_diagnostic()?;
        writeln!(
            out,
            "Mount: {} (filesystem: {})",
            vb.mount_point.display(),
            vb.filesystem
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "Capacity: total={} | used={} | available={}",
            format_bytes(vb.total_bytes),
            format_bytes(vb.used_bytes),
            format_bytes(vb.available_bytes)
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "Accounting: scanned={} | purgeable={} | apfs-local-snapshots={} ({} snapshot(s)) | other-container-volumes={} | unreadable-or-hidden={}",
            format_bytes(vb.scanned_bytes),
            format_bytes(vb.purgeable_bytes),
            format_bytes(vb.apfs_local_snapshots_bytes),
            vb.apfs_snapshots.len(),
            format_bytes(vb.container_other_volumes_bytes),
            format_bytes(vb.unreadable_or_hidden_bytes),
        )
        .into_diagnostic()?;
        if vb.cloud_placeholder_apparent_bytes > 0 {
            writeln!(
                out,
                "Cloud Placeholders (apparent): {}",
                format_bytes(vb.cloud_placeholder_apparent_bytes)
            )
            .into_diagnostic()?;
        }
        for snap in &vb.apfs_snapshots {
            let size_note = snap
                .estimated_bytes
                .map(|b| format!(" ({})", format_bytes(b)))
                .unwrap_or_default();
            writeln!(out, "  Snapshot: {}{}", snap.name, size_note).into_diagnostic()?;
        }
        if let Some(ref btrfs) = vb.btrfs_audit {
            writeln!(out, "  Btrfs & Snapper Audit:").into_diagnostic()?;
            if let Some(ref meta) = btrfs.metadata {
                writeln!(
                    out,
                    "    Metadata ({}): {} used / {} allocated ({:.1}%, {} sparse)",
                    meta.profile_label,
                    format_btrfs_binary_bytes(meta.bytes_used),
                    format_btrfs_binary_bytes(meta.total_bytes),
                    meta.usage_percent(),
                    format_btrfs_binary_bytes(meta.sparse_bytes),
                )
                .into_diagnostic()?;
                if meta.is_dup {
                    writeln!(
                        out,
                        "    Physical Impact ({} {}x): {} used / {} allocated ({} sparse physical)",
                        meta.profile_label,
                        meta.dup_multiplier,
                        format_btrfs_binary_bytes(meta.disk_used),
                        format_btrfs_binary_bytes(meta.disk_total),
                        format_btrfs_binary_bytes(meta.physical_sparse_bytes),
                    )
                    .into_diagnostic()?;
                }
                if let Some(ref ex) = meta.exclusive_operation {
                    writeln!(out, "    Exclusive Operation / Balance: {ex}").into_diagnostic()?;
                }
            }
            if !btrfs.snapper_configs.is_empty() {
                let cfgs: Vec<String> = btrfs
                    .snapper_configs
                    .iter()
                    .map(|c| format!("{} ({})", c.name, c.subvolume.display()))
                    .collect();
                writeln!(out, "    Snapper Configs: {}", cfgs.join(", ")).into_diagnostic()?;
            }
            if let Some(cnt) = btrfs.accessible_snapshot_count {
                writeln!(
                    out,
                    "    Snapshots Visible: {cnt} (subvolumes: {})",
                    btrfs.btrfs_subvolumes.len()
                )
                .into_diagnostic()?;
            } else if btrfs.root_required_for_snapshots {
                writeln!(
                    out,
                    "    Snapshots: Root privileges required to enumerate subvolumes/snapshots"
                )
                .into_diagnostic()?;
            }
            for hint in &btrfs.cli_hints {
                writeln!(out, "    Hint: {hint}").into_diagnostic()?;
            }
        }
        for note in &vb.notes {
            writeln!(out, "  Note: {note}").into_diagnostic()?;
        }
    }

    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "== Large Files (>= {}) ==",
        format_bytes(large_threshold)
    )
    .into_diagnostic()?;
    if output.large_files.is_empty() {
        writeln!(out, "(no matching large files found)").into_diagnostic()?;
    } else {
        writeln!(out, "{:>12}  {:>8}  PATH", "SIZE", "AGE").into_diagnostic()?;
        for entry in &output.large_files {
            writeln!(
                out,
                "{:>12}  {:>7}d  {}",
                format_bytes(entry.size_bytes),
                entry.age_days,
                entry.path.display()
            )
            .into_diagnostic()?;
        }
    }

    if !output.hidden_space_insights.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "== Hidden Space Insights ==").into_diagnostic()?;
        writeln!(out, "{:>12}  {:<24}  PATH", "SIZE", "INSIGHT").into_diagnostic()?;
        for insight in &output.hidden_space_insights {
            writeln!(
                out,
                "{:>12}  {}  {}",
                format_bytes(insight.size_bytes),
                pad_display(&insight.label, 24),
                insight.path.display()
            )
            .into_diagnostic()?;
            writeln!(out, "              Hint: {}", insight.hint).into_diagnostic()?;
        }
    }

    Ok(())
}

pub(crate) fn write_package_ownership_human(
    out: &mut dyn Write,
    report: &PackageOwnershipReport,
) -> miette::Result<()> {
    let manager = report.package_manager.as_deref().unwrap_or("unavailable");
    writeln!(
        out,
        "Package Disk Ownership Lens: {} (manager: {}, files: {})",
        report.root.display(),
        manager,
        report.total_files
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Packaged:   {} file(s) ({})",
        report.pkg_owned_files,
        format_bytes(report.pkg_owned_bytes)
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Unpackaged: {} file(s) ({})",
        report.unpackaged_files,
        format_bytes(report.unpackaged_bytes)
    )
    .into_diagnostic()?;

    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "== Top Package-Owned Buckets ({}) ==",
        report.top_packages.len()
    )
    .into_diagnostic()?;
    if report.top_packages.is_empty() {
        writeln!(out, "(no package-owned buckets)").into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{:<28} {:<10} {:>8} {:>12}",
            "PACKAGE", "MANAGER", "FILES", "SIZE"
        )
        .into_diagnostic()?;
        for pkg in &report.top_packages {
            writeln!(
                out,
                "{} {} {:>8} {:>12}",
                pad_display(&pkg.package_name, 28),
                pad_display(&pkg.manager, 10),
                pkg.file_count,
                format_bytes(pkg.total_bytes)
            )
            .into_diagnostic()?;
        }
    }

    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "== Top Unpackaged Files ({}) ==",
        report.top_unpackaged.len()
    )
    .into_diagnostic()?;
    if report.top_unpackaged.is_empty() {
        writeln!(out, "(no unpackaged files)").into_diagnostic()?;
    } else {
        writeln!(out, "{:>12}  PATH", "SIZE").into_diagnostic()?;
        for entry in &report.top_unpackaged {
            writeln!(
                out,
                "{:>12}  {}",
                format_bytes(entry.size_bytes),
                entry.path.display()
            )
            .into_diagnostic()?;
        }
    }

    for note in &report.notes {
        writeln!(out, "Note: {note}").into_diagnostic()?;
    }

    Ok(())
}

fn write_dupes_human(
    out: &mut dyn Write,
    output: &DupesOutput,
    show_empty: bool,
    show_broken_symlinks: bool,
    show_broken_files: bool,
    show_bad_extensions: bool,
) -> miette::Result<()> {
    let mut wrote_section = false;

    if let (Some(dup), Some(hygiene), Some(min_size_bytes)) =
        (&output.duplicates, &output.hygiene, output.min_size_bytes)
    {
        wrote_section = true;
        writeln!(
            out,
            "Duplicate Scan: {} (min-size: {}, scanned: {} files, groups: {}, wasted: {})",
            output.root.display(),
            format_bytes(min_size_bytes),
            dup.scanned_files,
            dup.groups.len(),
            format_bytes(dup.total_wasted_bytes)
        )
        .into_diagnostic()?;

        if dup.groups.is_empty() {
            writeln!(out, "(no duplicate files found)").into_diagnostic()?;
        } else {
            for (idx, group) in dup.groups.iter().enumerate() {
                let short_hash: String = group.hash_hex.chars().take(12).collect();
                writeln!(
                    out,
                    "\nGroup #{idx} [blake3:{short_hash}] size={} wasted={} ({} files):",
                    format_bytes(group.file_size),
                    format_bytes(group.wasted_bytes),
                    group.paths.len()
                )
                .into_diagnostic()?;
                for p in &group.paths {
                    writeln!(out, "  - {}", p.display()).into_diagnostic()?;
                }
            }
        }

        if show_empty {
            writeln!(
                out,
                "\n== Empty Directories ({}) ==",
                hygiene.empty_dirs.len()
            )
            .into_diagnostic()?;
            if hygiene.empty_dirs.is_empty() {
                writeln!(out, "(none)").into_diagnostic()?;
            } else {
                for dir in &hygiene.empty_dirs {
                    writeln!(out, "  - {}", dir.display()).into_diagnostic()?;
                }
            }
        }

        if show_broken_symlinks {
            writeln!(
                out,
                "\n== Broken Symlinks ({}) ==",
                hygiene.broken_symlinks.len()
            )
            .into_diagnostic()?;
            if hygiene.broken_symlinks.is_empty() {
                writeln!(out, "(none)").into_diagnostic()?;
            } else {
                for link in &hygiene.broken_symlinks {
                    writeln!(out, "  - {}", link.display()).into_diagnostic()?;
                }
            }
        }
    }

    if let Some(media) = &output.media_duplicates {
        if wrote_section {
            writeln!(out).into_diagnostic()?;
        }
        wrote_section = true;
        write_media_dupes_human(out, &output.root, media)?;
    }

    if let Some(broken) = &output.broken_files {
        if wrote_section {
            writeln!(out).into_diagnostic()?;
        }
        wrote_section = true;
        write_broken_files_human(
            out,
            &output.root,
            broken,
            show_broken_files,
            show_bad_extensions,
        )?;
    }

    if let Some(batch) = &output.dedupe_execution {
        if wrote_section {
            writeln!(out).into_diagnostic()?;
        }
        write_dedupe_batch_human(out, batch)?;
    }

    Ok(())
}

fn write_dedupe_batch_human(
    out: &mut dyn Write,
    batch: &ZeroLossDedupeBatchOutput,
) -> miette::Result<()> {
    writeln!(
        out,
        "== Deduplication Summary (action: {:?}, dry_run: {}, groups: {}, attempted: {}, succeeded: {}, skipped_unsupported: {}, failed: {}, reclaimed: {}) ==",
        batch.action,
        batch.dry_run,
        batch.groups_processed,
        batch.total_attempted,
        batch.succeeded_count,
        batch.skipped_unsupported_count,
        batch.failed_count,
        format_bytes(batch.total_reclaimed_bytes)
    )
    .into_diagnostic()?;

    if batch.reports.is_empty() {
        writeln!(out, "(no duplicate groups to process)").into_diagnostic()?;
        return Ok(());
    }

    for rep in &batch.reports {
        writeln!(out, "  Keep: {}", rep.keep.display()).into_diagnostic()?;
        for res in &rep.results {
            let status = if res.dry_run && res.succeeded {
                "DryRun"
            } else if res.succeeded {
                "OK"
            } else if res.skipped_unsupported {
                "Skipped"
            } else {
                "Failed"
            };
            let err_note = res
                .error
                .as_deref()
                .map(|e| format!(" ({e})"))
                .unwrap_or_default();
            writeln!(
                out,
                "    [{:<7}] {:>10}  {}{}",
                status,
                format_bytes(res.reclaimed_bytes),
                res.target.display(),
                err_note
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}

fn write_snapshot_saved_human(
    out: &mut dyn Write,
    summary: &DiskSnapshotSummary,
) -> miette::Result<()> {
    writeln!(
        out,
        "Saved Disk Snapshot: {} (root: {}, label: {}, size: {}, files: {}, dirs: {})",
        summary.id,
        summary.root_path,
        summary.label.as_deref().unwrap_or("-"),
        format_bytes(summary.total_bytes),
        summary.file_count,
        summary.dir_count
    )
    .into_diagnostic()?;
    Ok(())
}

fn write_snapshots_list_human(
    out: &mut dyn Write,
    snapshots: &[DiskSnapshotSummary],
) -> miette::Result<()> {
    writeln!(out, "Saved Disk Snapshots ({})", snapshots.len()).into_diagnostic()?;
    if snapshots.is_empty() {
        writeln!(out, "(no saved disk snapshots)").into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<24} {:>10} {:>8} {:>8} {:<16} ROOT",
        "SNAPSHOT ID", "SIZE", "FILES", "DIRS", "LABEL"
    )
    .into_diagnostic()?;
    for s in snapshots {
        writeln!(
            out,
            "{} {:>10} {:>8} {:>8} {} {}",
            pad_display(&s.id, 24),
            format_bytes(s.total_bytes),
            s.file_count,
            s.dir_count,
            pad_display(s.label.as_deref().unwrap_or("-"), 16),
            s.root_path
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn format_signed_bytes(delta: i128) -> String {
    if delta >= 0 {
        format!("+{}", format_bytes(delta.min(u64::MAX as i128) as u64))
    } else {
        format!(
            "-{}",
            format_bytes(delta.unsigned_abs().min(u64::MAX as u128) as u64)
        )
    }
}

fn write_diff_section_human(
    out: &mut dyn Write,
    title: &str,
    entries: &[DiskPathDelta],
) -> miette::Result<()> {
    writeln!(out, "\n== {title} ({}) ==", entries.len()).into_diagnostic()?;
    if entries.is_empty() {
        writeln!(out, "(none)").into_diagnostic()?;
        return Ok(());
    }
    writeln!(
        out,
        "{:>12} {:>12} {:>12} {:<4} PATH",
        "DELTA", "BEFORE", "AFTER", "TYPE"
    )
    .into_diagnostic()?;
    for e in entries {
        writeln!(
            out,
            "{:>12} {:>12} {:>12} {:<4} {}",
            format_signed_bytes(e.delta_bytes),
            format_bytes(e.before_bytes),
            format_bytes(e.after_bytes),
            if e.is_dir { "dir" } else { "file" },
            e.relative_path
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn write_snapshot_diff_human(out: &mut dyn Write, diff: &DiskSnapshotDiff) -> miette::Result<()> {
    writeln!(
        out,
        "Disk Snapshot Diff (before: {}, after: {}, net delta: {})",
        format_bytes(diff.before_total_bytes),
        format_bytes(diff.after_total_bytes),
        format_signed_bytes(diff.net_delta_bytes)
    )
    .into_diagnostic()?;

    write_diff_section_human(out, "Top Growing Paths", &diff.top_grew)?;
    write_diff_section_human(out, "Top Shrinking Paths", &diff.top_shrunk)?;
    write_diff_section_human(out, "Added Paths", &diff.added_paths)?;
    write_diff_section_human(out, "Removed Paths", &diff.removed_paths)?;
    Ok(())
}

fn media_kind_label(kind: MediaKind) -> &'static str {
    match kind {
        MediaKind::Image => "image",
        MediaKind::Audio => "audio",
        MediaKind::Video => "video",
    }
}

fn format_media_item_meta(item: &MediaItem) -> String {
    let mut parts = vec![format_bytes(item.size_bytes)];
    if let (Some(w), Some(h)) = (item.width, item.height) {
        parts.push(format!("{w}x{h}"));
    }
    if item.is_lossless {
        parts.push("lossless".to_string());
    }
    if let Some(kbps) = item.bitrate {
        parts.push(format!("{kbps} kbps"));
    }
    if let Some(ms) = item.duration_ms {
        parts.push(format!("{:.1}s", ms as f64 / 1000.0));
    }
    parts.join(", ")
}

pub(crate) fn write_media_dupes_human(
    out: &mut dyn Write,
    root: &std::path::Path,
    report: &MediaDuplicateReport,
) -> miette::Result<()> {
    writeln!(
        out,
        "Media Duplicate Scan: {} (images: {}, audio: {}, video: {}, cache_hits: {}, groups: {}, wasted: {})",
        root.display(),
        report.scanned_images,
        report.scanned_audio,
        report.scanned_video,
        report.cache_hits,
        report.groups.len(),
        format_bytes(report.total_wasted_bytes)
    )
    .into_diagnostic()?;

    if report.video_skipped_no_ffmpeg {
        writeln!(
            out,
            "  Hint: video scanning was skipped because `ffmpeg` was not found in PATH."
        )
        .into_diagnostic()?;
    }

    if report.groups.is_empty() {
        writeln!(out, "(no media duplicate groups found)").into_diagnostic()?;
        return Ok(());
    }

    for (idx, group) in report.groups.iter().enumerate() {
        writeln!(
            out,
            "\nGroup #{idx} [{}] key={} distance={} wasted={} ({} items):",
            media_kind_label(group.kind),
            group.group_key,
            group.max_hamming_distance,
            format_bytes(group.wasted_bytes),
            group.items.len()
        )
        .into_diagnostic()?;
        for item in &group.items {
            let badge = if item.is_recommended_keep {
                "[Keep] "
            } else {
                ""
            };
            let meta = format_media_item_meta(item);
            writeln!(out, "  - {badge}{} ({meta})", item.path.display()).into_diagnostic()?;
        }
    }

    Ok(())
}

pub(crate) fn write_broken_files_human(
    out: &mut dyn Write,
    root: &std::path::Path,
    report: &BrokenFilesReport,
    show_broken_files: bool,
    show_bad_extensions: bool,
) -> miette::Result<()> {
    writeln!(
        out,
        "Broken & Mismatched Files Scan: {} (scanned: {} files, broken: {}, mismatched: {})",
        root.display(),
        report.scanned_files,
        report.broken_files.len(),
        report.bad_extensions.len()
    )
    .into_diagnostic()?;

    if show_broken_files || !report.broken_files.is_empty() {
        writeln!(out, "\n== Broken Files ({}) ==", report.broken_files.len()).into_diagnostic()?;
        if report.broken_files.is_empty() {
            writeln!(out, "(none)").into_diagnostic()?;
        } else {
            for entry in &report.broken_files {
                writeln!(
                    out,
                    "  - [{}] {:>10}  {} ({})",
                    entry.format,
                    format_bytes(entry.size_bytes),
                    entry.path.display(),
                    entry.reason
                )
                .into_diagnostic()?;
            }
        }
    }

    if show_bad_extensions || !report.bad_extensions.is_empty() {
        writeln!(
            out,
            "\n== Mismatched Extensions ({}) ==",
            report.bad_extensions.len()
        )
        .into_diagnostic()?;
        if report.bad_extensions.is_empty() {
            writeln!(out, "(none)").into_diagnostic()?;
        } else {
            for entry in &report.bad_extensions {
                writeln!(
                    out,
                    "  - {} -> {} ({})  {:>10}  {}",
                    entry.current_extension,
                    entry.detected_extension,
                    entry.detected_mime,
                    format_bytes(entry.size_bytes),
                    entry.path.display()
                )
                .into_diagnostic()?;
            }
        }
    }

    Ok(())
}
