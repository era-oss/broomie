use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use broomie_core::analyzer::{
    AgeMatrixCell, BrokenFilesReport, BtrfsCompsizeReport, BtrfsQgroupEntry, DedupeAction,
    DiskColorMode, DiskPathDelta, DiskSizeBasis, DiskSnapshotDiff, DiskTreeNode,
    DiskTreeScanExtras, DuplicateReport, ExtensionBreakdownEntry, FileAgeBucket,
    FileVisualCategory, FlatFileEntry, HiddenSpaceInsight, HygieneScanReport, LargeFileEntry,
    LargeOldFilter, MediaDuplicateReport, MediaItem, MediaKind, MimeHistogramEntry,
    PackageOwnershipReport, RemoteSshScanReport, RemoteSshTarget, SmartSelectStrategy,
    VolumeSpaceBreakdown, ZeroLossDedupeReport, build_age_matrix_and_mime_histogram,
    build_flat_file_index, classify_file_age_bucket, classify_file_visual_category,
    compute_group_media_diff_badges, format_btrfs_binary_bytes, import_ncdu_binary,
    probe_btrfs_qgroups, select_media_similars,
};
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::storage::DiskSnapshotSummary;
use broomie_core::{
    CleanSummary, CoreBackend, CoreCommand, CoreEvent, DeletionMode, SafetyError, SafetyGuard,
    ScriptAction, ScriptFormat, emit_script, escape_posix_arg, escape_powershell_arg,
};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::{AnalyzeArgs, DedupeActionArg, DupesArgs};
use crate::commands::daemon::submit_detached_job;
use crate::commands::scan_clean::{
    ensure_clean_did_not_fail_all, evaluate_dry_run_with_safety, extract_clean_summary,
    script_format_for_path, write_clean_human, write_file_atomic,
};
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command};
use crate::output::{CliExitError, format_bytes, pad_display, write_json};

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
    #[serde(default)]
    pub basis: DiskSizeBasis,
    pub disk_tree: DiskTreeNode,
    pub large_files: Vec<LargeFileEntry>,
    pub hidden_space_insights: Vec<HiddenSpaceInsight>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_breakdown: Option<VolumeSpaceBreakdown>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color_by: Option<DiskColorMode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub colored_entries: Vec<ColoredDiskEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flat_files: Vec<FlatFileEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<ExtensionBreakdownEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub age_matrix: Vec<AgeMatrixCell>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mime_histogram: Vec<MimeHistogramEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub btrfs_compsize: Option<BtrfsCompsizeReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub btrfs_qgroups: Vec<BtrfsQgroupEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteSshAnalyzeOutput {
    #[serde(flatten)]
    pub report: RemoteSshScanReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color_by: Option<DiskColorMode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub colored_entries: Vec<ColoredDiskEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flat_files: Vec<FlatFileEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<ExtensionBreakdownEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub age_matrix: Vec<AgeMatrixCell>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mime_histogram: Vec<MimeHistogramEntry>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_clean: Option<CleanSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emitted_script: Option<PathBuf>,
}

fn resolve_analyze_depth(depth: Option<usize>) -> Option<usize> {
    match depth {
        None => Some(3),
        Some(0) => None,
        Some(n) => Some(n),
    }
}

fn parse_media_strategy_name(raw: Option<&str>) -> SmartSelectStrategy {
    match raw.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        Some("lowest_resolution" | "lowest-resolution" | "lowestresolution") => {
            SmartSelectStrategy::LowestResolution
        }
        Some("smallest_size" | "smallest-size" | "smallestsize") => {
            SmartSelectStrategy::SmallestSize
        }
        Some("oldest_modified" | "oldest-modified" | "oldestmodified") => {
            SmartSelectStrategy::OldestModified
        }
        Some("newest_modified" | "newest-modified" | "newestmodified") => {
            SmartSelectStrategy::NewestModified
        }
        Some("path_priority" | "path-priority" | "pathpriority") => {
            SmartSelectStrategy::PathPriority
        }
        _ => SmartSelectStrategy::LowestResolution,
    }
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

fn extract_ssh_target_uri(path: &Option<PathBuf>) -> Option<&str> {
    path.as_ref()
        .and_then(|p| p.to_str())
        .filter(|s| s.starts_with("ssh://"))
}

pub async fn run_analyze_detached(
    args: AnalyzeArgs,
    json: bool,
    standalone: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if args.save_snapshot.is_some()
        || args.list_snapshots
        || args.diff.is_some()
        || args.delete_snapshot.is_some()
        || args.export_ncdu.is_some()
        || args.export_ncdu2.is_some()
        || args.import_ncdu2.is_some()
        || args.packages
        || args.btrfs_compsize
        || args.btrfs_qgroups
        || args.age_days.is_some()
        || args.flat
        || args.extensions
        || args.age_matrix
        || args.breakdown
        || args.color_by.is_some()
    {
        return Err(miette!(
            "--detach cannot be combined with snapshot, --export-ncdu, --export-ncdu2, --import-ncdu2, --packages, --btrfs-*, or view/filter flags (--top, --large, --age-days, --basis, --flat, --extensions, --age-matrix, --breakdown, --color-by)"
        ));
    }
    if let Some(target_uri) = extract_ssh_target_uri(&args.path) {
        let target = RemoteSshTarget::parse(target_uri).into_diagnostic()?;
        let label = format!("analyze ssh://{}", target.ssh_destination());
        let cmd = CoreCommand::ScanRemoteDiskSsh {
            target_uri: target_uri.to_string(),
        };
        return submit_detached_job(standalone, label, cmd, json, out).await;
    }
    let root = resolve_target_path(args.path)?;
    let label = format!("analyze {}", root.display());
    let cmd = CoreCommand::ScanDisk {
        root,
        max_depth: resolve_analyze_depth(args.depth),
    };
    submit_detached_job(standalone, label, cmd, json, out).await
}

pub async fn run_analyze(
    args: AnalyzeArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    standalone: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let snapshot_mode_count = usize::from(args.save_snapshot.is_some())
        + usize::from(args.list_snapshots)
        + usize::from(args.diff.is_some())
        + usize::from(args.delete_snapshot.is_some())
        + usize::from(args.export_ncdu.is_some())
        + usize::from(args.export_ncdu2.is_some())
        + usize::from(args.import_ncdu2.is_some())
        + usize::from(args.packages);

    if snapshot_mode_count > 1 {
        return Err(miette!(
            "use only one mode at a time (--save-snapshot, --list-snapshots, --diff, --delete-snapshot, --export-ncdu, --export-ncdu2, --import-ncdu2, or --packages)"
        ));
    }

    if args.detach {
        return run_analyze_detached(args, json, standalone, out).await;
    }

    if let Some(target_uri) = extract_ssh_target_uri(&args.path).map(ToString::to_string) {
        if snapshot_mode_count > 0 || args.breakdown || args.btrfs_compsize || args.btrfs_qgroups {
            return Err(miette!(
                "remote ssh:// analysis cannot be combined with local snapshot, --packages, --breakdown, or --btrfs-* flags"
            ));
        }
        let _validated = RemoteSshTarget::parse(&target_uri).into_diagnostic()?;
        let events = run_command(backend, CoreCommand::ScanRemoteDiskSsh { target_uri }).await?;
        let report = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::RemoteDiskSshReady(r) => Some(*r),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit RemoteDiskSshReady event"))?;
        let basis: DiskSizeBasis = args.basis.into();
        let view_flags = TreeViewFlags::from(&args);
        let views =
            compute_tree_analysis_views(&report.tree, Some(&report.extras), view_flags, basis);
        let ssh_output = RemoteSshAnalyzeOutput {
            report,
            color_by: views.color_by,
            colored_entries: views.colored_entries,
            flat_files: views.flat_files,
            extensions: views.extensions,
            age_matrix: views.age_matrix,
            mime_histogram: views.mime_histogram,
        };
        if json {
            return write_json(out, &ssh_output);
        }
        return write_remote_ssh_human(out, &ssh_output, args.top, basis);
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
        if json {
            return write_json(out, &report);
        }
        return write_package_ownership_human(out, &report);
    }

    if let Some(label_opt) = args.save_snapshot {
        let root = resolve_target_path(args.path)?;
        let label = label_opt.and_then(|s| (!s.trim().is_empty()).then_some(s));
        let snapshot_depth = args.depth.and_then(|d| (d > 0).then_some(d));
        let events = run_command(
            backend,
            CoreCommand::SaveDiskSnapshot {
                root,
                label,
                max_depth: snapshot_depth,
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
        if json {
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
        if json {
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
        if json {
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
        if !payload.deleted {
            if !json {
                writeln!(out, "Disk snapshot '{}' was not found.", payload.id).into_diagnostic()?;
            }
            return Err(CliExitError::not_found(
                "snapshot_not_found",
                format!("disk snapshot '{}' was not found", payload.id),
            )
            .into());
        }
        if json {
            return write_json(out, &payload);
        }
        writeln!(out, "Deleted disk snapshot '{}'.", payload.id).into_diagnostic()?;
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
        if json {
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

    if let Some(raw_out_path) = args.export_ncdu2 {
        let out_path = resolve_cwd_path(raw_out_path)?;
        let root = resolve_target_path(args.path)?;
        let events = run_command(
            backend,
            CoreCommand::ExportDiskSnapshotNcdu2 { root, out_path },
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
        if json {
            return write_json(out, &payload);
        }
        writeln!(
            out,
            "Exported ncdu 2.6+ Zstd snapshot to {} ({})",
            payload.out_path.display(),
            format_bytes(payload.bytes_written)
        )
        .into_diagnostic()?;
        return Ok(());
    }

    let basis: DiskSizeBasis = args.basis.into();
    let view_flags = TreeViewFlags::from(&args);
    let (root, disk_tree, disk_extras, large_files, hidden_space_insights) =
        if let Some(raw_import_path) = args.import_ncdu2 {
            let import_path = resolve_cwd_path(raw_import_path)?;
            let mut file = std::fs::File::open(&import_path).into_diagnostic()?;
            let tree = import_ncdu_binary(&mut file).map_err(|e| {
                miette!(
                    "failed to import ncdu2 snapshot {}: {e}",
                    import_path.display()
                )
            })?;
            let root = tree.path.clone();
            (root, tree, None, Vec::new(), Vec::new())
        } else {
            let root = resolve_target_path(args.path)?;

            let disk_events = run_command(
                backend,
                CoreCommand::ScanDisk {
                    root: root.clone(),
                    max_depth: resolve_analyze_depth(args.depth),
                },
            )
            .await?;
            let mut disk_tree: Option<DiskTreeNode> = None;
            let mut disk_extras: Option<DiskTreeScanExtras> = None;
            for ev in disk_events {
                match ev {
                    CoreEvent::DiskTreeReady(tree) => disk_tree = Some(tree),
                    CoreEvent::DiskTreeExtrasReady(extras) => disk_extras = Some(extras),
                    _ => {}
                }
            }
            let disk_tree =
                disk_tree.ok_or_else(|| miette!("backend did not emit DiskTreeReady event"))?;

            let large_events = run_command(
                backend,
                CoreCommand::FindLargeOld {
                    root: root.clone(),
                    filter: LargeOldFilter {
                        min_size_bytes: args.large,
                        min_age_days: args.age_days,
                        top: args.top,
                        include_cloud_placeholders: false,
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

            let insights_events =
                run_command(backend, CoreCommand::ListHiddenSpaceInsights).await?;
            let hidden_space_insights = insights_events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::HiddenSpaceInsightsReady(insights) => Some(insights),
                    _ => None,
                })
                .ok_or_else(|| miette!("backend did not emit HiddenSpaceInsightsReady event"))?;

            (
                root,
                disk_tree,
                disk_extras,
                large_files,
                hidden_space_insights,
            )
        };

    let volume_breakdown = if args.breakdown || args.btrfs_qgroups {
        let breakdown_events = run_command(
            backend,
            CoreCommand::InspectVolumeSpaceBreakdown {
                root: root.clone(),
                scanned_bytes: basis.node_bytes(&disk_tree),
                cloud_apparent_bytes: disk_extras
                    .as_ref()
                    .map_or(0, |e| e.cloud_stats.placeholder_apparent_bytes),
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

    let btrfs_compsize = if args.btrfs_compsize {
        let compsize_events = run_command(
            backend,
            CoreCommand::InspectBtrfsCompsize { path: root.clone() },
        )
        .await?;
        compsize_events.into_iter().find_map(|ev| match ev {
            CoreEvent::BtrfsCompsizeReady(rep) => Some(rep),
            _ => None,
        })
    } else {
        None
    };

    let btrfs_qgroups = if args.btrfs_qgroups {
        let from_audit = volume_breakdown
            .as_ref()
            .and_then(|vb| vb.btrfs_audit.as_ref())
            .map(|a| a.qgroups.clone())
            .unwrap_or_default();
        if from_audit.is_empty() {
            probe_btrfs_qgroups(&root)
        } else {
            from_audit
        }
    } else {
        Vec::new()
    };

    let views = compute_tree_analysis_views(&disk_tree, disk_extras.as_ref(), view_flags, basis);

    let output = AnalyzeOutput {
        root,
        basis,
        disk_tree,
        large_files,
        hidden_space_insights,
        volume_breakdown,
        color_by: views.color_by,
        colored_entries: views.colored_entries,
        flat_files: views.flat_files,
        extensions: views.extensions,
        age_matrix: views.age_matrix,
        mime_histogram: views.mime_histogram,
        btrfs_compsize,
        btrfs_qgroups,
    };

    if json {
        return write_json(out, &output);
    }

    write_analyze_human(out, &output, args.top, args.large)
}

#[derive(Clone, Copy)]
struct TreeViewFlags {
    top: usize,
    color_by: Option<DiskColorMode>,
    flat: bool,
    extensions: bool,
    age_matrix: bool,
}

impl From<&AnalyzeArgs> for TreeViewFlags {
    fn from(args: &AnalyzeArgs) -> Self {
        Self {
            top: args.top,
            color_by: args.color_by.map(Into::into),
            flat: args.flat,
            extensions: args.extensions,
            age_matrix: args.age_matrix,
        }
    }
}

struct ComputedTreeViews {
    color_by: Option<DiskColorMode>,
    colored_entries: Vec<ColoredDiskEntry>,
    flat_files: Vec<FlatFileEntry>,
    extensions: Vec<ExtensionBreakdownEntry>,
    age_matrix: Vec<AgeMatrixCell>,
    mime_histogram: Vec<MimeHistogramEntry>,
}

fn compute_tree_analysis_views(
    disk_tree: &DiskTreeNode,
    disk_extras: Option<&DiskTreeScanExtras>,
    args: TreeViewFlags,
    basis: DiskSizeBasis,
) -> ComputedTreeViews {
    let color_by = args.color_by;
    let colored_entries = if let Some(mode) = color_by {
        build_colored_entries(disk_tree, args.top, mode, basis)
    } else {
        Vec::new()
    };

    let (flat_files, extensions) = if args.flat || args.extensions {
        let mut computed_flat = None;
        let mut computed_ext = None;
        if let Some(extras) = disk_extras {
            let pre_flat = match basis {
                DiskSizeBasis::Allocated => &extras.precompacted_allocated_flat,
                DiskSizeBasis::Apparent => &extras.precompacted_apparent_flat,
            };
            if !pre_flat.is_empty() {
                computed_flat = Some(pre_flat.iter().take(args.top).cloned().collect::<Vec<_>>());
            }
            if basis == DiskSizeBasis::Allocated && !extras.precompacted_extensions.is_empty() {
                computed_ext = Some(
                    extras
                        .precompacted_extensions
                        .iter()
                        .take(args.top)
                        .cloned()
                        .collect::<Vec<_>>(),
                );
            }
        }
        let (fallback_flat, fallback_ext) = if computed_flat.is_none() || computed_ext.is_none() {
            build_flat_file_index(disk_tree, basis, args.top)
        } else {
            (Vec::new(), Vec::new())
        };
        (
            if args.flat {
                computed_flat.unwrap_or(fallback_flat)
            } else {
                Vec::new()
            },
            if args.extensions {
                computed_ext.unwrap_or(fallback_ext)
            } else {
                Vec::new()
            },
        )
    } else {
        (Vec::new(), Vec::new())
    };

    let (age_matrix, mime_histogram) = if args.age_matrix {
        if let Some(extras) = disk_extras
            && basis == DiskSizeBasis::Allocated
            && (!extras.precompacted_age_matrix.is_empty()
                || !extras.precompacted_mime_histogram.is_empty())
        {
            (
                extras.precompacted_age_matrix.clone(),
                extras.precompacted_mime_histogram.clone(),
            )
        } else {
            build_age_matrix_and_mime_histogram(disk_tree, basis)
        }
    } else {
        (Vec::new(), Vec::new())
    };

    ComputedTreeViews {
        color_by,
        colored_entries,
        flat_files,
        extensions,
        age_matrix,
        mime_histogram,
    }
}

fn write_remote_ssh_human(
    out: &mut dyn Write,
    output: &RemoteSshAnalyzeOutput,
    top: usize,
    basis: DiskSizeBasis,
) -> miette::Result<()> {
    let report = &output.report;
    let basis_label = match basis {
        DiskSizeBasis::Allocated => "allocated",
        DiskSizeBasis::Apparent => "apparent",
    };
    let port_suffix = report
        .target
        .port
        .map(|p| format!(":{p}"))
        .unwrap_or_default();
    let host_disp = if report.target.is_ipv6 {
        format!("[{}]", report.target.host)
    } else {
        report.target.host.clone()
    };
    let user_prefix = report
        .target
        .user
        .as_deref()
        .map(|u| format!("{u}@"))
        .unwrap_or_default();
    writeln!(
        out,
        "Remote SSH Analysis: ssh://{user_prefix}{host_disp}{port_suffix}{} (entries: {}, total: {}, apparent: {}, basis: {}, files: {}, dirs: {})",
        report.target.remote_path,
        report.entry_count,
        format_bytes(report.tree.size_bytes),
        format_bytes(report.tree.apparent_bytes),
        basis_label,
        report.tree.file_count,
        report.tree.dir_count,
    )
    .into_diagnostic()?;

    write_top_entries_section(
        out,
        &report.tree,
        top,
        basis,
        output.color_by,
        &output.colored_entries,
    )?;
    write_tree_views_sections(
        out,
        basis_label,
        &output.flat_files,
        &output.extensions,
        &output.age_matrix,
        &output.mime_histogram,
    )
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
    basis: DiskSizeBasis,
) -> Vec<ColoredDiskEntry> {
    let now = std::time::SystemTime::now().into();
    let total_bytes = basis.node_bytes(tree);
    tree.children
        .iter()
        .take(top)
        .map(|child| {
            let child_bytes = basis.node_bytes(child);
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
                DiskColorMode::BySize => format_size_tier(child_bytes, total_bytes),
            };
            ColoredDiskEntry {
                path: child.path.clone(),
                name: child.name.clone(),
                size_bytes: child_bytes,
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
    json: bool,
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
    submit_detached_job(standalone, label, cmd, json, out).await
}

pub async fn run_dupes(
    args: DupesArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    standalone: bool,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if args.detach {
        return run_dupes_detached(args, json, standalone, out).await;
    }

    let effective_action: Option<DedupeAction> = args
        .action
        .map(Into::into)
        .or_else(|| args.clean.then_some(DedupeAction::Trash));

    let root = resolve_target_path(args.path)?;
    let run_media = args.media;
    let run_broken = args.broken_files || args.bad_extensions;
    let run_exact = (!run_media && !run_broken) || args.empty || args.broken_symlinks;
    let media_clean_requested =
        run_media && (args.clean || matches!(args.action, Some(DedupeActionArg::Trash)));

    if args.emit_script.is_some() && !run_exact {
        return Err(CliExitError::usage(
            "invalid_dupes_flags",
            "--emit-script only applies to exact duplicate groups (omit --media/--broken-files/--bad-extensions)",
        )
        .into());
    }

    if let Some(action) = effective_action
        && !run_exact
    {
        if run_media && action == DedupeAction::Trash {
            // Allowed via explicit opt-in `--media --clean` (zero auto-selection when omitted).
        } else {
            return Err(CliExitError::usage(
                "invalid_dupes_flags",
                "--clean/--action only applies to exact duplicate groups or `--media --clean` (Trash mode)",
            )
            .into());
        }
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

    let (dedupe_execution, emitted_script) = if let Some(raw_script_path) = args.emit_script {
        let script_path = resolve_cwd_path(raw_script_path)?;
        let action_for_script = effective_action.unwrap_or(DedupeAction::Trash);
        let format = script_format_for_path(&script_path);
        let paths = backend.paths();
        let profile = backend.profile();
        let guard = SafetyGuard::new(&paths, profile.privilege);
        let script_text =
            emit_dupes_dedupe_script(format, action_for_script, duplicates.as_ref(), &guard)?;
        write_file_atomic(&script_path, script_text.as_bytes())?;
        (None, Some(script_path))
    } else if let (Some(action), Some(dup_report)) =
        (effective_action.filter(|_| run_exact), &duplicates)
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
                DedupeAction::ExtentDedupe => format!(
                    "Run Linux FIDEDUPERANGE in-place extent deduplication across {total_targets} duplicate file(s) ({}) in {} group(s)?",
                    format_bytes(dup_report.total_wasted_bytes),
                    eligible_groups.len()
                ),
            };
            let action_label = match action {
                DedupeAction::Trash => "duplicate trash",
                DedupeAction::Reflink => "zero-loss reflink dedupe",
                DedupeAction::Hardlink => "zero-loss hardlink dedupe",
                DedupeAction::ExtentDedupe => "zero-loss extent dedupe",
            };
            if !confirm.confirm_action(&prompt, action_label)? {
                return Err(CliExitError::cancelled("duplicate cleanup aborted by user").into());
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

        (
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
            }),
            None,
        )
    } else {
        (None, None)
    };

    let media_clean = if media_clean_requested && let Some(ref media_report) = media_duplicates {
        let cfg = backend.config();
        let strategy = args
            .strategy
            .map(SmartSelectStrategy::from)
            .unwrap_or_else(|| {
                parse_media_strategy_name(
                    cfg.media_selection_learning.preferred_strategy.as_deref(),
                )
            });
        let custom_priority = (!cfg.media_selection_learning.path_priority.is_empty())
            .then_some(cfg.media_selection_learning.path_priority.as_slice());
        let selected_paths = select_media_similars(&media_report.groups, strategy, custom_priority);

        let mut size_by_path = std::collections::HashMap::with_capacity(selected_paths.len());
        for group in &media_report.groups {
            for item in &group.items {
                size_by_path.insert(
                    item.path.clone(),
                    (item.size_bytes, group.group_key.as_str()),
                );
            }
        }

        let media_items: Vec<CleanItem> = selected_paths
            .into_iter()
            .map(|path| {
                let (size_bytes, group_key) =
                    size_by_path.get(&path).copied().unwrap_or((0, "media"));
                CleanItem {
                    id: format!("dupes.media:{}:{}", group_key, path.display()),
                    cleaner_id: "analyzer.media_dedupe".to_string(),
                    label: format!("Media similar ({strategy:?}): {}", path.display()),
                    allowed_root: path.parent().map(Path::to_path_buf),
                    path,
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
                    notes: Some(format!("Selected via {strategy:?}")),
                }
            })
            .collect();

        if !args.dry_run && !args.yes && !media_items.is_empty() {
            let total_bytes: u64 = media_items
                .iter()
                .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
            let prompt = format!(
                "Move {} selected similar media file(s) ({}) to Trash (strategy: {:?})?",
                media_items.len(),
                format_bytes(total_bytes),
                strategy
            );
            if !confirm.confirm_destructive(&prompt, DeletionMode::Trash)? {
                return Err(
                    CliExitError::cancelled("media duplicate cleanup aborted by user").into(),
                );
            }
        }

        let summary = if args.dry_run {
            evaluate_dry_run_with_safety(backend, media_items, false)?.summary
        } else {
            let clean_events = run_command(
                backend,
                CoreCommand::CleanItems {
                    items: media_items,
                    mode: DeletionMode::Trash,
                    allow_active: false,
                },
            )
            .await?;
            extract_clean_summary(clean_events)?
        };
        Some(summary)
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
        media_clean,
        emitted_script,
    };

    if json {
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

    if let Some(ref summary) = output.media_clean {
        ensure_clean_did_not_fail_all(summary)?;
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
    let basis_label = match output.basis {
        DiskSizeBasis::Allocated => "allocated",
        DiskSizeBasis::Apparent => "apparent",
    };
    writeln!(
        out,
        "Disk Analysis: {} (total: {}, apparent: {}, basis: {}, files: {}, dirs: {})",
        output.root.display(),
        format_bytes(tree.size_bytes),
        format_bytes(tree.apparent_bytes),
        basis_label,
        tree.file_count,
        tree.dir_count
    )
    .into_diagnostic()?;

    write_top_entries_section(
        out,
        tree,
        top,
        output.basis,
        output.color_by,
        &output.colored_entries,
    )?;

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
        if let Some(ref rec) = vb.reconciliation {
            writeln!(
                out,
                "Reconciliation: {:.1}% reconciled | volume-used={} | scanned-alloc={} | scanned-apparent={} | os-snapshots={} | purgeable={} | other-vols={} | perm-denied={} ({}) | sparse/clone-delta={} | unexplained={}",
                rec.reconciled_percent,
                format_bytes(rec.volume_used_bytes),
                format_bytes(rec.scanned_allocated_bytes),
                format_bytes(rec.scanned_apparent_bytes),
                format_bytes(rec.os_snapshots_bytes),
                format_bytes(rec.purgeable_bytes),
                format_bytes(rec.other_volumes_bytes),
                rec.permission_denied_count,
                format_bytes(rec.permission_denied_estimated_bytes),
                format_signed_bytes(rec.sparse_clone_hardlink_delta_bytes),
                format_bytes(rec.unexplained_residual_bytes),
            )
            .into_diagnostic()?;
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
            if !btrfs.qgroups.is_empty() {
                writeln!(out, "    Qgroups ({}):", btrfs.qgroups.len()).into_diagnostic()?;
                for qg in &btrfs.qgroups {
                    let sub = qg.subvolume_path.as_deref().unwrap_or("-");
                    writeln!(
                        out,
                        "      {}  rfer={}  excl={}  subvol={}",
                        qg.qgroupid,
                        format_bytes(qg.rfer_bytes),
                        format_bytes(qg.excl_bytes),
                        sub
                    )
                    .into_diagnostic()?;
                }
            }
            for hint in &btrfs.cli_hints {
                writeln!(out, "    Hint: {hint}").into_diagnostic()?;
            }
        }
        for note in &vb.notes {
            writeln!(out, "  Note: {note}").into_diagnostic()?;
        }
    }

    if let Some(ref cs) = output.btrfs_compsize {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "== Btrfs Compression (compsize: {}, source: {}) ==",
            cs.target_path.display(),
            cs.source
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "  Uncompressed: {} | Disk Compressed: {} | Referenced: {} | Ratio: {:.1}%",
            format_bytes(cs.uncompressed_bytes),
            format_bytes(cs.disk_compressed_bytes),
            format_bytes(cs.referenced_bytes),
            cs.compression_ratio * 100.0
        )
        .into_diagnostic()?;
        for codec in &cs.codec_breakdown {
            writeln!(
                out,
                "    - {:<8} disk={}  uncompressed={}  referenced={}",
                codec.codec,
                format_bytes(codec.disk_compressed_bytes),
                format_bytes(codec.uncompressed_bytes),
                format_bytes(codec.referenced_bytes),
            )
            .into_diagnostic()?;
        }
    }

    if !output.btrfs_qgroups.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "== Btrfs Qgroups ({}) ==", output.btrfs_qgroups.len()).into_diagnostic()?;
        writeln!(
            out,
            "{:<12} {:>12} {:>12} {:>12} {:>12}  SUBVOLUME",
            "QGROUP", "RFER", "EXCL", "MAX_RFER", "MAX_EXCL"
        )
        .into_diagnostic()?;
        for qg in &output.btrfs_qgroups {
            writeln!(
                out,
                "{:<12} {:>12} {:>12} {:>12} {:>12}  {}",
                qg.qgroupid,
                format_bytes(qg.rfer_bytes),
                format_bytes(qg.excl_bytes),
                qg.max_rfer_bytes
                    .map_or_else(|| "-".to_string(), format_bytes),
                qg.max_excl_bytes
                    .map_or_else(|| "-".to_string(), format_bytes),
                qg.subvolume_path.as_deref().unwrap_or("-")
            )
            .into_diagnostic()?;
        }
    }

    write_tree_views_sections(
        out,
        basis_label,
        &output.flat_files,
        &output.extensions,
        &output.age_matrix,
        &output.mime_histogram,
    )?;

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
        wrote_section = true;
        write_dedupe_batch_human(out, batch)?;
    }

    if let Some(summary) = &output.media_clean {
        if wrote_section {
            writeln!(out).into_diagnostic()?;
        }
        wrote_section = true;
        writeln!(out, "== Media Duplicate Cleanup ==").into_diagnostic()?;
        write_clean_human(out, summary)?;
    }

    if let Some(script_path) = &output.emitted_script {
        if wrote_section {
            writeln!(out).into_diagnostic()?;
        }
        writeln!(
            out,
            "Emitted auditable deduplication script (no deletions executed): {}",
            script_path.display()
        )
        .into_diagnostic()?;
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
        let badges = compute_group_media_diff_badges(group);
        for (item_idx, item) in group.items.iter().enumerate() {
            let badge = if item.is_recommended_keep {
                "[Keep] "
            } else {
                ""
            };
            let diff_badges = badges
                .get(item_idx)
                .filter(|b| !b.is_empty())
                .map(|b| {
                    let labels: Vec<&str> = b.iter().map(|d| d.label()).collect();
                    format!(" [{}]", labels.join(", "))
                })
                .unwrap_or_default();
            let meta = format_media_item_meta(item);
            writeln!(
                out,
                "  - {badge}{}{} ({meta})",
                item.path.display(),
                diff_badges
            )
            .into_diagnostic()?;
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

fn validate_dupes_script_target(guard: &SafetyGuard, path: &std::path::Path) -> miette::Result<()> {
    if guard.is_protected_path(path) {
        return Err(miette::Report::new(SafetyError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "matches protected OS, home, credential, .git, or .env path".to_string(),
        }));
    }
    if guard.is_whitelisted_path(path) {
        return Err(miette::Report::new(SafetyError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "matches user whitelist entry in <config_dir>/whitelist".to_string(),
        }));
    }
    Ok(())
}

fn emit_dupes_dedupe_script(
    format: ScriptFormat,
    action: DedupeAction,
    duplicates: Option<&DuplicateReport>,
    guard: &SafetyGuard,
) -> miette::Result<String> {
    if action == DedupeAction::ExtentDedupe {
        return Err(miette!(
            "--emit-script is not supported with --action extent-dedupe (Linux FIDEDUPERANGE ioctl has no portable shell command); run `broomie dupes --action extent-dedupe` directly (add `--dry-run` to preview)"
        ));
    }
    if action == DedupeAction::Reflink && format == ScriptFormat::Ps1 {
        return Err(miette!(
            "--emit-script .ps1 is not supported with --action reflink; emit a .sh script on Linux/macOS or use `--action hardlink`"
        ));
    }

    let mut pairs: Vec<(&std::path::Path, &std::path::Path, u64)> = Vec::new();
    if let Some(dup_report) = duplicates {
        for group in dup_report.groups.iter().filter(|g| g.paths.len() >= 2) {
            let keep = group.paths[0].as_path();
            for target in &group.paths[1..] {
                validate_dupes_script_target(guard, target)?;
                pairs.push((keep, target.as_path(), group.file_size));
            }
        }
    }

    if action == DedupeAction::Trash {
        let actions: Vec<ScriptAction> = pairs
            .into_iter()
            .map(|(keep, target, size)| ScriptAction::TrashMove {
                path: target.to_path_buf(),
                reason: Some(format!("duplicate of {} ({size} B)", keep.display())),
            })
            .collect();
        return emit_script(format, "broomie dupes", &actions).map_err(miette::Report::new);
    }

    match (action, format) {
        (DedupeAction::Reflink, ScriptFormat::Sh) => emit_dupes_sh_link_script(
            "broomie dupes (reflink)",
            &pairs,
            "broomie_reflink_dedupe",
            r#"broomie_reflink_dedupe() {
  local keep="$1" target="$2" tmp
  if [ "$keep" = "$target" ]; then return 0; fi
  tmp="${target}.broomie-reflink.$$"
  rm -f -- "$tmp"
  if [ "$(uname -s)" = "Darwin" ]; then
    cp -c -- "$keep" "$tmp" || { rm -f -- "$tmp"; return 1; }
  else
    cp --reflink=always -- "$keep" "$tmp" || { rm -f -- "$tmp"; return 1; }
  fi
  mv -f -- "$tmp" "$target" || { rm -f -- "$tmp"; return 1; }
}
"#,
        ),
        (DedupeAction::Hardlink, ScriptFormat::Sh) => emit_dupes_sh_link_script(
            "broomie dupes (hardlink)",
            &pairs,
            "broomie_hardlink_dedupe",
            r#"broomie_hardlink_dedupe() {
  local keep="$1" target="$2" tmp
  if [ "$keep" = "$target" ]; then return 0; fi
  tmp="${target}.broomie-hardlink.$$"
  rm -f -- "$tmp"
  ln -- "$keep" "$tmp" || { rm -f -- "$tmp"; return 1; }
  mv -f -- "$tmp" "$target" || { rm -f -- "$tmp"; return 1; }
}
"#,
        ),
        (DedupeAction::Hardlink, ScriptFormat::Ps1) => emit_dupes_ps1_hardlink_script(&pairs),
        (DedupeAction::Trash | DedupeAction::ExtentDedupe | DedupeAction::Reflink, _) => {
            unreachable!("handled above")
        }
    }
}

fn sanitize_script_comment(text: &str) -> String {
    text.replace(['\r', '\n', '\0'], " ")
}

fn emit_dupes_sh_link_script(
    title: &str,
    pairs: &[(&std::path::Path, &std::path::Path, u64)],
    helper_fn_name: &str,
    helper_body: &str,
) -> miette::Result<String> {
    use std::fmt::Write as _;

    let mut out = String::new();
    writeln!(out, "#!/usr/bin/env bash").into_diagnostic()?;
    writeln!(out, "set -euo pipefail").into_diagnostic()?;
    writeln!(
        out,
        "# Broomie Auditable Action Script: {}",
        sanitize_script_comment(title)
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "# Default mode is DRY_RUN=1 (no mutations). Run DRY_RUN=0 bash <script> to apply."
    )
    .into_diagnostic()?;
    writeln!(out, "DRY_RUN=\"${{DRY_RUN:-1}}\"").into_diagnostic()?;
    writeln!(out).into_diagnostic()?;
    writeln!(out, "run_step() {{").into_diagnostic()?;
    writeln!(out, "  if [ \"$DRY_RUN\" = \"1\" ]; then").into_diagnostic()?;
    writeln!(out, "    printf '[DRY-RUN]'").into_diagnostic()?;
    writeln!(out, "    for arg in \"$@\"; do printf ' %q' \"$arg\"; done").into_diagnostic()?;
    writeln!(out, "    printf '\\n'").into_diagnostic()?;
    writeln!(out, "  else").into_diagnostic()?;
    writeln!(out, "    \"$@\"").into_diagnostic()?;
    writeln!(out, "  fi").into_diagnostic()?;
    writeln!(out, "}}").into_diagnostic()?;
    writeln!(out).into_diagnostic()?;
    out.push_str(helper_body);
    writeln!(out).into_diagnostic()?;

    for &(keep, target, size) in pairs {
        let comment = format!("duplicate of {} ({size} B)", keep.display());
        writeln!(out, "# {}", sanitize_script_comment(&comment)).into_diagnostic()?;
        let qk = escape_posix_arg(&keep.to_string_lossy()).map_err(miette::Report::new)?;
        let qt = escape_posix_arg(&target.to_string_lossy()).map_err(miette::Report::new)?;
        writeln!(out, "run_step {helper_fn_name} {qk} {qt}").into_diagnostic()?;
    }

    Ok(out)
}

fn emit_dupes_ps1_hardlink_script(
    pairs: &[(&std::path::Path, &std::path::Path, u64)],
) -> miette::Result<String> {
    use std::fmt::Write as _;

    let mut out = String::new();
    writeln!(
        out,
        "# Broomie Auditable PowerShell Script: broomie dupes (hardlink)"
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "param([switch]$Execute)\n$ErrorActionPreference = 'Stop'\n$DryRun = -not $Execute"
    )
    .into_diagnostic()?;
    writeln!(out).into_diagnostic()?;
    out.push_str(
        r#"function Invoke-BroomieHardlinkDedupe([string]$Keep, [string]$Target) {
  if ($Keep -eq $Target) { return }
  $tmp = "$Target.broomie-hardlink.$PID"
  if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
  try {
    New-Item -ItemType HardLink -Path $tmp -Value $Keep | Out-Null
    Move-Item -LiteralPath $tmp -Destination $Target -Force
  } catch {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
    throw
  }
}
"#,
    );
    writeln!(out).into_diagnostic()?;

    for &(keep, target, size) in pairs {
        let comment = format!("duplicate of {} ({size} B)", keep.display());
        writeln!(out, "# {}", sanitize_script_comment(&comment)).into_diagnostic()?;
        let raw_k = keep.to_string_lossy();
        let raw_t = target.to_string_lossy();
        let qk = escape_powershell_arg(&raw_k).map_err(miette::Report::new)?;
        let qt = escape_powershell_arg(&raw_t).map_err(miette::Report::new)?;
        let dry_msg = escape_powershell_arg(&format!("[DRY-RUN] Hardlink {raw_t} -> {raw_k}"))
            .map_err(miette::Report::new)?;
        writeln!(
            out,
            "if ($DryRun) {{ Write-Host {dry_msg} }} else {{ Invoke-BroomieHardlinkDedupe -Keep {qk} -Target {qt} }}"
        )
        .into_diagnostic()?;
    }

    Ok(out)
}

fn write_top_entries_section(
    out: &mut dyn Write,
    tree: &DiskTreeNode,
    top: usize,
    basis: DiskSizeBasis,
    color_by: Option<DiskColorMode>,
    colored_entries: &[ColoredDiskEntry],
) -> miette::Result<()> {
    writeln!(out).into_diagnostic()?;
    let color_suffix = match color_by {
        Some(DiskColorMode::ByType) => ", color-by: type",
        Some(DiskColorMode::ByAge) => ", color-by: age",
        Some(DiskColorMode::BySize) => ", color-by: size",
        None => "",
    };
    writeln!(out, "== Top Entries (limit {top}{color_suffix}) ==").into_diagnostic()?;
    if tree.children.is_empty() {
        writeln!(out, "(no child entries)").into_diagnostic()?;
    } else if !colored_entries.is_empty() {
        writeln!(
            out,
            "{:>12}  {:<5}  {:>8}  {:<14}  PATH",
            "SIZE", "TYPE", "FILES", "TAG"
        )
        .into_diagnostic()?;
        for (child, colored) in tree.children.iter().take(top).zip(colored_entries) {
            let kind = if child.is_dir { "dir" } else { "file" };
            let tag = format!("[{}]", colored.tag);
            writeln!(
                out,
                "{:>12}  {:<5}  {:>8}  {}  {}",
                format_bytes(basis.node_bytes(child)),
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
                format_bytes(basis.node_bytes(child)),
                kind,
                child.file_count,
                child.path.display()
            )
            .into_diagnostic()?;
        }
    }
    Ok(())
}

fn write_tree_views_sections(
    out: &mut dyn Write,
    basis_label: &str,
    flat_files: &[FlatFileEntry],
    extensions: &[ExtensionBreakdownEntry],
    age_matrix: &[AgeMatrixCell],
    mime_histogram: &[MimeHistogramEntry],
) -> miette::Result<()> {
    if !flat_files.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "== Global Flat Top Files ({}, basis: {}) ==",
            flat_files.len(),
            basis_label
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "{:>12}  {:>12}  {:<10}  PATH",
            "ALLOCATED", "APPARENT", "EXT"
        )
        .into_diagnostic()?;
        for f in flat_files {
            writeln!(
                out,
                "{:>12}  {:>12}  {:<10}  {}",
                format_bytes(f.size_bytes),
                format_bytes(f.apparent_bytes),
                f.extension,
                f.path.display()
            )
            .into_diagnostic()?;
        }
    }

    if !extensions.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "== Extension Breakdown ({}, basis: {}) ==",
            extensions.len(),
            basis_label
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "{:<12} {:>10} {:>12} {:>7}  CATEGORY",
            "EXT", "FILES", "SIZE", "SHARE"
        )
        .into_diagnostic()?;
        for ext in extensions {
            writeln!(
                out,
                "{:<12} {:>10} {:>12} {:>6.1}%  {}",
                ext.extension,
                ext.file_count,
                format_bytes(ext.total_bytes),
                ext.ratio * 100.0,
                format_visual_category(ext.category)
            )
            .into_diagnostic()?;
        }
    }

    if !age_matrix.is_empty() || !mime_histogram.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "== Age Matrix & MIME Histogram (basis: {}) ==",
            basis_label
        )
        .into_diagnostic()?;
        for cell in age_matrix.iter().take(24) {
            writeln!(
                out,
                "  {:04}-{:02}: {:>8} file(s)  {:>12}",
                cell.year,
                cell.month,
                cell.file_count,
                format_bytes(cell.bytes)
            )
            .into_diagnostic()?;
        }
        for mime in mime_histogram {
            writeln!(
                out,
                "  [{:<10}] {:>8} file(s)  {:>12} ({:.1}%)",
                mime.mime_group,
                mime.file_count,
                format_bytes(mime.bytes),
                mime.ratio * 100.0
            )
            .into_diagnostic()?;
        }
    }
    Ok(())
}
