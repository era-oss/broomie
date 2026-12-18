use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use broomie_core::analyzer::{
    AgeMatrixCell, BrokenFilesReport, BtrfsCompsizeReport, BtrfsQgroupEntry, DedupeAction,
    DiskColorMode, DiskPathDelta, DiskSizeBasis, DiskSnapshotDiff, DiskTreeNode,
    DiskTreeScanExtras, DuplicateReport, ExtensionBreakdownEntry, FileAgeBucket,
    FileVisualCategory, FlatFileEntry, HiddenSpaceInsight, HygieneScanReport, LargeFileEntry,
    LargeOldFilter, MAX_RCLONE_STDOUT_BYTES, MediaDuplicateReport, MediaItem, MediaKind,
    MimeHistogramEntry, PackageOwnershipReport, RcloneScanReport, RcloneTarget,
    RemoteSshScanReport, RemoteSshTarget, SmartSelectStrategy, VolumeSpaceBreakdown,
    ZeroLossDedupeReport, build_age_matrix_and_mime_histogram, build_flat_file_index,
    classify_file_age_bucket, classify_file_visual_category, compute_group_media_diff_badges,
    format_btrfs_binary_bytes, import_ncdu_binary, import_ncdu_json, probe_btrfs_qgroups,
    select_media_similars,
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
use crate::commands::{
    ConfirmPolicy, resolve_cwd_path, resolve_pre_mutation_mode, run_command,
    run_with_pre_mutation_mode,
};
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, cli_tr_plural, cli_tr_plural_fmt, format_bytes,
    format_number, pad_display, write_json,
};

fn dedupe_action_label(action: DedupeAction) -> &'static str {
    match action {
        DedupeAction::Trash => cli_tr("cli.analyze.action_trash"),
        DedupeAction::Reflink => cli_tr("cli.analyze.action_reflink"),
        DedupeAction::Hardlink => cli_tr("cli.analyze.action_hardlink"),
        DedupeAction::ExtentDedupe => cli_tr("cli.analyze.action_extent"),
    }
}

fn translate_colored_tag(tag: &str) -> &str {
    match tag {
        "Media" => cli_tr("cli.analyze.vis_media"),
        "Archive" => cli_tr("cli.analyze.vis_archive"),
        "Code" => cli_tr("cli.analyze.vis_code"),
        "Document" => cli_tr("cli.analyze.vis_document"),
        "App/Bin" => cli_tr("cli.analyze.vis_app_bin"),
        "System/Cache" => cli_tr("cli.analyze.vis_sys_cache"),
        "Other" => cli_tr("cli.analyze.vis_other"),
        "Unknown" => cli_tr("monitor.smart_unknown"),
        other => other,
    }
}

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
pub struct RcloneAnalyzeOutput {
    #[serde(flatten)]
    pub report: RcloneScanReport,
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

fn extract_rclone_target_uri(path: &Option<PathBuf>) -> Option<&str> {
    path.as_ref()
        .and_then(|p| p.to_str())
        .filter(|s| s.starts_with("rclone:"))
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
        return Err(CliExitError::usage(
            "invalid_analyze_flags",
            cli_tr("cli.analyze.detach_conflict"),
        )
        .into());
    }
    if let Some(target_uri) = extract_ssh_target_uri(&args.path) {
        let target = RemoteSshTarget::parse(target_uri).into_diagnostic()?;
        let label = format!("analyze ssh://{}", target.ssh_destination());
        let cmd = CoreCommand::ScanRemoteDiskSsh {
            target_uri: target_uri.to_string(),
        };
        return submit_detached_job(standalone, label, cmd, json, out).await;
    }
    if let Some(target_uri) = extract_rclone_target_uri(&args.path) {
        let target = RcloneTarget::parse(target_uri).into_diagnostic()?;
        let label = format!("analyze {}", target.rclone_spec());
        let cmd = CoreCommand::ScanRcloneDisk {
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
        return Err(CliExitError::usage(
            "invalid_analyze_flags",
            cli_tr("cli.analyze.multi_snapshot_mode"),
        )
        .into());
    }

    if args.detach {
        return run_analyze_detached(args, json, standalone, out).await;
    }

    if let Some(target_uri) = extract_ssh_target_uri(&args.path).map(ToString::to_string) {
        if snapshot_mode_count > 0 || args.breakdown || args.btrfs_compsize || args.btrfs_qgroups {
            return Err(CliExitError::usage(
                "invalid_analyze_flags",
                cli_tr("cli.analyze.ssh_conflict"),
            )
            .into());
        }
        let _validated = RemoteSshTarget::parse(&target_uri).into_diagnostic()?;
        let events = run_command(backend, CoreCommand::ScanRemoteDiskSsh { target_uri }).await?;
        let report = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::RemoteDiskSshReady(r) => Some(*r),
                _ => None,
            })
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "RemoteDiskSshReady")],
                    )
                )
            })?;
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

    if let Some(target_uri) = extract_rclone_target_uri(&args.path).map(ToString::to_string) {
        if snapshot_mode_count > 0 || args.breakdown || args.btrfs_compsize || args.btrfs_qgroups {
            return Err(CliExitError::usage(
                "invalid_analyze_flags",
                cli_tr("cli.analyze.rclone_conflict"),
            )
            .into());
        }
        let _validated = RcloneTarget::parse(&target_uri).into_diagnostic()?;
        let events = run_command(backend, CoreCommand::ScanRcloneDisk { target_uri }).await?;
        let report = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::RcloneDiskScanReady(r) => Some(*r),
                _ => None,
            })
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "RcloneDiskScanReady")],
                    )
                )
            })?;
        let basis: DiskSizeBasis = args.basis.into();
        let view_flags = TreeViewFlags::from(&args);
        let views =
            compute_tree_analysis_views(&report.tree, Some(&report.extras), view_flags, basis);
        let rclone_output = RcloneAnalyzeOutput {
            report,
            color_by: views.color_by,
            colored_entries: views.colored_entries,
            flat_files: views.flat_files,
            extensions: views.extensions,
            age_matrix: views.age_matrix,
            mime_histogram: views.mime_histogram,
        };
        if json {
            return write_json(out, &rclone_output);
        }
        return write_rclone_human(out, &rclone_output, args.top, basis);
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
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "PackageOwnershipReady")],
                    )
                )
            })?;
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
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "DiskSnapshotSaved")],
                    )
                )
            })?;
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
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "DiskSnapshotsReady")],
                    )
                )
            })?;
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
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "DiskSnapshotDiffReady")],
                    )
                )
            })?;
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
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "DiskSnapshotDeleted")],
                    )
                )
            })?;
        let payload = DiskSnapshotDeletedOutput { id, deleted };
        if !payload.deleted {
            if !json {
                writeln!(
                    out,
                    "{}",
                    cli_tr_fmt("cli.analyze.snapshot_not_found", &[("id", &payload.id)])
                )
                .into_diagnostic()?;
            }
            return Err(CliExitError::not_found(
                "snapshot_not_found",
                cli_tr_fmt("cli.analyze.snapshot_not_found_err", &[("id", &payload.id)]),
            )
            .into());
        }
        if json {
            return write_json(out, &payload);
        }
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.analyze.snapshot_deleted", &[("id", &payload.id)])
        )
        .into_diagnostic()?;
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
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "DiskSnapshotExported")],
                    )
                )
            })?;
        let payload = DiskSnapshotExportedOutput {
            out_path,
            bytes_written,
        };
        if json {
            return write_json(out, &payload);
        }
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.analyze.exported_ncdu",
                &[
                    ("path", &payload.out_path.display().to_string()),
                    ("bytes", &format_bytes(payload.bytes_written)),
                ],
            )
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
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "DiskSnapshotExported")],
                    )
                )
            })?;
        let payload = DiskSnapshotExportedOutput {
            out_path,
            bytes_written,
        };
        if json {
            return write_json(out, &payload);
        }
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.analyze.exported_ncdu2",
                &[
                    ("path", &payload.out_path.display().to_string()),
                    ("bytes", &format_bytes(payload.bytes_written)),
                ],
            )
        )
        .into_diagnostic()?;
        return Ok(());
    }

    let positional_ncdu = if args.import_ncdu2.is_none()
        && let Some(ref p) = args.path
        && p.is_file()
        && p.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
            ext.eq_ignore_ascii_case("ncdu") || ext.eq_ignore_ascii_case("ncdu2")
        }) {
        Some(p.clone())
    } else {
        None
    };

    let basis: DiskSizeBasis = args.basis.into();
    let view_flags = TreeViewFlags::from(&args);
    let (root, disk_tree, disk_extras, large_files, hidden_space_insights) =
        if let Some(raw_import_path) = args.import_ncdu2.or(positional_ncdu) {
            use std::io::{Read, Seek, SeekFrom};
            let import_path = resolve_cwd_path(raw_import_path)?;
            let mut file = std::fs::File::open(&import_path).into_diagnostic()?;
            let mut prefix = [0u8; 64];
            let read_len = file.read(&mut prefix).into_diagnostic()?;
            file.seek(SeekFrom::Start(0)).into_diagnostic()?;
            let first_non_ws = prefix[..read_len]
                .iter()
                .copied()
                .find(|b| !b.is_ascii_whitespace());
            let tree = if first_non_ws == Some(b'[') {
                import_ncdu_json(&mut file)
            } else {
                import_ncdu_binary(&mut file)
            }
            .map_err(|e| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.analyze.import_ncdu2_err",
                        &[
                            ("path", &import_path.display().to_string()),
                            ("err", &e.to_string()),
                        ],
                    )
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
            let disk_tree = disk_tree.ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "DiskTreeReady")],
                    )
                )
            })?;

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
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "LargeOldReady")],
                        )
                    )
                })?;

            let insights_events =
                run_command(backend, CoreCommand::ListHiddenSpaceInsights).await?;
            let hidden_space_insights = insights_events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::HiddenSpaceInsightsReady(insights) => Some(insights),
                    _ => None,
                })
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "HiddenSpaceInsightsReady")],
                        )
                    )
                })?;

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
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "VolumeSpaceBreakdownReady")],
                    )
                )
            })?;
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
    let basis_label = cli_tr(match basis {
        DiskSizeBasis::Allocated => "cli.analyze.basis_allocated",
        DiskSizeBasis::Apparent => "cli.analyze.basis_apparent",
    });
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
    let uri = format!(
        "ssh://{user_prefix}{host_disp}{port_suffix}{}",
        report.target.remote_path
    );
    let files_str = cli_tr_plural_fmt(
        "cli.unit.files",
        usize::try_from(report.tree.file_count).unwrap_or(usize::MAX),
        &[("count", &format_number(report.tree.file_count))],
    );
    let dirs_str = cli_tr_plural_fmt(
        "cli.unit.dirs",
        usize::try_from(report.tree.dir_count).unwrap_or(usize::MAX),
        &[("count", &format_number(report.tree.dir_count))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.analyze.remote_ssh_header",
            &[
                ("uri", &uri),
                ("entries", &format_number(report.entry_count)),
                ("total", &format_bytes(report.tree.size_bytes)),
                ("apparent", &format_bytes(report.tree.apparent_bytes)),
                ("basis", basis_label),
                ("files", &files_str),
                ("dirs", &dirs_str),
            ],
        )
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

fn write_rclone_human(
    out: &mut dyn Write,
    output: &RcloneAnalyzeOutput,
    top: usize,
    basis: DiskSizeBasis,
) -> miette::Result<()> {
    let report = &output.report;
    let basis_label = cli_tr(match basis {
        DiskSizeBasis::Allocated => "cli.analyze.basis_allocated",
        DiskSizeBasis::Apparent => "cli.analyze.basis_apparent",
    });
    let files_str = cli_tr_plural_fmt(
        "cli.unit.files",
        usize::try_from(report.file_count).unwrap_or(usize::MAX),
        &[("count", &format_number(report.file_count))],
    );
    let dirs_str = cli_tr_plural_fmt(
        "cli.unit.dirs",
        usize::try_from(report.dir_count).unwrap_or(usize::MAX),
        &[("count", &format_number(report.dir_count))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.analyze.rclone_header",
            &[
                ("uri", &report.target_uri),
                ("total", &format_bytes(report.tree.size_bytes)),
                ("apparent", &format_bytes(report.tree.apparent_bytes)),
                ("basis", basis_label),
                ("files", &files_str),
                ("dirs", &dirs_str),
            ],
        )
    )
    .into_diagnostic()?;
    if report.truncated {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.analyze.rclone_truncated",
                &[("limit", &format_bytes(MAX_RCLONE_STDOUT_BYTES as u64))],
            )
        )
        .into_diagnostic()?;
    }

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
        FileVisualCategory::Media => cli_tr("cli.analyze.vis_media"),
        FileVisualCategory::Archive => cli_tr("cli.analyze.vis_archive"),
        FileVisualCategory::Code => cli_tr("cli.analyze.vis_code"),
        FileVisualCategory::Document => cli_tr("cli.analyze.vis_document"),
        FileVisualCategory::AppOrBinary => cli_tr("cli.analyze.vis_app_bin"),
        FileVisualCategory::SystemOrCache => cli_tr("cli.analyze.vis_sys_cache"),
        FileVisualCategory::Other => cli_tr("cli.analyze.vis_other"),
    }
}

fn format_visual_category_canonical(category: FileVisualCategory) -> &'static str {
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
                        format_visual_category_canonical(category).to_string()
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
        return Err(CliExitError::usage(
            "invalid_dupes_flags",
            cli_tr("cli.analyze.dupes_detach_conflict"),
        )
        .into());
    }
    let root = resolve_target_path(args.path)?;
    let run_media = args.media;
    let run_broken = args.broken_files || args.bad_extensions;
    let run_exact = (!run_media && !run_broken) || args.empty || args.broken_symlinks;

    let mode_count = usize::from(run_exact) + usize::from(run_media) + usize::from(run_broken);
    if mode_count > 1 {
        return Err(CliExitError::usage(
            "invalid_dupes_flags",
            cli_tr("cli.analyze.dupes_detach_multi_mode"),
        )
        .into());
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

    let pre_mutation_override = resolve_pre_mutation_mode(args.snapshot, args.no_snapshot)?;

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
            cli_tr("cli.analyze.dupes_emit_script_exact"),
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
                cli_tr("cli.analyze.dupes_action_invalid"),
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
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "DuplicatesReady")],
                    )
                )
            })?;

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
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "MediaDuplicatesReady")],
                    )
                )
            })?;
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
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "BrokenFilesReady")],
                    )
                )
            })?;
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
            let files_str = cli_tr_plural_fmt(
                "cli.unit.files",
                total_targets,
                &[("count", &format_number(total_targets))],
            );
            let groups_str = cli_tr_plural_fmt(
                "cli.unit.groups",
                eligible_groups.len(),
                &[("count", &format_number(eligible_groups.len()))],
            );
            let wasted_str = format_bytes(dup_report.total_wasted_bytes);
            let prompt_key = match action {
                DedupeAction::Hardlink => "cli.analyze.prompt_hardlink",
                DedupeAction::Reflink => "cli.analyze.prompt_reflink",
                DedupeAction::Trash => "cli.analyze.prompt_trash_dupes",
                DedupeAction::ExtentDedupe => "cli.analyze.prompt_extent_dedupe",
            };
            let prompt = cli_tr_fmt(
                prompt_key,
                &[
                    ("files", &files_str),
                    ("bytes", &wasted_str),
                    ("groups", &groups_str),
                ],
            );
            let action_label = match action {
                DedupeAction::Trash => "duplicate trash",
                DedupeAction::Reflink => "zero-loss reflink dedupe",
                DedupeAction::Hardlink => "zero-loss hardlink dedupe",
                DedupeAction::ExtentDedupe => "zero-loss extent dedupe",
            };
            if !confirm.confirm_action(&prompt, action_label)? {
                return Err(CliExitError::cancelled(cli_tr("cli.analyze.dupes_aborted")).into());
            }
        }

        let mut reports = Vec::with_capacity(eligible_groups.len());
        let mut total_attempted = 0usize;
        let mut succeeded_count = 0usize;
        let mut skipped_unsupported_count = 0usize;
        let mut failed_count = 0usize;
        let mut total_reclaimed_bytes = 0u64;

        run_with_pre_mutation_mode(backend, pre_mutation_override, args.dry_run, async {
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
                    .ok_or_else(|| {
                        miette!(
                            "{}",
                            cli_tr_fmt(
                                "cli.common.missing_backend_event",
                                &[("event", "ZeroLossDedupeCompleted")],
                            )
                        )
                    })?;

                total_attempted += rep.results.len();
                succeeded_count += rep.succeeded_count;
                skipped_unsupported_count += rep.skipped_unsupported_count;
                failed_count += rep.failed_count;
                total_reclaimed_bytes =
                    total_reclaimed_bytes.saturating_add(rep.total_reclaimed_bytes);
                reports.push(rep);
            }
            Ok(())
        })
        .await?;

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
            let files_str = cli_tr_plural_fmt(
                "cli.unit.files",
                media_items.len(),
                &[("count", &format_number(media_items.len()))],
            );
            let prompt = cli_tr_fmt(
                "cli.analyze.media_clean_prompt",
                &[
                    ("files", &files_str),
                    ("bytes", &format_bytes(total_bytes)),
                    ("strategy", &format!("{strategy:?}")),
                ],
            );
            if !confirm.confirm_destructive(&prompt, DeletionMode::Trash)? {
                return Err(CliExitError::cancelled(cli_tr("cli.analyze.media_aborted")).into());
            }
        }

        let summary = if args.dry_run {
            evaluate_dry_run_with_safety(backend, media_items, false)?.summary
        } else {
            let clean_events = run_with_pre_mutation_mode(
                backend,
                pre_mutation_override,
                false,
                run_command(
                    backend,
                    CoreCommand::CleanItems {
                        items: media_items,
                        mode: DeletionMode::Trash,
                        allow_active: false,
                    },
                ),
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
        let targets_str = cli_tr_plural_fmt(
            "cli.unit.attempted_targets",
            batch.total_attempted,
            &[("count", &format_number(batch.total_attempted))],
        );
        return Err(miette!(
            "{}",
            cli_tr_fmt(
                "cli.analyze.dedupe_failed_all",
                &[
                    ("action", dedupe_action_label(batch.action)),
                    ("targets", &targets_str),
                    (
                        "unsupported",
                        &format_number(batch.skipped_unsupported_count)
                    ),
                    ("failed", &format_number(batch.failed_count)),
                ],
            )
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
    let basis_label = cli_tr(match output.basis {
        DiskSizeBasis::Allocated => "cli.analyze.basis_allocated",
        DiskSizeBasis::Apparent => "cli.analyze.basis_apparent",
    });
    let files_str = cli_tr_plural_fmt(
        "cli.unit.files",
        usize::try_from(tree.file_count).unwrap_or(usize::MAX),
        &[("count", &format_number(tree.file_count))],
    );
    let dirs_str = cli_tr_plural_fmt(
        "cli.unit.dirs",
        usize::try_from(tree.dir_count).unwrap_or(usize::MAX),
        &[("count", &format_number(tree.dir_count))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.analyze.disk_header",
            &[
                ("root", &output.root.display().to_string()),
                ("total", &format_bytes(tree.size_bytes)),
                ("apparent", &format_bytes(tree.apparent_bytes)),
                ("basis", basis_label),
                ("files", &files_str),
                ("dirs", &dirs_str),
            ],
        )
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
        writeln!(out, "{}", cli_tr("cli.analyze.vol_breakdown_header")).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.analyze.vol_mount",
                &[
                    ("mount", &vb.mount_point.display().to_string()),
                    ("fs", &vb.filesystem),
                ],
            )
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.analyze.vol_capacity",
                &[
                    ("total", &format_bytes(vb.total_bytes)),
                    ("used", &format_bytes(vb.used_bytes)),
                    ("avail", &format_bytes(vb.available_bytes)),
                ],
            )
        )
        .into_diagnostic()?;
        let snaps_str = cli_tr_plural_fmt(
            "cli.unit.snapshots",
            vb.apfs_snapshots.len(),
            &[("count", &format_number(vb.apfs_snapshots.len()))],
        );
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.analyze.vol_accounting",
                &[
                    ("scanned", &format_bytes(vb.scanned_bytes)),
                    ("purgeable", &format_bytes(vb.purgeable_bytes)),
                    ("apfs", &format_bytes(vb.apfs_local_snapshots_bytes)),
                    ("snaps", &snaps_str),
                    ("other", &format_bytes(vb.container_other_volumes_bytes)),
                    ("hidden", &format_bytes(vb.unreadable_or_hidden_bytes)),
                ],
            )
        )
        .into_diagnostic()?;
        if vb.cloud_placeholder_apparent_bytes > 0 {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.analyze.cloud_placeholders",
                    &[("bytes", &format_bytes(vb.cloud_placeholder_apparent_bytes))],
                )
            )
            .into_diagnostic()?;
        }
        for snap in &vb.apfs_snapshots {
            let size_note = snap
                .estimated_bytes
                .map(|b| format!(" ({})", format_bytes(b)))
                .unwrap_or_default();
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.analyze.snapshot_line",
                    &[("name", &snap.name), ("size", &size_note)],
                )
            )
            .into_diagnostic()?;
        }
        if let Some(ref rec) = vb.reconciliation {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.analyze.reconciliation",
                    &[
                        ("pct", &format!("{:.1}", rec.reconciled_percent)),
                        ("used", &format_bytes(rec.volume_used_bytes)),
                        ("alloc", &format_bytes(rec.scanned_allocated_bytes)),
                        ("app", &format_bytes(rec.scanned_apparent_bytes)),
                        ("snaps", &format_bytes(rec.os_snapshots_bytes)),
                        ("purge", &format_bytes(rec.purgeable_bytes)),
                        ("other", &format_bytes(rec.other_volumes_bytes)),
                        ("denied", &format_number(rec.permission_denied_count)),
                        (
                            "denied_bytes",
                            &format_bytes(rec.permission_denied_estimated_bytes),
                        ),
                        (
                            "delta",
                            &format_signed_bytes(rec.sparse_clone_hardlink_delta_bytes),
                        ),
                        ("unexp", &format_bytes(rec.unexplained_residual_bytes)),
                    ],
                )
            )
            .into_diagnostic()?;
        }
        if let Some(ref btrfs) = vb.btrfs_audit {
            writeln!(out, "{}", cli_tr("cli.analyze.btrfs_audit_header")).into_diagnostic()?;
            if let Some(ref meta) = btrfs.metadata {
                writeln!(
                    out,
                    "{}",
                    cli_tr_fmt(
                        "cli.analyze.btrfs_meta",
                        &[
                            ("label", &meta.profile_label),
                            ("used", &format_btrfs_binary_bytes(meta.bytes_used)),
                            ("total", &format_btrfs_binary_bytes(meta.total_bytes)),
                            ("pct", &format!("{:.1}", meta.usage_percent())),
                            ("sparse", &format_btrfs_binary_bytes(meta.sparse_bytes)),
                        ],
                    )
                )
                .into_diagnostic()?;
                if meta.is_dup {
                    writeln!(
                        out,
                        "{}",
                        cli_tr_fmt(
                            "cli.analyze.btrfs_phys",
                            &[
                                ("label", &meta.profile_label),
                                ("mult", &meta.dup_multiplier.to_string()),
                                ("used", &format_btrfs_binary_bytes(meta.disk_used)),
                                ("total", &format_btrfs_binary_bytes(meta.disk_total)),
                                (
                                    "sparse",
                                    &format_btrfs_binary_bytes(meta.physical_sparse_bytes),
                                ),
                            ],
                        )
                    )
                    .into_diagnostic()?;
                }
                if let Some(ref ex) = meta.exclusive_operation {
                    writeln!(
                        out,
                        "{}",
                        cli_tr_fmt("cli.analyze.btrfs_exclusive", &[("op", ex)])
                    )
                    .into_diagnostic()?;
                }
            }
            if !btrfs.snapper_configs.is_empty() {
                let cfgs: Vec<String> = btrfs
                    .snapper_configs
                    .iter()
                    .map(|c| format!("{} ({})", c.name, c.subvolume.display()))
                    .collect();
                writeln!(
                    out,
                    "{}",
                    cli_tr_fmt("cli.analyze.btrfs_snapper", &[("cfgs", &cfgs.join(", "))])
                )
                .into_diagnostic()?;
            }
            if let Some(cnt) = btrfs.accessible_snapshot_count {
                writeln!(
                    out,
                    "{}",
                    cli_tr_fmt(
                        "cli.analyze.btrfs_snaps_visible",
                        &[
                            ("cnt", &format_number(cnt)),
                            ("subvols", &format_number(btrfs.btrfs_subvolumes.len())),
                        ],
                    )
                )
                .into_diagnostic()?;
            } else if btrfs.root_required_for_snapshots {
                writeln!(out, "{}", cli_tr("cli.analyze.btrfs_snaps_root")).into_diagnostic()?;
            }
            if !btrfs.qgroups.is_empty() {
                writeln!(
                    out,
                    "{}",
                    cli_tr_fmt(
                        "cli.analyze.btrfs_qgroups_hdr",
                        &[("count", &format_number(btrfs.qgroups.len()))],
                    )
                )
                .into_diagnostic()?;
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
                writeln!(
                    out,
                    "{}",
                    cli_tr_fmt("cli.analyze.btrfs_hint", &[("hint", hint)])
                )
                .into_diagnostic()?;
            }
        }
        if let Some(ref zfs) = vb.zfs_audit {
            let pool_name = zfs
                .pool
                .as_ref()
                .map(|p| p.name.as_str())
                .unwrap_or(zfs.dataset.pool.as_str());
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.analyze.zfs_audit_header",
                    &[("dataset", &zfs.dataset.name), ("pool", pool_name)],
                )
            )
            .into_diagnostic()?;
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.analyze.zfs_audit_stats",
                    &[
                        ("used", &format_bytes(zfs.dataset.used_bytes)),
                        ("ref", &format_bytes(zfs.dataset.referenced_bytes)),
                        ("snaps", &format_bytes(zfs.dataset.used_by_snapshots_bytes)),
                        (
                            "children",
                            &format_bytes(zfs.dataset.used_by_children_bytes)
                        ),
                        ("avail", &format_bytes(zfs.dataset.available_bytes)),
                        ("siblings", &format_bytes(zfs.sibling_datasets_used_bytes)),
                    ],
                )
            )
            .into_diagnostic()?;
            if zfs.dataset.is_clone
                && let Some(ref origin) = zfs.dataset.origin
            {
                writeln!(
                    out,
                    "{}",
                    cli_tr_fmt(
                        "cli.analyze.zfs_audit_clone",
                        &[
                            ("origin", origin),
                            ("shared", &format_bytes(zfs.clone_shared_bytes)),
                        ],
                    )
                )
                .into_diagnostic()?;
            }
            if let Some(ref arc) = zfs.arc {
                writeln!(
                    out,
                    "{}",
                    cli_tr_fmt(
                        "cli.analyze.zfs_audit_arc",
                        &[
                            ("size", &format_bytes(arc.size_bytes)),
                            ("max", &format_bytes(arc.c_max_bytes)),
                            ("hit", &format!("{:.1}", arc.hit_ratio_percent)),
                        ],
                    )
                )
                .into_diagnostic()?;
            }
        }
        if let Some(ref lvm) = vb.lvm_thin_audit {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.analyze.lvm_audit_header",
                    &[
                        ("vg", &lvm.vg_name),
                        ("lv", &lvm.lv_name),
                        ("pool", &lvm.pool_name),
                    ],
                )
            )
            .into_diagnostic()?;
            let overcommit_tag = if lvm.is_overcommitted {
                cli_tr("cli.analyze.lvm_overcommitted_tag")
            } else {
                ""
            };
            writeln!(
                out,
                "{}{}",
                cli_tr_fmt(
                    "cli.analyze.lvm_audit_stats",
                    &[
                        ("virt", &format_bytes(lvm.lv_virtual_bytes)),
                        ("lv_alloc", &format_bytes(lvm.lv_physical_allocated_bytes)),
                        ("pool_alloc", &format_bytes(lvm.pool_data_allocated_bytes)),
                        ("pool_cap", &format_bytes(lvm.pool_physical_bytes)),
                        ("ratio", &format!("{:.2}", lvm.overcommit_ratio)),
                        ("slack", &format_bytes(lvm.unmapped_or_snapshot_delta_bytes)),
                    ],
                ),
                overcommit_tag,
            )
            .into_diagnostic()?;
        }
        if let Some(ref win) = vb.windows_accounting {
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.analyze.win_audit_header", &[("fs", &win.filesystem)])
            )
            .into_diagnostic()?;
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.analyze.win_audit_stats",
                    &[
                        ("vss_used", &format_bytes(win.vss_used_bytes)),
                        ("vss_alloc", &format_bytes(win.vss_allocated_bytes)),
                        ("pagefile", &format_bytes(win.pagefile_bytes)),
                        ("hiberfil", &format_bytes(win.hiberfil_bytes)),
                        ("swapfile", &format_bytes(win.swapfile_bytes)),
                        (
                            "unaccounted",
                            &format_bytes(win.system_paging_unaccounted_bytes)
                        ),
                    ],
                )
            )
            .into_diagnostic()?;
        }
        for note in &vb.notes {
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.analyze.note_indent", &[("note", note)])
            )
            .into_diagnostic()?;
        }
    }

    if let Some(ref cs) = output.btrfs_compsize {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.analyze.btrfs_compsize_header",
                &[
                    ("path", &cs.target_path.display().to_string()),
                    ("source", &cs.source),
                ],
            )
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.analyze.btrfs_compsize_summary",
                &[
                    ("uncomp", &format_bytes(cs.uncompressed_bytes)),
                    ("comp", &format_bytes(cs.disk_compressed_bytes)),
                    ("refr", &format_bytes(cs.referenced_bytes)),
                    ("ratio", &format!("{:.1}", cs.compression_ratio * 100.0)),
                ],
            )
        )
        .into_diagnostic()?;
        for codec in &cs.codec_breakdown {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.analyze.btrfs_codec_line",
                    &[
                        ("codec", &pad_display(&codec.codec, 8)),
                        ("comp", &format_bytes(codec.disk_compressed_bytes)),
                        ("uncomp", &format_bytes(codec.uncompressed_bytes)),
                        ("refr", &format_bytes(codec.referenced_bytes)),
                    ],
                )
            )
            .into_diagnostic()?;
        }
    }

    if !output.btrfs_qgroups.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.analyze.btrfs_qgroups_section",
                &[("count", &format_number(output.btrfs_qgroups.len()))],
            )
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "{:<12} {:>12} {:>12} {:>12} {:>12}  {}",
            "QGROUP",
            "RFER",
            "EXCL",
            "MAX_RFER",
            "MAX_EXCL",
            cli_tr("cli.analyze.col_subvol"),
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
        "{}",
        cli_tr_fmt(
            "cli.analyze.large_header",
            &[("size", &format_bytes(large_threshold))],
        )
    )
    .into_diagnostic()?;
    if output.large_files.is_empty() {
        writeln!(out, "{}", cli_tr("cli.analyze.large_empty")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{:>12}  {:>8}  {}",
            cli_tr("cli.analyze.col_size"),
            cli_tr("cli.analyze.col_age"),
            cli_tr("cli.analyze.col_path"),
        )
        .into_diagnostic()?;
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
        writeln!(out, "{}", cli_tr("cli.analyze.hidden_insights_header")).into_diagnostic()?;
        writeln!(
            out,
            "{:>12}  {}  {}",
            cli_tr("cli.analyze.col_size"),
            pad_display(cli_tr("cli.analyze.col_insight"), 24),
            cli_tr("cli.analyze.col_path"),
        )
        .into_diagnostic()?;
        for insight in &output.hidden_space_insights {
            writeln!(
                out,
                "{:>12}  {}  {}",
                format_bytes(insight.size_bytes),
                pad_display(&insight.label, 24),
                insight.path.display()
            )
            .into_diagnostic()?;
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.analyze.hidden_hint", &[("hint", &insight.hint)])
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}

pub(crate) fn write_package_ownership_human(
    out: &mut dyn Write,
    report: &PackageOwnershipReport,
) -> miette::Result<()> {
    let manager = report
        .package_manager
        .as_deref()
        .unwrap_or_else(|| cli_tr("cli.common.unavailable"));
    let total_files_str = cli_tr_plural_fmt(
        "cli.unit.files",
        usize::try_from(report.total_files).unwrap_or(usize::MAX),
        &[("count", &format_number(report.total_files))],
    );
    let pkg_files_str = cli_tr_plural_fmt(
        "cli.unit.files",
        usize::try_from(report.pkg_owned_files).unwrap_or(usize::MAX),
        &[("count", &format_number(report.pkg_owned_files))],
    );
    let unpkg_files_str = cli_tr_plural_fmt(
        "cli.unit.files",
        usize::try_from(report.unpackaged_files).unwrap_or(usize::MAX),
        &[("count", &format_number(report.unpackaged_files))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.analyze.pkg_header",
            &[
                ("root", &report.root.display().to_string()),
                ("mgr", manager),
                ("files", &total_files_str),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.analyze.pkg_packaged",
            &[
                ("files", &pkg_files_str),
                ("bytes", &format_bytes(report.pkg_owned_bytes)),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.analyze.pkg_unpackaged",
            &[
                ("files", &unpkg_files_str),
                ("bytes", &format_bytes(report.unpackaged_bytes)),
            ],
        )
    )
    .into_diagnostic()?;

    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.analyze.pkg_buckets_header",
            &[("count", &format_number(report.top_packages.len()))],
        )
    )
    .into_diagnostic()?;
    if report.top_packages.is_empty() {
        writeln!(out, "{}", cli_tr("cli.analyze.pkg_buckets_empty")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{} {} {:>8} {:>12}",
            pad_display(cli_tr("cli.analyze.col_package"), 28),
            pad_display(cli_tr("cli.analyze.col_manager"), 10),
            cli_tr("cli.analyze.col_files"),
            cli_tr("cli.analyze.col_size"),
        )
        .into_diagnostic()?;
        for pkg in &report.top_packages {
            writeln!(
                out,
                "{} {} {:>8} {:>12}",
                pad_display(&pkg.package_name, 28),
                pad_display(&pkg.manager, 10),
                format_number(pkg.file_count),
                format_bytes(pkg.total_bytes)
            )
            .into_diagnostic()?;
        }
    }

    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.analyze.pkg_unpackaged_header",
            &[("count", &format_number(report.top_unpackaged.len()))],
        )
    )
    .into_diagnostic()?;
    if report.top_unpackaged.is_empty() {
        writeln!(out, "{}", cli_tr("cli.analyze.pkg_unpackaged_empty")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{:>12}  {}",
            cli_tr("cli.analyze.col_size"),
            cli_tr("cli.analyze.col_path"),
        )
        .into_diagnostic()?;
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
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.analyze.note_plain", &[("note", note)])
        )
        .into_diagnostic()?;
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
        let scanned_str = cli_tr_plural_fmt(
            "cli.unit.files",
            usize::try_from(dup.scanned_files).unwrap_or(usize::MAX),
            &[("count", &format_number(dup.scanned_files))],
        );
        let groups_str = cli_tr_plural_fmt(
            "cli.unit.groups",
            dup.groups.len(),
            &[("count", &format_number(dup.groups.len()))],
        );
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.analyze.dupes_header",
                &[
                    ("root", &output.root.display().to_string()),
                    ("min", &format_bytes(min_size_bytes)),
                    ("files", &scanned_str),
                    ("groups", &groups_str),
                    ("wasted", &format_bytes(dup.total_wasted_bytes)),
                ],
            )
        )
        .into_diagnostic()?;

        if dup.groups.is_empty() {
            writeln!(out, "{}", cli_tr("cli.analyze.dupes_empty")).into_diagnostic()?;
        } else {
            for (idx, group) in dup.groups.iter().enumerate() {
                let short_hash: String = group.hash_hex.chars().take(12).collect();
                let group_files_str = cli_tr_plural_fmt(
                    "cli.unit.files",
                    group.paths.len(),
                    &[("count", &format_number(group.paths.len()))],
                );
                writeln!(
                    out,
                    "{}",
                    cli_tr_fmt(
                        "cli.analyze.dupes_group_line",
                        &[
                            ("idx", &idx.to_string()),
                            ("hash", &short_hash),
                            ("size", &format_bytes(group.file_size)),
                            ("wasted", &format_bytes(group.wasted_bytes)),
                            ("files", &group_files_str),
                        ],
                    )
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
                "{}",
                cli_tr_fmt(
                    "cli.analyze.empty_dirs_header",
                    &[("count", &format_number(hygiene.empty_dirs.len()))],
                )
            )
            .into_diagnostic()?;
            if hygiene.empty_dirs.is_empty() {
                writeln!(out, "({})", cli_tr("cli.common.none")).into_diagnostic()?;
            } else {
                for dir in &hygiene.empty_dirs {
                    writeln!(out, "  - {}", dir.display()).into_diagnostic()?;
                }
            }
        }

        if show_broken_symlinks {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.analyze.broken_symlinks_header",
                    &[("count", &format_number(hygiene.broken_symlinks.len()))],
                )
            )
            .into_diagnostic()?;
            if hygiene.broken_symlinks.is_empty() {
                writeln!(out, "({})", cli_tr("cli.common.none")).into_diagnostic()?;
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
        writeln!(out, "{}", cli_tr("cli.analyze.media_cleanup_header")).into_diagnostic()?;
        write_clean_human(out, summary)?;
    }

    if let Some(script_path) = &output.emitted_script {
        if wrote_section {
            writeln!(out).into_diagnostic()?;
        }
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.analyze.emitted_dupes_script",
                &[("path", &script_path.display().to_string())],
            )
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
        "{}",
        cli_tr_fmt(
            "cli.analyze.dedupe_summary_header",
            &[
                ("action", dedupe_action_label(batch.action)),
                (
                    "dry_run",
                    cli_tr(if batch.dry_run {
                        "cli.common.yes"
                    } else {
                        "cli.common.no"
                    }),
                ),
                ("groups", &format_number(batch.groups_processed)),
                ("attempted", &format_number(batch.total_attempted)),
                ("succeeded", &format_number(batch.succeeded_count)),
                (
                    "unsupported",
                    &format_number(batch.skipped_unsupported_count)
                ),
                ("failed", &format_number(batch.failed_count)),
                ("reclaimed", &format_bytes(batch.total_reclaimed_bytes)),
            ],
        )
    )
    .into_diagnostic()?;

    if batch.reports.is_empty() {
        writeln!(out, "{}", cli_tr("cli.analyze.dedupe_empty")).into_diagnostic()?;
        return Ok(());
    }

    for rep in &batch.reports {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.analyze.dedupe_keep",
                &[("path", &rep.keep.display().to_string())],
            )
        )
        .into_diagnostic()?;
        for res in &rep.results {
            let status = cli_tr(if res.dry_run && res.succeeded {
                "cli.analyze.status_dry_run"
            } else if res.succeeded {
                "cli.analyze.status_ok"
            } else if res.skipped_unsupported {
                "cli.analyze.status_skipped"
            } else {
                "cli.analyze.status_failed"
            });
            let err_note = res
                .error
                .as_deref()
                .map(|e| format!(" ({e})"))
                .unwrap_or_default();
            writeln!(
                out,
                "    [{}] {:>10}  {}{}",
                pad_display(status, 7),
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
    let files_str = cli_tr_plural_fmt(
        "cli.unit.files",
        usize::try_from(summary.file_count).unwrap_or(usize::MAX),
        &[("count", &format_number(summary.file_count))],
    );
    let dirs_str = cli_tr_plural_fmt(
        "cli.unit.dirs",
        usize::try_from(summary.dir_count).unwrap_or(usize::MAX),
        &[("count", &format_number(summary.dir_count))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.analyze.snap_saved",
            &[
                ("id", &summary.id),
                ("root", &summary.root_path),
                ("label", summary.label.as_deref().unwrap_or("-")),
                ("size", &format_bytes(summary.total_bytes)),
                ("files", &files_str),
                ("dirs", &dirs_str),
            ],
        )
    )
    .into_diagnostic()?;
    Ok(())
}

fn write_snapshots_list_human(
    out: &mut dyn Write,
    snapshots: &[DiskSnapshotSummary],
) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.analyze.snaps_list_header",
            &[("count", &format_number(snapshots.len()))],
        )
    )
    .into_diagnostic()?;
    if snapshots.is_empty() {
        writeln!(out, "{}", cli_tr("cli.analyze.snaps_empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {:>10} {:>8} {:>8} {} {}",
        pad_display(cli_tr("cli.analyze.col_snap_id"), 24),
        cli_tr("cli.analyze.col_size"),
        cli_tr("cli.analyze.col_files"),
        cli_tr("cli.analyze.col_dirs"),
        pad_display(cli_tr("cli.analyze.col_label"), 16),
        cli_tr("cli.analyze.col_root"),
    )
    .into_diagnostic()?;
    for s in snapshots {
        writeln!(
            out,
            "{} {:>10} {:>8} {:>8} {} {}",
            pad_display(&s.id, 24),
            format_bytes(s.total_bytes),
            format_number(s.file_count),
            format_number(s.dir_count),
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
    writeln!(out, "\n== {title} ({}) ==", format_number(entries.len())).into_diagnostic()?;
    if entries.is_empty() {
        writeln!(out, "({})", cli_tr("cli.common.none")).into_diagnostic()?;
        return Ok(());
    }
    writeln!(
        out,
        "{:>12} {:>12} {:>12} {} {}",
        cli_tr("cli.analyze.col_delta"),
        cli_tr("cli.analyze.col_before"),
        cli_tr("cli.analyze.col_after"),
        pad_display(cli_tr("cli.analyze.col_type"), 4),
        cli_tr("cli.analyze.col_path"),
    )
    .into_diagnostic()?;
    let dir_str = cli_tr("cli.analyze.type_dir");
    let file_str = cli_tr("cli.analyze.type_file");
    for e in entries {
        writeln!(
            out,
            "{:>12} {:>12} {:>12} {} {}",
            format_signed_bytes(e.delta_bytes),
            format_bytes(e.before_bytes),
            format_bytes(e.after_bytes),
            pad_display(if e.is_dir { dir_str } else { file_str }, 4),
            e.relative_path
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn write_snapshot_diff_human(out: &mut dyn Write, diff: &DiskSnapshotDiff) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.analyze.snap_diff_header",
            &[
                ("before", &format_bytes(diff.before_total_bytes)),
                ("after", &format_bytes(diff.after_total_bytes)),
                ("delta", &format_signed_bytes(diff.net_delta_bytes)),
            ],
        )
    )
    .into_diagnostic()?;

    write_diff_section_human(out, cli_tr("cli.analyze.diff_grew"), &diff.top_grew)?;
    write_diff_section_human(out, cli_tr("cli.analyze.diff_shrunk"), &diff.top_shrunk)?;
    write_diff_section_human(out, cli_tr("cli.analyze.diff_added"), &diff.added_paths)?;
    write_diff_section_human(out, cli_tr("cli.analyze.diff_removed"), &diff.removed_paths)?;
    Ok(())
}

fn media_kind_label(kind: MediaKind) -> &'static str {
    match kind {
        MediaKind::Image => cli_tr("cli.analyze.kind_image"),
        MediaKind::Audio => cli_tr("cli.analyze.kind_audio"),
        MediaKind::Video => cli_tr("cli.analyze.kind_video"),
    }
}

fn format_media_item_meta(item: &MediaItem) -> String {
    let mut parts = vec![format_bytes(item.size_bytes)];
    if let (Some(w), Some(h)) = (item.width, item.height) {
        parts.push(format!("{w}x{h}"));
    }
    if item.is_lossless {
        parts.push(cli_tr("cli.analyze.lossless").to_string());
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
    let groups_str = cli_tr_plural_fmt(
        "cli.unit.groups",
        report.groups.len(),
        &[("count", &format_number(report.groups.len()))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.analyze.media_dupes_header",
            &[
                ("root", &root.display().to_string()),
                ("images", &format_number(report.scanned_images)),
                ("audio", &format_number(report.scanned_audio)),
                ("video", &format_number(report.scanned_video)),
                ("hits", &format_number(report.cache_hits)),
                ("groups", &groups_str),
                ("wasted", &format_bytes(report.total_wasted_bytes)),
            ],
        )
    )
    .into_diagnostic()?;

    if report.video_skipped_no_ffmpeg {
        writeln!(out, "{}", cli_tr("cli.analyze.media_no_ffmpeg")).into_diagnostic()?;
    }

    if report.groups.is_empty() {
        writeln!(out, "{}", cli_tr("cli.analyze.media_empty")).into_diagnostic()?;
        return Ok(());
    }

    for (idx, group) in report.groups.iter().enumerate() {
        let items_str = cli_tr_plural_fmt(
            "cli.unit.items",
            group.items.len(),
            &[("count", &format_number(group.items.len()))],
        );
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.analyze.media_group_line",
                &[
                    ("idx", &idx.to_string()),
                    ("kind", media_kind_label(group.kind)),
                    ("key", &group.group_key),
                    ("dist", &group.max_hamming_distance.to_string()),
                    ("wasted", &format_bytes(group.wasted_bytes)),
                    ("items", &items_str),
                ],
            )
        )
        .into_diagnostic()?;
        let badges = compute_group_media_diff_badges(group);
        for (item_idx, item) in group.items.iter().enumerate() {
            let badge = if item.is_recommended_keep {
                cli_tr("cli.analyze.media_keep_badge")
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
    let files_str = cli_tr_plural_fmt(
        "cli.unit.files",
        usize::try_from(report.scanned_files).unwrap_or(usize::MAX),
        &[("count", &format_number(report.scanned_files))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.analyze.broken_header",
            &[
                ("root", &root.display().to_string()),
                ("files", &files_str),
                ("broken", &format_number(report.broken_files.len())),
                ("mismatched", &format_number(report.bad_extensions.len())),
            ],
        )
    )
    .into_diagnostic()?;

    if show_broken_files || !report.broken_files.is_empty() {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.analyze.broken_section",
                &[("count", &format_number(report.broken_files.len()))],
            )
        )
        .into_diagnostic()?;
        if report.broken_files.is_empty() {
            writeln!(out, "({})", cli_tr("cli.common.none")).into_diagnostic()?;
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
            "{}",
            cli_tr_fmt(
                "cli.analyze.mismatched_section",
                &[("count", &format_number(report.bad_extensions.len()))],
            )
        )
        .into_diagnostic()?;
        if report.bad_extensions.is_empty() {
            writeln!(out, "({})", cli_tr("cli.common.none")).into_diagnostic()?;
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
        return Err(CliExitError::usage(
            "invalid_dupes_flags",
            cli_tr("cli.analyze.emit_script_extent_err"),
        )
        .into());
    }
    if action == DedupeAction::Reflink && format == ScriptFormat::Ps1 {
        return Err(CliExitError::usage(
            "invalid_dupes_flags",
            cli_tr("cli.analyze.emit_script_reflink_ps1_err"),
        )
        .into());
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
        Some(DiskColorMode::ByType) => cli_tr("cli.analyze.color_by_type"),
        Some(DiskColorMode::ByAge) => cli_tr("cli.analyze.color_by_age"),
        Some(DiskColorMode::BySize) => cli_tr("cli.analyze.color_by_size"),
        None => "",
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.analyze.top_entries_header",
            &[("top", &format_number(top)), ("color", color_suffix)],
        )
    )
    .into_diagnostic()?;
    let dir_str = cli_tr("cli.analyze.type_dir");
    let file_str = cli_tr("cli.analyze.type_file");
    if tree.children.is_empty() {
        writeln!(out, "{}", cli_tr("cli.analyze.no_children")).into_diagnostic()?;
    } else if !colored_entries.is_empty() {
        writeln!(
            out,
            "{:>12}  {}  {:>8}  {}  {}",
            cli_tr("cli.analyze.col_size"),
            pad_display(cli_tr("cli.analyze.col_type"), 5),
            cli_tr("cli.analyze.col_files"),
            pad_display(cli_tr("cli.analyze.col_tag"), 14),
            cli_tr("cli.analyze.col_path"),
        )
        .into_diagnostic()?;
        for (child, colored) in tree.children.iter().take(top).zip(colored_entries) {
            let kind = if child.is_dir { dir_str } else { file_str };
            let tag = format!("[{}]", translate_colored_tag(&colored.tag));
            writeln!(
                out,
                "{:>12}  {}  {:>8}  {}  {}",
                format_bytes(basis.node_bytes(child)),
                pad_display(kind, 5),
                format_number(child.file_count),
                pad_display(&tag, 14),
                child.path.display()
            )
            .into_diagnostic()?;
        }
    } else {
        writeln!(
            out,
            "{:>12}  {}  {:>8}  {}",
            cli_tr("cli.analyze.col_size"),
            pad_display(cli_tr("cli.analyze.col_type"), 5),
            cli_tr("cli.analyze.col_files"),
            cli_tr("cli.analyze.col_path"),
        )
        .into_diagnostic()?;
        for child in tree.children.iter().take(top) {
            let kind = if child.is_dir { dir_str } else { file_str };
            writeln!(
                out,
                "{:>12}  {}  {:>8}  {}",
                format_bytes(basis.node_bytes(child)),
                pad_display(kind, 5),
                format_number(child.file_count),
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
            "{}",
            cli_tr_fmt(
                "cli.analyze.flat_header",
                &[
                    ("count", &format_number(flat_files.len())),
                    ("basis", basis_label),
                ],
            )
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "{:>12}  {:>12}  {}  {}",
            cli_tr("cli.analyze.col_allocated"),
            cli_tr("cli.analyze.col_apparent"),
            pad_display(cli_tr("cli.analyze.col_ext"), 10),
            cli_tr("cli.analyze.col_path"),
        )
        .into_diagnostic()?;
        for f in flat_files {
            writeln!(
                out,
                "{:>12}  {:>12}  {}  {}",
                format_bytes(f.size_bytes),
                format_bytes(f.apparent_bytes),
                pad_display(&f.extension, 10),
                f.path.display()
            )
            .into_diagnostic()?;
        }
    }

    if !extensions.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.analyze.ext_header",
                &[
                    ("count", &format_number(extensions.len())),
                    ("basis", basis_label),
                ],
            )
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "{} {:>10} {:>12} {:>7}  {}",
            pad_display(cli_tr("cli.analyze.col_ext"), 12),
            cli_tr("cli.analyze.col_files"),
            cli_tr("cli.analyze.col_size"),
            cli_tr("cli.analyze.col_share"),
            cli_tr("cli.analyze.col_category"),
        )
        .into_diagnostic()?;
        for ext in extensions {
            writeln!(
                out,
                "{:<12} {:>10} {:>12} {:>6.1}%  {}",
                ext.extension,
                format_number(ext.file_count),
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
            "{}",
            cli_tr_fmt("cli.analyze.age_mime_header", &[("basis", basis_label)])
        )
        .into_diagnostic()?;
        for cell in age_matrix.iter().take(24) {
            let noun = cli_tr_plural(
                "cli.unit.file_noun",
                usize::try_from(cell.file_count).unwrap_or(usize::MAX),
            );
            writeln!(
                out,
                "  {:04}-{:02}: {:>8} {noun}  {:>12}",
                cell.year,
                cell.month,
                format_number(cell.file_count),
                format_bytes(cell.bytes)
            )
            .into_diagnostic()?;
        }
        for mime in mime_histogram {
            let noun = cli_tr_plural(
                "cli.unit.file_noun",
                usize::try_from(mime.file_count).unwrap_or(usize::MAX),
            );
            writeln!(
                out,
                "  [{:<10}] {:>8} {noun}  {:>12} ({:.1}%)",
                mime.mime_group,
                format_number(mime.file_count),
                format_bytes(mime.bytes),
                mime.ratio * 100.0
            )
            .into_diagnostic()?;
        }
    }
    Ok(())
}
