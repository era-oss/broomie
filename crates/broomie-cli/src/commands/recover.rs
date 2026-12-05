use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use broomie_core::recovery::{
    AuditUndoSession, BadSectorHeatmap, DdrescueOptions, DdrescuePhase, DdrescueSummary,
    DiskImageSummary, DriveEntry, DriveInspection, EmptyTrashSummary, EncryptionStatus,
    LostPartitionCandidate, LostPartitionReport, LostPartitionStatus, MediaCategory,
    Mp4RepairReport, PartitionConfidence, PartitionDiscoverySource, PartitionScheme,
    Recoverability, RecoveryCandidate, RecoveryExportSummary, RecoveryScanConfig,
    RecoveryScanSummary, RecoverySourceKind, ScanCategories, SnapshotEntry, SnapshotInfo,
    SnapshotProvider, TrashItem, TrashPermissionNotice, VirtualTreeNode,
    supported_carving_format_count,
};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent, DeletionMode, RecoverySessionSummary};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::{
    RecoverArgs, RecoverDrivesArgs, RecoverExportArgs, RecoverImageArgs, RecoverPartitionsArgs,
    RecoverRepairMp4Args, RecoverScanArgs, RecoverSessionsSubcommand, RecoverSnapshotsSubcommand,
    RecoverSubcommand, RecoverTrashArgs, RecoverUndoArgs,
};
use crate::commands::daemon::submit_detached_job;
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command};
use crate::output::{format_bytes, pad_display, write_json};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverTrashListOutput {
    pub sessions: Vec<AuditUndoSession>,
    pub items: Vec<TrashItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permission_notices: Vec<TrashPermissionNotice>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverUndoCancelledOutput {
    pub cancelled: bool,
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverSnapshotBrowseOutput {
    pub snapshot_id: String,
    pub rel_path: PathBuf,
    pub entries: Vec<SnapshotEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverScanOutput {
    pub session_id: String,
    pub summary: RecoveryScanSummary,
    pub virtual_tree: Vec<VirtualTreeNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverSessionShowOutput {
    pub session: RecoverySessionSummary,
    pub candidates: Vec<RecoveryCandidate>,
    pub virtual_tree: Vec<VirtualTreeNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverSessionDeletedOutput {
    pub session_id: String,
    pub deleted: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverImageDryRunOutput {
    pub dry_run: bool,
    pub ddrescue: bool,
    pub source_path: PathBuf,
    pub image_path: PathBuf,
    pub map_path: PathBuf,
    pub resume: bool,
    pub force: bool,
    pub allow_unknown_destination: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<DdrescueOptions>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverPartitionsOutput {
    #[serde(flatten)]
    pub report: LostPartitionReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanned_partition_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_result: Option<RecoverScanOutput>,
}

const EXPORT_LOAD_PAGE_SIZE: usize = 500;

fn default_image_map_path(image_path: &Path) -> PathBuf {
    let mut os = image_path.as_os_str().to_os_string();
    os.push(".map");
    PathBuf::from(os)
}

fn default_ddrescue_mapfile_path(image_path: &Path) -> PathBuf {
    let mut os = image_path.as_os_str().to_os_string();
    os.push(".mapfile");
    PathBuf::from(os)
}

fn check_image_overwrite_guard(
    out_path: &Path,
    map_path: Option<&Path>,
    force: bool,
) -> miette::Result<()> {
    if map_path.is_none() && !force && std::fs::symlink_metadata(out_path).is_ok() {
        return Err(miette!(
            "refusing to overwrite existing output image `{}` without --force or --map resume",
            out_path.display()
        ));
    }
    Ok(())
}

fn write_image_dry_run_output(
    plan: &RecoverImageDryRunOutput,
    json: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if json {
        return write_json(out, plan);
    }
    writeln!(
        out,
        "[DRY-RUN] Would create disk image: {} -> {} (map: {}, resume: {}, force: {})",
        plan.source_path.display(),
        plan.image_path.display(),
        plan.map_path.display(),
        plan.resume,
        plan.force,
    )
    .into_diagnostic()?;
    Ok(())
}

pub async fn run_recover_detached(
    args: RecoverArgs,
    standalone: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    run_recover_detached_with_confirm(args, standalone, &ConfirmPolicy::Interactive, out).await
}

async fn run_recover_detached_with_confirm(
    args: RecoverArgs,
    standalone: bool,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        RecoverSubcommand::Scan(scan_args) => {
            let source_path = resolve_cwd_path(scan_args.source)?;
            let categories: Vec<MediaCategory> =
                scan_args.types.into_iter().map(Into::into).collect();
            let label = format!("recover scan {}", source_path.display());
            let cmd = CoreCommand::StartRecoveryScan {
                source_path,
                mode: scan_args.mode.into(),
                categories,
                resume_session_id: scan_args.resume,
                allow_failing_drive: scan_args.allow_failing_drive,
            };
            submit_detached_job(standalone, label, cmd, scan_args.json, out).await
        }
        RecoverSubcommand::Image(img_args) => {
            let source_path = resolve_cwd_path(img_args.source)?;
            let out_path = resolve_cwd_path(img_args.out)?;
            let map_path = img_args.map.map(resolve_cwd_path).transpose()?;

            check_image_overwrite_guard(&out_path, map_path.as_deref(), img_args.force)?;

            if img_args.dry_run {
                let effective_map = map_path.clone().unwrap_or_else(|| {
                    if img_args.ddrescue {
                        default_ddrescue_mapfile_path(&out_path)
                    } else {
                        default_image_map_path(&out_path)
                    }
                });
                let options = img_args.ddrescue.then_some(DdrescueOptions {
                    block_size: img_args.block_size,
                    skip_size: img_args.skip_size,
                    max_retries: img_args.retries,
                    allow_unknown_destination: img_args.allow_unknown_dest,
                });
                let plan = RecoverImageDryRunOutput {
                    dry_run: true,
                    ddrescue: img_args.ddrescue,
                    source_path,
                    image_path: out_path,
                    map_path: effective_map,
                    resume: map_path.is_some(),
                    force: img_args.force,
                    allow_unknown_destination: img_args.allow_unknown_dest,
                    options,
                };
                return write_image_dry_run_output(&plan, img_args.json, out);
            }

            if !img_args.yes {
                let note = if map_path.is_some() {
                    " (resuming with map)"
                } else if img_args.force {
                    " (--force overwrite)"
                } else {
                    ""
                };
                let mode_label = if img_args.ddrescue {
                    "4-phase ddrescue disk image"
                } else {
                    "disk image"
                };
                let prompt = format!(
                    "Create {mode_label} `{}` -> `{}`{note}?",
                    source_path.display(),
                    out_path.display()
                );
                if !confirm.confirm_action(&prompt, "disk image")? {
                    return Err(miette!("disk image aborted by user"));
                }
            }

            let label = format!("recover image {}", source_path.display());
            let cmd = if img_args.ddrescue {
                let mapfile_path =
                    map_path.unwrap_or_else(|| default_ddrescue_mapfile_path(&out_path));
                CoreCommand::CreateDdrescueImage {
                    source_path,
                    image_path: out_path,
                    mapfile_path,
                    options: DdrescueOptions {
                        block_size: img_args.block_size,
                        skip_size: img_args.skip_size,
                        max_retries: img_args.retries,
                        allow_unknown_destination: img_args.allow_unknown_dest,
                    },
                }
            } else {
                CoreCommand::CreateDiskImage {
                    source_path,
                    dest_img_path: out_path,
                    resume_map_path: map_path,
                    allow_unknown_destination: img_args.allow_unknown_dest,
                }
            };
            submit_detached_job(standalone, label, cmd, img_args.json, out).await
        }
        _ => Err(miette!("command does not support --detach")),
    }
}

pub async fn run_recover(
    args: RecoverArgs,
    backend: &Arc<dyn CoreBackend>,
    standalone: bool,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        RecoverSubcommand::Undo(a) => run_undo(a, backend, confirm, out).await,
        RecoverSubcommand::Trash(a) => run_trash(a, backend, confirm, out).await,
        RecoverSubcommand::Snapshots(a) => match a.command {
            RecoverSnapshotsSubcommand::List { json } => {
                run_snapshots_list(json, backend, out).await
            }
            RecoverSnapshotsSubcommand::Browse {
                snapshot_id,
                rel_path,
                json,
            } => run_snapshots_browse(snapshot_id, rel_path, json, backend, out).await,
            RecoverSnapshotsSubcommand::Restore {
                snapshot_id,
                rel_paths,
                dest,
                conflict,
                dry_run,
                yes,
                json,
            } => {
                let dest_dir = resolve_cwd_path(dest)?;
                if !dry_run && !yes {
                    let prompt = format!(
                        "Restore {} path(s) from snapshot `{snapshot_id}` to `{}`?",
                        rel_paths.len(),
                        dest_dir.display()
                    );
                    if !confirm.confirm_action(&prompt, "snapshot restore")? {
                        return Err(miette!("snapshot restore aborted by user"));
                    }
                }
                let events = run_command(
                    backend,
                    CoreCommand::RestoreSnapshotItems {
                        snapshot_id,
                        rel_paths,
                        dest_dir,
                        conflict_policy: conflict.into(),
                        dry_run,
                    },
                )
                .await?;
                let summary = extract_export_completed(events)?;
                if json {
                    return write_json(out, &summary);
                }
                write_export_summary_human(out, &summary, "Snapshot Restore")
            }
        },
        RecoverSubcommand::Drives(a) => run_drives(a, backend, out).await,
        RecoverSubcommand::Scan(a) => {
            if a.detach {
                return run_recover_detached_with_confirm(
                    RecoverArgs {
                        command: RecoverSubcommand::Scan(a),
                    },
                    standalone,
                    confirm,
                    out,
                )
                .await;
            }
            run_scan(a, backend, out).await
        }
        RecoverSubcommand::Export(a) => run_export(a, backend, confirm, out).await,
        RecoverSubcommand::Image(a) => {
            if a.detach {
                return run_recover_detached_with_confirm(
                    RecoverArgs {
                        command: RecoverSubcommand::Image(a),
                    },
                    standalone,
                    confirm,
                    out,
                )
                .await;
            }
            run_image(a, backend, confirm, out).await
        }
        RecoverSubcommand::Partitions(a) => run_partitions(a, backend, out).await,
        RecoverSubcommand::Sessions(a) => match a.command {
            RecoverSessionsSubcommand::List { limit, json } => {
                run_sessions_list(limit, json, backend, out).await
            }
            RecoverSessionsSubcommand::Show {
                session_id,
                category,
                limit,
                json,
            } => {
                run_sessions_show(
                    session_id,
                    category.map(Into::into),
                    limit,
                    json,
                    backend,
                    out,
                )
                .await
            }
            RecoverSessionsSubcommand::Delete {
                session_id,
                dry_run,
                yes,
                json,
            } => run_sessions_delete(session_id, dry_run, yes, json, backend, confirm, out).await,
        },
        RecoverSubcommand::RepairMp4(a) => run_repair_mp4(a, backend, confirm, out).await,
    }
}

async fn fetch_trash_and_undo(
    backend: &Arc<dyn CoreBackend>,
) -> miette::Result<(
    Vec<AuditUndoSession>,
    Vec<TrashItem>,
    Vec<TrashPermissionNotice>,
)> {
    let events = run_command(backend, CoreCommand::ScanTrashAndAuditUndo).await?;
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::TrashUndoReady {
                sessions,
                items,
                permission_notices,
            } => Some((sessions, items, permission_notices)),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit TrashUndoReady event"))
}

fn extract_export_completed(events: Vec<CoreEvent>) -> miette::Result<RecoveryExportSummary> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryExportCompleted(summary) => Some(summary),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit RecoveryExportCompleted event"))
}

fn extract_trash_emptied(events: Vec<CoreEvent>) -> miette::Result<EmptyTrashSummary> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::TrashEmptied(summary) => Some(summary),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit TrashEmptied event"))
}

async fn run_undo(
    args: RecoverUndoArgs,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let (sessions, _items, permission_notices) = fetch_trash_and_undo(backend).await?;
    let target_session = if let Some(ref sid) = args.session {
        sessions
            .iter()
            .find(|s| s.session_id == *sid)
            .cloned()
            .ok_or_else(|| miette!("undo session '{sid}' not found in live Trash"))?
    } else {
        sessions
            .into_iter()
            .next()
            .ok_or_else(|| miette!("no reversible Broomie clean sessions found"))?
    };

    let item_ids: Vec<String> = target_session
        .matched_items
        .iter()
        .map(|i| i.id.clone())
        .collect();
    if item_ids.is_empty() {
        if let Some(notice) = permission_notices.first() {
            return Err(miette!(
                "clean session '{}' cannot match items in {}: {}",
                target_session.session_id,
                notice.path.display(),
                notice.hint
            ));
        }
        return Err(miette!(
            "clean session '{}' has no matched items remaining in Trash",
            target_session.session_id
        ));
    }

    if !args.dry_run && !args.yes {
        let prompt = format!(
            "Undo clean session `{}` ({} item(s), {})?",
            target_session.session_id,
            item_ids.len(),
            format_bytes(target_session.total_bytes)
        );
        if !confirm.confirm_action(&prompt, "recovery undo")? {
            if args.json {
                return write_json(
                    out,
                    &RecoverUndoCancelledOutput {
                        cancelled: true,
                        session_id: target_session.session_id,
                    },
                );
            }
            writeln!(out, "Recovery undo cancelled.").into_diagnostic()?;
            return Ok(());
        }
    }

    let events = run_command(
        backend,
        CoreCommand::RestoreTrashItems {
            item_ids,
            dest_dir: None,
            conflict_policy: broomie_core::recovery::ConflictPolicy::Rename,
            dry_run: args.dry_run,
        },
    )
    .await?;
    let summary = extract_export_completed(events)?;
    if args.json {
        return write_json(out, &summary);
    }
    write_export_summary_human(out, &summary, "1-Click Undo")
}

async fn run_trash(
    args: RecoverTrashArgs,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if args.empty {
        if !args.dry_run && !args.yes {
            let prompt = "Permanently empty OS Trash / Recycle Bin? This permanently deletes all trashed items and cannot be undone.";
            if !confirm.confirm_destructive(prompt, DeletionMode::Permanent)? {
                return Err(miette!("empty trash aborted by user"));
            }
        }
        let events = run_command(
            backend,
            CoreCommand::EmptyTrash {
                dry_run: args.dry_run,
            },
        )
        .await?;
        let summary = extract_trash_emptied(events)?;
        if args.json {
            return write_json(out, &summary);
        }
        return write_empty_trash_summary_human(out, &summary);
    }

    if !args.restore.is_empty() {
        let dest_dir = args.dest.map(resolve_cwd_path).transpose()?;
        if !args.dry_run && !args.yes {
            let dest_note = dest_dir
                .as_ref()
                .map(|d| format!(" to `{}`", d.display()))
                .unwrap_or_default();
            let prompt = format!("Restore {} Trash item(s){dest_note}?", args.restore.len());
            if !confirm.confirm_action(&prompt, "trash restore")? {
                return Err(miette!("trash restore aborted by user"));
            }
        }
        let events = run_command(
            backend,
            CoreCommand::RestoreTrashItems {
                item_ids: args.restore,
                dest_dir,
                conflict_policy: args.conflict.into(),
                dry_run: args.dry_run,
            },
        )
        .await?;
        let summary = extract_export_completed(events)?;
        if args.json {
            return write_json(out, &summary);
        }
        return write_export_summary_human(out, &summary, "Trash Restore");
    }

    let (sessions, mut items, permission_notices) = fetch_trash_and_undo(backend).await?;
    if let Some(ref q) = args.search {
        let needle = q.trim().to_ascii_lowercase();
        if !needle.is_empty() {
            items.retain(|i| {
                i.id.to_ascii_lowercase().contains(&needle)
                    || i.name.to_ascii_lowercase().contains(&needle)
                    || i.trash_path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || i.original_path
                        .as_ref()
                        .is_some_and(|p| p.to_string_lossy().to_ascii_lowercase().contains(&needle))
            });
        }
    }

    if args.json {
        return write_json(
            out,
            &RecoverTrashListOutput {
                sessions,
                items,
                permission_notices,
            },
        );
    }

    for notice in &permission_notices {
        writeln!(out, "Notice ({}): {}", notice.path.display(), notice.hint).into_diagnostic()?;
    }

    writeln!(out, "Reversible Broomie Sessions: {}", sessions.len()).into_diagnostic()?;
    for sess in &sessions {
        writeln!(
            out,
            "  {}  {} item(s)  {}",
            sess.session_id,
            sess.matched_items.len(),
            format_bytes(sess.total_bytes)
        )
        .into_diagnostic()?;
    }
    writeln!(out, "\nOS Trash Items: {}", items.len()).into_diagnostic()?;
    if !items.is_empty() {
        writeln!(
            out,
            "{:<18} {:<24} {:>10} ORIGINAL PATH",
            "ID", "NAME", "SIZE"
        )
        .into_diagnostic()?;
        for item in &items {
            let orig = item
                .original_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "—".to_string());
            writeln!(
                out,
                "{} {} {:>10} {}",
                pad_display(&item.id, 18),
                pad_display(&item.name, 24),
                format_bytes(item.size_bytes),
                orig
            )
            .into_diagnostic()?;
        }
    }
    Ok(())
}

async fn run_snapshots_list(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::ListSnapshots).await?;
    let snapshots: Vec<SnapshotInfo> = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SnapshotsReady(list) => Some(list),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit SnapshotsReady event"))?;

    if json {
        return write_json(out, &snapshots);
    }

    if snapshots.is_empty() {
        writeln!(out, "No read-only snapshots found.").into_diagnostic()?;
        return Ok(());
    }
    writeln!(out, "{:<22} {:<16} {:<18} NAME", "ID", "PROVIDER", "VOLUME").into_diagnostic()?;
    for s in &snapshots {
        writeln!(
            out,
            "{} {:<16} {} {}",
            pad_display(&s.id, 22),
            format_snapshot_provider(s.provider),
            pad_display(&s.volume, 18),
            s.name
        )
        .into_diagnostic()?;
    }
    Ok(())
}

async fn run_snapshots_browse(
    snapshot_id: String,
    rel_path: Option<PathBuf>,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let rel = rel_path.unwrap_or_default();
    let events = run_command(
        backend,
        CoreCommand::BrowseSnapshotDir {
            snapshot_id,
            rel_path: rel,
        },
    )
    .await?;
    let payload = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SnapshotEntriesReady {
                snapshot_id,
                rel_path,
                entries,
            } => Some(RecoverSnapshotBrowseOutput {
                snapshot_id,
                rel_path,
                entries,
            }),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit SnapshotEntriesReady event"))?;

    if json {
        return write_json(out, &payload);
    }

    writeln!(
        out,
        "Snapshot {} ({}): {} entry(ies)",
        payload.snapshot_id,
        if payload.rel_path.as_os_str().is_empty() {
            "/".to_string()
        } else {
            payload.rel_path.display().to_string()
        },
        payload.entries.len()
    )
    .into_diagnostic()?;
    for entry in &payload.entries {
        let kind = if entry.is_dir { "DIR " } else { "FILE" };
        writeln!(
            out,
            "  [{kind}] {:>10}  {}",
            if entry.is_dir {
                "-".to_string()
            } else {
                format_bytes(entry.size_bytes)
            },
            entry.rel_path.display()
        )
        .into_diagnostic()?;
    }
    Ok(())
}

async fn run_drives(
    args: RecoverDrivesArgs,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if let Some(source_path) = args.inspect {
        let source_path = resolve_cwd_path(source_path)?;
        let events =
            run_command(backend, CoreCommand::InspectRecoverySource { source_path }).await?;
        let inspection: DriveInspection = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::DriveInspectionReady(insp) => Some(*insp),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit DriveInspectionReady event"))?;

        if args.json {
            return write_json(out, &inspection);
        }

        writeln!(
            out,
            "Source: {} ({})",
            inspection.drive.device_path.display(),
            format_bytes(inspection.drive.total_bytes)
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "Filesystem: {} | Scheme: {} | Encryption: {}",
            inspection.drive.filesystem.as_deref().unwrap_or("Unknown"),
            format_scheme(inspection.drive.scheme),
            format_encryption(inspection.drive.encryption),
        )
        .into_diagnostic()?;
        if let Some(notice) = &inspection.permission_notice {
            writeln!(
                out,
                "NOTICE: {} ({})",
                notice
                    .access_denied_reason
                    .as_deref()
                    .unwrap_or("permission denied"),
                notice.hint
            )
            .into_diagnostic()?;
        }
        for w in &inspection.warnings {
            writeln!(out, "WARNING: {w}").into_diagnostic()?;
        }
        writeln!(out, "Partitions: {}", inspection.partitions.len()).into_diagnostic()?;
        for p in &inspection.partitions {
            writeln!(
                out,
                "  #{:<2} {} offset={} size={}",
                p.index,
                pad_display(&p.type_name, 24),
                p.start_offset,
                format_bytes(p.size_bytes)
            )
            .into_diagnostic()?;
        }
        return Ok(());
    }

    let events = run_command(backend, CoreCommand::ListRecoveryDrives).await?;
    let drives: Vec<DriveEntry> = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryDrivesReady(list) => Some(list),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit RecoveryDrivesReady event"))?;

    if args.json {
        return write_json(out, &drives);
    }

    if drives.is_empty() {
        writeln!(out, "No drives or volumes detected.").into_diagnostic()?;
        return Ok(());
    }
    writeln!(
        out,
        "{:<14} {:<20} {:>10} {:<10} FLAGS",
        "ID", "DEVICE", "SIZE", "FS"
    )
    .into_diagnostic()?;
    for d in &drives {
        let mut flags = Vec::new();
        if d.is_ssd == Some(true) {
            flags.push("SSD/TRIM");
        }
        if d.is_system_volume {
            flags.push("SYSTEM");
        }
        if !matches!(d.encryption, EncryptionStatus::Unencrypted) {
            flags.push(format_encryption(d.encryption));
        }
        writeln!(
            out,
            "{} {} {:>10} {:<10} {}",
            pad_display(&d.id, 14),
            pad_display(&d.device_path.display().to_string(), 20),
            format_bytes(d.total_bytes),
            d.filesystem.as_deref().unwrap_or("-"),
            flags.join(", ")
        )
        .into_diagnostic()?;
    }
    Ok(())
}

async fn run_scan(
    args: RecoverScanArgs,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let source_path = resolve_cwd_path(args.source)?;
    let categories: Vec<MediaCategory> = args.types.into_iter().map(Into::into).collect();
    let events = run_command(
        backend,
        CoreCommand::StartRecoveryScan {
            source_path,
            mode: args.mode.into(),
            categories,
            resume_session_id: args.resume,
            allow_failing_drive: args.allow_failing_drive,
        },
    )
    .await?;

    let payload = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryScanCompleted {
                session_id,
                summary,
                virtual_tree,
            } => Some(RecoverScanOutput {
                session_id,
                summary: *summary,
                virtual_tree,
            }),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit RecoveryScanCompleted event"))?;

    if args.json {
        return write_json(out, &payload);
    }

    write_scan_summary_human(out, &payload)
}

fn write_scan_summary_human(
    out: &mut dyn Write,
    payload: &RecoverScanOutput,
) -> miette::Result<()> {
    writeln!(
        out,
        "Recovery Scan Session: {} (FS: {}, Scanned: {} / {}, Carver Catalog: {} supported carving formats)",
        payload.session_id,
        payload.summary.filesystem,
        format_bytes(payload.summary.bytes_scanned),
        format_bytes(payload.summary.total_bytes),
        supported_carving_format_count(),
    )
    .into_diagnostic()?;
    for w in &payload.summary.warnings {
        writeln!(out, "WARNING: {w}").into_diagnostic()?;
    }
    writeln!(
        out,
        "Candidates found: {}",
        payload.summary.candidates.len()
    )
    .into_diagnostic()?;
    for c in payload.summary.candidates.iter().take(50) {
        let name = c
            .original_name
            .as_deref()
            .or(c.virtual_path.as_deref())
            .unwrap_or(&c.kind);
        writeln!(
            out,
            "  #{:<5} {} {} {:>10} {}",
            c.id,
            pad_display(name, 24),
            pad_display(&c.kind, 10),
            format_bytes(c.size_bytes),
            format_recoverability(c.recoverability),
        )
        .into_diagnostic()?;
    }
    Ok(())
}

async fn run_export(
    args: RecoverExportArgs,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let dest_dir = resolve_cwd_path(args.dest)?;
    let candidate_ids = if args.ids.is_empty() {
        let mut all_ids = Vec::new();
        let mut offset = 0usize;
        loop {
            let load_events = run_command(
                backend,
                CoreCommand::LoadRecoverySession {
                    session_id: args.session_id.clone(),
                    category: None,
                    recoverability: None,
                    search: None,
                    limit: EXPORT_LOAD_PAGE_SIZE,
                    offset,
                },
            )
            .await?;
            let page_ids: Vec<u64> = load_events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::RecoverySessionLoaded { candidates, .. } => {
                        Some(candidates.into_iter().map(|c| c.id).collect())
                    }
                    _ => None,
                })
                .ok_or_else(|| miette!("backend did not emit RecoverySessionLoaded event"))?;
            let count = page_ids.len();
            all_ids.extend(page_ids);
            if count < EXPORT_LOAD_PAGE_SIZE {
                break;
            }
            offset = offset.saturating_add(EXPORT_LOAD_PAGE_SIZE);
        }
        all_ids
    } else {
        args.ids
    };

    if !args.dry_run && !args.yes {
        let prompt = format!(
            "Export {} recovery candidate(s) from session `{}` to `{}`?",
            candidate_ids.len(),
            args.session_id,
            dest_dir.display()
        );
        if !confirm.confirm_action(&prompt, "recovery export")? {
            return Err(miette!("recovery export aborted by user"));
        }
    }

    let events = run_command(
        backend,
        CoreCommand::ExportRecoveryCandidates {
            session_id: args.session_id,
            candidate_ids,
            dest_dir,
            conflict_policy: args.conflict.into(),
            allow_unknown_destination: args.allow_unknown_dest,
            dry_run: args.dry_run,
        },
    )
    .await?;
    let summary = extract_export_completed(events)?;
    if args.json {
        return write_json(out, &summary);
    }
    write_export_summary_human(out, &summary, "Recovery Export")
}

async fn run_image(
    args: RecoverImageArgs,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let source_path = resolve_cwd_path(args.source)?;
    let out_path = resolve_cwd_path(args.out)?;
    let map_path = args.map.map(resolve_cwd_path).transpose()?;

    check_image_overwrite_guard(&out_path, map_path.as_deref(), args.force)?;

    if args.dry_run {
        let effective_map = map_path.clone().unwrap_or_else(|| {
            if args.ddrescue {
                default_ddrescue_mapfile_path(&out_path)
            } else {
                default_image_map_path(&out_path)
            }
        });
        let options = args.ddrescue.then_some(DdrescueOptions {
            block_size: args.block_size,
            skip_size: args.skip_size,
            max_retries: args.retries,
            allow_unknown_destination: args.allow_unknown_dest,
        });
        let plan = RecoverImageDryRunOutput {
            dry_run: true,
            ddrescue: args.ddrescue,
            source_path,
            image_path: out_path,
            map_path: effective_map,
            resume: map_path.is_some(),
            force: args.force,
            allow_unknown_destination: args.allow_unknown_dest,
            options,
        };
        return write_image_dry_run_output(&plan, args.json, out);
    }

    if !args.yes {
        let note = if map_path.is_some() {
            " (resuming with map)"
        } else if args.force {
            " (--force overwrite)"
        } else {
            ""
        };
        let mode_label = if args.ddrescue {
            "4-phase ddrescue disk image"
        } else {
            "disk image"
        };
        let prompt = format!(
            "Create {mode_label} `{}` -> `{}`{note}?",
            source_path.display(),
            out_path.display()
        );
        if !confirm.confirm_action(&prompt, "disk image")? {
            return Err(miette!("disk image aborted by user"));
        }
    }

    if args.ddrescue {
        let mapfile_path = map_path.unwrap_or_else(|| default_ddrescue_mapfile_path(&out_path));
        let options = DdrescueOptions {
            block_size: args.block_size,
            skip_size: args.skip_size,
            max_retries: args.retries,
            allow_unknown_destination: args.allow_unknown_dest,
        };
        let events = run_command(
            backend,
            CoreCommand::CreateDdrescueImage {
                source_path,
                image_path: out_path,
                mapfile_path,
                options,
            },
        )
        .await?;
        let summary: DdrescueSummary = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::DdrescueCompleted(s) => Some(*s),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit DdrescueCompleted event"))?;

        if args.json {
            return write_json(out, &summary);
        }
        return write_ddrescue_summary_human(out, &summary);
    }

    let events = run_command(
        backend,
        CoreCommand::CreateDiskImage {
            source_path,
            dest_img_path: out_path,
            resume_map_path: map_path,
            allow_unknown_destination: args.allow_unknown_dest,
        },
    )
    .await?;

    let summary: DiskImageSummary = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::DiskImageCompleted(s) => Some(s),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit DiskImageCompleted event"))?;

    if args.json {
        return write_json(out, &summary);
    }

    writeln!(
        out,
        "Disk Image: {} -> {}",
        summary.source_path.display(),
        summary.image_path.display()
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "Map: {} | Written: {} / {} | Bad sectors: {} ({} bytes)",
        summary.map_path.display(),
        format_bytes(summary.bytes_written),
        format_bytes(summary.total_bytes),
        summary.bad_ranges.len(),
        summary.bytes_unreadable,
    )
    .into_diagnostic()?;
    Ok(())
}

fn render_bad_sector_heatmap_bar(heatmap: &BadSectorHeatmap) -> String {
    if heatmap.bins.is_empty() {
        return "(empty)".to_string();
    }
    let mut bar = String::with_capacity(heatmap.bins.len() + 2);
    bar.push('[');
    for bin in &heatmap.bins {
        let ch = if bin.bad_bytes > 0 {
            '-'
        } else if bin.non_scraped_bytes > 0 {
            '/'
        } else if bin.non_trimmed_bytes > 0 {
            '*'
        } else if bin.untried_bytes > 0 && bin.good_bytes == 0 {
            '?'
        } else if bin.good_bytes > 0 {
            '+'
        } else {
            '.'
        };
        bar.push(ch);
    }
    bar.push(']');
    bar
}

fn write_ddrescue_summary_human(
    out: &mut dyn Write,
    summary: &DdrescueSummary,
) -> miette::Result<()> {
    writeln!(
        out,
        "ddrescue Image: {} -> {}",
        summary.source_path.display(),
        summary.image_path.display()
    )
    .into_diagnostic()?;

    let phase_labels = [
        (DdrescuePhase::Copy, "Copy"),
        (DdrescuePhase::Trim, "Trim"),
        (DdrescuePhase::Scrape, "Scrape"),
        (DdrescuePhase::Retry, "Retry"),
    ];
    let phase_chain: Vec<String> = phase_labels
        .iter()
        .map(|(phase, label)| {
            let done = summary.completed || summary.phases_completed.contains(phase);
            let mark = if done { "x" } else { " " };
            format!("[{mark}] {label}")
        })
        .collect();
    writeln!(
        out,
        "Phases: {} (retries: {}, completed: {}, cancelled: {})",
        phase_chain.join(" -> "),
        summary.retries_performed,
        summary.completed,
        summary.cancelled
    )
    .into_diagnostic()?;

    writeln!(out, "Mapfile (GNU): {}", summary.mapfile_path.display()).into_diagnostic()?;
    writeln!(
        out,
        "Rescued: {} / {} | Bad: {} ({} range(s)) | Remaining: non-trimmed={}, non-scraped={}, non-tried={}",
        format_bytes(summary.bytes_rescued),
        format_bytes(summary.total_bytes),
        format_bytes(summary.bytes_bad),
        summary.bad_ranges.len(),
        format_bytes(summary.bytes_non_trimmed),
        format_bytes(summary.bytes_non_scraped),
        format_bytes(summary.bytes_non_tried),
    )
    .into_diagnostic()?;

    let bar = render_bad_sector_heatmap_bar(&summary.heatmap);
    writeln!(
        out,
        "Bad-Sector Heatmap ({} bins):",
        summary.heatmap.bins.len()
    )
    .into_diagnostic()?;
    writeln!(out, "  {bar}").into_diagnostic()?;
    writeln!(
        out,
        "  Legend: [+] Rescued  [-] Bad  [*] Non-trimmed  [/] Non-scraped  [?] Untried"
    )
    .into_diagnostic()?;

    for range in summary.bad_ranges.iter().take(10) {
        writeln!(
            out,
            "  Bad range: offset={} len={}",
            range.offset,
            format_bytes(range.length)
        )
        .into_diagnostic()?;
    }

    Ok(())
}

fn detect_partition_scan_source_kind(source_path: &Path) -> RecoverySourceKind {
    let path_str = source_path.to_string_lossy();
    if path_str.starts_with(r"\\.\") || path_str.starts_with("/dev/") {
        return RecoverySourceKind::Volume;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if let Ok(meta) = std::fs::metadata(source_path)
            && meta.file_type().is_block_device()
        {
            return RecoverySourceKind::Volume;
        }
    }
    RecoverySourceKind::Image
}

async fn run_partitions(
    args: RecoverPartitionsArgs,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let source_path = resolve_cwd_path(args.source)?;
    let events = run_command(
        backend,
        CoreCommand::SearchLostPartitions {
            source_path: source_path.clone(),
        },
    )
    .await?;

    let report: LostPartitionReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::LostPartitionsReady(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit LostPartitionsReady event"))?;

    let (scanned_partition_index, scan_result) = if let Some(target_idx) = args.scan_partition {
        let candidate: &LostPartitionCandidate = report
            .partitions
            .iter()
            .find(|p| p.index == target_idx)
            .ok_or_else(|| {
                let available: Vec<String> = report
                    .partitions
                    .iter()
                    .map(|p| format!("#{}", p.index))
                    .collect();
                miette!(
                    "partition index {target_idx} not found in `{}` (discovered: {})",
                    source_path.display(),
                    if available.is_empty() {
                        "none".to_string()
                    } else {
                        available.join(", ")
                    }
                )
            })?;

        let config = RecoveryScanConfig {
            source_path: source_path.clone(),
            source_kind: detect_partition_scan_source_kind(&source_path),
            mode: args.mode.into(),
            categories: ScanCategories::all(),
            max_candidates: None,
            max_file_size: None,
            include_resident_data: false,
        };
        let scan_events = run_command(
            backend,
            CoreCommand::ScanLostPartition {
                source_path: source_path.clone(),
                partition_offset: candidate.start_offset,
                partition_length: candidate.size_bytes,
                config: Box::new(config),
            },
        )
        .await?;
        let scan_out = scan_events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::RecoveryScanCompleted {
                    session_id,
                    summary,
                    virtual_tree,
                } => Some(RecoverScanOutput {
                    session_id,
                    summary: *summary,
                    virtual_tree,
                }),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit RecoveryScanCompleted event"))?;
        (Some(target_idx), Some(scan_out))
    } else {
        (None, None)
    };

    let output = RecoverPartitionsOutput {
        report,
        scanned_partition_index,
        scan_result,
    };

    if args.json {
        return write_json(out, &output);
    }

    write_partitions_human(out, &output)
}

fn format_discovery_source(src: PartitionDiscoverySource) -> &'static str {
    match src {
        PartitionDiscoverySource::PrimaryGpt => "PrimaryGPT",
        PartitionDiscoverySource::BackupGpt => "BackupGPT",
        PartitionDiscoverySource::Mbr => "MBR",
        PartitionDiscoverySource::FilesystemSignatureScan => "SigScan",
    }
}

fn format_partition_status(status: LostPartitionStatus) -> &'static str {
    match status {
        LostPartitionStatus::Existing => "Existing",
        LostPartitionStatus::DeletedOrLost => "DeletedOrLost",
        LostPartitionStatus::BackupTableRecovered => "BackupRecovered",
    }
}

fn format_partition_confidence(conf: PartitionConfidence) -> &'static str {
    match conf {
        PartitionConfidence::High => "High",
        PartitionConfidence::Medium => "Medium",
        PartitionConfidence::Low => "Low",
    }
}

fn write_partitions_human(
    out: &mut dyn Write,
    output: &RecoverPartitionsOutput,
) -> miette::Result<()> {
    let report = &output.report;
    writeln!(out, "[READ-ONLY] {}", report.read_only_notice).into_diagnostic()?;
    writeln!(
        out,
        "Lost Partition Search: {} (size: {}, sector: {} B, primary: {}, backup_gpt_valid: {})",
        report.source_path.display(),
        format_bytes(report.total_bytes),
        report.sector_size,
        format_scheme(report.primary_scheme),
        report.backup_gpt_valid
    )
    .into_diagnostic()?;

    for w in &report.warnings {
        writeln!(out, "WARNING: {w}").into_diagnostic()?;
    }

    writeln!(out).into_diagnostic()?;
    if report.partitions.is_empty() {
        writeln!(out, "(no partitions discovered)").into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{:<5} {:>12} {:>10} {:<10} {:<16} {:<12} {:<15} CONFIDENCE",
            "INDEX", "OFFSET", "SIZE", "FS", "LABEL", "SOURCE", "STATUS"
        )
        .into_diagnostic()?;
        for p in &report.partitions {
            writeln!(
                out,
                "#{:<4} {:>12} {:>10} {} {} {} {} {}",
                p.index,
                p.start_offset,
                format_bytes(p.size_bytes),
                pad_display(&p.filesystem, 10),
                pad_display(p.label.as_deref().unwrap_or("-"), 16),
                pad_display(format_discovery_source(p.scheme_source), 12),
                pad_display(format_partition_status(p.status), 15),
                format_partition_confidence(p.confidence),
            )
            .into_diagnostic()?;
        }
    }

    if let (Some(idx), Some(scan)) = (output.scanned_partition_index, &output.scan_result) {
        writeln!(out).into_diagnostic()?;
        writeln!(
            out,
            "== Virtual Partition #{} Scan (strictly read-only SliceReadAt) ==",
            idx
        )
        .into_diagnostic()?;
        write_scan_summary_human(out, scan)?;
    }

    Ok(())
}

async fn run_sessions_list(
    limit: usize,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::ListRecoverySessions { limit }).await?;
    let sessions = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoverySessionsReady(list) => Some(list),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit RecoverySessionsReady event"))?;

    if json {
        return write_json(out, &sessions);
    }

    if sessions.is_empty() {
        writeln!(out, "No saved recovery sessions.").into_diagnostic()?;
        return Ok(());
    }
    writeln!(
        out,
        "{:<24} {:<12} {:>10} {:>10} SOURCE",
        "SESSION ID", "STATUS", "CANDIDATES", "SCANNED"
    )
    .into_diagnostic()?;
    for s in &sessions {
        writeln!(
            out,
            "{} {} {:>10} {:>10} {}",
            pad_display(&s.id, 24),
            pad_display(&s.status, 12),
            s.candidate_count,
            format_bytes(s.scanned_bytes),
            s.source_path
        )
        .into_diagnostic()?;
    }
    Ok(())
}

async fn run_sessions_show(
    session_id: String,
    category: Option<MediaCategory>,
    limit: usize,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(
        backend,
        CoreCommand::LoadRecoverySession {
            session_id,
            category,
            recoverability: None,
            search: None,
            limit,
            offset: 0,
        },
    )
    .await?;

    let payload = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoverySessionLoaded {
                session,
                candidates,
                virtual_tree,
            } => Some(RecoverSessionShowOutput {
                session: *session,
                candidates,
                virtual_tree,
            }),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit RecoverySessionLoaded event"))?;

    if json {
        return write_json(out, &payload);
    }

    writeln!(
        out,
        "Session: {} ({}, FS: {}, Mode: {})",
        payload.session.id,
        payload.session.status,
        payload.session.filesystem,
        payload.session.scan_mode
    )
    .into_diagnostic()?;
    writeln!(out, "Candidates shown: {}", payload.candidates.len()).into_diagnostic()?;
    for c in &payload.candidates {
        let name = c
            .original_name
            .as_deref()
            .or(c.virtual_path.as_deref())
            .unwrap_or(&c.kind);
        writeln!(
            out,
            "  #{:<5} {} {} {:>10} {}",
            c.id,
            pad_display(name, 24),
            pad_display(&c.kind, 10),
            format_bytes(c.size_bytes),
            format_recoverability(c.recoverability),
        )
        .into_diagnostic()?;
    }
    Ok(())
}

async fn run_sessions_delete(
    session_id: String,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if dry_run {
        let payload = RecoverSessionDeletedOutput {
            session_id: session_id.clone(),
            deleted: false,
            dry_run: true,
        };
        if json {
            return write_json(out, &payload);
        }
        writeln!(
            out,
            "[DRY-RUN] Would delete recovery session '{session_id}'."
        )
        .into_diagnostic()?;
        return Ok(());
    }

    if !yes {
        let prompt = format!("Delete saved recovery session `{session_id}`?");
        if !confirm.confirm_action(&prompt, "recovery session delete")? {
            return Err(miette!("recovery session delete aborted by user"));
        }
    }

    let events = run_command(backend, CoreCommand::DeleteRecoverySession { session_id }).await?;
    let payload = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoverySessionDeleted {
                session_id,
                deleted,
            } => Some(RecoverSessionDeletedOutput {
                session_id,
                deleted,
                dry_run: false,
            }),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit RecoverySessionDeleted event"))?;

    if json {
        return write_json(out, &payload);
    }

    if payload.deleted {
        writeln!(out, "Deleted recovery session '{}'.", payload.session_id).into_diagnostic()?;
    } else {
        writeln!(out, "Recovery session '{}' not found.", payload.session_id).into_diagnostic()?;
    }
    Ok(())
}

async fn run_repair_mp4(
    args: RecoverRepairMp4Args,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let broken_path = resolve_cwd_path(args.broken)?;
    let reference_path = resolve_cwd_path(args.reference)?;
    let output_path = resolve_cwd_path(args.out)?;

    if !args.dry_run && !args.yes {
        let prompt = format!(
            "Repair broken MP4 `{}` using reference `{}` into `{}`?",
            broken_path.display(),
            reference_path.display(),
            output_path.display()
        );
        if !confirm.confirm_action(&prompt, "MP4 repair")? {
            return Err(miette!("MP4 repair aborted by user"));
        }
    }

    let events = run_command(
        backend,
        CoreCommand::RepairMp4WithReference {
            broken_path,
            reference_path,
            output_path,
            dry_run: args.dry_run,
        },
    )
    .await?;

    let report: Mp4RepairReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::Mp4RepairCompleted(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit Mp4RepairCompleted event"))?;

    if args.json {
        return write_json(out, &report);
    }

    write_mp4_repair_human(out, &report)
}

fn write_mp4_repair_human(out: &mut dyn Write, report: &Mp4RepairReport) -> miette::Result<()> {
    let mode_tag = if report.dry_run { " [DRY-RUN]" } else { "" };
    writeln!(
        out,
        "MP4 Repair{mode_tag}: {} -> {}",
        report.broken_path.display(),
        report.output_path.display()
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Reference: {} ({} track(s))",
        report.reference_path.display(),
        report.reference_tracks
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Samples:   video={} | audio={} | est. duration={:.2}s",
        report.reconstructed_video_samples,
        report.reconstructed_audio_samples,
        report.estimated_duration_secs
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Payload:   mdat offset={} size={} | written={}",
        report.mdat_offset,
        format_bytes(report.mdat_size),
        format_bytes(report.bytes_written)
    )
    .into_diagnostic()?;
    for note in &report.notes {
        writeln!(out, "  Note: {note}").into_diagnostic()?;
    }
    Ok(())
}

fn write_empty_trash_summary_human(
    out: &mut dyn Write,
    summary: &EmptyTrashSummary,
) -> miette::Result<()> {
    for notice in &summary.permission_notices {
        writeln!(out, "Notice ({}): {}", notice.path.display(), notice.hint).into_diagnostic()?;
    }
    if summary.dry_run {
        writeln!(
            out,
            "Dry-run: would permanently delete {} item(s) from OS Trash ({}).",
            summary.items_removed,
            format_bytes(summary.bytes_freed)
        )
        .into_diagnostic()?;
    } else if summary.items_removed == 0 && summary.failed_count == 0 {
        writeln!(out, "OS Trash is already empty.").into_diagnostic()?;
    } else {
        writeln!(
            out,
            "Emptied OS Trash: {} item(s) permanently deleted ({} freed, {} failed).",
            summary.items_removed,
            format_bytes(summary.bytes_freed),
            summary.failed_count
        )
        .into_diagnostic()?;
    }
    for err in &summary.errors {
        writeln!(out, "  ERROR {}: {}", err.path.display(), err.error).into_diagnostic()?;
    }
    Ok(())
}

fn write_export_summary_human(
    out: &mut dyn Write,
    summary: &RecoveryExportSummary,
    title: &str,
) -> miette::Result<()> {
    let mode_tag = if summary.dry_run { " [DRY-RUN]" } else { "" };
    writeln!(
        out,
        "{title}{mode_tag}: requested={} succeeded={} skipped={} failed={} bytes={}",
        summary.total_requested,
        summary.succeeded,
        summary.skipped,
        summary.failed,
        format_bytes(summary.bytes_written),
    )
    .into_diagnostic()?;
    for item in &summary.items {
        let dest = item
            .destination
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "—".to_string());
        let status = if item.error.is_some() {
            "FAILED"
        } else if item.skipped {
            "SKIPPED"
        } else if item.dry_run {
            "WOULD-WRITE"
        } else {
            "RESTORED"
        };
        writeln!(
            out,
            "  [{status}] {} -> {} ({})",
            item.label,
            dest,
            format_bytes(item.bytes_written)
        )
        .into_diagnostic()?;
        if let Some(err) = &item.error {
            writeln!(out, "    error: {err}").into_diagnostic()?;
        }
    }
    Ok(())
}

fn format_snapshot_provider(provider: SnapshotProvider) -> &'static str {
    match provider {
        SnapshotProvider::Snapper => "Snapper",
        SnapshotProvider::Timeshift => "Timeshift",
        SnapshotProvider::Zfs => "ZFS",
        SnapshotProvider::ApfsTimeMachine => "APFS",
        SnapshotProvider::WindowsVss => "VSS",
    }
}

fn format_scheme(scheme: PartitionScheme) -> &'static str {
    match scheme {
        PartitionScheme::Gpt => "GPT",
        PartitionScheme::Mbr => "MBR",
        PartitionScheme::Superfloppy => "Superfloppy",
        PartitionScheme::Unknown => "Unknown",
    }
}

fn format_encryption(status: EncryptionStatus) -> &'static str {
    match status {
        EncryptionStatus::Unencrypted => "Unencrypted",
        EncryptionStatus::Luks { .. } => "LUKS",
        EncryptionStatus::BitLocker => "BitLocker",
        EncryptionStatus::FileVault => "FileVault",
        EncryptionStatus::DmCrypt => "dm-crypt",
        EncryptionStatus::Unknown => "Unknown",
    }
}

fn format_recoverability(rec: Recoverability) -> String {
    match rec {
        Recoverability::High => "High".to_string(),
        Recoverability::Partial { intact_pct } => format!("Partial ({intact_pct}%)"),
        Recoverability::Overwritten => "Overwritten".to_string(),
        Recoverability::TrimSuspected => "TRIM?".to_string(),
        Recoverability::Unverified => "Unverified".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use broomie_core::platform::{PlatformProfile, StandardPaths};
    use broomie_core::recovery::{
        RecoveryCandidate, RecoveryExportSummary, RecoveryTier, ValidationLevel,
    };
    use broomie_core::{BroomieConfig, BroomieError, RecoverySessionSummary};
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::cli::{ConflictPolicyArg, RecoverExportArgs, RecoverImageArgs};

    type RecordedImagePaths = Arc<Mutex<Option<(PathBuf, PathBuf, Option<PathBuf>)>>>;

    struct ExportTestBackend {
        total_candidates: usize,
        omit_session_loaded: bool,
        seen_exported_ids: Arc<Mutex<Vec<u64>>>,
        seen_dest: Arc<Mutex<Option<PathBuf>>>,
        seen_image_paths: RecordedImagePaths,
    }

    impl CoreBackend for ExportTestBackend {
        fn execute<'life0, 'async_trait>(
            &'life0 self,
            cmd: CoreCommand,
            events: mpsc::Sender<CoreEvent>,
            _cancel: CancellationToken,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), BroomieError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            let total = self.total_candidates;
            let omit = self.omit_session_loaded;
            let seen_ids = self.seen_exported_ids.clone();
            let seen_dest = self.seen_dest.clone();
            let seen_image_paths = self.seen_image_paths.clone();
            Box::pin(async move {
                match cmd {
                    CoreCommand::LoadRecoverySession {
                        session_id,
                        limit,
                        offset,
                        ..
                    } => {
                        if omit {
                            return Ok(());
                        }
                        let start = offset.min(total);
                        let end = start.saturating_add(limit).min(total);
                        let candidates = (start..end)
                            .map(|idx| RecoveryCandidate {
                                id: (idx + 1) as u64,
                                tier: RecoveryTier::RawCarving,
                                kind: "PNG".to_string(),
                                category: MediaCategory::Image,
                                extension: "png".to_string(),
                                original_name: Some(format!("file_{idx}.png")),
                                virtual_path: None,
                                offset: (idx as u64) * 4096,
                                extents: Vec::new(),
                                size_bytes: 512,
                                validation: ValidationLevel::Validated,
                                recoverability: Recoverability::High,
                                timestamps: Default::default(),
                                resident_data: None,
                            })
                            .collect();
                        events
                            .send(CoreEvent::RecoverySessionLoaded {
                                session: Box::new(RecoverySessionSummary {
                                    id: session_id,
                                    source_path: "/dev/null".to_string(),
                                    source_kind: "Image".to_string(),
                                    filesystem: "ext4".to_string(),
                                    scan_mode: "UnusedOnly".to_string(),
                                    tier_mask: 1,
                                    total_bytes: 0,
                                    scanned_bytes: 0,
                                    status: "Completed".to_string(),
                                    bad_ranges: Vec::new(),
                                    candidate_count: total as u64,
                                    created_at_ms: 1,
                                    updated_at_ms: 1,
                                }),
                                candidates,
                                virtual_tree: Vec::new(),
                            })
                            .await
                            .map_err(|e| BroomieError::Other(e.to_string()))?;
                    }
                    CoreCommand::ExportRecoveryCandidates {
                        candidate_ids,
                        dest_dir,
                        dry_run,
                        ..
                    } => {
                        let count = candidate_ids.len();
                        if let Ok(mut g) = seen_ids.lock() {
                            *g = candidate_ids;
                        }
                        if let Ok(mut g) = seen_dest.lock() {
                            *g = Some(dest_dir);
                        }
                        events
                            .send(CoreEvent::RecoveryExportCompleted(RecoveryExportSummary {
                                total_requested: count,
                                succeeded: count,
                                skipped: 0,
                                failed: 0,
                                bytes_written: 0,
                                dry_run,
                                items: Vec::new(),
                            }))
                            .await
                            .map_err(|e| BroomieError::Other(e.to_string()))?;
                    }
                    CoreCommand::CreateDiskImage {
                        source_path,
                        dest_img_path,
                        resume_map_path,
                        ..
                    } => {
                        if let Ok(mut g) = seen_image_paths.lock() {
                            *g = Some((
                                source_path.clone(),
                                dest_img_path.clone(),
                                resume_map_path.clone(),
                            ));
                        }
                        events
                            .send(CoreEvent::DiskImageCompleted(DiskImageSummary {
                                source_path,
                                image_path: dest_img_path.clone(),
                                map_path: resume_map_path
                                    .unwrap_or_else(|| default_image_map_path(&dest_img_path)),
                                total_bytes: 4096,
                                bytes_written: 4096,
                                bytes_unreadable: 0,
                                bad_ranges: Vec::new(),
                                completed: true,
                                cancelled: false,
                            }))
                            .await
                            .map_err(|e| BroomieError::Other(e.to_string()))?;
                    }
                    _ => {}
                }
                Ok(())
            })
        }

        fn profile(&self) -> PlatformProfile {
            PlatformProfile::detect()
        }

        fn config(&self) -> BroomieConfig {
            BroomieConfig::default()
        }

        fn paths(&self) -> StandardPaths {
            StandardPaths::for_home(PathBuf::from("/tmp"))
        }
    }

    #[test]
    fn resolve_cwd_path_resolves_relative_and_parent_segments() {
        let cwd = std::env::current_dir().expect("cwd");
        let rel = resolve_cwd_path(PathBuf::from("./out/../final.img")).expect("resolve");
        assert!(rel.is_absolute());
        assert_eq!(rel, cwd.join("final.img"));
    }

    #[tokio::test]
    async fn export_paginates_all_candidates_and_resolves_relative_dest() {
        let seen_ids = Arc::new(Mutex::new(Vec::new()));
        let seen_dest = Arc::new(Mutex::new(None));
        let backend: Arc<dyn CoreBackend> = Arc::new(ExportTestBackend {
            total_candidates: EXPORT_LOAD_PAGE_SIZE + 123,
            omit_session_loaded: false,
            seen_exported_ids: seen_ids.clone(),
            seen_dest: seen_dest.clone(),
            seen_image_paths: Arc::new(Mutex::new(None)),
        });

        let mut out = Vec::new();
        run_export(
            RecoverExportArgs {
                session_id: "sess-1".to_string(),
                dest: PathBuf::from("./relative-export-dest"),
                ids: Vec::new(),
                conflict: ConflictPolicyArg::Rename,
                allow_unknown_dest: false,
                dry_run: false,
                yes: true,
                json: true,
            },
            &backend,
            &ConfirmPolicy::RefuseNonInteractive,
            &mut out,
        )
        .await
        .expect("paginated export");

        let exported = seen_ids.lock().expect("ids").clone();
        assert_eq!(exported.len(), EXPORT_LOAD_PAGE_SIZE + 123);
        assert_eq!(exported.first().copied(), Some(1));
        assert_eq!(
            exported.last().copied(),
            Some((EXPORT_LOAD_PAGE_SIZE + 123) as u64)
        );
        let dest = seen_dest.lock().expect("dest").clone().expect("dest set");
        assert!(dest.is_absolute());
        assert!(dest.ends_with("relative-export-dest"));
    }

    #[tokio::test]
    async fn export_errors_when_recovery_session_loaded_missing() {
        let backend: Arc<dyn CoreBackend> = Arc::new(ExportTestBackend {
            total_candidates: 0,
            omit_session_loaded: true,
            seen_exported_ids: Arc::new(Mutex::new(Vec::new())),
            seen_dest: Arc::new(Mutex::new(None)),
            seen_image_paths: Arc::new(Mutex::new(None)),
        });
        let mut out = Vec::new();
        let err = run_export(
            RecoverExportArgs {
                session_id: "sess-missing".to_string(),
                dest: PathBuf::from("/tmp/export"),
                ids: Vec::new(),
                conflict: ConflictPolicyArg::Rename,
                allow_unknown_dest: false,
                dry_run: true,
                yes: false,
                json: true,
            },
            &backend,
            &ConfirmPolicy::AlwaysYes,
            &mut out,
        )
        .await
        .expect_err("missing RecoverySessionLoaded must fail");
        assert!(err.to_string().contains("RecoverySessionLoaded"));
    }

    #[tokio::test]
    async fn image_overwrite_guard_confirmation_and_dry_run() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let existing_out = tmp.path().join("disk.img");
        std::fs::write(&existing_out, b"existing").expect("write existing");
        let seen_image_paths = Arc::new(Mutex::new(None));
        let backend: Arc<dyn CoreBackend> = Arc::new(ExportTestBackend {
            total_candidates: 0,
            omit_session_loaded: false,
            seen_exported_ids: Arc::new(Mutex::new(Vec::new())),
            seen_dest: Arc::new(Mutex::new(None)),
            seen_image_paths: seen_image_paths.clone(),
        });

        // 1. Existing --out without --map or --force fails
        let mut out = Vec::new();
        let err = run_image(
            RecoverImageArgs {
                source: PathBuf::from("./src.img"),
                out: existing_out.clone(),
                map: None,
                ddrescue: false,
                retries: 2,
                skip_size: 65_536,
                block_size: 65_536,
                allow_unknown_dest: false,
                force: false,
                dry_run: false,
                yes: true,
                detach: false,
                json: false,
            },
            &backend,
            &ConfirmPolicy::AlwaysYes,
            &mut out,
        )
        .await
        .expect_err("existing --out without --force or --map must fail");
        assert!(err.to_string().contains("refusing to overwrite"));

        // 2. Non-interactive without --yes or --dry-run refuses even with --force
        let fresh_out = tmp.path().join("fresh.img");
        let err_confirm = run_image(
            RecoverImageArgs {
                source: PathBuf::from("./src.img"),
                out: fresh_out.clone(),
                map: None,
                ddrescue: false,
                retries: 2,
                skip_size: 65_536,
                block_size: 65_536,
                allow_unknown_dest: false,
                force: false,
                dry_run: false,
                yes: false,
                detach: false,
                json: false,
            },
            &backend,
            &ConfirmPolicy::RefuseNonInteractive,
            &mut out,
        )
        .await
        .expect_err("non-interactive without --yes must refuse");
        assert!(err_confirm.to_string().contains("refusing non-interactive"));

        // 3. --dry-run succeeds without dispatching CreateDiskImage
        let mut dry_out = Vec::new();
        run_image(
            RecoverImageArgs {
                source: PathBuf::from("./src.img"),
                out: fresh_out.clone(),
                map: None,
                ddrescue: false,
                retries: 2,
                skip_size: 65_536,
                block_size: 65_536,
                allow_unknown_dest: false,
                force: false,
                dry_run: true,
                yes: false,
                detach: false,
                json: true,
            },
            &backend,
            &ConfirmPolicy::RefuseNonInteractive,
            &mut dry_out,
        )
        .await
        .expect("dry-run image");
        let dry_val: serde_json::Value = serde_json::from_slice(&dry_out).expect("dry json");
        assert_eq!(dry_val["dry_run"], true);
        assert!(seen_image_paths.lock().expect("lock").is_none());

        // 4. --map resume allows existing --out and resolves relative paths
        let mut resume_out = Vec::new();
        run_image(
            RecoverImageArgs {
                source: PathBuf::from("./src.img"),
                out: existing_out.clone(),
                map: Some(PathBuf::from("./resume.map")),
                ddrescue: false,
                retries: 2,
                skip_size: 65_536,
                block_size: 65_536,
                allow_unknown_dest: false,
                force: false,
                dry_run: false,
                yes: true,
                detach: false,
                json: true,
            },
            &backend,
            &ConfirmPolicy::RefuseNonInteractive,
            &mut resume_out,
        )
        .await
        .expect("resume image");
        let (src, dst, map) = seen_image_paths
            .lock()
            .expect("lock")
            .clone()
            .expect("CreateDiskImage dispatched");
        assert!(src.is_absolute());
        assert_eq!(dst, existing_out);
        assert!(map.expect("map").is_absolute());
    }
}
