use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::recovery::{
    AuditUndoSession, DiskImageSummary, DriveEntry, DriveInspection, EncryptionStatus,
    MediaCategory, PartitionScheme, Recoverability, RecoveryCandidate, RecoveryExportSummary,
    RecoveryScanSummary, SnapshotEntry, SnapshotInfo, SnapshotProvider, TrashItem, VirtualTreeNode,
};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent, RecoverySessionSummary};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::{
    RecoverArgs, RecoverDrivesArgs, RecoverExportArgs, RecoverImageArgs, RecoverScanArgs,
    RecoverSessionsSubcommand, RecoverSnapshotsSubcommand, RecoverSubcommand, RecoverTrashArgs,
    RecoverUndoArgs,
};
use crate::commands::daemon::submit_detached_job;
use crate::commands::{ConfirmPolicy, run_command};
use crate::output::{format_bytes, truncate, write_json};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverTrashListOutput {
    pub sessions: Vec<AuditUndoSession>,
    pub items: Vec<TrashItem>,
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
}

pub async fn run_recover_detached(
    args: RecoverArgs,
    standalone: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        RecoverSubcommand::Scan(scan_args) => {
            let categories: Vec<MediaCategory> =
                scan_args.types.into_iter().map(Into::into).collect();
            let label = format!("recover scan {}", scan_args.source.display());
            let cmd = CoreCommand::StartRecoveryScan {
                source_path: scan_args.source,
                mode: scan_args.mode.into(),
                categories,
                resume_session_id: scan_args.resume,
            };
            submit_detached_job(standalone, label, cmd, scan_args.json, out).await
        }
        RecoverSubcommand::Image(img_args) => {
            let label = format!("recover image {}", img_args.source.display());
            let cmd = CoreCommand::CreateDiskImage {
                source_path: img_args.source,
                dest_img_path: img_args.out,
                resume_map_path: img_args.map,
                allow_unknown_destination: img_args.allow_unknown_dest,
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
        RecoverSubcommand::Trash(a) => run_trash(a, backend, out).await,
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
                json,
            } => {
                let events = run_command(
                    backend,
                    CoreCommand::RestoreSnapshotItems {
                        snapshot_id,
                        rel_paths,
                        dest_dir: dest,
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
                return run_recover_detached(
                    RecoverArgs {
                        command: RecoverSubcommand::Scan(a),
                    },
                    standalone,
                    out,
                )
                .await;
            }
            run_scan(a, backend, out).await
        }
        RecoverSubcommand::Export(a) => run_export(a, backend, out).await,
        RecoverSubcommand::Image(a) => {
            if a.detach {
                return run_recover_detached(
                    RecoverArgs {
                        command: RecoverSubcommand::Image(a),
                    },
                    standalone,
                    out,
                )
                .await;
            }
            run_image(a, backend, out).await
        }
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
            RecoverSessionsSubcommand::Delete { session_id, json } => {
                run_sessions_delete(session_id, json, backend, out).await
            }
        },
    }
}

async fn fetch_trash_and_undo(
    backend: &Arc<dyn CoreBackend>,
) -> miette::Result<(Vec<AuditUndoSession>, Vec<TrashItem>)> {
    let events = run_command(backend, CoreCommand::ScanTrashAndAuditUndo).await?;
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::TrashUndoReady { sessions, items } => Some((sessions, items)),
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

async fn run_undo(
    args: RecoverUndoArgs,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let (sessions, _items) = fetch_trash_and_undo(backend).await?;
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
    out: &mut dyn Write,
) -> miette::Result<()> {
    if !args.restore.is_empty() {
        let events = run_command(
            backend,
            CoreCommand::RestoreTrashItems {
                item_ids: args.restore,
                dest_dir: args.dest,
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

    let (sessions, mut items) = fetch_trash_and_undo(backend).await?;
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
        return write_json(out, &RecoverTrashListOutput { sessions, items });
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
                "{:<18} {:<24} {:>10} {}",
                truncate(&item.id, 18),
                truncate(&item.name, 24),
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
            "{:<22} {:<16} {:<18} {}",
            truncate(&s.id, 22),
            format_snapshot_provider(s.provider),
            truncate(&s.volume, 18),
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
        let events =
            run_command(backend, CoreCommand::InspectRecoverySource { source_path }).await?;
        let inspection: DriveInspection = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::DriveInspectionReady(insp) => Some(insp),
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
        for w in &inspection.warnings {
            writeln!(out, "WARNING: {w}").into_diagnostic()?;
        }
        writeln!(out, "Partitions: {}", inspection.partitions.len()).into_diagnostic()?;
        for p in &inspection.partitions {
            writeln!(
                out,
                "  #{:<2} {:<24} offset={} size={}",
                p.index,
                truncate(&p.type_name, 24),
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
            "{:<14} {:<20} {:>10} {:<10} {}",
            truncate(&d.id, 14),
            truncate(&d.device_path.display().to_string(), 20),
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
    let categories: Vec<MediaCategory> = args.types.into_iter().map(Into::into).collect();
    let events = run_command(
        backend,
        CoreCommand::StartRecoveryScan {
            source_path: args.source,
            mode: args.mode.into(),
            categories,
            resume_session_id: args.resume,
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
                summary,
                virtual_tree,
            }),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit RecoveryScanCompleted event"))?;

    if args.json {
        return write_json(out, &payload);
    }

    writeln!(
        out,
        "Recovery Scan Session: {} (FS: {}, Scanned: {} / {})",
        payload.session_id,
        payload.summary.filesystem,
        format_bytes(payload.summary.bytes_scanned),
        format_bytes(payload.summary.total_bytes),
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
            "  #{:<5} {:<24} {:<10} {:>10} {}",
            c.id,
            truncate(name, 24),
            truncate(&c.kind, 10),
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
    out: &mut dyn Write,
) -> miette::Result<()> {
    let candidate_ids = if args.ids.is_empty() {
        let load_events = run_command(
            backend,
            CoreCommand::LoadRecoverySession {
                session_id: args.session_id.clone(),
                category: None,
                recoverability: None,
                search: None,
                limit: 10_000,
                offset: 0,
            },
        )
        .await?;
        load_events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::RecoverySessionLoaded { candidates, .. } => {
                    Some(candidates.into_iter().map(|c| c.id).collect::<Vec<_>>())
                }
                _ => None,
            })
            .unwrap_or_default()
    } else {
        args.ids
    };

    let events = run_command(
        backend,
        CoreCommand::ExportRecoveryCandidates {
            session_id: args.session_id,
            candidate_ids,
            dest_dir: args.dest,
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
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(
        backend,
        CoreCommand::CreateDiskImage {
            source_path: args.source,
            dest_img_path: args.out,
            resume_map_path: args.map,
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
            "{:<24} {:<12} {:>10} {:>10} {}",
            truncate(&s.id, 24),
            truncate(&s.status, 12),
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
                session,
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
            "  #{:<5} {:<24} {:<10} {:>10} {}",
            c.id,
            truncate(name, 24),
            truncate(&c.kind, 10),
            format_bytes(c.size_bytes),
            format_recoverability(c.recoverability),
        )
        .into_diagnostic()?;
    }
    Ok(())
}

async fn run_sessions_delete(
    session_id: String,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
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
