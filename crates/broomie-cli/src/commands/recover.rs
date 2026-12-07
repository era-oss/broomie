use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use broomie_core::recovery::{
    AcrStitchOptions, AcrStitchReport, AuditUndoSession, BadSectorHeatmap, DdrescueOptions,
    DdrescuePhase, DdrescueSummary, DiskImageSummary, DriveEntry, DriveInspection,
    EmptyTrashSummary, EncryptedContainerKind, EncryptionStatus, KeywordSearchRequest,
    LostPartitionCandidate, LostPartitionReport, LostPartitionStatus, MacbTimelineReport,
    MediaCategory, Mp4RepairReport, PartitionConfidence, PartitionDiscoverySource, PartitionScheme,
    Recoverability, RecoveryCandidate, RecoveryExportSummary, RecoveryScanConfig,
    RecoveryScanSummary, RecoverySourceKind, ScanCategories, ScanMode, SecretRecoveryKey,
    SnapperChangeKind, SnapperDiffReport, SnapperRollbackResult, SnapshotEntry, SnapshotInfo,
    SnapshotProvider, TrashItem, TrashPermissionNotice, UnlockCredential, UnlockVolumeInfo,
    VirtualRaidConfig, VirtualRaidInspection, VirtualRaidMemberSpec, VirtualTreeNode,
    supported_carving_format_count,
};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent, DeletionMode, RecoverySessionSummary};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::cli::{
    RecoverAcrStitchArgs, RecoverArgs, RecoverDrivesArgs, RecoverExportArgs, RecoverImageArgs,
    RecoverMacbArgs, RecoverPartitionsArgs, RecoverRaidScanArgs, RecoverRepairMp4Args,
    RecoverScanArgs, RecoverSearchArgs, RecoverSessionsSubcommand, RecoverSnapperSubcommand,
    RecoverSnapshotsSubcommand, RecoverSubcommand, RecoverTrashArgs, RecoverUndoArgs,
    RecoverUnlockArgs,
};
use crate::commands::daemon::submit_detached_job;
use crate::commands::{ConfirmPolicy, PasswordPolicy, resolve_cwd_path, run_command};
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverMacbOutput {
    pub report: MacbTimelineReport,
    pub mactime_csv: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverUnlockOutput {
    pub session_id: String,
    pub info: UnlockVolumeInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_result: Option<RecoverScanOutput>,
    #[serde(default)]
    pub session_closed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverRaidScanOutput {
    pub session_id: String,
    pub inspection: VirtualRaidInspection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_result: Option<RecoverScanOutput>,
}

const EXPORT_LOAD_PAGE_SIZE: usize = 500;

fn resolve_recovery_source_path(path: PathBuf) -> miette::Result<PathBuf> {
    if let Some(s) = path.to_str()
        && (s.starts_with("unlocked://")
            || s.starts_with("raid://")
            || s.starts_with("virtual://")
            || s.starts_with("/dev/")
            || s.starts_with(r"\\.\")
            || s.starts_with(r"\\?\"))
    {
        return Ok(path);
    }
    resolve_cwd_path(path)
}

fn build_ddrescue_options(img_args: &RecoverImageArgs) -> miette::Result<DdrescueOptions> {
    if let Some(ref marker) = img_args.fill_mode
        && marker.is_empty()
    {
        return Err(miette!("--fill-mode marker must not be empty"));
    }
    let domain_mapfile_path = img_args
        .domain_map
        .clone()
        .map(resolve_cwd_path)
        .transpose()?;
    Ok(DdrescueOptions {
        block_size: img_args.block_size,
        skip_size: img_args.skip_size,
        max_retries: img_args.retries,
        allow_unknown_destination: img_args.allow_unknown_dest,
        domain_mapfile_path,
        use_allocated_domain_from_fs: img_args.allocated_only,
        fill_mode_marker: img_args.fill_mode.clone(),
        thermal_pause_celsius: img_args.thermal_pause.or(Some(55)),
        thermal_resume_celsius: img_args.thermal_resume.or(Some(48)),
    })
}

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

struct PreparedImageRequest {
    is_ddrescue: bool,
    source_path: PathBuf,
    out_path: PathBuf,
    map_path: Option<PathBuf>,
    ddrescue_options: Option<DdrescueOptions>,
}

fn prepare_image_request(
    img_args: &RecoverImageArgs,
    force_ddrescue: bool,
) -> miette::Result<PreparedImageRequest> {
    let is_ddrescue = force_ddrescue
        || img_args.ddrescue
        || img_args.domain_map.is_some()
        || img_args.allocated_only
        || img_args.fill_mode.is_some()
        || img_args.thermal_pause.is_some()
        || img_args.thermal_resume.is_some();
    let source_path = resolve_recovery_source_path(img_args.source.clone())?;
    let out_path = resolve_cwd_path(img_args.out.clone())?;
    let map_path = img_args.map.clone().map(resolve_cwd_path).transpose()?;

    check_image_overwrite_guard(&out_path, map_path.as_deref(), img_args.force)?;
    let ddrescue_options = is_ddrescue
        .then(|| build_ddrescue_options(img_args))
        .transpose()?;

    Ok(PreparedImageRequest {
        is_ddrescue,
        source_path,
        out_path,
        map_path,
        ddrescue_options,
    })
}

fn image_dry_run_plan(
    req: &PreparedImageRequest,
    img_args: &RecoverImageArgs,
) -> RecoverImageDryRunOutput {
    let effective_map = req.map_path.clone().unwrap_or_else(|| {
        if req.is_ddrescue {
            default_ddrescue_mapfile_path(&req.out_path)
        } else {
            default_image_map_path(&req.out_path)
        }
    });
    RecoverImageDryRunOutput {
        dry_run: true,
        ddrescue: req.is_ddrescue,
        source_path: req.source_path.clone(),
        image_path: req.out_path.clone(),
        map_path: effective_map,
        resume: req.map_path.is_some(),
        force: img_args.force,
        allow_unknown_destination: img_args.allow_unknown_dest,
        options: req.ddrescue_options.clone(),
    }
}

fn confirm_image_creation(
    req: &PreparedImageRequest,
    img_args: &RecoverImageArgs,
    confirm: &ConfirmPolicy,
) -> miette::Result<()> {
    if img_args.yes {
        return Ok(());
    }
    let note = if req.map_path.is_some() {
        " (resuming with map)"
    } else if img_args.force {
        " (--force overwrite)"
    } else {
        ""
    };
    let mode_label = if req.is_ddrescue {
        "4-phase ddrescue disk image"
    } else {
        "disk image"
    };
    let prompt = format!(
        "Create {mode_label} `{}` -> `{}`{note}?",
        req.source_path.display(),
        req.out_path.display()
    );
    if !confirm.confirm_action(&prompt, "disk image")? {
        return Err(miette!("disk image aborted by user"));
    }
    Ok(())
}

fn build_detached_image_command(
    img_args: &RecoverImageArgs,
    force_ddrescue: bool,
) -> miette::Result<(PreparedImageRequest, Option<CoreCommand>)> {
    let req = prepare_image_request(img_args, force_ddrescue)?;
    if img_args.dry_run {
        return Ok((req, None));
    }
    let cmd = if req.is_ddrescue {
        let mapfile_path = req
            .map_path
            .clone()
            .unwrap_or_else(|| default_ddrescue_mapfile_path(&req.out_path));
        CoreCommand::CreateDdrescueImage {
            source_path: req.source_path.clone(),
            image_path: req.out_path.clone(),
            mapfile_path,
            options: req
                .ddrescue_options
                .clone()
                .ok_or_else(|| miette!("missing ddrescue options"))?,
        }
    } else {
        CoreCommand::CreateDiskImage {
            source_path: req.source_path.clone(),
            dest_img_path: req.out_path.clone(),
            resume_map_path: req.map_path.clone(),
            allow_unknown_destination: img_args.allow_unknown_dest,
        }
    };
    Ok((req, Some(cmd)))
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
            let source_path = resolve_recovery_source_path(scan_args.source)?;
            let categories: Vec<MediaCategory> =
                scan_args.types.into_iter().map(Into::into).collect();
            let label = format!("recover scan {}", source_path.display());
            let cmd = CoreCommand::StartRecoveryScan {
                source_path,
                mode: scan_args.mode.into(),
                categories,
                resume_session_id: scan_args.resume,
                allow_failing_drive: scan_args.allow_failing_drive,
                unlocked_session_id: scan_args.unlocked_session,
                nsrl_skip_known_good: None,
            };
            submit_detached_job(standalone, label, cmd, scan_args.json, out).await
        }
        RecoverSubcommand::Image(img_args) => {
            let (req, cmd_opt) = build_detached_image_command(&img_args, false)?;
            let Some(cmd) = cmd_opt else {
                let plan = image_dry_run_plan(&req, &img_args);
                return write_image_dry_run_output(&plan, img_args.json, out);
            };
            confirm_image_creation(&req, &img_args, confirm)?;
            let label = format!("recover image {}", req.source_path.display());
            submit_detached_job(standalone, label, cmd, img_args.json, out).await
        }
        RecoverSubcommand::Ddrescue(img_args) => {
            let (req, cmd_opt) = build_detached_image_command(&img_args, true)?;
            let Some(cmd) = cmd_opt else {
                let plan = image_dry_run_plan(&req, &img_args);
                return write_image_dry_run_output(&plan, img_args.json, out);
            };
            confirm_image_creation(&req, &img_args, confirm)?;
            let label = format!("recover ddrescue {}", req.source_path.display());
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
    password: &PasswordPolicy,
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
        RecoverSubcommand::Ddrescue(mut a) => {
            a.ddrescue = true;
            if a.detach {
                return run_recover_detached_with_confirm(
                    RecoverArgs {
                        command: RecoverSubcommand::Ddrescue(a),
                    },
                    standalone,
                    confirm,
                    out,
                )
                .await;
            }
            run_image(a, backend, confirm, out).await
        }
        RecoverSubcommand::Macb(a) => run_macb(a, backend, out).await,
        RecoverSubcommand::Search(a) => run_search(a, backend, out).await,
        RecoverSubcommand::Snapper(a) => run_snapper(a.command, backend, confirm, out).await,
        RecoverSubcommand::Unlock(a) => run_unlock(a, backend, password, out).await,
        RecoverSubcommand::AcrStitch(a) => run_acr_stitch(a, backend, confirm, out).await,
        RecoverSubcommand::RaidScan(a) => run_raid_scan(a, backend, out).await,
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
        let source_path = resolve_recovery_source_path(source_path)?;
        let events = run_command(
            backend,
            CoreCommand::InspectRecoverySource {
                source_path,
                unlocked_session_id: args.unlocked_session,
            },
        )
        .await?;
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
    let source_path = resolve_recovery_source_path(args.source)?;
    let categories: Vec<MediaCategory> = args.types.into_iter().map(Into::into).collect();
    let events = run_command(
        backend,
        CoreCommand::StartRecoveryScan {
            source_path,
            mode: args.mode.into(),
            categories,
            resume_session_id: args.resume,
            allow_failing_drive: args.allow_failing_drive,
            unlocked_session_id: args.unlocked_session,
            nsrl_skip_known_good: None,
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
            unlocked_session_id: args.unlocked_session,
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
    let req = prepare_image_request(&args, false)?;
    if args.dry_run {
        let plan = image_dry_run_plan(&req, &args);
        return write_image_dry_run_output(&plan, args.json, out);
    }
    confirm_image_creation(&req, &args, confirm)?;

    if req.is_ddrescue {
        let mapfile_path = req
            .map_path
            .unwrap_or_else(|| default_ddrescue_mapfile_path(&req.out_path));
        let options = req
            .ddrescue_options
            .ok_or_else(|| miette!("missing ddrescue options"))?;
        let events = run_command(
            backend,
            CoreCommand::CreateDdrescueImage {
                source_path: req.source_path,
                image_path: req.out_path,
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
            source_path: req.source_path,
            dest_img_path: req.out_path,
            resume_map_path: req.map_path,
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
    let source_path = resolve_recovery_source_path(args.source)?;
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
                unlocked_session_id: args.unlocked_session,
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
        CoreCommand::RepairMp4Streaming {
            broken_path,
            reference_path,
            output_path,
            strategy: args.strategy.into(),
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

async fn run_macb(
    args: RecoverMacbArgs,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let treat_as_source = args.unlocked_session.is_some()
        || args.source.starts_with("unlocked://")
        || args.source.starts_with("raid://")
        || std::fs::symlink_metadata(&args.source).is_ok();

    let session_id = if treat_as_source {
        let source_path = resolve_recovery_source_path(PathBuf::from(&args.source))?;
        let scan_events = run_command(
            backend,
            CoreCommand::StartRecoveryScan {
                source_path,
                mode: ScanMode::UnusedOnly,
                categories: Vec::new(),
                resume_session_id: None,
                allow_failing_drive: args.allow_failing_drive,
                unlocked_session_id: args.unlocked_session,
                nsrl_skip_known_good: None,
            },
        )
        .await?;
        scan_events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::RecoveryScanCompleted { session_id, .. } => Some(session_id),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit RecoveryScanCompleted event"))?
    } else {
        args.source
    };

    let events = run_command(
        backend,
        CoreCommand::BuildRecoveryMacbTimeline {
            session_id,
            cluster_window_secs: args.cluster_window_secs,
        },
    )
    .await?;
    let (report, mactime_csv) = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryMacbTimelineReady {
                report,
                mactime_csv,
            } => Some((*report, mactime_csv)),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit RecoveryMacbTimelineReady event"))?;

    if args.json {
        return write_json(
            out,
            &RecoverMacbOutput {
                report,
                mactime_csv,
            },
        );
    }
    if args.csv {
        write!(out, "{mactime_csv}").into_diagnostic()?;
        return Ok(());
    }
    write_macb_human(out, &report)
}

fn write_macb_human(out: &mut dyn Write, report: &MacbTimelineReport) -> miette::Result<()> {
    writeln!(
        out,
        "Forensic MACB Timeline: {} event(s), {} cluster(s) (window: {}s)",
        report.total_events,
        report.clusters.len(),
        report.cluster_window_secs
    )
    .into_diagnostic()?;
    if report.entries.is_empty() {
        writeln!(out, "(no timestamped recovery entries)").into_diagnostic()?;
        return Ok(());
    }
    writeln!(
        out,
        "\n{:<22} {:<6} {:>10} {:<16} PATH",
        "TIMESTAMP (UTC)", "MACB", "SIZE", "KIND"
    )
    .into_diagnostic()?;
    for e in report.entries.iter().take(100) {
        writeln!(
            out,
            "{:<22} {:<6} {:>10} {} {}",
            e.timestamp.format("%Y-%m-%d %H:%M:%S"),
            e.event_flags,
            format_bytes(e.size_bytes),
            pad_display(&e.kind_label, 16),
            e.virtual_path
        )
        .into_diagnostic()?;
    }
    Ok(())
}

async fn run_search(
    args: RecoverSearchArgs,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if args.patterns.is_empty() || args.patterns.iter().all(|p| p.is_empty()) {
        return Err(miette!("at least one non-empty --pattern must be provided"));
    }
    let source_path = resolve_recovery_source_path(args.source)?;
    let events = run_command(
        backend,
        CoreCommand::SearchUnallocatedKeywords {
            source_path,
            request: KeywordSearchRequest {
                patterns: args.patterns,
                is_regex: args.regex,
                case_insensitive: args.ignore_case,
                context_bytes: args.context_bytes,
                max_hits: args.max_hits,
            },
            use_free_map: !args.raw,
            unlocked_session_id: args.unlocked_session,
        },
    )
    .await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::UnallocatedKeywordSearchReady(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit UnallocatedKeywordSearchReady event"))?;

    if args.json {
        return write_json(out, &report);
    }

    writeln!(
        out,
        "Keyword Search: scanned {} | hits: {} (truncated: {}, cancelled: {})",
        format_bytes(report.bytes_searched),
        report.hits.len(),
        report.truncated,
        report.cancelled
    )
    .into_diagnostic()?;
    for hit in &report.hits {
        let zone = if hit.is_unallocated { "unalloc" } else { "raw" };
        writeln!(
            out,
            "  @0x{:x} [{}] pattern='{}' match='{}' preview='{}'",
            hit.offset, zone, hit.pattern, hit.matched_text, hit.context_preview
        )
        .into_diagnostic()?;
    }
    Ok(())
}

async fn run_snapper(
    cmd: RecoverSnapperSubcommand,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match cmd {
        RecoverSnapperSubcommand::Diff {
            config,
            pre_id,
            post_id,
            json,
        } => {
            let events = run_command(
                backend,
                CoreCommand::DiffSnapperSnapshots {
                    config_name: config,
                    pre_id,
                    post_id,
                },
            )
            .await?;
            let report: SnapperDiffReport = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::SnapperDiffReady(r) => Some(*r),
                    _ => None,
                })
                .ok_or_else(|| miette!("backend did not emit SnapperDiffReady event"))?;
            if json {
                return write_json(out, &report);
            }
            writeln!(
                out,
                "Snapper Diff ({} {}..{}): created={}, deleted={}, modified={}",
                report.config_name,
                report.pre_id,
                report.post_id,
                report.created_count,
                report.deleted_count,
                report.modified_count
            )
            .into_diagnostic()?;
            for e in &report.entries {
                let tag = match e.kind {
                    SnapperChangeKind::Created => "+",
                    SnapperChangeKind::Deleted => "-",
                    SnapperChangeKind::Modified => "M",
                    SnapperChangeKind::PermissionsChanged => "P",
                    SnapperChangeKind::TypeChanged => "T",
                };
                writeln!(
                    out,
                    "  [{tag}] ({}) {}",
                    e.status_code,
                    e.rel_path.display()
                )
                .into_diagnostic()?;
            }
            Ok(())
        }
        RecoverSnapperSubcommand::Rollback {
            config,
            snapshot_id,
            dry_run,
            yes,
            json,
        } => {
            if !dry_run && !yes {
                let prompt =
                    format!("Roll back Snapper config `{config}` to snapshot #{snapshot_id}?");
                if !confirm.confirm_action(&prompt, "snapper rollback")? {
                    return Err(miette!("snapper rollback aborted by user"));
                }
            }
            let events = run_command(
                backend,
                CoreCommand::RollbackSnapperSnapshot {
                    config_name: config,
                    snapshot_id,
                    dry_run,
                },
            )
            .await?;
            let result: SnapperRollbackResult = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::SnapperRollbackCompleted(r) => Some(*r),
                    _ => None,
                })
                .ok_or_else(|| miette!("backend did not emit SnapperRollbackCompleted event"))?;
            if json {
                return write_json(out, &result);
            }
            let mode_tag = if result.dry_run { " [DRY-RUN]" } else { "" };
            writeln!(
                out,
                "Snapper Rollback{mode_tag} ({} -> #{}): succeeded={} | cmd: `{}`",
                result.config_name, result.snapshot_id, result.succeeded, result.command_preview
            )
            .into_diagnostic()?;
            writeln!(out, "  {}", result.detail).into_diagnostic()?;
            Ok(())
        }
    }
}

fn read_unlock_credential(
    args: &RecoverUnlockArgs,
    password: &PasswordPolicy,
) -> miette::Result<UnlockCredential> {
    if !args.passphrase_stdin && !args.recovery_key_stdin {
        return Err(miette!(
            "unlock secrets are accepted via stdin only: pass --passphrase-stdin or --recovery-key-stdin"
        ));
    }

    let elev_secret = password.read_stdin_password()?;
    let mut raw = Zeroizing::new(elev_secret.expose().to_string());
    drop(elev_secret);
    while raw.ends_with('\n') || raw.ends_with('\r') {
        raw.pop();
    }
    if raw.is_empty() {
        return Err(miette!("unlock secret read from stdin must not be empty"));
    }
    let key = SecretRecoveryKey::new(std::mem::take(&mut *raw));
    if args.recovery_key_stdin {
        Ok(UnlockCredential::RecoveryPassword(key))
    } else {
        Ok(UnlockCredential::Passphrase(key))
    }
}

async fn run_unlock(
    args: RecoverUnlockArgs,
    backend: &Arc<dyn CoreBackend>,
    password: &PasswordPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let source_path = resolve_cwd_path(args.source.clone())?;
    let credential = read_unlock_credential(&args, password)?;

    let unlock_events = run_command(
        backend,
        CoreCommand::UnlockEncryptedVolume {
            source_path,
            partition_offset: args.offset,
            partition_length: args.length,
            credential,
        },
    )
    .await?;

    let (session_id, info) = unlock_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::EncryptedVolumeUnlocked { session_id, info } => Some((session_id, *info)),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit EncryptedVolumeUnlocked event"))?;

    if let Some(requested_kind) = args.kind {
        let requested: EncryptedContainerKind = requested_kind.into();
        if info.container_kind != requested {
            if let Err(close_err) = run_command(
                backend,
                CoreCommand::CloseUnlockedVolume {
                    session_id: session_id.clone(),
                },
            )
            .await
            {
                tracing::warn!(%close_err, "failed to close unlocked volume after container kind mismatch");
            }
            return Err(miette!(
                "unlocked container kind mismatch: requested {requested:?} via --kind, but detected {:?}",
                info.container_kind
            ));
        }
    }

    let (scan_result, session_closed) = if args.scan {
        let scan_res = run_command(
            backend,
            CoreCommand::StartRecoveryScan {
                source_path: PathBuf::from(format!("unlocked://{session_id}")),
                mode: args.mode.into(),
                categories: Vec::new(),
                resume_session_id: None,
                allow_failing_drive: false,
                unlocked_session_id: Some(session_id.clone()),
                nsrl_skip_known_good: None,
            },
        )
        .await;
        let close_res = run_command(
            backend,
            CoreCommand::CloseUnlockedVolume {
                session_id: session_id.clone(),
            },
        )
        .await;
        let scan_events = scan_res?;
        close_res?;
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
        (Some(scan_out), true)
    } else {
        run_command(
            backend,
            CoreCommand::CloseUnlockedVolume {
                session_id: session_id.clone(),
            },
        )
        .await?;
        (None, true)
    };

    let payload = RecoverUnlockOutput {
        session_id,
        info,
        scan_result,
        session_closed,
    };

    if args.json {
        return write_json(out, &payload);
    }

    writeln!(
        out,
        "Unlocked in RAM [READ-ONLY]: session={} | kind={:?} | cipher={} ({}-bit) | sector={} B | size={} | session_closed={}",
        payload.session_id,
        payload.info.container_kind,
        payload.info.cipher,
        payload.info.key_bits,
        payload.info.sector_size,
        format_bytes(payload.info.volume_size_bytes),
        payload.session_closed,
    )
    .into_diagnostic()?;
    if let Some(ref lbl) = payload.info.label {
        writeln!(out, "  Label: {lbl}").into_diagnostic()?;
    }
    if let Some(ref uuid) = payload.info.volume_uuid {
        writeln!(out, "  UUID:  {uuid}").into_diagnostic()?;
    }
    for w in &payload.info.warnings {
        writeln!(out, "  WARNING: {w}").into_diagnostic()?;
    }
    if let Some(ref scan) = payload.scan_result {
        writeln!(out).into_diagnostic()?;
        write_scan_summary_human(out, scan)?;
    } else {
        writeln!(
            out,
            "  Note: In-RAM unlocked sessions exist only for the lifetime of this process and have now been closed. Pass `--scan` (or use the interactive TUI/GUI) to scan or export the unlocked volume without persisting keys."
        )
        .into_diagnostic()?;
    }
    Ok(())
}

async fn run_acr_stitch(
    args: RecoverAcrStitchArgs,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let source_path = resolve_recovery_source_path(args.source)?;
    let output_dir = resolve_cwd_path(args.out)?;

    if !args.dry_run && !args.yes {
        let prompt = format!(
            "Stitch fragmented camera video from `{}` into `{}`?",
            source_path.display(),
            output_dir.display()
        );
        if !confirm.confirm_action(&prompt, "ACR camera video stitch")? {
            return Err(miette!("ACR camera video stitch aborted by user"));
        }
    }

    let events = run_command(
        backend,
        CoreCommand::StitchCameraVideoAcr {
            source_path,
            output_dir,
            options: AcrStitchOptions {
                dry_run: args.dry_run,
                include_lrv_proxy: args.include_lrv,
                allow_unknown_destination: args.allow_unknown_dest,
                max_gap_bytes: args.max_gap_bytes,
                min_gop_frames: 2,
                default_fps: args.fps,
            },
            unlocked_session_id: args.unlocked_session,
        },
    )
    .await?;

    let report: AcrStitchReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AcrVideoStitchCompleted(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit AcrVideoStitchCompleted event"))?;

    if args.json {
        return write_json(out, &report);
    }

    let mode_tag = if report.dry_run { " [DRY-RUN]" } else { "" };
    writeln!(
        out,
        "ACR Camera Video Stitch{mode_tag}: {} -> {}",
        report.source_path.display(),
        report.output_dir.display()
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Video frames: {} | Audio frames: {} | GOP clusters: {} | LRV skipped: {} | Telemetry packets: {} | Written: {}",
        report.video_frames_stitched,
        report.audio_frames_stitched,
        report.gop_clusters_linked,
        report.lrv_proxies_skipped,
        report.telemetry_packets_found,
        format_bytes(report.bytes_written)
    )
    .into_diagnostic()?;
    for f in &report.output_files {
        writeln!(out, "  Output: {}", f.display()).into_diagnostic()?;
    }
    for note in &report.notes {
        writeln!(out, "  Note: {note}").into_diagnostic()?;
    }
    Ok(())
}

async fn run_raid_scan(
    args: RecoverRaidScanArgs,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let mut members = Vec::with_capacity(args.disks.len());
    for (slot_index, disk_raw) in args.disks.into_iter().enumerate() {
        let trimmed = disk_raw.trim();
        let path = if trimmed.eq_ignore_ascii_case("missing")
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed == "-"
        {
            None
        } else {
            Some(resolve_cwd_path(PathBuf::from(trimmed))?)
        };
        members.push(VirtualRaidMemberSpec {
            slot_index,
            path,
            data_offset_bytes: args.data_offset,
            member_size_bytes: None,
        });
    }

    let config = VirtualRaidConfig {
        level: args.level.into(),
        layout: args.layout.into(),
        chunk_size_bytes: args.chunk_size,
        sector_size: args.sector_size,
        members,
        raid10_copies: args.raid10_copies,
        array_size_bytes: None,
    };

    let categories: Vec<MediaCategory> = args.types.into_iter().map(Into::into).collect();
    let run_scan = !args.inspect_only;
    let events = run_command(
        backend,
        CoreCommand::ScanVirtualRaid {
            config,
            mode: Some(args.mode.into()),
            categories,
            unlocked_session_id: args.unlocked_session,
            run_scan,
        },
    )
    .await?;

    let mut raid_ready: Option<(String, VirtualRaidInspection)> = None;
    let mut scan_result: Option<RecoverScanOutput> = None;
    for ev in events {
        match ev {
            CoreEvent::VirtualRaidReady {
                session_id,
                inspection,
            } => raid_ready = Some((session_id, *inspection)),
            CoreEvent::RecoveryScanCompleted {
                session_id,
                summary,
                virtual_tree,
            } => {
                scan_result = Some(RecoverScanOutput {
                    session_id,
                    summary: *summary,
                    virtual_tree,
                })
            }
            _ => {}
        }
    }

    let (session_id, inspection) =
        raid_ready.ok_or_else(|| miette!("backend did not emit VirtualRaidReady event"))?;

    let payload = RecoverRaidScanOutput {
        session_id,
        inspection,
        scan_result,
    };

    if args.json {
        return write_json(out, &payload);
    }

    let insp = &payload.inspection;
    writeln!(
        out,
        "Virtual RAID [READ-ONLY]: session={} | level={:?} | layout={:?} | chunk={} | members={}/{} | degraded={} | reconstructable={} | logical={}",
        payload.session_id,
        insp.level,
        insp.layout,
        format_bytes(insp.chunk_size_bytes),
        insp.present_members,
        insp.total_members,
        insp.degraded,
        insp.reconstructable,
        format_bytes(insp.logical_size_bytes)
    )
    .into_diagnostic()?;
    if !insp.missing_member_slots.is_empty() {
        writeln!(out, "  Missing slots: {:?}", insp.missing_member_slots).into_diagnostic()?;
    }
    for w in &insp.warnings {
        writeln!(out, "  WARNING: {w}").into_diagnostic()?;
    }
    if let Some(ref scan) = payload.scan_result {
        writeln!(out).into_diagnostic()?;
        write_scan_summary_human(out, scan)?;
    }
    Ok(())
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
        "  Samples:   video={} | audio={} | est. duration={:.2}s | strategy={:?} | drift_comp={}ms",
        report.reconstructed_video_samples,
        report.reconstructed_audio_samples,
        report.estimated_duration_secs,
        report.strategy_used,
        report.drift_compensated_ms,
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
                unlocked_session: None,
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
                unlocked_session: None,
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
                domain_map: None,
                allocated_only: false,
                fill_mode: None,
                thermal_pause: None,
                thermal_resume: None,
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
                domain_map: None,
                allocated_only: false,
                fill_mode: None,
                thermal_pause: None,
                thermal_resume: None,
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
                domain_map: None,
                allocated_only: false,
                fill_mode: None,
                thermal_pause: None,
                thermal_resume: None,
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
                domain_map: None,
                allocated_only: false,
                fill_mode: None,
                thermal_pause: None,
                thermal_resume: None,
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

    #[test]
    fn ddrescue_detach_preserves_ddrescue_engine_and_options() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let img_out = tmp.path().join("rescued.img");
        let args = RecoverImageArgs {
            source: PathBuf::from("/dev/loop99"),
            out: img_out.clone(),
            map: None,
            ddrescue: false, // CLI `recover ddrescue` leaves --ddrescue flag false and passes force_ddrescue=true
            domain_map: None,
            allocated_only: true,
            fill_mode: None,
            thermal_pause: Some(71),
            thermal_resume: Some(59),
            retries: 5,
            skip_size: 65_536,
            block_size: 65_536,
            allow_unknown_dest: false,
            force: false,
            dry_run: false,
            yes: true,
            detach: true,
            json: true,
        };
        let (req, cmd_opt) =
            build_detached_image_command(&args, true).expect("build detached ddrescue cmd");
        assert!(
            req.is_ddrescue,
            "recover ddrescue --detach must force is_ddrescue=true"
        );
        match cmd_opt {
            Some(CoreCommand::CreateDdrescueImage {
                source_path,
                image_path,
                options,
                ..
            }) => {
                assert_eq!(source_path, PathBuf::from("/dev/loop99"));
                assert_eq!(image_path, img_out);
                assert_eq!(options.max_retries, 5);
                assert!(options.use_allocated_domain_from_fs);
                assert_eq!(options.thermal_pause_celsius, Some(71));
                assert_eq!(options.thermal_resume_celsius, Some(59));
            }
            other => panic!("expected CreateDdrescueImage for ddrescue --detach, got {other:?}"),
        }
    }
}
