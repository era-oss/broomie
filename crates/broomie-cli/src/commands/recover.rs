use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use broomie_core::recovery::{
    AcrStitchOptions, AcrStitchReport, AuditUndoSession, BadSectorHeatmap, BlindRaidSolverConfig,
    BscanSessionBundle, ConflictPolicy, DdrescueOptions, DdrescuePhase, DdrescueSummary,
    DestinationCheck, DiskImageSummary, DriveEntry, EmptyTrashSummary, EncryptedContainerKind,
    EncryptionStatus, KeywordSearchReport, KeywordSearchRequest, LostPartitionCandidate,
    LostPartitionReport, LostPartitionStatus, MacbTimelineReport, MediaCategory, Mp4RepairReport,
    PartitionConfidence, PartitionDiscoverySource, PartitionScheme, ReadAt, Recoverability,
    RecoveryCandidate, RecoveryExportSummary, RecoveryScanConfig, RecoveryScanSummary,
    RecoverySourceKind, ScanCategories, ScanMode, SecretRecoveryKey, SnapperChangeKind,
    SnapperDiffReport, SnapperRollbackResult, SnapshotEntry, SnapshotHistoryQuery,
    SnapshotHistoryReport, SnapshotInfo, SnapshotProvider, SourceFile, SshBlockReader,
    SshSourceSpec, TrashItem, TrashPermissionNotice, UnifiedSnapshotDiffReport, UnlockCredential,
    UnlockVolumeInfo, VirtualRaidConfig, VirtualRaidInspection, VirtualRaidMemberSpec,
    VirtualTreeNode, export_bscan_file, export_remote_candidates, import_bscan_file,
    scan_source_reader, solve_blind_raid, supported_carving_format_count,
};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent, DeletionMode, RecoverySessionSummary};
use broomie_i18n::format_datetime;
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::cli::{
    EncryptedContainerKindArg, RecoverAcrStitchArgs, RecoverArgs, RecoverCheckDestArgs,
    RecoverDrivesArgs, RecoverExportArgs, RecoverGitSalvageArgs, RecoverHexArgs,
    RecoverHexInspectArgs, RecoverImageArgs, RecoverInlineUnlockArgs, RecoverMacbArgs,
    RecoverPartitionsArgs, RecoverPortableSessionArgs, RecoverPortableSessionSubcommand,
    RecoverRaidScanArgs, RecoverRaidSolveArgs, RecoverRemoteScanArgs, RecoverRepairMp4Args,
    RecoverScanArgs, RecoverSearchArgs, RecoverSessionsSubcommand, RecoverSnapperSubcommand,
    RecoverSnapshotHistoryArgs, RecoverSnapshotsSubcommand, RecoverSqliteArgs, RecoverSubcommand,
    RecoverTrashArgs, RecoverUndoArgs, RecoverUnlockArgs, SqliteSalvageFormatArg,
};
use crate::commands::daemon::submit_detached_job;
use crate::commands::{ConfirmPolicy, PasswordPolicy, resolve_cwd_path, run_command};
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, cli_tr_plural_fmt, current_cli_lang, format_bytes,
    format_number, pad_display, write_json,
};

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partitions_result: Option<RecoverPartitionsOutput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search_result: Option<KeywordSearchReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macb_result: Option<RecoverMacbOutput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hex_result: Option<RecoverHexOutput>,
    #[serde(default)]
    pub session_closed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverLockOutput {
    pub session_id: String,
    pub closed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverReloadRulesOutput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_path: Option<PathBuf>,
    pub loaded_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverHexOutput {
    pub source_path: PathBuf,
    pub offset: u64,
    pub length: usize,
    pub hex: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverCheckDestOutput {
    pub source_path: PathBuf,
    pub dest_dir: PathBuf,
    pub check: DestinationCheck,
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
        return Err(CliExitError::usage(
            "invalid_fill_mode",
            cli_tr("cli.recover.fill_mode_empty"),
        )
        .into());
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
            "{}",
            cli_tr_fmt(
                "cli.recover.overwrite_refused",
                &[("path", &out_path.display().to_string())],
            )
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
        "{}",
        cli_tr_fmt(
            "cli.recover.image_dry_run",
            &[
                ("src", &plan.source_path.display().to_string()),
                ("img", &plan.image_path.display().to_string()),
                ("map", &plan.map_path.display().to_string()),
                (
                    "resume",
                    cli_tr(if plan.resume {
                        "cli.common.yes"
                    } else {
                        "cli.common.no"
                    }),
                ),
                (
                    "force",
                    cli_tr(if plan.force {
                        "cli.common.yes"
                    } else {
                        "cli.common.no"
                    }),
                ),
            ],
        )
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
        cli_tr("cli.recover.note_resume_map")
    } else if img_args.force {
        cli_tr("cli.recover.note_force_overwrite")
    } else {
        ""
    };
    let mode_label = cli_tr(if req.is_ddrescue {
        "cli.recover.mode_ddrescue"
    } else {
        "cli.recover.mode_disk_image"
    });
    let prompt = cli_tr_fmt(
        "cli.recover.confirm_image",
        &[
            ("mode", mode_label),
            ("src", &req.source_path.display().to_string()),
            ("dst", &req.out_path.display().to_string()),
            ("note", note),
        ],
    );
    if !confirm.confirm_action(&prompt, "disk image")? {
        return Err(CliExitError::cancelled(cli_tr("cli.recover.image_aborted")).into());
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
                .ok_or_else(|| miette!("{}", cli_tr("cli.recover.missing_ddrescue_opts")))?,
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
    json: bool,
    standalone: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    run_recover_detached_with_confirm(args, json, standalone, &ConfirmPolicy::Interactive, out)
        .await
}

async fn run_recover_detached_with_confirm(
    args: RecoverArgs,
    json: bool,
    standalone: bool,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        RecoverSubcommand::Scan(scan_args) => {
            if scan_args.unlock.is_requested() {
                return Err(CliExitError::usage(
                    "detach_with_unlock",
                    cli_tr("cli.recover.detach_with_unlock"),
                )
                .into());
            }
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
                nsrl_skip_known_good: scan_args.nsrl_bloom.then_some(true),
            };
            submit_detached_job(standalone, label, cmd, json, out).await
        }
        RecoverSubcommand::Image(img_args) => {
            if img_args
                .source
                .to_str()
                .is_some_and(|s| s.starts_with("unlocked://") || s.starts_with("raid://"))
            {
                return Err(CliExitError::usage(
                    "detach_with_unlock",
                    cli_tr("cli.recover.detach_with_unlock"),
                )
                .into());
            }
            let (req, cmd_opt) = build_detached_image_command(&img_args, false)?;
            let Some(cmd) = cmd_opt else {
                let plan = image_dry_run_plan(&req, &img_args);
                return write_image_dry_run_output(&plan, json, out);
            };
            confirm_image_creation(&req, &img_args, confirm)?;
            let label = format!("recover image {}", req.source_path.display());
            submit_detached_job(standalone, label, cmd, json, out).await
        }
        RecoverSubcommand::Ddrescue(img_args) => {
            if img_args
                .source
                .to_str()
                .is_some_and(|s| s.starts_with("unlocked://") || s.starts_with("raid://"))
            {
                return Err(CliExitError::usage(
                    "detach_with_unlock",
                    cli_tr("cli.recover.detach_with_unlock"),
                )
                .into());
            }
            let (req, cmd_opt) = build_detached_image_command(&img_args, true)?;
            let Some(cmd) = cmd_opt else {
                let plan = image_dry_run_plan(&req, &img_args);
                return write_image_dry_run_output(&plan, json, out);
            };
            confirm_image_creation(&req, &img_args, confirm)?;
            let label = format!("recover ddrescue {}", req.source_path.display());
            submit_detached_job(standalone, label, cmd, json, out).await
        }
        _ => Err(CliExitError::usage(
            "detach_unsupported",
            cli_tr("cli.recover.detach_unsupported"),
        )
        .into()),
    }
}

pub async fn run_recover(
    args: RecoverArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    standalone: bool,
    confirm: &ConfirmPolicy,
    password: &PasswordPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        RecoverSubcommand::Undo(a) => run_undo(a, json, backend, confirm, out).await,
        RecoverSubcommand::Trash(a) => run_trash(a, json, backend, confirm, out).await,
        RecoverSubcommand::Snapshots(a) => match a.command {
            RecoverSnapshotsSubcommand::List => run_snapshots_list(json, backend, out).await,
            RecoverSnapshotsSubcommand::Browse {
                snapshot_id,
                rel_path,
            } => run_snapshots_browse(snapshot_id, rel_path, json, backend, out).await,
            RecoverSnapshotsSubcommand::Restore {
                snapshot_id,
                rel_paths,
                dest,
                conflict,
                dry_run,
                yes,
            } => {
                let dest_dir = resolve_cwd_path(dest)?;
                if !dry_run && !yes {
                    let paths_str = cli_tr_plural_fmt(
                        "cli.unit.paths",
                        rel_paths.len(),
                        &[("count", &format_number(rel_paths.len()))],
                    );
                    let prompt = cli_tr_fmt(
                        "cli.recover.snap_restore_prompt",
                        &[
                            ("paths", &paths_str),
                            ("id", &snapshot_id),
                            ("dest", &dest_dir.display().to_string()),
                        ],
                    );
                    if !confirm.confirm_action(&prompt, "snapshot restore")? {
                        return Err(CliExitError::cancelled(cli_tr(
                            "cli.recover.snap_restore_aborted",
                        ))
                        .into());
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
                write_export_summary_human(out, &summary, cli_tr("cli.recover.title_snap_restore"))
            }
        },
        RecoverSubcommand::Drives(a) => run_drives(a, json, backend, password, out).await,
        RecoverSubcommand::Scan(a) => {
            if a.detach {
                return run_recover_detached_with_confirm(
                    RecoverArgs {
                        command: RecoverSubcommand::Scan(a),
                    },
                    json,
                    standalone,
                    confirm,
                    out,
                )
                .await;
            }
            run_scan(a, json, backend, password, out).await
        }
        RecoverSubcommand::Export(a) => run_export(a, json, backend, confirm, out).await,
        RecoverSubcommand::Image(a) => {
            if a.detach {
                return run_recover_detached_with_confirm(
                    RecoverArgs {
                        command: RecoverSubcommand::Image(a),
                    },
                    json,
                    standalone,
                    confirm,
                    out,
                )
                .await;
            }
            run_image(a, json, backend, confirm, out).await
        }
        RecoverSubcommand::Partitions(a) => run_partitions(a, json, backend, password, out).await,
        RecoverSubcommand::Sessions(a) => match a.command {
            RecoverSessionsSubcommand::List { limit } => {
                run_sessions_list(limit, json, backend, out).await
            }
            RecoverSessionsSubcommand::Show {
                session_id,
                category,
                recoverability,
                search,
                limit,
                offset,
            } => {
                run_sessions_show(
                    session_id,
                    category.map(Into::into),
                    recoverability,
                    search,
                    limit,
                    offset,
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
            } => run_sessions_delete(session_id, dry_run, yes, json, backend, confirm, out).await,
        },
        RecoverSubcommand::RepairMp4(a) => run_repair_mp4(a, json, backend, confirm, out).await,
        RecoverSubcommand::Ddrescue(mut a) => {
            a.ddrescue = true;
            if a.detach {
                return run_recover_detached_with_confirm(
                    RecoverArgs {
                        command: RecoverSubcommand::Ddrescue(a),
                    },
                    json,
                    standalone,
                    confirm,
                    out,
                )
                .await;
            }
            run_image(a, json, backend, confirm, out).await
        }
        RecoverSubcommand::Macb(a) => run_macb(a, json, backend, password, out).await,
        RecoverSubcommand::Search(a) => run_search(a, json, backend, password, out).await,
        RecoverSubcommand::Snapper(a) => run_snapper(a.command, json, backend, confirm, out).await,
        RecoverSubcommand::Unlock(a) => run_unlock(a, json, backend, password, out).await,
        RecoverSubcommand::Lock { session_id } => run_lock(session_id, json, backend, out).await,
        RecoverSubcommand::Hex(a) => run_hex(a, json, backend, password, out).await,
        RecoverSubcommand::HexInspect(a) => run_hex_inspect(a, json, out).await,
        RecoverSubcommand::Sqlite(a) => run_sqlite_salvage(a, json, confirm, out).await,
        RecoverSubcommand::GitSalvage(a) => run_git_salvage(a, json, confirm, out).await,
        RecoverSubcommand::CheckDest(a) => run_check_dest(a, json, backend, password, out).await,
        RecoverSubcommand::ReloadRules { path } => run_reload_rules(path, json, backend, out).await,
        RecoverSubcommand::AcrStitch(a) => run_acr_stitch(a, json, backend, confirm, out).await,
        RecoverSubcommand::RaidScan(a) => run_raid_scan(a, json, backend, out).await,
        RecoverSubcommand::RaidSolve(a) => run_raid_solve(a, json, out),
        RecoverSubcommand::Session(a) => run_portable_session(a, json, backend, out).await,
        RecoverSubcommand::RemoteScan(a) => run_remote_scan(a, json, confirm, out),
        RecoverSubcommand::RollbackSnapshot { snapshot_ref, yes } => {
            run_rollback_snapshot(snapshot_ref, yes, json, backend, confirm, out).await
        }
        RecoverSubcommand::SnapshotHistory(a) => run_snapshot_history(a, json, backend, out).await,
    }
}

fn load_snapshot_ref_input(raw_ref: &str) -> miette::Result<broomie_core::SnapshotRef> {
    let trimmed = raw_ref.trim();
    let json_text = if trimmed == "-" {
        use std::io::Read;
        let mut buf = String::new();
        std::io::stdin()
            .take(1024 * 1024)
            .read_to_string(&mut buf)
            .into_diagnostic()?;
        buf
    } else if let Some(path_str) = trimmed.strip_prefix('@') {
        let resolved = resolve_cwd_path(PathBuf::from(path_str))?;
        std::fs::read_to_string(&resolved).into_diagnostic()?
    } else if trimmed.starts_with('{') {
        trimmed.to_string()
    } else {
        let candidate = resolve_cwd_path(PathBuf::from(trimmed))?;
        if candidate.is_file() {
            std::fs::read_to_string(&candidate).into_diagnostic()?
        } else {
            return Err(CliExitError::not_found(
                "snapshot_ref_not_found",
                cli_tr_fmt("cli.recover.snapshot_ref_not_found", &[("ref", trimmed)]),
            )
            .into());
        }
    };

    broomie_core::SnapshotRef::from_json(&json_text).map_err(|e| {
        CliExitError::usage(
            "invalid_snapshot_ref",
            cli_tr_fmt(
                "cli.recover.snapshot_ref_invalid",
                &[("err", &e.to_string())],
            ),
        )
        .into()
    })
}

async fn run_rollback_snapshot(
    raw_ref: String,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let snapshot_ref = load_snapshot_ref_input(&raw_ref)?;

    if !yes {
        let prompt = cli_tr_fmt(
            "cli.recover.rollback_snapshot_prompt",
            &[
                ("provider", &format!("{:?}", snapshot_ref.provider)),
                ("id", &snapshot_ref.id),
                ("root", &snapshot_ref.target_root.display().to_string()),
            ],
        );
        if !confirm.confirm_action(&prompt, "rollback pre-mutation snapshot")? {
            return Err(
                CliExitError::cancelled(cli_tr("cli.recover.rollback_snapshot_aborted")).into(),
            );
        }
    }

    let events = run_command(
        backend,
        CoreCommand::RollbackPreMutationSnapshot { snapshot_ref },
    )
    .await?;

    let report: broomie_core::PreMutationRollbackResult = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::PreMutationSnapshotRolledBack(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "PreMutationSnapshotRolledBack")],
                )
            )
        })?;

    if json {
        write_json(out, &report)?;
    } else {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.recover.rollback_snapshot_header",
                &[
                    ("provider", &format!("{:?}", report.snapshot_ref.provider)),
                    ("id", &report.snapshot_ref.id),
                    (
                        "status",
                        if report.succeeded {
                            cli_tr("cli.common.outcome_succeeded")
                        } else {
                            cli_tr("cli.common.outcome_failed")
                        },
                    ),
                ],
            )
        )
        .into_diagnostic()?;
        writeln!(out, "  {}", report.detail).into_diagnostic()?;
        for p in &report.restored_paths {
            writeln!(out, "  + {}", p.display()).into_diagnostic()?;
        }
    }

    if !report.succeeded {
        return Err(miette!("{}", report.detail));
    }
    Ok(())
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "TrashUndoReady")],
                )
            )
        })
}

fn extract_export_completed(events: Vec<CoreEvent>) -> miette::Result<RecoveryExportSummary> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryExportCompleted(summary) => Some(summary),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "RecoveryExportCompleted")],
                )
            )
        })
}

fn extract_trash_emptied(events: Vec<CoreEvent>) -> miette::Result<EmptyTrashSummary> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::TrashEmptied(summary) => Some(summary),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "TrashEmptied")],
                )
            )
        })
}

async fn run_undo(
    args: RecoverUndoArgs,
    json: bool,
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
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt("cli.recover.undo_session_not_found", &[("id", sid)])
                )
            })?
    } else {
        sessions
            .into_iter()
            .next()
            .ok_or_else(|| miette!("{}", cli_tr("cli.recover.no_undo_sessions")))?
    };

    let item_ids: Vec<String> = target_session
        .matched_items
        .iter()
        .map(|i| i.id.clone())
        .collect();
    if item_ids.is_empty() {
        if let Some(notice) = permission_notices.first() {
            return Err(miette!(
                "{}",
                cli_tr_fmt(
                    "cli.recover.undo_cannot_match",
                    &[
                        ("id", &target_session.session_id),
                        ("path", &notice.path.display().to_string()),
                        ("hint", &notice.hint),
                    ],
                )
            ));
        }
        return Err(miette!(
            "{}",
            cli_tr_fmt(
                "cli.recover.undo_no_items",
                &[("id", &target_session.session_id)],
            )
        ));
    }

    if !args.dry_run && !args.yes {
        let items_str = cli_tr_plural_fmt(
            "cli.unit.items",
            item_ids.len(),
            &[("count", &format_number(item_ids.len()))],
        );
        let prompt = cli_tr_fmt(
            "cli.recover.undo_prompt",
            &[
                ("id", &target_session.session_id),
                ("items", &items_str),
                ("bytes", &format_bytes(target_session.total_bytes)),
            ],
        );
        if !confirm.confirm_action(&prompt, "recovery undo")? {
            if json {
                write_json(
                    out,
                    &RecoverUndoCancelledOutput {
                        cancelled: true,
                        session_id: target_session.session_id,
                    },
                )?;
            } else {
                writeln!(out, "{}", cli_tr("cli.recover.undo_cancelled_line")).into_diagnostic()?;
            }
            return Err(CliExitError::cancelled(cli_tr("cli.recover.undo_aborted")).into());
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
    if json {
        return write_json(out, &summary);
    }
    write_export_summary_human(out, &summary, cli_tr("cli.recover.title_undo"))
}

async fn run_trash(
    args: RecoverTrashArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if args.empty {
        if !args.dry_run && !args.yes {
            let prompt = cli_tr("cli.recover.empty_trash_prompt");
            if !confirm.confirm_destructive(prompt, DeletionMode::Permanent)? {
                return Err(
                    CliExitError::cancelled(cli_tr("cli.recover.empty_trash_aborted")).into(),
                );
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
        if json {
            return write_json(out, &summary);
        }
        return write_empty_trash_summary_human(out, &summary);
    }

    if !args.restore.is_empty() {
        let dest_dir = args.dest.map(resolve_cwd_path).transpose()?;
        if !args.dry_run && !args.yes {
            let dest_note = dest_dir
                .as_ref()
                .map(|d| {
                    cli_tr_fmt(
                        "cli.recover.dest_to_suffix",
                        &[("dest", &d.display().to_string())],
                    )
                })
                .unwrap_or_default();
            let items_str = cli_tr_plural_fmt(
                "cli.unit.items",
                args.restore.len(),
                &[("count", &format_number(args.restore.len()))],
            );
            let prompt = cli_tr_fmt(
                "cli.recover.trash_restore_prompt",
                &[("items", &items_str), ("dest", &dest_note)],
            );
            if !confirm.confirm_action(&prompt, "trash restore")? {
                return Err(
                    CliExitError::cancelled(cli_tr("cli.recover.trash_restore_aborted")).into(),
                );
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
        if json {
            return write_json(out, &summary);
        }
        return write_export_summary_human(
            out,
            &summary,
            cli_tr("cli.recover.title_trash_restore"),
        );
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

    if json {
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
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.recover.notice_line",
                &[
                    ("path", &notice.path.display().to_string()),
                    ("hint", &notice.hint),
                ],
            )
        )
        .into_diagnostic()?;
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.reversible_sessions",
            &[("count", &format_number(sessions.len()))],
        )
    )
    .into_diagnostic()?;
    for sess in &sessions {
        let items_str = cli_tr_plural_fmt(
            "cli.unit.items",
            sess.matched_items.len(),
            &[("count", &format_number(sess.matched_items.len()))],
        );
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.recover.session_summary_line",
                &[
                    ("id", &sess.session_id),
                    ("items", &items_str),
                    ("bytes", &format_bytes(sess.total_bytes)),
                ],
            )
        )
        .into_diagnostic()?;
    }
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.os_trash_items",
            &[("count", &format_number(items.len()))],
        )
    )
    .into_diagnostic()?;
    if !items.is_empty() {
        writeln!(
            out,
            "{} {} {:>10} {}",
            pad_display(cli_tr("cli.scan.col_id"), 18),
            pad_display(cli_tr("cli.tools.col_name"), 24),
            cli_tr("cli.analyze.col_size"),
            cli_tr("cli.recover.col_orig_path"),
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "SnapshotsReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &snapshots);
    }

    if snapshots.is_empty() {
        writeln!(out, "{}", cli_tr("cli.recover.no_snapshots")).into_diagnostic()?;
        return Ok(());
    }
    writeln!(
        out,
        "{} {} {} {}",
        pad_display(cli_tr("cli.scan.col_id"), 22),
        pad_display(cli_tr("cli.recover.col_provider"), 16),
        pad_display(cli_tr("cli.recover.col_volume"), 18),
        cli_tr("cli.tools.col_name"),
    )
    .into_diagnostic()?;
    for s in &snapshots {
        writeln!(
            out,
            "{} {} {} {}",
            pad_display(&s.id, 22),
            pad_display(format_snapshot_provider(s.provider), 16),
            pad_display(&s.volume, 18),
            s.name
        )
        .into_diagnostic()?;
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverSnapshotHistoryOutput {
    pub history: SnapshotHistoryReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<UnifiedSnapshotDiffReport>,
}

async fn run_snapshot_history(
    args: RecoverSnapshotHistoryArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let query = SnapshotHistoryQuery {
        pattern: args.pattern,
        is_regex: args.regex,
        provider_filter: args.provider.map(Into::into),
        max_results: args.limit,
        max_depth: 16,
    };
    let events = run_command(backend, CoreCommand::SearchSnapshotHistory { query }).await?;
    let history: SnapshotHistoryReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SnapshotHistoryReady(rep) => Some(*rep),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "SnapshotHistoryReady")],
                )
            )
        })?;

    let diff = if let (Some(base_snapshot_id), Some(target_snapshot_id)) =
        (args.diff_base, args.diff_target)
    {
        let diff_events = run_command(
            backend,
            CoreCommand::DiffUnifiedSnapshots {
                base_snapshot_id,
                target_snapshot_id,
                max_entries: args.limit.max(100),
            },
        )
        .await?;
        let diff_rep = diff_events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::UnifiedSnapshotDiffReady(rep) => Some(*rep),
                _ => None,
            })
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "UnifiedSnapshotDiffReady")],
                    )
                )
            })?;
        Some(diff_rep)
    } else {
        None
    };

    if json {
        if let Some(diff_rep) = diff {
            return write_json(
                out,
                &RecoverSnapshotHistoryOutput {
                    history,
                    diff: Some(diff_rep),
                },
            );
        }
        return write_json(out, &history);
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.snapshot_history_header",
            &[
                ("pattern", &history.pattern),
                ("snapshots", &format_number(history.snapshots_searched)),
                ("versions", &format_number(history.versions.len())),
            ],
        )
    )
    .into_diagnostic()?;

    for ver in &history.versions {
        writeln!(
            out,
            "  {} [{}] {} ({})",
            ver.snapshot_id,
            format_snapshot_provider(ver.provider),
            ver.rel_path.display(),
            format_bytes(ver.size_bytes),
        )
        .into_diagnostic()?;
    }

    if let Some(diff_rep) = diff {
        writeln!(
            out,
            "Diff {} -> {}: +{} / ~{} / -{}",
            diff_rep.base_snapshot_id,
            diff_rep.target_snapshot_id,
            diff_rep.created_count,
            diff_rep.modified_count,
            diff_rep.deleted_count,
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "SnapshotEntriesReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &payload);
    }

    let entries_str = cli_tr_plural_fmt(
        "cli.unit.entries",
        payload.entries.len(),
        &[("count", &format_number(payload.entries.len()))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.snap_browse_header",
            &[
                ("id", &payload.snapshot_id),
                (
                    "rel",
                    &if payload.rel_path.as_os_str().is_empty() {
                        "/".to_string()
                    } else {
                        payload.rel_path.display().to_string()
                    },
                ),
                ("entries", &entries_str),
            ],
        )
    )
    .into_diagnostic()?;
    let dir_tag = cli_tr("cli.tools.tag_dir");
    let file_tag = cli_tr("cli.tools.tag_file");
    for entry in &payload.entries {
        let kind = if entry.is_dir { dir_tag } else { file_tag };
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
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    password: &PasswordPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if let Some(inspect_path) = args.inspect {
        let (inspection, _) = with_optional_inline_unlock(
            inspect_path,
            args.unlocked_session,
            &args.unlock,
            backend,
            password,
            |source_path, unlocked_session_id, _info| {
                let backend = Arc::clone(backend);
                async move {
                    let events = run_command(
                        &backend,
                        CoreCommand::InspectRecoverySource {
                            source_path,
                            unlocked_session_id,
                        },
                    )
                    .await?;
                    events
                        .into_iter()
                        .find_map(|ev| match ev {
                            CoreEvent::DriveInspectionReady(insp) => Some(*insp),
                            _ => None,
                        })
                        .ok_or_else(|| {
                            miette!(
                                "{}",
                                cli_tr_fmt(
                                    "cli.common.missing_backend_event",
                                    &[("event", "DriveInspectionReady")],
                                )
                            )
                        })
                }
            },
        )
        .await?;

        if json {
            return write_json(out, &inspection);
        }

        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.recover.inspect_source_line",
                &[
                    ("path", &inspection.drive.device_path.display().to_string()),
                    ("bytes", &format_bytes(inspection.drive.total_bytes)),
                ],
            )
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.recover.inspect_fs_line",
                &[
                    (
                        "fs",
                        inspection
                            .drive
                            .filesystem
                            .as_deref()
                            .unwrap_or_else(|| cli_tr("monitor.smart_unknown")),
                    ),
                    ("scheme", format_scheme(inspection.drive.scheme)),
                    ("enc", format_encryption(inspection.drive.encryption)),
                ],
            )
        )
        .into_diagnostic()?;
        if let Some(notice) = &inspection.permission_notice {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.recover.inspect_notice",
                    &[
                        (
                            "reason",
                            notice
                                .access_denied_reason
                                .as_deref()
                                .unwrap_or_else(|| cli_tr("cli.recover.perm_denied")),
                        ),
                        ("hint", &notice.hint),
                    ],
                )
            )
            .into_diagnostic()?;
        }
        for w in &inspection.warnings {
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.recover.warning_line", &[("msg", w)])
            )
            .into_diagnostic()?;
        }
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.recover.partitions_count",
                &[("count", &format_number(inspection.partitions.len()))],
            )
        )
        .into_diagnostic()?;
        for p in &inspection.partitions {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.recover.partition_line",
                    &[
                        ("idx", &format!("{:<2}", p.index)),
                        ("ptype", &pad_display(&p.type_name, 24)),
                        ("offset", &p.start_offset.to_string()),
                        ("size", &format_bytes(p.size_bytes)),
                    ],
                )
            )
            .into_diagnostic()?;
        }
        return Ok(());
    }

    if args.unlock.is_requested() {
        return Err(CliExitError::usage(
            "unlock_requires_inspect",
            cli_tr("cli.recover.unlock_requires_inspect"),
        )
        .into());
    }

    let events = run_command(backend, CoreCommand::ListRecoveryDrives).await?;
    let drives: Vec<DriveEntry> = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryDrivesReady(list) => Some(list),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "RecoveryDrivesReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &drives);
    }

    if drives.is_empty() {
        writeln!(out, "{}", cli_tr("cli.recover.no_drives")).into_diagnostic()?;
        return Ok(());
    }
    writeln!(
        out,
        "{} {} {:>10} {} {}",
        pad_display(cli_tr("cli.scan.col_id"), 14),
        pad_display(cli_tr("cli.recover.col_device"), 20),
        cli_tr("cli.analyze.col_size"),
        pad_display(cli_tr("cli.recover.col_fs"), 10),
        cli_tr("cli.recover.col_flags"),
    )
    .into_diagnostic()?;
    let flag_sys = cli_tr("cli.recover.flag_system");
    for d in &drives {
        let mut flags = Vec::new();
        if d.is_ssd == Some(true) {
            flags.push("SSD/TRIM");
        }
        if d.is_system_volume {
            flags.push(flag_sys);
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
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    password: &PasswordPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let categories: Vec<MediaCategory> = args.types.into_iter().map(Into::into).collect();
    let scan_mode: ScanMode = args.mode.into();
    let resume_session_id = args.resume;
    let allow_failing_drive = args.allow_failing_drive;
    let nsrl_skip_known_good = args.nsrl_bloom.then_some(true);

    let (payload, _) = with_optional_inline_unlock(
        args.source,
        args.unlocked_session,
        &args.unlock,
        backend,
        password,
        |source_path, unlocked_session_id, _info| {
            let backend = Arc::clone(backend);
            async move {
                let events = run_command(
                    &backend,
                    CoreCommand::StartRecoveryScan {
                        source_path,
                        mode: scan_mode,
                        categories,
                        resume_session_id,
                        allow_failing_drive,
                        unlocked_session_id,
                        nsrl_skip_known_good,
                    },
                )
                .await?;
                events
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
                    .ok_or_else(|| {
                        miette!(
                            "{}",
                            cli_tr_fmt(
                                "cli.common.missing_backend_event",
                                &[("event", "RecoveryScanCompleted")],
                            )
                        )
                    })
            }
        },
    )
    .await?;

    if json {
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
        "{}",
        cli_tr_fmt(
            "cli.recover.scan_session_header",
            &[
                ("id", &payload.session_id),
                ("fs", &payload.summary.filesystem),
                ("scanned", &format_bytes(payload.summary.bytes_scanned)),
                ("total", &format_bytes(payload.summary.total_bytes)),
                ("formats", &format_number(supported_carving_format_count())),
            ],
        )
    )
    .into_diagnostic()?;
    for w in &payload.summary.warnings {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.recover.warning_line", &[("msg", w)])
        )
        .into_diagnostic()?;
    }
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.candidates_found",
            &[("count", &format_number(payload.summary.candidates.len()))],
        )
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
    json: bool,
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
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "RecoverySessionLoaded")],
                        )
                    )
                })?;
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
        let cands_str = cli_tr_plural_fmt(
            "cli.unit.candidates",
            candidate_ids.len(),
            &[("count", &format_number(candidate_ids.len()))],
        );
        let prompt = cli_tr_fmt(
            "cli.recover.export_prompt",
            &[
                ("candidates", &cands_str),
                ("id", &args.session_id),
                ("dest", &dest_dir.display().to_string()),
            ],
        );
        if !confirm.confirm_action(&prompt, "recovery export")? {
            return Err(CliExitError::cancelled(cli_tr("cli.recover.export_aborted")).into());
        }
    }

    let session_id_for_manifest = args.session_id.clone();
    let dest_for_manifest = dest_dir.clone();
    let write_manifest = args.manifest && !args.dry_run;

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
    let mut manifest_path_written: Option<PathBuf> = None;
    if write_manifest && summary.succeeded > 0 {
        // Load session metadata + candidates to enrich chain-of-custody manifest with offsets/extents.
        let mut session_src = PathBuf::from(&session_id_for_manifest);
        let mut session_cands = Vec::new();
        if let Ok(evs) = run_command(
            backend,
            CoreCommand::LoadRecoverySession {
                session_id: session_id_for_manifest,
                category: None,
                recoverability: None,
                search: None,
                limit: 10_000,
                offset: 0,
            },
        )
        .await
        {
            for ev in evs {
                if let CoreEvent::RecoverySessionLoaded {
                    session,
                    candidates,
                    ..
                } = ev
                {
                    session_src = PathBuf::from(session.source_path);
                    session_cands = candidates;
                }
            }
        }
        let sum_clone = summary.clone();
        if let Ok((mpath, _)) = tokio::task::spawn_blocking(move || {
            broomie_core::recovery::write_recovery_custody_manifest(
                &session_src,
                None,
                &dest_for_manifest,
                &session_cands,
                &sum_clone,
                &[],
            )
        })
        .await
        .into_diagnostic()?
        {
            manifest_path_written = Some(mpath);
        }
    }
    if json {
        return write_json(out, &summary);
    }
    write_export_summary_human(out, &summary, cli_tr("cli.recover.title_export"))?;
    if let Some(mpath) = manifest_path_written {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "recovery.export.manifest_written",
                &[("path", &mpath.display().to_string())],
            )
        )
        .into_diagnostic()?;
    }
    Ok(())
}

async fn run_image(
    args: RecoverImageArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let req = prepare_image_request(&args, false)?;
    if args.dry_run {
        let plan = image_dry_run_plan(&req, &args);
        return write_image_dry_run_output(&plan, json, out);
    }
    confirm_image_creation(&req, &args, confirm)?;

    if req.is_ddrescue {
        let mapfile_path = req
            .map_path
            .unwrap_or_else(|| default_ddrescue_mapfile_path(&req.out_path));
        let options = req
            .ddrescue_options
            .ok_or_else(|| miette!("{}", cli_tr("cli.recover.missing_ddrescue_opts")))?;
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
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "DdrescueCompleted")],
                    )
                )
            })?;

        if json {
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "DiskImageCompleted")],
                )
            )
        })?;

    if json {
        return write_json(out, &summary);
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.disk_image_header",
            &[
                ("src", &summary.source_path.display().to_string()),
                ("img", &summary.image_path.display().to_string()),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.disk_image_stats",
            &[
                ("map", &summary.map_path.display().to_string()),
                ("written", &format_bytes(summary.bytes_written)),
                ("total", &format_bytes(summary.total_bytes)),
                ("bad", &format_number(summary.bad_ranges.len())),
                ("unreadable", &format_number(summary.bytes_unreadable)),
            ],
        )
    )
    .into_diagnostic()?;
    Ok(())
}

fn render_bad_sector_heatmap_bar(heatmap: &BadSectorHeatmap) -> String {
    if heatmap.bins.is_empty() {
        return cli_tr("cli.recover.heatmap_empty").to_string();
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
        "{}",
        cli_tr_fmt(
            "cli.recover.ddrescue_header",
            &[
                ("src", &summary.source_path.display().to_string()),
                ("img", &summary.image_path.display().to_string()),
            ],
        )
    )
    .into_diagnostic()?;

    let phase_labels = [
        (DdrescuePhase::Copy, cli_tr("cli.recover.phase_copy")),
        (DdrescuePhase::Trim, cli_tr("cli.recover.phase_trim")),
        (DdrescuePhase::Scrape, cli_tr("cli.recover.phase_scrape")),
        (DdrescuePhase::Retry, cli_tr("cli.recover.phase_retry")),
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
        "{}",
        cli_tr_fmt(
            "cli.recover.ddrescue_phases",
            &[
                ("chain", &phase_chain.join(" -> ")),
                ("retries", &format_number(summary.retries_performed)),
                (
                    "completed",
                    cli_tr(if summary.completed {
                        "cli.common.yes"
                    } else {
                        "cli.common.no"
                    }),
                ),
                (
                    "cancelled",
                    cli_tr(if summary.cancelled {
                        "cli.common.yes"
                    } else {
                        "cli.common.no"
                    }),
                ),
            ],
        )
    )
    .into_diagnostic()?;

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.ddrescue_mapfile",
            &[("path", &summary.mapfile_path.display().to_string())],
        )
    )
    .into_diagnostic()?;
    let ranges_str = cli_tr_plural_fmt(
        "cli.unit.ranges",
        summary.bad_ranges.len(),
        &[("count", &format_number(summary.bad_ranges.len()))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.ddrescue_rescued",
            &[
                ("rescued", &format_bytes(summary.bytes_rescued)),
                ("total", &format_bytes(summary.total_bytes)),
                ("bad", &format_bytes(summary.bytes_bad)),
                ("ranges", &ranges_str),
                ("nt", &format_bytes(summary.bytes_non_trimmed)),
                ("ns", &format_bytes(summary.bytes_non_scraped)),
                ("nu", &format_bytes(summary.bytes_non_tried)),
            ],
        )
    )
    .into_diagnostic()?;

    let bar = render_bad_sector_heatmap_bar(&summary.heatmap);
    let bins_str = cli_tr_plural_fmt(
        "cli.unit.bins",
        summary.heatmap.bins.len(),
        &[("count", &format_number(summary.heatmap.bins.len()))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.recover.heatmap_header", &[("bins", &bins_str)])
    )
    .into_diagnostic()?;
    writeln!(out, "  {bar}").into_diagnostic()?;
    writeln!(out, "{}", cli_tr("cli.recover.heatmap_legend")).into_diagnostic()?;

    for range in summary.bad_ranges.iter().take(10) {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.recover.bad_range_line",
                &[
                    ("offset", &range.offset.to_string()),
                    ("len", &format_bytes(range.length)),
                ],
            )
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
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    password: &PasswordPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let scan_partition = args.scan_partition;
    let mode: ScanMode = args.mode.into();
    let (output, _) = with_optional_inline_unlock(
        args.source,
        args.unlocked_session,
        &args.unlock,
        backend,
        password,
        |source_path, unlocked_session_id, _info| {
            let backend = Arc::clone(backend);
            async move {
                execute_partitions_query(
                    source_path,
                    scan_partition,
                    mode,
                    unlocked_session_id,
                    &backend,
                )
                .await
            }
        },
    )
    .await?;

    if json {
        return write_json(out, &output);
    }

    write_partitions_human(out, &output)
}

async fn execute_partitions_query(
    source_path: PathBuf,
    scan_partition: Option<u32>,
    mode: ScanMode,
    unlocked_session_id: Option<String>,
    backend: &Arc<dyn CoreBackend>,
) -> miette::Result<RecoverPartitionsOutput> {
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "LostPartitionsReady")],
                )
            )
        })?;

    let (scanned_partition_index, scan_result) = if let Some(target_idx) = scan_partition {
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
                    "{}",
                    cli_tr_fmt(
                        "cli.recover.part_not_found",
                        &[
                            ("idx", &target_idx.to_string()),
                            ("path", &source_path.display().to_string()),
                            (
                                "discovered",
                                &if available.is_empty() {
                                    cli_tr("cli.common.none").to_string()
                                } else {
                                    available.join(", ")
                                },
                            ),
                        ],
                    )
                )
            })?;

        let config = RecoveryScanConfig {
            source_path: source_path.clone(),
            source_kind: detect_partition_scan_source_kind(&source_path),
            mode,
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
                unlocked_session_id,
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
            .ok_or_else(|| {
                miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.common.missing_backend_event",
                        &[("event", "RecoveryScanCompleted")],
                    )
                )
            })?;
        (Some(target_idx), Some(scan_out))
    } else {
        (None, None)
    };

    Ok(RecoverPartitionsOutput {
        report,
        scanned_partition_index,
        scan_result,
    })
}

fn format_discovery_source(src: PartitionDiscoverySource) -> &'static str {
    match src {
        PartitionDiscoverySource::PrimaryGpt => cli_tr("cli.recover.disc_primary_gpt"),
        PartitionDiscoverySource::BackupGpt => cli_tr("cli.recover.disc_backup_gpt"),
        PartitionDiscoverySource::Mbr => cli_tr("cli.recover.disc_mbr"),
        PartitionDiscoverySource::FilesystemSignatureScan => cli_tr("cli.recover.disc_sig_scan"),
    }
}

fn format_partition_status(status: LostPartitionStatus) -> &'static str {
    match status {
        LostPartitionStatus::Existing => cli_tr("cli.recover.part_existing"),
        LostPartitionStatus::DeletedOrLost => cli_tr("cli.recover.part_deleted"),
        LostPartitionStatus::BackupTableRecovered => cli_tr("cli.recover.part_backup_rec"),
    }
}

fn format_partition_confidence(conf: PartitionConfidence) -> &'static str {
    match conf {
        PartitionConfidence::High => cli_tr("cli.recover.conf_high"),
        PartitionConfidence::Medium => cli_tr("cli.recover.conf_medium"),
        PartitionConfidence::Low => cli_tr("cli.recover.conf_low"),
    }
}

fn write_partitions_human(
    out: &mut dyn Write,
    output: &RecoverPartitionsOutput,
) -> miette::Result<()> {
    let report = &output.report;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.read_only_line",
            &[("notice", &report.read_only_notice)],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.lost_part_header",
            &[
                ("path", &report.source_path.display().to_string()),
                ("size", &format_bytes(report.total_bytes)),
                ("sector", &report.sector_size.to_string()),
                ("scheme", format_scheme(report.primary_scheme)),
                (
                    "backup",
                    cli_tr(if report.backup_gpt_valid {
                        "cli.common.yes"
                    } else {
                        "cli.common.no"
                    }),
                ),
            ],
        )
    )
    .into_diagnostic()?;

    for w in &report.warnings {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.recover.warning_line", &[("msg", w)])
        )
        .into_diagnostic()?;
    }

    writeln!(out).into_diagnostic()?;
    if report.partitions.is_empty() {
        writeln!(out, "{}", cli_tr("cli.recover.no_partitions")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{} {:>12} {:>10} {} {} {} {} {}",
            pad_display(cli_tr("cli.recover.col_index"), 5),
            cli_tr("cli.recover.col_offset"),
            cli_tr("cli.analyze.col_size"),
            pad_display(cli_tr("cli.recover.col_fs"), 10),
            pad_display(cli_tr("cli.analyze.col_label"), 16),
            pad_display(cli_tr("cli.tools.col_source"), 12),
            pad_display(cli_tr("cli.scan.col_status"), 15),
            cli_tr("cli.recover.col_confidence"),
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
            "{}",
            cli_tr_fmt("cli.recover.virt_part_scan", &[("idx", &idx.to_string())])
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "RecoverySessionsReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &sessions);
    }

    if sessions.is_empty() {
        writeln!(out, "{}", cli_tr("cli.recover.no_sessions")).into_diagnostic()?;
        return Ok(());
    }
    writeln!(
        out,
        "{} {} {:>10} {:>10} {}",
        pad_display(cli_tr("cli.recover.col_session_id"), 24),
        pad_display(cli_tr("cli.scan.col_status"), 12),
        cli_tr("cli.recover.col_candidates"),
        cli_tr("cli.recover.col_scanned"),
        cli_tr("cli.tools.col_source"),
    )
    .into_diagnostic()?;
    for s in &sessions {
        writeln!(
            out,
            "{} {} {:>10} {:>10} {}",
            pad_display(&s.id, 24),
            pad_display(&s.status, 12),
            format_number(s.candidate_count),
            format_bytes(s.scanned_bytes),
            s.source_path
        )
        .into_diagnostic()?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_sessions_show(
    session_id: String,
    category: Option<MediaCategory>,
    recoverability: Option<String>,
    search: Option<String>,
    limit: usize,
    offset: usize,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(
        backend,
        CoreCommand::LoadRecoverySession {
            session_id,
            category,
            recoverability,
            search,
            limit,
            offset,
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "RecoverySessionLoaded")],
                )
            )
        })?;

    if json {
        return write_json(out, &payload);
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.session_detail_header",
            &[
                ("id", &payload.session.id),
                ("status", &payload.session.status),
                ("fs", &payload.session.filesystem),
                ("mode", &payload.session.scan_mode),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.candidates_shown",
            &[("count", &format_number(payload.candidates.len()))],
        )
    )
    .into_diagnostic()?;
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
            "{}",
            cli_tr_fmt("cli.recover.session_del_dry", &[("id", &session_id)])
        )
        .into_diagnostic()?;
        return Ok(());
    }

    if !yes {
        let prompt = cli_tr_fmt("cli.recover.session_del_prompt", &[("id", &session_id)]);
        if !confirm.confirm_action(&prompt, "recovery session delete")? {
            return Err(CliExitError::cancelled(cli_tr("cli.recover.session_del_aborted")).into());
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "RecoverySessionDeleted")],
                )
            )
        })?;

    if !payload.deleted {
        if !json {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.recover.session_not_found",
                    &[("id", &payload.session_id)]
                )
            )
            .into_diagnostic()?;
        }
        return Err(CliExitError::not_found(
            "session_not_found",
            cli_tr_fmt(
                "cli.recover.session_not_found_err",
                &[("id", &payload.session_id)],
            ),
        )
        .into());
    }

    if json {
        return write_json(out, &payload);
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.session_deleted",
            &[("id", &payload.session_id)]
        )
    )
    .into_diagnostic()?;
    Ok(())
}

async fn run_repair_mp4(
    args: RecoverRepairMp4Args,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let broken_path = resolve_cwd_path(args.broken)?;
    let reference_path = resolve_cwd_path(args.reference)?;
    let output_path = resolve_cwd_path(args.out)?;

    if !args.dry_run && !args.yes {
        let prompt = cli_tr_fmt(
            "cli.recover.mp4_prompt",
            &[
                ("broken", &broken_path.display().to_string()),
                ("reference", &reference_path.display().to_string()),
                ("out", &output_path.display().to_string()),
            ],
        );
        if !confirm.confirm_action(&prompt, "MP4 repair")? {
            return Err(CliExitError::cancelled(cli_tr("cli.recover.mp4_aborted")).into());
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "Mp4RepairCompleted")],
                )
            )
        })?;

    if json {
        return write_json(out, &report);
    }

    write_mp4_repair_human(out, &report)
}

async fn run_macb(
    args: RecoverMacbArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    password: &PasswordPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let cluster_window_secs = args.cluster_window_secs;
    let allow_failing_drive = args.allow_failing_drive;

    let output = if args.unlock.is_requested() {
        let (res, _) = with_optional_inline_unlock(
            PathBuf::from(&args.source),
            None,
            &args.unlock,
            backend,
            password,
            |source_path, unlocked_session_id, _info| {
                let backend = Arc::clone(backend);
                async move {
                    let scan_sid = scan_for_macb_session(
                        source_path,
                        ScanMode::UnusedOnly,
                        allow_failing_drive,
                        unlocked_session_id,
                        &backend,
                    )
                    .await?;
                    build_macb_output(scan_sid, cluster_window_secs, &backend).await
                }
            },
        )
        .await?;
        res
    } else {
        let treat_as_source = args.unlocked_session.is_some()
            || args.source.starts_with("unlocked://")
            || args.source.starts_with("raid://")
            || std::fs::symlink_metadata(&args.source).is_ok();

        let session_id = if treat_as_source {
            let source_path = resolve_recovery_source_path(PathBuf::from(&args.source))?;
            scan_for_macb_session(
                source_path,
                ScanMode::UnusedOnly,
                allow_failing_drive,
                args.unlocked_session,
                backend,
            )
            .await?
        } else {
            args.source
        };

        build_macb_output(session_id, cluster_window_secs, backend).await?
    };

    if json {
        return write_json(out, &output);
    }
    if args.csv {
        write!(out, "{}", output.mactime_csv).into_diagnostic()?;
        return Ok(());
    }
    write_macb_human(out, &output.report)
}

async fn scan_for_macb_session(
    source_path: PathBuf,
    mode: ScanMode,
    allow_failing_drive: bool,
    unlocked_session_id: Option<String>,
    backend: &Arc<dyn CoreBackend>,
) -> miette::Result<String> {
    let scan_events = run_command(
        backend,
        CoreCommand::StartRecoveryScan {
            source_path,
            mode,
            categories: Vec::new(),
            resume_session_id: None,
            allow_failing_drive,
            unlocked_session_id,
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "RecoveryScanCompleted")],
                )
            )
        })
}

async fn build_macb_output(
    session_id: String,
    cluster_window_secs: i64,
    backend: &Arc<dyn CoreBackend>,
) -> miette::Result<RecoverMacbOutput> {
    let events = run_command(
        backend,
        CoreCommand::BuildRecoveryMacbTimeline {
            session_id,
            cluster_window_secs,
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "RecoveryMacbTimelineReady")],
                )
            )
        })?;
    Ok(RecoverMacbOutput {
        report,
        mactime_csv,
    })
}

fn write_macb_human(out: &mut dyn Write, report: &MacbTimelineReport) -> miette::Result<()> {
    let events_str = cli_tr_plural_fmt(
        "cli.unit.events",
        report.total_events,
        &[("count", &format_number(report.total_events))],
    );
    let clusters_str = cli_tr_plural_fmt(
        "cli.unit.clusters",
        report.clusters.len(),
        &[("count", &format_number(report.clusters.len()))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.macb_header",
            &[
                ("events", &events_str),
                ("clusters", &clusters_str),
                ("window", &report.cluster_window_secs.to_string()),
            ],
        )
    )
    .into_diagnostic()?;
    if report.entries.is_empty() {
        writeln!(out, "{}", cli_tr("cli.recover.macb_empty")).into_diagnostic()?;
        return Ok(());
    }
    writeln!(
        out,
        "\n{} {:<6} {:>10} {} {}",
        pad_display(cli_tr("cli.recover.col_timestamp"), 22),
        "MACB",
        cli_tr("cli.analyze.col_size"),
        pad_display(cli_tr("cli.tools.col_kind"), 16),
        cli_tr("cli.analyze.col_path"),
    )
    .into_diagnostic()?;
    let lang = current_cli_lang();
    for e in report.entries.iter().take(100) {
        writeln!(
            out,
            "{:<22} {:<6} {:>10} {} {}",
            format_datetime(lang, e.timestamp),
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
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    password: &PasswordPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if args.patterns.is_empty() || args.patterns.iter().all(|p| p.is_empty()) {
        return Err(CliExitError::usage(
            "missing_search_pattern",
            cli_tr("cli.recover.missing_pattern"),
        )
        .into());
    }
    let request = KeywordSearchRequest {
        patterns: args.patterns,
        is_regex: args.regex,
        case_insensitive: args.ignore_case,
        context_bytes: args.context_bytes,
        max_hits: args.max_hits,
    };
    let use_free_map = !args.raw;

    let (report, _) = with_optional_inline_unlock(
        args.source,
        args.unlocked_session,
        &args.unlock,
        backend,
        password,
        |source_path, unlocked_session_id, _info| {
            let backend = Arc::clone(backend);
            async move {
                execute_keyword_search(
                    source_path,
                    request,
                    use_free_map,
                    unlocked_session_id,
                    &backend,
                )
                .await
            }
        },
    )
    .await?;

    if json {
        return write_json(out, &report);
    }

    write_search_human(out, &report)
}

async fn execute_keyword_search(
    source_path: PathBuf,
    request: KeywordSearchRequest,
    use_free_map: bool,
    unlocked_session_id: Option<String>,
    backend: &Arc<dyn CoreBackend>,
) -> miette::Result<KeywordSearchReport> {
    let events = run_command(
        backend,
        CoreCommand::SearchUnallocatedKeywords {
            source_path,
            request,
            use_free_map,
            unlocked_session_id,
        },
    )
    .await?;
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::UnallocatedKeywordSearchReady(r) => Some(*r),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "UnallocatedKeywordSearchReady")],
                )
            )
        })
}

fn write_search_human(out: &mut dyn Write, report: &KeywordSearchReport) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.search_header",
            &[
                ("bytes", &format_bytes(report.bytes_searched)),
                ("hits", &format_number(report.hits.len())),
                (
                    "truncated",
                    cli_tr(if report.truncated {
                        "cli.common.yes"
                    } else {
                        "cli.common.no"
                    }),
                ),
                (
                    "cancelled",
                    cli_tr(if report.cancelled {
                        "cli.common.yes"
                    } else {
                        "cli.common.no"
                    }),
                ),
            ],
        )
    )
    .into_diagnostic()?;
    let zone_unalloc = cli_tr("cli.recover.zone_unalloc");
    let zone_raw = cli_tr("cli.recover.zone_raw");
    for hit in &report.hits {
        let zone = if hit.is_unallocated {
            zone_unalloc
        } else {
            zone_raw
        };
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.recover.search_hit_line",
                &[
                    ("offset", &format!("{:x}", hit.offset)),
                    ("zone", zone),
                    ("pattern", &hit.pattern),
                    ("matched", &hit.matched_text),
                    ("preview", &hit.context_preview),
                ],
            )
        )
        .into_diagnostic()?;
    }
    Ok(())
}

async fn run_snapper(
    cmd: RecoverSnapperSubcommand,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match cmd {
        RecoverSnapperSubcommand::Diff {
            config,
            pre_id,
            post_id,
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
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "SnapperDiffReady")],
                        )
                    )
                })?;
            if json {
                return write_json(out, &report);
            }
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.recover.snapper_diff_header",
                    &[
                        ("cfg", &report.config_name),
                        ("pre", &report.pre_id.to_string()),
                        ("post", &report.post_id.to_string()),
                        ("created", &format_number(report.created_count)),
                        ("deleted", &format_number(report.deleted_count)),
                        ("modified", &format_number(report.modified_count)),
                    ],
                )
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
        } => {
            if !dry_run && !yes {
                let prompt = cli_tr_fmt(
                    "cli.recover.snapper_rollback_prompt",
                    &[("cfg", &config), ("id", &snapshot_id.to_string())],
                );
                if !confirm.confirm_action(&prompt, "snapper rollback")? {
                    return Err(CliExitError::cancelled(cli_tr(
                        "cli.recover.snapper_rollback_aborted",
                    ))
                    .into());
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
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "SnapperRollbackCompleted")],
                        )
                    )
                })?;
            if json {
                return write_json(out, &result);
            }
            let mode_tag = if result.dry_run {
                cli_tr("cli.common.dry_run_tag")
            } else {
                ""
            };
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.recover.snapper_rollback_line",
                    &[
                        ("mode_tag", mode_tag),
                        ("cfg", &result.config_name),
                        ("id", &result.snapshot_id.to_string()),
                        (
                            "succeeded",
                            cli_tr(if result.succeeded {
                                "cli.common.yes"
                            } else {
                                "cli.common.no"
                            }),
                        ),
                        ("cmd", &result.command_preview),
                    ],
                )
            )
            .into_diagnostic()?;
            writeln!(out, "  {}", result.detail).into_diagnostic()?;
            Ok(())
        }
    }
}

fn read_unlock_secret_file(path: &Path) -> miette::Result<SecretRecoveryKey> {
    const MAX_UNLOCK_KEY_FILE_BYTES: u64 = 4096;

    let resolved = resolve_cwd_path(path.to_path_buf())?;
    let meta = std::fs::symlink_metadata(&resolved).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            miette::Report::new(CliExitError::not_found(
                "unlock_key_file_not_found",
                cli_tr_fmt(
                    "cli.recover.unlock_key_missing",
                    &[("path", &resolved.display().to_string())],
                ),
            ))
        } else {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.recover.unlock_key_stat",
                    &[
                        ("path", &resolved.display().to_string()),
                        ("err", &err.to_string()),
                    ],
                )
            )
        }
    })?;

    if meta.file_type().is_symlink() {
        return Err(CliExitError::usage(
            "unlock_key_file_symlink",
            cli_tr_fmt(
                "cli.recover.unlock_key_symlink",
                &[("path", &resolved.display().to_string())],
            ),
        )
        .into());
    }
    if !meta.is_file() {
        return Err(CliExitError::usage(
            "unlock_key_file_not_regular",
            cli_tr_fmt(
                "cli.recover.unlock_key_not_regular",
                &[("path", &resolved.display().to_string())],
            ),
        )
        .into());
    }
    if meta.len() > MAX_UNLOCK_KEY_FILE_BYTES {
        return Err(CliExitError::usage(
            "unlock_key_file_too_large",
            cli_tr_fmt(
                "cli.recover.unlock_key_too_large",
                &[
                    ("path", &resolved.display().to_string()),
                    ("max", &MAX_UNLOCK_KEY_FILE_BYTES.to_string()),
                ],
            ),
        )
        .into());
    }

    let mut bytes = Zeroizing::new(std::fs::read(&resolved).into_diagnostic()?);
    let raw_bytes = std::mem::take(&mut *bytes);
    let text = Zeroizing::new(String::from_utf8(raw_bytes).map_err(|err| {
        drop(Zeroizing::new(err.into_bytes()));
        miette!(
            "{}",
            cli_tr_fmt(
                "cli.recover.unlock_key_invalid_utf8",
                &[("path", &resolved.display().to_string())],
            )
        )
    })?);
    drop(bytes);

    let mut raw = text;
    while raw.ends_with('\n') || raw.ends_with('\r') {
        raw.pop();
    }
    if raw.is_empty() {
        return Err(miette!(
            "{}",
            cli_tr_fmt(
                "cli.recover.unlock_key_empty_file",
                &[("path", &resolved.display().to_string())],
            )
        ));
    }
    Ok(SecretRecoveryKey::new(std::mem::take(&mut *raw)))
}

fn acquire_unlock_credential(
    passphrase_stdin: bool,
    recovery_key_stdin: bool,
    key_file: Option<&Path>,
    password: &PasswordPolicy,
    hint_flag_names: &str,
) -> miette::Result<UnlockCredential> {
    if let Some(file_path) = key_file {
        let key = read_unlock_secret_file(file_path)?;
        return Ok(UnlockCredential::Passphrase(key));
    }

    if !passphrase_stdin && !recovery_key_stdin {
        return Err(CliExitError::usage(
            "missing_unlock_secret_source",
            cli_tr_fmt(
                "cli.recover.unlock_secret_source_missing",
                &[("flags", hint_flag_names)],
            ),
        )
        .into());
    }

    let elev_secret = password.read_stdin_password()?;
    let mut raw = Zeroizing::new(elev_secret.expose().to_string());
    drop(elev_secret);
    while raw.ends_with('\n') || raw.ends_with('\r') {
        raw.pop();
    }
    if raw.is_empty() {
        return Err(miette!(
            "{}",
            cli_tr("cli.recover.unlock_secret_empty_stdin")
        ));
    }
    let key = SecretRecoveryKey::new(std::mem::take(&mut *raw));
    if recovery_key_stdin {
        Ok(UnlockCredential::RecoveryPassword(key))
    } else {
        Ok(UnlockCredential::Passphrase(key))
    }
}

async fn close_unlocked_volume_checked(
    backend: &Arc<dyn CoreBackend>,
    session_id: &str,
) -> miette::Result<()> {
    run_command(
        backend,
        CoreCommand::CloseUnlockedVolume {
            session_id: session_id.to_string(),
        },
    )
    .await?;
    Ok(())
}

async fn open_unlocked_volume(
    backend: &Arc<dyn CoreBackend>,
    source_path: PathBuf,
    partition_offset: Option<u64>,
    partition_length: Option<u64>,
    expected_kind: Option<EncryptedContainerKindArg>,
    credential: UnlockCredential,
) -> miette::Result<(String, UnlockVolumeInfo)> {
    let unlock_events = run_command(
        backend,
        CoreCommand::UnlockEncryptedVolume {
            source_path,
            partition_offset,
            partition_length,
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "EncryptedVolumeUnlocked")],
                )
            )
        })?;

    if let Some(requested_kind) = expected_kind {
        let requested: EncryptedContainerKind = requested_kind.into();
        if info.container_kind != requested {
            if let Err(close_err) = close_unlocked_volume_checked(backend, &session_id).await {
                tracing::warn!(
                    %close_err,
                    "failed to close unlocked volume after container kind mismatch"
                );
            }
            return Err(miette!(
                "{}",
                cli_tr_fmt(
                    "cli.recover.unlock_kind_mismatch",
                    &[
                        ("requested", &format!("{requested:?}")),
                        ("detected", &format!("{:?}", info.container_kind)),
                    ],
                )
            ));
        }
    }

    Ok((session_id, info))
}

async fn with_optional_inline_unlock<T, F, Fut>(
    source: PathBuf,
    explicit_unlocked_session: Option<String>,
    inline: &RecoverInlineUnlockArgs,
    backend: &Arc<dyn CoreBackend>,
    password: &PasswordPolicy,
    op: F,
) -> miette::Result<(T, Option<UnlockVolumeInfo>)>
where
    F: FnOnce(PathBuf, Option<String>, Option<UnlockVolumeInfo>) -> Fut,
    Fut: std::future::Future<Output = miette::Result<T>>,
{
    if !inline.is_requested() {
        let source_path = resolve_recovery_source_path(source)?;
        let out = op(source_path, explicit_unlocked_session, None).await?;
        return Ok((out, None));
    }

    let physical_source = resolve_recovery_source_path(source)?;
    let credential = acquire_unlock_credential(
        inline.unlock_passphrase_stdin,
        inline.unlock_recovery_key_stdin,
        inline.unlock_key_file.as_deref(),
        password,
        "--unlock-passphrase-stdin, --unlock-recovery-key-stdin, or --unlock-key-file",
    )?;
    let (session_id, info) = open_unlocked_volume(
        backend,
        physical_source,
        inline.unlock_offset,
        inline.unlock_length,
        inline.unlock_kind,
        credential,
    )
    .await?;

    let unlocked_uri = PathBuf::from(format!("unlocked://{session_id}"));
    let op_res = op(unlocked_uri, Some(session_id.clone()), Some(info.clone())).await;
    let close_res = close_unlocked_volume_checked(backend, &session_id).await;
    match (op_res, close_res) {
        (Ok(val), Ok(())) => Ok((val, Some(info))),
        (Ok(_), Err(close_err)) => Err(close_err),
        (Err(err), close_outcome) => {
            if let Err(close_err) = close_outcome {
                tracing::warn!(%close_err, session_id = %session_id, "failed to close unlocked volume during error cleanup");
            }
            Err(err)
        }
    }
}

async fn run_unlock(
    args: RecoverUnlockArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    password: &PasswordPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let source_path = resolve_cwd_path(args.source.clone())?;
    let credential = acquire_unlock_credential(
        args.passphrase_stdin,
        args.recovery_key_stdin,
        args.key_file.as_deref(),
        password,
        "--passphrase-stdin, --recovery-key-stdin, or --key-file",
    )?;

    let (session_id, info) = open_unlocked_volume(
        backend,
        source_path,
        args.offset,
        args.length,
        args.kind,
        credential,
    )
    .await?;

    let unlocked_uri = PathBuf::from(format!("unlocked://{session_id}"));
    let scan_mode: ScanMode = args.mode.into();
    let nsrl_skip = args.nsrl_bloom.then_some(true);

    let exec_result: miette::Result<RecoverUnlockOutput> = async {
        let scan_result = if args.scan {
            let events = run_command(
                backend,
                CoreCommand::StartRecoveryScan {
                    source_path: unlocked_uri.clone(),
                    mode: scan_mode,
                    categories: Vec::new(),
                    resume_session_id: None,
                    allow_failing_drive: false,
                    unlocked_session_id: Some(session_id.clone()),
                    nsrl_skip_known_good: nsrl_skip,
                },
            )
            .await?;
            let scan_out = events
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
                .ok_or_else(|| {
                    miette!(
                        "{}",
                        cli_tr_fmt(
                            "cli.common.missing_backend_event",
                            &[("event", "RecoveryScanCompleted")],
                        )
                    )
                })?;
            Some(scan_out)
        } else {
            None
        };

        let partitions_result = if args.exec_partitions {
            Some(
                execute_partitions_query(
                    unlocked_uri.clone(),
                    None,
                    scan_mode,
                    Some(session_id.clone()),
                    backend,
                )
                .await?,
            )
        } else {
            None
        };

        let search_result = if !args.exec_search.is_empty() {
            if args.exec_search.iter().all(|p| p.is_empty()) {
                return Err(CliExitError::usage(
                    "missing_search_pattern",
                    cli_tr("cli.recover.exec_search_empty"),
                )
                .into());
            }
            Some(
                execute_keyword_search(
                    unlocked_uri.clone(),
                    KeywordSearchRequest {
                        patterns: args.exec_search,
                        is_regex: args.exec_regex,
                        case_insensitive: args.exec_ignore_case,
                        context_bytes: 32,
                        max_hits: 200,
                    },
                    true,
                    Some(session_id.clone()),
                    backend,
                )
                .await?,
            )
        } else {
            None
        };

        let macb_result = if args.exec_macb {
            let target_scan_sid = if let Some(ref scan) = scan_result {
                scan.session_id.clone()
            } else {
                scan_for_macb_session(
                    unlocked_uri.clone(),
                    scan_mode,
                    false,
                    Some(session_id.clone()),
                    backend,
                )
                .await?
            };
            Some(build_macb_output(target_scan_sid, 300, backend).await?)
        } else {
            None
        };

        let hex_result = if args.exec_hex {
            Some(
                execute_hex_read(
                    unlocked_uri.clone(),
                    args.hex_offset,
                    args.hex_length,
                    backend,
                )
                .await?,
            )
        } else {
            None
        };

        Ok(RecoverUnlockOutput {
            session_id: session_id.clone(),
            info,
            scan_result,
            partitions_result,
            search_result,
            macb_result,
            hex_result,
            session_closed: true,
        })
    }
    .await;

    let close_res = close_unlocked_volume_checked(backend, &session_id).await;
    let payload = match (exec_result, close_res) {
        (Ok(payload), Ok(())) => payload,
        (Ok(_), Err(close_err)) => return Err(close_err),
        (Err(err), close_outcome) => {
            if let Err(close_err) = close_outcome {
                tracing::warn!(%close_err, session_id = %session_id, "failed to close unlocked volume during unlock cleanup");
            }
            return Err(err);
        }
    };

    if json {
        return write_json(out, &payload);
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.unlock_ram_header",
            &[
                ("session", &payload.session_id),
                ("kind", &format!("{:?}", payload.info.container_kind)),
                ("cipher", &payload.info.cipher),
                ("bits", &payload.info.key_bits.to_string()),
                ("sector", &payload.info.sector_size.to_string()),
                ("size", &format_bytes(payload.info.volume_size_bytes)),
                (
                    "closed",
                    cli_tr(if payload.session_closed {
                        "cli.common.yes"
                    } else {
                        "cli.common.no"
                    }),
                ),
            ],
        )
    )
    .into_diagnostic()?;
    if let Some(ref lbl) = payload.info.label {
        writeln!(out, "  Label: {lbl}").into_diagnostic()?;
    }
    if let Some(ref uuid) = payload.info.volume_uuid {
        writeln!(out, "  UUID:  {uuid}").into_diagnostic()?;
    }
    for w in &payload.info.warnings {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.recover.warning_indent", &[("msg", w)])
        )
        .into_diagnostic()?;
    }
    let mut ran_inline_op = false;
    if let Some(ref scan) = payload.scan_result {
        ran_inline_op = true;
        writeln!(out).into_diagnostic()?;
        write_scan_summary_human(out, scan)?;
    }
    if let Some(ref parts) = payload.partitions_result {
        ran_inline_op = true;
        writeln!(out).into_diagnostic()?;
        write_partitions_human(out, parts)?;
    }
    if let Some(ref search) = payload.search_result {
        ran_inline_op = true;
        writeln!(out).into_diagnostic()?;
        write_search_human(out, search)?;
    }
    if let Some(ref macb) = payload.macb_result {
        ran_inline_op = true;
        writeln!(out).into_diagnostic()?;
        write_macb_human(out, &macb.report)?;
    }
    if let Some(ref hex) = payload.hex_result {
        ran_inline_op = true;
        writeln!(out).into_diagnostic()?;
        write_hex_human(out, hex)?;
    }
    if !ran_inline_op {
        writeln!(out, "{}", cli_tr("cli.recover.unlock_ram_note")).into_diagnostic()?;
    }
    Ok(())
}

async fn run_lock(
    session_id: String,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::CloseUnlockedVolume { session_id }).await?;
    let closed_id = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::UnlockedVolumeClosed { session_id } => Some(session_id),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "UnlockedVolumeClosed")],
                )
            )
        })?;
    let payload = RecoverLockOutput {
        session_id: closed_id,
        closed: true,
    };
    if json {
        return write_json(out, &payload);
    }
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.session_closed_line",
            &[("id", &payload.session_id)],
        )
    )
    .into_diagnostic()?;
    Ok(())
}

async fn execute_hex_read(
    source_path: PathBuf,
    offset: u64,
    length: usize,
    backend: &Arc<dyn CoreBackend>,
) -> miette::Result<RecoverHexOutput> {
    let events = run_command(
        backend,
        CoreCommand::ReadRecoverySourceHex {
            source_path,
            offset,
            length,
        },
    )
    .await?;
    let (source_path, offset, bytes) = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoverySourceHexReady {
                source_path,
                offset,
                bytes,
            } => Some((source_path, offset, bytes)),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "RecoverySourceHexReady")],
                )
            )
        })?;
    let hex = bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    Ok(RecoverHexOutput {
        source_path,
        offset,
        length: bytes.len(),
        hex,
        bytes,
    })
}

async fn run_hex(
    args: RecoverHexArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    password: &PasswordPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let offset = args.offset;
    let length = args.length;
    let (payload, _) = with_optional_inline_unlock(
        args.source,
        args.unlocked_session,
        &args.unlock,
        backend,
        password,
        |source_path, _unlocked_session_id, _info| {
            let backend = Arc::clone(backend);
            async move { execute_hex_read(source_path, offset, length, &backend).await }
        },
    )
    .await?;

    if json {
        return write_json(out, &payload);
    }
    write_hex_human(out, &payload)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RecoverHexInspectOutput {
    source_path: PathBuf,
    virtual_disk_format: Option<String>,
    window: broomie_core::recovery::HexWindow,
    source_entropy_sparkline: String,
    source_entropy_bins: Vec<broomie_core::recovery::EntropyBin>,
    search_hits: Vec<broomie_core::recovery::HexSearchHit>,
}

async fn run_hex_inspect(
    args: RecoverHexInspectArgs,
    json: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let source_path = resolve_recovery_source_path(args.source)?;
    let offset = args.offset;
    let length = args.length;
    let search_hex = args.search_hex;
    let search_ascii = args.search_ascii;
    let ignore_case = args.ignore_case;
    let entropy_bins = args.entropy_bins;
    let max_scan_bytes = args.max_scan_bytes;

    let output =
        tokio::task::spawn_blocking(move || -> Result<RecoverHexInspectOutput, miette::Report> {
            use broomie_core::recovery::{
                HexSearchQuery, ReadAt, SourceFile, compute_entropy_sparkline,
                format_entropy_sparkline, inspect_hex_window, parse_hex_pattern,
                search_hex_or_ascii,
            };
            let sf = SourceFile::open(&source_path).into_diagnostic()?;
            let vdisk_fmt = sf.virtual_disk_format().map(|f| f.to_string());
            let total = sf.len().into_diagnostic()?;
            let window = inspect_hex_window(&sf, offset, length).into_diagnostic()?;
            let source_entropy_bins =
                compute_entropy_sparkline(&sf, 0, total, entropy_bins).into_diagnostic()?;
            let source_entropy_sparkline = format_entropy_sparkline(&source_entropy_bins);
            let search_hits = if let Some(ref hx) = search_hex {
                let pat = parse_hex_pattern(hx).into_diagnostic()?;
                search_hex_or_ascii(
                    &sf,
                    &HexSearchQuery::HexBytes(pat),
                    offset,
                    max_scan_bytes,
                    64,
                )
                .into_diagnostic()?
            } else if let Some(ref txt) = search_ascii {
                search_hex_or_ascii(
                    &sf,
                    &HexSearchQuery::Ascii {
                        text: txt.clone(),
                        case_insensitive: ignore_case,
                    },
                    offset,
                    max_scan_bytes,
                    64,
                )
                .into_diagnostic()?
            } else {
                Vec::new()
            };
            Ok(RecoverHexInspectOutput {
                source_path,
                virtual_disk_format: vdisk_fmt,
                window,
                source_entropy_sparkline,
                source_entropy_bins,
                search_hits,
            })
        })
        .await
        .into_diagnostic()??;

    if json {
        return write_json(out, &output);
    }
    writeln!(
        out,
        "Hex Inspector (O_RDONLY): {} (len={} B{})",
        output.source_path.display(),
        output.window.source_len,
        output
            .virtual_disk_format
            .as_deref()
            .map(|f| format!(", container={f}"))
            .unwrap_or_default()
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "Entropy Sparkline: {} (window: {})",
        output.source_entropy_sparkline, output.window.entropy_sparkline
    )
    .into_diagnostic()?;
    if !output.window.overlays.is_empty() {
        writeln!(out, "Decoded Structure Overlays:").into_diagnostic()?;
        for ov in &output.window.overlays {
            writeln!(out, "  [0x{:x}] {} — {}", ov.offset, ov.format, ov.summary)
                .into_diagnostic()?;
            for f in &ov.fields {
                writeln!(
                    out,
                    "    - {} (@0x{:x}, {}B): {}",
                    f.name, f.offset, f.length, f.value
                )
                .into_diagnostic()?;
            }
        }
    }
    if !output.search_hits.is_empty() {
        writeln!(out, "Search Hits ({}):", output.search_hits.len()).into_diagnostic()?;
        for h in &output.search_hits {
            writeln!(out, "  0x{:08x} ({}B): {}", h.offset, h.length, h.preview)
                .into_diagnostic()?;
        }
    }
    writeln!(out, "{}", output.window.formatted_dump).into_diagnostic()?;
    Ok(())
}

async fn run_sqlite_salvage(
    args: RecoverSqliteArgs,
    json: bool,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let source_path = resolve_cwd_path(args.source)?;
    let out_path = resolve_cwd_path(args.out)?;
    if !args.dry_run && !args.yes {
        let prompt = format!(
            "Salvage SQLite database '{}' (O_RDONLY) into '{}'?",
            source_path.display(),
            out_path.display()
        );
        if !confirm.confirm_action(&prompt, "sqlite forensic salvage")? {
            return Err(CliExitError::cancelled(cli_tr("cli.recover.export_aborted")).into());
        }
    }
    let opts = broomie_core::recovery::SqliteSalvageOptions {
        format: args.format.map(|f| match f {
            SqliteSalvageFormatArg::Sqlite => {
                broomie_core::recovery::SqliteSalvageOutputFormat::Sqlite
            }
            SqliteSalvageFormatArg::Sql => broomie_core::recovery::SqliteSalvageOutputFormat::Sql,
        }),
        conflict_policy: args.conflict.into(),
        allow_unknown_destination: args.allow_unknown_dest,
        dry_run: args.dry_run,
        forbidden_prefixes: Vec::new(),
    };
    let report = tokio::task::spawn_blocking(move || {
        broomie_core::recovery::salvage_sqlite_to_path(&source_path, &out_path, &opts)
    })
    .await
    .into_diagnostic()?
    .into_diagnostic()?;

    if json {
        return write_json(out, &report);
    }
    writeln!(
        out,
        "SQLite Forensic Salvage (O_RDONLY): {} -> {}",
        report.source_path.display(),
        report
            .output_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "(dry-run)".to_string())
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Pages: {} × {}B (header_valid={}) | WAL frames: {} | Freelist pages: {}",
        report.total_pages,
        report.page_size,
        report.header_valid,
        report.wal_frames_parsed,
        report.freelist_pages_scanned
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Recovered rows: live={} wal={} freelist={} orphan={} across {} tables",
        report.live_rows,
        report.wal_rows,
        report.freelist_rows,
        report.orphan_rows,
        report.tables.len()
    )
    .into_diagnostic()?;
    Ok(())
}

async fn run_git_salvage(
    args: RecoverGitSalvageArgs,
    json: bool,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let source_path = resolve_cwd_path(args.source)?;
    let out_dir = resolve_cwd_path(args.out)?;
    if !args.dry_run && !args.yes {
        let prompt = format!(
            "Salvage Git objects & packfiles from '{}' (O_RDONLY) into '{}'?",
            source_path.display(),
            out_dir.display()
        );
        if !confirm.confirm_action(&prompt, "git forensic salvage")? {
            return Err(CliExitError::cancelled(cli_tr("cli.recover.export_aborted")).into());
        }
    }
    let opts = broomie_core::recovery::GitSalvageOptions {
        conflict_policy: args.conflict.into(),
        allow_unknown_destination: args.allow_unknown_dest,
        dry_run: args.dry_run,
        max_scan_bytes: args.max_scan_bytes,
        forbidden_prefixes: Vec::new(),
    };
    let report = tokio::task::spawn_blocking(move || {
        broomie_core::recovery::salvage_git_from_path(&source_path, &out_dir, &opts)
    })
    .await
    .into_diagnostic()?
    .into_diagnostic()?;

    if json {
        return write_json(out, &report);
    }
    writeln!(
        out,
        "Git Forensic Salvage (O_RDONLY): {} -> {}",
        report.source_path.display(),
        report
            .output_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "(dry-run)".to_string())
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Objects: {} unique (loose={}, packs={} -> {} packed) | commits={} trees={} blobs={} tags={} | reconstructed files={}",
        report.total_unique_objects,
        report.loose_objects,
        report.packfiles_parsed,
        report.pack_objects,
        report.commits_found,
        report.trees_found,
        report.blobs_found,
        report.tags_found,
        report.reconstructed_files
    )
    .into_diagnostic()?;
    Ok(())
}

fn write_hex_human(out: &mut dyn Write, payload: &RecoverHexOutput) -> miette::Result<()> {
    let bytes_str = cli_tr_plural_fmt(
        "cli.unit.bytes",
        payload.bytes.len(),
        &[("count", &format_number(payload.bytes.len()))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.hex_header",
            &[
                ("path", &payload.source_path.display().to_string()),
                ("offset", &format!("{:x}", payload.offset)),
                ("bytes", &bytes_str),
            ],
        )
    )
    .into_diagnostic()?;
    for (row_idx, chunk) in payload.bytes.chunks(16).enumerate() {
        let row_addr = payload.offset.saturating_add((row_idx * 16) as u64);
        let mut hex_col = String::with_capacity(48);
        let mut ascii_col = String::with_capacity(16);
        for (i, b) in chunk.iter().enumerate() {
            use std::fmt::Write as _;
            write!(hex_col, "{b:02x} ").into_diagnostic()?;
            if i == 7 {
                hex_col.push(' ');
            }
            if b.is_ascii_graphic() || *b == b' ' {
                ascii_col.push(*b as char);
            } else {
                ascii_col.push('.');
            }
        }
        writeln!(out, "0x{row_addr:08x}:  {hex_col:<49} |{ascii_col}|").into_diagnostic()?;
    }
    Ok(())
}

async fn run_check_dest(
    args: RecoverCheckDestArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    password: &PasswordPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let dest_dir = resolve_cwd_path(args.dest_dir)?;
    let (payload, _) = with_optional_inline_unlock(
        args.source,
        args.unlocked_session,
        &args.unlock,
        backend,
        password,
        |source_path, _unlocked_session_id, _info| {
            let backend = Arc::clone(backend);
            let dest_dir = dest_dir.clone();
            async move {
                let events = run_command(
                    &backend,
                    CoreCommand::CheckRecoveryDestination {
                        source_path,
                        dest_dir,
                    },
                )
                .await?;
                let (source_path, dest_dir, check) = events
                    .into_iter()
                    .find_map(|ev| match ev {
                        CoreEvent::RecoveryDestinationChecked {
                            source_path,
                            dest_dir,
                            check,
                        } => Some((source_path, dest_dir, check)),
                        _ => None,
                    })
                    .ok_or_else(|| {
                        miette!(
                            "{}",
                            cli_tr_fmt(
                                "cli.common.missing_backend_event",
                                &[("event", "RecoveryDestinationChecked")],
                            )
                        )
                    })?;
                Ok(RecoverCheckDestOutput {
                    source_path,
                    dest_dir,
                    check,
                })
            }
        },
    )
    .await?;

    if json {
        return write_json(out, &payload);
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.check_dest_header",
            &[
                ("src", &payload.source_path.display().to_string()),
                ("dest", &payload.dest_dir.display().to_string()),
            ],
        )
    )
    .into_diagnostic()?;
    match &payload.check {
        DestinationCheck::Separate => {
            writeln!(out, "{}", cli_tr("cli.recover.dest_separate")).into_diagnostic()?;
        }
        DestinationCheck::SameDrive { reason } => {
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.recover.dest_same", &[("reason", reason)])
            )
            .into_diagnostic()?;
        }
        DestinationCheck::Unknown { reason } => {
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.recover.dest_unknown", &[("reason", reason)])
            )
            .into_diagnostic()?;
        }
    }
    Ok(())
}

async fn run_reload_rules(
    path: Option<PathBuf>,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let user_path = path.map(resolve_cwd_path).transpose()?;
    let events = run_command(
        backend,
        CoreCommand::ReloadExternalCarvingRules {
            user_path: user_path.clone(),
        },
    )
    .await?;
    let loaded_count = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::ExternalCarvingRulesReloaded { count } => Some(count),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "ExternalCarvingRulesReloaded")],
                )
            )
        })?;
    let payload = RecoverReloadRulesOutput {
        user_path,
        loaded_count,
    };
    if json {
        return write_json(out, &payload);
    }
    let rules_str = cli_tr_plural_fmt(
        "cli.unit.external_rules",
        payload.loaded_count,
        &[("count", &format_number(payload.loaded_count))],
    );
    match &payload.user_path {
        Some(p) => writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.recover.reloaded_rules_with_path",
                &[("rules", &rules_str), ("path", &p.display().to_string())],
            )
        )
        .into_diagnostic()?,
        None => writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.recover.reloaded_rules", &[("rules", &rules_str)])
        )
        .into_diagnostic()?,
    }
    Ok(())
}

async fn run_acr_stitch(
    args: RecoverAcrStitchArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let source_path = resolve_recovery_source_path(args.source)?;
    let output_dir = resolve_cwd_path(args.out)?;

    if !args.dry_run && !args.yes {
        let prompt = cli_tr_fmt(
            "cli.recover.acr_prompt",
            &[
                ("src", &source_path.display().to_string()),
                ("out", &output_dir.display().to_string()),
            ],
        );
        if !confirm.confirm_action(&prompt, "ACR camera video stitch")? {
            return Err(CliExitError::cancelled(cli_tr("cli.recover.acr_aborted")).into());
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
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "AcrVideoStitchCompleted")],
                )
            )
        })?;

    if json {
        return write_json(out, &report);
    }

    let mode_tag = if report.dry_run {
        cli_tr("cli.common.dry_run_tag")
    } else {
        ""
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.acr_header",
            &[
                ("mode_tag", mode_tag),
                ("src", &report.source_path.display().to_string()),
                ("out", &report.output_dir.display().to_string()),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.acr_stats",
            &[
                ("vf", &format_number(report.video_frames_stitched)),
                ("af", &format_number(report.audio_frames_stitched)),
                ("gop", &format_number(report.gop_clusters_linked)),
                ("lrv", &format_number(report.lrv_proxies_skipped)),
                ("tel", &format_number(report.telemetry_packets_found)),
                ("written", &format_bytes(report.bytes_written)),
            ],
        )
    )
    .into_diagnostic()?;
    for f in &report.output_files {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.recover.acr_output_line",
                &[("path", &f.display().to_string())],
            )
        )
        .into_diagnostic()?;
    }
    for note in &report.notes {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.analyze.note_indent", &[("note", note)])
        )
        .into_diagnostic()?;
    }
    Ok(())
}

async fn run_raid_scan(
    args: RecoverRaidScanArgs,
    json: bool,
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

    let (session_id, inspection) = raid_ready.ok_or_else(|| {
        miette!(
            "{}",
            cli_tr_fmt(
                "cli.common.missing_backend_event",
                &[("event", "VirtualRaidReady")],
            )
        )
    })?;

    let payload = RecoverRaidScanOutput {
        session_id,
        inspection,
        scan_result,
    };

    if json {
        return write_json(out, &payload);
    }

    let insp = &payload.inspection;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.raid_header",
            &[
                ("session", &payload.session_id),
                ("level", &format!("{:?}", insp.level)),
                ("layout", &format!("{:?}", insp.layout)),
                ("chunk", &format_bytes(insp.chunk_size_bytes)),
                ("present", &format_number(insp.present_members)),
                ("total", &format_number(insp.total_members)),
                (
                    "degraded",
                    cli_tr(if insp.degraded {
                        "cli.common.yes"
                    } else {
                        "cli.common.no"
                    }),
                ),
                (
                    "recon",
                    cli_tr(if insp.reconstructable {
                        "cli.common.yes"
                    } else {
                        "cli.common.no"
                    }),
                ),
                ("logical", &format_bytes(insp.logical_size_bytes)),
            ],
        )
    )
    .into_diagnostic()?;
    if !insp.missing_member_slots.is_empty() {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.recover.raid_missing_slots",
                &[("slots", &format!("{:?}", insp.missing_member_slots))],
            )
        )
        .into_diagnostic()?;
    }
    for w in &insp.warnings {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.recover.warning_indent", &[("msg", w)])
        )
        .into_diagnostic()?;
    }
    if let Some(ref scan) = payload.scan_result {
        writeln!(out).into_diagnostic()?;
        write_scan_summary_human(out, scan)?;
    }
    Ok(())
}

fn run_raid_solve(
    args: RecoverRaidSolveArgs,
    json: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let mut readers: Vec<Arc<dyn ReadAt>> = Vec::with_capacity(args.disks.len());
    let mut labels: Vec<Option<PathBuf>> = Vec::with_capacity(args.disks.len());
    for raw_disk in args.disks {
        let resolved = resolve_cwd_path(raw_disk)?;
        let src = SourceFile::open(&resolved).into_diagnostic()?;
        readers.push(Arc::new(src));
        labels.push(Some(resolved));
    }

    let mut cfg = BlindRaidSolverConfig {
        max_permutations: args.max_permutations,
        top_k: args.top.max(1),
        sector_size: args.sector_size,
        ..BlindRaidSolverConfig::default()
    };
    if !args.chunk_sizes.is_empty() {
        cfg.chunk_sizes = args.chunk_sizes;
    }
    if !args.data_offsets.is_empty() {
        cfg.data_offsets = args.data_offsets;
    }

    let report = solve_blind_raid(&readers, &labels, &cfg).into_diagnostic()?;
    if json {
        return write_json(out, &report);
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.raid_solve_header",
            &[
                ("disks", &format_number(report.disk_count)),
                ("evaluated", &format_number(report.candidates_evaluated)),
                ("shown", &format_number(report.candidates.len())),
            ],
        )
    )
    .into_diagnostic()?;
    if report.candidates.is_empty() {
        writeln!(out, "{}", cli_tr("cli.recover.raid_solve_empty")).into_diagnostic()?;
        return Ok(());
    }
    for cand in &report.candidates {
        let conf = format!("{:.1}", cand.confidence * 100.0);
        let parity = format!("{:.1}", cand.parity_score * 100.0);
        let cont = format!("{:.1}", cand.entropy_continuity_score * 100.0);
        let fs = cand.detected_filesystem.as_deref().unwrap_or("-");
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.recover.raid_solve_row",
                &[
                    ("rank", &cand.rank.to_string()),
                    ("conf", &conf),
                    ("level", &format!("{:?}", cand.level)),
                    ("layout", &format!("{:?}", cand.layout)),
                    ("chunk", &format_bytes(cand.chunk_size_bytes)),
                    ("order", &format!("{:?}", cand.disk_order)),
                    ("parity", &parity),
                    ("cont", &cont),
                    ("fs", fs),
                ],
            )
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.recover.raid_solve_cmd",
                &[("cmd", &cand.raid_scan_command)]
            )
        )
        .into_diagnostic()?;
    }
    for w in &report.warnings {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.recover.warning_indent", &[("msg", w)])
        )
        .into_diagnostic()?;
    }
    Ok(())
}

async fn run_portable_session(
    args: RecoverPortableSessionArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        RecoverPortableSessionSubcommand::Export {
            source,
            out: out_path,
        } => {
            let resolved_out = resolve_cwd_path(out_path)?;
            let bundle = if let Some(json_path_str) = source.strip_prefix('@') {
                let p = resolve_cwd_path(PathBuf::from(json_path_str))?;
                let raw = std::fs::read_to_string(&p).into_diagnostic()?;
                parse_summary_json_to_bscan(&raw, p.display().to_string())?
            } else {
                let events = run_command(
                    backend,
                    CoreCommand::LoadRecoverySession {
                        session_id: source.clone(),
                        category: None,
                        recoverability: None,
                        search: None,
                        limit: 100_000,
                        offset: 0,
                    },
                )
                .await?;
                let (session, candidates, virtual_tree) = events
                    .into_iter()
                    .find_map(|ev| match ev {
                        CoreEvent::RecoverySessionLoaded {
                            session,
                            candidates,
                            virtual_tree,
                        } => Some((*session, candidates, virtual_tree)),
                        _ => None,
                    })
                    .ok_or_else(|| {
                        miette!(
                            "{}",
                            cli_tr_fmt(
                                "cli.common.missing_backend_event",
                                &[("event", "RecoverySessionLoaded")],
                            )
                        )
                    })?;

                let scan_mode = if session.scan_mode.eq_ignore_ascii_case("fullraw")
                    || session.scan_mode.eq_ignore_ascii_case("full")
                {
                    ScanMode::FullRaw
                } else {
                    ScanMode::UnusedOnly
                };
                let summary = RecoveryScanSummary {
                    source_path: PathBuf::from(&session.source_path),
                    source_kind: RecoverySourceKind::Image,
                    filesystem: session.filesystem.clone(),
                    mode: scan_mode,
                    total_bytes: session.total_bytes,
                    bytes_scanned: session.scanned_bytes,
                    candidates,
                    virtual_tree: virtual_tree.into_iter().next(),
                    bad_ranges: Vec::new(),
                    warnings: Vec::new(),
                    cancelled: false,
                };
                BscanSessionBundle::from_scan_summary_now(session.id, &summary, None)
            };

            let receipt = export_bscan_file(&bundle, &resolved_out).into_diagnostic()?;
            if json {
                return write_json(out, &receipt);
            }
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.recover.bscan_exported",
                    &[
                        ("path", &receipt.path.display().to_string()),
                        ("count", &format_number(receipt.candidate_count)),
                        ("offset", &format_bytes(receipt.resume_offset)),
                        ("blake3", &receipt.blake3_hex),
                    ],
                )
            )
            .into_diagnostic()?;
            if receipt.sensitive_fields_redacted {
                writeln!(out, "{}", cli_tr("cli.recover.bscan_redacted")).into_diagnostic()?;
            }
            Ok(())
        }
        RecoverPortableSessionSubcommand::Import {
            file,
            out_json,
            limit,
        } => {
            let resolved = resolve_cwd_path(file)?;
            let report = import_bscan_file(&resolved).into_diagnostic()?;

            if let Some(json_dest) = out_json {
                let resolved_json = resolve_cwd_path(json_dest)?;
                let dest_dir = resolved_json.parent().unwrap_or_else(|| Path::new("."));
                let leaf = resolved_json
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("session.json");
                let pretty = serde_json::to_vec_pretty(&report).into_diagnostic()?;
                broomie_core::recovery::write_atomic_noclobber(dest_dir, leaf, |f| {
                    f.write_all(&pretty)?;
                    Ok(())
                })
                .into_diagnostic()?;
            }

            if json {
                return write_json(out, &report);
            }

            let b = &report.bundle;
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.recover.bscan_imported",
                    &[
                        ("session", &b.session_id),
                        ("fs", &b.filesystem),
                        ("count", &format_number(b.candidates.len())),
                        ("scanned", &format_bytes(b.bytes_scanned)),
                        ("total", &format_bytes(b.total_bytes)),
                        ("offset", &format_bytes(b.resume_offset)),
                    ],
                )
            )
            .into_diagnostic()?;
            for c in b.candidates.iter().take(limit) {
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
                    pad_display(&c.kind, 18),
                    format_bytes(c.size_bytes),
                    format_recoverability(c.recoverability),
                )
                .into_diagnostic()?;
            }
            Ok(())
        }
    }
}

fn parse_summary_json_to_bscan(
    raw: &str,
    fallback_id: String,
) -> miette::Result<BscanSessionBundle> {
    if let Ok(output) = serde_json::from_str::<RecoverScanOutput>(raw) {
        return Ok(BscanSessionBundle::from_scan_summary_now(
            output.session_id,
            &output.summary,
            None,
        ));
    }
    if let Ok(summary) = serde_json::from_str::<RecoveryScanSummary>(raw) {
        return Ok(BscanSessionBundle::from_scan_summary_now(
            fallback_id,
            &summary,
            None,
        ));
    }
    Err(miette!(
        "input JSON must be a RecoveryScanSummary or RecoverScanOutput payload"
    ))
}

#[derive(Debug, Serialize)]
struct RecoverRemoteScanOutput {
    uri: String,
    summary: RecoveryScanSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    export_summary: Option<RecoveryExportSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bscan_path: Option<PathBuf>,
}

fn run_remote_scan(
    args: RecoverRemoteScanArgs,
    json: bool,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let mut spec = SshSourceSpec::parse(&args.uri)
        .into_diagnostic()?
        .with_chunk_size(args.chunk_size as usize)
        .with_connect_timeout(args.connect_timeout);
    if let Some(id_file) = args.identity {
        let resolved = resolve_cwd_path(id_file)?;
        spec = spec.with_identity_file(resolved).into_diagnostic()?;
    }

    let reader = SshBlockReader::connect(spec.clone()).into_diagnostic()?;
    let categories = if args.types.is_empty() {
        ScanCategories::all()
    } else {
        let mut mask = ScanCategories::default();
        for t in args.types {
            let cat: MediaCategory = t.into();
            mask.insert(cat);
        }
        mask
    };
    let scan_cfg = RecoveryScanConfig {
        source_path: PathBuf::from(spec.display_uri()),
        source_kind: RecoverySourceKind::Image,
        mode: args.mode.into(),
        categories,
        max_candidates: args.max_candidates,
        max_file_size: None,
        include_resident_data: true,
    };
    let cancel = tokio_util::sync::CancellationToken::new();
    let summary =
        scan_source_reader(&reader, 512, &scan_cfg, &cancel, |_| {}, |_| {}).into_diagnostic()?;

    let mut bscan_path = None;
    if let Some(bscan_dest) = args.save_bscan {
        let resolved = resolve_cwd_path(bscan_dest)?;
        let bundle = BscanSessionBundle::from_scan_summary_now(
            format!("remote-{}", spec.host),
            &summary,
            None,
        );
        let receipt = export_bscan_file(&bundle, &resolved).into_diagnostic()?;
        bscan_path = Some(receipt.path);
    }

    let mut export_summary = None;
    if let Some(local_dest) = args.export_to {
        let resolved_dest = resolve_cwd_path(local_dest)?;
        if !args.dry_run
            && !args.yes
            && !confirm.confirm_action(
                &format!(
                    "Extract {} candidate(s) from {} to local directory {}?",
                    summary.candidates.len(),
                    spec.display_uri(),
                    resolved_dest.display()
                ),
                "remote SSH local extraction",
            )?
        {
            return Ok(());
        }
        let exp = export_remote_candidates(
            &reader,
            &summary.candidates,
            &resolved_dest,
            ConflictPolicy::Rename,
            args.dry_run,
            &[],
        )
        .into_diagnostic()?;
        export_summary = Some(exp);
    }

    let payload = RecoverRemoteScanOutput {
        uri: spec.display_uri(),
        summary,
        export_summary,
        bscan_path,
    };
    if json {
        return write_json(out, &payload);
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.remote_scan_header",
            &[
                ("uri", &payload.uri),
                ("fs", &payload.summary.filesystem),
                ("size", &format_bytes(payload.summary.total_bytes)),
                ("count", &format_number(payload.summary.candidates.len())),
            ],
        )
    )
    .into_diagnostic()?;
    if let Some(ref exp) = payload.export_summary {
        let dest_str = exp
            .items
            .first()
            .and_then(|i| i.destination.as_ref())
            .and_then(|p| p.parent())
            .map_or_else(|| "-".to_string(), |p| p.display().to_string());
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.recover.remote_export_done",
                &[
                    ("ok", &format_number(exp.succeeded)),
                    ("skip", &format_number(exp.skipped)),
                    ("fail", &format_number(exp.failed)),
                    ("bytes", &format_bytes(exp.bytes_written)),
                    ("dest", &dest_str),
                ],
            )
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn write_mp4_repair_human(out: &mut dyn Write, report: &Mp4RepairReport) -> miette::Result<()> {
    let mode_tag = if report.dry_run {
        cli_tr("cli.common.dry_run_tag")
    } else {
        ""
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.mp4_header",
            &[
                ("mode_tag", mode_tag),
                ("broken", &report.broken_path.display().to_string()),
                ("out", &report.output_path.display().to_string()),
            ],
        )
    )
    .into_diagnostic()?;
    let tracks_str = cli_tr_plural_fmt(
        "cli.unit.tracks",
        report.reference_tracks,
        &[("count", &format_number(report.reference_tracks))],
    );
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.mp4_ref_line",
            &[
                ("path", &report.reference_path.display().to_string()),
                ("tracks", &tracks_str),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.mp4_samples",
            &[
                ("vid", &format_number(report.reconstructed_video_samples)),
                ("aud", &format_number(report.reconstructed_audio_samples)),
                ("dur", &format!("{:.2}", report.estimated_duration_secs)),
                ("strategy", &format!("{:?}", report.strategy_used)),
                ("drift", &report.drift_compensated_ms.to_string()),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.recover.mp4_payload",
            &[
                ("offset", &report.mdat_offset.to_string()),
                ("size", &format_bytes(report.mdat_size)),
                ("written", &format_bytes(report.bytes_written)),
            ],
        )
    )
    .into_diagnostic()?;
    for note in &report.notes {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.analyze.note_indent", &[("note", note)])
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn write_empty_trash_summary_human(
    out: &mut dyn Write,
    summary: &EmptyTrashSummary,
) -> miette::Result<()> {
    for notice in &summary.permission_notices {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.recover.notice_line",
                &[
                    ("path", &notice.path.display().to_string()),
                    ("hint", &notice.hint),
                ],
            )
        )
        .into_diagnostic()?;
    }
    let items_str = cli_tr_plural_fmt(
        "cli.unit.items",
        summary.items_removed,
        &[("count", &format_number(summary.items_removed))],
    );
    if summary.dry_run {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.recover.empty_trash_dry",
                &[
                    ("items", &items_str),
                    ("bytes", &format_bytes(summary.bytes_freed)),
                ],
            )
        )
        .into_diagnostic()?;
    } else if summary.items_removed == 0 && summary.failed_count == 0 {
        writeln!(out, "{}", cli_tr("cli.recover.empty_trash_already")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.recover.empty_trash_done",
                &[
                    ("items", &items_str),
                    ("freed", &format_bytes(summary.bytes_freed)),
                    ("failed", &format_number(summary.failed_count)),
                ],
            )
        )
        .into_diagnostic()?;
    }
    for err in &summary.errors {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.recover.error_path_line",
                &[
                    ("path", &err.path.display().to_string()),
                    ("err", &err.error),
                ],
            )
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn write_export_summary_human(
    out: &mut dyn Write,
    summary: &RecoveryExportSummary,
    title: &str,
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
            "cli.recover.export_summary_header",
            &[
                ("title", title),
                ("mode_tag", mode_tag),
                ("req", &format_number(summary.total_requested)),
                ("ok", &format_number(summary.succeeded)),
                ("skip", &format_number(summary.skipped)),
                ("fail", &format_number(summary.failed)),
                ("bytes", &format_bytes(summary.bytes_written)),
            ],
        )
    )
    .into_diagnostic()?;
    for item in &summary.items {
        let dest = item
            .destination
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "—".to_string());
        let status = cli_tr(if item.error.is_some() {
            "cli.recover.exp_failed"
        } else if item.skipped {
            "cli.recover.exp_skipped"
        } else if item.dry_run {
            "cli.recover.exp_would_write"
        } else {
            "cli.recover.exp_restored"
        });
        writeln!(
            out,
            "  [{status}] {} -> {} ({})",
            item.label,
            dest,
            format_bytes(item.bytes_written)
        )
        .into_diagnostic()?;
        if let Some(err) = &item.error {
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.recover.exp_err_line", &[("err", err)])
            )
            .into_diagnostic()?;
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
        PartitionScheme::Unknown => cli_tr("monitor.smart_unknown"),
    }
}

fn format_encryption(status: EncryptionStatus) -> &'static str {
    match status {
        EncryptionStatus::Unencrypted => cli_tr("cli.recover.enc_unencrypted"),
        EncryptionStatus::Luks { .. } => "LUKS",
        EncryptionStatus::BitLocker => "BitLocker",
        EncryptionStatus::FileVault => "FileVault",
        EncryptionStatus::DmCrypt => "dm-crypt",
        EncryptionStatus::Unknown => cli_tr("monitor.smart_unknown"),
    }
}

fn format_recoverability(rec: Recoverability) -> String {
    match rec {
        Recoverability::High => cli_tr("cli.recover.rec_high").to_string(),
        Recoverability::Partial { intact_pct } => cli_tr_fmt(
            "cli.recover.rec_partial",
            &[("pct", &intact_pct.to_string())],
        ),
        Recoverability::Overwritten => cli_tr("cli.recover.rec_overwritten").to_string(),
        Recoverability::TrimSuspected => cli_tr("cli.recover.rec_trim").to_string(),
        Recoverability::Unverified => cli_tr("cli.recover.rec_unverified").to_string(),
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
                manifest: false,
                dry_run: false,
                yes: true,
            },
            true,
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
                manifest: false,
                dry_run: true,
                yes: false,
            },
            true,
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
            },
            false,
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
            },
            false,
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
            },
            true,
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
            },
            true,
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

    #[tokio::test]
    async fn recover_image_detach_rejects_unlocked_in_ram_source_uri() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let args = RecoverArgs {
            command: RecoverSubcommand::Image(RecoverImageArgs {
                source: PathBuf::from("unlocked://sess-1"),
                out: tmp.path().join("out.img"),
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
                detach: true,
            }),
        };
        let mut out = Vec::new();
        let err = run_recover_detached_with_confirm(
            args,
            true,
            false,
            &ConfirmPolicy::RefuseNonInteractive,
            &mut out,
        )
        .await
        .expect_err("unlocked:// must be rejected with --detach");
        assert!(!err.to_string().is_empty());
    }
}
