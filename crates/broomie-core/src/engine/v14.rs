use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use broomie_analyzer::{RemoteSshTarget, scan_remote_disk_ssh};
use broomie_monitor::{
    DiskSmartHealth, EcmpProbeConfig, PrometheusMetricsSnapshot, SmartHealthGrade,
    SmartPredictiveReport, SmartStoryReport, SsdTrimAndBenchmarkReport, audit_backups,
    build_smart_story_report, compute_health_score_with_backups, export_rma_diagnostic_bundle,
    probe_ssd_trim_and_benchmark, render_prometheus_metrics, run_ecmp_traceroute,
    sample_deep_sensors, sample_hardware_health, sample_smart_predictive_reports, scan_agent_usage,
};
use broomie_recovery::{
    DestinationCheck, EmergencyEvacuationItem, EmergencyEvacuationPlan,
    EmergencyEvacuationPriority, EmergencyEvacuationSummary, ReadAt, RecoveryError, SliceReadAt,
    SourceFile, UnlockCredential, check_destination, unlock_encrypted_source_in_ram,
    write_atomic_noclobber,
};
use chrono::Utc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::error::BroomieError;
use crate::events::CoreEvent;
use crate::remote_upgrade::{apply_remote_upgrade_with_cancel, plan_remote_upgrade_with_cancel};
use crate::safety::SafetyGuard;

use super::RealCoreBackend;

pub(crate) const DEFAULT_UNLOCK_SESSION_TTL: Duration = Duration::from_secs(30 * 60);
static UNLOCK_SESSION_SEQ: AtomicU64 = AtomicU64::new(1);
const MAX_EVACUATION_SCAN_ITEMS: usize = 2000;
const MAX_EVACUATION_SCAN_DEPTH: usize = 6;

/// Active in-RAM unlocked encrypted volume or virtual RAID reader (zero disk persistence).
pub(crate) struct UnlockedVolumeEntry {
    pub(crate) reader: Arc<dyn ReadAt>,
    pub(crate) sector_size: u32,
    pub(crate) source_path: PathBuf,
    pub(crate) created_at: Instant,
    pub(crate) ttl: Duration,
}

pub(crate) fn prune_expired_unlocked_volumes(
    map: &mut HashMap<String, UnlockedVolumeEntry>,
) -> usize {
    let before = map.len();
    map.retain(|_, entry| entry.created_at.elapsed() < entry.ttl);
    before.saturating_sub(map.len())
}

impl RealCoreBackend {
    /// Proactively expires TTL-elapsed unlocked volume leases and returns the number evicted.
    pub(crate) fn sweep_expired_unlocked_volumes(&self) -> usize {
        let Ok(mut guard) = self.unlocked_volumes.lock() else {
            return 0;
        };
        prune_expired_unlocked_volumes(&mut guard)
    }
}

pub(crate) fn insert_unlocked_volume(
    map: &Mutex<HashMap<String, UnlockedVolumeEntry>>,
    prefix: &str,
    entry: UnlockedVolumeEntry,
) -> Result<String, BroomieError> {
    let mut guard = map
        .lock()
        .map_err(|_| BroomieError::Other("unlocked volume session mutex poisoned".to_string()))?;
    prune_expired_unlocked_volumes(&mut guard);
    let seq = UNLOCK_SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
    let session_id = format!("{prefix}-{}-{seq}", Utc::now().timestamp_millis());
    guard.insert(session_id.clone(), entry);
    Ok(session_id)
}

pub(crate) fn insert_unlocked_volume_with_id(
    map: &Mutex<HashMap<String, UnlockedVolumeEntry>>,
    session_id: String,
    entry: UnlockedVolumeEntry,
) -> Result<(), BroomieError> {
    let mut guard = map
        .lock()
        .map_err(|_| BroomieError::Other("unlocked volume session mutex poisoned".to_string()))?;
    prune_expired_unlocked_volumes(&mut guard);
    guard.insert(session_id, entry);
    Ok(())
}

pub(crate) fn resolve_unlocked_volume(
    map: &Mutex<HashMap<String, UnlockedVolumeEntry>>,
    session_id: &str,
) -> Result<(Arc<dyn ReadAt>, u32, PathBuf), BroomieError> {
    let mut guard = map
        .lock()
        .map_err(|_| BroomieError::Other("unlocked volume session mutex poisoned".to_string()))?;
    prune_expired_unlocked_volumes(&mut guard);
    let entry = guard.get(session_id).ok_or_else(|| {
        BroomieError::NotFound(format!(
            "unlocked volume session '{session_id}' not found or expired"
        ))
    })?;
    Ok((
        Arc::clone(&entry.reader),
        entry.sector_size,
        entry.source_path.clone(),
    ))
}

pub(crate) fn close_unlocked_volume(
    map: &Mutex<HashMap<String, UnlockedVolumeEntry>>,
    session_id: &str,
) -> Result<bool, BroomieError> {
    let mut guard = map
        .lock()
        .map_err(|_| BroomieError::Other("unlocked volume session mutex poisoned".to_string()))?;
    prune_expired_unlocked_volumes(&mut guard);
    let removed = guard.remove(session_id);
    // Explicitly drop outside lock? Dropping `removed` here drops the `Arc<dyn ReadAt>`,
    // zeroizing any underlying `UnlockedVolumeReadAt` keys when this was the last strong ref.
    let existed = removed.is_some();
    drop(removed);
    Ok(existed)
}

pub(crate) fn clear_all_unlocked_volumes(map: &Mutex<HashMap<String, UnlockedVolumeEntry>>) {
    if let Ok(mut guard) = map.lock() {
        guard.clear();
    }
}

pub(crate) fn evaluate_disk_smart_grade(disk: &DiskSmartHealth) -> (SmartHealthGrade, Vec<String>) {
    let mut reasons = Vec::new();
    let mut grade = if disk.healthy == Some(false) {
        reasons.push(format!("SMART health failed on {}", disk.device));
        SmartHealthGrade::Failing
    } else if disk.healthy == Some(true) {
        SmartHealthGrade::Healthy
    } else {
        SmartHealthGrade::Unknown
    };

    if let Some(wear) = disk.wear_percent_used {
        if wear >= 100 {
            reasons.push(format!("SSD wear exhausted ({wear}%)"));
            grade = SmartHealthGrade::Failing;
        } else if wear >= 85 && grade != SmartHealthGrade::Failing {
            reasons.push(format!("SSD wear elevated ({wear}%)"));
            grade = SmartHealthGrade::Warning;
        }
    }
    if let Some(temp) = disk.temperature_celsius
        && temp >= 65.0
        && grade != SmartHealthGrade::Failing
    {
        reasons.push(format!("Drive temperature elevated ({temp:.1}°C)"));
        grade = SmartHealthGrade::Warning;
    }

    (grade, reasons)
}

pub(crate) fn collect_smart_grade_transitions(
    last_grades: &Mutex<HashMap<String, SmartHealthGrade>>,
    samples: &[(String, SmartHealthGrade, Vec<String>)],
) -> Vec<CoreEvent> {
    let mut alerts = Vec::new();
    let Ok(mut guard) = last_grades.lock() else {
        return alerts;
    };

    for (device_id, new_grade, reasons) in samples {
        let prev_opt = guard.get(device_id).copied();
        let should_alert = matches!(
            new_grade,
            SmartHealthGrade::Warning | SmartHealthGrade::Failing
        ) && match prev_opt {
            None => true,
            Some(SmartHealthGrade::Healthy | SmartHealthGrade::Unknown) => true,
            Some(SmartHealthGrade::Warning) => *new_grade == SmartHealthGrade::Failing,
            Some(SmartHealthGrade::Failing) => false,
        };

        if should_alert {
            alerts.push(CoreEvent::SmartFailureTransitionAlert {
                device_id: device_id.clone(),
                previous_grade: prev_opt.unwrap_or(SmartHealthGrade::Unknown),
                new_grade: *new_grade,
                reasons: reasons.clone(),
            });
        }
        guard.insert(device_id.clone(), *new_grade);
    }

    alerts
}

fn is_git_repo_dirty_readonly(repo_dir: &Path) -> bool {
    let git_entry = repo_dir.join(".git");
    let Ok(git_meta) = fs::symlink_metadata(&git_entry) else {
        return false;
    };
    if git_meta.file_type().is_symlink() {
        return false;
    }

    let args: [&std::ffi::OsStr; 5] = [
        std::ffi::OsStr::new("-C"),
        repo_dir.as_os_str(),
        std::ffi::OsStr::new("status"),
        std::ffi::OsStr::new("--porcelain"),
        std::ffi::OsStr::new("--untracked-files=normal"),
    ];
    let Ok(out) = broomie_platform::run_command_bounded_os(
        "git",
        &args,
        &[("GIT_OPTIONAL_LOCKS", "0")],
        Duration::from_secs(3),
        64 * 1024,
    ) else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    if !out.stdout.is_empty() {
        return true;
    }

    // Also treat repos with local stashes as dirty so unmerged stashed work is evacuated.
    let stash_args: [&std::ffi::OsStr; 4] = [
        std::ffi::OsStr::new("-C"),
        repo_dir.as_os_str(),
        std::ffi::OsStr::new("stash"),
        std::ffi::OsStr::new("list"),
    ];
    broomie_platform::run_command_bounded_os(
        "git",
        &stash_args,
        &[("GIT_OPTIONAL_LOCKS", "0")],
        Duration::from_secs(3),
        16 * 1024,
    )
    .is_ok_and(|s| s.status.success() && !s.stdout.is_empty())
}

fn collect_files_readonly(
    base_mount: &Path,
    dir: &Path,
    priority: EmergencyEvacuationPriority,
    reason: &str,
    depth: usize,
    items: &mut Vec<EmergencyEvacuationItem>,
    seen_sources: &mut HashSet<PathBuf>,
    cancel: &CancellationToken,
) -> Result<(), BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }
    if depth > MAX_EVACUATION_SCAN_DEPTH || items.len() >= MAX_EVACUATION_SCAN_ITEMS {
        return Ok(());
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    let mut sorted: Vec<_> = entries.flatten().collect();
    sorted.sort_by_key(|e| e.file_name());

    for entry in sorted {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if items.len() >= MAX_EVACUATION_SCAN_ITEMS {
            break;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let name = entry.file_name();
            if name == "target" || name == "node_modules" {
                continue;
            }
            collect_files_readonly(
                base_mount,
                &path,
                priority,
                reason,
                depth + 1,
                items,
                seen_sources,
                cancel,
            )?;
        } else if meta.is_file() && seen_sources.insert(path.clone()) {
            let rel_dest = match path.strip_prefix(base_mount) {
                Ok(rel) => rel.to_path_buf(),
                Err(_) => PathBuf::from(entry.file_name()),
            };
            items.push(EmergencyEvacuationItem {
                priority,
                source_path: path,
                rel_dest_path: rel_dest,
                size_bytes: meta.len(),
                reason: reason.to_string(),
                selected: true,
            });
        }
    }
    Ok(())
}

/// Strictly read-only planner for Emergency Pre-Failure Evacuation (`0` bytes written to source).
fn is_verified_subdir_under(root: &Path, candidate: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(candidate) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    let (Ok(canon_root), Ok(canon_cand)) = (fs::canonicalize(root), fs::canonicalize(candidate))
    else {
        return false;
    };
    canon_cand.starts_with(&canon_root)
}

pub(crate) fn plan_emergency_evacuation_pure(
    device_id: &str,
    source_mount: &Path,
    dest_dir: Option<&Path>,
    cancel: &CancellationToken,
) -> Result<EmergencyEvacuationPlan, BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }
    let meta = fs::symlink_metadata(source_mount).map_err(|e| {
        BroomieError::Other(format!(
            "cannot inspect evacuation source '{}': {e}",
            source_mount.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(BroomieError::Other(format!(
            "evacuation source '{}' must be a mounted directory",
            source_mount.display()
        )));
    }

    let destination_check = dest_dir.map(|d| check_destination(source_mount, d));
    let mut items = Vec::new();
    let mut seen_sources = HashSet::new();
    let mut warnings = Vec::new();

    // Priority 1a: SSH & GPG key directories.
    for key_dir in [".ssh", ".gnupg"] {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let candidate = source_mount.join(key_dir);
        if is_verified_subdir_under(source_mount, &candidate) {
            collect_files_readonly(
                source_mount,
                &candidate,
                EmergencyEvacuationPriority::CriticalKeysAndDirtyGit,
                "Critical cryptographic key material",
                0,
                &mut items,
                &mut seen_sources,
                cancel,
            )?;
        }
    }

    // Priority 1b: Dirty Git repositories (top 2 levels under source_mount).
    if let Ok(top_entries) = fs::read_dir(source_mount) {
        let mut dirs: Vec<PathBuf> = top_entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                fs::symlink_metadata(p)
                    .map(|m| !m.file_type().is_symlink() && m.is_dir())
                    .unwrap_or(false)
            })
            .collect();
        dirs.sort();
        for dir in dirs {
            if cancel.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            if items.len() >= MAX_EVACUATION_SCAN_ITEMS {
                break;
            }
            if is_git_repo_dirty_readonly(&dir) {
                collect_files_readonly(
                    source_mount,
                    &dir,
                    EmergencyEvacuationPriority::CriticalKeysAndDirtyGit,
                    "Git repository with uncommitted local changes",
                    0,
                    &mut items,
                    &mut seen_sources,
                    cancel,
                )?;
            } else if let Ok(sub_entries) = fs::read_dir(&dir) {
                let mut sub_dirs: Vec<PathBuf> = sub_entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        fs::symlink_metadata(p)
                            .map(|m| !m.file_type().is_symlink() && m.is_dir())
                            .unwrap_or(false)
                    })
                    .collect();
                sub_dirs.sort();
                for sub in sub_dirs {
                    if cancel.is_cancelled() {
                        return Err(BroomieError::Cancelled);
                    }
                    if is_git_repo_dirty_readonly(&sub) {
                        collect_files_readonly(
                            source_mount,
                            &sub,
                            EmergencyEvacuationPriority::CriticalKeysAndDirtyGit,
                            "Git repository with uncommitted local changes",
                            0,
                            &mut items,
                            &mut seen_sources,
                            cancel,
                        )?;
                    }
                }
            }
        }
    }

    // Priority 2a: Personal documents / photos directories.
    for doc_dir in ["Documents", "Pictures", "Desktop"] {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let candidate = source_mount.join(doc_dir);
        if is_verified_subdir_under(source_mount, &candidate) {
            collect_files_readonly(
                source_mount,
                &candidate,
                EmergencyEvacuationPriority::PersonalDocumentsAndPhotos,
                "Personal documents / photos directory",
                0,
                &mut items,
                &mut seen_sources,
                cancel,
            )?;
        }
    }

    // Priority 2b: Sensitive database/vault/env files at top level of source_mount.
    if let Ok(top_files) = fs::read_dir(source_mount) {
        let mut files: Vec<PathBuf> = top_files
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                fs::symlink_metadata(p)
                    .map(|m| !m.file_type().is_symlink() && m.is_file())
                    .unwrap_or(false)
            })
            .collect();
        files.sort();
        for fpath in files {
            if cancel.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            if items.len() >= MAX_EVACUATION_SCAN_ITEMS {
                break;
            }
            let name_lower = fpath
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let ext_lower = fpath
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if (matches!(
                ext_lower.as_str(),
                "kdbx" | "sqlite" | "sqlite3" | "pem" | "key"
            ) || name_lower == ".env"
                || name_lower.starts_with(".env."))
                && seen_sources.insert(fpath.clone())
                && let Ok(fmeta) = fs::symlink_metadata(&fpath)
            {
                let rel = fpath
                    .strip_prefix(source_mount)
                    .unwrap_or(&fpath)
                    .to_path_buf();
                items.push(EmergencyEvacuationItem {
                    priority: EmergencyEvacuationPriority::PersonalDocumentsAndPhotos,
                    source_path: fpath,
                    rel_dest_path: rel,
                    size_bytes: fmeta.len(),
                    reason: "Database / credential file".to_string(),
                    selected: true,
                });
            }
        }
    }

    if items.len() >= MAX_EVACUATION_SCAN_ITEMS {
        warnings.push(format!(
            "Evacuation scan capped at {MAX_EVACUATION_SCAN_ITEMS} items; run domain imaging for remaining volume data."
        ));
    }

    items.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.source_path.cmp(&b.source_path))
    });

    let total_bytes = items.iter().map(|i| i.size_bytes).sum();
    let critical_count = items
        .iter()
        .filter(|i| i.priority == EmergencyEvacuationPriority::CriticalKeysAndDirtyGit)
        .count();
    let documents_count = items
        .iter()
        .filter(|i| i.priority == EmergencyEvacuationPriority::PersonalDocumentsAndPhotos)
        .count();

    Ok(EmergencyEvacuationPlan {
        device_id: device_id.to_string(),
        source_mount: source_mount.to_path_buf(),
        dest_dir: dest_dir.map(Path::to_path_buf),
        destination_check,
        items,
        total_bytes,
        critical_count,
        documents_count,
        warnings,
    })
}

const EVACUATION_COPY_CHUNK_BYTES: usize = 64 * 1024;

fn open_evacuation_source_nofollow(path: &Path) -> Result<File, RecoveryError> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits());
    }
    Ok(opts.open(path)?)
}

fn validate_evacuation_source_item(
    source_path: &Path,
    canon_source_mount: &Path,
) -> Result<u64, BroomieError> {
    if source_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(BroomieError::Other(format!(
            "refusing evacuation source containing '..': '{}'",
            source_path.display()
        )));
    }
    let meta = fs::symlink_metadata(source_path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(BroomieError::Other(format!(
            "evacuation source '{}' is not a regular non-symlink file",
            source_path.display()
        )));
    }
    let canon_source = fs::canonicalize(source_path)?;
    if !canon_source.starts_with(canon_source_mount) || canon_source == canon_source_mount {
        return Err(BroomieError::Other(format!(
            "evacuation source '{}' escapes planned source_mount '{}'",
            source_path.display(),
            canon_source_mount.display()
        )));
    }
    Ok(meta.len())
}

/// Strictly read-only on `plan.source_mount`: copies selected items atomically to `dest_dir`
/// after verifying different physical destination and safety guardrails.
pub(crate) fn execute_emergency_evacuation_pure(
    plan: &EmergencyEvacuationPlan,
    dest_dir: &Path,
    allow_unknown_destination: bool,
    dry_run: bool,
    guard: &SafetyGuard,
    cancel: &CancellationToken,
) -> Result<EmergencyEvacuationSummary, BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }
    guard.validate_recovery_target(dest_dir)?;

    let src_mount_meta = fs::symlink_metadata(&plan.source_mount).map_err(|e| {
        BroomieError::Other(format!(
            "cannot inspect evacuation source '{}': {e}",
            plan.source_mount.display()
        ))
    })?;
    if src_mount_meta.file_type().is_symlink() || !src_mount_meta.is_dir() {
        return Err(BroomieError::Other(format!(
            "evacuation source '{}' must be a mounted directory",
            plan.source_mount.display()
        )));
    }
    let canon_source_mount = fs::canonicalize(&plan.source_mount)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mut probe = Some(dest_dir);
        let existing_dest = loop {
            match probe {
                Some(p) if p.exists() => break Some(p),
                Some(p) => probe = p.parent(),
                None => break None,
            }
        };
        if let (Ok(src_meta), Some(dst_existing)) =
            (fs::metadata(&plan.source_mount), existing_dest)
            && let Ok(dst_meta) = fs::metadata(dst_existing)
            && src_meta.dev() != 0
            && src_meta.dev() == dst_meta.dev()
        {
            return Err(BroomieError::Recovery(
                RecoveryError::SameDriveDestination {
                    source_path: plan.source_mount.clone(),
                    dest: dest_dir.to_path_buf(),
                    reason: format!(
                        "evacuation source mount and destination share filesystem device ({})",
                        src_meta.dev()
                    ),
                },
            ));
        }
    }
    if let Ok(canon_src) = fs::canonicalize(&plan.source_mount) {
        let mut probe = Some(dest_dir);
        while let Some(p) = probe {
            if let Ok(canon_dst) = fs::canonicalize(p) {
                if canon_dst.starts_with(&canon_src) {
                    return Err(BroomieError::Recovery(
                        RecoveryError::SameDriveDestination {
                            source_path: plan.source_mount.clone(),
                            dest: dest_dir.to_path_buf(),
                            reason: "evacuation destination is inside the failing source mount"
                                .to_string(),
                        },
                    ));
                }
                break;
            }
            probe = p.parent();
        }
    }

    match check_destination(&plan.source_mount, dest_dir) {
        DestinationCheck::Separate => {}
        DestinationCheck::SameDrive { reason } => {
            return Err(BroomieError::Recovery(
                RecoveryError::SameDriveDestination {
                    source_path: plan.source_mount.clone(),
                    dest: dest_dir.to_path_buf(),
                    reason,
                },
            ));
        }
        DestinationCheck::Unknown { reason } => {
            if !allow_unknown_destination {
                return Err(BroomieError::Recovery(RecoveryError::UnknownDestination {
                    source_path: plan.source_mount.clone(),
                    dest: dest_dir.to_path_buf(),
                    reason,
                }));
            }
        }
    }

    let mut files_copied = 0usize;
    let mut files_skipped = 0usize;
    let mut files_failed = 0usize;
    let mut bytes_copied = 0u64;
    let mut errors = Vec::new();

    for item in &plan.items {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if !item.selected {
            files_skipped += 1;
            continue;
        }

        // Reject relative traversal, absolute prefixes, null bytes, or empty rel_dest_path.
        let rel_str = item.rel_dest_path.to_string_lossy();
        let has_normal_comp = item
            .rel_dest_path
            .components()
            .any(|c| matches!(c, std::path::Component::Normal(_)));
        let has_unsafe_comp = item.rel_dest_path.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        });
        if !has_normal_comp || rel_str.contains('\0') || has_unsafe_comp {
            files_failed += 1;
            errors.push(format!(
                "rejected unsafe relative evacuation path '{}'",
                item.rel_dest_path.display()
            ));
            continue;
        }

        // Verify no existing path segment inside dest_dir along target_path is a symlink.
        let mut probe_cur = dest_dir.to_path_buf();
        let mut symlink_escape = false;
        let normal_segs: Vec<_> = item
            .rel_dest_path
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(s) => Some(s),
                _ => None,
            })
            .collect();
        for (idx, seg) in normal_segs.iter().enumerate() {
            probe_cur.push(seg);
            if let Ok(m) = fs::symlink_metadata(&probe_cur) {
                let is_last = idx + 1 == normal_segs.len();
                if m.file_type().is_symlink() || (!is_last && !m.is_dir()) {
                    symlink_escape = true;
                    break;
                }
            }
        }
        if symlink_escape {
            files_failed += 1;
            errors.push(format!(
                "blocked evacuation destination '{}': symlink or non-directory component inside destination",
                probe_cur.display()
            ));
            continue;
        }
        let target_path = probe_cur;

        let verified_size =
            match validate_evacuation_source_item(&item.source_path, &canon_source_mount) {
                Ok(sz) => sz,
                Err(err) => {
                    files_failed += 1;
                    errors.push(format!("{}: {err}", item.source_path.display()));
                    continue;
                }
            };

        if dry_run {
            files_copied += 1;
            bytes_copied = bytes_copied.saturating_add(verified_size.max(item.size_bytes));
            continue;
        }

        let copy_res: Result<u64, BroomieError> = (|| {
            let parent = target_path
                .parent()
                .ok_or_else(|| BroomieError::Other("missing target parent dir".to_string()))?;
            fs::create_dir_all(parent)?;
            if let (Ok(canon_dest), Ok(canon_parent)) =
                (fs::canonicalize(dest_dir), fs::canonicalize(parent))
                && !canon_parent.starts_with(&canon_dest)
            {
                return Err(BroomieError::Other(format!(
                    "evacuation target directory '{}' escapes destination '{}'",
                    parent.display(),
                    dest_dir.display()
                )));
            }
            let filename = target_path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| BroomieError::Other("missing target filename".to_string()))?;
            let mut copied_bytes = 0u64;
            let _written_path = write_atomic_noclobber(parent, filename, |out| {
                let mut src_file = open_evacuation_source_nofollow(&item.source_path)?;
                let mut buf = [0u8; EVACUATION_COPY_CHUNK_BYTES];
                loop {
                    let n = match src_file.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(err) => return Err(RecoveryError::Io(err)),
                    };
                    out.write_all(&buf[..n])?;
                    copied_bytes = copied_bytes.saturating_add(n as u64);
                }
                Ok(())
            })?;
            Ok(copied_bytes)
        })();

        match copy_res {
            Ok(n) => {
                files_copied += 1;
                bytes_copied = bytes_copied.saturating_add(n);
            }
            Err(err) => {
                files_failed += 1;
                errors.push(format!("{}: {err}", item.source_path.display()));
            }
        }
    }

    Ok(EmergencyEvacuationSummary {
        device_id: plan.device_id.clone(),
        source_mount: plan.source_mount.clone(),
        dest_dir: dest_dir.to_path_buf(),
        dry_run,
        files_copied,
        files_skipped,
        files_failed,
        bytes_copied,
        errors,
        domain_image_summary: None,
    })
}

fn worst_smart_grade(a: SmartHealthGrade, b: SmartHealthGrade) -> SmartHealthGrade {
    fn rank(g: SmartHealthGrade) -> u8 {
        match g {
            SmartHealthGrade::Healthy => 0,
            SmartHealthGrade::Unknown => 1,
            SmartHealthGrade::Warning => 2,
            SmartHealthGrade::Failing => 3,
        }
    }
    if rank(b) > rank(a) { b } else { a }
}

pub(crate) fn device_probe_candidates(device_id: &str) -> Vec<PathBuf> {
    let trimmed = device_id.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    if trimmed.len() > "physicaldrive".len()
        && trimmed[.."physicaldrive".len()].eq_ignore_ascii_case("physicaldrive")
        && !trimmed.starts_with(r"\\.\")
        && !trimmed.starts_with(r"\\?\")
    {
        out.push(PathBuf::from(format!(r"\\.\{trimmed}")));
    }
    #[cfg(target_os = "linux")]
    if let Some(ctrl) = trimmed.strip_prefix("/dev/")
        && ctrl.starts_with("nvme")
        && !ctrl.contains('n')
        && ctrl[4..].bytes().all(|b| b.is_ascii_digit())
    {
        let sys_dir = Path::new("/sys/class/nvme").join(ctrl);
        if let Ok(entries) = fs::read_dir(&sys_dir) {
            let mut ns: Vec<String> = entries
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|name| name.starts_with(&format!("{ctrl}n")))
                .collect();
            ns.sort();
            for n in ns {
                out.push(Path::new("/dev").join(n));
            }
        }
    }
    out.push(PathBuf::from(trimmed));
    out
}

fn device_backs_benchmark_dir(device_id: &str, benchmark_dir: &Path) -> bool {
    device_probe_candidates(device_id).into_iter().any(|cand| {
        matches!(
            check_destination(&cand, benchmark_dir),
            DestinationCheck::SameDrive { .. }
        )
    })
}

pub(crate) fn evaluate_benchmark_smart_gate_with<F>(
    all_reports: &[SmartPredictiveReport],
    requested_device_id: Option<&str>,
    run_benchmark: bool,
    benchmark_dir: Option<&Path>,
    mut backs_dir: F,
) -> Result<Option<SsdTrimAndBenchmarkReport>, BroomieError>
where
    F: FnMut(&str, &Path) -> bool,
{
    if !run_benchmark {
        if let Some(req_dev) = requested_device_id {
            let grade = all_reports
                .iter()
                .find(|r| r.device_id == req_dev)
                .map_or(SmartHealthGrade::Unknown, |r| r.grade);
            return Ok(Some(probe_ssd_trim_and_benchmark(req_dev, grade, None)?));
        }
        return Ok(None);
    }

    let Some(dir) = benchmark_dir else {
        let target_dev = requested_device_id
            .or_else(|| all_reports.first().map(|r| r.device_id.as_str()))
            .unwrap_or("system-disk");
        let target_grade = all_reports
            .iter()
            .find(|r| r.device_id == target_dev)
            .map_or(SmartHealthGrade::Unknown, |r| r.grade);
        let mut rep = probe_ssd_trim_and_benchmark(target_dev, target_grade, None)?;
        rep.benchmark_skipped_reason = Some(
            "Benchmark skipped: run_benchmark was true, but no benchmark_dir was provided."
                .to_string(),
        );
        return Ok(Some(rep));
    };

    let matching: Vec<&SmartPredictiveReport> = all_reports
        .iter()
        .filter(|r| backs_dir(&r.device_id, dir))
        .collect();

    if let Some(req_dev) = requested_device_id
        && !backs_dir(req_dev, dir)
    {
        let resolved_desc = matching.first().map_or("unknown", |r| r.device_id.as_str());
        let mut rep = probe_ssd_trim_and_benchmark(req_dev, SmartHealthGrade::Unknown, None)?;
        rep.benchmark_dir = Some(dir.to_path_buf());
        rep.benchmark_skipped_reason = Some(format!(
            "Refused scratch benchmark writes onto '{}': requested device '{req_dev}' does not back this directory (resolved backing drive: '{resolved_desc}').",
            dir.display()
        ));
        return Ok(Some(rep));
    }

    if matching.is_empty() {
        let target_dev = requested_device_id.unwrap_or("unknown-backing-drive");
        let mut rep = probe_ssd_trim_and_benchmark(target_dev, SmartHealthGrade::Unknown, None)?;
        rep.benchmark_dir = Some(dir.to_path_buf());
        rep.benchmark_skipped_reason = Some(format!(
            "Refused scratch benchmark writes onto '{}': could not match its backing physical drive to a verified SMART report (fail-closed).",
            dir.display()
        ));
        return Ok(Some(rep));
    }

    let backing_dev = matching[0].device_id.as_str();
    let worst_grade = matching.iter().fold(SmartHealthGrade::Healthy, |acc, r| {
        worst_smart_grade(acc, r.grade)
    });

    match worst_grade {
        SmartHealthGrade::Healthy => Ok(Some(probe_ssd_trim_and_benchmark(
            backing_dev,
            worst_grade,
            Some(dir),
        )?)),
        SmartHealthGrade::Warning | SmartHealthGrade::Failing | SmartHealthGrade::Unknown => {
            let mut rep = probe_ssd_trim_and_benchmark(backing_dev, worst_grade, None)?;
            rep.benchmark_dir = Some(dir.to_path_buf());
            rep.benchmark_skipped_reason = Some(format!(
                "Refused scratch benchmark writes onto '{}' on drive {backing_dev} because backing SMART health grade is {worst_grade:?} (fail-closed).",
                dir.display()
            ));
            Ok(Some(rep))
        }
    }
}

impl RealCoreBackend {
    pub(super) async fn cmd_unlock_encrypted_volume(
        &self,
        source_path: PathBuf,
        partition_offset: Option<u64>,
        partition_length: Option<u64>,
        credential: UnlockCredential,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let unlocked_map = Arc::clone(&self.unlocked_volumes);
        let (session_id, info) = tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
            // Keep credential in ZeroizeOnDrop scope; dropped immediately after unlock.
            let cred = credential;
            let source = SourceFile::open(&source_path)?;
            let sector_size = source.sector_size();
            let total_len = source.len()?;
            let base_reader: Arc<dyn ReadAt> = Arc::new(source);

            let reader: Arc<dyn ReadAt> = match (partition_offset, partition_length) {
                (Some(off), Some(len)) => {
                    let bounded = len.min(total_len.saturating_sub(off));
                    Arc::new(SliceReadAt::new(base_reader, off, bounded)?)
                }
                (Some(off), None) => {
                    let bounded = total_len.saturating_sub(off);
                    Arc::new(SliceReadAt::new(base_reader, off, bounded)?)
                }
                _ => base_reader,
            };

            let unlocked = unlock_encrypted_source_in_ram(reader, &cred)?;
            drop(cred);

            let mut info = unlocked.info().clone();
            let eff_sector_size = info.sector_size.max(sector_size).max(512);
            let unlocked_arc: Arc<dyn ReadAt> = Arc::new(unlocked);

            let session_id = insert_unlocked_volume(
                &unlocked_map,
                "unlock",
                UnlockedVolumeEntry {
                    reader: unlocked_arc,
                    sector_size: eff_sector_size,
                    source_path,
                    created_at: Instant::now(),
                    ttl: DEFAULT_UNLOCK_SESSION_TTL,
                },
            )?;
            info.session_id = Some(session_id.clone());
            Ok((session_id, info))
        })
        .await
        .map_err(|e| BroomieError::Other(format!("unlock encrypted volume join error: {e}")))??;

        Self::emit(
            &events,
            CoreEvent::EncryptedVolumeUnlocked {
                session_id,
                info: Box::new(info),
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_close_unlocked_volume(
        &self,
        session_id: String,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let _existed = close_unlocked_volume(&self.unlocked_volumes, &session_id)?;
        Self::emit(&events, CoreEvent::UnlockedVolumeClosed { session_id }).await;
        Ok(())
    }

    pub(super) async fn cmd_probe_smart_story_and_benchmark(
        &self,
        device_id: Option<String>,
        run_benchmark: bool,
        benchmark_dir: Option<PathBuf>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let last_grades = Arc::clone(&self.last_smart_grades);
        let (stories, benchmark, transition_alerts) =
            tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
                let all_reports: Vec<SmartPredictiveReport> = sample_smart_predictive_reports();
                let mut reports = all_reports.clone();
                if let Some(ref filter_dev) = device_id {
                    reports.retain(|r| r.device_id == *filter_dev);
                }

                let grade_samples: Vec<(String, SmartHealthGrade, Vec<String>)> = reports
                    .iter()
                    .map(|r| (r.device_id.clone(), r.grade, r.reasons.clone()))
                    .collect();
                let alerts = collect_smart_grade_transitions(&last_grades, &grade_samples);

                let stories: Vec<SmartStoryReport> =
                    reports.iter().map(build_smart_story_report).collect();

                let benchmark = evaluate_benchmark_smart_gate_with(
                    &all_reports,
                    device_id.as_deref(),
                    run_benchmark,
                    benchmark_dir.as_deref(),
                    device_backs_benchmark_dir,
                )?;

                Ok((stories, benchmark, alerts))
            })
            .await
            .map_err(|e| BroomieError::Other(format!("smart story probe join error: {e}")))??;

        self.dispatch_smart_transition_alerts(&transition_alerts);
        for alert in transition_alerts {
            Self::emit(&events, alert).await;
        }
        Self::emit(
            &events,
            CoreEvent::SmartStoryAndBenchmarkReady { stories, benchmark },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_export_rma_diagnostic_bundle(
        &self,
        out_path: PathBuf,
        device_id: Option<String>,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        self.guard.validate_recovery_target(&out_path)?;

        let (written_path, device_count) =
            tokio::task::spawn_blocking(move || -> Result<(PathBuf, usize), BroomieError> {
                let mut reports = sample_smart_predictive_reports();
                if let Some(ref filter_dev) = device_id {
                    reports.retain(|r| r.device_id == *filter_dev);
                }
                let stories: Vec<SmartStoryReport> =
                    reports.iter().map(build_smart_story_report).collect();
                let count = stories.len();
                let final_path = export_rma_diagnostic_bundle(&out_path, &stories)?;
                Ok((final_path, count))
            })
            .await
            .map_err(|e| BroomieError::Other(format!("export RMA bundle join error: {e}")))??;

        Self::emit(
            &events,
            CoreEvent::RmaDiagnosticBundleExported {
                out_path: written_path,
                device_count,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_plan_emergency_evacuation(
        &self,
        device_id: String,
        source_mount: PathBuf,
        dest_dir: Option<PathBuf>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let cancel_bg = cancel.clone();
        let plan = tokio::task::spawn_blocking(move || {
            plan_emergency_evacuation_pure(
                &device_id,
                &source_mount,
                dest_dir.as_deref(),
                &cancel_bg,
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("plan evacuation join error: {e}")))??;

        Self::emit(
            &events,
            CoreEvent::EmergencyEvacuationPlanReady(Box::new(plan)),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_execute_emergency_evacuation(
        &self,
        plan: Box<EmergencyEvacuationPlan>,
        dest_dir: PathBuf,
        allow_unknown_destination: bool,
        include_disk_image_fallback: bool,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if include_disk_image_fallback {
            return Err(BroomieError::Other(
                "include_disk_image_fallback is unsupported for mounted-directory evacuation; run evacuation with include_disk_image_fallback=false and invoke CreateDdrescueImage on the raw block device with a `-m` domain mapfile.".to_string(),
            ));
        }

        let guard = self.guard.clone();
        let cancel_bg = cancel.clone();
        let summary = tokio::task::spawn_blocking(move || {
            execute_emergency_evacuation_pure(
                &plan,
                &dest_dir,
                allow_unknown_destination,
                dry_run,
                &guard,
                &cancel_bg,
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("execute evacuation join error: {e}")))??;

        Self::emit(
            &events,
            CoreEvent::EmergencyEvacuationCompleted(Box::new(summary)),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_scan_remote_disk_ssh(
        &self,
        target_uri: String,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let cancel_bg = cancel.clone();
        let target = RemoteSshTarget::parse(&target_uri)?;
        let report = tokio::task::spawn_blocking(move || scan_remote_disk_ssh(&target, &cancel_bg))
            .await
            .map_err(|e| BroomieError::Other(format!("remote ssh scan join error: {e}")))??;

        Self::emit(&events, CoreEvent::RemoteDiskSshReady(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_plan_remote_upgrade(
        &self,
        hosts: Vec<String>,
        pre_hook: Option<String>,
        post_hook: Option<String>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let cancel_bg = cancel.clone();
        let plan = tokio::task::spawn_blocking(move || {
            plan_remote_upgrade_with_cancel(
                &hosts,
                pre_hook.as_deref(),
                post_hook.as_deref(),
                &cancel_bg,
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("plan remote upgrade join error: {e}")))??;

        Self::emit(&events, CoreEvent::RemoteUpgradePlanReady(Box::new(plan))).await;
        Ok(())
    }

    pub(super) async fn cmd_apply_remote_upgrade(
        &self,
        hosts: Vec<String>,
        pre_hook: Option<String>,
        post_hook: Option<String>,
        confirmed: bool,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let cancel_bg = cancel.clone();
        let report = tokio::task::spawn_blocking(move || {
            apply_remote_upgrade_with_cancel(
                &hosts,
                pre_hook.as_deref(),
                post_hook.as_deref(),
                confirmed,
                dry_run,
                &cancel_bg,
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("apply remote upgrade join error: {e}")))??;

        Self::emit(&events, CoreEvent::RemoteUpgradeApplied(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_run_ecmp_traceroute(
        &self,
        config: EcmpProbeConfig,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let report = tokio::task::spawn_blocking(move || run_ecmp_traceroute(&config))
            .await
            .map_err(|e| BroomieError::Other(format!("ecmp traceroute join error: {e}")))??;

        Self::emit(&events, CoreEvent::EcmpTracerouteReady(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_render_prometheus_metrics(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let resources = self.sample_resources_snapshot().await.ok();
        let inspector = self.inspector.clone();
        let paths = self.paths.clone();
        let storage = self.storage.clone();
        let metrics_text = tokio::task::spawn_blocking(move || {
            let hardware = Some(sample_hardware_health());
            let smart_reports = sample_smart_predictive_reports();
            let backup_report = audit_backups(&paths);
            let sensors = Some(sample_deep_sensors(inspector.as_ref()));
            let agent_usage = scan_agent_usage(&paths, storage.as_deref(), false).ok();
            let health_score = resources.as_ref().map(|res| {
                compute_health_score_with_backups(
                    res,
                    0,
                    hardware.as_ref(),
                    &smart_reports,
                    Some(&backup_report),
                )
            });
            let snap = PrometheusMetricsSnapshot {
                resources,
                hardware,
                smart_reports,
                sensors,
                agent_usage,
                health_score,
            };
            render_prometheus_metrics(&snap)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("render prometheus metrics join error: {e}")))?;

        Self::emit(&events, CoreEvent::PrometheusMetricsReady { metrics_text }).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smart_grade_transition_tracker_emits_only_on_degradation_transitions() {
        let map = Mutex::new(HashMap::new());

        // Initial Healthy: no alert
        let evs1 = collect_smart_grade_transitions(
            &map,
            &[("/dev/sda".to_string(), SmartHealthGrade::Healthy, vec![])],
        );
        assert!(evs1.is_empty());

        // Healthy -> Warning: emits alert
        let evs2 = collect_smart_grade_transitions(
            &map,
            &[(
                "/dev/sda".to_string(),
                SmartHealthGrade::Warning,
                vec!["wear 88%".to_string()],
            )],
        );
        assert_eq!(evs2.len(), 1);
        assert!(matches!(
            &evs2[0],
            CoreEvent::SmartFailureTransitionAlert {
                device_id,
                previous_grade: SmartHealthGrade::Healthy,
                new_grade: SmartHealthGrade::Warning,
                ..
            } if device_id == "/dev/sda"
        ));

        // Warning -> Warning: no duplicate alert
        let evs3 = collect_smart_grade_transitions(
            &map,
            &[(
                "/dev/sda".to_string(),
                SmartHealthGrade::Warning,
                vec!["wear 88%".to_string()],
            )],
        );
        assert!(evs3.is_empty());

        // Warning -> Failing: emits alert
        let evs4 = collect_smart_grade_transitions(
            &map,
            &[(
                "/dev/sda".to_string(),
                SmartHealthGrade::Failing,
                vec!["pending sectors".to_string()],
            )],
        );
        assert_eq!(evs4.len(), 1);
        assert!(matches!(
            &evs4[0],
            CoreEvent::SmartFailureTransitionAlert {
                device_id,
                previous_grade: SmartHealthGrade::Warning,
                new_grade: SmartHealthGrade::Failing,
                ..
            } if device_id == "/dev/sda"
        ));

        // Unknown/initial -> Failing: emits alert with previous_grade = Unknown
        let evs5 = collect_smart_grade_transitions(
            &map,
            &[(
                "/dev/nvme1".to_string(),
                SmartHealthGrade::Failing,
                vec!["critical warning".to_string()],
            )],
        );
        assert_eq!(evs5.len(), 1);
        assert!(matches!(
            &evs5[0],
            CoreEvent::SmartFailureTransitionAlert {
                device_id,
                previous_grade: SmartHealthGrade::Unknown,
                new_grade: SmartHealthGrade::Failing,
                ..
            } if device_id == "/dev/nvme1"
        ));
    }

    #[test]
    fn benchmark_smart_gate_requires_dir_and_fails_closed_on_mismatch_unknown_or_bad_drive() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let bench_dir = tmp.path().join("bench");
        fs::create_dir_all(&bench_dir).expect("mkdir bench");

        let healthy_sda = SmartPredictiveReport {
            device_id: "/dev/sda".to_string(),
            grade: SmartHealthGrade::Healthy,
            ..SmartPredictiveReport::default()
        };
        let failing_sdb = SmartPredictiveReport {
            device_id: "/dev/sdb".to_string(),
            grade: SmartHealthGrade::Failing,
            ..SmartPredictiveReport::default()
        };
        let unknown_sdc = SmartPredictiveReport {
            device_id: "/dev/sdc".to_string(),
            grade: SmartHealthGrade::Unknown,
            ..SmartPredictiveReport::default()
        };
        let reports = vec![healthy_sda, failing_sdb, unknown_sdc];

        // 1. run_benchmark=true with benchmark_dir=None must set benchmark_skipped_reason.
        let none_dir_rep =
            evaluate_benchmark_smart_gate_with(&reports, Some("/dev/sda"), true, None, |_, _| true)
                .expect("gate ok")
                .expect("report present");
        assert!(none_dir_rep.benchmark_skipped_reason.is_some());
        assert!(none_dir_rep.sequential_write_mb_per_sec.is_none());

        // 2. Requested device_id=/dev/sda (Healthy) while benchmark_dir actually lives on /dev/sdb (Failing)
        //    must fail closed on mismatch and never run scratch writes.
        let mismatch_rep = evaluate_benchmark_smart_gate_with(
            &reports,
            Some("/dev/sda"),
            true,
            Some(&bench_dir),
            |dev, _| dev == "/dev/sdb",
        )
        .expect("mismatch gate ok")
        .expect("report present");
        assert!(
            mismatch_rep
                .benchmark_skipped_reason
                .as_deref()
                .is_some_and(|r| r.contains("does not back")),
            "expected mismatch reason, got {:?}",
            mismatch_rep.benchmark_skipped_reason
        );
        assert!(mismatch_rep.sequential_write_mb_per_sec.is_none());

        // 3. Backing drive is Failing (device_id=None) -> refuses writes.
        let failing_rep =
            evaluate_benchmark_smart_gate_with(&reports, None, true, Some(&bench_dir), |dev, _| {
                dev == "/dev/sdb"
            })
            .expect("failing gate ok")
            .expect("report present");
        assert!(
            failing_rep
                .benchmark_skipped_reason
                .as_deref()
                .is_some_and(|r| r.contains("Failing")),
            "expected Failing SMART refusal, got {:?}",
            failing_rep.benchmark_skipped_reason
        );
        assert!(failing_rep.sequential_write_mb_per_sec.is_none());

        // 3b. Backing drive is Warning -> also refuses scratch writes cleanly.
        let warning_sdd = SmartPredictiveReport {
            device_id: "/dev/sdd".to_string(),
            grade: SmartHealthGrade::Warning,
            ..SmartPredictiveReport::default()
        };
        let mut reports_with_warn = reports.clone();
        reports_with_warn.push(warning_sdd);
        let warning_rep = evaluate_benchmark_smart_gate_with(
            &reports_with_warn,
            None,
            true,
            Some(&bench_dir),
            |dev, _| dev == "/dev/sdd",
        )
        .expect("warning gate ok")
        .expect("report present");
        assert!(
            warning_rep
                .benchmark_skipped_reason
                .as_deref()
                .is_some_and(|r| r.contains("Warning")),
            "expected Warning SMART refusal, got {:?}",
            warning_rep.benchmark_skipped_reason
        );
        assert!(warning_rep.sequential_write_mb_per_sec.is_none());

        // 4. Backing drive has Unknown SMART grade -> fails closed.
        let unknown_rep =
            evaluate_benchmark_smart_gate_with(&reports, None, true, Some(&bench_dir), |dev, _| {
                dev == "/dev/sdc"
            })
            .expect("unknown gate ok")
            .expect("report present");
        assert!(
            unknown_rep
                .benchmark_skipped_reason
                .as_deref()
                .is_some_and(|r| r.contains("Unknown")),
            "expected Unknown SMART refusal, got {:?}",
            unknown_rep.benchmark_skipped_reason
        );
        assert!(unknown_rep.sequential_write_mb_per_sec.is_none());

        // 5. Unmatched backing drive (no SMART report matches bench_dir) -> fails closed.
        let unmatched_rep =
            evaluate_benchmark_smart_gate_with(&reports, None, true, Some(&bench_dir), |_, _| {
                false
            })
            .expect("unmatched gate ok")
            .expect("report present");
        assert!(unmatched_rep.benchmark_skipped_reason.is_some());
        assert!(unmatched_rep.sequential_write_mb_per_sec.is_none());

        // 6. Windows PhysicalDriveN normalization adds `\\.\PhysicalDriveN`.
        let cands = device_probe_candidates("PhysicalDrive0");
        assert!(cands.iter().any(|p| p == Path::new(r"\\.\PhysicalDrive0")));
    }

    #[test]
    fn emergency_evacuation_planner_and_executor_honor_cancellation_and_unlocked_sweep() {
        struct DummyReadAt;
        impl ReadAt for DummyReadAt {
            fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> std::io::Result<usize> {
                Ok(0)
            }
            fn len(&self) -> std::io::Result<u64> {
                Ok(0)
            }
        }

        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        fs::create_dir_all(src.join(".ssh")).expect("mkdir .ssh");
        fs::create_dir_all(&dst).expect("mkdir dst");
        fs::write(src.join(".ssh/id_ed25519"), b"secret").expect("write key");

        let pre_cancel = CancellationToken::new();
        pre_cancel.cancel();
        let err = plan_emergency_evacuation_pure("/dev/sda1", &src, Some(&dst), &pre_cancel)
            .expect_err("cancelled planner must exit with Cancelled");
        assert!(matches!(err, BroomieError::Cancelled));

        let ok_plan = plan_emergency_evacuation_pure(
            "/dev/sda1",
            &src,
            Some(&dst),
            &CancellationToken::new(),
        )
        .expect("plan ok");
        let guard = SafetyGuard::new(
            &broomie_platform::StandardPaths::for_home(tmp.path().to_path_buf()),
            broomie_platform::PrivilegeLevel::User,
        );
        let exec_err =
            execute_emergency_evacuation_pure(&ok_plan, &dst, true, true, &guard, &pre_cancel)
                .expect_err("cancelled executor must exit with Cancelled");
        assert!(matches!(exec_err, BroomieError::Cancelled));

        let reader: Arc<dyn ReadAt> = Arc::new(DummyReadAt);
        let mut map = HashMap::new();
        map.insert(
            "expired".to_string(),
            UnlockedVolumeEntry {
                reader: Arc::clone(&reader),
                sector_size: 512,
                source_path: PathBuf::from("vol0"),
                created_at: std::time::Instant::now() - std::time::Duration::from_secs(120),
                ttl: std::time::Duration::from_secs(5),
            },
        );
        map.insert(
            "active".to_string(),
            UnlockedVolumeEntry {
                reader,
                sector_size: 512,
                source_path: PathBuf::from("vol1"),
                created_at: std::time::Instant::now(),
                ttl: std::time::Duration::from_secs(300),
            },
        );
        assert_eq!(prune_expired_unlocked_volumes(&mut map), 1);
        assert!(map.contains_key("active"));
        assert!(!map.contains_key("expired"));
    }
}
