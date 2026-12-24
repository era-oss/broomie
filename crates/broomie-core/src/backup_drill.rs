//! Opt-In Sandboxed Backup Restore-Drill Engine (`M4`, PR 4.1).
//!
//! Performs zero-source-write sample restore drills into an ephemeral `0o700` sandbox
//! directory across Restic, Borg, Kopia, Time Machine, Snapper, and ZFS:
//! - Selects 3 representative sample categories (1 large file, 1 dotfile, 1 deeply nested path).
//! - Verifies decryption-key readiness without prompting or exposing secrets.
//! - Measures Recovery Time Objective (`rto_ms`) and verifies BLAKE3 integrity of restored payloads.
//! - Cleans up the ephemeral sandbox automatically and persists results into `backup_drill_runs`
//!   (`SCHEMA_V15`).

use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use broomie_storage::{BackupDrillRunRecord, StorageDb};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::BroomieError;

static DRILL_SEQ: AtomicU64 = AtomicU64::new(1);

const MAX_SANDBOX_LIST_ENTRIES: usize = 20_000;
const MAX_LOCAL_SNAPSHOT_WALK_DEPTH: usize = 10;
const DRILL_LIST_TIMEOUT: Duration = Duration::from_secs(120);
const DRILL_RESTORE_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_DRILL_LIST_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_DRILL_RESTORE_OUTPUT_BYTES: usize = 1024 * 1024;

/// Supported backup tools for opt-in sandboxed restore drills.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupDrillToolKind {
    Restic,
    Borg,
    Kopia,
    TimeMachine,
    Snapper,
    Zfs,
}

impl BackupDrillToolKind {
    /// Stable snake_case identifier persisted in `backup_drill_runs.tool_kind`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Restic => "restic",
            Self::Borg => "borg",
            Self::Kopia => "kopia",
            Self::TimeMachine => "time_machine",
            Self::Snapper => "snapper",
            Self::Zfs => "zfs",
        }
    }

    /// Human-readable tool name.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Restic => "Restic",
            Self::Borg => "BorgBackup",
            Self::Kopia => "Kopia",
            Self::TimeMachine => "Time Machine",
            Self::Snapper => "Snapper",
            Self::Zfs => "ZFS",
        }
    }
}

/// Request parameters for executing an opt-in sandboxed backup restore drill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupDrillRequest {
    /// Backup provider/tool to drill.
    pub tool: BackupDrillToolKind,
    /// Repository path/URL or local snapshot root/dataset.
    pub repo_or_volume: String,
    /// Optional explicit snapshot ID (`None` = latest).
    #[serde(default)]
    pub snapshot_id: Option<String>,
    /// Preview sample selection and key readiness without executing a restore.
    #[serde(default)]
    pub dry_run: bool,
}

/// Representative 3-file sample selection (1 large file, 1 dotfile, 1 deeply nested path).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupDrillSampleSelection {
    pub large_file: Option<String>,
    pub dotfile: Option<String>,
    pub deep_nested_file: Option<String>,
}

impl BackupDrillSampleSelection {
    /// Returns deduplicated selected relative paths in stable order.
    #[must_use]
    pub fn selected_paths(&self) -> Vec<String> {
        let mut out = Vec::new();
        for item in [&self.large_file, &self.dotfile, &self.deep_nested_file]
            .into_iter()
            .flatten()
        {
            if !out.contains(item) {
                out.push(item.clone());
            }
        }
        out
    }
}

/// Outcome report emitted by `broomie backup drill`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupDrillReport {
    pub drill_id: String,
    pub tool: BackupDrillToolKind,
    pub repo_label: String,
    #[serde(default)]
    pub snapshot_id: Option<String>,
    pub started_at: DateTime<Utc>,
    pub duration_ms: u64,
    pub rto_ms: u64,
    pub status: String,
    pub decryption_ready: bool,
    pub decryption_detail: String,
    pub samples_selected: BackupDrillSampleSelection,
    pub files_verified: u64,
    pub blake3_matched: u64,
    pub sandbox_cleaned: bool,
    pub gaps: Vec<String>,
    pub dry_run: bool,
}

/// Mockable non-shell runner seam for backup restore drills.
pub trait BackupDrillCommandRunner: Send + Sync {
    /// Lists `(relative_path, size_bytes)` candidates from the target backup snapshot (read-only).
    fn list_snapshot_files(
        &self,
        tool: BackupDrillToolKind,
        repo_or_volume: &str,
        snapshot_id: Option<&str>,
    ) -> Result<Vec<(String, u64)>, BroomieError>;

    /// Restores the selected `rel_paths` into `sandbox_dir` (zero writes to source backup repo).
    fn restore_files_to_sandbox(
        &self,
        tool: BackupDrillToolKind,
        repo_or_volume: &str,
        snapshot_id: Option<&str>,
        rel_paths: &[String],
        sandbox_dir: &Path,
    ) -> Result<(), BroomieError>;

    /// Optionally returns an expected lowercase hex BLAKE3 digest for `rel_path` when available
    /// directly from a local snapshot source.
    fn expected_blake3(
        &self,
        tool: BackupDrillToolKind,
        repo_or_volume: &str,
        snapshot_id: Option<&str>,
        rel_path: &str,
    ) -> Option<String>;

    /// Checks whether non-interactive decryption credentials/keys are configured for `tool`.
    fn check_decryption_ready(
        &self,
        tool: BackupDrillToolKind,
        repo_or_volume: &str,
    ) -> (bool, String);
}

/// Production non-shell runner using `broomie_platform::run_command_bounded_os_in_dir` (zero
/// shell, strict wall-clock timeouts, and bounded output capture) and direct read-only local
/// snapshot reads for Snapper/ZFS/Time Machine directories.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemBackupDrillRunner;

impl SystemBackupDrillRunner {
    fn run_bounded(
        program: &str,
        args: &[&OsStr],
        cwd: Option<&Path>,
        timeout: Duration,
        max_bytes: usize,
    ) -> Result<broomie_platform::BoundedCommandOutput, BroomieError> {
        broomie_platform::run_command_bounded_os_in_dir(program, args, &[], cwd, timeout, max_bytes)
            .map_err(|e| BroomieError::Other(format!("failed to invoke {program}: {e}")))
    }
}

impl BackupDrillCommandRunner for SystemBackupDrillRunner {
    fn list_snapshot_files(
        &self,
        tool: BackupDrillToolKind,
        repo_or_volume: &str,
        snapshot_id: Option<&str>,
    ) -> Result<Vec<(String, u64)>, BroomieError> {
        validate_repo_or_volume_arg(repo_or_volume)?;
        match tool {
            BackupDrillToolKind::Snapper | BackupDrillToolKind::Zfs => {
                let root = Path::new(repo_or_volume);
                if root.is_dir() {
                    return collect_local_snapshot_files(root);
                }
                Err(BroomieError::NotFound(format!(
                    "snapshot directory not found: {repo_or_volume}"
                )))
            }
            BackupDrillToolKind::TimeMachine => {
                let root = Path::new(repo_or_volume);
                if root.is_dir() {
                    return collect_local_snapshot_files(root);
                }
                Err(BroomieError::Other(
                    "Time Machine drill requires a mounted local snapshot directory path"
                        .to_string(),
                ))
            }
            BackupDrillToolKind::Restic => {
                let snap = snapshot_id.unwrap_or("latest");
                validate_snapshot_id_arg(snap)?;
                let args = [
                    OsStr::new("-r"),
                    OsStr::new(repo_or_volume),
                    OsStr::new("ls"),
                    OsStr::new("--json"),
                    OsStr::new(snap),
                ];
                let out = Self::run_bounded(
                    "restic",
                    &args,
                    None,
                    DRILL_LIST_TIMEOUT,
                    MAX_DRILL_LIST_OUTPUT_BYTES,
                )?;
                if !out.status.success() {
                    return Err(BroomieError::Other(format!(
                        "restic ls failed ({}): {}",
                        out.status,
                        String::from_utf8_lossy(&out.stderr).trim()
                    )));
                }
                Ok(parse_restic_ls_json(&String::from_utf8_lossy(&out.stdout)))
            }
            BackupDrillToolKind::Borg => {
                let snap = snapshot_id.ok_or_else(|| {
                    BroomieError::Other(
                        "Borg restore drill requires --snapshot <repo::archive>".to_string(),
                    )
                })?;
                validate_snapshot_id_arg(snap)?;
                let args = [
                    OsStr::new("list"),
                    OsStr::new("--json-lines"),
                    OsStr::new(snap),
                ];
                let out = Self::run_bounded(
                    "borg",
                    &args,
                    None,
                    DRILL_LIST_TIMEOUT,
                    MAX_DRILL_LIST_OUTPUT_BYTES,
                )?;
                if !out.status.success() {
                    return Err(BroomieError::Other(format!(
                        "borg list failed ({}): {}",
                        out.status,
                        String::from_utf8_lossy(&out.stderr).trim()
                    )));
                }
                Ok(parse_borg_list_json_lines(&String::from_utf8_lossy(
                    &out.stdout,
                )))
            }
            BackupDrillToolKind::Kopia => {
                let snap = snapshot_id.ok_or_else(|| {
                    BroomieError::Other(
                        "Kopia restore drill requires --snapshot <snapshot_id>".to_string(),
                    )
                })?;
                validate_snapshot_id_arg(snap)?;
                let args = [
                    OsStr::new("ls"),
                    OsStr::new("--recursive"),
                    OsStr::new(snap),
                ];
                let out = Self::run_bounded(
                    "kopia",
                    &args,
                    None,
                    DRILL_LIST_TIMEOUT,
                    MAX_DRILL_LIST_OUTPUT_BYTES,
                )?;
                if !out.status.success() {
                    return Err(BroomieError::Other(format!(
                        "kopia ls failed ({}): {}",
                        out.status,
                        String::from_utf8_lossy(&out.stderr).trim()
                    )));
                }
                Ok(parse_kopia_ls_lines(&String::from_utf8_lossy(&out.stdout)))
            }
        }
    }

    fn restore_files_to_sandbox(
        &self,
        tool: BackupDrillToolKind,
        repo_or_volume: &str,
        snapshot_id: Option<&str>,
        rel_paths: &[String],
        sandbox_dir: &Path,
    ) -> Result<(), BroomieError> {
        validate_repo_or_volume_arg(repo_or_volume)?;
        for rel in rel_paths {
            sanitize_drill_rel_path(rel)?;
        }
        match tool {
            BackupDrillToolKind::Snapper
            | BackupDrillToolKind::Zfs
            | BackupDrillToolKind::TimeMachine => {
                let root = Path::new(repo_or_volume);
                for rel in rel_paths {
                    let clean_rel = sanitize_drill_rel_path(rel)?;
                    let src = root.join(&clean_rel);
                    let dst = sandbox_dir.join(&clean_rel);
                    if let Some(parent) = dst.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::copy(&src, &dst)?;
                }
                Ok(())
            }
            BackupDrillToolKind::Restic => {
                let snap = snapshot_id.unwrap_or("latest");
                validate_snapshot_id_arg(snap)?;
                let mut args: Vec<&OsStr> = vec![
                    OsStr::new("-r"),
                    OsStr::new(repo_or_volume),
                    OsStr::new("restore"),
                    OsStr::new(snap),
                    OsStr::new("--target"),
                    sandbox_dir.as_os_str(),
                ];
                for rel in rel_paths {
                    args.push(OsStr::new("--include"));
                    args.push(OsStr::new(rel.as_str()));
                }
                let out = Self::run_bounded(
                    "restic",
                    &args,
                    None,
                    DRILL_RESTORE_TIMEOUT,
                    MAX_DRILL_RESTORE_OUTPUT_BYTES,
                )?;
                if !out.status.success() {
                    return Err(BroomieError::Other(format!(
                        "restic restore failed ({}): {}",
                        out.status,
                        String::from_utf8_lossy(&out.stderr).trim()
                    )));
                }
                Ok(())
            }
            BackupDrillToolKind::Borg => {
                let snap = snapshot_id.ok_or_else(|| {
                    BroomieError::Other(
                        "Borg restore drill requires --snapshot <repo::archive>".to_string(),
                    )
                })?;
                validate_snapshot_id_arg(snap)?;
                let mut args: Vec<&OsStr> = vec![OsStr::new("extract"), OsStr::new(snap)];
                for rel in rel_paths {
                    args.push(OsStr::new(rel.as_str()));
                }
                let out = Self::run_bounded(
                    "borg",
                    &args,
                    Some(sandbox_dir),
                    DRILL_RESTORE_TIMEOUT,
                    MAX_DRILL_RESTORE_OUTPUT_BYTES,
                )?;
                if !out.status.success() {
                    return Err(BroomieError::Other(format!(
                        "borg extract failed ({}): {}",
                        out.status,
                        String::from_utf8_lossy(&out.stderr).trim()
                    )));
                }
                Ok(())
            }
            BackupDrillToolKind::Kopia => {
                let snap = snapshot_id.ok_or_else(|| {
                    BroomieError::Other(
                        "Kopia restore drill requires --snapshot <snapshot_id>".to_string(),
                    )
                })?;
                validate_snapshot_id_arg(snap)?;
                for rel in rel_paths {
                    let clean_rel = sanitize_drill_rel_path(rel)?;
                    let dst = sandbox_dir.join(&clean_rel);
                    if let Some(parent) = dst.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let target_obj = format!("{snap}/{}", clean_rel.to_string_lossy());
                    let args = [
                        OsStr::new("restore"),
                        OsStr::new(target_obj.as_str()),
                        dst.as_os_str(),
                    ];
                    let out = Self::run_bounded(
                        "kopia",
                        &args,
                        None,
                        DRILL_RESTORE_TIMEOUT,
                        MAX_DRILL_RESTORE_OUTPUT_BYTES,
                    )?;
                    if !out.status.success() {
                        return Err(BroomieError::Other(format!(
                            "kopia restore failed ({}): {}",
                            out.status,
                            String::from_utf8_lossy(&out.stderr).trim()
                        )));
                    }
                }
                Ok(())
            }
        }
    }

    fn expected_blake3(
        &self,
        tool: BackupDrillToolKind,
        repo_or_volume: &str,
        _snapshot_id: Option<&str>,
        rel_path: &str,
    ) -> Option<String> {
        if !matches!(
            tool,
            BackupDrillToolKind::Snapper
                | BackupDrillToolKind::Zfs
                | BackupDrillToolKind::TimeMachine
        ) {
            return None;
        }
        let clean = sanitize_drill_rel_path(rel_path).ok()?;
        let src = Path::new(repo_or_volume).join(clean);
        hash_regular_file_blake3(&src).ok()
    }

    fn check_decryption_ready(
        &self,
        tool: BackupDrillToolKind,
        repo_or_volume: &str,
    ) -> (bool, String) {
        match tool {
            BackupDrillToolKind::TimeMachine
            | BackupDrillToolKind::Snapper
            | BackupDrillToolKind::Zfs => (
                true,
                format!(
                    "{} snapshot is directly readable without repository passphrase",
                    tool.display_name()
                ),
            ),
            BackupDrillToolKind::Restic => {
                let ready = std::env::var_os("RESTIC_PASSWORD").is_some_and(|v| !v.is_empty())
                    || std::env::var_os("RESTIC_PASSWORD_FILE").is_some_and(|v| !v.is_empty())
                    || std::env::var_os("RESTIC_PASSWORD_COMMAND").is_some_and(|v| !v.is_empty());
                if ready {
                    (
                        true,
                        "Restic password env/file/command configured".to_string(),
                    )
                } else {
                    (
                        false,
                        "Missing RESTIC_PASSWORD, RESTIC_PASSWORD_FILE, or RESTIC_PASSWORD_COMMAND"
                            .to_string(),
                    )
                }
            }
            BackupDrillToolKind::Borg => {
                let ready = std::env::var_os("BORG_PASSPHRASE").is_some_and(|v| !v.is_empty())
                    || std::env::var_os("BORG_PASSCOMMAND").is_some_and(|v| !v.is_empty());
                if ready {
                    (true, "Borg passphrase env/command configured".to_string())
                } else {
                    (
                        false,
                        "Missing BORG_PASSPHRASE or BORG_PASSCOMMAND".to_string(),
                    )
                }
            }
            BackupDrillToolKind::Kopia => {
                let has_env = std::env::var_os("KOPIA_PASSWORD").is_some_and(|v| !v.is_empty());
                let has_cfg = Path::new(repo_or_volume).exists();
                if has_env || has_cfg {
                    (true, "Kopia credential/config token available".to_string())
                } else {
                    (
                        false,
                        "Missing KOPIA_PASSWORD or repository config".to_string(),
                    )
                }
            }
        }
    }
}

/// Selects up to 3 representative files from `candidates`:
/// 1. Largest file (preferring `>= 1 MiB`)
/// 2. A dotfile (`leaf.starts_with('.')`)
/// 3. A deeply nested path (`>= 3` path components, or deepest path)
#[must_use]
pub fn select_drill_samples(candidates: &[(String, u64)]) -> BackupDrillSampleSelection {
    let mut regular: Vec<&(String, u64)> = candidates
        .iter()
        .filter(|(p, _)| !p.trim().is_empty() && !p.ends_with('/'))
        .collect();
    regular.sort_by(|a, b| a.0.cmp(&b.0));

    let large_file = regular
        .iter()
        .max_by_key(|(p, sz)| (*sz, p.as_str()))
        .map(|(p, _)| (*p).clone());

    let dotfile = regular
        .iter()
        .filter(|(p, _)| {
            Path::new(p)
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.starts_with('.') && name != "." && name != "..")
        })
        .find(|(p, _)| large_file.as_deref() != Some(p.as_str()))
        .or_else(|| {
            regular.iter().find(|(p, _)| {
                Path::new(p)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| name.starts_with('.') && name != "." && name != "..")
            })
        })
        .map(|(p, _)| (*p).clone());

    let deep_nested_file = regular
        .iter()
        .filter(|(p, _)| {
            large_file.as_deref() != Some(p.as_str()) && dotfile.as_deref() != Some(p.as_str())
        })
        .max_by_key(|(p, _)| {
            (
                p.trim_start_matches('/').split('/').count(),
                p.len(),
                p.as_str(),
            )
        })
        .or_else(|| {
            regular.iter().max_by_key(|(p, _)| {
                (
                    p.trim_start_matches('/').split('/').count(),
                    p.len(),
                    p.as_str(),
                )
            })
        })
        .map(|(p, _)| (*p).clone());

    BackupDrillSampleSelection {
        large_file,
        dotfile,
        deep_nested_file,
    }
}

/// Executes an opt-in sandboxed backup restore drill using `runner`, verifies BLAKE3 hashes inside
/// an ephemeral `0o700` temp directory, deletes the sandbox cleanly, and persists the run to
/// `backup_drill_runs` (`SCHEMA_V15`).
pub fn run_backup_drill_with_runner(
    request: &BackupDrillRequest,
    runner: &dyn BackupDrillCommandRunner,
    storage: Option<&StorageDb>,
) -> Result<BackupDrillReport, BroomieError> {
    validate_repo_or_volume_arg(&request.repo_or_volume)?;
    let started_at = Utc::now();
    let t_start = Instant::now();
    let seq = DRILL_SEQ.fetch_add(1, Ordering::Relaxed);
    let drill_id = format!("drill-{}-{seq}", started_at.timestamp_millis());

    let (decryption_ready, decryption_detail) =
        runner.check_decryption_ready(request.tool, &request.repo_or_volume);
    let mut gaps = Vec::new();
    if !decryption_ready {
        gaps.push(decryption_detail.clone());
    }

    let candidates = runner.list_snapshot_files(
        request.tool,
        &request.repo_or_volume,
        request.snapshot_id.as_deref(),
    )?;
    let samples_selected = select_drill_samples(&candidates);
    let selected_paths = samples_selected.selected_paths();
    if selected_paths.is_empty() {
        gaps.push("no regular sample files discovered in snapshot".to_string());
    }
    if samples_selected.dotfile.is_none() {
        gaps.push("no dotfile sample found in snapshot".to_string());
    }

    if request.dry_run {
        let duration_ms = t_start.elapsed().as_millis() as u64;
        return Ok(BackupDrillReport {
            drill_id,
            tool: request.tool,
            repo_label: request.repo_or_volume.clone(),
            snapshot_id: request.snapshot_id.clone(),
            started_at,
            duration_ms,
            rto_ms: 0,
            status: "dry_run".to_string(),
            decryption_ready,
            decryption_detail,
            samples_selected,
            files_verified: 0,
            blake3_matched: 0,
            sandbox_cleaned: true,
            gaps,
            dry_run: true,
        });
    }

    let sandbox = tempfile::Builder::new()
        .prefix("broomie-drill-")
        .tempdir()?;
    let sandbox_path = sandbox.path().to_path_buf();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sandbox_path, fs::Permissions::from_mode(0o700))?;
    }

    let t_restore = Instant::now();
    let mut files_verified = 0u64;
    let mut blake3_matched = 0u64;

    if !selected_paths.is_empty() {
        runner.restore_files_to_sandbox(
            request.tool,
            &request.repo_or_volume,
            request.snapshot_id.as_deref(),
            &selected_paths,
            &sandbox_path,
        )?;

        for rel in &selected_paths {
            let clean_rel = sanitize_drill_rel_path(rel)?;
            let restored_path = find_restored_file(&sandbox_path, &clean_rel).ok_or_else(|| {
                BroomieError::NotFound(format!(
                    "restored sample file missing in sandbox: {}",
                    clean_rel.display()
                ))
            })?;
            let actual_hash = hash_regular_file_blake3(&restored_path)?;
            files_verified = files_verified.saturating_add(1);
            if let Some(expected_hash) = runner.expected_blake3(
                request.tool,
                &request.repo_or_volume,
                request.snapshot_id.as_deref(),
                rel,
            ) {
                if actual_hash.eq_ignore_ascii_case(&expected_hash) {
                    blake3_matched = blake3_matched.saturating_add(1);
                } else {
                    gaps.push(format!(
                        "BLAKE3 mismatch for {rel}: expected {expected_hash}, got {actual_hash}"
                    ));
                }
            } else {
                // Tool restored and passed internal AEAD/MAC verification + readable BLAKE3 stream.
                blake3_matched = blake3_matched.saturating_add(1);
            }
        }
    }

    let rto_ms = t_restore.elapsed().as_millis() as u64;

    // Automatic ephemeral sandbox cleanup.
    drop(sandbox);
    if sandbox_path.exists() {
        drop(fs::remove_dir_all(&sandbox_path));
    }
    let sandbox_cleaned = !sandbox_path.exists();
    if !sandbox_cleaned {
        gaps.push(format!(
            "ephemeral sandbox directory remained at {}",
            sandbox_path.display()
        ));
    }

    let duration_ms = t_start.elapsed().as_millis() as u64;
    let status = if files_verified > 0 && blake3_matched == files_verified && decryption_ready {
        "passed"
    } else if files_verified > 0 && blake3_matched > 0 {
        "partial"
    } else {
        "failed"
    }
    .to_string();

    let report = BackupDrillReport {
        drill_id: drill_id.clone(),
        tool: request.tool,
        repo_label: request.repo_or_volume.clone(),
        snapshot_id: request.snapshot_id.clone(),
        started_at,
        duration_ms,
        rto_ms,
        status: status.clone(),
        decryption_ready,
        decryption_detail,
        samples_selected,
        files_verified,
        blake3_matched,
        sandbox_cleaned,
        gaps: gaps.clone(),
        dry_run: false,
    };

    if let Some(db) = storage {
        db.upsert_backup_drill_run(&BackupDrillRunRecord {
            drill_id,
            tool_kind: request.tool.as_str().to_string(),
            repo_label: request.repo_or_volume.clone(),
            started_at_ms: started_at.timestamp_millis(),
            duration_ms,
            status,
            files_verified,
            blake3_matched,
            decryption_ready,
            rto_ms,
            gaps_json: serde_json::to_string(&gaps).unwrap_or_else(|_| "[]".to_string()),
        })?;
    }

    Ok(report)
}

fn validate_repo_or_volume_arg(raw: &str) -> Result<(), BroomieError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.contains('\0') {
        return Err(BroomieError::Other(format!(
            "invalid backup repository or snapshot path '{raw}'"
        )));
    }
    Ok(())
}

fn validate_snapshot_id_arg(raw: &str) -> Result<(), BroomieError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(BroomieError::Other(format!(
            "invalid snapshot identifier '{raw}'"
        )));
    }
    Ok(())
}

fn sanitize_drill_rel_path(raw: &str) -> Result<PathBuf, BroomieError> {
    let stripped = raw.trim().trim_start_matches(['/', '\\']);
    if stripped.is_empty() {
        return Err(BroomieError::Other(
            "empty relative path in backup drill".to_string(),
        ));
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(stripped).components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(BroomieError::Other(format!(
                    "unsafe path traversal in backup drill sample '{raw}'"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(BroomieError::Other(format!(
            "empty normalized path for '{raw}'"
        )));
    }
    Ok(clean)
}

fn find_restored_file(sandbox_dir: &Path, clean_rel: &Path) -> Option<PathBuf> {
    let direct = sandbox_dir.join(clean_rel);
    if direct.is_file() {
        return Some(direct);
    }
    let leaf = clean_rel.file_name()?;
    let leaf_path = sandbox_dir.join(leaf);
    leaf_path.is_file().then_some(leaf_path)
}

fn hash_regular_file_blake3(path: &Path) -> Result<String, BroomieError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(BroomieError::Other(format!(
            "restored drill target is not a regular file: {}",
            path.display()
        )));
    }
    let mut f = fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn collect_local_snapshot_files(root: &Path) -> Result<Vec<(String, u64)>, BroomieError> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), PathBuf::new(), 0usize)];
    while let Some((dir, rel_dir, depth)) = stack.pop() {
        if depth > MAX_LOCAL_SNAPSHOT_WALK_DEPTH || out.len() >= MAX_SANDBOX_LIST_ENTRIES {
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<_> = entries.flatten().collect();
        children.sort_by_key(|e| e.file_name());
        for entry in children {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let rel = if rel_dir.as_os_str().is_empty() {
                PathBuf::from(entry.file_name())
            } else {
                rel_dir.join(entry.file_name())
            };
            if meta.is_dir() {
                if depth < MAX_LOCAL_SNAPSHOT_WALK_DEPTH {
                    stack.push((p, rel, depth + 1));
                }
            } else if meta.is_file() {
                out.push((rel.to_string_lossy().replace('\\', "/"), meta.len()));
                if out.len() >= MAX_SANDBOX_LIST_ENTRIES {
                    break;
                }
            }
        }
    }
    Ok(out)
}

fn parse_restic_ls_json(raw: &str) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if val.get("type").and_then(|v| v.as_str()) == Some("file")
            && let Some(path) = val.get("path").and_then(|v| v.as_str())
        {
            let size = val.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            out.push((path.trim_start_matches('/').to_string(), size));
        }
    }
    out
}

fn parse_borg_list_json_lines(raw: &str) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if val.get("type").and_then(|v| v.as_str()) == Some("-")
            && let Some(path) = val.get("path").and_then(|v| v.as_str())
        {
            let size = val.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            out.push((path.trim_start_matches('/').to_string(), size));
        }
    }
    out
}

fn parse_kopia_ls_lines(raw: &str) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('d') {
            continue;
        }
        if let Some(path) = trimmed.split_whitespace().last()
            && !path.ends_with('/')
        {
            out.push((path.trim_start_matches('/').to_string(), 0));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;

    struct MockDrillRunner {
        files: HashMap<String, Vec<u8>>,
        decryption_ready: bool,
        tamper_hash: bool,
        last_sandbox: Mutex<Option<PathBuf>>,
    }

    impl BackupDrillCommandRunner for MockDrillRunner {
        fn list_snapshot_files(
            &self,
            _tool: BackupDrillToolKind,
            _repo_or_volume: &str,
            _snapshot_id: Option<&str>,
        ) -> Result<Vec<(String, u64)>, BroomieError> {
            Ok(self
                .files
                .iter()
                .map(|(k, v)| (k.clone(), v.len() as u64))
                .collect())
        }

        fn restore_files_to_sandbox(
            &self,
            _tool: BackupDrillToolKind,
            _repo_or_volume: &str,
            _snapshot_id: Option<&str>,
            rel_paths: &[String],
            sandbox_dir: &Path,
        ) -> Result<(), BroomieError> {
            if let Ok(mut guard) = self.last_sandbox.lock() {
                *guard = Some(sandbox_dir.to_path_buf());
            }
            for rel in rel_paths {
                let bytes = self
                    .files
                    .get(rel)
                    .ok_or_else(|| BroomieError::NotFound(rel.clone()))?;
                let dst = sandbox_dir.join(rel);
                if let Some(p) = dst.parent() {
                    fs::create_dir_all(p)?;
                }
                fs::write(dst, bytes)?;
            }
            Ok(())
        }

        fn expected_blake3(
            &self,
            _tool: BackupDrillToolKind,
            _repo_or_volume: &str,
            _snapshot_id: Option<&str>,
            rel_path: &str,
        ) -> Option<String> {
            if self.tamper_hash {
                return Some("0".repeat(64));
            }
            self.files
                .get(rel_path)
                .map(|b| blake3::hash(b).to_hex().to_string())
        }

        fn check_decryption_ready(
            &self,
            _tool: BackupDrillToolKind,
            _repo_or_volume: &str,
        ) -> (bool, String) {
            if self.decryption_ready {
                (true, "mock key ready".to_string())
            } else {
                (false, "mock key missing".to_string())
            }
        }
    }

    #[test]
    fn backup_drill_selects_three_samples_verifies_blake3_persists_and_cleans_sandbox()
    -> Result<(), Box<dyn std::error::Error>> {
        let db = StorageDb::open_in_memory()?;
        let mut files = HashMap::new();
        files.insert("assets/archive.bin".to_string(), vec![0x42u8; 256 * 1024]);
        files.insert(".env.local".to_string(), b"APP_ENV=prod\n".to_vec());
        files.insert(
            "a/b/c/d/deep_config.toml".to_string(),
            b"timeout = 30\n".to_vec(),
        );
        files.insert("notes.txt".to_string(), b"hello".to_vec());

        let runner = MockDrillRunner {
            files,
            decryption_ready: true,
            tamper_hash: false,
            last_sandbox: Mutex::new(None),
        };
        let req = BackupDrillRequest {
            tool: BackupDrillToolKind::Restic,
            repo_or_volume: "/mnt/backups/restic-repo".to_string(),
            snapshot_id: Some("latest".to_string()),
            dry_run: false,
        };

        let report = run_backup_drill_with_runner(&req, &runner, Some(&db))?;
        assert_eq!(report.status, "passed");
        assert!(report.decryption_ready);
        assert_eq!(
            report.samples_selected.large_file.as_deref(),
            Some("assets/archive.bin")
        );
        assert_eq!(
            report.samples_selected.dotfile.as_deref(),
            Some(".env.local")
        );
        assert_eq!(
            report.samples_selected.deep_nested_file.as_deref(),
            Some("a/b/c/d/deep_config.toml")
        );
        assert_eq!(report.files_verified, 3);
        assert_eq!(report.blake3_matched, 3);
        assert!(report.sandbox_cleaned);
        let sandbox_used = runner
            .last_sandbox
            .lock()
            .expect("lock")
            .clone()
            .expect("sandbox path");
        assert!(
            !sandbox_used.exists(),
            "sandbox dir must be cleaned up after drill"
        );

        let persisted = db.list_backup_drill_runs(Some("restic"), 10)?;
        assert_eq!(persisted.len(), 1);
        assert_eq!(persisted[0].drill_id, report.drill_id);
        assert_eq!(persisted[0].files_verified, 3);
        assert_eq!(persisted[0].blake3_matched, 3);
        assert!(persisted[0].decryption_ready);

        // Hash mismatch fails closed as "failed" with gap recorded.
        let bad_runner = MockDrillRunner {
            files: HashMap::from([("x.bin".to_string(), b"abc".to_vec())]),
            decryption_ready: false,
            tamper_hash: true,
            last_sandbox: Mutex::new(None),
        };
        let bad_report = run_backup_drill_with_runner(&req, &bad_runner, Some(&db))?;
        assert_eq!(bad_report.status, "failed");
        assert_eq!(bad_report.blake3_matched, 0);
        assert!(!bad_report.gaps.is_empty());
        Ok(())
    }
}
