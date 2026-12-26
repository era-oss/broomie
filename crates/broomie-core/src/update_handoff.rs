//! Pure-Rust self-updating trampoline, handoff manifest (`state_dir/update_handoff.json`,
//! `0o600`), 3-OS atomic swap/helper sync, and 3-second post-launch crash-rollback watchdog.
//!
//! Eliminates legacy POSIX `/bin/sh -c` and Windows PowerShell `.ps1` relaunch scripts:
//! staging checks `<staged> --version` BEFORE quitting, spawns `<staged> --apply-staged-update
//! --manifest <path>` detached in pure Rust, waits cleanly for `parent_pid`, performs 3-OS atomic
//! swap with `.old` backups, launches the updated binary, watches 3 seconds for early non-zero
//! crashes, and confirms clean boot via [`confirm_post_update_boot`].

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::error::BroomieError;
use crate::update::{UpdateApplyResult, atomic_swap_file_from_path};
use crate::update_install::UpdateMethod;

/// Filename inside `state_dir` holding the atomic self-update handoff manifest.
pub const UPDATE_HANDOFF_FILENAME: &str = "update_handoff.json";

/// Maximum duration waiting for `parent_pid` to exit gracefully before escalating signals.
pub const DEFAULT_PARENT_WAIT_TIMEOUT: Duration = Duration::from_secs(10);

/// Post-launch crash watchdog duration (`3 seconds`): non-zero exits inside this window trigger
/// automatic `.old` rollback.
pub const DEFAULT_CRASH_WATCHDOG_DURATION: Duration = Duration::from_secs(3);

/// Timeout applied to the pre-quit `--version` smoke probe against the staged executable.
const SMOKE_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(target_os = "windows")]
const HELPER_SERVICE_NAME: &str = "BroomieHelper";

/// Lifecycle state persisted atomically in [`UPDATE_HANDOFF_FILENAME`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum HandoffState {
    #[default]
    PendingSwap,
    AppliedUnverified,
    Confirmed,
    RolledBack,
}

/// Atomic state manifest persisted to `state_dir/update_handoff.json` (`0o600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateHandoffManifest {
    pub schema_version: u32,
    pub state: HandoffState,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub parent_pid: u32,
    pub previous_version: String,
    pub target_version: String,
    pub sha256_verified: String,
    pub method: UpdateMethod,
    pub staged_binary: PathBuf,
    pub target_binary: PathBuf,
    #[serde(default)]
    pub backup_binary: Option<PathBuf>,
    #[serde(default)]
    pub relaunch_target: Option<PathBuf>,
    #[serde(default)]
    pub relaunch_args: Vec<String>,
    #[serde(default)]
    pub sibling_cli_staged: Option<PathBuf>,
    #[serde(default)]
    pub sibling_cli_target: Option<PathBuf>,
    #[serde(default)]
    pub sibling_cli_backup: Option<PathBuf>,
    #[serde(default)]
    pub pending_msi: Option<PathBuf>,
    #[serde(default)]
    pub helper_binary_staged: Option<PathBuf>,
    #[serde(default)]
    pub helper_binary_target: Option<PathBuf>,
    #[serde(default)]
    pub macos_app_bundle: Option<PathBuf>,
    #[serde(default)]
    pub macos_launchctl_label: Option<String>,
    /// True when binary swap already completed in-process (e.g. legacy `spawn_relaunch_after_exit`
    /// path), meaning trampoline waits for `parent_pid`, runs any MSI/relaunch, and monitors boot.
    #[serde(default)]
    pub already_swapped: bool,
    #[serde(default)]
    pub failure_reason: Option<String>,
}

/// Request parameters passed to [`stage_and_verify_update`].
#[derive(Debug, Clone)]
pub struct StageUpdateRequest {
    pub state_dir: PathBuf,
    pub previous_version: String,
    pub target_version: String,
    pub sha256_verified: String,
    pub method: UpdateMethod,
    pub staged_binary: PathBuf,
    pub target_binary: PathBuf,
    pub relaunch_target: Option<PathBuf>,
    pub relaunch_args: Vec<String>,
    pub sibling_cli_staged: Option<PathBuf>,
    pub sibling_cli_target: Option<PathBuf>,
    pub pending_msi: Option<PathBuf>,
    pub helper_binary_staged: Option<PathBuf>,
    pub helper_binary_target: Option<PathBuf>,
    pub macos_app_bundle: Option<PathBuf>,
    pub macos_launchctl_label: Option<String>,
    pub run_smoke_probe: bool,
    pub already_swapped: bool,
}

/// Tunable runtime knobs for [`run_staged_update_trampoline_with_options`] (defaults for prod;
/// tightened timings in tests).
#[derive(Debug, Clone, Copy)]
pub struct TrampolineOptions {
    pub parent_wait_timeout: Duration,
    pub crash_watchdog_duration: Duration,
}

impl Default for TrampolineOptions {
    fn default() -> Self {
        Self {
            parent_wait_timeout: DEFAULT_PARENT_WAIT_TIMEOUT,
            crash_watchdog_duration: DEFAULT_CRASH_WATCHDOG_DURATION,
        }
    }
}

/// Outcome returned when [`run_staged_update_trampoline_with_options`] finishes its lifecycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrampolineOutcome {
    pub state: HandoffState,
    pub backup_path: Option<PathBuf>,
    pub launched_pid: Option<u32>,
    pub detail: String,
}

/// Returns `state_dir/update_handoff.json`.
#[must_use]
pub fn handoff_manifest_path(state_dir: &Path) -> PathBuf {
    state_dir.join(UPDATE_HANDOFF_FILENAME)
}

/// Reads and validates [`UpdateHandoffManifest`] from `manifest_path`, refusing symlinks.
pub fn read_handoff_manifest(
    manifest_path: &Path,
) -> Result<Option<UpdateHandoffManifest>, BroomieError> {
    let Ok(meta) = std::fs::symlink_metadata(manifest_path) else {
        return Ok(None);
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(BroomieError::Other(format!(
            "refusing non-regular or symlinked update handoff manifest `{}`",
            manifest_path.display()
        )));
    }
    let raw = std::fs::read_to_string(manifest_path)?;
    let parsed: UpdateHandoffManifest = serde_json::from_str(&raw)
        .map_err(|e| BroomieError::Other(format!("corrupt update handoff manifest JSON: {e}")))?;
    Ok(Some(parsed))
}

/// Atomically persists [`UpdateHandoffManifest`] to `manifest_path` with restrictive `0o600`
/// file permissions (`0o700` parent directory) on Unix, rejecting symlink paths.
pub fn write_handoff_manifest_atomic(
    manifest_path: &Path,
    manifest: &UpdateHandoffManifest,
) -> Result<(), BroomieError> {
    if let Ok(meta) = std::fs::symlink_metadata(manifest_path)
        && meta.file_type().is_symlink()
    {
        return Err(BroomieError::Other(format!(
            "refusing to overwrite symlink `{}`",
            manifest_path.display()
        )));
    }
    let parent = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| BroomieError::Other("manifest path missing parent directory".to_string()))?;
    std::fs::create_dir_all(parent)?;
    clamp_dir_permissions(parent);

    let json = serde_json::to_vec_pretty(manifest)
        .map_err(|e| BroomieError::Other(format!("failed serializing update manifest: {e}")))?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".broomie-handoff-")
        .suffix(".tmp")
        .tempfile_in(parent)?;
    tmp.write_all(&json)?;
    tmp.as_file().sync_all()?;
    clamp_file_0600(tmp.path());
    tmp.persist(manifest_path)
        .map_err(|e| BroomieError::Io(e.error))?;
    clamp_file_0600(manifest_path);
    Ok(())
}

/// Stages an already-verified update, runs a pre-quit `--version` smoke probe on the staged binary
/// (and optional sibling CLI), and atomically writes `PendingSwap` to `update_handoff.json`.
pub fn stage_and_verify_update(
    req: &StageUpdateRequest,
) -> Result<UpdateHandoffManifest, BroomieError> {
    ensure_regular_non_symlink(&req.staged_binary, "staged_binary")?;
    #[cfg(unix)]
    ensure_executable_mode(&req.staged_binary)?;

    if req.run_smoke_probe {
        run_version_smoke_probe(&req.staged_binary)?;
        if let Some(ref cli) = req.sibling_cli_staged {
            ensure_regular_non_symlink(cli, "sibling_cli_staged")?;
            #[cfg(unix)]
            ensure_executable_mode(cli)?;
            run_version_smoke_probe(cli)?;
        }
    }

    let now_ms = Utc::now().timestamp_millis();
    let manifest = UpdateHandoffManifest {
        schema_version: 1,
        state: if req.already_swapped {
            HandoffState::AppliedUnverified
        } else {
            HandoffState::PendingSwap
        },
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
        parent_pid: std::process::id(),
        previous_version: req.previous_version.clone(),
        target_version: req.target_version.clone(),
        sha256_verified: req.sha256_verified.clone(),
        method: req.method,
        staged_binary: req.staged_binary.clone(),
        target_binary: req.target_binary.clone(),
        backup_binary: if req.already_swapped {
            default_backup_path(&req.target_binary)
        } else {
            None
        },
        relaunch_target: req
            .relaunch_target
            .clone()
            .or_else(|| Some(req.target_binary.clone())),
        relaunch_args: req.relaunch_args.clone(),
        sibling_cli_staged: req.sibling_cli_staged.clone(),
        sibling_cli_target: req.sibling_cli_target.clone(),
        sibling_cli_backup: None,
        pending_msi: req.pending_msi.clone(),
        helper_binary_staged: req.helper_binary_staged.clone(),
        helper_binary_target: req.helper_binary_target.clone(),
        macos_app_bundle: req.macos_app_bundle.clone(),
        macos_launchctl_label: req.macos_launchctl_label.clone(),
        already_swapped: req.already_swapped,
        failure_reason: None,
    };

    let mpath = handoff_manifest_path(&req.state_dir);
    write_handoff_manifest_atomic(&mpath, &manifest)?;
    Ok(manifest)
}

/// Spawns the detached pure-Rust trampoline process (`<staged_binary> --apply-staged-update
/// --manifest <manifest_path>`) in its own process group with null stdio (zero shell scripts).
pub fn spawn_staged_update_trampoline(
    manifest_path: &Path,
    staged_binary: &Path,
) -> Result<(), BroomieError> {
    ensure_regular_non_symlink(staged_binary, "staged_binary")?;
    ensure_regular_non_symlink(manifest_path, "manifest_path")?;

    let mut cmd = Command::new(staged_binary);
    cmd.arg("--apply-staged-update")
        .arg("--manifest")
        .arg(manifest_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    configure_detached(&mut cmd);

    cmd.spawn()
        .map(|_| ())
        .map_err(|err| BroomieError::CommandFailed {
            program: staged_binary.display().to_string(),
            reason: format!("failed spawning staged update trampoline: {err}"),
        })
}

/// Legacy compatibility bridge used by `spawn_relaunch_after_exit(&UpdateApplyResult)` using
/// pure-Rust trampoline execution (zero `/bin/sh -c` or `.ps1` scripts).
pub(crate) fn spawn_pure_rust_relaunch_handoff(
    result: &UpdateApplyResult,
) -> Result<(), BroomieError> {
    let target_exe = result
        .relaunch_path
        .clone()
        .unwrap_or_else(|| result.binary_path.clone());
    if target_exe.as_os_str().is_empty() && result.pending_installer.is_none() {
        return Err(BroomieError::Other(
            "no relaunch target recorded for update".to_string(),
        ));
    }
    let state_dir = target_exe
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let trampoline_bin = std::env::current_exe().unwrap_or_else(|_| result.binary_path.clone());
    let manifest = stage_and_verify_update(&StageUpdateRequest {
        state_dir: state_dir.clone(),
        previous_version: result.previous_version.clone(),
        target_version: result.new_version.clone(),
        sha256_verified: result.sha256_verified.clone(),
        method: result.method,
        staged_binary: trampoline_bin.clone(),
        target_binary: result.binary_path.clone(),
        relaunch_target: result.relaunch_path.clone(),
        relaunch_args: Vec::new(),
        sibling_cli_staged: None,
        sibling_cli_target: None,
        pending_msi: result.pending_installer.clone(),
        helper_binary_staged: None,
        helper_binary_target: None,
        macos_app_bundle: None,
        macos_launchctl_label: None,
        run_smoke_probe: false,
        already_swapped: true,
    })?;
    let mpath = handoff_manifest_path(&state_dir);
    let _ = manifest;
    spawn_staged_update_trampoline(&mpath, &trampoline_bin)
}

/// Executes the pure-Rust staged-update trampoline lifecycle using production timeouts.
pub fn run_staged_update_trampoline(
    manifest_path: &Path,
) -> Result<TrampolineOutcome, BroomieError> {
    run_staged_update_trampoline_with_options(manifest_path, TrampolineOptions::default())
}

/// Executes the pure-Rust staged-update trampoline with configurable watchdog/parent timeouts:
/// 1. Waits for `parent_pid` to exit cleanly (`kill(0)` -> `SIGTERM` -> `SIGKILL` on Unix;
///    `WaitForSingleObject` -> `TerminateProcess` on Windows).
/// 2. Stops Windows `BroomieHelper` SCM service / executes `.msi` OR performs atomic cross-FS-safe
///    swap (`.old` backups) + sibling CLI & helper sync / macOS unified single `osascript` batch.
/// 3. Writes `AppliedUnverified` to `update_handoff.json` (`0o600`).
/// 4. Launches the updated target binary and runs a 3-second post-launch crash watchdog. Any early
///    non-zero exit automatically restores `.old` backups and marks `RolledBack`.
pub fn run_staged_update_trampoline_with_options(
    manifest_path: &Path,
    opts: TrampolineOptions,
) -> Result<TrampolineOutcome, BroomieError> {
    let mut manifest = read_handoff_manifest(manifest_path)?.ok_or_else(|| {
        BroomieError::NotFound(format!(
            "update handoff manifest not found at `{}`",
            manifest_path.display()
        ))
    })?;

    if !matches!(
        manifest.state,
        HandoffState::PendingSwap | HandoffState::AppliedUnverified
    ) {
        return Ok(TrampolineOutcome {
            state: manifest.state,
            backup_path: manifest.backup_binary.clone(),
            launched_pid: None,
            detail: format!(
                "handoff manifest already finalized in state {:?}",
                manifest.state
            ),
        });
    }

    if manifest.parent_pid != 0 && manifest.parent_pid != std::process::id() {
        wait_and_stop_parent_pid(manifest.parent_pid, opts.parent_wait_timeout)?;
    }

    if !manifest.already_swapped {
        apply_3os_swap_and_helper_sync(&mut manifest)?;
        manifest.state = HandoffState::AppliedUnverified;
        manifest.updated_at_ms = Utc::now().timestamp_millis();
        write_handoff_manifest_atomic(manifest_path, &manifest)?;
    } else if let Some(ref msi) = manifest.pending_msi {
        #[cfg(windows)]
        run_windows_msi_with_scm_stop(msi)?;
        #[cfg(not(windows))]
        return Err(BroomieError::Other(format!(
            "Windows MSI `{}` can only be installed on Windows",
            msi.display()
        )));
    }

    let Some(relaunch_exe) = manifest
        .relaunch_target
        .clone()
        .or_else(|| Some(manifest.target_binary.clone()))
    else {
        return Ok(TrampolineOutcome {
            state: manifest.state,
            backup_path: manifest.backup_binary.clone(),
            launched_pid: None,
            detail: "swapped successfully (no relaunch target configured)".to_string(),
        });
    };

    let mut child = spawn_relaunched_target(&relaunch_exe, &manifest.relaunch_args)?;
    let launched_pid = Some(child.id());

    match monitor_post_launch_watchdog(&mut child, opts.crash_watchdog_duration)? {
        WatchdogVerdict::Healthy => {
            manifest.updated_at_ms = Utc::now().timestamp_millis();
            write_handoff_manifest_atomic(manifest_path, &manifest)?;
            Ok(TrampolineOutcome {
                state: HandoffState::AppliedUnverified,
                backup_path: manifest.backup_binary.clone(),
                launched_pid,
                detail: format!(
                    "updated binary `{}` passed {}ms post-launch watchdog",
                    relaunch_exe.display(),
                    opts.crash_watchdog_duration.as_millis()
                ),
            })
        }
        WatchdogVerdict::Crashed(reason) => {
            rollback_from_old_backups(&manifest)?;
            manifest.state = HandoffState::RolledBack;
            manifest.updated_at_ms = Utc::now().timestamp_millis();
            manifest.failure_reason = Some(reason.clone());
            write_handoff_manifest_atomic(manifest_path, &manifest)?;
            Ok(TrampolineOutcome {
                state: HandoffState::RolledBack,
                backup_path: manifest.backup_binary.clone(),
                launched_pid,
                detail: format!(
                    "updated binary crashed during post-launch watchdog ({reason}); automatically rolled back from .old backup"
                ),
            })
        }
    }
}

/// Confirms a clean startup of the newly updated binary by transitioning
/// [`HandoffState::AppliedUnverified`] -> [`HandoffState::Confirmed`] atomically and best-effort
/// removing stale `.old` backup binaries.
pub fn confirm_post_update_boot(
    state_dir: &Path,
) -> Result<Option<UpdateHandoffManifest>, BroomieError> {
    let mpath = handoff_manifest_path(state_dir);
    let Some(mut manifest) = read_handoff_manifest(&mpath)? else {
        return Ok(None);
    };
    if manifest.state != HandoffState::AppliedUnverified {
        return Ok(Some(manifest));
    }

    manifest.state = HandoffState::Confirmed;
    manifest.updated_at_ms = Utc::now().timestamp_millis();
    write_handoff_manifest_atomic(&mpath, &manifest)?;

    if let Some(ref bkp) = manifest.backup_binary
        && bkp.exists()
        && std::fs::symlink_metadata(bkp).is_ok_and(|m| m.is_file())
        && let Err(err) = std::fs::remove_file(bkp)
    {
        tracing::debug!(?bkp, %err, "best-effort cleanup of .old backup failed after confirmed boot");
    }
    if let Some(ref bkp) = manifest.sibling_cli_backup
        && bkp.exists()
        && std::fs::symlink_metadata(bkp).is_ok_and(|m| m.is_file())
        && let Err(err) = std::fs::remove_file(bkp)
    {
        tracing::debug!(?bkp, %err, "best-effort cleanup of sibling CLI .old backup failed");
    }

    Ok(Some(manifest))
}

fn run_version_smoke_probe(staged_bin: &Path) -> Result<(), BroomieError> {
    let mut child = Command::new(staged_bin)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            BroomieError::Other(format!(
                "pre-quit smoke probe failed spawning `{}` --version: {err}",
                staged_bin.display()
            ))
        })?;

    let deadline = Instant::now() + SMOKE_PROBE_TIMEOUT;
    loop {
        if let Some(status) = child.try_wait()? {
            let output = child.wait_with_output()?;
            if !status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(BroomieError::Other(format!(
                    "staged binary `{}` failed pre-quit `--version` smoke probe (exit {:?}): {}",
                    staged_bin.display(),
                    status.code(),
                    stderr.trim()
                )));
            }
            if output.stdout.is_empty() {
                return Err(BroomieError::Other(format!(
                    "staged binary `{}` emitted empty stdout on `--version` smoke probe",
                    staged_bin.display()
                )));
            }
            return Ok(());
        }
        if Instant::now() >= deadline {
            drop(child.kill());
            drop(child.wait());
            return Err(BroomieError::Other(format!(
                "staged binary `{}` timed out during `--version` smoke probe",
                staged_bin.display()
            )));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn apply_3os_swap_and_helper_sync(
    manifest: &mut UpdateHandoffManifest,
) -> Result<(), BroomieError> {
    ensure_regular_non_symlink(&manifest.staged_binary, "staged_binary")?;

    #[cfg(target_os = "macos")]
    if let Some(bundle) = manifest.macos_app_bundle.clone() {
        let parent_writable = bundle
            .parent()
            .and_then(|p| {
                std::fs::metadata(p)
                    .ok()
                    .map(|m| !m.permissions().readonly())
            })
            .unwrap_or(false);
        if !parent_writable {
            run_unified_macos_privileged_batch(manifest, &bundle)?;
            return Ok(());
        }
    }

    #[cfg(target_os = "windows")]
    let _stopped_svc = stop_windows_helper_service_if_running();

    manifest.backup_binary =
        atomic_swap_file_from_path(&manifest.staged_binary, &manifest.target_binary)?;

    if let (Some(cli_staged), Some(cli_target)) = (
        manifest.sibling_cli_staged.as_ref(),
        manifest.sibling_cli_target.as_ref(),
    ) {
        manifest.sibling_cli_backup = atomic_swap_file_from_path(cli_staged, cli_target)?;
    }

    if let (Some(helper_staged), Some(helper_target)) = (
        manifest.helper_binary_staged.as_ref(),
        manifest.helper_binary_target.as_ref(),
    ) {
        sync_helper_binary_if_hash_differs(helper_staged, helper_target)?;
    }

    #[cfg(target_os = "windows")]
    if let Some(ref msi) = manifest.pending_msi {
        run_windows_msi_direct(msi)?;
    }

    #[cfg(target_os = "windows")]
    start_windows_helper_service_best_effort();

    Ok(())
}

fn sync_helper_binary_if_hash_differs(
    helper_staged: &Path,
    helper_target: &Path,
) -> Result<(), BroomieError> {
    let staged_hash = broomie_platform::sha256_file_hex(helper_staged, 128 * 1024 * 1024)
        .ok_or_else(|| {
            BroomieError::Other(format!(
                "failed computing SHA-256 hash for staged helper `{}`",
                helper_staged.display()
            ))
        })?;
    let needs_sync = if helper_target.exists() {
        let target_hash = broomie_platform::sha256_file_hex(helper_target, 128 * 1024 * 1024);
        target_hash.as_deref() != Some(staged_hash.as_str())
    } else {
        true
    };
    if needs_sync {
        let _ = atomic_swap_file_from_path(helper_staged, helper_target)?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn run_unified_macos_privileged_batch(
    manifest: &mut UpdateHandoffManifest,
    bundle: &Path,
) -> Result<(), BroomieError> {
    let bundle_backup = default_backup_path(bundle).ok_or_else(|| {
        BroomieError::Other("macOS app bundle path has invalid filename".to_string())
    })?;
    let staged_parent = manifest
        .staged_binary
        .parent()
        .ok_or_else(|| BroomieError::Other("staged binary missing parent".to_string()))?;

    let mut shell_steps = vec![format!(
        "rm -rf {} && mv {} {} && mv {} {}",
        sh_quote(&bundle_backup),
        sh_quote(bundle),
        sh_quote(&bundle_backup),
        sh_quote(staged_parent),
        sh_quote(bundle)
    )];
    if let (Some(hs), Some(ht)) = (
        manifest.helper_binary_staged.as_ref(),
        manifest.helper_binary_target.as_ref(),
    ) {
        shell_steps.push(format!(
            "ditto {} {} && chmod 0755 {}",
            sh_quote(hs),
            sh_quote(ht),
            sh_quote(ht)
        ));
    }
    if let Some(ref label) = manifest.macos_launchctl_label {
        shell_steps.push(format!(
            "launchctl kickstart -k {}",
            sh_quote_str(&format!("system/{label}"))
        ));
    }
    let batch_cmd = shell_steps.join(" && ");
    let applescript = format!(
        "do shell script \"{}\" with administrator privileges",
        escape_applescript(&batch_cmd)
    );
    let args = [
        std::ffi::OsStr::new("-e"),
        std::ffi::OsStr::new(&applescript),
    ];
    let out = broomie_platform::run_command_bounded_os(
        "osascript",
        &args,
        &[],
        Duration::from_secs(120),
        64 * 1024,
    )
    .map_err(|e| BroomieError::CommandFailed {
        program: "osascript".to_string(),
        reason: e.to_string(),
    })?;
    if !out.status.success() {
        return Err(BroomieError::CommandFailed {
            program: "osascript".to_string(),
            reason: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    manifest.backup_binary = Some(bundle_backup);
    Ok(())
}

#[cfg(target_os = "macos")]
fn sh_quote(p: &Path) -> String {
    sh_quote_str(&p.to_string_lossy())
}

#[cfg(target_os = "macos")]
fn sh_quote_str(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

#[cfg(target_os = "macos")]
fn escape_applescript(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

enum WatchdogVerdict {
    Healthy,
    Crashed(String),
}

fn monitor_post_launch_watchdog(
    child: &mut Child,
    watchdog_duration: Duration,
) -> Result<WatchdogVerdict, BroomieError> {
    if watchdog_duration.is_zero() {
        return Ok(WatchdogVerdict::Healthy);
    }
    let deadline = Instant::now() + watchdog_duration;
    loop {
        if let Some(status) = child.try_wait()? {
            if status.success() {
                return Ok(WatchdogVerdict::Healthy);
            }
            return Ok(WatchdogVerdict::Crashed(format!("exit status {status}")));
        }
        if Instant::now() >= deadline {
            return Ok(WatchdogVerdict::Healthy);
        }
        std::thread::sleep(Duration::from_millis(25).min(deadline - Instant::now()));
    }
}

fn rollback_from_old_backups(manifest: &UpdateHandoffManifest) -> Result<(), BroomieError> {
    if let Some(ref bkp) = manifest.backup_binary
        && bkp.exists()
    {
        atomic_swap_file_from_path(bkp, &manifest.target_binary)?;
    }
    if let (Some(cli_bkp), Some(cli_target)) = (
        manifest.sibling_cli_backup.as_ref(),
        manifest.sibling_cli_target.as_ref(),
    ) && cli_bkp.exists()
    {
        atomic_swap_file_from_path(cli_bkp, cli_target)?;
    }
    Ok(())
}

fn spawn_relaunched_target(exe: &Path, args: &[String]) -> Result<Child, BroomieError> {
    ensure_regular_non_symlink(exe, "relaunch_target")?;
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    configure_detached(&mut cmd);
    cmd.spawn().map_err(|err| BroomieError::CommandFailed {
        program: exe.display().to_string(),
        reason: format!("failed launching updated executable: {err}"),
    })
}

#[cfg(unix)]
fn wait_and_stop_parent_pid(pid: u32, timeout: Duration) -> Result<(), BroomieError> {
    use nix::errno::Errno;
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;

    let Ok(raw_pid) = i32::try_from(pid) else {
        return Ok(());
    };
    let nix_pid = Pid::from_raw(raw_pid);
    let term_at = Instant::now() + (timeout / 2);
    let kill_at = Instant::now() + timeout;
    let mut sent_term = false;

    loop {
        match kill(nix_pid, None) {
            Err(Errno::ESRCH) => return Ok(()),
            Err(Errno::EPERM) | Ok(()) => {}
            Err(_) => return Ok(()),
        }
        let now = Instant::now();
        if !sent_term && now >= term_at {
            if let Err(err) = kill(nix_pid, Signal::SIGTERM) {
                tracing::debug!(pid, %err, "SIGTERM on parent PID returned error");
            }
            sent_term = true;
        } else if now >= kill_at {
            if let Err(err) = kill(nix_pid, Signal::SIGKILL) {
                tracing::debug!(pid, %err, "SIGKILL on parent PID returned error");
            }
            std::thread::sleep(Duration::from_millis(50));
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(windows)]
fn wait_and_stop_parent_pid(pid: u32, timeout: Duration) -> Result<(), BroomieError> {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject,
    };

    // SAFETY: OpenProcess opens the parent PID solely to synchronize exit and terminate if hung.
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_TERMINATE, 0, pid) };
    if handle.is_null() {
        return Ok(());
    }
    let wait_ms = u32::try_from(timeout.as_millis()).unwrap_or(10_000);
    // SAFETY: `handle` is valid with PROCESS_SYNCHRONIZE access.
    let rc = unsafe { WaitForSingleObject(handle, wait_ms) };
    if rc != WAIT_OBJECT_0 {
        // SAFETY: `handle` has PROCESS_TERMINATE access and failed to exit before timeout.
        unsafe {
            TerminateProcess(handle, 1);
        }
    }
    // SAFETY: Close valid Win32 process handle before returning.
    unsafe {
        CloseHandle(handle);
    }
    Ok(())
}

#[cfg(windows)]
fn run_windows_msi_with_scm_stop(msi: &Path) -> Result<(), BroomieError> {
    let _stopped = stop_windows_helper_service_if_running();
    let res = run_windows_msi_direct(msi);
    start_windows_helper_service_best_effort();
    res
}

#[cfg(windows)]
fn run_windows_msi_direct(msi: &Path) -> Result<(), BroomieError> {
    let status = Command::new("msiexec.exe")
        .arg("/i")
        .arg(msi)
        .arg("/passive")
        .arg("/norestart")
        .status()
        .map_err(|e| BroomieError::CommandFailed {
            program: "msiexec.exe".to_string(),
            reason: e.to_string(),
        })?;
    let code = status.code().unwrap_or(-1);
    if code == 0 || code == 3010 {
        Ok(())
    } else {
        Err(BroomieError::CommandFailed {
            program: "msiexec.exe".to_string(),
            reason: format!("msiexec exited with code {code}"),
        })
    }
}

#[cfg(windows)]
fn stop_windows_helper_service_if_running() -> bool {
    use std::os::windows::ffi::OsStrExt;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
        SC_MANAGER_CONNECT, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS, SERVICE_STATUS,
        SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    };

    let wide_name: Vec<u16> = std::ffi::OsStr::new(HELPER_SERVICE_NAME)
        .encode_wide()
        .chain(Some(0))
        .collect();
    // SAFETY: OpenSCManagerW with default local SCM and limited connect access.
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return false;
    }
    // SAFETY: OpenServiceW opens `BroomieHelper` service handle if installed.
    let svc = unsafe { OpenServiceW(scm, wide_name.as_ptr(), SERVICE_STOP | SERVICE_QUERY_STATUS) };
    if svc.is_null() {
        // SAFETY: `scm` handle was opened above.
        unsafe { CloseServiceHandle(scm) };
        return false;
    }
    // SAFETY: `SERVICE_STATUS` is a plain C struct of integers, for which an all-zero value is valid.
    let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    // SAFETY: `svc` has SERVICE_STOP access and `status` is valid out-pointer.
    let control_ok = unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut status) != 0 };
    let (mut stopped, should_poll) = if control_ok {
        let is_stopped = status.dwCurrentState == SERVICE_STOPPED;
        (is_stopped, !is_stopped)
    } else {
        // SAFETY: `svc` has SERVICE_QUERY_STATUS access and `status` is a valid out-pointer.
        let queried = unsafe { QueryServiceStatus(svc, &mut status) != 0 };
        if queried {
            (
                status.dwCurrentState == SERVICE_STOPPED,
                status.dwCurrentState == SERVICE_STOP_PENDING,
            )
        } else {
            (false, false)
        }
    };
    if !stopped && should_poll {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
            // SAFETY: `svc` has SERVICE_QUERY_STATUS access and `status` is a valid out-pointer.
            if unsafe { QueryServiceStatus(svc, &mut status) == 0 } {
                break;
            }
            if status.dwCurrentState == SERVICE_STOPPED {
                stopped = true;
                break;
            }
        }
    }
    // SAFETY: Close both service and SCM handles cleanly.
    unsafe {
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    stopped
}

#[cfg(windows)]
fn start_windows_helper_service_best_effort() {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT, SERVICE_START,
        StartServiceW,
    };

    let wide_name: Vec<u16> = std::ffi::OsStr::new(HELPER_SERVICE_NAME)
        .encode_wide()
        .chain(Some(0))
        .collect();
    // SAFETY: OpenSCManagerW with local SCM connect access.
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return;
    }
    // SAFETY: OpenServiceW opens `BroomieHelper` for start if installed.
    let svc = unsafe { OpenServiceW(scm, wide_name.as_ptr(), SERVICE_START) };
    if !svc.is_null() {
        // SAFETY: StartServiceW with zero args.
        unsafe {
            let _ = StartServiceW(svc, 0, std::ptr::null());
            CloseServiceHandle(svc);
        }
    }
    // SAFETY: Close `scm` handle opened above.
    unsafe {
        CloseServiceHandle(scm);
    }
}

#[cfg(unix)]
fn configure_detached(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    cmd.process_group(0);
}

#[cfg(windows)]
fn configure_detached(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
}

fn ensure_regular_non_symlink(path: &Path, role: &str) -> Result<(), BroomieError> {
    let meta = std::fs::symlink_metadata(path).map_err(|err| {
        BroomieError::Other(format!("{role} `{}` unavailable: {err}", path.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(BroomieError::Other(format!(
            "refusing non-regular or symlinked {role} `{}`",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_executable_mode(path: &Path) -> Result<(), BroomieError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path)?;
    let mode = meta.permissions().mode();
    if (mode & 0o111) == 0 {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode | 0o755))?;
    }
    Ok(())
}

#[cfg(unix)]
fn clamp_file_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(err) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
        tracing::debug!(?path, %err, "failed setting 0600 permissions on handoff manifest");
    }
}

#[cfg(not(unix))]
fn clamp_file_0600(_path: &Path) {}

#[cfg(unix)]
fn clamp_dir_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(err) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)) {
        tracing::debug!(?path, %err, "failed setting 0700 permissions on handoff state dir");
    }
}

#[cfg(not(unix))]
fn clamp_dir_permissions(_path: &Path) {}

fn default_backup_path(target: &Path) -> Option<PathBuf> {
    let name = target.file_name()?.to_string_lossy();
    let mut backup = target.to_path_buf();
    backup.set_file_name(format!("{name}.old"));
    Some(backup)
}
