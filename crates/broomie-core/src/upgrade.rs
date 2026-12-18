//! Universal upgrade executor with non-shell `argv` spawning, pre-upgrade CoW snapshot hook,
//! and SQLite audit logging.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use broomie_analyzer::{UpgradeDecision, UpgradePlan, UpgradePlanItem, validate_safe_package_name};
use broomie_platform::{FileLockReport, run_command_bounded_os_with_cancel};
use broomie_storage::{AuditRecord, StorageDb};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

const UPGRADE_CMD_TIMEOUT: Duration = Duration::from_secs(120);
const UPGRADE_CMD_MAX_BYTES: usize = 256 * 1024;
const OUTPUT_SNIPPET_MAX_CHARS: usize = 512;

const DISALLOWED_SHELL_BINARIES: &[&str] = &[
    "sh",
    "sh.exe",
    "bash",
    "bash.exe",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "env",
    "cmd",
    "cmd.exe",
    "powershell",
    "pwsh",
];

/// Execution outcome for a single item in a [`UpgradePlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeItemExecOutcome {
    pub manager: String,
    pub name: String,
    pub command: String,
    pub succeeded: bool,
    pub dry_run: bool,
    pub skipped_reason: Option<String>,
    pub output_snippet: String,
}

/// Outcome of the best-effort pre-upgrade CoW snapshot hook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreUpgradeSnapshotOutcome {
    pub attempted: bool,
    pub succeeded: bool,
    pub provider: String,
    pub detail: String,
}

/// File Locksmith diagnostic attached when a package upgrade fails due to a locked binary/file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeLockDiagnostic {
    pub manager: String,
    pub name: String,
    pub target_paths: Vec<PathBuf>,
    pub lock_report: FileLockReport,
}

/// Aggregate result returned after applying (or dry-running) a universal [`UpgradePlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UniversalUpgradeApplyResult {
    pub dry_run: bool,
    pub snapshot: Option<PreUpgradeSnapshotOutcome>,
    pub attempted: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub skipped: usize,
    pub outcomes: Vec<UpgradeItemExecOutcome>,
    /// File Locksmith findings when any failed upgrade hit a locked-file / `ETXTBSY` / `EBUSY` error.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lock_diagnostics: Vec<UpgradeLockDiagnostic>,
}

/// Returns `true` when `msg` indicates a file-in-use, `ETXTBSY`, `EBUSY`, or sharing violation error.
#[must_use]
pub fn is_upgrade_lock_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("ebusy")
        || lower.contains("etxtbsy")
        || lower.contains("text file busy")
        || lower.contains("error_sharing_violation")
        || lower.contains("error_lock_violation")
        || lower.contains("in use")
        || lower.contains("being used by another process")
        || lower.contains("locked")
        || lower.contains("resource busy")
}

/// Extracts candidate locked file/binary paths for a failed package upgrade from its error output
/// and `PATH` lookup (purely read-only).
#[must_use]
pub fn extract_locked_candidate_paths(
    _manager: &str,
    name: &str,
    error_output: &str,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push_unique = |p: PathBuf| {
        if !p.as_os_str().is_empty() && seen.insert(p.clone()) {
            out.push(p);
        }
    };

    // 1. Scan tokens in error_output that look like POSIX (`/foo/bar`) or Windows (`C:\foo\bar.exe`) paths.
    for raw_tok in error_output.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>' | '(' | ')' | ',' | ';')
    }) {
        let tok = raw_tok.trim_end_matches(':');
        if tok.len() < 3 {
            continue;
        }
        let is_posix_abs = tok.starts_with('/') && tok[1..].contains('/');
        let bytes = tok.as_bytes();
        let is_win_abs = bytes.len() >= 4
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/');
        if is_posix_abs || is_win_abs {
            push_unique(PathBuf::from(tok));
        }
    }

    // 2. Check `PATH` for the package executable itself (`name` / `name.exe`).
    let bin_leaf = name.rsplit('/').next().unwrap_or(name);
    if !bin_leaf.is_empty()
        && !bin_leaf.contains(' ')
        && let Some(path_var) = std::env::var_os("PATH")
    {
        let exe_name = if cfg!(windows) && !bin_leaf.to_ascii_lowercase().ends_with(".exe") {
            format!("{bin_leaf}.exe")
        } else {
            bin_leaf.to_string()
        };
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(&exe_name);
            if cand.is_file() {
                push_unique(cand);
            }
        }
    }

    out
}

/// Attempts a best-effort pre-upgrade Copy-on-Write / local snapshot (`tmutil localsnapshot` on
/// macOS, `snapper create` on Linux if available, advisory note otherwise).
pub fn try_create_pre_upgrade_snapshot(dry_run: bool) -> PreUpgradeSnapshotOutcome {
    try_create_pre_upgrade_snapshot_with_runner(dry_run, run_upgrade_command_bounded)
}

/// Injectable variant of [`try_create_pre_upgrade_snapshot`] for deterministic unit testing.
pub fn try_create_pre_upgrade_snapshot_with_runner<F>(
    dry_run: bool,
    mut run_cmd: F,
) -> PreUpgradeSnapshotOutcome
where
    F: FnMut(&str, &[&str]) -> Result<String, String>,
{
    #[cfg(target_os = "macos")]
    {
        if dry_run {
            return PreUpgradeSnapshotOutcome {
                attempted: false,
                succeeded: true,
                provider: "tmutil".to_string(),
                detail: "Dry-run: would run `tmutil localsnapshot` before upgrading.".to_string(),
            };
        }
        match run_cmd("tmutil", &["localsnapshot"]) {
            Ok(out) => PreUpgradeSnapshotOutcome {
                attempted: true,
                succeeded: true,
                provider: "tmutil".to_string(),
                detail: if out.is_empty() {
                    "Created local APFS Time Machine snapshot".to_string()
                } else {
                    out
                },
            },
            Err(err) => PreUpgradeSnapshotOutcome {
                attempted: true,
                succeeded: false,
                provider: "tmutil".to_string(),
                detail: format!(
                    "Pre-upgrade tmutil localsnapshot unavailable/advisory (continuing upgrade): {err}"
                ),
            },
        }
    }

    #[cfg(target_os = "linux")]
    {
        if dry_run {
            return PreUpgradeSnapshotOutcome {
                attempted: false,
                succeeded: true,
                provider: "snapper".to_string(),
                detail: "Dry-run: would run `snapper create --description \"broomie-pre-upgrade\"` before upgrading."
                    .to_string(),
            };
        }
        match run_cmd(
            "snapper",
            &["create", "--description", "broomie-pre-upgrade"],
        ) {
            Ok(out) => PreUpgradeSnapshotOutcome {
                attempted: true,
                succeeded: true,
                provider: "snapper".to_string(),
                detail: if out.is_empty() {
                    "Created snapper pre-upgrade snapshot".to_string()
                } else {
                    out
                },
            },
            Err(err) => PreUpgradeSnapshotOutcome {
                attempted: true,
                succeeded: false,
                provider: "snapper".to_string(),
                detail: format!(
                    "Pre-upgrade snapper snapshot unavailable/advisory (continuing upgrade): {err}"
                ),
            },
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = &mut run_cmd;
        let detail = if dry_run {
            "Dry-run: automatic pre-upgrade CoW snapshot is unavailable on this OS (advisory)."
        } else {
            "Automatic pre-upgrade CoW snapshot is unavailable on this OS; create a restore point manually if desired (advisory)."
        };
        PreUpgradeSnapshotOutcome {
            attempted: false,
            succeeded: false,
            provider: "none".to_string(),
            detail: detail.to_string(),
        }
    }
}

/// Executes `UpgradeDecision::Ready` items in `plan` directly via bounded non-shell subprocesses,
/// skipping pinned, cooldown, filtered, and manual-only items.
pub fn execute_universal_upgrade_plan(
    plan: &UpgradePlan,
    dry_run: bool,
    storage: Option<&StorageDb>,
    cancel: &CancellationToken,
) -> UniversalUpgradeApplyResult {
    let cancel_bg = cancel.clone();
    execute_universal_upgrade_plan_with_runner(
        plan,
        dry_run,
        storage,
        cancel,
        move |program, args| run_upgrade_command_bounded_with_cancel(program, args, &cancel_bg),
    )
}

/// Injectable variant of [`execute_universal_upgrade_plan`] allowing unit tests to mock command
/// execution without spawning real package managers.
pub fn execute_universal_upgrade_plan_with_runner<F>(
    plan: &UpgradePlan,
    dry_run: bool,
    storage: Option<&StorageDb>,
    cancel: &CancellationToken,
    run_cmd: F,
) -> UniversalUpgradeApplyResult
where
    F: FnMut(&str, &[&str]) -> Result<String, String>,
{
    execute_universal_upgrade_plan_with_locksmith(
        plan,
        dry_run,
        storage,
        cancel,
        run_cmd,
        |paths| {
            Ok(FileLockReport {
                target_paths: paths.to_vec(),
                holders: Vec::new(),
                used_helper: false,
                partial_permission_warning: None,
                notes: Vec::new(),
            })
        },
    )
}

/// Injectable variant of [`execute_universal_upgrade_plan`] running File Locksmith inspection
/// automatically whenever an upgrade item fails with a locked-file / `ETXTBSY` / `EBUSY` error.
pub fn execute_universal_upgrade_plan_with_locksmith<F, L>(
    plan: &UpgradePlan,
    dry_run: bool,
    storage: Option<&StorageDb>,
    cancel: &CancellationToken,
    mut run_cmd: F,
    mut inspect_locks: L,
) -> UniversalUpgradeApplyResult
where
    F: FnMut(&str, &[&str]) -> Result<String, String>,
    L: FnMut(&[PathBuf]) -> Result<FileLockReport, String>,
{
    let snapshot = if plan.policy.pre_upgrade_snapshot && !cancel.is_cancelled() {
        Some(try_create_pre_upgrade_snapshot_with_runner(
            dry_run,
            &mut run_cmd,
        ))
    } else {
        None
    };

    let mut outcomes = Vec::with_capacity(plan.items.len());
    let mut attempted = 0usize;
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut skipped = 0usize;
    let mut audits = Vec::new();
    let mut lock_diagnostics = Vec::new();
    let session_id = format!("upgrade-{}", Utc::now().timestamp_millis());

    for item in &plan.items {
        if cancel.is_cancelled() {
            skipped += 1;
            outcomes.push(skipped_outcome(item, dry_run, "Cancelled".to_string()));
            continue;
        }

        match &item.decision {
            UpgradeDecision::SkippedPinned => {
                skipped += 1;
                outcomes.push(skipped_outcome(
                    item,
                    dry_run,
                    "Skipped: package is pinned by policy".to_string(),
                ));
                continue;
            }
            UpgradeDecision::SkippedVersion { skipped_version } => {
                skipped += 1;
                outcomes.push(skipped_outcome(
                    item,
                    dry_run,
                    format!("Skipped: version {skipped_version} marked as skipped"),
                ));
                continue;
            }
            UpgradeDecision::SkippedCooldown {
                age_days,
                required_days,
            } => {
                skipped += 1;
                outcomes.push(skipped_outcome(
                    item,
                    dry_run,
                    format!(
                        "Skipped: release age {age_days}d is below cooldown requirement ({required_days}d)"
                    ),
                ));
                continue;
            }
            UpgradeDecision::SkippedFiltered => {
                skipped += 1;
                outcomes.push(skipped_outcome(
                    item,
                    dry_run,
                    "Skipped: package manager filtered by policy".to_string(),
                ));
                continue;
            }
            UpgradeDecision::ManualOnly { reason } => {
                skipped += 1;
                outcomes.push(skipped_outcome(
                    item,
                    dry_run,
                    format!("Manual only: {reason}"),
                ));
                continue;
            }
            UpgradeDecision::Ready => {}
        }

        if let Some(rejection_reason) = validate_ready_item_safety(item) {
            skipped += 1;
            outcomes.push(skipped_outcome(item, dry_run, rejection_reason));
            continue;
        }

        let command = display_command(item);
        attempted += 1;

        if dry_run {
            succeeded += 1;
            outcomes.push(UpgradeItemExecOutcome {
                manager: item.candidate.manager.clone(),
                name: item.candidate.name.clone(),
                command: command.clone(),
                succeeded: true,
                dry_run: true,
                skipped_reason: None,
                output_snippet: format!("Dry-run: would execute `{command}`"),
            });
            continue;
        }

        let Some((program, raw_args)) = item.candidate.argv.split_first() else {
            skipped += 1;
            outcomes.push(skipped_outcome(
                item,
                dry_run,
                "Rejected empty upgrade argv".to_string(),
            ));
            continue;
        };
        let arg_refs: Vec<&str> = raw_args.iter().map(String::as_str).collect();

        let (item_succeeded, output_snippet, error_msg) = match run_cmd(program, &arg_refs) {
            Ok(out) => (true, out, None),
            Err(err) => {
                let snippet = truncate_snippet(&err);
                if is_upgrade_lock_error(&err) {
                    let target_paths = extract_locked_candidate_paths(
                        &item.candidate.manager,
                        &item.candidate.name,
                        &err,
                    );
                    if !target_paths.is_empty()
                        && let Ok(report) = inspect_locks(&target_paths)
                    {
                        lock_diagnostics.push(UpgradeLockDiagnostic {
                            manager: item.candidate.manager.clone(),
                            name: item.candidate.name.clone(),
                            target_paths,
                            lock_report: report,
                        });
                    }
                }
                (false, snippet.clone(), Some(snippet))
            }
        };

        if item_succeeded {
            succeeded += 1;
        } else {
            failed += 1;
        }

        audits.push(AuditRecord {
            id: None,
            session_id: session_id.clone(),
            timestamp: Utc::now(),
            cleaner_id: format!("upgrade.{}", item.candidate.manager),
            path: format!("{}:{}", item.candidate.manager, item.candidate.name),
            size_bytes: 0,
            deletion_mode: "Upgrade".to_string(),
            risk_level: "Moderate".to_string(),
            outcome: if item_succeeded {
                "Upgraded".to_string()
            } else {
                "Failed".to_string()
            },
            error_msg,
        });

        outcomes.push(UpgradeItemExecOutcome {
            manager: item.candidate.manager.clone(),
            name: item.candidate.name.clone(),
            command,
            succeeded: item_succeeded,
            dry_run: false,
            skipped_reason: None,
            output_snippet,
        });
    }

    if !dry_run
        && !audits.is_empty()
        && let Some(db) = storage
        && let Err(err) = db.record_audits_batch(&audits)
    {
        tracing::warn!(%err, "failed to record universal upgrade audit entries");
    }

    UniversalUpgradeApplyResult {
        dry_run,
        snapshot,
        attempted,
        succeeded,
        failed,
        skipped,
        outcomes,
        lock_diagnostics,
    }
}

/// Safe guarded Close & Retry helper for failed upgrades blocked by locking user-space PIDs:
/// closes non-system locking processes via `close_pids`, then retries the upgrade plan once.
pub fn close_locking_processes_and_retry_upgrade<F, L, Q>(
    plan: &UpgradePlan,
    initial_result: &UniversalUpgradeApplyResult,
    storage: Option<&StorageDb>,
    cancel: &CancellationToken,
    mut close_pids: Q,
    run_cmd: F,
    inspect_locks: L,
) -> Result<UniversalUpgradeApplyResult, String>
where
    Q: FnMut(&[u32]) -> Result<(), String>,
    F: FnMut(&str, &[&str]) -> Result<String, String>,
    L: FnMut(&[PathBuf]) -> Result<FileLockReport, String>,
{
    let mut pids = Vec::new();
    let mut seen = BTreeSet::new();
    for diag in &initial_result.lock_diagnostics {
        for holder in &diag.lock_report.holders {
            if !holder.is_elevated_target && holder.pid > 1 && seen.insert(holder.pid) {
                pids.push(holder.pid);
            }
        }
    }
    if pids.is_empty() {
        return Err("No safe non-elevated locking PIDs available to close and retry".to_string());
    }
    close_pids(&pids)?;
    Ok(execute_universal_upgrade_plan_with_locksmith(
        plan,
        false,
        storage,
        cancel,
        run_cmd,
        inspect_locks,
    ))
}

fn validate_ready_item_safety(item: &UpgradePlanItem) -> Option<String> {
    if !validate_safe_package_name(&item.candidate.name) {
        return Some(format!(
            "Rejected unsafe package name `{}`",
            item.candidate.name
        ));
    }
    let Some((program, args)) = item.candidate.argv.split_first() else {
        return Some("Rejected empty upgrade argv".to_string());
    };
    if program.is_empty()
        || program.contains('\0')
        || program.chars().any(char::is_whitespace)
        || args.iter().any(|a| a.contains('\0'))
    {
        return Some(format!("Rejected malformed upgrade argv `{program}`"));
    }
    let prog_leaf = std::path::Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(program)
        .to_ascii_lowercase();
    if DISALLOWED_SHELL_BINARIES.contains(&prog_leaf.as_str()) {
        return Some(format!(
            "Rejected disallowed shell interpreter `{program}` in upgrade argv"
        ));
    }
    None
}

fn display_command(item: &UpgradePlanItem) -> String {
    if item.candidate.argv.is_empty() {
        item.candidate.update_command.clone()
    } else {
        item.candidate.argv.join(" ")
    }
}

fn skipped_outcome(
    item: &UpgradePlanItem,
    dry_run: bool,
    reason: String,
) -> UpgradeItemExecOutcome {
    UpgradeItemExecOutcome {
        manager: item.candidate.manager.clone(),
        name: item.candidate.name.clone(),
        command: display_command(item),
        succeeded: false,
        dry_run,
        skipped_reason: Some(reason),
        output_snippet: String::new(),
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn run_upgrade_command_bounded(program: &str, args: &[&str]) -> Result<String, String> {
    run_upgrade_command_bounded_with_cancel(program, args, &CancellationToken::new())
}

fn run_upgrade_command_bounded_with_cancel(
    program: &str,
    args: &[&str],
    cancel: &CancellationToken,
) -> Result<String, String> {
    if cancel.is_cancelled() {
        return Err("command cancelled".to_string());
    }
    let os_args: Vec<&std::ffi::OsStr> = args.iter().map(std::ffi::OsStr::new).collect();
    let cancel_cb = || cancel.is_cancelled();
    let out = run_command_bounded_os_with_cancel(
        program,
        &os_args,
        &[],
        None,
        UPGRADE_CMD_TIMEOUT,
        UPGRADE_CMD_MAX_BYTES,
        Some(&cancel_cb),
    )
    .map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let combined = match (stdout.trim(), stderr.trim()) {
        ("", "") => String::new(),
        (s, "") | ("", s) => s.to_string(),
        (a, b) => format!("{a}\n{b}"),
    };
    let snippet = truncate_snippet(&combined);
    if out.status.success() {
        Ok(snippet)
    } else if snippet.is_empty() {
        Err(format!("command `{program}` exited with {}", out.status))
    } else {
        Err(format!(
            "command `{program}` exited with {}: {snippet}",
            out.status
        ))
    }
}

fn truncate_snippet(raw: &str) -> String {
    let trimmed = raw.trim();
    let total_chars = trimmed.chars().count();
    if total_chars <= OUTPUT_SNIPPET_MAX_CHARS {
        return trimmed.to_string();
    }
    let budget = OUTPUT_SNIPPET_MAX_CHARS - 1;
    let head_chars = (budget * 2) / 5;
    let tail_chars = budget - head_chars;
    let head_end = trimmed
        .char_indices()
        .nth(head_chars)
        .map_or(trimmed.len(), |(idx, _)| idx);
    let tail_start = trimmed
        .char_indices()
        .nth(total_chars - tail_chars)
        .map_or(0, |(idx, _)| idx);
    let head = trimmed[..head_end].trim_end();
    let tail = trimmed[tail_start..].trim_start();
    format!("{head}…{tail}")
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::path::Path;

    use super::*;

    fn long_macos_like_temp_dir() -> (tempfile::TempDir, std::path::PathBuf) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let nested = tmp.path().join(
            "private/var/folders/jn/h2s6tv791h76hrvb66f711gm0000gn/T/.tmpMacOsLikePad00000000000000000000000000",
        );
        std::fs::create_dir_all(&nested).expect("create long macOS-like temp subdir");
        (tmp, nested)
    }

    #[test]
    fn truncate_snippet_preserves_trailing_error_after_long_macos_like_prefix() {
        let (_tmp, long_dir) = long_macos_like_temp_dir();
        assert!(long_dir.to_string_lossy().chars().count() >= 100);
        let prefix = format!(
            "command `{}` exited with exit status: 1: {}",
            long_dir.join("homebrew/bin/brew").display(),
            "downloading formula metadata... ".repeat(14)
        );
        let tail_cause = format!(
            "Error: Permission denied @ rb_sysopen - {}: operation not permitted",
            long_dir.join("Cellar/pkg/1.0/bin/pkg").display()
        );
        let combined = format!("{prefix}\n{tail_cause}");
        assert!(combined.chars().count() > OUTPUT_SNIPPET_MAX_CHARS);

        let snippet = truncate_snippet(&combined);
        assert!(
            snippet.chars().count() <= OUTPUT_SNIPPET_MAX_CHARS,
            "snippet exceeded budget: {}",
            snippet.chars().count()
        );
        assert!(snippet.contains('…'), "expected middle ellipsis: {snippet}");
        assert!(
            snippet.starts_with("command `"),
            "head command context lost: {snippet}"
        );
        assert!(
            snippet.contains("Error: Permission denied @ rb_sysopen")
                && snippet.ends_with("operation not permitted"),
            "trailing failure cause was truncated: {snippet}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn upgrade_command_honors_cancellation_mid_command() {
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            cancel_bg.cancel();
        });
        let started = std::time::Instant::now();
        let err = run_upgrade_command_bounded_with_cancel("sleep", &["15"], &cancel)
            .expect_err("must cancel slow upgrade command mid-execution");
        assert!(
            err.to_ascii_lowercase().contains("cancel"),
            "unexpected error: {err}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "cancellation took too long: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn failed_upgrade_with_lock_error_triggers_locksmith_and_close_retry() {
        use broomie_analyzer::{UniversalUpgradeCandidate, UpgradeSemverBucket};
        use broomie_platform::FileLockHolder;

        let plan = UpgradePlan {
            generated_at: Utc::now(),
            policy: Default::default(),
            checked_managers: vec!["brew".into()],
            items: vec![UpgradePlanItem {
                candidate: UniversalUpgradeCandidate {
                    manager: "brew".into(),
                    name: "ripgrep".into(),
                    current_version: "14.1.0".into(),
                    latest_version: "14.2.0".into(),
                    update_command: "brew upgrade ripgrep".into(),
                    argv: vec!["brew".into(), "upgrade".into(), "ripgrep".into()],
                    released_at: None,
                    release_notes_url: None,
                    release_notes: None,
                    requires_elevation: false,
                    semver_bucket: UpgradeSemverBucket::Minor,
                },
                decision: UpgradeDecision::Ready,
            }],
            ready_count: 1,
            skipped_pinned_count: 0,
            skipped_version_count: 0,
            skipped_cooldown_count: 0,
            manual_only_count: 0,
        };

        let mut locked_once = false;
        let initial = execute_universal_upgrade_plan_with_locksmith(
            &plan,
            false,
            None,
            &CancellationToken::new(),
            |_, _| {
                if !locked_once {
                    locked_once = true;
                    Err("ETXTBSY: text file busy at '/opt/homebrew/bin/rg'".to_string())
                } else {
                    Ok("Upgraded ripgrep".to_string())
                }
            },
            |paths| {
                assert!(paths.iter().any(|p| p == Path::new("/opt/homebrew/bin/rg")));
                Ok(FileLockReport {
                    target_paths: paths.to_vec(),
                    holders: vec![FileLockHolder {
                        pid: 4242,
                        process_name: "rg".into(),
                        exe: Some(PathBuf::from("/opt/homebrew/bin/rg")),
                        matched_path: PathBuf::from("/opt/homebrew/bin/rg"),
                        fd_or_handle: "txt".into(),
                        access_mode: "read".into(),
                        is_elevated_target: false,
                    }],
                    partial_permission_warning: None,
                    used_helper: false,
                    notes: Vec::new(),
                })
            },
        );
        assert_eq!(initial.failed, 1);
        assert_eq!(initial.lock_diagnostics.len(), 1);
        assert_eq!(initial.lock_diagnostics[0].lock_report.holders[0].pid, 4242);

        let mut closed_pids = Vec::new();
        let retried = close_locking_processes_and_retry_upgrade(
            &plan,
            &initial,
            None,
            &CancellationToken::new(),
            |pids| {
                closed_pids.extend_from_slice(pids);
                Ok(())
            },
            |_, _| Ok("Upgraded ripgrep 14.2.0".to_string()),
            |paths| {
                Ok(FileLockReport {
                    target_paths: paths.to_vec(),
                    holders: Vec::new(),
                    used_helper: false,
                    partial_permission_warning: None,
                    notes: Vec::new(),
                })
            },
        )
        .expect("close and retry succeeded");

        assert_eq!(closed_pids, vec![4242]);
        assert_eq!(retried.succeeded, 1);
        assert_eq!(retried.failed, 0);
    }
}
