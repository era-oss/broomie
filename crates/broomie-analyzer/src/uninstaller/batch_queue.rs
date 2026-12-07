use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use broomie_platform::StandardPaths;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::AnalyzerError;

use super::{
    AppRemnant, AppSource, InstalledApp, SilentUninstallPlan, build_windows_reg_backup_command,
    find_app_leftovers, infer_windows_silent_uninstall_plan, is_personal_user_data_remnant,
};

const BATCH_UNINSTALL_TIMEOUT: Duration = Duration::from_secs(120);
const BATCH_UNINSTALL_MAX_OUTPUT: usize = 512 * 1024;

fn default_true() -> bool {
    true
}

/// Execution status for a single item in a batch silent uninstall queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BatchUninstallStatus {
    /// Queued and ready for execution (or previewed in `dry_run`).
    Pending,
    /// Currently executing uninstall command.
    Running,
    /// Native silent uninstaller completed with exit code `0`.
    Succeeded,
    /// Native silent uninstaller failed or refused due to safety validation.
    Failed,
    /// Application requires manual/vendor uninstaller interaction (e.g., EDR/MDM or no silent command).
    ManualRequired,
}

/// Single queued application entry for sequential silent uninstallation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchUninstallItem {
    /// Target application metadata.
    pub app: InstalledApp,
    /// Optional pre-computed Windows silent uninstall plan.
    #[serde(default)]
    pub silent_plan: Option<SilentUninstallPlan>,
    /// Optional explicit non-shell uninstaller executable (for non-Windows or custom silent plans).
    #[serde(default)]
    pub uninstall_program: Option<String>,
    /// Optional explicit non-shell argument list for `uninstall_program`.
    #[serde(default)]
    pub uninstall_args: Vec<String>,
    /// Whether to collect application leftovers after uninstallation.
    #[serde(default = "default_true")]
    pub include_remnants: bool,
    /// Whether personal user data (profiles, saves, databases) should be excluded from leftovers.
    #[serde(default = "default_true")]
    pub keep_personal_data: bool,
}

/// Planned sequential batch uninstall queue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchUninstallQueuePlan {
    /// Ordered list of applications to uninstall sequentially (never concurrently).
    pub items: Vec<BatchUninstallItem>,
    /// If `true`, previews commands and leftovers without spawning uninstallers.
    pub dry_run: bool,
    /// Enforced invariant: batch uninstallers always execute sequentially (never concurrent MSI).
    pub sequential_only: bool,
    /// Total queued items.
    pub total_items: usize,
    /// Number of items already known to require manual intervention.
    pub manual_required_count: usize,
}

/// Outcome of processing a single [`BatchUninstallItem`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchUninstallItemResult {
    /// Display name of the application.
    pub app_name: String,
    /// Package/bundle identifier.
    pub identifier: String,
    /// Terminal (or dry-run preview) status.
    pub status: BatchUninstallStatus,
    /// Human-readable status detail.
    pub message: String,
    /// Display-only command preview (`program args...`).
    pub command_preview: Option<String>,
    /// Exit code returned by the uninstaller if executed.
    pub exit_code: Option<i32>,
    /// Discovered leftover remnants belonging to this application.
    pub leftovers_found: Vec<AppRemnant>,
    /// Sum of `leftovers_found` sizes in bytes.
    pub leftovers_bytes: u64,
}

/// Aggregate report returned by [`execute_batch_uninstall_queue`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchUninstallReport {
    /// Whether this run was a non-destructive `dry_run` preview.
    pub dry_run: bool,
    /// Always `true` — confirms strict sequential execution (never concurrent MSI).
    pub sequential_only: bool,
    /// Per-item execution or preview outcomes in queue order.
    pub results: Vec<BatchUninstallItemResult>,
    /// Count of `Succeeded` items.
    pub succeeded_count: usize,
    /// Count of `Failed` items.
    pub failed_count: usize,
    /// Count of `ManualRequired` items.
    pub manual_required_count: usize,
    /// Count of `Pending` items (e.g. in `dry_run` or remaining after cancellation).
    pub pending_count: usize,
    /// Total leftover bytes discovered across all processed items.
    pub total_leftover_bytes: u64,
    /// Whether execution stopped early due to [`CancellationToken`].
    pub cancelled: bool,
}

enum ResolvedCommand {
    Ready {
        program: String,
        args: Vec<String>,
        preview: String,
        reg_backup_key: Option<String>,
        is_msi: bool,
    },
    Manual {
        reason: String,
    },
}

fn is_safe_arg(arg: &str) -> bool {
    !arg.contains('\0') && !arg.contains('\r') && !arg.contains('\n')
}

fn program_basename_lower(prog: &str) -> String {
    prog.trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn is_safe_program(prog: &str) -> bool {
    let trimmed = prog.trim();
    if trimmed.is_empty() || !is_safe_arg(trimmed) {
        return false;
    }
    let base = program_basename_lower(trimmed);
    let stem = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".cmd"))
        .or_else(|| base.strip_suffix(".bat"))
        .or_else(|| base.strip_suffix(".com"))
        .unwrap_or(&base);
    !matches!(
        stem,
        "sh" | "bash"
            | "zsh"
            | "fish"
            | "dash"
            | "ksh"
            | "csh"
            | "tcsh"
            | "ash"
            | "cmd"
            | "powershell"
            | "pwsh"
            | "wscript"
            | "cscript"
            | "mshta"
            | "rundll32"
            | "regsvr32"
    )
}

fn is_controlled_uwp_msix_plan(plan: &SilentUninstallPlan) -> bool {
    if !plan.is_uwp_msix
        || !program_basename_lower(&plan.program).eq_ignore_ascii_case("powershell.exe")
    {
        return false;
    }
    if plan.args.len() != 4
        || plan.args[0] != "-NoProfile"
        || plan.args[1] != "-NonInteractive"
        || plan.args[2] != "-Command"
    {
        return false;
    }
    let cmd = &plan.args[3];
    let Some(inner) = cmd
        .strip_prefix("Remove-AppxPackage -Package '")
        .and_then(|s| s.strip_suffix('\''))
    else {
        return false;
    };
    !inner.is_empty()
        && inner
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

fn is_msi_program(prog: &str) -> bool {
    let base = program_basename_lower(prog);
    base == "msiexec" || base == "msiexec.exe"
}

fn format_command_preview(program: &str, args: &[String]) -> String {
    if args.is_empty() {
        program.to_string()
    } else {
        format!("{program} {}", args.join(" "))
    }
}

fn resolve_item_command(item: &BatchUninstallItem) -> ResolvedCommand {
    if let Some(reason) = item.app.system_app_reason() {
        return ResolvedCommand::Manual {
            reason: format!(
                "Protected OS/system application cannot be batch-uninstalled: {reason}"
            ),
        };
    }

    if let Some(warning) = item.app.official_uninstaller_warning() {
        return ResolvedCommand::Manual {
            reason: warning.to_string(),
        };
    }

    if let Some(ref prog) = item.uninstall_program {
        let trimmed = prog.trim();
        if !is_safe_program(trimmed) || !item.uninstall_args.iter().all(|a| is_safe_arg(a)) {
            return ResolvedCommand::Manual {
                reason: "Explicit uninstall command rejected by safety validator".to_string(),
            };
        }
        let preview = format_command_preview(trimmed, &item.uninstall_args);
        return ResolvedCommand::Ready {
            program: trimmed.to_string(),
            args: item.uninstall_args.clone(),
            preview,
            reg_backup_key: item
                .silent_plan
                .as_ref()
                .and_then(|p| p.reg_backup_key.clone()),
            is_msi: is_msi_program(trimmed),
        };
    }

    if let Some(plan) = item.silent_plan.clone().or_else(|| {
        (item.app.source == AppSource::WindowsUninstall)
            .then(|| infer_windows_silent_uninstall_plan(&item.app))
            .flatten()
    }) {
        let safe_prog = is_safe_program(&plan.program) || is_controlled_uwp_msix_plan(&plan);
        if !safe_prog || !plan.args.iter().all(|a| is_safe_arg(a)) {
            return ResolvedCommand::Manual {
                reason: "Inferred silent uninstall plan failed safety validation".to_string(),
            };
        }
        let is_msi = plan.framework == "MSI" || is_msi_program(&plan.program);
        let preview = format_command_preview(&plan.program, &plan.args);
        return ResolvedCommand::Ready {
            program: plan.program,
            args: plan.args,
            preview,
            reg_backup_key: plan.reg_backup_key,
            is_msi,
        };
    }

    ResolvedCommand::Manual {
        reason: format!(
            "No safe non-interactive silent uninstaller available for '{}' ({:?}); manual removal or forced-remnant scan required",
            item.app.name, item.app.source
        ),
    }
}

/// Builds a strictly sequential [`BatchUninstallQueuePlan`] from a slice of [`BatchUninstallItem`]s.
#[must_use]
pub fn plan_batch_uninstall_queue(
    items: Vec<BatchUninstallItem>,
    dry_run: bool,
) -> BatchUninstallQueuePlan {
    let manual_required_count = items
        .iter()
        .filter(|item| matches!(resolve_item_command(item), ResolvedCommand::Manual { .. }))
        .count();
    let total_items = items.len();
    BatchUninstallQueuePlan {
        items,
        dry_run,
        sequential_only: true,
        total_items,
        manual_required_count,
    }
}

enum CommandRunOutcome {
    Exited {
        code: Option<i32>,
        success: bool,
        stderr: Vec<u8>,
    },
    Cancelled,
    TimedOut,
    SpawnError(String),
}

fn run_uninstall_command_bounded(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_output_bytes: usize,
    cancel: &CancellationToken,
) -> CommandRunOutcome {
    if cancel.is_cancelled() {
        return CommandRunOutcome::Cancelled;
    }
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => return CommandRunOutcome::SpawnError(err.to_string()),
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle = stdout_pipe.map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            drop(
                pipe.by_ref()
                    .take(max_output_bytes as u64)
                    .read_to_end(&mut buf),
            );
            let mut devnull = std::io::sink();
            drop(std::io::copy(&mut pipe, &mut devnull));
        })
    });
    let stderr_handle = stderr_pipe.map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            drop(
                pipe.by_ref()
                    .take(max_output_bytes as u64)
                    .read_to_end(&mut buf),
            );
            let mut devnull = std::io::sink();
            drop(std::io::copy(&mut pipe, &mut devnull));
            buf
        })
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        if cancel.is_cancelled() {
            drop(child.kill());
            drop(child.wait());
            if let Some(h) = stdout_handle {
                drop(h.join());
            }
            if let Some(h) = stderr_handle {
                drop(h.join());
            }
            return CommandRunOutcome::Cancelled;
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    drop(child.kill());
                    drop(child.wait());
                    if let Some(h) = stdout_handle {
                        drop(h.join());
                    }
                    if let Some(h) = stderr_handle {
                        drop(h.join());
                    }
                    return CommandRunOutcome::TimedOut;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(err) => {
                drop(child.kill());
                drop(child.wait());
                if let Some(h) = stdout_handle {
                    drop(h.join());
                }
                if let Some(h) = stderr_handle {
                    drop(h.join());
                }
                return CommandRunOutcome::SpawnError(err.to_string());
            }
        }
    };

    if let Some(h) = stdout_handle {
        drop(h.join());
    }
    let stderr = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    CommandRunOutcome::Exited {
        code: status.code(),
        success: status.success(),
        stderr,
    }
}

fn sleep_cancel_aware(dur: Duration, cancel: &CancellationToken) -> bool {
    let deadline = Instant::now() + dur;
    while Instant::now() < deadline {
        if cancel.is_cancelled() {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    !cancel.is_cancelled()
}

fn backup_windows_reg_key_best_effort(
    reg_key: &str,
    paths: &StandardPaths,
    idx: usize,
    cancel: &CancellationToken,
) {
    if !cfg!(target_os = "windows") {
        return;
    }
    let backup_dir = paths.cache_dir.join("reg-backups");
    drop(std::fs::create_dir_all(&backup_dir));
    let ts = chrono::Utc::now().timestamp();
    let backup_file = backup_dir.join(format!("uninstall_{ts}_{idx}.reg"));
    if let Some((prog, args)) = build_windows_reg_backup_command(reg_key, &backup_file) {
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        drop(run_uninstall_command_bounded(
            &prog,
            &arg_refs,
            Duration::from_secs(15),
            64 * 1024,
            cancel,
        ));
    }
}

fn is_msi_success_code(is_msi: bool, success: bool, code: Option<i32>) -> bool {
    success || (is_msi && matches!(code, Some(3010 | 1641)))
}
fn collect_post_uninstall_leftovers(
    item: &BatchUninstallItem,
    paths: &StandardPaths,
    installed_apps: &[InstalledApp],
) -> (Vec<AppRemnant>, u64) {
    if !item.include_remnants || item.app.system_app_reason().is_some() {
        return (Vec::new(), 0);
    }
    let mut leftovers = find_app_leftovers(paths, installed_apps, &item.app).unwrap_or_default();
    if item.keep_personal_data {
        leftovers.retain(|r| !is_personal_user_data_remnant(&r.path, r.kind));
    }
    let bytes = leftovers
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));
    (leftovers, bytes)
}

/// Executes a [`BatchUninstallQueuePlan`] strictly sequentially (never concurrent MSI),
/// supporting `dry_run` preview, cancellation, and post-uninstall leftover collection.
pub fn execute_batch_uninstall_queue(
    plan: &BatchUninstallQueuePlan,
    paths: &StandardPaths,
    installed_apps: &[InstalledApp],
    cancel: &CancellationToken,
) -> Result<BatchUninstallReport, AnalyzerError> {
    execute_batch_uninstall_queue_with_progress(plan, paths, installed_apps, cancel, |_, _, _| {})
}

/// Executes a [`BatchUninstallQueuePlan`] sequentially while reporting per-item status transitions
/// (such as [`BatchUninstallStatus::Running`]) to `on_progress`.
pub fn execute_batch_uninstall_queue_with_progress<F>(
    plan: &BatchUninstallQueuePlan,
    paths: &StandardPaths,
    installed_apps: &[InstalledApp],
    cancel: &CancellationToken,
    mut on_progress: F,
) -> Result<BatchUninstallReport, AnalyzerError>
where
    F: FnMut(usize, &InstalledApp, BatchUninstallStatus),
{
    let mut results = Vec::with_capacity(plan.items.len());
    let mut succeeded_count = 0usize;
    let mut failed_count = 0usize;
    let mut manual_required_count = 0usize;
    let mut pending_count = 0usize;
    let mut total_leftover_bytes = 0u64;
    let mut cancelled = false;

    for (idx, item) in plan.items.iter().enumerate() {
        if cancel.is_cancelled() {
            cancelled = true;
            pending_count += 1;
            results.push(BatchUninstallItemResult {
                app_name: item.app.name.clone(),
                identifier: item.app.identifier.clone(),
                status: BatchUninstallStatus::Pending,
                message: "Cancelled before processing this item".to_string(),
                command_preview: None,
                exit_code: None,
                leftovers_found: Vec::new(),
                leftovers_bytes: 0,
            });
            continue;
        }

        match resolve_item_command(item) {
            ResolvedCommand::Manual { reason } => {
                manual_required_count += 1;
                let (leftovers_found, leftovers_bytes) =
                    collect_post_uninstall_leftovers(item, paths, installed_apps);
                total_leftover_bytes = total_leftover_bytes.saturating_add(leftovers_bytes);
                on_progress(idx, &item.app, BatchUninstallStatus::ManualRequired);
                results.push(BatchUninstallItemResult {
                    app_name: item.app.name.clone(),
                    identifier: item.app.identifier.clone(),
                    status: BatchUninstallStatus::ManualRequired,
                    message: reason,
                    command_preview: None,
                    exit_code: None,
                    leftovers_found,
                    leftovers_bytes,
                });
            }
            ResolvedCommand::Ready {
                program,
                args,
                preview,
                reg_backup_key,
                is_msi,
            } => {
                if plan.dry_run {
                    pending_count += 1;
                    let (leftovers_found, leftovers_bytes) =
                        collect_post_uninstall_leftovers(item, paths, installed_apps);
                    total_leftover_bytes = total_leftover_bytes.saturating_add(leftovers_bytes);
                    on_progress(idx, &item.app, BatchUninstallStatus::Pending);
                    results.push(BatchUninstallItemResult {
                        app_name: item.app.name.clone(),
                        identifier: item.app.identifier.clone(),
                        status: BatchUninstallStatus::Pending,
                        message: format!("Dry-run preview: would run `{preview}`"),
                        command_preview: Some(preview),
                        exit_code: None,
                        leftovers_found,
                        leftovers_bytes,
                    });
                    continue;
                }

                on_progress(idx, &item.app, BatchUninstallStatus::Running);
                if let Some(ref reg_key) = reg_backup_key {
                    backup_windows_reg_key_best_effort(reg_key, paths, idx, cancel);
                }

                let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let mut attempt = 0u8;
                let outcome = loop {
                    let res = run_uninstall_command_bounded(
                        &program,
                        &arg_refs,
                        BATCH_UNINSTALL_TIMEOUT,
                        BATCH_UNINSTALL_MAX_OUTPUT,
                        cancel,
                    );
                    if is_msi
                        && let CommandRunOutcome::Exited {
                            code: Some(1618), ..
                        } = res
                        && attempt < 3
                    {
                        attempt += 1;
                        let backoff = Duration::from_secs(u64::from(attempt) * 2);
                        if sleep_cancel_aware(backoff, cancel) {
                            continue;
                        }
                        break CommandRunOutcome::Cancelled;
                    }
                    break res;
                };

                match outcome {
                    CommandRunOutcome::Exited {
                        code,
                        success,
                        stderr,
                    } if is_msi_success_code(is_msi, success, code) => {
                        succeeded_count += 1;
                        let (leftovers_found, leftovers_bytes) =
                            collect_post_uninstall_leftovers(item, paths, installed_apps);
                        total_leftover_bytes = total_leftover_bytes.saturating_add(leftovers_bytes);
                        on_progress(idx, &item.app, BatchUninstallStatus::Succeeded);
                        let msg = match code {
                            Some(3010) => {
                                "Silent uninstaller completed successfully (reboot required)"
                                    .to_string()
                            }
                            Some(1641) => {
                                "Silent uninstaller completed successfully (reboot initiated)"
                                    .to_string()
                            }
                            _ => "Silent uninstaller completed successfully".to_string(),
                        };
                        results.push(BatchUninstallItemResult {
                            app_name: item.app.name.clone(),
                            identifier: item.app.identifier.clone(),
                            status: BatchUninstallStatus::Succeeded,
                            message: msg,
                            command_preview: Some(preview),
                            exit_code: code,
                            leftovers_found,
                            leftovers_bytes,
                        });
                        let _ = stderr;
                    }
                    CommandRunOutcome::Exited { code, stderr, .. } => {
                        failed_count += 1;
                        let stderr_str = String::from_utf8_lossy(&stderr).trim().to_string();
                        let detail = if stderr_str.is_empty() {
                            format!("Silent uninstaller exited with code {code:?}")
                        } else {
                            format!("Silent uninstaller exited with code {code:?}: {stderr_str}")
                        };
                        on_progress(idx, &item.app, BatchUninstallStatus::Failed);
                        results.push(BatchUninstallItemResult {
                            app_name: item.app.name.clone(),
                            identifier: item.app.identifier.clone(),
                            status: BatchUninstallStatus::Failed,
                            message: detail,
                            command_preview: Some(preview),
                            exit_code: code,
                            leftovers_found: Vec::new(),
                            leftovers_bytes: 0,
                        });
                    }
                    CommandRunOutcome::Cancelled => {
                        cancelled = true;
                        pending_count += 1;
                        results.push(BatchUninstallItemResult {
                            app_name: item.app.name.clone(),
                            identifier: item.app.identifier.clone(),
                            status: BatchUninstallStatus::Pending,
                            message: "Cancelled while waiting on uninstaller".to_string(),
                            command_preview: Some(preview),
                            exit_code: None,
                            leftovers_found: Vec::new(),
                            leftovers_bytes: 0,
                        });
                    }
                    CommandRunOutcome::TimedOut => {
                        failed_count += 1;
                        on_progress(idx, &item.app, BatchUninstallStatus::Failed);
                        results.push(BatchUninstallItemResult {
                            app_name: item.app.name.clone(),
                            identifier: item.app.identifier.clone(),
                            status: BatchUninstallStatus::Failed,
                            message: "Silent uninstaller timed out after 120s".to_string(),
                            command_preview: Some(preview),
                            exit_code: None,
                            leftovers_found: Vec::new(),
                            leftovers_bytes: 0,
                        });
                    }
                    CommandRunOutcome::SpawnError(err) => {
                        failed_count += 1;
                        on_progress(idx, &item.app, BatchUninstallStatus::Failed);
                        results.push(BatchUninstallItemResult {
                            app_name: item.app.name.clone(),
                            identifier: item.app.identifier.clone(),
                            status: BatchUninstallStatus::Failed,
                            message: format!(
                                "Failed spawning silent uninstaller '{program}': {err}"
                            ),
                            command_preview: Some(preview),
                            exit_code: None,
                            leftovers_found: Vec::new(),
                            leftovers_bytes: 0,
                        });
                    }
                }
            }
        }
    }

    Ok(BatchUninstallReport {
        dry_run: plan.dry_run,
        sequential_only: true,
        results,
        succeeded_count,
        failed_count,
        manual_required_count,
        pending_count,
        total_leftover_bytes,
        cancelled,
    })
}
