//! Allowlisted, structured cleanup planning and execution for Disk & Space Lens
//! [`HiddenSpaceInsight`] entries.
//!
//! Every actionable insight maps strictly to a fixed [`HiddenSpaceInsightAction`] variant.
//! External CLI commands are executed directly via [`std::process::Command::new`] with fixed
//! `'static` program names and arguments (never via `sh -c`), bounded timeouts, pipe caps, and
//! cancellation support. Directory cleanups (Xcode `DerivedData` and `CoreSimulator/Caches`) are
//! resolved exclusively from [`StandardPaths`] and routed through [`SafetyGuard`] in
//! [`DeletionMode::Trash`].

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use broomie_analyzer::HiddenSpaceInsight;
use broomie_cleaners::fs_util::{matching_process_pids, measure_path};
use broomie_cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_platform::{ProcessInspector, StandardPaths};
use broomie_storage::{AuditRecord, StorageDb};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::config::{DeletionMode, Language};
use crate::error::BroomieError;
use crate::safety::SafetyGuard;

const DEFAULT_INSIGHT_CLI_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_INSIGHT_OUTPUT_BYTES: u64 = 256 * 1024;

/// Explicitly allowlisted cleanup actions supported for [`HiddenSpaceInsight`] entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HiddenSpaceInsightAction {
    /// Remove unavailable Xcode simulator devices via `xcrun simctl delete unavailable`.
    PruneUnavailableSimulators,
    /// Move `~/Library/Developer/Xcode/DerivedData` to Trash via [`SafetyGuard`].
    TrashXcodeDerivedData,
    /// Move `~/Library/Developer/CoreSimulator/Caches` to Trash via [`SafetyGuard`].
    TrashXcodeSimulatorCaches,
    /// Prune unused Docker containers, networks, dangling images, and build cache via
    /// `docker system prune -f`.
    DockerSystemPrune,
    /// Prune unused OrbStack / Docker containers, networks, dangling images, and build cache via
    /// `docker system prune -f`.
    OrbStackDockerPrune,
    /// Prune unused `mise` toolchains via `mise prune --yes`.
    MisePrune,
}

impl HiddenSpaceInsightAction {
    /// All allowlisted actionable cleanup variants.
    pub const ALL: [Self; 6] = [
        Self::PruneUnavailableSimulators,
        Self::TrashXcodeDerivedData,
        Self::TrashXcodeSimulatorCaches,
        Self::DockerSystemPrune,
        Self::OrbStackDockerPrune,
        Self::MisePrune,
    ];

    /// Canonical [`HiddenSpaceInsight::id`] associated with this action.
    pub const fn insight_id(self) -> &'static str {
        match self {
            Self::PruneUnavailableSimulators => "xcode_simulators",
            Self::TrashXcodeDerivedData => "xcode_derived_data",
            Self::TrashXcodeSimulatorCaches => "xcode_simulator_caches",
            Self::DockerSystemPrune => "docker_data",
            Self::OrbStackDockerPrune => "orbstack_data",
            Self::MisePrune => "mise_installs",
        }
    }

    /// Fixed allowlisted CLI `(program, args)` specification, when this action runs a CLI tool.
    pub const fn command_spec(self) -> Option<(&'static str, &'static [&'static str])> {
        match self {
            Self::PruneUnavailableSimulators => {
                Some(("xcrun", &["simctl", "delete", "unavailable"]))
            }
            Self::DockerSystemPrune | Self::OrbStackDockerPrune => {
                Some(("docker", &["system", "prune", "-f"]))
            }
            Self::MisePrune => Some(("mise", &["prune", "--yes"])),
            Self::TrashXcodeDerivedData | Self::TrashXcodeSimulatorCaches => None,
        }
    }

    /// Fixed `(subpath_under_home, active_process_name)` specification for Trash-based directory
    /// cleanup routed through [`SafetyGuard`].
    pub const fn trash_relative_subpath(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::TrashXcodeDerivedData => Some(("Library/Developer/Xcode/DerivedData", "Xcode")),
            Self::TrashXcodeSimulatorCaches => {
                Some(("Library/Developer/CoreSimulator/Caches", "Simulator"))
            }
            Self::PruneUnavailableSimulators
            | Self::DockerSystemPrune
            | Self::OrbStackDockerPrune
            | Self::MisePrune => None,
        }
    }

    /// Returns `true` when this action executes an allowlisted external CLI command.
    pub const fn is_cli_command(self) -> bool {
        self.command_spec().is_some()
    }

    /// Returns `true` when this action moves an allowlisted cache directory to Trash via
    /// [`SafetyGuard`].
    pub const fn uses_trash(self) -> bool {
        self.trash_relative_subpath().is_some()
    }

    /// Human-readable command or Trash action summary shown in the UI and confirmation modal.
    pub fn command_display(self, target_path: &Path) -> String {
        if let Some((program, args)) = self.command_spec() {
            if args.is_empty() {
                program.to_string()
            } else {
                format!("{program} {}", args.join(" "))
            }
        } else {
            format!("Move to Trash: {}", target_path.display())
        }
    }

    /// Localized explanation of what will be cleaned or affected when executed.
    pub const fn impact_summary(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::PruneUnavailableSimulators, Language::Vi) => {
                "Xóa các trình giả lập iOS, tvOS, watchOS không còn khả dụng bằng `xcrun simctl`."
            }
            (Self::PruneUnavailableSimulators, _) => {
                "Deletes unavailable/obsolete iOS, tvOS, and watchOS simulator devices using `xcrun simctl`."
            }
            (Self::TrashXcodeDerivedData, Language::Vi) => {
                "Chuyển bộ nhớ đệm build và chỉ mục Xcode DerivedData vào Thùng rác (có thể khôi phục). Hãy đóng Xcode trước khi chạy."
            }
            (Self::TrashXcodeDerivedData, _) => {
                "Moves Xcode DerivedData build caches and indexes to Trash (recoverable). Close Xcode before running."
            }
            (Self::TrashXcodeSimulatorCaches, Language::Vi) => {
                "Chuyển bộ nhớ đệm dyld và runtime của CoreSimulator vào Thùng rác (có thể khôi phục). Hãy dừng trình giả lập trước khi chạy."
            }
            (Self::TrashXcodeSimulatorCaches, _) => {
                "Moves CoreSimulator dyld and runtime caches to Trash (recoverable). Stop active simulators before running."
            }
            (Self::DockerSystemPrune, Language::Vi) => {
                "Dọn container đã dừng, network không dùng, image treo và bộ nhớ đệm build (vẫn giữ lại volume)."
            }
            (Self::DockerSystemPrune, _) => {
                "Removes stopped containers, unused networks, dangling images, and build cache (volumes are preserved)."
            }
            (Self::OrbStackDockerPrune, Language::Vi) => {
                "Dọn container, network, image treo và bộ nhớ đệm build không dùng trong OrbStack / Docker (vẫn giữ lại volume)."
            }
            (Self::OrbStackDockerPrune, _) => {
                "Prunes unused OrbStack / Docker containers, networks, dangling images, and build cache (volumes are preserved)."
            }
            (Self::MisePrune, Language::Vi) => {
                "Gỡ các phiên bản toolchain mise không còn được tham chiếu và vẫn giữ các bản đang dùng."
            }
            (Self::MisePrune, _) => {
                "Removes unreferenced mise toolchain installations while keeping active versions."
            }
        }
    }
}

/// Actionable cleanup plan resolved for a [`HiddenSpaceInsight`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiddenSpaceInsightPlan {
    pub insight_id: String,
    pub label: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub action: HiddenSpaceInsightAction,
    pub command_display: String,
    pub uses_trash: bool,
}

impl HiddenSpaceInsightPlan {
    /// Returns the localized impact summary describing what this cleanup affects.
    pub const fn impact_summary(&self, lang: Language) -> &'static str {
        self.action.impact_summary(lang)
    }
}

/// Classification of a [`HiddenSpaceInsight`] into safe cleanup, guided review, or manual-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HiddenSpaceInsightGuidance {
    /// Can be executed directly after explicit user confirmation.
    Actionable(HiddenSpaceInsightPlan),
    /// Non-destructive guided review in Disk -> Large & Old Files (`old_downloads_90d`).
    ReviewInLargeOld { path: PathBuf, min_age_days: u64 },
    /// Destructive/personal data that must be managed manually in its native app.
    ManualOnly {
        /// Stable i18n key for operator guidance (`broomie-core` has no i18n dependency).
        note_key: &'static str,
    },
}

/// Resolves a [`HiddenSpaceInsight`] into an allowlisted [`HiddenSpaceInsightGuidance`].
pub fn classify_hidden_space_insight(insight: &HiddenSpaceInsight) -> HiddenSpaceInsightGuidance {
    let action = match insight.id.as_str() {
        "xcode_simulators" => Some(HiddenSpaceInsightAction::PruneUnavailableSimulators),
        "xcode_derived_data" => Some(HiddenSpaceInsightAction::TrashXcodeDerivedData),
        "xcode_simulator_caches" => Some(HiddenSpaceInsightAction::TrashXcodeSimulatorCaches),
        "docker_data" => Some(HiddenSpaceInsightAction::DockerSystemPrune),
        "orbstack_data" => Some(HiddenSpaceInsightAction::OrbStackDockerPrune),
        "mise_installs" => Some(HiddenSpaceInsightAction::MisePrune),
        "old_downloads_90d" => {
            return HiddenSpaceInsightGuidance::ReviewInLargeOld {
                path: insight.path.clone(),
                min_age_days: 90,
            };
        }
        "ios_backups" => {
            return HiddenSpaceInsightGuidance::ManualOnly {
                note_key: "insights.manual.ios_backups",
            };
        }
        "steam_library" => {
            return HiddenSpaceInsightGuidance::ManualOnly {
                note_key: "insights.manual.steam_library",
            };
        }
        "orbstack_state" => {
            return HiddenSpaceInsightGuidance::ManualOnly {
                note_key: "insights.manual.orbstack_state",
            };
        }
        "btrfs_metadata_bloat" => {
            return HiddenSpaceInsightGuidance::ManualOnly {
                note_key: "insights.manual.btrfs_metadata_bloat",
            };
        }
        _ => None,
    };

    match action {
        Some(act) => HiddenSpaceInsightGuidance::Actionable(HiddenSpaceInsightPlan {
            insight_id: insight.id.clone(),
            label: insight.label.clone(),
            path: insight.path.clone(),
            size_bytes: insight.size_bytes,
            action: act,
            command_display: act.command_display(&insight.path),
            uses_trash: act.uses_trash(),
        }),
        None => HiddenSpaceInsightGuidance::ManualOnly {
            note_key: "insights.manual.generic",
        },
    }
}

/// Structured execution result emitted after running an allowlisted Hidden Space Insight cleanup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HiddenSpaceInsightCleanResult {
    pub insight_id: String,
    pub action: HiddenSpaceInsightAction,
    pub command_display: String,
    pub succeeded: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub reclaimed_bytes: u64,
    pub error: Option<String>,
}

/// Executes an allowlisted [`HiddenSpaceInsightAction`] safely on `RealCoreBackend`.
pub(crate) fn execute_hidden_space_insight_action(
    insight_id: String,
    action: HiddenSpaceInsightAction,
    paths: &StandardPaths,
    guard: &SafetyGuard,
    inspector: &dyn ProcessInspector,
    storage: Option<&StorageDb>,
    cancel: &CancellationToken,
) -> Result<HiddenSpaceInsightCleanResult, BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }

    if let Some((program, args)) = action.command_spec() {
        let command_display = action.command_display(Path::new(""));
        let res = execute_allowlisted_cli(
            insight_id,
            action,
            command_display.clone(),
            program,
            args,
            DEFAULT_INSIGHT_CLI_TIMEOUT,
            cancel,
        )?;
        record_insight_cli_audit(
            storage,
            action,
            &command_display,
            res.succeeded,
            res.reclaimed_bytes,
            res.error.clone(),
        );
        return Ok(res);
    }

    if let Some((rel_subpath, active_proc_name)) = action.trash_relative_subpath() {
        let target = paths.home.join(rel_subpath);
        let command_display = action.command_display(&target);
        return execute_allowlisted_trash(
            insight_id,
            action,
            &target,
            active_proc_name,
            command_display,
            guard,
            inspector,
            storage,
            cancel,
        );
    }

    Err(BroomieError::Other(format!(
        "unsupported hidden space insight action: {action:?}"
    )))
}

fn execute_allowlisted_cli(
    insight_id: String,
    action: HiddenSpaceInsightAction,
    command_display: String,
    program: &str,
    args: &[&str],
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<HiddenSpaceInsightCleanResult, BroomieError> {
    let cap = run_bounded_command_captured(program, args, timeout, cancel)?;
    let error = if cap.succeeded {
        None
    } else if !cap.stderr.is_empty() {
        Some(cap.stderr.clone())
    } else if !cap.stdout.is_empty() {
        Some(cap.stdout.clone())
    } else if let Some(msg) = cap.spawn_or_timeout_error {
        Some(msg)
    } else if let Some(code) = cap.exit_code {
        Some(format!("`{command_display}` exited with status {code}"))
    } else {
        Some(format!("`{command_display}` terminated abnormally"))
    };

    let reclaimed_bytes = if cap.succeeded {
        parse_cli_reclaimed_bytes(action, &cap.stdout, &cap.stderr)
    } else {
        0
    };

    Ok(HiddenSpaceInsightCleanResult {
        insight_id,
        action,
        command_display,
        succeeded: cap.succeeded,
        exit_code: cap.exit_code,
        stdout: cap.stdout,
        stderr: cap.stderr,
        reclaimed_bytes,
        error,
    })
}

/// Parses reclaimed byte totals from allowlisted Docker / OrbStack / mise CLI stdout/stderr.
pub fn parse_cli_reclaimed_bytes(
    action: HiddenSpaceInsightAction,
    stdout: &str,
    stderr: &str,
) -> u64 {
    match action {
        HiddenSpaceInsightAction::DockerSystemPrune
        | HiddenSpaceInsightAction::OrbStackDockerPrune => parse_docker_reclaimed_bytes(stdout)
            .or_else(|| parse_docker_reclaimed_bytes(stderr))
            .unwrap_or(0),
        HiddenSpaceInsightAction::MisePrune => parse_generic_reclaimed_bytes(stdout)
            .or_else(|| parse_generic_reclaimed_bytes(stderr))
            .unwrap_or(0),
        HiddenSpaceInsightAction::PruneUnavailableSimulators
        | HiddenSpaceInsightAction::TrashXcodeDerivedData
        | HiddenSpaceInsightAction::TrashXcodeSimulatorCaches => 0,
    }
}

fn parse_docker_reclaimed_bytes(output: &str) -> Option<u64> {
    for line in output.lines() {
        let lower = line.trim().to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("total reclaimed space:")
            && let Some(bytes) = parse_size_token(rest.trim())
        {
            return Some(bytes);
        }
    }
    None
}

fn is_pure_number_token(raw: &str) -> bool {
    !raw.is_empty()
        && raw.chars().any(|c| c.is_ascii_digit())
        && raw.chars().all(|c| c.is_ascii_digit() || c == '.')
        && raw.chars().filter(|&c| c == '.').count() <= 1
}

fn is_generic_unit_token(raw: &str) -> bool {
    matches!(
        raw,
        "byte" | "bytes" | "kb" | "mb" | "gb" | "tb" | "kib" | "mib" | "gib" | "tib"
    )
}

fn parse_generic_reclaimed_bytes(output: &str) -> Option<u64> {
    let mut total = 0u64;
    let mut found = false;
    for line in output.lines() {
        let lower = line.trim().to_ascii_lowercase();
        if !(lower.contains("reclaim") || lower.contains("freed") || lower.contains("removed")) {
            continue;
        }
        // Take the first authoritative size per summary line to avoid double-counting
        // parenthetical equivalents like `"removed 100 MB (100000000 bytes)"`.
        let tokens: Vec<&str> = lower.split_whitespace().collect();
        let mut i = 0usize;
        let mut line_total = 0u64;
        let mut line_found = false;
        while i < tokens.len() {
            let cur = tokens[i].trim_matches(['(', ')', ',', '.', ':']);
            if is_pure_number_token(cur) && i + 1 < tokens.len() && {
                let next = tokens[i + 1].trim_matches(['(', ')', ',', '.', ':']);
                is_generic_unit_token(next)
            } {
                let next = tokens[i + 1].trim_matches(['(', ')', ',', '.', ':']);
                if let Some(bytes) = parse_size_token(&format!("{cur}{next}")) {
                    line_total = line_total.saturating_add(bytes);
                    line_found = true;
                    break;
                }
                i += 2;
                continue;
            }
            if cur.chars().any(|c| c.is_ascii_alphabetic())
                && !matches!(
                    cur.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.'),
                    "b" | "k" | "m" | "g" | "t"
                )
                && let Some(bytes) = parse_size_token(cur)
            {
                line_total = line_total.saturating_add(bytes);
                line_found = true;
                break;
            }
            i += 1;
        }
        if line_found {
            total = total.saturating_add(line_total);
            found = true;
        }
    }
    found.then_some(total)
}

fn parse_size_token(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let split_idx = trimmed
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(trimmed.len());
    let num_part = trimmed[..split_idx].trim();
    let unit_part = trimmed[split_idx..].trim().to_ascii_lowercase();
    if num_part.is_empty() {
        return None;
    }
    let value: f64 = num_part.parse().ok()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    let mult: f64 = match unit_part.as_str() {
        "b" | "byte" | "bytes" => 1.0,
        "kb" => 1_000.0,
        "mb" => 1_000_000.0,
        "gb" => 1_000_000_000.0,
        "tb" => 1_000_000_000_000.0,
        "kib" | "k" => 1_024.0,
        "mib" | "m" => 1_024.0 * 1_024.0,
        "gib" | "g" => 1_024.0 * 1_024.0 * 1_024.0,
        "tib" | "t" => 1_024.0 * 1_024.0 * 1_024.0 * 1_024.0,
        _ => return None,
    };
    let bytes = value * mult;
    if !bytes.is_finite() || bytes < 0.0 {
        return None;
    }
    Some(bytes.round() as u64)
}

#[allow(clippy::too_many_arguments)]
fn execute_allowlisted_trash(
    insight_id: String,
    action: HiddenSpaceInsightAction,
    target: &Path,
    active_proc_name: &str,
    command_display: String,
    guard: &SafetyGuard,
    inspector: &dyn ProcessInspector,
    storage: Option<&StorageDb>,
    cancel: &CancellationToken,
) -> Result<HiddenSpaceInsightCleanResult, BroomieError> {
    match std::fs::symlink_metadata(target) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(HiddenSpaceInsightCleanResult {
                insight_id,
                action,
                command_display,
                succeeded: false,
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                reclaimed_bytes: 0,
                error: Some(format!(
                    "Target directory does not exist: {}",
                    target.display()
                )),
            });
        }
        Err(err) => {
            return Ok(HiddenSpaceInsightCleanResult {
                insight_id,
                action,
                command_display,
                succeeded: false,
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                reclaimed_bytes: 0,
                error: Some(format!("Failed to inspect {}: {err}", target.display())),
            });
        }
    }

    let procs = inspector.list_processes().unwrap_or_default();
    let active_pids = matching_process_pids(&procs, &[active_proc_name.to_string()]);
    let size_bytes = measure_path(target, cancel).map(|(b, _)| b).unwrap_or(0);
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }

    let item = CleanItem {
        id: format!("hidden_insight:{}", action.insight_id()),
        cleaner_id: "analyzer.hidden_space_insights".to_string(),
        label: action.insight_id().to_string(),
        path: target.to_path_buf(),
        allowed_root: target.parent().map(Path::to_path_buf),
        size_bytes,
        file_count: 1,
        category: CleanerCategory::DevGlobal,
        risk: RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: false,
        requires_elevation: None,
        active_pids,
        activity: None,
        guard_process_names: vec![active_proc_name.to_string()],
        guard_app_label: Some(active_proc_name.to_string()),
        notes: Some(command_display.clone()),
    };

    let summary = guard.execute_clean(
        &[item],
        DeletionMode::Trash,
        false,
        inspector,
        storage,
        cancel,
    )?;

    if summary.succeeded_count > 0 {
        Ok(HiddenSpaceInsightCleanResult {
            insight_id,
            action,
            command_display,
            succeeded: true,
            exit_code: None,
            stdout: format!(
                "Moved {} to Trash ({} bytes reclaimed).",
                target.display(),
                summary.freed_bytes
            ),
            stderr: String::new(),
            reclaimed_bytes: summary.freed_bytes,
            error: None,
        })
    } else {
        let err_msg = summary
            .outcomes
            .into_iter()
            .find_map(|o| o.error)
            .unwrap_or_else(|| format!("Cleanup skipped or failed for {}", target.display()));
        Ok(HiddenSpaceInsightCleanResult {
            insight_id,
            action,
            command_display,
            succeeded: false,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            reclaimed_bytes: 0,
            error: Some(err_msg),
        })
    }
}

fn record_insight_cli_audit(
    storage: Option<&StorageDb>,
    action: HiddenSpaceInsightAction,
    command_display: &str,
    succeeded: bool,
    reclaimed_bytes: u64,
    error_msg: Option<String>,
) {
    let Some(db) = storage else {
        return;
    };
    let record = AuditRecord {
        id: None,
        session_id: format!("hidden-insight-{}", Utc::now().timestamp_millis()),
        timestamp: Utc::now(),
        cleaner_id: format!("hidden_insight.{}", action.insight_id()),
        path: command_display.to_string(),
        size_bytes: reclaimed_bytes,
        deletion_mode: "CliCommand".to_string(),
        risk_level: "Safe".to_string(),
        outcome: if succeeded { "Deleted" } else { "Failed" }.to_string(),
        error_msg,
    };
    if let Err(err) = db.record_audit(&record) {
        tracing::debug!(%err, "failed to record hidden space insight audit entry");
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BoundedCommandCapture {
    succeeded: bool,
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
    spawn_or_timeout_error: Option<String>,
}

fn run_bounded_command_captured(
    program: &str,
    args: &[&str],
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<BoundedCommandCapture, BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }
    if program.is_empty() || program.contains('\0') || args.iter().any(|a| a.contains('\0')) {
        return Err(BroomieError::CommandFailed {
            program: program.to_string(),
            reason: "invalid command or NUL byte in argument".to_string(),
        });
    }

    let resolved_program = broomie_platform::find_executable_in_enriched_path(program);
    let mut cmd = match resolved_program.as_deref() {
        Some(exe) => Command::new(exe),
        None => Command::new(program),
    };
    broomie_platform::apply_enriched_path(&mut cmd);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(BoundedCommandCapture {
                succeeded: false,
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                spawn_or_timeout_error: Some(format!("Command `{program}` was not found in PATH.")),
            });
        }
        Err(err) => {
            return Ok(BoundedCommandCapture {
                succeeded: false,
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                spawn_or_timeout_error: Some(format!("Failed to execute `{program}`: {err}")),
            });
        }
    };
    #[cfg(target_os = "windows")]
    let _job_guard = broomie_platform::WindowsJobGuard::new()
        .ok()
        .filter(|job| job.assign_child_best_effort(&child));

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let started = Instant::now();

    let (out_tx, out_rx) = std::sync::mpsc::channel();
    let (err_tx, err_rx) = std::sync::mpsc::channel();

    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            drop(
                r.by_ref()
                    .take(MAX_INSIGHT_OUTPUT_BYTES)
                    .read_to_end(&mut buf),
            );
            drop(std::io::copy(&mut r, &mut std::io::sink()));
        }
        drop(out_tx.send(buf));
    });
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            drop(
                r.by_ref()
                    .take(MAX_INSIGHT_OUTPUT_BYTES)
                    .read_to_end(&mut buf),
            );
            drop(std::io::copy(&mut r, &mut std::io::sink()));
        }
        drop(err_tx.send(buf));
    });

    let status = loop {
        if cancel.is_cancelled() {
            terminate_child(&mut child);
            return Err(BroomieError::Cancelled);
        }
        if started.elapsed() >= timeout {
            terminate_child(&mut child);
            let stdout_bytes = out_rx
                .recv_timeout(Duration::from_millis(250))
                .unwrap_or_default();
            let stderr_bytes = err_rx
                .recv_timeout(Duration::from_millis(250))
                .unwrap_or_default();
            return Ok(BoundedCommandCapture {
                succeeded: false,
                exit_code: None,
                stdout: String::from_utf8_lossy(&stdout_bytes).trim().to_string(),
                stderr: String::from_utf8_lossy(&stderr_bytes).trim().to_string(),
                spawn_or_timeout_error: Some(format!(
                    "`{program}` timed out after {}s",
                    timeout.as_secs()
                )),
            });
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(err) => {
                terminate_child(&mut child);
                return Ok(BoundedCommandCapture {
                    succeeded: false,
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    spawn_or_timeout_error: Some(format!("Failed waiting for `{program}`: {err}")),
                });
            }
        }
    };

    let stdout_bytes = out_rx
        .recv_timeout(Duration::from_millis(250))
        .unwrap_or_default();
    let stderr_bytes = err_rx
        .recv_timeout(Duration::from_millis(250))
        .unwrap_or_default();

    Ok(BoundedCommandCapture {
        succeeded: status.success(),
        exit_code: status.code(),
        stdout: String::from_utf8_lossy(&stdout_bytes).trim().to_string(),
        stderr: String::from_utf8_lossy(&stderr_bytes).trim().to_string(),
        spawn_or_timeout_error: None,
    })
}

fn terminate_child(child: &mut std::process::Child) {
    #[cfg(unix)]
    if let Ok(pgid) = i32::try_from(child.id())
        && let Err(err) = nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(pgid),
            nix::sys::signal::Signal::SIGKILL,
        )
    {
        tracing::debug!(%err, "killpg on timed-out/cancelled insight child returned error");
    }
    if let Err(err) = child.kill() {
        tracing::debug!(%err, "failed to kill timed-out/cancelled insight child");
    }
    if let Err(err) = child.wait() {
        tracing::debug!(%err, "failed to reap timed-out/cancelled insight child");
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn mk_insight(id: &str, label: &str, path: &str) -> HiddenSpaceInsight {
        HiddenSpaceInsight {
            id: id.to_string(),
            label: label.to_string(),
            path: PathBuf::from(path),
            size_bytes: 1024 * 1024,
            hint: "hint".to_string(),
        }
    }

    #[test]
    fn classify_maps_every_known_hidden_space_insight_safely() {
        let cli_cases = [
            (
                "xcode_simulators",
                HiddenSpaceInsightAction::PruneUnavailableSimulators,
                "xcrun simctl delete unavailable",
            ),
            (
                "docker_data",
                HiddenSpaceInsightAction::DockerSystemPrune,
                "docker system prune -f",
            ),
            (
                "orbstack_data",
                HiddenSpaceInsightAction::OrbStackDockerPrune,
                "docker system prune -f",
            ),
            (
                "mise_installs",
                HiddenSpaceInsightAction::MisePrune,
                "mise prune --yes",
            ),
        ];
        for (id, expected_action, expected_cmd) in cli_cases {
            let ins = mk_insight(id, id, "/tmp/test");
            match classify_hidden_space_insight(&ins) {
                HiddenSpaceInsightGuidance::Actionable(plan) => {
                    assert_eq!(plan.action, expected_action);
                    assert_eq!(plan.command_display, expected_cmd);
                    assert!(!plan.uses_trash);
                    assert!(plan.action.is_cli_command());
                    assert!(!plan.impact_summary(Language::En).is_empty());
                    assert!(!plan.impact_summary(Language::Vi).is_empty());
                }
                other => panic!("expected actionable plan for {id}, got {other:?}"),
            }
        }

        for (id, expected_action, path) in [
            (
                "xcode_derived_data",
                HiddenSpaceInsightAction::TrashXcodeDerivedData,
                "/Users/dev/Library/Developer/Xcode/DerivedData",
            ),
            (
                "xcode_simulator_caches",
                HiddenSpaceInsightAction::TrashXcodeSimulatorCaches,
                "/Users/dev/Library/Developer/CoreSimulator/Caches",
            ),
        ] {
            let ins = mk_insight(id, id, path);
            match classify_hidden_space_insight(&ins) {
                HiddenSpaceInsightGuidance::Actionable(plan) => {
                    assert_eq!(plan.action, expected_action);
                    assert!(plan.uses_trash);
                    assert!(!plan.action.is_cli_command());
                    assert_eq!(plan.command_display, format!("Move to Trash: {path}"));
                    assert!(!plan.impact_summary(Language::En).is_empty());
                    assert!(!plan.impact_summary(Language::Vi).is_empty());
                }
                other => panic!("expected actionable trash plan for {id}, got {other:?}"),
            }
        }

        let dl = mk_insight(
            "old_downloads_90d",
            "Old Downloads (90d+)",
            "/Users/dev/Downloads",
        );
        assert_eq!(
            classify_hidden_space_insight(&dl),
            HiddenSpaceInsightGuidance::ReviewInLargeOld {
                path: PathBuf::from("/Users/dev/Downloads"),
                min_age_days: 90,
            }
        );

        for manual_id in [
            "ios_backups",
            "steam_library",
            "orbstack_state",
            "unknown_kind",
        ] {
            let ins = mk_insight(manual_id, manual_id, "/tmp/manual");
            assert!(matches!(
                classify_hidden_space_insight(&ins),
                HiddenSpaceInsightGuidance::ManualOnly { .. }
            ));
        }
    }

    #[test]
    fn allowlisted_command_specs_never_use_shell_wrappers() {
        for action in HiddenSpaceInsightAction::ALL {
            if let Some((program, args)) = action.command_spec() {
                assert!(!program.is_empty());
                assert!(!["sh", "bash", "zsh", "cmd", "powershell"].contains(&program));
                assert!(!args.iter().any(|a| *a == "-c" || *a == "/C"));
            }
        }
    }

    #[test]
    fn parse_cli_reclaimed_bytes_does_not_double_count_or_concat_adjacent_numbers() {
        assert_eq!(
            parse_generic_reclaimed_bytes("mise removed 2 150MB"),
            Some(150_000_000)
        );
        assert_eq!(
            parse_generic_reclaimed_bytes("removed 100 MB (100000000 bytes)"),
            Some(100_000_000)
        );
        assert_eq!(parse_generic_reclaimed_bytes("removed 2 m"), None);
    }

    #[test]
    fn parse_cli_reclaimed_bytes_parses_docker_orbstack_and_mise_outputs() {
        assert_eq!(
            parse_cli_reclaimed_bytes(
                HiddenSpaceInsightAction::DockerSystemPrune,
                "Deleted Containers:\nabc\nTotal reclaimed space: 1.5GB\n",
                ""
            ),
            1_500_000_000
        );
        assert_eq!(
            parse_cli_reclaimed_bytes(
                HiddenSpaceInsightAction::OrbStackDockerPrune,
                "Total reclaimed space: 256.5MiB\n",
                ""
            ),
            (256.5 * 1024.0 * 1024.0_f64).round() as u64
        );
        assert_eq!(
            parse_cli_reclaimed_bytes(
                HiddenSpaceInsightAction::DockerSystemPrune,
                "Total reclaimed space: 0B\n",
                ""
            ),
            0
        );
        assert_eq!(
            parse_cli_reclaimed_bytes(
                HiddenSpaceInsightAction::MisePrune,
                "mise removed node@18.0.0 (freed 140MB)\n",
                ""
            ),
            140_000_000
        );
    }

    #[cfg(unix)]
    #[test]
    fn bounded_command_capture_records_stdout_stderr_and_missing_binary() {
        let cancel = CancellationToken::new();

        let ok = run_bounded_command_captured(
            "echo",
            &["broomie-insight-ok"],
            Duration::from_secs(5),
            &cancel,
        )
        .expect("echo runs");
        assert!(ok.succeeded);
        assert_eq!(ok.exit_code, Some(0));
        assert_eq!(ok.stdout, "broomie-insight-ok");
        assert!(ok.stderr.is_empty());

        let fail = run_bounded_command_captured(
            "ls",
            &["/nonexistent-broomie-insight-probe-xyz-9999"],
            Duration::from_secs(5),
            &cancel,
        )
        .expect("ls runs");
        assert!(!fail.succeeded);
        assert_ne!(fail.exit_code, Some(0));
        assert!(!fail.stderr.is_empty());

        let missing = run_bounded_command_captured(
            "nonexistent-broomie-tool-xyz-9999",
            &["--help"],
            Duration::from_secs(5),
            &cancel,
        )
        .expect("missing binary returns structured capture");
        assert!(!missing.succeeded);
        assert_eq!(missing.exit_code, None);
        assert!(
            missing
                .spawn_or_timeout_error
                .as_deref()
                .is_some_and(|m| m.contains("not found in PATH"))
        );
    }

    fn test_profile() -> broomie_platform::PlatformProfile {
        broomie_platform::PlatformProfile {
            os: broomie_platform::OsKind::Linux(broomie_platform::LinuxDistro::Arch),
            arch: "x86_64".to_string(),
            hostname: "hidden-insights-test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: broomie_platform::PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        }
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn execute_trash_insight_handles_missing_dir_active_process_and_cancel() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let paths = StandardPaths::for_home(home.clone());
        let guard = SafetyGuard::new(&paths, broomie_platform::PrivilegeLevel::User);
        let cancel = CancellationToken::new();

        // 1. Missing target directory yields non-fatal structured failure result.
        let idle_proc = broomie_platform::MockProcessBackend::default();
        let missing = execute_hidden_space_insight_action(
            "xcode_derived_data".to_string(),
            HiddenSpaceInsightAction::TrashXcodeDerivedData,
            &paths,
            &guard,
            &idle_proc,
            None,
            &cancel,
        )
        .expect("missing dir returns structured result");
        assert!(!missing.succeeded);
        assert!(
            missing
                .error
                .as_deref()
                .is_some_and(|msg| msg.contains("does not exist"))
        );

        // 2. Active Xcode process must block trashing DerivedData and keep payload intact.
        let derived = home.join("Library/Developer/Xcode/DerivedData");
        std::fs::create_dir_all(&derived).expect("mkdir DerivedData");
        let artifact = derived.join("BuildArtifact.bin");
        std::fs::write(&artifact, vec![42u8; 64]).expect("write artifact");

        let active_xcode = broomie_platform::MockProcessBackend::new(
            vec![broomie_platform::ProcessInfo {
                pid: 4242,
                ppid: Some(1),
                pgid: Some(4242),
                name: "Xcode".to_string(),
                cmd: vec!["/Applications/Xcode.app/Contents/MacOS/Xcode".to_string()],
                exe: None,
                cwd: None,
                status: broomie_platform::ProcessStatus::Running,
                cpu_percent: 4.0,
                memory_bytes: 1024 * 1024,
                written_bytes: 0,
                start_time_secs: 100,
                run_time_secs: 20,
                listening_ports: Vec::new(),
            }],
            9999,
        );

        let blocked = execute_hidden_space_insight_action(
            "xcode_derived_data".to_string(),
            HiddenSpaceInsightAction::TrashXcodeDerivedData,
            &paths,
            &guard,
            &active_xcode,
            None,
            &cancel,
        )
        .expect("active process skip returns structured result");
        assert!(!blocked.succeeded);
        assert_eq!(blocked.reclaimed_bytes, 0);
        assert!(blocked.error.is_some());
        assert!(
            artifact.exists(),
            "DerivedData artifact must stay untouched"
        );

        // 3. Pre-cancelled token aborts cleanly before any filesystem/command work.
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let err = execute_hidden_space_insight_action(
            "docker_data".to_string(),
            HiddenSpaceInsightAction::DockerSystemPrune,
            &paths,
            &guard,
            &idle_proc,
            None,
            &cancelled,
        )
        .expect_err("cancelled token should fail with Cancelled");
        assert!(matches!(err, BroomieError::Cancelled));
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::expect_used)]
    fn execute_trash_insight_rejects_symlink_escape_via_safety_guard() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let xcode_parent = home.join("Library/Developer/Xcode");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&xcode_parent).expect("mkdir Xcode");
        std::fs::create_dir_all(&outside).expect("mkdir outside");

        let keep_file = outside.join("keep.txt");
        std::fs::write(&keep_file, b"important").expect("write outside file");
        let escaping_derived = xcode_parent.join("DerivedData");
        symlink(&outside, &escaping_derived).expect("symlink DerivedData -> outside");

        let paths = StandardPaths::for_home(home);
        let guard = SafetyGuard::new(&paths, broomie_platform::PrivilegeLevel::User);
        let idle_proc = broomie_platform::MockProcessBackend::default();
        let cancel = CancellationToken::new();

        let err = execute_hidden_space_insight_action(
            "xcode_derived_data".to_string(),
            HiddenSpaceInsightAction::TrashXcodeDerivedData,
            &paths,
            &guard,
            &idle_proc,
            None,
            &cancel,
        )
        .expect_err("symlink escape must fail safety guard");
        assert!(matches!(err, BroomieError::SafetyViolation(_)));
        assert!(keep_file.exists());
    }

    #[tokio::test]
    #[allow(clippy::expect_used)]
    async fn core_backends_dispatch_run_hidden_space_insight_cleanup() {
        use crate::config::BroomieConfig;
        use crate::engine::RealCoreBackend;
        use crate::{CoreBackend, CoreCommand, CoreEvent, MockCoreBackend};
        use std::sync::Arc;
        use tokio::sync::mpsc;

        // 1. RealCoreBackend rejects cleanup when read_only = true.
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().join("home"));
        std::fs::create_dir_all(&paths.home).expect("mkdir home");
        let ro_backend =
            RealCoreBackend::with_context(test_profile(), paths, BroomieConfig::default(), None)
                .expect("construct RealCoreBackend")
                .with_read_only(true);
        let (tx, _rx) = mpsc::channel(16);
        let err = ro_backend
            .execute(
                CoreCommand::RunHiddenSpaceInsightCleanup {
                    insight_id: "docker_data".to_string(),
                    action: HiddenSpaceInsightAction::DockerSystemPrune,
                },
                tx,
                CancellationToken::new(),
            )
            .await
            .expect_err("read-only backend must reject cleanup command");
        assert!(err.to_string().contains("read-only"));

        // 2. RealCoreBackend rejects active Simulator process via SafetyGuard.
        let sim_tmp = tempfile::TempDir::new().expect("sim tempdir");
        let sim_home = sim_tmp.path().join("home");
        let sim_caches = sim_home.join("Library/Developer/CoreSimulator/Caches");
        std::fs::create_dir_all(&sim_caches).expect("mkdir CoreSimulator Caches");
        std::fs::write(sim_caches.join("cache.dat"), b"1234").expect("write cache");
        let sim_proc = Arc::new(broomie_platform::MockProcessBackend::new(
            vec![broomie_platform::ProcessInfo {
                pid: 5151,
                ppid: Some(1),
                pgid: Some(5151),
                name: "Simulator".to_string(),
                cmd: vec!["Simulator".to_string()],
                exe: None,
                cwd: None,
                status: broomie_platform::ProcessStatus::Running,
                cpu_percent: 2.0,
                memory_bytes: 1024,
                written_bytes: 0,
                start_time_secs: 10,
                run_time_secs: 10,
                listening_ports: Vec::new(),
            }],
            9999,
        ));
        let real_backend = RealCoreBackend::with_context(
            test_profile(),
            StandardPaths::for_home(sim_home),
            BroomieConfig::default(),
            None,
        )
        .expect("construct RealCoreBackend")
        .with_process_backends(
            Arc::clone(&sim_proc) as Arc<dyn ProcessInspector>,
            sim_proc as Arc<dyn broomie_platform::ProcessSignaler>,
        );
        let (tx, mut rx) = mpsc::channel(16);
        real_backend
            .execute(
                CoreCommand::RunHiddenSpaceInsightCleanup {
                    insight_id: "xcode_simulator_caches".to_string(),
                    action: HiddenSpaceInsightAction::TrashXcodeSimulatorCaches,
                },
                tx,
                CancellationToken::new(),
            )
            .await
            .expect("command returns structured failure event");
        let mut events = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            events.push(ev);
        }
        assert!(matches!(
            events.as_slice(),
            [CoreEvent::HiddenSpaceInsightCleaned(res)]
                if !res.succeeded
                    && res.action == HiddenSpaceInsightAction::TrashXcodeSimulatorCaches
                    && res.error.is_some()
        ));

        // 3. MockCoreBackend handles every allowlisted action variant.
        let mock = MockCoreBackend::new();
        for action in HiddenSpaceInsightAction::ALL {
            let (tx, mut rx) = mpsc::channel(16);
            mock.execute(
                CoreCommand::RunHiddenSpaceInsightCleanup {
                    insight_id: action.insight_id().to_string(),
                    action,
                },
                tx,
                CancellationToken::new(),
            )
            .await
            .expect("mock backend succeeds");
            let ev = rx.try_recv().expect("event emitted");
            match ev {
                CoreEvent::HiddenSpaceInsightCleaned(res) => {
                    assert!(res.succeeded);
                    assert_eq!(res.insight_id, action.insight_id());
                    assert_eq!(res.action, action);
                }
                other => panic!("unexpected event from MockCoreBackend: {other:?}"),
            }
        }
    }
}
