use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use broomie_platform::{ProcessInfo, is_cloud_placeholder_metadata};
use broomie_storage::AgentFlightSessionRecord;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::agents::tree::{AgentNode, AgentTreeSnapshot};
use crate::error::MonitorError;

/// Default maximum files captured per `flight_vault` CoW checkpoint.
pub const FLIGHT_MAX_CHECKPOINT_FILES: usize = 256;

/// Default maximum logical bytes captured per `flight_vault` CoW checkpoint (512 MiB).
pub const FLIGHT_MAX_CHECKPOINT_BYTES: u64 = 512 * 1024 * 1024;

/// Dedicated isolated `flight_vault` capacity budget (2 GiB) so user Recovery Vault
/// entries and quotas are never evicted by agent checkpoints.
pub const FLIGHT_VAULT_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Retention period (days) for `flight_vault` checkpoints.
pub const FLIGHT_VAULT_RETENTION_DAYS: i64 = 7;

const MAX_CHECKPOINT_WALK_DEPTH: usize = 12;

/// Canonical CLI flags indicating high-autonomy / unguarded execution.
pub const HIGH_AUTONOMY_FLAGS: &[&str] = &[
    "--dangerously-skip-permissions",
    "--full-auto",
    "--yolo",
    "--auto-approve",
    "--trust-all",
    "--approval-mode=full-auto",
    "--ask-for-approval=never",
];

const EXCLUDED_CHECKPOINT_DIR_NAMES: &[&str] = &[
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".turbo",
    ".parcel-cache",
    "flight_vault",
];

/// Detected high-autonomy coding agent instance from [`AgentTreeSnapshot`] + live [`ProcessInfo`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HighAutonomyAgentMatch {
    /// Root agent process ID.
    pub pid: u32,
    /// Process start timestamp in Unix epoch seconds (PID-reuse validation).
    pub start_time_secs: u64,
    /// Matched coding agent harness identifier (e.g. `"claude"`, `"codex"`).
    pub harness_id: String,
    /// Process name.
    pub process_name: String,
    /// Working directory of the agent session, if known.
    pub cwd: Option<PathBuf>,
    /// Canonical list of detected high-autonomy flags.
    pub autonomy_flags: Vec<String>,
    /// All descendant PIDs belonging to this agent's subtree (including `pid`).
    pub subtree_pids: Vec<u32>,
}

/// Candidate regular file eligible for CoW checkpointing into `flight_vault`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlightCandidateFile {
    /// Canonicalized file path inside `cwd`.
    pub path: PathBuf,
    /// Logical file size in bytes.
    pub size_bytes: u64,
}

/// Result of scanning a workspace directory for bounded `flight_vault` checkpoint candidates.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlightCheckpointCandidates {
    /// Canonicalized workspace root directory.
    pub canonical_cwd: PathBuf,
    /// Bounded list of non-symlink regular files (`<= max_files`, `<= max_total_bytes`).
    pub files: Vec<FlightCandidateFile>,
    /// Total logical bytes across `files`.
    pub total_bytes: u64,
    /// `true` if traversal stopped early due to file count or byte cap.
    pub truncated_by_limits: bool,
    /// Number of symlinks skipped.
    pub skipped_symlinks: usize,
    /// Number of excluded directories (e.g. `.git/objects`, `node_modules`, `target`) skipped.
    pub skipped_excluded_dirs: usize,
    /// Number of cloud placeholder files skipped.
    pub skipped_cloud_placeholders: usize,
}

/// Complete checkpoint specification handed from `broomie-monitor` to `broomie-core`
/// for isolated `flight_vault` CoW protection and Rewind tracking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlightCheckpointSpec {
    /// Deterministic/unique session identifier.
    pub session_id: String,
    /// Agent root process ID.
    pub pid: u32,
    /// Agent start timestamp in Unix epoch seconds.
    pub start_time_secs: u64,
    /// Agent harness identifier.
    pub harness_id: String,
    /// Detected high-autonomy flags.
    pub autonomy_flags: Vec<String>,
    /// Canonicalized workspace root directory.
    pub cwd: PathBuf,
    /// Bounded candidate files to protect in `flight_vault`.
    pub candidates: FlightCheckpointCandidates,
    /// Timestamp when the checkpoint specification was constructed.
    pub created_at: DateTime<Utc>,
}

/// Qualitative blast-radius severity tier for a flight session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlightRiskLevel {
    Low,
    Moderate,
    High,
    Critical,
}

/// Single correlated telemetry milestone inside a flight session timeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlightTimelineEvent {
    /// UTC timestamp of the observation.
    pub timestamp: DateTime<Utc>,
    /// Category (`"autonomy_start"`, `"checkpoint"`, `"disk_write"`, `"network_egress"`, `"rewind"`).
    pub kind: String,
    /// Human-readable summary of the event.
    pub detail: String,
    /// Associated token count at this point, if any.
    pub tokens: Option<u64>,
    /// Associated disk write bytes, if any.
    pub bytes_delta: Option<u64>,
}

/// Correlated blast-radius assessment combining token/USD burn, disk write delta,
/// outbound sockets, and mutated file count.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlightBlastRadius {
    /// Flight session identifier.
    pub session_id: String,
    /// Root agent PID.
    pub pid: u32,
    /// Harness identifier.
    pub harness_id: String,
    /// Detected high-autonomy CLI flags.
    pub autonomy_flags: Vec<String>,
    /// Canonical workspace working directory, if any.
    pub cwd: Option<PathBuf>,
    /// Cumulative tokens burned during the session.
    pub total_tokens: u64,
    /// Estimated USD cost accrued during the session.
    pub estimated_usd: f64,
    /// Cumulative bytes written to disk by the agent subtree.
    pub disk_written_bytes: u64,
    /// Number of outbound network sockets observed for the subtree.
    pub outbound_sockets: u64,
    /// Number of distinct workspace files mutated compared to baseline.
    pub files_mutated: u64,
    /// Composite blast-radius score (`[Token/USD burn] × [Disk write delta] × [Outbound sockets] × [Files mutated]`).
    pub blast_score: f64,
    /// Assigned risk tier.
    pub risk_level: FlightRiskLevel,
    /// Human-readable blast-radius explanation.
    pub summary: String,
    /// Correlated timeline events.
    pub timeline_events: Vec<FlightTimelineEvent>,
}

/// Scans a command-line argument vector for high-autonomy / unguarded execution flags.
pub fn detect_high_autonomy_flags(cmd: &[String]) -> Vec<String> {
    let mut found = BTreeSet::new();
    let mut iter = cmd.iter().peekable();
    while let Some(raw_arg) = iter.next() {
        let lower = raw_arg.trim().to_ascii_lowercase();
        if lower.is_empty() {
            continue;
        }
        for &flag in HIGH_AUTONOMY_FLAGS {
            if lower == flag {
                found.insert(flag.to_string());
            }
        }
        if lower == "--approval-mode"
            && let Some(next) = iter.peek()
            && next.trim().eq_ignore_ascii_case("full-auto")
        {
            found.insert("--approval-mode=full-auto".to_string());
        }
        if lower == "--ask-for-approval"
            && let Some(next) = iter.peek()
            && next.trim().eq_ignore_ascii_case("never")
        {
            found.insert("--ask-for-approval=never".to_string());
        }
        if lower.strip_prefix("--approval-mode=") == Some("full-auto") {
            found.insert("--approval-mode=full-auto".to_string());
        }
        if lower.strip_prefix("--ask-for-approval=") == Some("never") {
            found.insert("--ask-for-approval=never".to_string());
        }
    }
    found.into_iter().collect()
}

/// Identifies all coding agents in `snapshot` running with high-autonomy flags in `procs`.
pub fn detect_high_autonomy_agents(
    snapshot: &AgentTreeSnapshot,
    procs: &[ProcessInfo],
) -> Vec<HighAutonomyAgentMatch> {
    let proc_by_pid: HashMap<u32, &ProcessInfo> = procs.iter().map(|p| (p.pid, p)).collect();
    let mut matches = Vec::new();
    let mut seen_pids = HashSet::new();

    for root in &snapshot.roots {
        collect_high_autonomy_from_node(root, &proc_by_pid, &mut seen_pids, &mut matches);
    }

    matches.sort_by_key(|m| m.pid);
    matches
}

fn collect_high_autonomy_from_node(
    node: &AgentNode,
    proc_by_pid: &HashMap<u32, &ProcessInfo>,
    seen_pids: &mut HashSet<u32>,
    out: &mut Vec<HighAutonomyAgentMatch>,
) {
    if let Some(proc) = proc_by_pid.get(&node.pid) {
        let flags = detect_high_autonomy_flags(&proc.cmd);
        if !flags.is_empty() && seen_pids.insert(node.pid) {
            let mut subtree_pids = Vec::new();
            gather_subtree_pids(node, &mut subtree_pids);
            out.push(HighAutonomyAgentMatch {
                pid: node.pid,
                start_time_secs: node.start_time_secs.max(proc.start_time_secs),
                harness_id: node.harness_id.clone(),
                process_name: node.name.clone(),
                cwd: node.cwd.clone().or_else(|| proc.cwd.clone()),
                autonomy_flags: flags,
                subtree_pids,
            });
        }
    }
    for child in &node.children {
        collect_high_autonomy_from_node(child, proc_by_pid, seen_pids, out);
    }
}

fn gather_subtree_pids(node: &AgentNode, out: &mut Vec<u32>) {
    out.push(node.pid);
    for child in &node.children {
        gather_subtree_pids(child, out);
    }
}

/// Collects bounded candidate files under `cwd` for `flight_vault` CoW checkpointing.
///
/// Strictly enforces:
/// - `<= max_files` (typically [`FLIGHT_MAX_CHECKPOINT_FILES`] = 256)
/// - `<= max_total_bytes` (typically [`FLIGHT_MAX_CHECKPOINT_BYTES`] = 512 MiB)
/// - Skips `.git/objects`, `.git/lfs`, `node_modules`, `target`, `.venv`, symlinks, and cloud placeholders.
pub fn collect_flight_checkpoint_candidates(
    cwd: &Path,
    max_files: usize,
    max_total_bytes: u64,
) -> Result<FlightCheckpointCandidates, MonitorError> {
    let meta = std::fs::symlink_metadata(cwd)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(MonitorError::InvalidAction(format!(
            "flight checkpoint cwd '{}' must be a regular non-symlink directory",
            cwd.display()
        )));
    }
    let canonical_cwd = std::fs::canonicalize(cwd)?;

    let mut result = FlightCheckpointCandidates {
        canonical_cwd: canonical_cwd.clone(),
        ..Default::default()
    };

    if max_files == 0 || max_total_bytes == 0 {
        result.truncated_by_limits = true;
        return Ok(result);
    }

    // Breadth-first traversal so root/source files are prioritized ahead of deep subdirectories.
    let mut queue = std::collections::VecDeque::new();
    queue.push_back((canonical_cwd.clone(), 0_usize));

    while let Some((dir, depth)) = queue.pop_front() {
        if result.files.len() >= max_files {
            result.truncated_by_limits = true;
            break;
        }
        if depth > MAX_CHECKPOINT_WALK_DEPTH {
            continue;
        }

        let Ok(read_dir) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<PathBuf> = read_dir.flatten().map(|e| e.path()).collect();
        entries.sort();

        for path in entries {
            let Ok(entry_meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if entry_meta.file_type().is_symlink() {
                result.skipped_symlinks += 1;
                continue;
            }
            if is_cloud_placeholder_metadata(&entry_meta) {
                result.skipped_cloud_placeholders += 1;
                continue;
            }

            if entry_meta.is_dir() {
                if is_excluded_checkpoint_dir(&path, &canonical_cwd) {
                    result.skipped_excluded_dirs += 1;
                    continue;
                }
                queue.push_back((path, depth + 1));
                continue;
            }

            if !entry_meta.is_file() {
                continue;
            }

            let file_size = entry_meta.len();
            if result.files.len() >= max_files {
                result.truncated_by_limits = true;
                break;
            }
            if result.total_bytes.saturating_add(file_size) > max_total_bytes {
                result.truncated_by_limits = true;
                continue;
            }

            result.total_bytes = result.total_bytes.saturating_add(file_size);
            result.files.push(FlightCandidateFile {
                path,
                size_bytes: file_size,
            });
        }
    }

    Ok(result)
}

fn is_excluded_checkpoint_dir(dir: &Path, canonical_cwd: &Path) -> bool {
    let Some(name) = dir.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    if EXCLUDED_CHECKPOINT_DIR_NAMES.contains(&name) {
        return true;
    }
    if let Ok(rel) = dir.strip_prefix(canonical_cwd) {
        let norm = rel.to_string_lossy().replace('\\', "/");
        if norm == ".git/objects"
            || norm.starts_with(".git/objects/")
            || norm == ".git/lfs"
            || norm.starts_with(".git/lfs/")
        {
            return true;
        }
    }
    false
}

/// Builds a [`FlightCheckpointSpec`] with default 256-file / 512 MiB bounds for a high-autonomy agent.
pub fn build_flight_checkpoint_spec(
    matched: &HighAutonomyAgentMatch,
    session_id: impl Into<String>,
) -> Result<FlightCheckpointSpec, MonitorError> {
    let Some(ref cwd) = matched.cwd else {
        return Err(MonitorError::InvalidAction(format!(
            "high-autonomy agent PID {} ({}) has no inspectable cwd",
            matched.pid, matched.harness_id
        )));
    };

    let candidates = collect_flight_checkpoint_candidates(
        cwd,
        FLIGHT_MAX_CHECKPOINT_FILES,
        FLIGHT_MAX_CHECKPOINT_BYTES,
    )?;

    Ok(FlightCheckpointSpec {
        session_id: session_id.into(),
        pid: matched.pid,
        start_time_secs: matched.start_time_secs,
        harness_id: matched.harness_id.clone(),
        autonomy_flags: matched.autonomy_flags.clone(),
        cwd: candidates.canonical_cwd.clone(),
        candidates,
        created_at: Utc::now(),
    })
}

/// Inputs required to correlate a flight session's multi-axis blast radius.
#[derive(Debug, Clone)]
pub struct FlightBlastRadiusInput {
    pub session_id: String,
    pub pid: u32,
    pub harness_id: String,
    pub autonomy_flags: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub total_tokens: u64,
    pub estimated_usd: f64,
    pub disk_written_bytes: u64,
    pub outbound_sockets: u64,
    pub files_mutated: u64,
    pub existing_timeline: Vec<FlightTimelineEvent>,
    pub now: DateTime<Utc>,
}

/// Correlates `[Token/USD burn] × [Disk write delta] × [Outbound sockets] × [Files mutated]`
/// into a [`FlightBlastRadius`] assessment with risk classification and timeline summary.
pub fn compute_flight_blast_radius(input: &FlightBlastRadiusInput) -> FlightBlastRadius {
    // Normalize each dimension around 1.0+ baseline so zero in one dimension doesn't mask severe activity in others,
    // while simultaneous spikes across dimensions multiply into High/Critical scores.
    let burn_factor = 1.0 + (input.estimated_usd / 0.50) + (input.total_tokens as f64 / 100_000.0);
    let disk_mib = input.disk_written_bytes as f64 / (1024.0 * 1024.0);
    let disk_factor = 1.0 + (disk_mib / 25.0);
    let net_factor = 1.0 + (input.outbound_sockets as f64 * 0.5);
    let file_factor = 1.0 + (input.files_mutated as f64 / 5.0);

    let blast_score = (burn_factor * disk_factor * net_factor * file_factor) - 1.0;

    let risk_level = if blast_score >= 40.0
        || input.files_mutated >= 50
        || disk_mib >= 500.0
        || input.estimated_usd >= 10.0
    {
        FlightRiskLevel::Critical
    } else if blast_score >= 12.0
        || input.files_mutated >= 15
        || disk_mib >= 100.0
        || input.estimated_usd >= 2.5
    {
        FlightRiskLevel::High
    } else if blast_score >= 3.0
        || input.files_mutated >= 3
        || disk_mib >= 10.0
        || input.outbound_sockets > 0
    {
        FlightRiskLevel::Moderate
    } else {
        FlightRiskLevel::Low
    };

    let summary = format!(
        "{} (PID {}, flags [{}]): {} tok (${:.2}) · {:.1} MiB written · {} outbound sockets · {} files mutated (score {:.1})",
        input.harness_id,
        input.pid,
        input.autonomy_flags.join(", "),
        input.total_tokens,
        input.estimated_usd,
        disk_mib,
        input.outbound_sockets,
        input.files_mutated,
        blast_score,
    );

    let mut timeline_events = input.existing_timeline.clone();
    if timeline_events.is_empty() {
        timeline_events.push(FlightTimelineEvent {
            timestamp: input.now,
            kind: "blast_radius_sample".to_string(),
            detail: summary.clone(),
            tokens: Some(input.total_tokens),
            bytes_delta: Some(input.disk_written_bytes),
        });
    }

    FlightBlastRadius {
        session_id: input.session_id.clone(),
        pid: input.pid,
        harness_id: input.harness_id.clone(),
        autonomy_flags: input.autonomy_flags.clone(),
        cwd: input.cwd.clone(),
        total_tokens: input.total_tokens,
        estimated_usd: input.estimated_usd,
        disk_written_bytes: input.disk_written_bytes,
        outbound_sockets: input.outbound_sockets,
        files_mutated: input.files_mutated,
        blast_score,
        risk_level,
        summary,
        timeline_events,
    }
}

/// Converts a [`FlightBlastRadius`] and serialized checkpoint JSON into a storage
/// [`AgentFlightSessionRecord`] ready for `StorageDb::upsert_agent_flight_session`.
pub fn build_flight_session_record(
    blast: &FlightBlastRadius,
    started_at: DateTime<Utc>,
    ended_at: Option<DateTime<Utc>>,
    status: impl Into<String>,
    checkpoint_json: impl Into<String>,
) -> Result<AgentFlightSessionRecord, MonitorError> {
    Ok(AgentFlightSessionRecord {
        session_id: blast.session_id.clone(),
        pid: blast.pid,
        harness_id: blast.harness_id.clone(),
        autonomy_flags_json: serde_json::to_string(&blast.autonomy_flags)?,
        cwd: blast.cwd.as_ref().map(|p| p.to_string_lossy().into_owned()),
        started_at,
        ended_at,
        status: status.into(),
        checkpoint_json: checkpoint_json.into(),
        total_tokens: blast.total_tokens,
        estimated_usd: blast.estimated_usd,
        disk_written_bytes: blast.disk_written_bytes,
        outbound_sockets: blast.outbound_sockets,
        files_mutated: blast.files_mutated,
        timeline_json: serde_json::to_string(&blast.timeline_events)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mon17_flag_prefix_rejects_malformed_approval_values() {
        let bad = vec![
            "codex".to_string(),
            "--approval-mode=a-full-auto".to_string(),
            "--ask-for-approval=s-never".to_string(),
        ];
        assert!(detect_high_autonomy_flags(&bad).is_empty());

        let good = vec![
            "codex".to_string(),
            "--approval-mode=full-auto".to_string(),
            "--ask-for-approval=never".to_string(),
        ];
        assert_eq!(
            detect_high_autonomy_flags(&good),
            vec![
                "--approval-mode=full-auto".to_string(),
                "--ask-for-approval=never".to_string(),
            ]
        );
    }
}
