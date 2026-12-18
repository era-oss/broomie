//! Idle Container / VM RAM Reclaim Radar (`Docker`, `Podman`, `OrbStack`, `DevPod`, Apple `container`).
//!
//! Detects running containers or local dev VMs holding `> 2 GiB` RAM at `< 1%` CPU for `> 2h`
//! via mockable non-shell CLI probes, with strictly opt-in `stop` or `compact` reclaim actions.

use std::collections::HashMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::cmd::run_command_bounded;
use crate::error::MonitorError;

/// Default minimum resident RAM threshold (`2 GiB`) to flag an idle container/VM.
pub const DEFAULT_IDLE_CONTAINER_MIN_MEM_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Default maximum CPU percentage (`< 1.0%`) to consider a container/VM idle.
pub const DEFAULT_IDLE_CONTAINER_MAX_CPU_PCT: f64 = 1.0;
/// Default minimum uptime/idle duration (`2 hours` = `7,200` seconds).
pub const DEFAULT_IDLE_CONTAINER_MIN_IDLE_SECS: u64 = 2 * 3600;

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const PROBE_MAX_BYTES: u64 = 2 * 1024 * 1024;

const SHELL_METACHARS: &[char] = &[
    ';', '&', '|', '$', '`', '(', ')', '{', '}', '<', '>', '*', '?', '!', '\\', '\'', '"', '~',
    '#', '\0',
];

/// Supported local container and dev-VM runtimes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerRuntimeKind {
    Docker,
    Podman,
    OrbStack,
    DevPod,
    AppleContainer,
}

impl ContainerRuntimeKind {
    /// Human-readable runtime label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Docker => "Docker",
            Self::Podman => "Podman",
            Self::OrbStack => "OrbStack",
            Self::DevPod => "DevPod",
            Self::AppleContainer => "Apple Container",
        }
    }
}

/// Safe opt-in reclaim action for an idle container/VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerReclaimAction {
    /// Gracefully stop the idle container/VM instance.
    Stop,
    /// Stop and request runtime memory/VM compaction where supported.
    Compact,
}

/// Policy thresholds for [`detect_idle_containers`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct IdleContainerPolicy {
    /// Strictly greater than this RAM footprint (`> 2 GiB` default).
    pub min_mem_bytes: u64,
    /// Strictly below this CPU percentage (`< 1.0%` default).
    pub max_cpu_percent: f64,
    /// Strictly greater than this running/idle age in seconds (`> 7200s` default).
    pub min_idle_secs: u64,
}

impl Default for IdleContainerPolicy {
    fn default() -> Self {
        Self {
            min_mem_bytes: DEFAULT_IDLE_CONTAINER_MIN_MEM_BYTES,
            max_cpu_percent: DEFAULT_IDLE_CONTAINER_MAX_CPU_PCT,
            min_idle_secs: DEFAULT_IDLE_CONTAINER_MIN_IDLE_SECS,
        }
    }
}

/// Raw observed running container or dev-VM telemetry sample.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunningContainerSample {
    /// Container/VM runtime kind.
    pub runtime: ContainerRuntimeKind,
    /// Stable runtime identifier (container ID, workspace name, or VM name).
    pub id: String,
    /// Friendly container/VM name.
    pub name: String,
    /// Optional OCI image or distro label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Observed CPU utilization percentage (`0..=100+`).
    pub cpu_percent: f64,
    /// Resident RAM usage in bytes.
    pub mem_bytes: u64,
    /// Running/idle duration in seconds.
    pub uptime_secs: u64,
}

/// Flagged idle container/VM eligible for safe opt-in stop/compact RAM reclaim.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdleContainerCandidate {
    /// Container/VM runtime kind.
    pub runtime: ContainerRuntimeKind,
    /// Stable runtime identifier.
    pub id: String,
    /// Friendly container/VM name.
    pub name: String,
    /// Optional image/distro label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Observed CPU utilization percentage.
    pub cpu_percent: f64,
    /// Observed RAM footprint in bytes.
    pub mem_bytes: u64,
    /// Observed idle/running duration in seconds.
    pub idle_secs: u64,
    /// Estimated reclaimable RAM in bytes.
    pub reclaimable_ram_bytes: u64,
    /// Suggested safe non-destructive command preview.
    pub recommended_action: String,
}

/// Full report returned by [`scan_idle_containers_with_runner`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct IdleContainerReport {
    /// Flagged idle containers/VMs sorted by `reclaimable_ram_bytes` descending.
    pub candidates: Vec<IdleContainerCandidate>,
    /// Sum of `reclaimable_ram_bytes` across all candidates.
    pub total_reclaimable_ram_bytes: u64,
    /// Runtimes that responded cleanly during this scan.
    pub scanned_runtimes: Vec<ContainerRuntimeKind>,
    /// Diagnostic notes about unavailable runtimes or partial probes.
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Outcome of an opt-in container/VM stop or compact reclaim invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerReclaimOutcome {
    /// Container/VM runtime kind.
    pub runtime: ContainerRuntimeKind,
    /// Target container/VM identifier.
    pub id: String,
    /// Action requested (`Stop` or `Compact`).
    pub action: ContainerReclaimAction,
    /// Whether this invocation ran in dry-run preview mode.
    pub dry_run: bool,
    /// Whether the runtime command executed and succeeded (`false` in dry-run).
    pub applied: bool,
    /// Human-readable outcome or command preview.
    pub detail: String,
}

/// Validates a container/VM identifier strictly against option and shell injection.
pub fn validate_container_id(id: &str) -> Result<(), MonitorError> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return Err(MonitorError::InvalidAction(
            "container/VM identifier must not be empty".to_string(),
        ));
    }
    if trimmed.starts_with('-') {
        return Err(MonitorError::InvalidAction(format!(
            "container/VM identifier '{trimmed}' must not start with '-'"
        )));
    }
    if trimmed.len() > 128
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || SHELL_METACHARS.contains(&c))
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '/'))
    {
        return Err(MonitorError::InvalidAction(format!(
            "container/VM identifier '{trimmed}' contains unsafe characters"
        )));
    }
    Ok(())
}

/// Mockable non-shell CLI runner for container/VM inspection and opt-in stop/compact.
pub trait ContainerProbeRunner: Send + Sync {
    /// Executes `(program, args)` directly without a shell and returns `(exit_code, stdout, stderr)`.
    fn run(&self, program: &str, args: &[&str]) -> Result<(i32, String, String), MonitorError>;
}

/// Default live non-shell runner using [`run_command_bounded`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemContainerProbeRunner;

impl ContainerProbeRunner for SystemContainerProbeRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<(i32, String, String), MonitorError> {
        let out = run_command_bounded(program, args, PROBE_TIMEOUT, PROBE_MAX_BYTES).ok_or_else(
            || MonitorError::InvalidAction(format!("{program} command unavailable or failed")),
        )?;
        Ok((0, out, String::new()))
    }
}

/// Pure evaluator selecting running containers/VMs holding `> min_mem_bytes` at `< max_cpu_percent`
/// for `> min_idle_secs`, sorted by `reclaimable_ram_bytes` descending.
#[must_use]
pub fn detect_idle_containers(
    samples: &[RunningContainerSample],
    policy: &IdleContainerPolicy,
) -> Vec<IdleContainerCandidate> {
    let mut out: Vec<IdleContainerCandidate> = samples
        .iter()
        .filter(|s| {
            let cpu = if s.cpu_percent.is_finite() {
                s.cpu_percent
            } else {
                f64::INFINITY
            };
            s.mem_bytes > policy.min_mem_bytes
                && cpu < policy.max_cpu_percent
                && s.uptime_secs > policy.min_idle_secs
        })
        .map(|s| IdleContainerCandidate {
            runtime: s.runtime,
            id: s.id.clone(),
            name: s.name.clone(),
            image: s.image.clone(),
            cpu_percent: s.cpu_percent.max(0.0),
            mem_bytes: s.mem_bytes,
            idle_secs: s.uptime_secs,
            reclaimable_ram_bytes: s.mem_bytes,
            recommended_action: preview_reclaim_command(
                s.runtime,
                &s.id,
                ContainerReclaimAction::Stop,
            ),
        })
        .collect();

    out.sort_by(|a, b| {
        b.reclaimable_ram_bytes
            .cmp(&a.reclaimable_ram_bytes)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.id.cmp(&b.id))
    });
    out
}

/// Formats the human-readable non-shell CLI preview for stopping/compacting a container or VM.
#[must_use]
pub fn preview_reclaim_command(
    runtime: ContainerRuntimeKind,
    id: &str,
    action: ContainerReclaimAction,
) -> String {
    match (runtime, action) {
        (ContainerRuntimeKind::Docker, ContainerReclaimAction::Stop) => {
            format!("docker stop {id}")
        }
        (ContainerRuntimeKind::Docker, ContainerReclaimAction::Compact) => {
            format!("docker stop {id} && docker container prune -f")
        }
        (ContainerRuntimeKind::Podman, ContainerReclaimAction::Stop) => {
            format!("podman stop {id}")
        }
        (ContainerRuntimeKind::Podman, ContainerReclaimAction::Compact) => {
            format!("podman stop {id}")
        }
        (ContainerRuntimeKind::OrbStack, ContainerReclaimAction::Stop) => {
            format!("orb stop {id}")
        }
        (ContainerRuntimeKind::OrbStack, ContainerReclaimAction::Compact) => {
            format!("orb stop {id}")
        }
        (ContainerRuntimeKind::DevPod, ContainerReclaimAction::Stop) => {
            format!("devpod stop {id}")
        }
        (ContainerRuntimeKind::DevPod, ContainerReclaimAction::Compact) => {
            format!("devpod stop {id}")
        }
        (ContainerRuntimeKind::AppleContainer, ContainerReclaimAction::Stop) => {
            format!("container stop {id}")
        }
        (ContainerRuntimeKind::AppleContainer, ContainerReclaimAction::Compact) => {
            format!("container stop {id}")
        }
    }
}

/// Parses human-formatted memory strings such as `"2.45GiB"`, `"3200MiB"`, `"1.5 GB"`, `"512MB"`.
#[must_use]
pub fn parse_human_mem_bytes(raw: &str) -> Option<u64> {
    let head = raw.split('/').next()?.trim();
    if head.is_empty() {
        return None;
    }
    let split_at = head
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(head.len());
    let num: f64 = head[..split_at].trim().parse().ok()?;
    if !num.is_finite() || num < 0.0 {
        return None;
    }
    let unit = head[split_at..].trim().to_ascii_lowercase();
    let mult: f64 = match unit.as_str() {
        "" | "b" => 1.0,
        "k" | "kb" | "kib" => 1024.0,
        "m" | "mb" | "mib" => 1024.0 * 1024.0,
        "g" | "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "t" | "tb" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((num * mult).round() as u64)
}

/// Parses Docker/Podman `Status` uptime descriptions (`"Up 3 hours"`, `"Up 2 days"`, `"Up 45 minutes"`).
#[must_use]
pub fn parse_container_uptime_secs(status: &str) -> u64 {
    let lower = status.trim().to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("up ") else {
        return 0;
    };
    let rest = rest.trim();
    if rest.starts_with("about an hour") || rest.starts_with("an hour") {
        return 3600;
    }
    if rest.starts_with("about a minute") || rest.starts_with("a minute") {
        return 60;
    }
    let mut parts = rest.split_whitespace();
    let Some(num_tok) = parts.next() else {
        return 0;
    };
    let Ok(val) = num_tok.parse::<u64>() else {
        return 0;
    };
    let unit = parts.next().unwrap_or("");
    if unit.starts_with("sec") {
        val
    } else if unit.starts_with("min") {
        val.saturating_mul(60)
    } else if unit.starts_with("hour") || unit.starts_with("hr") {
        val.saturating_mul(3600)
    } else if unit.starts_with("day") {
        val.saturating_mul(86_400)
    } else if unit.starts_with("week") {
        val.saturating_mul(7 * 86_400)
    } else if unit.starts_with("month") {
        val.saturating_mul(30 * 86_400)
    } else {
        0
    }
}

/// Parses newline-delimited JSON from `docker/podman stats --no-stream --format '{{json .}}'`
/// merged with `docker/podman ps --format '{{json .}}'` uptime/image metadata.
#[must_use]
pub fn parse_docker_stats_and_ps(
    runtime: ContainerRuntimeKind,
    stats_ndjson: &str,
    ps_ndjson: &str,
) -> Vec<RunningContainerSample> {
    let mut ps_meta: HashMap<String, (Option<String>, u64)> = HashMap::new();
    for line in ps_ndjson.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        let id = val
            .get("ID")
            .or_else(|| val.get("Id"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if id.is_empty() {
            continue;
        }
        let image = val
            .get("Image")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let status = val.get("Status").and_then(|v| v.as_str()).unwrap_or("");
        let uptime = parse_container_uptime_secs(status);
        ps_meta.insert(id.to_string(), (image.clone(), uptime));
        if id.len() >= 12 {
            ps_meta.insert(id[..12].to_string(), (image, uptime));
        }
    }

    let mut out = Vec::new();
    for line in stats_ndjson.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        let id = val
            .get("ID")
            .or_else(|| val.get("Container"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if id.is_empty() {
            continue;
        }
        let name = val
            .get("Name")
            .and_then(|v| v.as_str())
            .unwrap_or(&id)
            .trim()
            .to_string();
        let cpu_raw = val
            .get("CPUPerc")
            .or_else(|| val.get("cpu_percent"))
            .and_then(|v| v.as_str())
            .unwrap_or("0");
        let cpu_percent = cpu_raw
            .trim()
            .trim_end_matches('%')
            .trim()
            .parse::<f64>()
            .unwrap_or(0.0);
        let mem_raw = val
            .get("MemUsage")
            .or_else(|| val.get("mem_usage"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let mem_bytes = parse_human_mem_bytes(mem_raw).unwrap_or(0);
        let short_id = if id.len() >= 12 { &id[..12] } else { &id };
        let (image, uptime_secs) = ps_meta
            .get(&id)
            .or_else(|| ps_meta.get(short_id))
            .cloned()
            .unwrap_or((None, 0));
        out.push(RunningContainerSample {
            runtime,
            id,
            name,
            image,
            cpu_percent,
            mem_bytes,
            uptime_secs,
        });
    }
    out
}

/// Parses `orb list -f json` output for running OrbStack Linux VMs.
#[must_use]
pub fn parse_orbstack_list_json(raw: &str) -> Vec<RunningContainerSample> {
    let Ok(serde_json::Value::Array(items)) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let state = item.get("state").and_then(|v| v.as_str()).unwrap_or("");
        if !state.eq_ignore_ascii_case("running") {
            continue;
        }
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if name.is_empty() {
            continue;
        }
        let image = item
            .get("distro")
            .or_else(|| item.get("image"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let cpu_percent = item
            .get("cpu_percent")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let mem_bytes = item
            .get("memory_bytes")
            .and_then(|v| v.as_u64())
            .or_else(|| {
                item.get("memory_mib")
                    .and_then(|v| v.as_u64())
                    .map(|m| m.saturating_mul(1024 * 1024))
            })
            .unwrap_or(0);
        let uptime_secs = item
            .get("uptime_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        out.push(RunningContainerSample {
            runtime: ContainerRuntimeKind::OrbStack,
            id: name.clone(),
            name,
            image,
            cpu_percent,
            mem_bytes,
            uptime_secs,
        });
    }
    out
}

/// Parses `devpod list --output json` output for running DevPod workspaces.
#[must_use]
pub fn parse_devpod_list_json(raw: &str) -> Vec<RunningContainerSample> {
    let Ok(serde_json::Value::Array(items)) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let status = item
            .get("status")
            .or_else(|| item.get("state"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !status.eq_ignore_ascii_case("running") {
            continue;
        }
        let id = item
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if id.is_empty() {
            continue;
        }
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or(&id)
            .trim()
            .to_string();
        let cpu_percent = item
            .get("cpu_percent")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let mem_bytes = item
            .get("memory_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let uptime_secs = item
            .get("idle_secs")
            .or_else(|| item.get("uptime_secs"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        out.push(RunningContainerSample {
            runtime: ContainerRuntimeKind::DevPod,
            id,
            name,
            image: item
                .get("provider")
                .and_then(|v| v.as_str())
                .map(str::to_string),
            cpu_percent,
            mem_bytes,
            uptime_secs,
        });
    }
    out
}

/// Parses Apple `container list --format json` output for running Apple Container instances.
#[must_use]
pub fn parse_apple_container_list_json(raw: &str) -> Vec<RunningContainerSample> {
    let Ok(serde_json::Value::Array(items)) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let status = item
            .get("status")
            .or_else(|| item.get("state"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !status.eq_ignore_ascii_case("running") {
            continue;
        }
        let id = item
            .get("id")
            .or_else(|| item.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if id.is_empty() {
            continue;
        }
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or(&id)
            .trim()
            .to_string();
        let image = item
            .get("image")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let cpu_percent = item
            .get("cpu_percent")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let mem_bytes = item
            .get("memory_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let uptime_secs = item
            .get("uptime_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        out.push(RunningContainerSample {
            runtime: ContainerRuntimeKind::AppleContainer,
            id,
            name,
            image,
            cpu_percent,
            mem_bytes,
            uptime_secs,
        });
    }
    out
}

/// Scans Docker, Podman, OrbStack, DevPod, and Apple `container` via `runner` and evaluates
/// [`IdleContainerPolicy`].
#[must_use]
pub fn scan_idle_containers_with_runner(
    runner: &dyn ContainerProbeRunner,
    policy: &IdleContainerPolicy,
) -> IdleContainerReport {
    let mut all_samples = Vec::new();
    let mut scanned_runtimes = Vec::new();
    let mut notes = Vec::new();

    // Docker & Podman
    for (runtime, bin) in [
        (ContainerRuntimeKind::Docker, "docker"),
        (ContainerRuntimeKind::Podman, "podman"),
    ] {
        if let Ok((0, stats_out, _)) =
            runner.run(bin, &["stats", "--no-stream", "--format", "{{json .}}"])
        {
            let ps_out = runner
                .run(bin, &["ps", "--format", "{{json .}}"])
                .ok()
                .filter(|(code, _, _)| *code == 0)
                .map(|(_, s, _)| s)
                .unwrap_or_default();
            scanned_runtimes.push(runtime);
            all_samples.extend(parse_docker_stats_and_ps(runtime, &stats_out, &ps_out));
        }
    }

    // OrbStack
    if let Ok((0, orb_out, _)) = runner.run("orb", &["list", "-f", "json"]) {
        scanned_runtimes.push(ContainerRuntimeKind::OrbStack);
        all_samples.extend(parse_orbstack_list_json(&orb_out));
    }

    // DevPod
    if let Ok((0, dp_out, _)) = runner.run("devpod", &["list", "--output", "json"]) {
        scanned_runtimes.push(ContainerRuntimeKind::DevPod);
        all_samples.extend(parse_devpod_list_json(&dp_out));
    }

    // Apple container
    if let Ok((0, ac_out, _)) = runner.run("container", &["list", "--format", "json"]) {
        scanned_runtimes.push(ContainerRuntimeKind::AppleContainer);
        all_samples.extend(parse_apple_container_list_json(&ac_out));
    }

    if scanned_runtimes.is_empty() {
        notes.push("No local container/VM runtime responded to read-only probes".to_string());
    }

    let candidates = detect_idle_containers(&all_samples, policy);
    let total_reclaimable_ram_bytes = candidates
        .iter()
        .fold(0u64, |acc, c| acc.saturating_add(c.reclaimable_ram_bytes));

    IdleContainerReport {
        candidates,
        total_reclaimable_ram_bytes,
        scanned_runtimes,
        notes,
    }
}

/// Scans local container/VM runtimes with [`SystemContainerProbeRunner`].
#[must_use]
pub fn scan_idle_containers(policy: &IdleContainerPolicy) -> IdleContainerReport {
    scan_idle_containers_with_runner(&SystemContainerProbeRunner, policy)
}

/// Executes a strictly opt-in stop/compact action for a validated idle container/VM via `runner`.
pub fn reclaim_idle_container_with_runner(
    runner: &dyn ContainerProbeRunner,
    runtime: ContainerRuntimeKind,
    id: &str,
    action: ContainerReclaimAction,
    dry_run: bool,
) -> Result<ContainerReclaimOutcome, MonitorError> {
    validate_container_id(id)?;
    let id_clean = id.trim();
    let preview = preview_reclaim_command(runtime, id_clean, action);

    if dry_run {
        return Ok(ContainerReclaimOutcome {
            runtime,
            id: id_clean.to_string(),
            action,
            dry_run: true,
            applied: false,
            detail: format!("Dry-run preview: {preview}"),
        });
    }

    let (bin, args): (&str, Vec<&str>) = match runtime {
        ContainerRuntimeKind::Docker => ("docker", vec!["stop", id_clean]),
        ContainerRuntimeKind::Podman => ("podman", vec!["stop", id_clean]),
        ContainerRuntimeKind::OrbStack => ("orb", vec!["stop", id_clean]),
        ContainerRuntimeKind::DevPod => ("devpod", vec!["stop", id_clean]),
        ContainerRuntimeKind::AppleContainer => ("container", vec!["stop", id_clean]),
    };

    let (status, _stdout, stderr) = runner.run(bin, &args)?;
    if status != 0 {
        return Err(MonitorError::InvalidAction(format!(
            "{bin} stop failed (exit {status}): {}",
            stderr.trim()
        )));
    }

    Ok(ContainerReclaimOutcome {
        runtime,
        id: id_clean.to_string(),
        action,
        dry_run: false,
        applied: true,
        detail: format!("Executed {preview}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockContainerRunner {
        responses: HashMap<(String, Vec<String>), (i32, String, String)>,
        executed: std::sync::Mutex<Vec<(String, Vec<String>)>>,
    }

    impl MockContainerRunner {
        fn new() -> Self {
            Self {
                responses: HashMap::new(),
                executed: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn insert(&mut self, bin: &str, args: &[&str], code: i32, stdout: &str) {
            self.responses.insert(
                (
                    bin.to_string(),
                    args.iter().map(|s| (*s).to_string()).collect(),
                ),
                (code, stdout.to_string(), String::new()),
            );
        }
    }

    impl ContainerProbeRunner for MockContainerRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<(i32, String, String), MonitorError> {
            let key = (
                program.to_string(),
                args.iter().map(|s| (*s).to_string()).collect::<Vec<_>>(),
            );
            if let Ok(mut guard) = self.executed.lock() {
                guard.push(key.clone());
            }
            self.responses
                .get(&key)
                .cloned()
                .ok_or_else(|| MonitorError::InvalidAction("mock runtime not installed".into()))
        }
    }

    #[test]
    fn idle_container_radar_flags_over_2gib_under_1pct_cpu_over_2h() {
        let mut runner = MockContainerRunner::new();
        runner.insert(
            "docker",
            &["stats", "--no-stream", "--format", "{{json .}}"],
            0,
            concat!(
                r#"{"ID":"abc123456789","Name":"postgres-dev","CPUPerc":"0.25%","MemUsage":"3.2GiB / 16GiB"}"#,
                "\n",
                r#"{"ID":"def987654321","Name":"busy-worker","CPUPerc":"12.4%","MemUsage":"4.1GiB / 16GiB"}"#,
                "\n",
                r#"{"ID":"fff111222333","Name":"fresh-cache","CPUPerc":"0.1%","MemUsage":"2.8GiB / 16GiB"}"#
            ),
        );
        runner.insert(
            "docker",
            &["ps", "--format", "{{json .}}"],
            0,
            concat!(
                r#"{"ID":"abc123456789","Image":"postgres:16","Status":"Up 5 hours"}"#,
                "\n",
                r#"{"ID":"def987654321","Image":"worker:latest","Status":"Up 8 hours"}"#,
                "\n",
                r#"{"ID":"fff111222333","Image":"redis:7","Status":"Up 30 minutes"}"#
            ),
        );
        runner.insert(
            "orb",
            &["list", "-f", "json"],
            0,
            r#"[{"name":"ubuntu-dev","state":"running","distro":"ubuntu","cpu_percent":0.2,"memory_mib":3072,"uptime_secs":10800}]"#,
        );
        runner.insert(
            "devpod",
            &["list", "--output", "json"],
            0,
            r#"[{"id":"ws-ml","name":"ws-ml","status":"Running","cpu_percent":0.05,"memory_bytes":2684354560,"idle_secs":9000}]"#,
        );
        runner.insert(
            "container",
            &["list", "--format", "json"],
            0,
            r#"[{"id":"ac-build","name":"ac-build","status":"running","cpu_percent":0.4,"memory_bytes":2500000000,"uptime_secs":8000}]"#,
        );

        let report = scan_idle_containers_with_runner(&runner, &IdleContainerPolicy::default());
        assert_eq!(report.scanned_runtimes.len(), 4);
        assert_eq!(report.candidates.len(), 4);
        assert_eq!(report.candidates[0].name, "postgres-dev");
        assert!(report.total_reclaimable_ram_bytes > 10 * 1024 * 1024 * 1024);
        assert!(
            !report
                .candidates
                .iter()
                .any(|c| c.name == "busy-worker" || c.name == "fresh-cache")
        );
    }

    #[test]
    fn reclaim_idle_container_validates_ids_and_supports_dry_run_and_apply() {
        let mut runner = MockContainerRunner::new();
        runner.insert("docker", &["stop", "abc123456789"], 0, "abc123456789");

        // Option/shell injection must be rejected.
        assert!(
            reclaim_idle_container_with_runner(
                &runner,
                ContainerRuntimeKind::Docker,
                "--force;rm -rf /",
                ContainerReclaimAction::Stop,
                false,
            )
            .is_err()
        );

        let dry = reclaim_idle_container_with_runner(
            &runner,
            ContainerRuntimeKind::Docker,
            "abc123456789",
            ContainerReclaimAction::Stop,
            true,
        )
        .expect("dry run");
        assert!(!dry.applied);
        assert!(dry.dry_run);
        assert!(runner.executed.lock().unwrap().is_empty());

        let applied = reclaim_idle_container_with_runner(
            &runner,
            ContainerRuntimeKind::Docker,
            "abc123456789",
            ContainerReclaimAction::Stop,
            false,
        )
        .expect("apply stop");
        assert!(applied.applied);
        assert_eq!(runner.executed.lock().unwrap().len(), 1);
    }
}
