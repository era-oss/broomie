//! Opt-in Live Local LLM Runtime Inspector & Safe Model Unloader (`M3 Wave 3B`).
//!
//! Zero startup network calls: probes local runtimes only on explicit user demand via
//! non-shell bounded CLI inspection (`ollama ps`, `lms ps`, `docker model ps`) and local
//! process/VRAM correlation (`llama-server`, `vllm`, `mlx_lm.server`) with strict argument
//! sanitization and a mockable [`LocalLlmCommandRunner`] trait for deterministic testing.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use broomie_platform::{ProcessInfo, ProcessInspector, SysProcessBackend};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::cmd::run_command_bounded;
use crate::error::MonitorError;
use crate::sensors::DeepSensorsSnapshot;

const LLM_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const LLM_UNLOAD_TIMEOUT: Duration = Duration::from_secs(10);
const LLM_MAX_STDOUT_BYTES: u64 = 512 * 1024;
const MAX_MODEL_NAME_LEN: usize = 256;
const MAX_TRACKED_RESIDENT_MODELS: usize = 256;

/// Tracks first-observed residency timestamps for models whose runtime reports permanent
/// residency without a countdown TTL (such as Ollama `UNTIL = Forever`, where
/// `keep_alive_remaining_secs == None` and `idle_duration_secs == None`).
#[derive(Debug, Default)]
pub struct ResidentModelResidencyTracker {
    first_seen: HashMap<(LocalLlmRuntimeKind, String), Instant>,
}

impl ResidentModelResidencyTracker {
    /// Creates an empty residency tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Updates observed residency elapsed seconds for models that lack both `idle_duration_secs`
    /// and a finite `keep_alive_remaining_secs` (for example Ollama `UNTIL = Forever`).
    ///
    /// Models no longer present in `models` are pruned so a later reload starts fresh at `0s`.
    pub fn apply_observed_residency(&mut self, models: &mut [ResidentLlmModel], now: Instant) {
        let mut active_keys: HashSet<(LocalLlmRuntimeKind, String)> =
            HashSet::with_capacity(models.len());

        for model in models.iter_mut() {
            if model.idle_duration_secs.is_some() || model.keep_alive_remaining_secs.is_some() {
                continue;
            }
            let key_id = model
                .model_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&model.model_name)
                .to_string();
            let key = (model.runtime, key_id);
            active_keys.insert(key.clone());

            let started = if let Some(&seen) = self.first_seen.get(&key) {
                seen
            } else {
                if self.first_seen.len() >= MAX_TRACKED_RESIDENT_MODELS
                    && let Some(oldest_key) = self
                        .first_seen
                        .iter()
                        .min_by_key(|(_, ts)| **ts)
                        .map(|(k, _)| k.clone())
                {
                    self.first_seen.remove(&oldest_key);
                }
                self.first_seen.insert(key, now);
                now
            };
            model.idle_duration_secs = Some(now.saturating_duration_since(started).as_secs());
        }

        self.first_seen.retain(|k, _| active_keys.contains(k));
    }
}

static GLOBAL_RESIDENCY_TRACKER: OnceLock<Mutex<ResidentModelResidencyTracker>> = OnceLock::new();

/// Supported live local LLM inference runtimes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalLlmRuntimeKind {
    Ollama,
    LmStudio,
    DockerModelRunner,
    LlamaServer,
    Vllm,
    MlxServer,
}

impl LocalLlmRuntimeKind {
    /// Canonical lowercase identifier (`ollama`, `lms`, `docker_model`, `llama_server`, `vllm`, `mlx_server`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ollama => "ollama",
            Self::LmStudio => "lms",
            Self::DockerModelRunner => "docker_model",
            Self::LlamaServer => "llama_server",
            Self::Vllm => "vllm",
            Self::MlxServer => "mlx_server",
        }
    }

    /// Human-readable display label.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Ollama => "Ollama",
            Self::LmStudio => "LM Studio",
            Self::DockerModelRunner => "Docker Model Runner",
            Self::LlamaServer => "llama-server",
            Self::Vllm => "vLLM",
            Self::MlxServer => "mlx_lm.server",
        }
    }

    /// Parses a runtime name case-insensitively.
    #[must_use]
    pub fn from_str_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ollama" => Some(Self::Ollama),
            "lms" | "lmstudio" | "lm-studio" | "lm_studio" => Some(Self::LmStudio),
            "docker" | "docker_model" | "docker-model" | "dmr" => Some(Self::DockerModelRunner),
            "llama-server" | "llama_server" | "llamacpp" | "llama.cpp" => Some(Self::LlamaServer),
            "vllm" => Some(Self::Vllm),
            "mlx" | "mlx_lm" | "mlx-lm" | "mlx_server" | "mlx_lm.server" => Some(Self::MlxServer),
            _ => None,
        }
    }

    /// Returns `true` when 1-click CLI unload (`ollama stop` / `lms unload`) is supported.
    #[must_use]
    pub const fn supports_unload(self) -> bool {
        matches!(self, Self::Ollama | Self::LmStudio)
    }
}

/// One currently loaded / resident local LLM model discovered at runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidentLlmModel {
    pub runtime: LocalLlmRuntimeKind,
    pub model_name: String,
    pub model_id: Option<String>,
    pub resident_vram_bytes: Option<u64>,
    pub resident_ram_bytes: Option<u64>,
    pub total_size_bytes: u64,
    pub gpu_layer_percent: Option<u8>,
    pub cpu_layer_percent: Option<u8>,
    pub layer_split_label: Option<String>,
    pub keep_alive_ttl: Option<String>,
    pub keep_alive_remaining_secs: Option<u64>,
    pub idle_duration_secs: Option<u64>,
    pub context_length: Option<u64>,
    pub pid: Option<u32>,
    pub unload_supported: bool,
}

/// Point-in-time snapshot of live loaded local LLM models across runtimes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveLocalLlmSnapshot {
    pub captured_at: DateTime<Utc>,
    pub models: Vec<ResidentLlmModel>,
    pub total_resident_vram_bytes: u64,
    pub total_resident_ram_bytes: u64,
    pub idle_models_count: usize,
    pub runtimes_probed: Vec<String>,
    pub notes: Vec<String>,
}

/// Result of a 1-click safe model unload (`ollama stop` or `lms unload`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmUnloadOutcome {
    pub runtime: LocalLlmRuntimeKind,
    pub model_name: String,
    pub dry_run: bool,
    pub unloaded: bool,
    pub command_preview: String,
    pub detail: String,
}

/// Mockable command runner seam for non-shell local LLM CLI inspection and safe unload.
pub trait LocalLlmCommandRunner: Send + Sync {
    /// Executes a read-only CLI inspection command and returns stdout on completion.
    fn run(&self, program: &str, args: &[&str]) -> Option<String>;

    /// Executes a model unload command and returns combined output or a [`MonitorError`].
    fn run_status(&self, program: &str, args: &[&str]) -> Result<String, MonitorError>;
}

/// Production [`LocalLlmCommandRunner`] invoking direct executables with `Stdio::null()` stdin
/// and bounded timeouts (never invokes a shell).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemLocalLlmCommandRunner;

impl LocalLlmCommandRunner for SystemLocalLlmCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Option<String> {
        run_command_bounded(program, args, LLM_PROBE_TIMEOUT, LLM_MAX_STDOUT_BYTES)
    }

    fn run_status(&self, program: &str, args: &[&str]) -> Result<String, MonitorError> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| {
                MonitorError::Io(std::io::Error::other(format!(
                    "failed to invoke '{program}': {err}"
                )))
            })?;

        let deadline = Instant::now() + LLM_UNLOAD_TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        drop(child.kill());
                        drop(child.wait());
                        return Err(MonitorError::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            format!(
                                "'{program}' timed out after {}s",
                                LLM_UNLOAD_TIMEOUT.as_secs()
                            ),
                        )));
                    }
                    std::thread::sleep(
                        deadline
                            .saturating_duration_since(now)
                            .min(Duration::from_millis(15)),
                    );
                }
                Err(err) => {
                    drop(child.kill());
                    drop(child.wait());
                    return Err(MonitorError::Io(std::io::Error::other(format!(
                        "failed waiting for '{program}': {err}"
                    ))));
                }
            }
        };

        let mut stdout_buf = Vec::new();
        if let Some(mut out) = child.stdout.take() {
            drop(out.by_ref().take(64 * 1024).read_to_end(&mut stdout_buf));
        }
        let mut stderr_buf = Vec::new();
        if let Some(mut err_pipe) = child.stderr.take() {
            drop(
                err_pipe
                    .by_ref()
                    .take(64 * 1024)
                    .read_to_end(&mut stderr_buf),
            );
        }

        let stdout_str = String::from_utf8_lossy(&stdout_buf).trim().to_string();
        let stderr_str = String::from_utf8_lossy(&stderr_buf).trim().to_string();
        if status.success() {
            Ok(if stdout_str.is_empty() {
                format!("{program} exited successfully")
            } else {
                stdout_str
            })
        } else {
            let msg = if stderr_str.is_empty() {
                stdout_str
            } else {
                stderr_str
            };
            Err(MonitorError::Io(std::io::Error::other(format!(
                "'{program}' failed ({status}): {msg}"
            ))))
        }
    }
}

/// Strictly validates a local LLM model name for safe non-shell `ollama stop` / `lms unload`
/// invocation. Rejects shell metacharacters, whitespace, leading `-`, `..`, and oversized names.
pub fn validate_unload_model_name(raw: &str) -> Result<String, MonitorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(MonitorError::InvalidAction(
            "model name must not be empty".to_string(),
        ));
    }
    if trimmed.len() > MAX_MODEL_NAME_LEN {
        return Err(MonitorError::InvalidAction(format!(
            "model name exceeds {MAX_MODEL_NAME_LEN} character limit"
        )));
    }
    if trimmed.starts_with('-') || trimmed.starts_with('.') {
        return Err(MonitorError::InvalidAction(
            "model name must not start with '-' or '.'".to_string(),
        ));
    }
    if trimmed.contains("..") {
        return Err(MonitorError::InvalidAction(
            "model name must not contain '..' traversal".to_string(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/' | b'@'))
    {
        return Err(MonitorError::InvalidAction(
            "model name contains disallowed characters (allowed: A-Z, a-z, 0-9, -, _, ., :, /, @)"
                .to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Unloads a resident local LLM model safely (`ollama stop <model>` / `lms unload <model>`)
/// using the production [`SystemLocalLlmCommandRunner`].
pub fn unload_local_llm_model(
    runtime: LocalLlmRuntimeKind,
    model_name: &str,
    dry_run: bool,
) -> Result<LlmUnloadOutcome, MonitorError> {
    let runner = SystemLocalLlmCommandRunner;
    unload_local_llm_model_with_runner(runtime, model_name, dry_run, &runner)
}

/// Unloads a resident local LLM model safely via caller-supplied [`LocalLlmCommandRunner`].
pub fn unload_local_llm_model_with_runner(
    runtime: LocalLlmRuntimeKind,
    model_name: &str,
    dry_run: bool,
    runner: &dyn LocalLlmCommandRunner,
) -> Result<LlmUnloadOutcome, MonitorError> {
    let sanitized = validate_unload_model_name(model_name)?;
    let (program, subcmd) = match runtime {
        LocalLlmRuntimeKind::Ollama => ("ollama", "stop"),
        LocalLlmRuntimeKind::LmStudio => ("lms", "unload"),
        other => {
            return Err(MonitorError::InvalidAction(format!(
                "1-click CLI unload is only supported for Ollama and LM Studio (got {})",
                other.display_name()
            )));
        }
    };
    let command_preview = format!("{program} {subcmd} {sanitized}");

    if dry_run {
        return Ok(LlmUnloadOutcome {
            runtime,
            model_name: sanitized,
            dry_run: true,
            unloaded: false,
            command_preview,
            detail: "Dry-run: validated non-shell model unload command".to_string(),
        });
    }

    let detail = runner.run_status(program, &[subcmd, &sanitized])?;
    Ok(LlmUnloadOutcome {
        runtime,
        model_name: sanitized,
        dry_run: false,
        unloaded: true,
        command_preview,
        detail,
    })
}

/// Probes live loaded local LLM runtimes (`ollama ps`, `lms ps`, `docker model ps`, and local
/// `llama-server` / `vllm` / `mlx_lm.server` processes) on explicit opt-in demand.
#[must_use]
pub fn inspect_live_local_llms(sensors: Option<&DeepSensorsSnapshot>) -> LiveLocalLlmSnapshot {
    let runner = SystemLocalLlmCommandRunner;
    let backend = SysProcessBackend::new();
    let processes = backend.list_processes().unwrap_or_default();
    inspect_live_local_llms_with(&runner, &processes, sensors)
}

/// Probes live loaded local LLM runtimes using caller-supplied CLI runner, processes, and GPU sensors.
#[must_use]
pub fn inspect_live_local_llms_with(
    runner: &dyn LocalLlmCommandRunner,
    processes: &[ProcessInfo],
    sensors: Option<&DeepSensorsSnapshot>,
) -> LiveLocalLlmSnapshot {
    let mut models = Vec::new();
    let mut runtimes_probed = Vec::new();
    let mut notes = Vec::new();

    if let Some(raw) = runner.run("ollama", &["ps"]) {
        runtimes_probed.push("ollama".to_string());
        models.extend(parse_ollama_ps_output(&raw));
    }

    if let Some(raw) = runner
        .run("lms", &["ps", "--json"])
        .or_else(|| runner.run("lms", &["ps"]))
    {
        runtimes_probed.push("lms".to_string());
        models.extend(parse_lms_ps_output(&raw));
    }

    if let Some(raw) = runner
        .run("docker", &["model", "ps", "--json"])
        .or_else(|| runner.run("docker", &["model", "ps"]))
    {
        runtimes_probed.push("docker_model".to_string());
        models.extend(parse_docker_model_ps_output(&raw));
    }

    let proc_models = correlate_llm_processes(processes, sensors);
    if !proc_models.is_empty() {
        for rt in ["llama_server", "vllm", "mlx_server"] {
            if proc_models.iter().any(|m| m.runtime.as_str() == rt) {
                runtimes_probed.push(rt.to_string());
            }
        }
        models.extend(proc_models);
    }

    if runtimes_probed.is_empty() {
        notes.push("No active local LLM runtime CLIs or inference servers detected".to_string());
    }

    if let Ok(mut tracker) = GLOBAL_RESIDENCY_TRACKER
        .get_or_init(|| Mutex::new(ResidentModelResidencyTracker::new()))
        .lock()
    {
        tracker.apply_observed_residency(&mut models, Instant::now());
    }

    let total_resident_vram_bytes = models
        .iter()
        .filter_map(|m| m.resident_vram_bytes)
        .fold(0u64, u64::saturating_add);
    let total_resident_ram_bytes = models
        .iter()
        .filter_map(|m| m.resident_ram_bytes)
        .fold(0u64, u64::saturating_add);
    let idle_models_count = models
        .iter()
        .filter(|m| is_resident_model_idle(m, 60))
        .count();

    LiveLocalLlmSnapshot {
        captured_at: Utc::now(),
        models,
        total_resident_vram_bytes,
        total_resident_ram_bytes,
        idle_models_count,
        runtimes_probed,
        notes,
    }
}

/// Returns `true` if a resident model appears idle for at least `idle_threshold_secs`.
#[must_use]
pub fn is_resident_model_idle(model: &ResidentLlmModel, idle_threshold_secs: u64) -> bool {
    if let Some(idle_secs) = model.idle_duration_secs {
        return idle_secs >= idle_threshold_secs;
    }
    if idle_threshold_secs == 0 {
        return true;
    }
    // For runtimes exposing only remaining TTL (e.g. Ollama's 5m default keep-alive),
    // treat models with < 4m remaining (i.e. >= 60s since last request under 5m TTL) as idle.
    model
        .keep_alive_remaining_secs
        .is_some_and(|rem| rem > 0 && rem <= 300u64.saturating_sub(idle_threshold_secs))
}

fn parse_human_byte_size(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let split_idx = trimmed
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(trimmed.len());
    let num: f64 = trimmed[..split_idx].trim().parse().ok()?;
    if !num.is_finite() || num < 0.0 {
        return None;
    }
    let unit = trimmed[split_idx..].trim().to_ascii_lowercase();
    let mult: f64 = match unit.as_str() {
        "" | "b" => 1.0,
        "kb" => 1_000.0,
        "kib" => 1024.0,
        "mb" => 1_000_000.0,
        "mib" => 1024.0 * 1024.0,
        "gb" => 1_000_000_000.0,
        "gib" => 1024.0 * 1024.0 * 1024.0,
        "tb" => 1_000_000_000_000.0,
        "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((num * mult).round() as u64)
}

fn parse_processor_split(raw: &str) -> (Option<u8>, Option<u8>) {
    let upper = raw.to_ascii_uppercase();
    // Formats seen in `ollama ps`:
    // - "100% GPU"
    // - "100% CPU"
    // - "60%/40% CPU/GPU"
    // - "30% CPU / 70% GPU"
    if upper.contains("CPU/GPU") || upper.contains("GPU/CPU") {
        let nums: Vec<u8> = upper
            .split(|c: char| !c.is_ascii_digit())
            .filter(|s| !s.is_empty())
            .filter_map(|s| s.parse::<u8>().ok())
            .collect();
        if nums.len() >= 2 {
            if upper.contains("CPU/GPU") {
                return (Some(nums[1].min(100)), Some(nums[0].min(100)));
            }
            return (Some(nums[0].min(100)), Some(nums[1].min(100)));
        }
    }

    let mut gpu: Option<u8> = None;
    let mut cpu: Option<u8> = None;
    for part in upper.split('/') {
        let pct = part
            .split(|c: char| !c.is_ascii_digit())
            .find(|s| !s.is_empty())
            .and_then(|s| s.parse::<u8>().ok())
            .map(|v| v.min(100));
        if part.contains("GPU") {
            gpu = pct;
        } else if part.contains("CPU") {
            cpu = pct;
        }
    }
    if gpu == Some(100) && cpu.is_none() {
        cpu = Some(0);
    } else if cpu == Some(100) && gpu.is_none() {
        gpu = Some(0);
    }
    (gpu, cpu)
}

fn parse_relative_ttl_secs(raw: &str) -> Option<u64> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.contains("forever") || lower.contains("stopping") {
        return None;
    }
    if lower.contains("about an hour") {
        return Some(3600);
    }
    if lower.contains("about a minute") {
        return Some(60);
    }
    let num = lower
        .split_whitespace()
        .find_map(|tok| tok.parse::<u64>().ok())?;
    if lower.contains("second") || lower.ends_with('s') {
        Some(num)
    } else if lower.contains("minute") || lower.ends_with('m') {
        Some(num.saturating_mul(60))
    } else if lower.contains("hour") || lower.ends_with('h') {
        Some(num.saturating_mul(3600))
    } else {
        None
    }
}

/// Parses tabular `ollama ps` stdout into [`ResidentLlmModel`] entries.
#[must_use]
pub fn parse_ollama_ps_output(raw: &str) -> Vec<ResidentLlmModel> {
    let mut lines = raw.lines().filter(|l| !l.trim().is_empty());
    let Some(header) = lines.next() else {
        return Vec::new();
    };
    if !header.to_ascii_uppercase().contains("NAME") {
        return Vec::new();
    }

    let col_offsets = [
        ("NAME", header.find("NAME")),
        ("ID", header.find("ID")),
        ("SIZE", header.find("SIZE")),
        ("PROCESSOR", header.find("PROCESSOR")),
        ("CONTEXT", header.find("CONTEXT")),
        ("UNTIL", header.find("UNTIL")),
    ];

    let mut out = Vec::new();
    for line in lines {
        let slice_col = |idx: usize| -> String {
            let Some(start) = col_offsets[idx].1 else {
                return String::new();
            };
            let end = col_offsets[idx + 1..]
                .iter()
                .filter_map(|(_, o)| *o)
                .next()
                .unwrap_or(line.len());
            if start >= line.len() {
                String::new()
            } else {
                line[start..end.min(line.len())].trim().to_string()
            }
        };

        let model_name = slice_col(0);
        if model_name.is_empty() {
            continue;
        }
        let model_id = {
            let s = slice_col(1);
            (!s.is_empty()).then_some(s)
        };
        let size_str = slice_col(2);
        let total_size_bytes = parse_human_byte_size(&size_str).unwrap_or(0);
        let proc_str = slice_col(3);
        let (gpu_pct, cpu_pct) = parse_processor_split(&proc_str);
        let context_length = slice_col(4).parse::<u64>().ok();
        let until_str = slice_col(5);
        let keep_alive_remaining_secs = parse_relative_ttl_secs(&until_str);
        let keep_alive_ttl = (!until_str.is_empty()).then_some(until_str);

        let resident_vram_bytes = gpu_pct
            .map(|p| total_size_bytes.saturating_mul(u64::from(p)) / 100)
            .or((total_size_bytes > 0).then_some(total_size_bytes));
        let resident_ram_bytes =
            cpu_pct.map(|p| total_size_bytes.saturating_mul(u64::from(p)) / 100);

        out.push(ResidentLlmModel {
            runtime: LocalLlmRuntimeKind::Ollama,
            model_name,
            model_id,
            resident_vram_bytes,
            resident_ram_bytes,
            total_size_bytes,
            gpu_layer_percent: gpu_pct,
            cpu_layer_percent: cpu_pct,
            layer_split_label: (!proc_str.is_empty()).then_some(proc_str),
            keep_alive_ttl,
            keep_alive_remaining_secs,
            idle_duration_secs: None,
            context_length,
            pid: None,
            unload_supported: true,
        });
    }
    out
}

/// Parses `lms ps` output (JSON or plain tabular) into [`ResidentLlmModel`] entries.
#[must_use]
pub fn parse_lms_ps_output(raw: &str) -> Vec<ResidentLlmModel> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if (trimmed.starts_with('[') || trimmed.starts_with('{'))
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        let arr = val.as_array().cloned().or_else(|| {
            val.get("loadedModels")
                .or_else(|| val.get("models"))
                .and_then(|v| v.as_array())
                .cloned()
        });
        if let Some(items) = arr {
            return items.iter().filter_map(parse_lms_json_item).collect();
        }
    }

    // Fallback plain-text table parser
    let mut out = Vec::new();
    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty()
            || l.starts_with("IDENTIFIER")
            || l.starts_with("MODEL")
            || l.starts_with("---")
            || l.starts_with("No models")
        {
            continue;
        }
        let cols: Vec<&str> = l.split_whitespace().collect();
        if cols.is_empty() {
            continue;
        }
        let model_name = cols[0].to_string();
        let total_size_bytes = cols
            .windows(2)
            .find_map(|w| parse_human_byte_size(&format!("{} {}", w[0], w[1])))
            .or_else(|| cols.iter().find_map(|c| parse_human_byte_size(c)))
            .unwrap_or(0);
        out.push(ResidentLlmModel {
            runtime: LocalLlmRuntimeKind::LmStudio,
            model_name,
            model_id: None,
            resident_vram_bytes: (total_size_bytes > 0).then_some(total_size_bytes),
            resident_ram_bytes: None,
            total_size_bytes,
            gpu_layer_percent: None,
            cpu_layer_percent: None,
            layer_split_label: None,
            keep_alive_ttl: None,
            keep_alive_remaining_secs: None,
            idle_duration_secs: None,
            context_length: None,
            pid: None,
            unload_supported: true,
        });
    }
    out
}

fn parse_lms_json_item(v: &serde_json::Value) -> Option<ResidentLlmModel> {
    let obj = v.as_object()?;
    let model_name = obj
        .get("identifier")
        .or_else(|| obj.get("modelKey"))
        .or_else(|| obj.get("model"))
        .or_else(|| obj.get("path"))
        .and_then(|x| x.as_str())?
        .to_string();
    let total_size_bytes = obj
        .get("sizeBytes")
        .or_else(|| obj.get("size_bytes"))
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    let gpu_ratio = obj
        .get("gpuOffloadRatio")
        .or_else(|| obj.get("gpu_offload_ratio"))
        .and_then(|x| x.as_f64())
        .map(|r| (r.clamp(0.0, 1.0) * 100.0).round() as u8);
    let cpu_pct = gpu_ratio.map(|g| 100u8.saturating_sub(g));
    let layer_split_label = gpu_ratio.map(|g| {
        if g == 100 {
            "100% GPU".to_string()
        } else if g == 0 {
            "100% CPU".to_string()
        } else {
            format!("{g}% GPU / {}% CPU", 100u8.saturating_sub(g))
        }
    });
    let ttl_secs = obj
        .get("ttlMs")
        .and_then(|x| x.as_u64())
        .map(|ms| ms / 1000)
        .or_else(|| obj.get("ttlSeconds").and_then(|x| x.as_u64()));
    let idle_secs = obj
        .get("idleTimeMs")
        .and_then(|x| x.as_u64())
        .map(|ms| ms / 1000)
        .or_else(|| obj.get("idleSeconds").and_then(|x| x.as_u64()));
    let context_length = obj
        .get("contextLength")
        .or_else(|| obj.get("context_length"))
        .and_then(|x| x.as_u64());
    let resident_vram_bytes = gpu_ratio
        .map(|p| total_size_bytes.saturating_mul(u64::from(p)) / 100)
        .or((total_size_bytes > 0).then_some(total_size_bytes));
    let resident_ram_bytes = cpu_pct.map(|p| total_size_bytes.saturating_mul(u64::from(p)) / 100);

    Some(ResidentLlmModel {
        runtime: LocalLlmRuntimeKind::LmStudio,
        model_name,
        model_id: obj
            .get("modelKey")
            .and_then(|x| x.as_str())
            .map(str::to_string),
        resident_vram_bytes,
        resident_ram_bytes,
        total_size_bytes,
        gpu_layer_percent: gpu_ratio,
        cpu_layer_percent: cpu_pct,
        layer_split_label,
        keep_alive_ttl: ttl_secs.map(|s| format!("{s}s")),
        keep_alive_remaining_secs: ttl_secs,
        idle_duration_secs: idle_secs,
        context_length,
        pid: None,
        unload_supported: true,
    })
}

/// Parses `docker model ps` stdout (JSON array/lines or tabular) into [`ResidentLlmModel`] entries.
#[must_use]
pub fn parse_docker_model_ps_output(raw: &str) -> Vec<ResidentLlmModel> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if (trimmed.starts_with('[') || trimmed.starts_with('{'))
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        let arr = val.as_array().cloned().unwrap_or_else(|| vec![val]);
        return arr
            .iter()
            .filter_map(|v| {
                let obj = v.as_object()?;
                let name = obj
                    .get("model")
                    .or_else(|| obj.get("name"))
                    .or_else(|| obj.get("modelName"))
                    .and_then(|x| x.as_str())?
                    .to_string();
                let size = obj
                    .get("vramBytes")
                    .or_else(|| obj.get("sizeBytes"))
                    .and_then(|x| x.as_u64())
                    .unwrap_or(0);
                let idle_secs = obj.get("idleSeconds").and_then(|x| x.as_u64());
                Some(ResidentLlmModel {
                    runtime: LocalLlmRuntimeKind::DockerModelRunner,
                    model_name: name,
                    model_id: obj.get("id").and_then(|x| x.as_str()).map(str::to_string),
                    resident_vram_bytes: (size > 0).then_some(size),
                    resident_ram_bytes: None,
                    total_size_bytes: size,
                    gpu_layer_percent: None,
                    cpu_layer_percent: None,
                    layer_split_label: obj
                        .get("backend")
                        .and_then(|x| x.as_str())
                        .map(str::to_string),
                    keep_alive_ttl: None,
                    keep_alive_remaining_secs: None,
                    idle_duration_secs: idle_secs,
                    context_length: obj.get("contextSize").and_then(|x| x.as_u64()),
                    pid: None,
                    unload_supported: false,
                })
            })
            .collect();
    }

    let mut out = Vec::new();
    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with("MODEL") || l.starts_with("---") {
            continue;
        }
        let cols: Vec<&str> = l.split_whitespace().collect();
        if cols.is_empty() {
            continue;
        }
        let total_size_bytes = cols
            .windows(2)
            .find_map(|w| parse_human_byte_size(&format!("{} {}", w[0], w[1])))
            .or_else(|| cols.iter().find_map(|c| parse_human_byte_size(c)))
            .unwrap_or(0);
        out.push(ResidentLlmModel {
            runtime: LocalLlmRuntimeKind::DockerModelRunner,
            model_name: cols[0].to_string(),
            model_id: None,
            resident_vram_bytes: (total_size_bytes > 0).then_some(total_size_bytes),
            resident_ram_bytes: None,
            total_size_bytes,
            gpu_layer_percent: None,
            cpu_layer_percent: None,
            layer_split_label: None,
            keep_alive_ttl: None,
            keep_alive_remaining_secs: None,
            idle_duration_secs: None,
            context_length: None,
            pid: None,
            unload_supported: false,
        });
    }
    out
}

fn find_flag_value(cmd: &[String], flags: &[&str]) -> Option<String> {
    for (idx, arg) in cmd.iter().enumerate() {
        for &flag in flags {
            if arg == flag {
                return cmd.get(idx + 1).cloned();
            }
            if let Some(rest) = arg.strip_prefix(&format!("{flag}=")) {
                return Some(rest.to_string());
            }
        }
    }
    None
}

/// Correlates running `llama-server`, `vllm`, and `mlx_lm.server` processes with GPU/RAM usage.
#[must_use]
pub fn correlate_llm_processes(
    processes: &[ProcessInfo],
    sensors: Option<&DeepSensorsSnapshot>,
) -> Vec<ResidentLlmModel> {
    let gpu_vram_by_pid: HashMap<u32, u64> = sensors
        .into_iter()
        .flat_map(|s| s.process_gpu_usage.iter())
        .filter(|p| p.vram_bytes > 0)
        .map(|p| (p.pid, p.vram_bytes))
        .collect();

    let mut out = Vec::new();
    for proc in processes {
        let name_lower = proc.name.to_ascii_lowercase();
        let cmd_joined = proc.cmd.join(" ").to_ascii_lowercase();

        let runtime = if name_lower.contains("llama-server") || cmd_joined.contains("llama-server")
        {
            Some(LocalLlmRuntimeKind::LlamaServer)
        } else if name_lower.contains("mlx_lm") || cmd_joined.contains("mlx_lm.server") {
            Some(LocalLlmRuntimeKind::MlxServer)
        } else if name_lower.contains("vllm") || cmd_joined.contains("vllm.entrypoints") {
            Some(LocalLlmRuntimeKind::Vllm)
        } else {
            None
        };

        let Some(runtime) = runtime else {
            continue;
        };

        let raw_model = find_flag_value(&proc.cmd, &["--alias", "-a", "--model", "-m"])
            .or_else(|| {
                proc.cmd
                    .windows(2)
                    .find(|w| w[0].eq_ignore_ascii_case("serve"))
                    .map(|w| w[1].clone())
            })
            .unwrap_or_else(|| proc.name.clone());
        let model_name = Path::new(&raw_model)
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|_| raw_model.contains('/') || raw_model.contains('\\'))
            .unwrap_or(&raw_model)
            .to_string();

        let context_length = find_flag_value(&proc.cmd, &["--ctx-size", "-c", "--max-model-len"])
            .and_then(|s| s.parse::<u64>().ok());

        let gpu_vram = gpu_vram_by_pid.get(&proc.pid).copied();
        let (gpu_layer_percent, cpu_layer_percent, layer_split_label, resident_vram_bytes) =
            match runtime {
                LocalLlmRuntimeKind::MlxServer => (
                    Some(100),
                    Some(0),
                    Some("100% Unified GPU".to_string()),
                    gpu_vram.or(Some(proc.memory_bytes)),
                ),
                LocalLlmRuntimeKind::Vllm => {
                    (Some(100), Some(0), Some("100% GPU".to_string()), gpu_vram)
                }
                LocalLlmRuntimeKind::LlamaServer => {
                    let ngl = find_flag_value(&proc.cmd, &["-ngl", "--n-gpu-layers"])
                        .and_then(|s| s.parse::<i64>().ok());
                    let (gpu_p, cpu_p, label) = match ngl {
                        Some(0) => (Some(0), Some(100), Some("100% CPU".to_string())),
                        Some(n) if n > 0 => (None, None, Some(format!("ngl={n}"))),
                        _ => (None, None, None),
                    };
                    (gpu_p, cpu_p, label, gpu_vram)
                }
                _ => (None, None, None, gpu_vram),
            };

        let total_size_bytes = resident_vram_bytes.unwrap_or(0).max(proc.memory_bytes);
        out.push(ResidentLlmModel {
            runtime,
            model_name,
            model_id: None,
            resident_vram_bytes,
            resident_ram_bytes: Some(proc.memory_bytes),
            total_size_bytes,
            gpu_layer_percent,
            cpu_layer_percent,
            layer_split_label,
            keep_alive_ttl: None,
            keep_alive_remaining_secs: None,
            idle_duration_secs: None,
            context_length,
            pid: Some(proc.pid),
            unload_supported: false,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sensors::ProcessGpuUsage;

    struct MockLlmRunner {
        outputs: HashMap<(String, Vec<String>), String>,
        unload_result: Result<String, String>,
    }

    impl LocalLlmCommandRunner for MockLlmRunner {
        fn run(&self, program: &str, args: &[&str]) -> Option<String> {
            let key = (
                program.to_string(),
                args.iter().map(|s| s.to_string()).collect(),
            );
            self.outputs.get(&key).cloned()
        }

        fn run_status(&self, _program: &str, _args: &[&str]) -> Result<String, MonitorError> {
            self.unload_result
                .clone()
                .map_err(|msg| MonitorError::Io(std::io::Error::other(msg)))
        }
    }

    #[test]
    fn parses_ollama_ps_lms_ps_and_process_correlation() {
        let ollama_out = "\
NAME                        ID              SIZE      PROCESSOR          CONTEXT    UNTIL
llama3.1:8b-instruct-q4_K_M 421824199950    5.2 GB    100% GPU           8192       4 minutes from now
qwen2.5:32b                 1234567890ab    20 GB     60%/40% CPU/GPU    32768      Forever
";
        let lms_json = r#"[{"identifier":"qwen2.5-coder-7b","modelKey":"mlx-community/Qwen2.5-Coder-7B-4bit","sizeBytes":4294967296,"gpuOffloadRatio":1.0,"ttlMs":1800000,"idleTimeMs":240000,"contextLength":32768}]"#;

        let mut outputs = HashMap::new();
        outputs.insert(("ollama".into(), vec!["ps".into()]), ollama_out.to_string());
        outputs.insert(
            ("lms".into(), vec!["ps".into(), "--json".into()]),
            lms_json.to_string(),
        );

        let runner = MockLlmRunner {
            outputs,
            unload_result: Ok("stopped".into()),
        };

        let procs = vec![ProcessInfo {
            pid: 4242,
            ppid: Some(1),
            pgid: None,
            name: "mlx_lm.server".into(),
            cmd: vec![
                "python3".into(),
                "-m".into(),
                "mlx_lm.server".into(),
                "--model".into(),
                "mlx-community/Llama-3.2-3B-4bit".into(),
            ],
            exe: None,
            cwd: None,
            status: broomie_platform::ProcessStatus::Sleeping,
            cpu_percent: 0.1,
            memory_bytes: 2_147_483_648,
            written_bytes: 0,
            start_time_secs: 0,
            run_time_secs: 600,
            listening_ports: Vec::new(),
        }];
        let sensors = DeepSensorsSnapshot {
            captured_at: Utc::now(),
            platform: "macos".into(),
            apple_silicon: None,
            linux_psi: None,
            gpus: Vec::new(),
            process_gpu_usage: vec![ProcessGpuUsage {
                pid: 4242,
                process_name: "mlx_lm.server".into(),
                driver: "apple".into(),
                engine: "gpu".into(),
                busy_ns: 0,
                vram_bytes: 2_000_000_000,
                gtt_bytes: 0,
            }],
            npu: None,
            notes: Vec::new(),
            fans: Vec::new(),
            thermal_throttle: crate::sensors::ThermalThrottleState::Unknown,
            fanless_hint: false,
        };

        let snap = inspect_live_local_llms_with(&runner, &procs, Some(&sensors));
        assert_eq!(snap.models.len(), 4);
        assert_eq!(snap.models[0].runtime, LocalLlmRuntimeKind::Ollama);
        assert_eq!(snap.models[0].gpu_layer_percent, Some(100));
        assert_eq!(snap.models[0].keep_alive_remaining_secs, Some(240));
        assert_eq!(snap.models[1].gpu_layer_percent, Some(40));
        assert_eq!(snap.models[1].cpu_layer_percent, Some(60));
        assert_eq!(snap.models[2].runtime, LocalLlmRuntimeKind::LmStudio);
        assert_eq!(snap.models[2].idle_duration_secs, Some(240));
        assert_eq!(snap.models[3].runtime, LocalLlmRuntimeKind::MlxServer);
        assert_eq!(snap.models[3].resident_vram_bytes, Some(2_000_000_000));
    }

    #[test]
    fn sanitize_and_unload_rejects_shell_injection_and_supports_dry_run() {
        assert!(validate_unload_model_name("llama3.1:8b-instruct-q4_K_M").is_ok());
        assert!(validate_unload_model_name("mlx-community/Qwen2.5-7B-4bit").is_ok());
        assert!(validate_unload_model_name("").is_err());
        assert!(validate_unload_model_name("--help").is_err());
        assert!(validate_unload_model_name("llama3; rm -rf /").is_err());
        assert!(validate_unload_model_name("llama3$(whoami)").is_err());
        assert!(validate_unload_model_name("../escape").is_err());

        let runner = MockLlmRunner {
            outputs: HashMap::new(),
            unload_result: Ok("unloaded".into()),
        };
        let dry = unload_local_llm_model_with_runner(
            LocalLlmRuntimeKind::Ollama,
            "llama3.1:8b",
            true,
            &runner,
        )
        .expect("dry run");
        assert!(dry.dry_run);
        assert!(!dry.unloaded);
        assert_eq!(dry.command_preview, "ollama stop llama3.1:8b");

        let live = unload_local_llm_model_with_runner(
            LocalLlmRuntimeKind::LmStudio,
            "qwen2.5-7b",
            false,
            &runner,
        )
        .expect("live unload");
        assert!(live.unloaded);
        assert_eq!(live.command_preview, "lms unload qwen2.5-7b");
    }

    #[test]
    fn f09_ollama_forever_model_tracks_observed_residency_and_flags_idle_after_threshold() {
        let raw = "\
NAME              ID              SIZE      PROCESSOR    CONTEXT    UNTIL
qwen2.5:14b       abc123def456    9.0 GB    100% GPU     8192       Forever
llama3.1:8b       999888777666    4.9 GB    100% GPU     4096       4 minutes from now
";
        let mut tracker = ResidentModelResidencyTracker::new();
        let t0 = Instant::now();

        let mut models_t0 = parse_ollama_ps_output(raw);
        assert_eq!(models_t0.len(), 2);
        assert_eq!(models_t0[0].keep_alive_remaining_secs, None);
        assert_eq!(models_t0[1].keep_alive_remaining_secs, Some(240));

        // First observation at t0: Forever model starts at 0s (not idle yet for 60s threshold).
        tracker.apply_observed_residency(&mut models_t0, t0);
        assert_eq!(models_t0[0].idle_duration_secs, Some(0));
        assert!(!is_resident_model_idle(&models_t0[0], 60));
        // Finite-TTL model must keep its countdown semantics untouched.
        assert_eq!(models_t0[1].idle_duration_secs, None);

        // After 65s of uninterrupted residency, Ollama Forever model is flagged idle.
        let mut models_t1 = parse_ollama_ps_output(raw);
        tracker.apply_observed_residency(&mut models_t1, t0 + Duration::from_secs(65));
        assert_eq!(models_t1[0].idle_duration_secs, Some(65));
        assert!(is_resident_model_idle(&models_t1[0], 60));
        assert!(!is_resident_model_idle(&models_t1[0], 120));

        // Unloading (disappearing from snapshot) resets tracked residency on reload.
        let mut empty: Vec<ResidentLlmModel> = Vec::new();
        tracker.apply_observed_residency(&mut empty, t0 + Duration::from_secs(70));
        let mut reloaded = parse_ollama_ps_output(raw);
        tracker.apply_observed_residency(&mut reloaded, t0 + Duration::from_secs(75));
        assert_eq!(reloaded[0].idle_duration_secs, Some(0));
        assert!(!is_resident_model_idle(&reloaded[0], 60));
    }
}
