//! Declarative threshold and anomaly trigger rules engine (`v0.13.0`).
//!
//! Evaluates [`TriggerRuleRecord`] rules over [`ResourceSnapshot`] and [`HardwareHealthSnapshot`]
//! telemetry with sustained-duration windows and per-rule cooldowns so transient 1-sample spikes
//! do not false-fire. All trigger actions are strictly non-destructive; `Hook` targets are
//! restricted to allowlisted presets or canonicalized absolute non-shell executables invoked via
//! `Command::new` with zero shell interpolation.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use broomie_storage::TriggerRuleRecord;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::backups::BackupHealthReport;
use crate::error::MonitorError;
use crate::forecast::DiskForecastReport;
use crate::hardware::{HardwareHealthSnapshot, SmartHealthGrade, SmartPredictiveReport};
use crate::local_llm::{LiveLocalLlmSnapshot, is_resident_model_idle};
use crate::resources::ResourceSnapshot;
use crate::sensors::DeepSensorsSnapshot;

/// Allowlisted non-destructive internal trigger hook preset names.
pub const ALLOWED_TRIGGER_HOOK_PRESETS: &[&str] = &[
    "smart-care-preview",
    "telemetry-snapshot",
    "network-snapshot",
    "probalance-dry-run",
];

const DISALLOWED_SHELL_BASENAMES: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ash",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "cmd",
    "powershell",
    "pwsh",
    "wscript",
    "cscript",
    "mshta",
    "osascript",
    "env",
    "python",
    "python2",
    "python3",
    "pypy",
    "pypy3",
    "node",
    "nodejs",
    "deno",
    "bun",
    "perl",
    "ruby",
    "irb",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "lua",
    "luajit",
    "php",
    "tclsh",
    "wish",
    "busybox",
    "toybox",
    "timeout",
    "nice",
    "renice",
    "nohup",
    "xargs",
    "sudo",
    "doas",
    "pkexec",
    "su",
    "wsl",
    "stdbuf",
    "setsid",
    "chrt",
    "taskset",
    "ionice",
    "expect",
    "screen",
    "tmux",
    "rundll32",
    "regsvr32",
    "forfiles",
    "pcalua",
];

const TRIGGER_HOOK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

const SHELL_METACHARS: &[char] = &[
    ';', '|', '&', '$', '`', '>', '<', '(', ')', '{', '}', '*', '?', '~', '\n', '\r', '\0',
];

/// Monitored telemetry metric evaluated by a trigger rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerMetric {
    /// Global CPU utilization percentage (`0.0..=100.0`).
    CpuPercent,
    /// Physical RAM utilization percentage (`0.0..=100.0`).
    RamPercent,
    /// Swap utilization percentage (`0.0..=100.0`).
    SwapPercent,
    /// Minimum free capacity across mounted disks in GiB.
    DiskFreeGib,
    /// Maximum NVMe/disk temperature in degrees Celsius.
    NvmeTempCelsius,
    /// CPU package/die temperature in degrees Celsius.
    CpuTempCelsius,
    /// Battery state of charge percentage (`0.0..=100.0`).
    BatteryPercent,
    /// Count of degraded/warning/failing S.M.A.R.T. disks (`>= 1.0` indicates degraded).
    SmartDegraded,
    /// Opt-in public IP change detector (`enabled: false` by default, zero automatic probes).
    PublicIpChanged,
    /// Age in hours of the freshest detected local backup (`> threshold` indicates stale backups).
    BackupStaleHours,
    /// Predicted days remaining until soonest volume disk exhaustion (`< threshold` warns early).
    DiskDaysRemaining,
    /// RAM/VRAM pressure percentage (`0.0..=100.0`) when idle resident LLM models are pinning VRAM.
    IdleLlmVramPressurePercent,
}

impl TriggerMetric {
    /// All 12 supported trigger metric variants.
    pub const ALL: [Self; 12] = [
        Self::CpuPercent,
        Self::RamPercent,
        Self::SwapPercent,
        Self::DiskFreeGib,
        Self::NvmeTempCelsius,
        Self::CpuTempCelsius,
        Self::BatteryPercent,
        Self::SmartDegraded,
        Self::PublicIpChanged,
        Self::BackupStaleHours,
        Self::DiskDaysRemaining,
        Self::IdleLlmVramPressurePercent,
    ];

    /// Canonical snake_case identifier persisted in `trigger_rules.metric`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CpuPercent => "cpu_percent",
            Self::RamPercent => "ram_percent",
            Self::SwapPercent => "swap_percent",
            Self::DiskFreeGib => "disk_free_gib",
            Self::NvmeTempCelsius => "nvme_temp_celsius",
            Self::CpuTempCelsius => "cpu_temp_celsius",
            Self::BatteryPercent => "battery_percent",
            Self::SmartDegraded => "smart_degraded",
            Self::PublicIpChanged => "public_ip_changed",
            Self::BackupStaleHours => "backup_stale_hours",
            Self::DiskDaysRemaining => "disk_days_remaining",
            Self::IdleLlmVramPressurePercent => "idle_llm_vram_pressure_percent",
        }
    }

    /// Parses a persisted or CLI metric identifier case-insensitively.
    pub fn from_str_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cpu_percent" | "cpu" => Some(Self::CpuPercent),
            "ram_percent" | "ram" | "memory_percent" => Some(Self::RamPercent),
            "swap_percent" | "swap" => Some(Self::SwapPercent),
            "disk_free_gib" | "disk_free" => Some(Self::DiskFreeGib),
            "nvme_temp_celsius" | "nvme_temp" => Some(Self::NvmeTempCelsius),
            "cpu_temp_celsius" | "cpu_temp" => Some(Self::CpuTempCelsius),
            "battery_percent" | "battery" => Some(Self::BatteryPercent),
            "smart_degraded" | "smart" => Some(Self::SmartDegraded),
            "public_ip_changed" | "public_ip" => Some(Self::PublicIpChanged),
            "backup_stale_hours" | "backup_stale" | "backup_age_hours" => {
                Some(Self::BackupStaleHours)
            }
            "disk_days_remaining" | "disk_eta_days" | "disk_days" => Some(Self::DiskDaysRemaining),
            "idle_llm_vram_pressure_percent"
            | "idle_llm_vram"
            | "llm_vram_pressure"
            | "vram_pressure_percent" => Some(Self::IdleLlmVramPressurePercent),
            _ => None,
        }
    }
}

impl fmt::Display for TriggerMetric {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Comparison operator applied between the observed metric and `threshold_value`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerComparator {
    /// Strictly greater than (`observed > threshold`).
    Gt,
    /// Greater than or equal (`observed >= threshold`).
    Gte,
    /// Strictly less than (`observed < threshold`).
    Lt,
    /// Less than or equal (`observed <= threshold`).
    Lte,
    /// Value changed relative to prior observation.
    Changed,
}

impl TriggerComparator {
    /// Canonical identifier persisted in `trigger_rules.comparator`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gt => "gt",
            Self::Gte => "gte",
            Self::Lt => "lt",
            Self::Lte => "lte",
            Self::Changed => "changed",
        }
    }

    /// Parses a comparator string (`gt`, `gte`, `lt`, `lte`, `changed`, or symbolic).
    pub fn from_str_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "gt" | ">" => Some(Self::Gt),
            "gte" | ">=" => Some(Self::Gte),
            "lt" | "<" => Some(Self::Lt),
            "lte" | "<=" => Some(Self::Lte),
            "changed" | "!=" => Some(Self::Changed),
            _ => None,
        }
    }
}

impl fmt::Display for TriggerComparator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Strictly non-destructive action executed or surfaced when a trigger rule fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerActionKind {
    /// Emit a desktop / UI notification alert.
    OsNotification,
    /// Surface a non-destructive dry-run cleanup preview.
    DryRunCleanPreview,
    /// Recommend putting an offending idle/background app into reversible sleep.
    SuggestAppSleep,
    /// Apply opt-in ProBalance-Lite CPU priority restraint (never priority boost).
    ProBalanceRestrain,
    /// Execute a strictly validated allowlisted preset or canonicalized non-shell binary.
    Hook,
    /// Dispatch a user-configured HTTP webhook payload (handled asynchronously by caller).
    Webhook,
}

impl TriggerActionKind {
    /// All 6 supported trigger action variants.
    pub const ALL: [Self; 6] = [
        Self::OsNotification,
        Self::DryRunCleanPreview,
        Self::SuggestAppSleep,
        Self::ProBalanceRestrain,
        Self::Hook,
        Self::Webhook,
    ];

    /// Canonical snake_case identifier persisted in `trigger_rules.action_kind`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OsNotification => "os_notification",
            Self::DryRunCleanPreview => "dry_run_clean_preview",
            Self::SuggestAppSleep => "suggest_app_sleep",
            Self::ProBalanceRestrain => "probalance_restrain",
            Self::Hook => "hook",
            Self::Webhook => "webhook",
        }
    }

    /// Parses an action kind string case-insensitively.
    pub fn from_str_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "os_notification" | "notification" => Some(Self::OsNotification),
            "dry_run_clean_preview" | "dry_run_clean" => Some(Self::DryRunCleanPreview),
            "suggest_app_sleep" | "app_sleep" => Some(Self::SuggestAppSleep),
            "probalance_restrain" | "probalance" => Some(Self::ProBalanceRestrain),
            "hook" => Some(Self::Hook),
            "webhook" => Some(Self::Webhook),
            _ => None,
        }
    }
}

impl fmt::Display for TriggerActionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validated non-shell `Hook` target produced by [`validate_trigger_hook_target`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatedTriggerHook {
    /// Internal allowlisted preset action name.
    AllowlistedPreset(String),
    /// Canonicalized absolute non-shell executable path plus validated arguments.
    CanonicalExecutable {
        executable: PathBuf,
        args: Vec<String>,
    },
}

fn is_disallowed_shell_path(path: &Path) -> bool {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    let lower = file_name.to_ascii_lowercase();
    let stem = lower
        .strip_suffix(".exe")
        .or_else(|| lower.strip_suffix(".cmd"))
        .or_else(|| lower.strip_suffix(".bat"))
        .or_else(|| lower.strip_suffix(".com"))
        .or_else(|| lower.strip_suffix(".ps1"))
        .unwrap_or(&lower);
    if DISALLOWED_SHELL_BASENAMES.contains(&stem) {
        return true;
    }
    // Block versioned interpreter binaries such as `python3.12`, `perl5.38`, `ruby3.3`, `php8.3`.
    let base_alpha = stem.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    matches!(
        base_alpha,
        "python" | "pypy" | "perl" | "ruby" | "php" | "lua" | "node" | "tclsh"
    )
}

/// Strictly validates a [`TriggerActionKind::Hook`] `action_target`.
///
/// Accepts ONLY:
/// 1. An exact match in [`ALLOWED_TRIGGER_HOOK_PRESETS`], OR
/// 2. A canonicalized absolute path to an existing regular non-shell executable file
///    with optional plain arguments containing zero shell metacharacters or `-c`/`/C` flags.
pub fn validate_trigger_hook_target(target: &str) -> Result<ValidatedTriggerHook, MonitorError> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(MonitorError::InvalidAction(
            "trigger hook target must not be empty".to_string(),
        ));
    }

    if ALLOWED_TRIGGER_HOOK_PRESETS.contains(&trimmed) {
        return Ok(ValidatedTriggerHook::AllowlistedPreset(trimmed.to_string()));
    }

    if trimmed.chars().any(|c| SHELL_METACHARS.contains(&c)) {
        return Err(MonitorError::InvalidAction(
            "trigger hook target contains disallowed shell metacharacters".to_string(),
        ));
    }
    if trimmed.contains('\'') || trimmed.contains('"') {
        return Err(MonitorError::InvalidAction(
            "trigger hook target must not contain shell quoting".to_string(),
        ));
    }

    let mut parts = trimmed.split_whitespace();
    let Some(raw_exe) = parts.next() else {
        return Err(MonitorError::InvalidAction(
            "trigger hook executable is missing".to_string(),
        ));
    };

    let exe_path = Path::new(raw_exe);
    if !exe_path.is_absolute() {
        return Err(MonitorError::InvalidAction(format!(
            "trigger hook '{raw_exe}' is not an allowlisted preset or absolute executable path"
        )));
    }
    if exe_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(MonitorError::InvalidAction(
            "trigger hook path must not contain '..' traversal".to_string(),
        ));
    }
    if is_disallowed_shell_path(exe_path) {
        return Err(MonitorError::InvalidAction(format!(
            "trigger hook refuses shell/interpreter executable '{raw_exe}'"
        )));
    }

    let canonical = std::fs::canonicalize(exe_path).map_err(|err| {
        MonitorError::InvalidAction(format!(
            "trigger hook executable '{raw_exe}' could not be canonicalized: {err}"
        ))
    })?;
    if is_disallowed_shell_path(&canonical) {
        return Err(MonitorError::InvalidAction(format!(
            "trigger hook resolved to disallowed shell executable '{}'",
            canonical.display()
        )));
    }
    let meta = std::fs::metadata(&canonical).map_err(|err| {
        MonitorError::InvalidAction(format!(
            "trigger hook executable '{}' cannot be inspected: {err}",
            canonical.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(MonitorError::InvalidAction(format!(
            "trigger hook '{}' is not a regular file",
            canonical.display()
        )));
    }

    let mut args = Vec::new();
    for arg in parts {
        let lower = arg.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "-c" | "/c"
                | "-e"
                | "/e"
                | "--eval"
                | "-eval"
                | "-r"
                | "--exec"
                | "-command"
                | "--command"
                | "/command"
                | "-encodedcommand"
                | "--encodedcommand"
                | "-enc"
        ) {
            return Err(MonitorError::InvalidAction(format!(
                "trigger hook argument '{arg}' is rejected"
            )));
        }
        args.push(arg.to_string());
    }

    Ok(ValidatedTriggerHook::CanonicalExecutable {
        executable: canonical,
        args,
    })
}

/// Executes a pre-validated [`ValidatedTriggerHook`] directly without invoking any shell.
pub fn execute_validated_trigger_hook(hook: &ValidatedTriggerHook) -> Result<String, MonitorError> {
    execute_validated_trigger_hook_with_timeout(hook, TRIGGER_HOOK_TIMEOUT)
}

fn execute_validated_trigger_hook_with_timeout(
    hook: &ValidatedTriggerHook,
    timeout: std::time::Duration,
) -> Result<String, MonitorError> {
    match hook {
        ValidatedTriggerHook::AllowlistedPreset(preset) => Ok(format!("preset:{preset}")),
        ValidatedTriggerHook::CanonicalExecutable { executable, args } => {
            let mut child = Command::new(executable)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            let deadline = std::time::Instant::now() + timeout;
            loop {
                match child.try_wait()? {
                    Some(status) => {
                        return if status.success() {
                            Ok(format!("executed:{}", executable.display()))
                        } else {
                            Err(MonitorError::InvalidAction(format!(
                                "trigger hook '{}' exited with status {status}",
                                executable.display()
                            )))
                        };
                    }
                    None => {
                        let now = std::time::Instant::now();
                        if now >= deadline {
                            crate::cmd::kill_and_reap_bounded(
                                child,
                                std::time::Duration::from_millis(200),
                            );
                            return Err(MonitorError::InvalidAction(format!(
                                "trigger hook '{}' timed out after {:?}",
                                executable.display(),
                                timeout
                            )));
                        }
                        let sleep_for = deadline
                            .saturating_duration_since(now)
                            .min(std::time::Duration::from_millis(10));
                        std::thread::sleep(sleep_for);
                    }
                }
            }
        }
    }
}

/// Alert emitted by [`TriggerEvaluator`] when a rule satisfies its sustained window and cooldown.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TriggerAlertEvent {
    /// Deterministic event ID (`<rule_id>:<epoch_ms>`).
    pub id: String,
    /// Trigger rule ID.
    pub rule_id: String,
    /// Human-readable rule name.
    pub rule_name: String,
    /// Metric evaluated.
    pub metric: TriggerMetric,
    /// Comparator evaluated.
    pub comparator: TriggerComparator,
    /// Observed metric value at firing time.
    pub observed_value: f64,
    /// Configured threshold value.
    pub threshold_value: f64,
    /// Configured non-destructive action kind.
    pub action_kind: TriggerActionKind,
    /// Optional action target (preset/binary/webhook/app ID).
    pub action_target: Option<String>,
    /// UTC timestamp when the trigger fired.
    pub triggered_at: DateTime<Utc>,
    /// Concise human-readable title.
    pub title: String,
    /// Detailed explanation of the threshold breach.
    pub detail: String,
}

/// Point-in-time metric input evaluated by [`TriggerEvaluator`].
#[derive(Debug, Clone, Default)]
pub struct TriggerEvaluationContext {
    /// Evaluation timestamp.
    pub now: DateTime<Utc>,
    /// Global CPU utilization percentage (`0..=100`).
    pub cpu_percent: Option<f64>,
    /// Physical RAM utilization percentage (`0..=100`).
    pub ram_percent: Option<f64>,
    /// Swap utilization percentage (`0..=100`).
    pub swap_percent: Option<f64>,
    /// Minimum available free disk space across mounted volumes in GiB.
    pub min_disk_free_gib: Option<f64>,
    /// Maximum NVMe/drive temperature in degrees Celsius.
    pub max_nvme_temp_celsius: Option<f64>,
    /// CPU package temperature in degrees Celsius.
    pub cpu_temp_celsius: Option<f64>,
    /// Primary battery percentage (`0..=100`).
    pub battery_percent: Option<f64>,
    /// Count of degraded/warning/failing S.M.A.R.T. drives.
    pub smart_degraded_count: Option<f64>,
    /// Optional externally supplied public IP string (ONLY used when `public_ip_opt_in == true`).
    pub public_ip: Option<String>,
    /// Explicit opt-in flag required before evaluating [`TriggerMetric::PublicIpChanged`].
    pub public_ip_opt_in: bool,
    /// Age in hours of the freshest detected local backup (`TriggerMetric::BackupStaleHours`).
    pub backup_stale_hours: Option<f64>,
    /// Minimum predicted days remaining until disk exhaustion (`TriggerMetric::DiskDaysRemaining`).
    pub disk_days_remaining: Option<f64>,
    /// GPU VRAM utilization percentage (`0..=100`), if reported by GPU sensors.
    pub vram_percent: Option<f64>,
    /// Number of idle resident LLM models currently pinning VRAM/unified memory.
    pub idle_llm_models_count: usize,
    /// Total VRAM bytes currently pinned by idle resident LLM models.
    pub idle_llm_vram_bytes: u64,
    /// Model names of idle resident LLMs pinning VRAM.
    pub idle_llm_model_names: Vec<String>,
}

impl TriggerEvaluationContext {
    /// Builds a [`TriggerEvaluationContext`] from warm [`ResourceSnapshot`] and optional hardware
    /// / predictive S.M.A.R.T. telemetry without making any network calls.
    pub fn from_snapshots(
        resources: &ResourceSnapshot,
        hardware: Option<&HardwareHealthSnapshot>,
        smart_reports: &[SmartPredictiveReport],
        now: DateTime<Utc>,
    ) -> Self {
        let ram_percent = (resources.mem_total_bytes > 0)
            .then(|| (resources.mem_used_bytes as f64 / resources.mem_total_bytes as f64) * 100.0);
        let swap_percent = (resources.swap_total_bytes > 0).then(|| {
            (resources.swap_used_bytes as f64 / resources.swap_total_bytes as f64) * 100.0
        });
        let min_disk_free_gib = resources
            .disks
            .iter()
            .filter(|d| d.total_bytes > 0)
            .map(|d| d.available_bytes as f64 / (1024.0 * 1024.0 * 1024.0))
            .reduce(f64::min);

        let hw_max_temp = hardware.into_iter().flat_map(|hw| {
            hw.smart_disks.iter().filter_map(|d| {
                d.temperature_celsius
                    .filter(|t| t.is_finite())
                    .map(f64::from)
            })
        });
        let report_max_temp = smart_reports
            .iter()
            .filter_map(|r| r.temperature_c.map(f64::from));
        let max_nvme_temp_celsius = hw_max_temp.chain(report_max_temp).reduce(f64::max);
        let battery_percent = hardware
            .and_then(|hw| hw.battery.as_ref())
            .filter(|b| b.present)
            .and_then(|b| b.percent.map(f64::from));

        let mut degraded = smart_reports
            .iter()
            .filter(|r| {
                matches!(
                    r.grade,
                    SmartHealthGrade::Warning | SmartHealthGrade::Failing
                )
            })
            .count();
        if degraded == 0
            && let Some(hw) = hardware
        {
            degraded = hw
                .smart_disks
                .iter()
                .filter(|d| d.healthy == Some(false))
                .count();
        }

        Self {
            now,
            cpu_percent: Some(f64::from(resources.cpu_total_percent)),
            ram_percent,
            swap_percent,
            min_disk_free_gib,
            max_nvme_temp_celsius,
            cpu_temp_celsius: resources.cpu_temp_celsius.map(f64::from),
            battery_percent,
            smart_degraded_count: Some(degraded as f64),
            public_ip: None,
            public_ip_opt_in: false,
            backup_stale_hours: None,
            disk_days_remaining: None,
            vram_percent: None,
            idle_llm_models_count: 0,
            idle_llm_vram_bytes: 0,
            idle_llm_model_names: Vec::new(),
        }
    }

    /// Populates `backup_stale_hours` from a read-only [`BackupHealthReport`].
    #[must_use]
    pub fn with_backup_report(mut self, report: &BackupHealthReport) -> Self {
        self.backup_stale_hours = report.freshest_backup_age_hours;
        self
    }

    /// Populates `disk_days_remaining` from a [`DiskForecastReport`].
    #[must_use]
    pub fn with_disk_forecast(mut self, report: &DiskForecastReport) -> Self {
        self.disk_days_remaining = report.min_days_remaining;
        self
    }

    /// Populates idle-LLM VRAM pinning context and GPU VRAM utilization from
    /// [`LiveLocalLlmSnapshot`] and optional [`DeepSensorsSnapshot`].
    #[must_use]
    pub fn with_local_llm_snapshot(
        mut self,
        snapshot: &LiveLocalLlmSnapshot,
        sensors: Option<&DeepSensorsSnapshot>,
        idle_threshold_secs: u64,
    ) -> Self {
        let gpu_vram_pct = sensors.and_then(|s| {
            s.gpus
                .iter()
                .filter_map(|g| match (g.vram_used_bytes, g.vram_total_bytes) {
                    (Some(used), Some(total)) if total > 0 => {
                        Some((used as f64 / total as f64) * 100.0)
                    }
                    _ => None,
                })
                .reduce(f64::max)
        });
        self.vram_percent = gpu_vram_pct;

        let idle_models: Vec<_> = snapshot
            .models
            .iter()
            .filter(|m| {
                m.resident_vram_bytes.unwrap_or(0) > 0
                    && is_resident_model_idle(m, idle_threshold_secs)
            })
            .collect();
        self.idle_llm_models_count = idle_models.len();
        self.idle_llm_vram_bytes = idle_models
            .iter()
            .filter_map(|m| m.resident_vram_bytes)
            .fold(0u64, u64::saturating_add);
        self.idle_llm_model_names = idle_models
            .iter()
            .map(|m| format!("{}:{}", m.runtime.as_str(), m.model_name))
            .collect();
        self
    }
}

/// Returns the default opt-in `IdleLlmVramPressurePercent` rule template (`enabled: false`,
/// fires when idle resident LLM models pin VRAM and RAM/VRAM pressure exceeds `85%`).
pub fn default_idle_llm_vram_trigger_rule(now_ms: i64) -> TriggerRuleRecord {
    TriggerRuleRecord {
        id: "builtin-idle-llm-vram-pressure".to_string(),
        name: "Idle LLM Pinning VRAM >85% (Opt-In)".to_string(),
        enabled: false,
        metric: TriggerMetric::IdleLlmVramPressurePercent
            .as_str()
            .to_string(),
        comparator: TriggerComparator::Gt.as_str().to_string(),
        threshold_value: 85.0,
        sustained_secs: 60,
        action_kind: TriggerActionKind::OsNotification.as_str().to_string(),
        action_target: None,
        cooldown_secs: 300,
        last_triggered_ms: None,
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
    }
}

/// Returns the default `PublicIpChanged` rule template with `enabled: false` so startup never
/// triggers or probes external endpoints automatically.
pub fn default_public_ip_trigger_rule(now_ms: i64) -> TriggerRuleRecord {
    TriggerRuleRecord {
        id: "builtin-public-ip-changed".to_string(),
        name: "Public IP Changed (Opt-In)".to_string(),
        enabled: false,
        metric: TriggerMetric::PublicIpChanged.as_str().to_string(),
        comparator: TriggerComparator::Changed.as_str().to_string(),
        threshold_value: 1.0,
        sustained_secs: 0,
        action_kind: TriggerActionKind::OsNotification.as_str().to_string(),
        action_target: None,
        cooldown_secs: 300,
        last_triggered_ms: None,
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
    }
}

/// Stateful trigger evaluator tracking sustained-duration windows and per-rule cooldowns.
#[derive(Debug, Default)]
pub struct TriggerEvaluator {
    sustained_since: HashMap<String, DateTime<Utc>>,
    last_fired_at: HashMap<String, DateTime<Utc>>,
    prev_numeric: HashMap<String, f64>,
    prev_public_ip_by_rule: HashMap<String, String>,
}

impl TriggerEvaluator {
    /// Creates an empty [`TriggerEvaluator`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the timestamp when `rule_id` entered its current sustained breach window, if active.
    pub fn sustained_since(&self, rule_id: &str) -> Option<DateTime<Utc>> {
        self.sustained_since.get(rule_id).copied()
    }

    /// Evaluates `rules` against `ctx` and returns newly fired [`TriggerAlertEvent`] alerts.
    pub fn evaluate(
        &mut self,
        rules: &[TriggerRuleRecord],
        ctx: &TriggerEvaluationContext,
    ) -> Vec<TriggerAlertEvent> {
        let mut fired = Vec::new();
        let active_ids: std::collections::HashSet<&str> =
            rules.iter().map(|r| r.id.as_str()).collect();
        self.sustained_since
            .retain(|id, _| active_ids.contains(id.as_str()));
        self.prev_numeric
            .retain(|id, _| active_ids.contains(id.as_str()));
        self.prev_public_ip_by_rule
            .retain(|id, _| active_ids.contains(id.as_str()));

        for rule in rules {
            if !rule.enabled {
                self.sustained_since.remove(&rule.id);
                continue;
            }
            let Some(metric) = TriggerMetric::from_str_id(&rule.metric) else {
                continue;
            };
            let Some(comparator) = TriggerComparator::from_str_id(&rule.comparator) else {
                continue;
            };
            let Some(action_kind) = TriggerActionKind::from_str_id(&rule.action_kind) else {
                continue;
            };

            if metric == TriggerMetric::PublicIpChanged {
                if !ctx.public_ip_opt_in {
                    self.sustained_since.remove(&rule.id);
                    continue;
                }
                let Some(ref cur_ip) = ctx.public_ip else {
                    continue;
                };
                let trimmed = cur_ip.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Some(prev_ip) = self.prev_public_ip_by_rule.get(&rule.id).cloned() else {
                    // Establish baseline on first opt-in observation without firing.
                    self.prev_public_ip_by_rule
                        .insert(rule.id.clone(), trimmed.to_string());
                    self.sustained_since.remove(&rule.id);
                    continue;
                };
                if prev_ip == trimmed {
                    self.sustained_since.remove(&rule.id);
                    continue;
                }
                if !self.check_sustained_and_cooldown(rule, ctx.now) {
                    continue;
                }
                // Commit baseline only once the sustained window/cooldown is met and the alert fires.
                self.prev_public_ip_by_rule
                    .insert(rule.id.clone(), trimmed.to_string());
                self.sustained_since.remove(&rule.id);
                self.last_fired_at.insert(rule.id.clone(), ctx.now);
                fired.push(TriggerAlertEvent {
                    id: format!("{}:{}", rule.id, ctx.now.timestamp_millis()),
                    rule_id: rule.id.clone(),
                    rule_name: rule.name.clone(),
                    metric,
                    comparator,
                    observed_value: 1.0,
                    threshold_value: rule.threshold_value,
                    action_kind,
                    action_target: rule.action_target.clone(),
                    triggered_at: ctx.now,
                    title: rule.name.clone(),
                    detail: format!("Public IP changed from {prev_ip} to {trimmed}"),
                });
                continue;
            }

            let Some(observed) = extract_metric_value(metric, ctx) else {
                self.sustained_since.remove(&rule.id);
                continue;
            };
            if !observed.is_finite() {
                self.sustained_since.remove(&rule.id);
                continue;
            }

            let condition_met = match comparator {
                TriggerComparator::Gt => observed > rule.threshold_value,
                TriggerComparator::Gte => observed >= rule.threshold_value,
                TriggerComparator::Lt => observed < rule.threshold_value,
                TriggerComparator::Lte => observed <= rule.threshold_value,
                TriggerComparator::Changed => match self.prev_numeric.get(&rule.id).copied() {
                    Some(prev) => (prev - observed).abs() > f64::EPSILON,
                    None => {
                        self.prev_numeric.insert(rule.id.clone(), observed);
                        false
                    }
                },
            };

            if !condition_met {
                self.sustained_since.remove(&rule.id);
                continue;
            }

            if !self.check_sustained_and_cooldown(rule, ctx.now) {
                continue;
            }

            if comparator == TriggerComparator::Changed {
                self.prev_numeric.insert(rule.id.clone(), observed);
                self.sustained_since.remove(&rule.id);
            }
            self.last_fired_at.insert(rule.id.clone(), ctx.now);
            let detail = if metric == TriggerMetric::IdleLlmVramPressurePercent
                && !ctx.idle_llm_model_names.is_empty()
            {
                let mib = ctx.idle_llm_vram_bytes / (1024 * 1024);
                format!(
                    "{} ({:.1}%) {} threshold ({:.1}%) for >= {}s — {} idle model(s) pinning {} MiB VRAM: {}",
                    metric,
                    observed,
                    comparator,
                    rule.threshold_value,
                    rule.sustained_secs,
                    ctx.idle_llm_models_count,
                    mib,
                    ctx.idle_llm_model_names.join(", ")
                )
            } else {
                format!(
                    "{} ({:.1}) {} threshold ({:.1}) for >= {}s",
                    metric, observed, comparator, rule.threshold_value, rule.sustained_secs
                )
            };
            fired.push(TriggerAlertEvent {
                id: format!("{}:{}", rule.id, ctx.now.timestamp_millis()),
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                metric,
                comparator,
                observed_value: observed,
                threshold_value: rule.threshold_value,
                action_kind,
                action_target: rule.action_target.clone(),
                triggered_at: ctx.now,
                title: rule.name.clone(),
                detail,
            });
        }

        fired
    }

    fn check_sustained_and_cooldown(
        &mut self,
        rule: &TriggerRuleRecord,
        now: DateTime<Utc>,
    ) -> bool {
        let since = *self.sustained_since.entry(rule.id.clone()).or_insert(now);
        let elapsed_secs = now.signed_duration_since(since).num_seconds().max(0) as u64;
        if elapsed_secs < rule.sustained_secs {
            return false;
        }

        let last_fired = self.last_fired_at.get(&rule.id).copied().or_else(|| {
            rule.last_triggered_ms
                .and_then(DateTime::from_timestamp_millis)
        });
        if let Some(prev) = last_fired {
            let since_fire = now.signed_duration_since(prev).num_seconds().max(0) as u64;
            if since_fire < rule.cooldown_secs {
                return false;
            }
        }
        true
    }
}

fn extract_metric_value(metric: TriggerMetric, ctx: &TriggerEvaluationContext) -> Option<f64> {
    match metric {
        TriggerMetric::CpuPercent => ctx.cpu_percent,
        TriggerMetric::RamPercent => ctx.ram_percent,
        TriggerMetric::SwapPercent => ctx.swap_percent,
        TriggerMetric::DiskFreeGib => ctx.min_disk_free_gib,
        TriggerMetric::NvmeTempCelsius => ctx.max_nvme_temp_celsius,
        TriggerMetric::CpuTempCelsius => ctx.cpu_temp_celsius,
        TriggerMetric::BatteryPercent => ctx.battery_percent,
        TriggerMetric::SmartDegraded => ctx.smart_degraded_count,
        TriggerMetric::PublicIpChanged => None,
        TriggerMetric::BackupStaleHours => ctx.backup_stale_hours,
        TriggerMetric::DiskDaysRemaining => ctx.disk_days_remaining,
        TriggerMetric::IdleLlmVramPressurePercent => {
            if ctx.idle_llm_models_count > 0 && ctx.idle_llm_vram_bytes > 0 {
                match (ctx.ram_percent, ctx.vram_percent) {
                    (Some(r), Some(v)) => Some(r.max(v)),
                    (Some(r), None) => Some(r),
                    (None, Some(v)) => Some(v),
                    (None, None) => None,
                }
            } else {
                Some(0.0)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn sample_rule(
        id: &str,
        metric: TriggerMetric,
        cmp: TriggerComparator,
        threshold: f64,
    ) -> TriggerRuleRecord {
        TriggerRuleRecord {
            id: id.to_string(),
            name: format!("Rule {id}"),
            enabled: true,
            metric: metric.as_str().to_string(),
            comparator: cmp.as_str().to_string(),
            threshold_value: threshold,
            sustained_secs: 30,
            action_kind: TriggerActionKind::OsNotification.as_str().to_string(),
            action_target: None,
            cooldown_secs: 120,
            last_triggered_ms: None,
            created_at_ms: 0,
            updated_at_ms: 0,
        }
    }

    #[test]
    fn sustained_duration_prevents_single_spike_and_enforces_cooldown() {
        let t0 = Utc::now();
        let rules = vec![sample_rule(
            "cpu-high",
            TriggerMetric::CpuPercent,
            TriggerComparator::Gt,
            85.0,
        )];
        let mut eval = TriggerEvaluator::new();

        // Single spike -> starts sustained window, does not fire.
        let e1 = eval.evaluate(
            &rules,
            &TriggerEvaluationContext {
                now: t0,
                cpu_percent: Some(92.0),
                ..Default::default()
            },
        );
        assert!(e1.is_empty());

        // Drops below threshold -> resets window.
        let e2 = eval.evaluate(
            &rules,
            &TriggerEvaluationContext {
                now: t0 + Duration::seconds(20),
                cpu_percent: Some(40.0),
                ..Default::default()
            },
        );
        assert!(e2.is_empty());
        assert!(eval.sustained_since("cpu-high").is_none());

        // New breach at +30s -> needs another 30s sustained.
        let e3 = eval.evaluate(
            &rules,
            &TriggerEvaluationContext {
                now: t0 + Duration::seconds(30),
                cpu_percent: Some(95.0),
                ..Default::default()
            },
        );
        assert!(e3.is_empty());

        // Still breaching at +60s -> fires!
        let e4 = eval.evaluate(
            &rules,
            &TriggerEvaluationContext {
                now: t0 + Duration::seconds(60),
                cpu_percent: Some(96.0),
                ..Default::default()
            },
        );
        assert_eq!(e4.len(), 1);
        assert_eq!(e4[0].rule_id, "cpu-high");

        // During 120s cooldown -> suppressed.
        let e5 = eval.evaluate(
            &rules,
            &TriggerEvaluationContext {
                now: t0 + Duration::seconds(100),
                cpu_percent: Some(98.0),
                ..Default::default()
            },
        );
        assert!(e5.is_empty());

        // After cooldown -> fires again.
        let e6 = eval.evaluate(
            &rules,
            &TriggerEvaluationContext {
                now: t0 + Duration::seconds(185),
                cpu_percent: Some(99.0),
                ..Default::default()
            },
        );
        assert_eq!(e6.len(), 1);
    }

    #[test]
    fn public_ip_trigger_defaults_disabled_and_requires_opt_in() {
        let t0 = Utc::now();
        let mut rule = default_public_ip_trigger_rule(t0.timestamp_millis());
        assert!(!rule.enabled);

        let mut eval = TriggerEvaluator::new();
        let ctx_no_opt_in = TriggerEvaluationContext {
            now: t0,
            public_ip: Some("203.0.113.10".to_string()),
            public_ip_opt_in: false,
            ..Default::default()
        };
        assert!(eval.evaluate(&[rule.clone()], &ctx_no_opt_in).is_empty());

        rule.enabled = true;
        assert!(eval.evaluate(&[rule.clone()], &ctx_no_opt_in).is_empty());

        // First opt-in observation establishes baseline without false-firing.
        let ctx1 = TriggerEvaluationContext {
            now: t0 + Duration::seconds(5),
            public_ip: Some("203.0.113.10".to_string()),
            public_ip_opt_in: true,
            ..Default::default()
        };
        assert!(eval.evaluate(&[rule.clone()], &ctx1).is_empty());

        // IP change under opt-in fires cleanly.
        let ctx2 = TriggerEvaluationContext {
            now: t0 + Duration::seconds(10),
            public_ip: Some("203.0.113.42".to_string()),
            public_ip_opt_in: true,
            ..Default::default()
        };
        let events = eval.evaluate(&[rule], &ctx2);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].metric, TriggerMetric::PublicIpChanged);
    }

    #[test]
    fn hook_validation_rejects_shells_and_allows_presets() {
        assert_eq!(
            validate_trigger_hook_target("smart-care-preview").expect("preset allowed"),
            ValidatedTriggerHook::AllowlistedPreset("smart-care-preview".to_string())
        );

        assert!(validate_trigger_hook_target("").is_err());
        assert!(validate_trigger_hook_target("sh -c 'rm -rf /'").is_err());
        assert!(validate_trigger_hook_target("/bin/sh -c id").is_err());
        assert!(validate_trigger_hook_target("/bin/bash").is_err());
        assert!(validate_trigger_hook_target("cmd /C dir").is_err());
        assert!(validate_trigger_hook_target("relative/bin").is_err());
        assert!(validate_trigger_hook_target("/usr/bin/env sh").is_err());
        assert!(validate_trigger_hook_target("/usr/bin/true; echo pwn").is_err());
        assert!(validate_trigger_hook_target("/usr/bin/python3 -c print(1)").is_err());
        assert!(validate_trigger_hook_target("/usr/bin/node -e process.exit()").is_err());
        assert!(validate_trigger_hook_target("/usr/bin/timeout 5 true").is_err());
    }

    #[test]
    fn mon07_mon20_changed_sustained_window_timeout_and_smart_reports_temp() {
        let t0 = Utc::now();
        let mut ip_rule = default_public_ip_trigger_rule(t0.timestamp_millis());
        ip_rule.enabled = true;
        ip_rule.sustained_secs = 20;
        ip_rule.cooldown_secs = 0;

        let mut num_rule = sample_rule(
            "temp-changed",
            TriggerMetric::NvmeTempCelsius,
            TriggerComparator::Changed,
            0.0,
        );
        num_rule.sustained_secs = 20;
        num_rule.cooldown_secs = 0;

        let mut eval = TriggerEvaluator::new();
        let rules = vec![ip_rule, num_rule];

        // Tick 0 establishes baselines.
        assert!(
            eval.evaluate(
                &rules,
                &TriggerEvaluationContext {
                    now: t0,
                    public_ip_opt_in: true,
                    public_ip: Some("198.51.100.1".into()),
                    max_nvme_temp_celsius: Some(40.0),
                    ..Default::default()
                }
            )
            .is_empty()
        );

        // Tick +10s starts sustained windows for both Changed & PublicIpChanged without firing.
        assert!(
            eval.evaluate(
                &rules,
                &TriggerEvaluationContext {
                    now: t0 + Duration::seconds(10),
                    public_ip_opt_in: true,
                    public_ip: Some("203.0.113.2".into()),
                    max_nvme_temp_celsius: Some(55.0),
                    ..Default::default()
                }
            )
            .is_empty()
        );

        // Tick +35s completes sustained_secs >= 20 -> both rules MUST fire!
        let fired = eval.evaluate(
            &rules,
            &TriggerEvaluationContext {
                now: t0 + Duration::seconds(35),
                public_ip_opt_in: true,
                public_ip: Some("203.0.113.2".into()),
                max_nvme_temp_celsius: Some(55.0),
                ..Default::default()
            },
        );
        assert_eq!(fired.len(), 2);

        // MON-20: from_snapshots incorporates `smart_reports` temperature when `smart_disks` has None.
        let res = ResourceSnapshot {
            captured_at: t0,
            cpu_total_percent: 5.0,
            cpu_per_core: vec![5.0],
            load_avg: [0.0; 3],
            mem_total_bytes: 100,
            mem_used_bytes: 50,
            mem_available_bytes: 50,
            swap_total_bytes: 0,
            swap_used_bytes: 0,
            net_rx_bytes_per_sec: 0.0,
            net_tx_bytes_per_sec: 0.0,
            net_total_rx_bytes: 0,
            net_total_tx_bytes: 0,
            disks: Vec::new(),
            top_processes: Vec::new(),
            process_energy: Vec::new(),
            cpu_temp_celsius: None,
            gpu_temp_celsius: None,
            gpu_usage_percent: None,
            memory_composition: None,
            cpu_core_clusters: Vec::new(),
            hardware_spec: None,
        };
        let reports = vec![SmartPredictiveReport {
            device_id: "/dev/nvme0".into(),
            temperature_c: Some(61),
            ..Default::default()
        }];
        let ctx = TriggerEvaluationContext::from_snapshots(&res, None, &reports, t0);
        assert_eq!(ctx.max_nvme_temp_celsius, Some(61.0));

        // DiskDaysRemaining evaluation via with_disk_forecast.
        let disk_rule = sample_rule(
            "disk-eta-low",
            TriggerMetric::DiskDaysRemaining,
            TriggerComparator::Lt,
            14.0,
        );
        let mut eta_eval = TriggerEvaluator::new();
        let mut eta_ctx = TriggerEvaluationContext {
            now: t0,
            disk_days_remaining: Some(10.0),
            ..Default::default()
        };
        assert!(
            eta_eval
                .evaluate(std::slice::from_ref(&disk_rule), &eta_ctx)
                .is_empty()
        );
        eta_ctx.now = t0 + Duration::seconds(35);
        let eta_fired = eta_eval.evaluate(&[disk_rule], &eta_ctx);
        assert_eq!(eta_fired.len(), 1);
        assert_eq!(eta_fired[0].metric, TriggerMetric::DiskDaysRemaining);

        #[cfg(unix)]
        if Path::new("/bin/sleep").is_file() {
            let hook = ValidatedTriggerHook::CanonicalExecutable {
                executable: PathBuf::from("/bin/sleep"),
                args: vec!["2".into()],
            };
            let res_timeout = execute_validated_trigger_hook_with_timeout(
                &hook,
                std::time::Duration::from_millis(80),
            );
            assert!(res_timeout.is_err());
        }
    }

    #[test]
    fn idle_llm_vram_pressure_trigger_requires_idle_resident_model_and_pressure() {
        use crate::local_llm::{LocalLlmRuntimeKind, ResidentLlmModel};
        let t0 = Utc::now();
        let mut rule = default_idle_llm_vram_trigger_rule(t0.timestamp_millis());
        assert!(
            !rule.enabled,
            "idle LLM VRAM trigger must be opt-in by default"
        );
        rule.enabled = true;
        rule.sustained_secs = 0;

        let mut eval = TriggerEvaluator::new();
        // High RAM pressure (91%), but NO idle LLM pinning VRAM -> must NOT fire.
        let ctx_no_llm = TriggerEvaluationContext {
            now: t0,
            ram_percent: Some(91.0),
            ..Default::default()
        };
        assert!(
            eval.evaluate(std::slice::from_ref(&rule), &ctx_no_llm)
                .is_empty()
        );

        // Idle LLM pinning 5 GiB VRAM + 91% RAM pressure -> fires!
        let snap = LiveLocalLlmSnapshot {
            captured_at: t0,
            models: vec![ResidentLlmModel {
                runtime: LocalLlmRuntimeKind::Ollama,
                model_name: "llama3.1:8b".into(),
                model_id: None,
                resident_vram_bytes: Some(5 * 1024 * 1024 * 1024),
                resident_ram_bytes: Some(0),
                total_size_bytes: 5 * 1024 * 1024 * 1024,
                gpu_layer_percent: Some(100),
                cpu_layer_percent: Some(0),
                layer_split_label: Some("100% GPU".into()),
                keep_alive_ttl: Some("2m".into()),
                keep_alive_remaining_secs: Some(120),
                idle_duration_secs: Some(180),
                context_length: Some(8192),
                pid: None,
                unload_supported: true,
            }],
            total_resident_vram_bytes: 5 * 1024 * 1024 * 1024,
            total_resident_ram_bytes: 0,
            idle_models_count: 1,
            runtimes_probed: vec!["ollama".into()],
            notes: Vec::new(),
        };
        let ctx_with_llm = ctx_no_llm.with_local_llm_snapshot(&snap, None, 60);
        let fired = eval.evaluate(&[rule], &ctx_with_llm);
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].metric, TriggerMetric::IdleLlmVramPressurePercent);
        assert!(fired[0].detail.contains("llama3.1:8b"));
    }
}
