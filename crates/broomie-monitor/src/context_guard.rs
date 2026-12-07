//! Context-aware scheduled Smart Care guard and low-disk-space alert evaluation (F21).

use std::collections::HashSet;

use broomie_platform::ProcessInspector;
use chrono::{DateTime, Local, Timelike, Utc};
use serde::{Deserialize, Serialize};

use crate::agents::{
    AgentNode, AgentRole, AgentSignatures, AgentState, ClassifierThresholds, scan_agent_tree,
};
use crate::hardware::{BatteryHealth, sample_hardware_health};
use crate::resources::{DiskStats, collect_disks_from_sysinfo};

const DEFAULT_SCHEDULE_INTERVAL_HOURS: u64 = 24;
const DEFAULT_QUIET_HOURS_START: u8 = 22;
const DEFAULT_QUIET_HOURS_END: u8 = 7;
const DEFAULT_LOW_DISK_ALERT_FREE_PERCENT: u8 = 10;

/// Policy governing context-aware scheduled Smart Care runs and low-disk alerts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SmartCareSchedulePolicy {
    /// Whether periodic scheduled Smart Care runs are enabled.
    pub enabled: bool,
    /// Interval between scheduled Smart Care runs, in hours.
    pub interval_hours: u64,
    /// Whether to defer scheduled runs while running on battery power.
    pub defer_on_battery: bool,
    /// Optional local start hour (`0..=23`) for quiet hours deferral.
    pub quiet_hours_start: Option<u8>,
    /// Optional local end hour (`0..=23`) for quiet hours deferral.
    pub quiet_hours_end: Option<u8>,
    /// Whether to defer scheduled runs when coding agents are actively working.
    pub defer_when_agents_active: bool,
    /// Free disk percentage threshold (`<=`) below which a [`LowDiskAlert`] is raised (`0` disables).
    pub low_disk_alert_free_percent: u8,
}

impl Default for SmartCareSchedulePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_hours: DEFAULT_SCHEDULE_INTERVAL_HOURS,
            defer_on_battery: true,
            quiet_hours_start: Some(DEFAULT_QUIET_HOURS_START),
            quiet_hours_end: Some(DEFAULT_QUIET_HOURS_END),
            defer_when_agents_active: true,
            low_disk_alert_free_percent: DEFAULT_LOW_DISK_ALERT_FREE_PERCENT,
        }
    }
}

/// Reason a scheduled Smart Care run was deferred due to user/system context.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SmartCareDeferReason {
    /// Device is running on battery power (not plugged in / not charging).
    OnBattery {
        /// Current battery charge percentage if known.
        percent: Option<f32>,
    },
    /// Current local hour falls inside the configured quiet-hours window.
    QuietHours {
        /// Current local hour (`0..=23`).
        current_hour: u8,
        /// Quiet-hours window start hour (`0..=23`).
        start_hour: u8,
        /// Quiet-hours window end hour (`0..=23`).
        end_hour: u8,
    },
    /// One or more coding agents are actively running.
    ActiveCodingAgents {
        /// Number of active coding agent harness instances.
        count: usize,
        /// Distinct active harness IDs detected.
        harnesses: Vec<String>,
    },
}

/// Low-disk-space alert for a mounted filesystem breaching the configured free-percent threshold.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LowDiskAlert {
    /// Filesystem mount point path.
    pub mount_point: String,
    /// Total filesystem capacity in bytes.
    pub total_bytes: u64,
    /// Available space for non-root users in bytes.
    pub available_bytes: u64,
    /// Free space percentage (`0.0..=100.0`).
    pub free_percent: f32,
    /// Configured free-percent alert threshold.
    pub threshold_percent: u8,
}

/// Result of evaluating whether scheduled Smart Care should run in the current context.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SmartCareContextEvaluation {
    /// `true` when no deferral guards triggered (`defer_reasons.is_empty()`).
    pub should_run: bool,
    /// Active deferral reasons preventing an unattended scheduled run right now.
    pub defer_reasons: Vec<SmartCareDeferReason>,
    /// Filesystems whose free space is at or below `low_disk_alert_free_percent`.
    pub low_disk_alerts: Vec<LowDiskAlert>,
    /// UTC timestamp when the context evaluation was performed.
    pub evaluated_at: DateTime<Utc>,
}

/// Returns `true` if `current_hour` lies inside `[start, end)`, supporting both
/// same-day windows (e.g. `13..15`) and overnight wrap-around windows (e.g. `22..7`).
pub fn is_in_quiet_hours(current_hour: u8, start: u8, end: u8) -> bool {
    let h = current_hour % 24;
    let s = start % 24;
    let e = end % 24;
    if s == e {
        return false;
    }
    if s < e {
        h >= s && h < e
    } else {
        h >= s || h < e
    }
}

/// Pure, deterministic evaluation of Smart Care context guards and low-disk alerts.
pub fn evaluate_smart_care_context_pure(
    policy: &SmartCareSchedulePolicy,
    battery: Option<&BatteryHealth>,
    active_agent_harnesses: &[String],
    disks: &[DiskStats],
    current_hour: u8,
) -> SmartCareContextEvaluation {
    let mut defer_reasons = Vec::new();

    if policy.defer_on_battery
        && let Some(bat) = battery
        && bat.present
        && !bat.charging
    {
        defer_reasons.push(SmartCareDeferReason::OnBattery {
            percent: bat.percent,
        });
    }

    if let (Some(start), Some(end)) = (policy.quiet_hours_start, policy.quiet_hours_end)
        && is_in_quiet_hours(current_hour, start, end)
    {
        defer_reasons.push(SmartCareDeferReason::QuietHours {
            current_hour: current_hour % 24,
            start_hour: start % 24,
            end_hour: end % 24,
        });
    }

    if policy.defer_when_agents_active {
        let mut count = 0usize;
        let mut seen = HashSet::new();
        let mut harnesses = Vec::new();
        for harness in active_agent_harnesses {
            let trimmed = harness.trim();
            if trimmed.is_empty() {
                continue;
            }
            count += 1;
            if seen.insert(trimmed.to_string()) {
                harnesses.push(trimmed.to_string());
            }
        }
        if count > 0 {
            defer_reasons.push(SmartCareDeferReason::ActiveCodingAgents { count, harnesses });
        }
    }

    let mut low_disk_alerts = Vec::new();
    if policy.low_disk_alert_free_percent > 0 {
        let threshold = f32::from(policy.low_disk_alert_free_percent);
        for disk in disks {
            if disk.total_bytes == 0 {
                continue;
            }
            let available = disk.available_bytes.min(disk.total_bytes);
            let free_percent = ((available as f64 / disk.total_bytes as f64) * 100.0) as f32;
            if free_percent <= threshold {
                low_disk_alerts.push(LowDiskAlert {
                    mount_point: disk.mount_point.to_string_lossy().into_owned(),
                    total_bytes: disk.total_bytes,
                    available_bytes: available,
                    free_percent,
                    threshold_percent: policy.low_disk_alert_free_percent,
                });
            }
        }
    }

    SmartCareContextEvaluation {
        should_run: defer_reasons.is_empty(),
        defer_reasons,
        low_disk_alerts,
        evaluated_at: Utc::now(),
    }
}

/// Evaluates Smart Care context against live battery telemetry, active agent processes via
/// `inspector`, host disks via `sysinfo::Disks`, and the current local hour.
pub fn evaluate_smart_care_context(
    policy: &SmartCareSchedulePolicy,
    inspector: &dyn ProcessInspector,
) -> SmartCareContextEvaluation {
    let hardware = sample_hardware_health();
    let signatures = AgentSignatures::default();
    let active_harnesses =
        match scan_agent_tree(inspector, &signatures, &ClassifierThresholds::default()) {
            Ok(snapshot) => {
                let mut out = Vec::new();
                collect_active_harnesses(&snapshot.roots, &signatures, &mut out);
                out
            }
            Err(err) => {
                tracing::debug!(error = %err, "failed to scan agent tree for smart care guard");
                Vec::new()
            }
        };

    let disks = match sysinfo::Disks::new_with_refreshed_list() {
        Ok(disk_list) => collect_disks_from_sysinfo(&disk_list, None),
        Err(err) => {
            tracing::debug!(error = %err, "failed to refresh sysinfo::Disks for smart care guard");
            Vec::new()
        }
    };

    let current_hour = u8::try_from(Local::now().hour()).unwrap_or(0);
    evaluate_smart_care_context_pure(
        policy,
        hardware.battery.as_ref(),
        &active_harnesses,
        &disks,
        current_hour,
    )
}

fn collect_active_harnesses(
    nodes: &[AgentNode],
    signatures: &AgentSignatures,
    out: &mut Vec<String>,
) {
    for node in nodes {
        if node.state == AgentState::Active
            && node.role == AgentRole::Harness
            && !signatures.is_persistent_daemon(&node.harness_id)
        {
            out.push(node.harness_id.clone());
        }
        collect_active_harnesses(&node.children, signatures, out);
    }
}
