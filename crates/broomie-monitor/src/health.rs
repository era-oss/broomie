//! Deterministic 0–100 system health scoring derived from [`ResourceSnapshot`] telemetry
//! and coding-agent anomaly counts.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

use crate::backups::BackupHealthReport;
use crate::hardware::{HardwareHealthSnapshot, SmartHealthGrade, SmartPredictiveReport};
use crate::resources::{DiskStats, ResourceSnapshot};

const GIB: u64 = 1024 * 1024 * 1024;
const MIB_F64: f64 = 1024.0 * 1024.0;
const CRITICAL_DISK_FREE_BYTES: u64 = 30 * GIB;
const CRITICAL_DISK_OVERALL_CAP: u8 = 49;
const CRITICAL_DISK_FACTOR_CAP: u8 = 4;
const CRITICAL_SMART_OVERALL_CAP: u8 = 44;
const WARNING_SMART_OVERALL_CAP: u8 = 64;
const CRITICAL_SMART_WEAR_PERCENT: u8 = 95;
const WARNING_SMART_WEAR_PERCENT: u8 = 80;
const WARNING_SMART_TEMP_C: f32 = 65.0;
const WARNING_BATTERY_HEALTH_PERCENT: f32 = 75.0;
const WARNING_BACKUP_OVERALL_CAP: u8 = 64;

const CPU_MAX_SCORE: u8 = 25;
const MEMORY_MAX_SCORE: u8 = 25;
const DISK_MAX_SCORE: u8 = 25;
const THERMAL_MAX_SCORE: u8 = 15;
const STABILITY_MAX_SCORE: u8 = 10;

/// Overall or per-factor health classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HealthGrade {
    /// Score >= 85%.
    Healthy,
    /// Score >= 65% and < 85%.
    Fair,
    /// Score >= 45% and < 65%.
    Warning,
    /// Score < 45%.
    Critical,
}

impl HealthGrade {
    /// Maps a 0–100 score to a [`HealthGrade`].
    pub fn from_score(score: u8) -> Self {
        match score {
            85..=100 => Self::Healthy,
            65..=84 => Self::Fair,
            45..=64 => Self::Warning,
            _ => Self::Critical,
        }
    }

    /// Maps a factor's `score / max_score` ratio to a [`HealthGrade`].
    pub fn from_ratio(score: u8, max_score: u8) -> Self {
        if max_score == 0 {
            return Self::Healthy;
        }
        let pct = ((f64::from(score) / f64::from(max_score)) * 100.0)
            .clamp(0.0, 100.0)
            .round() as u8;
        Self::from_score(pct)
    }

    /// Returns `true` when the grade warrants a user-visible warning.
    pub fn is_alert(self) -> bool {
        matches!(self, Self::Warning | Self::Critical)
    }
}

/// Individual weighted contributor to [`SystemHealthScore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthFactor {
    /// Human-readable factor name (e.g. `"CPU"`, `"Disk Space"`).
    pub name: String,
    /// Awarded points (`0..=max_score`).
    pub score: u8,
    /// Maximum possible points for this factor.
    pub max_score: u8,
    /// Health classification derived from `score / max_score`.
    pub status: HealthGrade,
    /// Concise summary of the underlying telemetry values.
    pub detail: String,
}

/// Summarized backup freshness and restore-readiness state attached optionally to [`SystemHealthScore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupReadiness {
    /// `true` when at least one local backup provider is configured or detected.
    pub backup_detected: bool,
    /// Deterministic `0..=100` backup readiness score (`0` when no provider detected).
    pub readiness_score: u8,
    /// Rounded age in hours of the freshest detected backup, if any.
    pub freshest_backup_age_hours: Option<u64>,
    /// Number of configured providers exceeding staleness threshold.
    pub stale_provider_count: usize,
    /// Number of stale repository lock files blocking backup runs.
    pub stale_lock_count: usize,
    /// Number of oversized backup cache directories exceeding threshold.
    pub oversized_cache_count: usize,
    /// Optional pre-clean warning surfaced before bulk cleanup.
    pub pre_clean_warning: Option<String>,
}

impl BackupReadiness {
    /// Constructs a [`BackupReadiness`] summary from a [`BackupHealthReport`].
    #[must_use]
    pub fn from_report(report: &BackupHealthReport) -> Self {
        Self {
            backup_detected: !report.providers.is_empty(),
            readiness_score: report.readiness_score,
            freshest_backup_age_hours: report
                .freshest_backup_age_hours
                .filter(|h| h.is_finite() && *h >= 0.0)
                .map(|h| h.round() as u64),
            stale_provider_count: report.stale_providers.len(),
            stale_lock_count: report.stale_locks.len(),
            oversized_cache_count: report.oversized_caches.len(),
            pre_clean_warning: report.pre_clean_warning.clone(),
        }
    }
}

/// Composite 0–100 host health assessment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemHealthScore {
    /// Overall deterministic health score clamped to `0..=100`.
    pub score: u8,
    /// Grade corresponding to `score`.
    pub grade: HealthGrade,
    /// Breakdown across all weighted telemetry factors.
    pub factors: Vec<HealthFactor>,
    /// Human-readable warnings for any `Warning` or `Critical` factors.
    pub warnings: Vec<String>,
    /// Optional backup freshness and restore-readiness summary (`M3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_readiness: Option<BackupReadiness>,
}

/// Computes a deterministic 0–100 [`SystemHealthScore`] from a [`ResourceSnapshot`]
/// and the count of detected coding-agent anomalies (`zombie + orphan + runaway`).
pub fn compute_health_score(
    snapshot: &ResourceSnapshot,
    agent_anomalies: usize,
) -> SystemHealthScore {
    let cpu = score_cpu(snapshot);
    let memory = score_memory(snapshot);
    let (disk, critical_disk_warning) = score_disk(snapshot);
    let thermals = score_thermals(snapshot);
    let stability = score_stability(snapshot, agent_anomalies);

    let raw_total: u16 = u16::from(cpu.score)
        + u16::from(memory.score)
        + u16::from(disk.score)
        + u16::from(thermals.score)
        + u16::from(stability.score);
    let mut total_score = raw_total.min(100) as u8;

    let mut warnings = Vec::new();
    if let Some(ref crit_msg) = critical_disk_warning {
        total_score = total_score.min(CRITICAL_DISK_OVERALL_CAP);
        warnings.push(crit_msg.clone());
    }

    let factors = vec![cpu, memory, disk, thermals, stability];
    for factor in &factors {
        if !factor.status.is_alert() {
            continue;
        }
        // Avoid duplicating the Disk Space warning when the critical exhaustion rule already emitted one.
        if factor.name == "Disk Space" && critical_disk_warning.is_some() {
            continue;
        }
        let level = match factor.status {
            HealthGrade::Critical => "Critical",
            HealthGrade::Warning => "Warning",
            HealthGrade::Healthy | HealthGrade::Fair => continue,
        };
        warnings.push(format!("{level}: {} ({})", factor.name, factor.detail));
    }

    let score = total_score.clamp(0, 100);
    SystemHealthScore {
        score,
        grade: HealthGrade::from_score(score),
        factors,
        warnings,
        backup_readiness: None,
    }
}

/// Computes a deterministic 0–100 [`SystemHealthScore`] and incorporates optional
/// S.M.A.R.T. disk wear and battery degradation signals from [`HardwareHealthSnapshot`].
pub fn compute_health_score_with_hardware(
    snapshot: &ResourceSnapshot,
    agent_anomalies: usize,
    hardware: Option<&HardwareHealthSnapshot>,
) -> SystemHealthScore {
    let mut base = compute_health_score(snapshot, agent_anomalies);
    let Some(hw) = hardware else {
        return base;
    };

    let mut critical_smart = false;

    for disk in &hw.smart_disks {
        let is_failing = disk.healthy == Some(false);
        let critical_wear = disk
            .wear_percent_used
            .is_some_and(|w| w >= CRITICAL_SMART_WEAR_PERCENT);

        if is_failing || critical_wear {
            critical_smart = true;
            let reason = match (is_failing, disk.wear_percent_used) {
                (true, Some(wear)) => format!("S.M.A.R.T. failing, {wear}% wear"),
                (true, None) => "S.M.A.R.T. health check failing".to_string(),
                (false, Some(wear)) => format!("critical SSD wear ({wear}% used)"),
                (false, None) => "critical S.M.A.R.T. status".to_string(),
            };
            base.warnings
                .push(format!("Critical: Disk {} ({reason})", disk.device));
        } else if let Some(wear) = disk.wear_percent_used
            && wear >= WARNING_SMART_WEAR_PERCENT
        {
            base.warnings.push(format!(
                "Warning: Disk {} SSD wear elevated ({wear}% used)",
                disk.device
            ));
        }

        if !(is_failing || critical_wear)
            && let Some(temp) = disk.temperature_celsius
            && temp.is_finite()
            && temp >= WARNING_SMART_TEMP_C
        {
            base.warnings.push(format!(
                "Warning: Disk {} temperature elevated ({temp:.0}°C)",
                disk.device
            ));
        }
    }

    if let Some(ref battery) = hw.battery
        && let Some(max_cap) = battery.max_capacity_percent
        && max_cap.is_finite()
        && max_cap < WARNING_BATTERY_HEALTH_PERCENT
    {
        base.warnings.push(format!(
            "Warning: Battery degraded ({max_cap:.1}% max capacity)"
        ));
    }

    if critical_smart {
        base.score = base.score.min(CRITICAL_SMART_OVERALL_CAP);
        base.grade = HealthGrade::from_score(base.score);
    }

    base
}

/// Applies predictive S.M.A.R.T. grades ([`SmartHealthGrade::Failing`] / [`SmartHealthGrade::Warning`])
/// onto an existing [`SystemHealthScore`], capping overall health and appending actionable warnings.
pub fn apply_smart_predictive_reports(
    score: &mut SystemHealthScore,
    reports: &[SmartPredictiveReport],
) {
    let mut any_failing = false;
    let mut any_warning = false;

    for report in reports {
        let reason_str = if report.reasons.is_empty() {
            match report.grade {
                SmartHealthGrade::Failing => "S.M.A.R.T. predictive failure".to_string(),
                SmartHealthGrade::Warning => "S.M.A.R.T. predictive warning".to_string(),
                SmartHealthGrade::Healthy | SmartHealthGrade::Unknown => String::new(),
            }
        } else {
            report.reasons.join("; ")
        };

        match report.grade {
            SmartHealthGrade::Failing => {
                any_failing = true;
                let suffix = if report.recommend_image_first {
                    "; create disk image first"
                } else {
                    ""
                };
                score.warnings.push(format!(
                    "Critical: Disk {} ({reason_str}{suffix})",
                    report.device_id
                ));
            }
            SmartHealthGrade::Warning => {
                any_warning = true;
                score
                    .warnings
                    .push(format!("Warning: Disk {} ({reason_str})", report.device_id));
            }
            SmartHealthGrade::Healthy | SmartHealthGrade::Unknown => {}
        }
    }

    if any_failing {
        score.score = score.score.min(CRITICAL_SMART_OVERALL_CAP);
        score.grade = HealthGrade::from_score(score.score);
    } else if any_warning {
        score.score = score.score.min(WARNING_SMART_OVERALL_CAP);
        score.grade = HealthGrade::from_score(score.score);
    }
}

/// Computes a deterministic 0–100 [`SystemHealthScore`] incorporating both [`HardwareHealthSnapshot`]
/// and predictive [`SmartPredictiveReport`] assessments.
pub fn compute_health_score_with_smart_reports(
    snapshot: &ResourceSnapshot,
    agent_anomalies: usize,
    hardware: Option<&HardwareHealthSnapshot>,
    predictive_reports: &[SmartPredictiveReport],
) -> SystemHealthScore {
    let mut base = compute_health_score_with_hardware(snapshot, agent_anomalies, hardware);
    apply_smart_predictive_reports(&mut base, predictive_reports);
    base
}

/// Integrates a read-only [`BackupHealthReport`] cleanly into [`SystemHealthScore`].
///
/// Additive and non-breaking: when no local backup provider is configured (`providers.is_empty()`),
/// attaches [`BackupReadiness`] metadata without penalizing host telemetry scores; when configured
/// providers have stale backups, missing snapshots, or stale locks, appends actionable warnings
/// and caps/adjusts overall score cleanly.
pub fn apply_backup_health_report(score: &mut SystemHealthScore, report: &BackupHealthReport) {
    let readiness = BackupReadiness::from_report(report);
    let has_providers = readiness.backup_detected;
    let critical_issue = has_providers
        && (readiness.stale_lock_count > 0
            || readiness.freshest_backup_age_hours.is_none()
            || readiness.readiness_score < 45);
    let warning_issue = has_providers
        && !critical_issue
        && (readiness.stale_provider_count > 0
            || readiness.oversized_cache_count > 0
            || readiness.readiness_score < 65);

    if critical_issue {
        if let Some(ref msg) = readiness.pre_clean_warning {
            score.warnings.push(msg.clone());
        }
        score.score = score.score.min(WARNING_BACKUP_OVERALL_CAP);
        score.grade = HealthGrade::from_score(score.score);
    } else if warning_issue && let Some(ref msg) = readiness.pre_clean_warning {
        score.warnings.push(msg.clone());
    }

    score.backup_readiness = Some(readiness);
}

/// Computes a deterministic 0–100 [`SystemHealthScore`] incorporating hardware, predictive
/// S.M.A.R.T., and optional backup readiness telemetry.
pub fn compute_health_score_with_backups(
    snapshot: &ResourceSnapshot,
    agent_anomalies: usize,
    hardware: Option<&HardwareHealthSnapshot>,
    predictive_reports: &[SmartPredictiveReport],
    backup_report: Option<&BackupHealthReport>,
) -> SystemHealthScore {
    let mut base = compute_health_score_with_smart_reports(
        snapshot,
        agent_anomalies,
        hardware,
        predictive_reports,
    );
    if let Some(report) = backup_report {
        apply_backup_health_report(&mut base, report);
    }
    base
}

impl ResourceSnapshot {
    /// Computes the deterministic [`SystemHealthScore`] for this snapshot.
    pub fn health_score(&self, agent_anomalies: usize) -> SystemHealthScore {
        compute_health_score(self, agent_anomalies)
    }
}

fn sanitize_percent(value: f32) -> f64 {
    if value.is_finite() {
        f64::from(value).clamp(0.0, 100.0)
    } else {
        0.0
    }
}

fn sanitize_non_neg_f64(value: f64) -> f64 {
    if value.is_finite() {
        value.max(0.0)
    } else {
        0.0
    }
}

fn sanitize_temp(value: Option<f32>) -> Option<f64> {
    value.filter(|t| t.is_finite()).map(f64::from)
}

fn make_factor(name: &str, score: u8, max_score: u8, detail: String) -> HealthFactor {
    let clamped = score.min(max_score);
    HealthFactor {
        name: name.to_string(),
        score: clamped,
        max_score,
        status: HealthGrade::from_ratio(clamped, max_score),
        detail,
    }
}

fn score_cpu(snapshot: &ResourceSnapshot) -> HealthFactor {
    let cpu_pct = sanitize_percent(snapshot.cpu_total_percent);
    let load_1m = sanitize_non_neg_f64(snapshot.load_avg[0]);
    let cores = snapshot.cpu_per_core.len().max(1) as f64;
    let load_ratio = load_1m / cores;

    let cpu_base = if cpu_pct <= 60.0 {
        25.0 - (cpu_pct / 60.0) * 3.0
    } else if cpu_pct <= 85.0 {
        22.0 - ((cpu_pct - 60.0) / 25.0) * 9.0
    } else if cpu_pct <= 95.0 {
        13.0 - ((cpu_pct - 85.0) / 10.0) * 8.0
    } else {
        5.0 - ((cpu_pct - 95.0) / 5.0) * 5.0
    };

    let load_penalty = if load_ratio <= 0.85 {
        0.0
    } else if load_ratio <= 1.5 {
        ((load_ratio - 0.85) / 0.65) * 3.0
    } else if load_ratio <= 3.0 {
        3.0 + ((load_ratio - 1.5) / 1.5) * 4.0
    } else {
        (7.0 + (load_ratio - 3.0) * 1.5).min(10.0)
    };

    let score = (cpu_base - load_penalty)
        .clamp(0.0, f64::from(CPU_MAX_SCORE))
        .round() as u8;
    let detail = format!("{cpu_pct:.1}% usage, load {load_1m:.2}");
    make_factor("CPU", score, CPU_MAX_SCORE, detail)
}

fn score_memory(snapshot: &ResourceSnapshot) -> HealthFactor {
    if snapshot.mem_total_bytes == 0 {
        return make_factor(
            "Memory & Swap",
            MEMORY_MAX_SCORE,
            MEMORY_MAX_SCORE,
            "Memory telemetry unavailable".to_string(),
        );
    }

    let mem_pct = ((snapshot.mem_used_bytes as f64 / snapshot.mem_total_bytes as f64)
        .clamp(0.0, 1.0))
        * 100.0;

    let mem_base = if mem_pct <= 65.0 {
        25.0 - (mem_pct / 65.0) * 3.0
    } else if mem_pct <= 85.0 {
        22.0 - ((mem_pct - 65.0) / 20.0) * 9.0
    } else if mem_pct <= 95.0 {
        13.0 - ((mem_pct - 85.0) / 10.0) * 8.0
    } else {
        5.0 - ((mem_pct - 95.0) / 5.0) * 5.0
    };

    let (swap_pct, swap_penalty) = if snapshot.swap_total_bytes == 0 {
        (0.0, 0.0)
    } else {
        let sp = ((snapshot.swap_used_bytes as f64 / snapshot.swap_total_bytes as f64)
            .clamp(0.0, 1.0))
            * 100.0;
        let penalty = if sp <= 20.0 {
            0.0
        } else if sp <= 60.0 {
            ((sp - 20.0) / 40.0) * 3.0
        } else {
            3.0 + ((sp - 60.0) / 40.0) * 4.0
        };
        (sp, penalty)
    };

    let score = (mem_base - swap_penalty)
        .clamp(0.0, f64::from(MEMORY_MAX_SCORE))
        .round() as u8;
    let detail = if snapshot.swap_total_bytes > 0 {
        format!("{mem_pct:.1}% RAM, {swap_pct:.1}% swap")
    } else {
        format!("{mem_pct:.1}% RAM, no swap")
    };
    make_factor("Memory & Swap", score, MEMORY_MAX_SCORE, detail)
}

struct EvaluatedDisk<'a> {
    disk: &'a DiskStats,
    score: u8,
    used_pct: f64,
    available_bytes: u64,
    is_critical_exhaustion: bool,
}

fn is_virtual_disk(disk: &DiskStats) -> bool {
    if disk.total_bytes == 0 {
        return true;
    }

    let name_lower = disk.name.to_ascii_lowercase();
    const VIRTUAL_NAMES: &[&str] = &[
        "tmpfs",
        "devtmpfs",
        "udev",
        "efivarfs",
        "overlay",
        "overlayfs",
        "fuse-overlayfs",
        "fuseoverlayfs",
        "squashfs",
        "squashfuse",
        "fuse.squashfuse",
        "fuse",
        "fusectl",
        "gvfsd-fuse",
        "portal",
        "revokefs-fuse",
        "appimaged",
        "erofs",
        "cramfs",
        "romfs",
        "iso9660",
        "udf",
        "cdfs",
        "ramfs",
        "zram",
        "autofs",
        "binfmt_misc",
        "debugfs",
        "tracefs",
        "securityfs",
        "pstore",
        "configfs",
        "hugetlbfs",
        "mqueue",
        "nsfs",
        "rpc_pipefs",
        "nfsd",
        "bpf",
        "none",
        "proc",
        "sysfs",
        "cgroup",
        "cgroup2",
    ];
    if VIRTUAL_NAMES.contains(&name_lower.as_str())
        || name_lower.starts_with("/dev/loop")
        || name_lower.starts_with("fuse.")
        || name_lower.ends_with(".appimage")
        || name_lower.ends_with(".iso")
        || name_lower.ends_with(".squashfs")
    {
        return true;
    }

    let mount_lower = disk
        .mount_point
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    const VIRTUAL_MOUNT_PREFIXES: &[&str] = &[
        "/proc/",
        "/sys/",
        "/dev/",
        "/snap/",
        "/run/user/",
        "/run/snapd/",
        "/run/flatpak/",
        "/run/docker/",
        "/run/host/",
        "/run/credentials/",
        "/var/lib/snapd/",
        "/var/lib/docker/overlay",
        "/var/lib/containers/storage/overlay",
        "/system/volumes/vm",
        "/system/volumes/preboot",
        "/system/volumes/update",
        "/system/volumes/xarts",
        "/system/volumes/iscpreboot",
        "/system/volumes/hardware",
        "/library/developer/coresimulator/volumes/",
    ];
    let has_appimage_mount_segment = mount_lower.split('/').any(|seg| seg.starts_with(".mount_"));
    mount_lower == "/proc"
        || mount_lower == "/sys"
        || mount_lower == "/dev"
        || mount_lower == "/snap"
        || has_appimage_mount_segment
        || VIRTUAL_MOUNT_PREFIXES
            .iter()
            .any(|prefix| mount_lower.starts_with(prefix))
}

fn evaluate_disk(disk: &DiskStats) -> EvaluatedDisk<'_> {
    let available = disk.available_bytes.min(disk.total_bytes);
    let used = disk.total_bytes.saturating_sub(available);
    let used_pct = ((used as f64 / disk.total_bytes as f64).clamp(0.0, 1.0)) * 100.0;

    let base_score = if used_pct <= 70.0 {
        25.0 - (used_pct / 70.0) * 3.0
    } else if used_pct <= 85.0 {
        22.0 - ((used_pct - 70.0) / 15.0) * 5.0
    } else if used_pct <= 95.0 {
        17.0 - ((used_pct - 85.0) / 10.0) * 9.0
    } else {
        8.0 - ((used_pct - 95.0) / 5.0) * 8.0
    };

    let is_critical_exhaustion = used_pct >= 90.0 && available < CRITICAL_DISK_FREE_BYTES;
    let score = if is_critical_exhaustion {
        let capped = ((100.0 - used_pct) / 10.0) * f64::from(CRITICAL_DISK_FACTOR_CAP);
        (capped
            .clamp(0.0, f64::from(CRITICAL_DISK_FACTOR_CAP))
            .round() as u8)
            .min(CRITICAL_DISK_FACTOR_CAP)
    } else {
        base_score.clamp(0.0, f64::from(DISK_MAX_SCORE)).round() as u8
    };

    EvaluatedDisk {
        disk,
        score,
        used_pct,
        available_bytes: available,
        is_critical_exhaustion,
    }
}

fn score_disk(snapshot: &ResourceSnapshot) -> (HealthFactor, Option<String>) {
    let mut evaluated: Vec<EvaluatedDisk<'_>> = snapshot
        .disks
        .iter()
        .filter(|disk| !is_virtual_disk(disk))
        .map(evaluate_disk)
        .collect();

    if evaluated.is_empty() {
        return (
            make_factor(
                "Disk Space",
                DISK_MAX_SCORE,
                DISK_MAX_SCORE,
                "No physical disks detected".to_string(),
            ),
            None,
        );
    }

    evaluated.sort_by(|a, b| {
        a.score
            .cmp(&b.score)
            .then_with(|| {
                b.used_pct
                    .partial_cmp(&a.used_pct)
                    .unwrap_or(Ordering::Equal)
            })
            .then_with(|| a.available_bytes.cmp(&b.available_bytes))
            .then_with(|| a.disk.mount_point.cmp(&b.disk.mount_point))
    });

    let worst = &evaluated[0];
    let worst_avail_gib = worst.available_bytes as f64 / GIB as f64;
    let worst_mount = worst.disk.mount_point.display();
    let detail = format!(
        "{worst_mount}: {:.1}% used ({worst_avail_gib:.1} GiB free)",
        worst.used_pct
    );

    let critical_disk = evaluated.iter().find(|d| d.is_critical_exhaustion);
    let critical_warning = critical_disk.map(|crit| {
        let avail_gib = crit.available_bytes as f64 / GIB as f64;
        format!(
            "Critical: Disk space exhausted on {} ({:.1}% used, {avail_gib:.1} GiB free)",
            crit.disk.mount_point.display(),
            crit.used_pct
        )
    });

    let final_score = if critical_warning.is_some() {
        worst.score.min(CRITICAL_DISK_FACTOR_CAP)
    } else {
        worst.score
    };

    (
        make_factor("Disk Space", final_score, DISK_MAX_SCORE, detail),
        critical_warning,
    )
}

fn score_thermals(snapshot: &ResourceSnapshot) -> HealthFactor {
    let Some(temp) = sanitize_temp(snapshot.cpu_temp_celsius) else {
        return make_factor(
            "Thermals",
            THERMAL_MAX_SCORE,
            THERMAL_MAX_SCORE,
            "Sensor unavailable".to_string(),
        );
    };

    let raw = if temp < 75.0 {
        f64::from(THERMAL_MAX_SCORE)
    } else if temp <= 85.0 {
        15.0 - ((temp - 75.0) / 10.0) * 6.0
    } else if temp <= 95.0 {
        9.0 - ((temp - 85.0) / 10.0) * 6.0
    } else {
        (3.0 - ((temp - 95.0) / 10.0) * 3.0).max(0.0)
    };

    let score = raw.clamp(0.0, f64::from(THERMAL_MAX_SCORE)).round() as u8;
    let detail = format!("CPU {temp:.1}°C");
    make_factor("Thermals", score, THERMAL_MAX_SCORE, detail)
}

fn score_stability(snapshot: &ResourceSnapshot, agent_anomalies: usize) -> HealthFactor {
    let anomaly_penalty = (agent_anomalies as f64 * 2.5).min(f64::from(STABILITY_MAX_SCORE));

    let disk_io_bps: f64 = snapshot
        .disks
        .iter()
        .filter(|d| !is_virtual_disk(d))
        .map(|d| {
            sanitize_non_neg_f64(d.read_bytes_per_sec) + sanitize_non_neg_f64(d.write_bytes_per_sec)
        })
        .sum();
    let proc_write_bps: f64 = snapshot
        .top_processes
        .iter()
        .map(|p| sanitize_non_neg_f64(p.disk_write_bytes_per_sec))
        .sum();
    let effective_io_mib = disk_io_bps.max(proc_write_bps) / MIB_F64;

    let io_penalty = if effective_io_mib <= 200.0 {
        0.0
    } else if effective_io_mib <= 600.0 {
        ((effective_io_mib - 200.0) / 400.0) * 3.0
    } else {
        (3.0 + (effective_io_mib - 600.0) / 400.0).min(4.0)
    };

    let score = (f64::from(STABILITY_MAX_SCORE) - anomaly_penalty - io_penalty)
        .clamp(0.0, f64::from(STABILITY_MAX_SCORE))
        .round() as u8;

    let detail = if agent_anomalies == 0 && io_penalty == 0.0 {
        "No agent anomalies, normal I/O".to_string()
    } else {
        let noun = if agent_anomalies == 1 {
            "anomaly"
        } else {
            "anomalies"
        };
        format!("{agent_anomalies} agent {noun}, {effective_io_mib:.1} MiB/s I/O")
    };

    make_factor("System Stability", score, STABILITY_MAX_SCORE, detail)
}
