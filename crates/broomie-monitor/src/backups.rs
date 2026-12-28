//! Strictly Read-Only Backup Freshness, 3-2-1 Coverage & Restore-Readiness Auditor (`M3` + `M4`).
//!
//! Probes local backup metadata, snapshot timestamps, lock files, exclude/include filters,
//! and cache footprints across macOS Time Machine, Carbon Copy Cloner, Restic, Borg, Kopia,
//! Snapper, Timeshift, Sanoid, Proxmox Backup Server (PBS), Duplicacy, Duplicati, Windows
//! File History, and Backblaze without ever contacting remote backup servers or mutating
//! repositories.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::time::Duration;
use std::time::SystemTime;

use broomie_platform::StandardPaths;
use chrono::{DateTime, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};

#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::cmd::run_command_bounded;

const MAX_WALK_DEPTH: usize = 5;
const MAX_WALK_ENTRIES: usize = 10_000;
const MAX_METADATA_READ_BYTES: u64 = 512 * 1024;
#[cfg(any(target_os = "macos", target_os = "linux"))]
const BACKUP_CMD_TIMEOUT: Duration = Duration::from_millis(1500);
#[cfg(any(target_os = "macos", target_os = "linux"))]
const BACKUP_CMD_MAX_BYTES: u64 = 256 * 1024;

/// Default maximum age (hours) before a backup provider is considered stale.
pub const DEFAULT_BACKUP_STALE_HOURS: f64 = 48.0;
/// Default age (hours) before an uncleaned repository lock file is considered stale.
pub const DEFAULT_BACKUP_STALE_LOCK_HOURS: f64 = 6.0;
/// Default cache footprint threshold (2 GiB) above which a backup cache is flagged oversized.
pub const DEFAULT_BACKUP_OVERSIZED_CACHE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Supported local backup systems audited read-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupProviderKind {
    TimeMachine,
    Restic,
    Borg,
    Kopia,
    Snapper,
    Sanoid,
    ProxmoxBackupServer,
    Timeshift,
    CarbonCopyCloner,
    Duplicacy,
    Duplicati,
    WindowsFileHistory,
    Backblaze,
}

impl BackupProviderKind {
    /// Human-readable display label.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::TimeMachine => "Time Machine",
            Self::Restic => "Restic",
            Self::Borg => "BorgBackup",
            Self::Kopia => "Kopia",
            Self::Snapper => "Snapper",
            Self::Sanoid => "Sanoid",
            Self::ProxmoxBackupServer => "Proxmox Backup Server",
            Self::Timeshift => "Timeshift",
            Self::CarbonCopyCloner => "Carbon Copy Cloner",
            Self::Duplicacy => "Duplicacy",
            Self::Duplicati => "Duplicati",
            Self::WindowsFileHistory => "Windows File History",
            Self::Backblaze => "Backblaze",
        }
    }

    /// Stable snake_case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TimeMachine => "time_machine",
            Self::Restic => "restic",
            Self::Borg => "borg",
            Self::Kopia => "kopia",
            Self::Snapper => "snapper",
            Self::Sanoid => "sanoid",
            Self::ProxmoxBackupServer => "proxmox_backup_server",
            Self::Timeshift => "timeshift",
            Self::CarbonCopyCloner => "carbon_copy_cloner",
            Self::Duplicacy => "duplicacy",
            Self::Duplicati => "duplicati",
            Self::WindowsFileHistory => "windows_file_history",
            Self::Backblaze => "backblaze",
        }
    }
}

/// Policy thresholds controlling backup staleness, stale lock detection, and cache alerts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackupAuditPolicy {
    pub stale_backup_hours: f64,
    pub stale_lock_hours: f64,
    pub oversized_cache_bytes: u64,
}

impl Default for BackupAuditPolicy {
    fn default() -> Self {
        Self {
            stale_backup_hours: DEFAULT_BACKUP_STALE_HOURS,
            stale_lock_hours: DEFAULT_BACKUP_STALE_LOCK_HOURS,
            oversized_cache_bytes: DEFAULT_BACKUP_OVERSIZED_CACHE_BYTES,
        }
    }
}

/// Configurable local roots and optional pre-captured local CLI outputs for deterministic
/// testing of [`audit_backups_with`].
#[derive(Debug, Clone, Default)]
pub struct BackupAuditRoots {
    pub allow_system_commands: bool,
    pub timemachine_metadata_paths: Vec<PathBuf>,
    pub timemachine_tmutil_output: Option<String>,
    pub restic_repo_dirs: Vec<PathBuf>,
    pub restic_cache_dirs: Vec<PathBuf>,
    pub borg_repo_dirs: Vec<PathBuf>,
    pub borg_cache_dirs: Vec<PathBuf>,
    pub borg_security_dirs: Vec<PathBuf>,
    pub kopia_config_paths: Vec<PathBuf>,
    pub kopia_cache_dirs: Vec<PathBuf>,
    pub kopia_log_dirs: Vec<PathBuf>,
    pub snapper_config_dirs: Vec<PathBuf>,
    pub snapper_snapshot_dirs: Vec<PathBuf>,
    pub sanoid_config_paths: Vec<PathBuf>,
    pub sanoid_state_dirs: Vec<PathBuf>,
    pub pbs_dirs: Vec<PathBuf>,
    pub pbs_status_output: Option<String>,
    pub timeshift_config_paths: Vec<PathBuf>,
    pub timeshift_snapshot_dirs: Vec<PathBuf>,
    pub ccc_dirs: Vec<PathBuf>,
    pub duplicacy_dirs: Vec<PathBuf>,
    pub duplicati_dirs: Vec<PathBuf>,
    pub windows_file_history_dirs: Vec<PathBuf>,
    pub backblaze_dirs: Vec<PathBuf>,
    pub crown_jewel_roots: Vec<PathBuf>,
    pub exclude_config_paths: Vec<PathBuf>,
}

impl BackupAuditRoots {
    /// Resolves local backup metadata, config, and cache directories from [`StandardPaths`].
    ///
    /// System-wide paths (`/etc/...`, `/var/...`) and read-only local CLI probes (`tmutil`,
    /// `zfs list`) are enabled ONLY when [`StandardPaths::is_real_home`] is `true` so isolated
    /// test fixtures never read host backup state.
    #[must_use]
    pub fn from_standard_paths(paths: &StandardPaths) -> Self {
        let is_real_home = paths.is_real_home();
        let mut out = Self {
            allow_system_commands: is_real_home,
            ..Default::default()
        };

        if is_real_home && cfg!(target_os = "macos") {
            out.timemachine_metadata_paths.push(PathBuf::from(
                "/Library/Preferences/com.apple.TimeMachine.plist",
            ));
        }

        // Restic local repo env (only local filesystem paths, never remote URLs) & caches.
        if let Some(repo) = env_local_path_if_allowed("RESTIC_REPOSITORY", paths, is_real_home) {
            out.restic_repo_dirs.push(repo);
        }
        if let Some(cache) = env_local_path_if_allowed("RESTIC_CACHE_DIR", paths, is_real_home) {
            out.restic_cache_dirs.push(cache);
        }
        for tmpl in [
            "$XDG_CACHE_HOME/restic",
            "~/.cache/restic",
            "~/Library/Caches/restic",
            "%LOCALAPPDATA%/restic",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                out.restic_cache_dirs.push(p);
            }
        }

        // Borg local repo env & caches/security.
        if let Some(repo) = env_local_path_if_allowed("BORG_REPO", paths, is_real_home) {
            out.borg_repo_dirs.push(repo);
        }
        if let Some(cache) = env_local_path_if_allowed("BORG_CACHE_DIR", paths, is_real_home) {
            out.borg_cache_dirs.push(cache);
        }
        for tmpl in [
            "$XDG_CACHE_HOME/borg",
            "~/.cache/borg",
            "~/Library/Caches/borg",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                out.borg_cache_dirs.push(p);
            }
        }
        for tmpl in [
            "$XDG_CONFIG_HOME/borg/security",
            "~/.config/borg/security",
            "$XDG_DATA_HOME/borg/security",
            "~/.local/share/borg/security",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                out.borg_security_dirs.push(p);
            }
        }

        // Kopia configs, caches, logs.
        for tmpl in [
            "$XDG_CONFIG_HOME/kopia/repository.config",
            "~/.config/kopia/repository.config",
            "~/Library/Application Support/kopia/repository.config",
            "%APPDATA%/kopia/repository.config",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                out.kopia_config_paths.push(p);
            }
        }
        for tmpl in [
            "$XDG_CACHE_HOME/kopia",
            "~/.cache/kopia",
            "~/Library/Caches/kopia",
            "%LOCALAPPDATA%/kopia",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                out.kopia_cache_dirs.push(p);
            }
        }
        for tmpl in [
            "$XDG_CACHE_HOME/kopia/cli-logs",
            "~/.cache/kopia/cli-logs",
            "$XDG_STATE_HOME/kopia",
            "~/.local/state/kopia",
            "~/Library/Logs/kopia",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                out.kopia_log_dirs.push(p);
            }
        }

        // Snapper / Sanoid system paths (only on real host).
        if is_real_home {
            out.snapper_config_dirs
                .push(PathBuf::from("/etc/snapper/configs"));
            out.snapper_snapshot_dirs.push(PathBuf::from("/.snapshots"));
            out.snapper_snapshot_dirs
                .push(PathBuf::from("/home/.snapshots"));

            out.sanoid_config_paths
                .push(PathBuf::from("/etc/sanoid/sanoid.conf"));
            out.sanoid_state_dirs
                .push(PathBuf::from("/var/cache/sanoid"));
            out.sanoid_state_dirs.push(PathBuf::from("/var/log/sanoid"));
            out.sanoid_state_dirs.push(PathBuf::from("/run/sanoid"));
        }

        // Proxmox Backup Server local client config, cache, and logs.
        for tmpl in [
            "$XDG_CONFIG_HOME/proxmox-backup",
            "~/.config/proxmox-backup",
            "$XDG_CACHE_HOME/proxmox-backup",
            "~/.cache/proxmox-backup",
            "~/Library/Caches/proxmox-backup",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                out.pbs_dirs.push(p);
            }
        }
        if is_real_home {
            out.pbs_dirs.push(PathBuf::from("/etc/proxmox-backup"));
            out.pbs_dirs.push(PathBuf::from("/var/log/proxmox-backup"));
            out.pbs_dirs
                .push(PathBuf::from("/var/cache/proxmox-backup"));

            out.timeshift_config_paths
                .push(PathBuf::from("/etc/timeshift/timeshift.json"));
            out.timeshift_snapshot_dirs
                .push(PathBuf::from("/timeshift/snapshots"));
            out.timeshift_snapshot_dirs
                .push(PathBuf::from("/timeshift-btrfs/snapshots"));

            if cfg!(target_os = "macos") {
                out.ccc_dirs.push(PathBuf::from(
                    "/Library/Application Support/com.bombich.ccc",
                ));
                out.backblaze_dirs
                    .push(PathBuf::from("/Library/Backblaze.bzpkg"));
            }
            if cfg!(target_os = "windows")
                && let Some(prog_data) = std::env::var_os("ProgramData")
            {
                out.backblaze_dirs
                    .push(PathBuf::from(prog_data).join("Backblaze").join("bzdata"));
            }
        }

        // Carbon Copy Cloner, Duplicacy, Duplicati, Windows File History, Backblaze user paths.
        for tmpl in [
            "~/Library/Application Support/com.bombich.ccc",
            "~/Library/Logs/CCC",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                out.ccc_dirs.push(p);
            }
        }
        for tmpl in ["~/.duplicacy-web", "~/.duplicacy"] {
            if let Some(p) = paths.expand_template(tmpl) {
                out.duplicacy_dirs.push(p);
            }
        }
        for tmpl in [
            "$XDG_CONFIG_HOME/Duplicati",
            "~/.config/Duplicati",
            "~/Library/Application Support/Duplicati",
            "%LOCALAPPDATA%/Duplicati",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                out.duplicati_dirs.push(p);
            }
        }
        for tmpl in [
            "%LOCALAPPDATA%/Microsoft/Windows/FileHistory/Configuration",
            "%LOCALAPPDATA%/Microsoft/Windows/FileHistory/Data",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                out.windows_file_history_dirs.push(p);
            }
        }
        for tmpl in [
            "~/Library/Backblaze.bzpkg",
            "%LOCALAPPDATA%/Backblaze",
            "%APPDATA%/Backblaze",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                out.backblaze_dirs.push(p);
            }
        }

        // Dev crown-jewel roots (bounded to user home when present).
        for tmpl in [
            "~/.ssh",
            "~/.gnupg",
            "~/.docker",
            "~/code",
            "~/projects",
            "~/src",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                out.crown_jewel_roots.push(p);
            }
        }
        if is_real_home && cfg!(target_os = "linux") {
            out.crown_jewel_roots
                .push(PathBuf::from("/var/lib/docker/volumes"));
        }

        out
    }
}

/// Detected stale backup repository lock blocking new backup runs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackupStaleLock {
    pub provider: BackupProviderKind,
    pub lock_path: PathBuf,
    pub age_hours: f64,
    pub detail: String,
}

/// Detected backup cache exceeding configured byte threshold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupOversizedCache {
    pub provider: BackupProviderKind,
    pub cache_path: PathBuf,
    pub size_bytes: u64,
    pub threshold_bytes: u64,
}

/// Health status for a single audited backup provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackupProviderStatus {
    pub provider: BackupProviderKind,
    pub detected: bool,
    pub config_or_repo_path: Option<PathBuf>,
    pub cache_path: Option<PathBuf>,
    pub cache_bytes: u64,
    pub latest_backup_at: Option<DateTime<Utc>>,
    pub latest_backup_age_hours: Option<f64>,
    pub is_stale: bool,
    pub stale_locks: Vec<BackupStaleLock>,
    pub notes: Vec<String>,
}

/// Aggregated read-only backup freshness and restore-readiness report.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BackupHealthReport {
    pub audited_at: DateTime<Utc>,
    pub providers: Vec<BackupProviderStatus>,
    pub freshest_backup_age_hours: Option<f64>,
    pub stale_providers: Vec<BackupProviderKind>,
    pub stale_locks: Vec<BackupStaleLock>,
    pub oversized_caches: Vec<BackupOversizedCache>,
    pub readiness_score: u8,
    pub pre_clean_warning: Option<String>,
    /// 3-2-1 rule compliance & dev crown-jewel coverage gap report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_audit: Option<BackupCoverageAuditReport>,
}

/// Classification of sensitive developer / system assets evaluated by the 3-2-1 coverage auditor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrownJewelAssetKind {
    SshKeys,
    GpgKeys,
    DirtyGitRepo,
    LocalSqliteDb,
    DockerVolume,
    Custom,
}

/// Severity of a 3-2-1 backup coverage gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupGapSeverity {
    Critical,
    Warning,
    Info,
}

/// Unprotected or excluded asset flagged by the 3-2-1 coverage gap audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupCoverageGap {
    pub kind: CrownJewelAssetKind,
    pub asset_path: PathBuf,
    pub severity: BackupGapSeverity,
    pub excluded_by: Vec<String>,
    pub reason: String,
    pub remediation: String,
}

/// 3-2-1 backup rule posture summary (3 copies, 2 media types, 1 offsite copy).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreeTwoOneSummary {
    pub total_copies: u8,
    pub distinct_media_types: u8,
    pub offsite_copies: u8,
    pub has_three_copies: bool,
    pub has_two_media_types: bool,
    pub has_one_offsite: bool,
    pub compliant: bool,
}

/// Read-only 3-2-1 compliance & dev crown-jewel coverage audit report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupCoverageAuditReport {
    pub audited_at: DateTime<Utc>,
    pub three_two_one: ThreeTwoOneSummary,
    pub discovered_crown_jewels: usize,
    pub unprotected_count: usize,
    pub exclude_rules_checked: usize,
    pub gaps: Vec<BackupCoverageGap>,
}

/// Audits all supported local backup providers under `paths` using default policy thresholds.
///
/// Strictly read-only with zero network calls and zero writes to any backup repository.
#[must_use]
pub fn audit_backups(paths: &StandardPaths) -> BackupHealthReport {
    let roots = BackupAuditRoots::from_standard_paths(paths);
    audit_backups_with(&roots, &BackupAuditPolicy::default(), Utc::now())
}

/// Deterministic backup health audit using explicit `roots`, `policy`, and reference `now`.
#[must_use]
pub fn audit_backups_with(
    roots: &BackupAuditRoots,
    policy: &BackupAuditPolicy,
    now: DateTime<Utc>,
) -> BackupHealthReport {
    let mut providers = Vec::new();

    if let Some(tm) = audit_time_machine(roots, policy, now) {
        providers.push(tm);
    }
    if let Some(restic) = audit_restic(roots, policy, now) {
        providers.push(restic);
    }
    if let Some(borg) = audit_borg(roots, policy, now) {
        providers.push(borg);
    }
    if let Some(kopia) = audit_kopia(roots, policy, now) {
        providers.push(kopia);
    }
    if let Some(snapper) = audit_snapper(roots, policy, now) {
        providers.push(snapper);
    }
    if let Some(sanoid) = audit_sanoid(roots, policy, now) {
        providers.push(sanoid);
    }
    if let Some(pbs) = audit_pbs(roots, policy, now) {
        providers.push(pbs);
    }
    if let Some(ts) = audit_timeshift(roots, policy, now) {
        providers.push(ts);
    }
    if let Some(ccc) = audit_carbon_copy_cloner(roots, policy, now) {
        providers.push(ccc);
    }
    if let Some(dup) = audit_duplicacy(roots, policy, now) {
        providers.push(dup);
    }
    if let Some(dupli) = audit_duplicati(roots, policy, now) {
        providers.push(dupli);
    }
    if let Some(wfh) = audit_windows_file_history(roots, policy, now) {
        providers.push(wfh);
    }
    if let Some(bz) = audit_backblaze(roots, policy, now) {
        providers.push(bz);
    }

    let mut freshest_backup_age_hours: Option<f64> = None;
    let mut stale_providers = Vec::new();
    let mut stale_locks = Vec::new();
    let mut oversized_caches = Vec::new();

    for prov in &providers {
        if let Some(age) = prov.latest_backup_age_hours
            && age.is_finite()
        {
            freshest_backup_age_hours =
                Some(freshest_backup_age_hours.map_or(age, |prev| prev.min(age)));
        }
        if prov.is_stale {
            stale_providers.push(prov.provider);
        }
        stale_locks.extend(prov.stale_locks.iter().cloned());
        if let Some(ref cache_path) = prov.cache_path
            && prov.cache_bytes > policy.oversized_cache_bytes
        {
            oversized_caches.push(BackupOversizedCache {
                provider: prov.provider,
                cache_path: cache_path.clone(),
                size_bytes: prov.cache_bytes,
                threshold_bytes: policy.oversized_cache_bytes,
            });
        }
    }

    let (readiness_score, pre_clean_warning) = compute_readiness_and_warning(
        &providers,
        freshest_backup_age_hours,
        &stale_providers,
        &stale_locks,
        &oversized_caches,
        policy,
    );

    let coverage_audit = Some(audit_backup_coverage_with(roots, &providers, now));

    BackupHealthReport {
        audited_at: now,
        providers,
        freshest_backup_age_hours,
        stale_providers,
        stale_locks,
        oversized_caches,
        readiness_score,
        pre_clean_warning,
        coverage_audit,
    }
}

fn compute_readiness_and_warning(
    providers: &[BackupProviderStatus],
    freshest_age: Option<f64>,
    stale_providers: &[BackupProviderKind],
    stale_locks: &[BackupStaleLock],
    oversized_caches: &[BackupOversizedCache],
    policy: &BackupAuditPolicy,
) -> (u8, Option<String>) {
    if providers.is_empty() {
        return (
            0,
            Some(
                "No local backup provider detected; verify external backups before bulk cleanup."
                    .to_string(),
            ),
        );
    }

    let mut score: i32 = 100;
    let mut warning_reasons = Vec::new();

    match freshest_age {
        None => {
            score = score.min(35);
            warning_reasons.push(
                "configured backup provider(s) have no verified snapshot timestamp".to_string(),
            );
        }
        Some(age) if age > policy.stale_backup_hours * 3.0 => {
            score -= 55;
            warning_reasons.push(format!("freshest backup is {age:.1}h old"));
        }
        Some(age) if age > policy.stale_backup_hours => {
            score -= 35;
            warning_reasons.push(format!(
                "freshest backup is {age:.1}h old (> {:.0}h threshold)",
                policy.stale_backup_hours
            ));
        }
        Some(_) => {}
    }

    if !stale_providers.is_empty() && freshest_age.is_some_and(|a| a <= policy.stale_backup_hours) {
        score -= (stale_providers.len() as i32 * 15).min(30);
        let names: Vec<&str> = stale_providers.iter().map(|p| p.display_name()).collect();
        warning_reasons.push(format!("stale provider(s): {}", names.join(", ")));
    }

    if !stale_locks.is_empty() {
        score -= (stale_locks.len() as i32 * 20).min(45);
        warning_reasons.push(format!(
            "{} stale backup lock(s) detected (backups may be blocked)",
            stale_locks.len()
        ));
    }

    if !oversized_caches.is_empty() {
        score -= (oversized_caches.len() as i32 * 10).min(20);
    }

    let final_score = score.clamp(0, 100) as u8;
    let pre_clean_warning = if warning_reasons.is_empty() {
        None
    } else {
        Some(format!(
            "Backup readiness warning before cleanup: {}.",
            warning_reasons.join("; ")
        ))
    };

    (final_score, pre_clean_warning)
}

// ---------------------------------------------------------------------------
// Provider Auditors
// ---------------------------------------------------------------------------

fn audit_time_machine(
    roots: &BackupAuditRoots,
    policy: &BackupAuditPolicy,
    now: DateTime<Utc>,
) -> Option<BackupProviderStatus> {
    let mut detected = false;
    let mut config_or_repo_path = None;
    let mut latest_at: Option<DateTime<Utc>> = None;
    let mut notes = Vec::new();

    for path in &roots.timemachine_metadata_paths {
        if is_regular_non_symlink(path) {
            detected = true;
            if config_or_repo_path.is_none() {
                config_or_repo_path = Some(path.clone());
            }
            if let Some(raw) = read_bounded_text(path) {
                for ts in extract_timestamps_from_text(&raw) {
                    latest_at = max_dt(latest_at, Some(ts));
                }
            }
        }
    }

    if let Some(ref output) = roots.timemachine_tmutil_output {
        detected = true;
        for ts in parse_tmutil_timestamps(output) {
            latest_at = max_dt(latest_at, Some(ts));
        }
    }

    #[cfg(target_os = "macos")]
    if roots.allow_system_commands {
        if let Some(out) = run_command_bounded(
            "tmutil",
            &["latestbackup"],
            BACKUP_CMD_TIMEOUT,
            BACKUP_CMD_MAX_BYTES,
        ) {
            let trimmed = out.trim();
            if !trimmed.is_empty() {
                detected = true;
                for ts in parse_tmutil_timestamps(trimmed) {
                    latest_at = max_dt(latest_at, Some(ts));
                }
            }
        }
        if let Some(local_out) = run_command_bounded(
            "tmutil",
            &["listlocalsnapshots", "/"],
            BACKUP_CMD_TIMEOUT,
            BACKUP_CMD_MAX_BYTES,
        ) {
            let parsed = parse_tmutil_timestamps(&local_out);
            if !parsed.is_empty() {
                detected = true;
                for ts in parsed {
                    latest_at = max_dt(latest_at, Some(ts));
                }
            }
        }
    }

    if !detected {
        return None;
    }

    let age_hours = latest_at.map(|ts| hours_since(now, ts));
    let is_stale = age_hours.is_none_or(|h| h > policy.stale_backup_hours);
    if latest_at.is_none() {
        notes.push(
            "Time Machine configured but no completed local backup timestamp found".to_string(),
        );
    }

    Some(BackupProviderStatus {
        provider: BackupProviderKind::TimeMachine,
        detected: true,
        config_or_repo_path,
        cache_path: None,
        cache_bytes: 0,
        latest_backup_at: latest_at,
        latest_backup_age_hours: age_hours,
        is_stale,
        stale_locks: Vec::new(),
        notes,
    })
}

/// Extracts timestamps from `tmutil latestbackup` paths and `tmutil listlocalsnapshots` lines
/// (`YYYY-MM-DD-HHMMSS`).
#[must_use]
pub fn parse_tmutil_timestamps(output: &str) -> Vec<DateTime<Utc>> {
    let mut out = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.extend(extract_timestamps_from_text(trimmed));
    }
    out
}

fn extract_tm_stamp(raw: &str) -> Option<DateTime<Utc>> {
    // Match 17-char pattern `YYYY-MM-DD-HHMMSS` anywhere in path/snapshot string.
    let bytes = raw.as_bytes();
    if bytes.len() < 17 {
        return None;
    }
    for i in 0..=bytes.len() - 17 {
        let slice = &bytes[i..i + 17];
        if slice[4] == b'-'
            && slice[7] == b'-'
            && slice[10] == b'-'
            && slice[0..4].iter().all(u8::is_ascii_digit)
            && slice[5..7].iter().all(u8::is_ascii_digit)
            && slice[8..10].iter().all(u8::is_ascii_digit)
            && slice[11..17].iter().all(u8::is_ascii_digit)
            && let Ok(s) = std::str::from_utf8(slice)
            && let Ok(ndt) = NaiveDateTime::parse_from_str(s, "%Y-%m-%d-%H%M%S")
        {
            return Some(DateTime::<Utc>::from_naive_utc_and_offset(ndt, Utc));
        }
    }
    None
}

fn audit_restic(
    roots: &BackupAuditRoots,
    policy: &BackupAuditPolicy,
    now: DateTime<Utc>,
) -> Option<BackupProviderStatus> {
    let mut detected = false;
    let mut primary_repo: Option<PathBuf> = None;
    let mut primary_cache: Option<PathBuf> = None;
    let mut cache_bytes = 0u64;
    let mut latest_at: Option<DateTime<Utc>> = None;
    let mut stale_locks = Vec::new();
    let mut notes = Vec::new();

    for repo_dir in dedup_existing_dirs(&roots.restic_repo_dirs) {
        let has_config = is_regular_non_symlink(&repo_dir.join("config"));
        let snapshots_dir = repo_dir.join("snapshots");
        let locks_dir = repo_dir.join("locks");
        if !has_config && !is_real_dir(&snapshots_dir) && !is_real_dir(&locks_dir) {
            continue;
        }
        detected = true;
        if primary_repo.is_none() {
            primary_repo = Some(repo_dir.clone());
        }

        if is_real_dir(&snapshots_dir)
            && let Ok(entries) = fs::read_dir(&snapshots_dir)
        {
            for entry in entries.flatten() {
                let p = entry.path();
                let Some(meta) = regular_non_symlink_meta(&p) else {
                    continue;
                };
                // Unencrypted synthetic fixtures may have JSON `"time"`; encrypted repos use mtime.
                if let Some(raw) = read_bounded_text(&p)
                    && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
                    && let Some(ts) = val
                        .get("time")
                        .and_then(|v| v.as_str())
                        .and_then(parse_rfc3339_utc)
                {
                    latest_at = max_dt(latest_at, Some(ts));
                } else if let Ok(mtime) = meta.modified() {
                    latest_at = max_dt(latest_at, Some(DateTime::<Utc>::from(mtime)));
                }
            }
        }

        if is_real_dir(&locks_dir)
            && let Ok(entries) = fs::read_dir(&locks_dir)
        {
            for entry in entries.flatten() {
                let p = entry.path();
                let Some(meta) = regular_non_symlink_meta(&p) else {
                    continue;
                };
                if let Ok(mtime) = meta.modified() {
                    let age_hours = hours_since(now, DateTime::<Utc>::from(mtime));
                    if age_hours >= policy.stale_lock_hours {
                        stale_locks.push(BackupStaleLock {
                            provider: BackupProviderKind::Restic,
                            lock_path: p,
                            age_hours,
                            detail: format!("stale restic lock file ({age_hours:.1}h old)"),
                        });
                    }
                }
            }
        }
    }

    for cache_dir in dedup_existing_dirs(&roots.restic_cache_dirs) {
        let bytes = measure_dir_bounded(&cache_dir);
        if bytes > 0 || has_any_entries(&cache_dir) {
            detected = true;
            if primary_cache.is_none() {
                primary_cache = Some(cache_dir.clone());
            }
            cache_bytes = cache_bytes.saturating_add(bytes);
            if latest_at.is_none()
                && let Some(mtime) = latest_subdir_file_mtime(&cache_dir, &["snapshots", "index"])
            {
                latest_at = max_dt(latest_at, Some(DateTime::<Utc>::from(mtime)));
                notes.push("Inferred freshness from local restic cache metadata".to_string());
            }
        }
    }

    if !detected {
        return None;
    }

    let age_hours = latest_at.map(|ts| hours_since(now, ts));
    let is_stale = age_hours.is_none_or(|h| h > policy.stale_backup_hours);

    Some(BackupProviderStatus {
        provider: BackupProviderKind::Restic,
        detected: true,
        config_or_repo_path: primary_repo,
        cache_path: primary_cache,
        cache_bytes,
        latest_backup_at: latest_at,
        latest_backup_age_hours: age_hours,
        is_stale,
        stale_locks,
        notes,
    })
}

fn audit_borg(
    roots: &BackupAuditRoots,
    policy: &BackupAuditPolicy,
    now: DateTime<Utc>,
) -> Option<BackupProviderStatus> {
    let mut detected = false;
    let mut primary_repo: Option<PathBuf> = None;
    let mut primary_cache: Option<PathBuf> = None;
    let mut cache_bytes = 0u64;
    let mut latest_at: Option<DateTime<Utc>> = None;
    let mut stale_locks = Vec::new();
    let mut notes = Vec::new();

    for repo_dir in dedup_existing_dirs(&roots.borg_repo_dirs) {
        let cfg = repo_dir.join("config");
        let is_borg_repo = is_regular_non_symlink(&cfg)
            && read_bounded_text(&cfg).is_some_and(|t| t.contains("[repository]"));
        if !is_borg_repo && !is_real_dir(&repo_dir.join("data")) {
            continue;
        }
        detected = true;
        if primary_repo.is_none() {
            primary_repo = Some(repo_dir.clone());
        }

        inspect_borg_locks(&repo_dir, policy, now, &mut stale_locks);

        if let Ok(entries) = fs::read_dir(&repo_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if (name.starts_with("index.") || name.starts_with("hints.") || name == "nonce")
                    && let Some(meta) = regular_non_symlink_meta(&p)
                    && let Ok(mtime) = meta.modified()
                {
                    latest_at = max_dt(latest_at, Some(DateTime::<Utc>::from(mtime)));
                }
            }
        }
    }

    for cache_dir in dedup_existing_dirs(&roots.borg_cache_dirs) {
        let bytes = measure_dir_bounded(&cache_dir);
        if bytes > 0 || has_any_entries(&cache_dir) {
            detected = true;
            if primary_cache.is_none() {
                primary_cache = Some(cache_dir.clone());
            }
            cache_bytes = cache_bytes.saturating_add(bytes);
            if let Ok(entries) = fs::read_dir(&cache_dir) {
                for entry in entries.flatten() {
                    let sub = entry.path();
                    if is_real_dir(&sub) {
                        inspect_borg_locks(&sub, policy, now, &mut stale_locks);
                        for fname in ["chunks", "files", "config"] {
                            let fpath = sub.join(fname);
                            if let Some(meta) = regular_non_symlink_meta(&fpath)
                                && let Ok(mtime) = meta.modified()
                            {
                                latest_at = max_dt(latest_at, Some(DateTime::<Utc>::from(mtime)));
                            }
                        }
                    }
                }
            }
        }
    }

    for sec_dir in dedup_existing_dirs(&roots.borg_security_dirs) {
        if let Ok(entries) = fs::read_dir(&sec_dir) {
            for entry in entries.flatten() {
                let sub = entry.path();
                let ts_file = sub.join("timestamp");
                if is_regular_non_symlink(&ts_file) {
                    detected = true;
                    let mut parsed_ts = false;
                    if let Some(raw) = read_bounded_text(&ts_file) {
                        for ts in extract_timestamps_from_text(&raw) {
                            latest_at = max_dt(latest_at, Some(ts));
                            parsed_ts = true;
                        }
                    }
                    if !parsed_ts
                        && let Some(meta) = regular_non_symlink_meta(&ts_file)
                        && let Ok(mtime) = meta.modified()
                    {
                        latest_at = max_dt(latest_at, Some(DateTime::<Utc>::from(mtime)));
                    }
                }
            }
        }
    }

    if !detected {
        return None;
    }

    if primary_repo.is_none() && latest_at.is_some() {
        notes.push("Inferred Borg freshness from local cache/security metadata".to_string());
    }

    let age_hours = latest_at.map(|ts| hours_since(now, ts));
    let is_stale = age_hours.is_none_or(|h| h > policy.stale_backup_hours);

    Some(BackupProviderStatus {
        provider: BackupProviderKind::Borg,
        detected: true,
        config_or_repo_path: primary_repo,
        cache_path: primary_cache,
        cache_bytes,
        latest_backup_at: latest_at,
        latest_backup_age_hours: age_hours,
        is_stale,
        stale_locks,
        notes,
    })
}

fn inspect_borg_locks(
    base_dir: &Path,
    policy: &BackupAuditPolicy,
    now: DateTime<Utc>,
    stale_locks: &mut Vec<BackupStaleLock>,
) {
    for lock_name in ["lock.exclusive", "lock.roster"] {
        let lock_path = base_dir.join(lock_name);
        let Ok(meta) = fs::symlink_metadata(&lock_path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let newest_mtime = if meta.is_dir() {
            let mut child_newest: Option<std::time::SystemTime> = None;
            if let Ok(entries) = fs::read_dir(&lock_path) {
                for entry in entries.flatten() {
                    if let Ok(cm) = fs::symlink_metadata(entry.path())
                        && !cm.file_type().is_symlink()
                        && let Ok(mt) = cm.modified()
                    {
                        child_newest = Some(child_newest.map_or(mt, |prev| prev.max(mt)));
                    }
                }
            }
            child_newest.or_else(|| meta.modified().ok())
        } else {
            meta.modified().ok()
        };
        if let Some(mt) = newest_mtime {
            let age_hours = hours_since(now, DateTime::<Utc>::from(mt));
            if age_hours >= policy.stale_lock_hours {
                stale_locks.push(BackupStaleLock {
                    provider: BackupProviderKind::Borg,
                    lock_path,
                    age_hours,
                    detail: format!("stale Borg `{lock_name}` ({age_hours:.1}h old)"),
                });
            }
        }
    }
}

fn audit_kopia(
    roots: &BackupAuditRoots,
    policy: &BackupAuditPolicy,
    now: DateTime<Utc>,
) -> Option<BackupProviderStatus> {
    let mut detected = false;
    let mut config_path_found: Option<PathBuf> = None;
    let mut cache_dirs = dedup_existing_dirs(&roots.kopia_cache_dirs);
    let mut local_repo_dirs: Vec<PathBuf> = Vec::new();
    let mut latest_at: Option<DateTime<Utc>> = None;
    let mut stale_locks = Vec::new();
    let mut notes = Vec::new();

    for cfg_path in &roots.kopia_config_paths {
        if !is_regular_non_symlink(cfg_path) {
            continue;
        }
        detected = true;
        if config_path_found.is_none() {
            config_path_found = Some(cfg_path.clone());
        }
        if let Some(raw) = read_bounded_text(cfg_path)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        {
            if let Some(cache_dir_str) = val
                .get("caching")
                .and_then(|c| c.get("cacheDirectory"))
                .and_then(|v| v.as_str())
            {
                let cp = PathBuf::from(cache_dir_str);
                if is_real_dir(&cp) && !cache_dirs.contains(&cp) {
                    cache_dirs.push(cp);
                }
            }
            if val
                .get("storage")
                .and_then(|s| s.get("type"))
                .and_then(|t| t.as_str())
                == Some("filesystem")
                && let Some(repo_path_str) = val
                    .get("storage")
                    .and_then(|s| s.get("config"))
                    .and_then(|c| c.get("path"))
                    .and_then(|p| p.as_str())
            {
                let rp = PathBuf::from(repo_path_str);
                if is_real_dir(&rp) {
                    local_repo_dirs.push(rp);
                }
            }
        }
    }

    for repo_dir in dedup_existing_dirs(&local_repo_dirs) {
        if let Ok(entries) = fs::read_dir(&repo_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if let Some(meta) = regular_non_symlink_meta(&p)
                    && let Ok(mtime) = meta.modified()
                {
                    if name.ends_with(".lock") {
                        let age_hours = hours_since(now, DateTime::<Utc>::from(mtime));
                        if age_hours >= policy.stale_lock_hours {
                            stale_locks.push(BackupStaleLock {
                                provider: BackupProviderKind::Kopia,
                                lock_path: p,
                                age_hours,
                                detail: format!("stale Kopia lock ({age_hours:.1}h old)"),
                            });
                        }
                    } else if name.starts_with("n")
                        || name.starts_with("p")
                        || name.starts_with("kopia.")
                    {
                        latest_at = max_dt(latest_at, Some(DateTime::<Utc>::from(mtime)));
                    }
                }
            }
        }
    }

    let mut primary_cache = None;
    let mut cache_bytes = 0u64;
    for cache_dir in cache_dirs {
        let bytes = measure_dir_bounded(&cache_dir);
        if bytes > 0 || has_any_entries(&cache_dir) {
            detected = true;
            if primary_cache.is_none() {
                primary_cache = Some(cache_dir.clone());
            }
            cache_bytes = cache_bytes.saturating_add(bytes);
            // Inspect index/metadata mtimes inside Kopia cache if no repo/log timestamp yet.
            if let Some(mtime) = latest_subdir_file_mtime(&cache_dir, &["indexes", "metadata"]) {
                latest_at = max_dt(latest_at, Some(DateTime::<Utc>::from(mtime)));
            }
        }
    }

    for log_dir in dedup_existing_dirs(&roots.kopia_log_dirs) {
        detected = true;
        if let Some(ts) = scan_dir_for_latest_timestamp(&log_dir) {
            latest_at = max_dt(latest_at, Some(ts));
        }
    }

    if !detected {
        return None;
    }

    if local_repo_dirs.is_empty() && latest_at.is_some() {
        notes.push("Inferred Kopia freshness from local cache/log metadata".to_string());
    }

    let age_hours = latest_at.map(|ts| hours_since(now, ts));
    let is_stale = age_hours.is_none_or(|h| h > policy.stale_backup_hours);

    Some(BackupProviderStatus {
        provider: BackupProviderKind::Kopia,
        detected: true,
        config_or_repo_path: config_path_found,
        cache_path: primary_cache,
        cache_bytes,
        latest_backup_at: latest_at,
        latest_backup_age_hours: age_hours,
        is_stale,
        stale_locks,
        notes,
    })
}

fn audit_snapper(
    roots: &BackupAuditRoots,
    policy: &BackupAuditPolicy,
    now: DateTime<Utc>,
) -> Option<BackupProviderStatus> {
    let mut detected = false;
    let mut primary_path: Option<PathBuf> = None;
    let mut snapshot_dirs = dedup_existing_dirs(&roots.snapper_snapshot_dirs);
    let mut latest_at: Option<DateTime<Utc>> = None;
    let mut stale_locks = Vec::new();
    let mut notes = Vec::new();

    for cfg_dir in dedup_existing_dirs(&roots.snapper_config_dirs) {
        if let Ok(entries) = fs::read_dir(&cfg_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !is_regular_non_symlink(&p) {
                    continue;
                }
                detected = true;
                if primary_path.is_none() {
                    primary_path = Some(p.clone());
                }
                if let Some(raw) = read_bounded_text(&p) {
                    for line in raw.lines() {
                        if let Some((k, v)) = line.split_once('=')
                            && k.trim() == "SUBVOLUME"
                        {
                            let subvol = v.trim().trim_matches('"').trim_matches('\'');
                            if !subvol.is_empty() {
                                let snap = PathBuf::from(subvol).join(".snapshots");
                                if is_real_dir(&snap) && !snapshot_dirs.contains(&snap) {
                                    snapshot_dirs.push(snap);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    for snap_root in snapshot_dirs {
        if !is_real_dir(&snap_root) {
            continue;
        }
        detected = true;
        if primary_path.is_none() {
            primary_path = Some(snap_root.clone());
        }
        if let Ok(entries) = fs::read_dir(&snap_root) {
            for entry in entries.flatten() {
                let sub = entry.path();
                let name = sub
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if name.ends_with(".lock")
                    && let Some(meta) = regular_non_symlink_meta(&sub)
                    && let Ok(mt) = meta.modified()
                {
                    let age_hours = hours_since(now, DateTime::<Utc>::from(mt));
                    if age_hours >= policy.stale_lock_hours {
                        stale_locks.push(BackupStaleLock {
                            provider: BackupProviderKind::Snapper,
                            lock_path: sub,
                            age_hours,
                            detail: format!("stale Snapper lock ({age_hours:.1}h old)"),
                        });
                    }
                    continue;
                }
                let info_xml = sub.join("info.xml");
                if is_regular_non_symlink(&info_xml) {
                    if let Some(raw) = read_bounded_text(&info_xml)
                        && let Some(ts) = parse_snapper_info_xml_date(&raw)
                    {
                        latest_at = max_dt(latest_at, Some(ts));
                    } else if let Some(meta) = regular_non_symlink_meta(&info_xml)
                        && let Ok(mt) = meta.modified()
                    {
                        latest_at = max_dt(latest_at, Some(DateTime::<Utc>::from(mt)));
                    }
                }
            }
        }
    }

    if !detected {
        return None;
    }

    if latest_at.is_none() {
        notes.push("Snapper configuration detected with no readable snapshot info.xml".to_string());
    }
    let age_hours = latest_at.map(|ts| hours_since(now, ts));
    let is_stale = age_hours.is_none_or(|h| h > policy.stale_backup_hours);

    Some(BackupProviderStatus {
        provider: BackupProviderKind::Snapper,
        detected: true,
        config_or_repo_path: primary_path,
        cache_path: None,
        cache_bytes: 0,
        latest_backup_at: latest_at,
        latest_backup_age_hours: age_hours,
        is_stale,
        stale_locks,
        notes,
    })
}

fn parse_snapper_info_xml_date(xml: &str) -> Option<DateTime<Utc>> {
    let start_tag = "<date>";
    let end_tag = "</date>";
    let start = xml.find(start_tag)? + start_tag.len();
    let end = xml[start..].find(end_tag)? + start;
    let raw = xml[start..end].trim();
    if let Some(ts) = parse_rfc3339_utc(raw) {
        return Some(ts);
    }
    NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S")
        .ok()
        .map(|ndt| DateTime::<Utc>::from_naive_utc_and_offset(ndt, Utc))
}

fn audit_sanoid(
    roots: &BackupAuditRoots,
    policy: &BackupAuditPolicy,
    now: DateTime<Utc>,
) -> Option<BackupProviderStatus> {
    let mut detected = false;
    let mut primary_path: Option<PathBuf> = None;
    let mut latest_at: Option<DateTime<Utc>> = None;
    let mut stale_locks = Vec::new();
    let mut notes = Vec::new();

    for cfg in &roots.sanoid_config_paths {
        if is_regular_non_symlink(cfg) {
            detected = true;
            if primary_path.is_none() {
                primary_path = Some(cfg.clone());
            }
        }
    }

    for state_dir in dedup_existing_dirs(&roots.sanoid_state_dirs) {
        detected = true;
        if primary_path.is_none() {
            primary_path = Some(state_dir.clone());
        }
        collect_locks_in_dir(
            &state_dir,
            BackupProviderKind::Sanoid,
            policy,
            now,
            &mut stale_locks,
        );
        if let Some(ts) = scan_dir_for_latest_timestamp(&state_dir) {
            latest_at = max_dt(latest_at, Some(ts));
        }
    }

    #[cfg(target_os = "linux")]
    if detected
        && roots.allow_system_commands
        && let Some(out) = run_command_bounded(
            "zfs",
            &["list", "-H", "-p", "-t", "snapshot", "-o", "name,creation"],
            BACKUP_CMD_TIMEOUT,
            BACKUP_CMD_MAX_BYTES,
        )
    {
        for line in out.lines() {
            let mut cols = line.split_whitespace();
            let Some(name) = cols.next() else {
                continue;
            };
            let Some(epoch_str) = cols.next() else {
                continue;
            };
            if name.contains("autosnap_")
                && let Ok(secs) = epoch_str.parse::<i64>()
                && let Some(dt) = DateTime::from_timestamp(secs, 0)
            {
                latest_at = max_dt(latest_at, Some(dt));
            }
        }
    }

    if !detected {
        return None;
    }

    if latest_at.is_none() {
        notes.push("Sanoid detected with no readable ZFS/state snapshot timestamp".to_string());
    }
    let age_hours = latest_at.map(|ts| hours_since(now, ts));
    let is_stale = age_hours.is_none_or(|h| h > policy.stale_backup_hours);

    Some(BackupProviderStatus {
        provider: BackupProviderKind::Sanoid,
        detected: true,
        config_or_repo_path: primary_path,
        cache_path: None,
        cache_bytes: 0,
        latest_backup_at: latest_at,
        latest_backup_age_hours: age_hours,
        is_stale,
        stale_locks,
        notes,
    })
}

fn audit_pbs(
    roots: &BackupAuditRoots,
    policy: &BackupAuditPolicy,
    now: DateTime<Utc>,
) -> Option<BackupProviderStatus> {
    let mut detected = false;
    let mut primary_path: Option<PathBuf> = None;
    let mut primary_cache: Option<PathBuf> = None;
    let mut cache_bytes = 0u64;
    let mut latest_at: Option<DateTime<Utc>> = None;
    let mut stale_locks = Vec::new();
    let mut notes = Vec::new();

    for dir in dedup_existing_dirs(&roots.pbs_dirs) {
        detected = true;
        let is_cache = dir.to_string_lossy().to_ascii_lowercase().contains("cache");
        if is_cache {
            let bytes = measure_dir_bounded(&dir);
            if primary_cache.is_none() {
                primary_cache = Some(dir.clone());
            }
            cache_bytes = cache_bytes.saturating_add(bytes);
        } else if primary_path.is_none() {
            primary_path = Some(dir.clone());
        }

        collect_locks_in_dir(
            &dir,
            BackupProviderKind::ProxmoxBackupServer,
            policy,
            now,
            &mut stale_locks,
        );
        if let Some(ts) = scan_dir_for_latest_timestamp(&dir) {
            latest_at = max_dt(latest_at, Some(ts));
        }
    }

    if let Some(ref status_out) = roots.pbs_status_output {
        detected = true;
        for ts in extract_timestamps_from_text(status_out) {
            latest_at = max_dt(latest_at, Some(ts));
        }
    }

    if !detected {
        return None;
    }

    if latest_at.is_none() {
        notes.push("Local Proxmox Backup Server metadata detected with no local backup completion timestamp".to_string());
    }
    let age_hours = latest_at.map(|ts| hours_since(now, ts));
    let is_stale = age_hours.is_none_or(|h| h > policy.stale_backup_hours);

    Some(BackupProviderStatus {
        provider: BackupProviderKind::ProxmoxBackupServer,
        detected: true,
        config_or_repo_path: primary_path,
        cache_path: primary_cache,
        cache_bytes,
        latest_backup_at: latest_at,
        latest_backup_age_hours: age_hours,
        is_stale,
        stale_locks,
        notes,
    })
}

fn audit_dir_based_provider(
    provider: BackupProviderKind,
    dirs: &[PathBuf],
    config_files: &[PathBuf],
    policy: &BackupAuditPolicy,
    now: DateTime<Utc>,
    missing_ts_note: &str,
) -> Option<BackupProviderStatus> {
    let mut detected = false;
    let mut primary_path: Option<PathBuf> = None;
    let mut primary_cache: Option<PathBuf> = None;
    let mut cache_bytes = 0u64;
    let mut latest_at: Option<DateTime<Utc>> = None;
    let mut stale_locks = Vec::new();
    let mut notes = Vec::new();

    for cfg in config_files {
        if is_regular_non_symlink(cfg) {
            detected = true;
            if primary_path.is_none() {
                primary_path = Some(cfg.clone());
            }
            if let Some(raw) = read_bounded_text(cfg) {
                for ts in extract_timestamps_from_text(&raw) {
                    latest_at = max_dt(latest_at, Some(ts));
                }
            }
        }
    }

    for dir in dedup_existing_dirs(dirs) {
        detected = true;
        let is_cache = dir.to_string_lossy().to_ascii_lowercase().contains("cache");
        if is_cache {
            let bytes = measure_dir_bounded(&dir);
            if primary_cache.is_none() {
                primary_cache = Some(dir.clone());
            }
            cache_bytes = cache_bytes.saturating_add(bytes);
        } else if primary_path.is_none() {
            primary_path = Some(dir.clone());
        }

        collect_locks_in_dir(&dir, provider, policy, now, &mut stale_locks);
        if let Some(ts) = scan_dir_for_latest_timestamp(&dir) {
            latest_at = max_dt(latest_at, Some(ts));
        }
    }

    if !detected {
        return None;
    }

    if latest_at.is_none() {
        notes.push(missing_ts_note.to_string());
    }
    let age_hours = latest_at.map(|ts| hours_since(now, ts));
    let is_stale = age_hours.is_none_or(|h| h > policy.stale_backup_hours);

    Some(BackupProviderStatus {
        provider,
        detected: true,
        config_or_repo_path: primary_path,
        cache_path: primary_cache,
        cache_bytes,
        latest_backup_at: latest_at,
        latest_backup_age_hours: age_hours,
        is_stale,
        stale_locks,
        notes,
    })
}

fn audit_timeshift(
    roots: &BackupAuditRoots,
    policy: &BackupAuditPolicy,
    now: DateTime<Utc>,
) -> Option<BackupProviderStatus> {
    let mut status = audit_dir_based_provider(
        BackupProviderKind::Timeshift,
        &roots.timeshift_snapshot_dirs,
        &roots.timeshift_config_paths,
        policy,
        now,
        "Timeshift configuration detected with no readable snapshot timestamp",
    )?;
    // Timeshift snapshot directory names often encode `YYYY-MM-DD_HH-MM-SS`.
    for dir in dedup_existing_dirs(&roots.timeshift_snapshot_dirs) {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten().take(128) {
                let name = entry.file_name().to_string_lossy().into_owned();
                if let Ok(ndt) = NaiveDateTime::parse_from_str(&name, "%Y-%m-%d_%H-%M-%S") {
                    let dt = DateTime::<Utc>::from_naive_utc_and_offset(ndt, Utc);
                    status.latest_backup_at = max_dt(status.latest_backup_at, Some(dt));
                }
            }
        }
    }
    if let Some(ts) = status.latest_backup_at {
        let age = hours_since(now, ts);
        status.latest_backup_age_hours = Some(age);
        status.is_stale = age > policy.stale_backup_hours;
        status.notes.clear();
    }
    Some(status)
}

fn audit_carbon_copy_cloner(
    roots: &BackupAuditRoots,
    policy: &BackupAuditPolicy,
    now: DateTime<Utc>,
) -> Option<BackupProviderStatus> {
    audit_dir_based_provider(
        BackupProviderKind::CarbonCopyCloner,
        &roots.ccc_dirs,
        &[],
        policy,
        now,
        "Carbon Copy Cloner metadata detected with no readable task timestamp",
    )
}

fn audit_duplicacy(
    roots: &BackupAuditRoots,
    policy: &BackupAuditPolicy,
    now: DateTime<Utc>,
) -> Option<BackupProviderStatus> {
    audit_dir_based_provider(
        BackupProviderKind::Duplicacy,
        &roots.duplicacy_dirs,
        &[],
        policy,
        now,
        "Duplicacy repository/preferences detected with no readable backup timestamp",
    )
}

fn audit_duplicati(
    roots: &BackupAuditRoots,
    policy: &BackupAuditPolicy,
    now: DateTime<Utc>,
) -> Option<BackupProviderStatus> {
    audit_dir_based_provider(
        BackupProviderKind::Duplicati,
        &roots.duplicati_dirs,
        &[],
        policy,
        now,
        "Duplicati configuration detected with no readable backup timestamp",
    )
}

fn audit_windows_file_history(
    roots: &BackupAuditRoots,
    policy: &BackupAuditPolicy,
    now: DateTime<Utc>,
) -> Option<BackupProviderStatus> {
    audit_dir_based_provider(
        BackupProviderKind::WindowsFileHistory,
        &roots.windows_file_history_dirs,
        &[],
        policy,
        now,
        "Windows File History metadata detected with no readable snapshot timestamp",
    )
}

fn audit_backblaze(
    roots: &BackupAuditRoots,
    policy: &BackupAuditPolicy,
    now: DateTime<Utc>,
) -> Option<BackupProviderStatus> {
    audit_dir_based_provider(
        BackupProviderKind::Backblaze,
        &roots.backblaze_dirs,
        &[],
        policy,
        now,
        "Backblaze client metadata detected with no readable backup timestamp",
    )
}

// ---------------------------------------------------------------------------
// 3-2-1 Coverage Gap Audit & Dev Crown Jewels
// ---------------------------------------------------------------------------

/// Audits 3-2-1 compliance and dev crown-jewel protection gaps for `paths`.
#[must_use]
pub fn audit_backup_coverage(paths: &StandardPaths) -> BackupCoverageAuditReport {
    let roots = BackupAuditRoots::from_standard_paths(paths);
    let now = Utc::now();
    let health = audit_backups_with(&roots, &BackupAuditPolicy::default(), now);
    audit_backup_coverage_with(&roots, &health.providers, now)
}

#[derive(Debug, Clone)]
struct ExcludeRule {
    provider_label: String,
    pattern: String,
}

/// Evaluates 3-2-1 posture and cross-checks exclude rules against discovered dev crown jewels.
#[must_use]
pub fn audit_backup_coverage_with(
    roots: &BackupAuditRoots,
    providers: &[BackupProviderStatus],
    now: DateTime<Utc>,
) -> BackupCoverageAuditReport {
    let three_two_one = compute_three_two_one_summary(roots, providers);
    let exclude_rules = collect_exclude_rules(roots);
    let crown_jewels = discover_crown_jewels(&roots.crown_jewel_roots, roots.allow_system_commands);
    let has_active_backup = providers.iter().any(|p| p.detected && !p.is_stale);
    let has_any_provider = providers.iter().any(|p| p.detected);

    let mut gaps = Vec::new();
    for (kind, path, detail) in &crown_jewels {
        let mut excluded_by = Vec::new();
        let path_str = path.to_string_lossy().replace('\\', "/");
        for rule in &exclude_rules {
            if exclude_rule_matches(&rule.pattern, &path_str)
                && !excluded_by.contains(&rule.provider_label)
            {
                excluded_by.push(rule.provider_label.clone());
            }
        }

        if !excluded_by.is_empty() {
            gaps.push(BackupCoverageGap {
                kind: *kind,
                asset_path: path.clone(),
                severity: BackupGapSeverity::Critical,
                reason: format!(
                    "{detail} is matched by backup exclude pattern(s) ({})",
                    excluded_by.join(", ")
                ),
                excluded_by,
                remediation: "Remove this critical asset path from backup exclusion filters and run a verified backup.".to_string(),
            });
        } else if !has_any_provider {
            gaps.push(BackupCoverageGap {
                kind: *kind,
                asset_path: path.clone(),
                severity: BackupGapSeverity::Critical,
                excluded_by: Vec::new(),
                reason: format!("{detail} has no configured local or offsite backup provider"),
                remediation: excluded_by_empty_remediation(kind),
            });
        } else if !has_active_backup {
            gaps.push(BackupCoverageGap {
                kind: *kind,
                asset_path: path.clone(),
                severity: BackupGapSeverity::Warning,
                excluded_by: Vec::new(),
                reason: format!("{detail} is only covered by stale/unverified backup providers"),
                remediation:
                    "Run an incremental backup and verify freshness via `broomie backup drill`."
                        .to_string(),
            });
        }
    }

    if !three_two_one.compliant && !crown_jewels.is_empty() && gaps.is_empty() {
        gaps.push(BackupCoverageGap {
            kind: CrownJewelAssetKind::Custom,
            asset_path: roots
                .crown_jewel_roots
                .first()
                .cloned()
                .unwrap_or_else(|| PathBuf::from(".")),
            severity: BackupGapSeverity::Warning,
            excluded_by: Vec::new(),
            reason: format!(
                "3-2-1 rule incomplete: {} copies, {} media types, {} offsite",
                three_two_one.total_copies,
                three_two_one.distinct_media_types,
                three_two_one.offsite_copies
            ),
            remediation: "Add an offsite/cloud target (Restic S3/B2, Kopia, Backblaze, or remote PBS) to satisfy 3-2-1.".to_string(),
        });
    }

    BackupCoverageAuditReport {
        audited_at: now,
        three_two_one,
        discovered_crown_jewels: crown_jewels.len(),
        unprotected_count: gaps.len(),
        exclude_rules_checked: exclude_rules.len(),
        gaps,
    }
}

fn excluded_by_empty_remediation(kind: &CrownJewelAssetKind) -> String {
    match kind {
        CrownJewelAssetKind::SshKeys | CrownJewelAssetKind::GpgKeys => {
            "Back up encrypted key material to an offsite encrypted repository (e.g. Restic/Borg/Kopia).".to_string()
        }
        CrownJewelAssetKind::DirtyGitRepo => {
            "Commit/push unpushed branches or include local workspace in regular backups.".to_string()
        }
        CrownJewelAssetKind::LocalSqliteDb | CrownJewelAssetKind::DockerVolume => {
            "Enable consistent snapshot/backup coverage for local databases and container volumes.".to_string()
        }
        CrownJewelAssetKind::Custom => {
            "Configure a 3-2-1 backup target covering this path.".to_string()
        }
    }
}

fn compute_three_two_one_summary(
    roots: &BackupAuditRoots,
    providers: &[BackupProviderStatus],
) -> ThreeTwoOneSummary {
    let mut backup_copies = 0u8;
    let mut has_local_snap_media = false;
    let mut has_external_or_repo_media = false;
    let mut offsite_copies = 0u8;

    for prov in providers {
        if !prov.detected {
            continue;
        }
        backup_copies = backup_copies.saturating_add(1);
        match prov.provider {
            BackupProviderKind::Snapper
            | BackupProviderKind::Timeshift
            | BackupProviderKind::Sanoid => {
                has_local_snap_media = true;
            }
            BackupProviderKind::TimeMachine
            | BackupProviderKind::CarbonCopyCloner
            | BackupProviderKind::WindowsFileHistory => {
                has_external_or_repo_media = true;
            }
            BackupProviderKind::Backblaze | BackupProviderKind::ProxmoxBackupServer => {
                offsite_copies = offsite_copies.saturating_add(1);
            }
            BackupProviderKind::Restic
            | BackupProviderKind::Borg
            | BackupProviderKind::Kopia
            | BackupProviderKind::Duplicacy
            | BackupProviderKind::Duplicati => {
                if provider_looks_offsite(roots, prov) {
                    offsite_copies = offsite_copies.saturating_add(1);
                } else {
                    has_external_or_repo_media = true;
                }
            }
        }
    }

    // Copy 1 is the live primary working disk.
    let total_copies = 1u8.saturating_add(backup_copies);
    let distinct_media_types = 1u8
        .saturating_add(u8::from(has_external_or_repo_media || has_local_snap_media))
        .saturating_add(u8::from(offsite_copies > 0));
    let has_three_copies = total_copies >= 3;
    let has_two_media_types = distinct_media_types >= 2;
    let has_one_offsite = offsite_copies >= 1;
    ThreeTwoOneSummary {
        total_copies,
        distinct_media_types,
        offsite_copies,
        has_three_copies,
        has_two_media_types,
        has_one_offsite,
        compliant: has_three_copies && has_two_media_types && has_one_offsite,
    }
}

fn provider_looks_offsite(roots: &BackupAuditRoots, prov: &BackupProviderStatus) -> bool {
    let check_text = |text: &str| {
        let low = text.to_ascii_lowercase();
        low.contains("s3:")
            || low.contains("b2:")
            || low.contains("sftp:")
            || low.contains("rest:")
            || low.contains("rclone:")
            || low.contains("wasabi")
            || low.contains("backblaze")
            || low.contains("azure")
            || low.contains("\"type\":\"s3\"")
            || low.contains("\"type\":\"b2\"")
            || low.contains("\"type\":\"gcs\"")
            || low.contains("\"type\": \"s3\"")
            || low.contains("\"type\": \"b2\"")
            || low.contains("\"type\": \"gcs\"")
    };
    if let Some(cfg_path) = prov.config_or_repo_path.as_deref()
        && let Some(raw) = read_bounded_text(cfg_path)
        && check_text(&raw)
    {
        return true;
    }
    for cfg in &roots.kopia_config_paths {
        if let Some(raw) = read_bounded_text(cfg)
            && check_text(&raw)
        {
            return true;
        }
    }
    for dir in roots
        .duplicacy_dirs
        .iter()
        .chain(roots.duplicati_dirs.iter())
    {
        if is_real_dir(dir)
            && let Ok(entries) = fs::read_dir(dir)
        {
            for entry in entries.flatten().take(32) {
                if let Some(raw) = read_bounded_text(&entry.path())
                    && check_text(&raw)
                {
                    return true;
                }
            }
        }
    }
    false
}

fn collect_exclude_rules(roots: &BackupAuditRoots) -> Vec<ExcludeRule> {
    let mut rules = Vec::new();

    for path in &roots.exclude_config_paths {
        if let Some(raw) = read_bounded_text(path) {
            parse_exclude_lines("backup-exclude", &raw, &mut rules);
        }
    }
    for path in &roots.timeshift_config_paths {
        if let Some(raw) = read_bounded_text(path)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
            && let Some(arr) = val.get("exclude").and_then(|v| v.as_array())
        {
            for item in arr {
                if let Some(s) = item.as_str() {
                    let pat = s.trim_start_matches('+').trim();
                    if !s.trim_start().starts_with('+') && !pat.is_empty() {
                        rules.push(ExcludeRule {
                            provider_label: "timeshift".to_string(),
                            pattern: pat.to_string(),
                        });
                    }
                }
            }
        }
    }
    for dir in roots
        .duplicacy_dirs
        .iter()
        .chain(roots.duplicati_dirs.iter())
        .chain(roots.backblaze_dirs.iter())
    {
        if !is_real_dir(dir) {
            continue;
        }
        for candidate in [
            "filters",
            "exclude.txt",
            "excludes.txt",
            "bzexcluderules_editable.xml",
        ] {
            let p = dir.join(candidate);
            if let Some(raw) = read_bounded_text(&p) {
                parse_exclude_lines("backup-filter", &raw, &mut rules);
            }
        }
    }
    for cfg in &roots.kopia_config_paths {
        if let Some(parent) = cfg.parent() {
            let pol = parent.join("policy.json");
            if let Some(raw) = read_bounded_text(&pol)
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
                && let Some(arr) = val
                    .get("files")
                    .and_then(|f| f.get("ignore"))
                    .and_then(|i| i.as_array())
            {
                for item in arr {
                    if let Some(s) = item.as_str()
                        && !s.trim().is_empty()
                    {
                        rules.push(ExcludeRule {
                            provider_label: "kopia".to_string(),
                            pattern: s.trim().to_string(),
                        });
                    }
                }
            }
        }
    }

    rules
}

fn parse_exclude_lines(provider_label: &str, raw: &str, out: &mut Vec<ExcludeRule>) {
    for line in raw.lines().take(512) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('-') {
            let pat = trimmed.trim_start_matches('-').trim();
            if !pat.is_empty() {
                out.push(ExcludeRule {
                    provider_label: provider_label.to_string(),
                    pattern: pat.to_string(),
                });
            }
            continue;
        }
        if trimmed.starts_with('<') && trimmed.contains("skip") {
            continue;
        }
        out.push(ExcludeRule {
            provider_label: provider_label.to_string(),
            pattern: trimmed.to_string(),
        });
    }
}

fn exclude_rule_matches(pattern: &str, normalized_path: &str) -> bool {
    let pat = pattern.trim().replace('\\', "/");
    if pat.is_empty() {
        return false;
    }
    if !pat.contains('/') {
        let clean = pat.trim_matches('*');
        if clean.is_empty() {
            return false;
        }
        let leaf = normalized_path
            .rsplit('/')
            .next()
            .unwrap_or(normalized_path);
        return if pat.starts_with('*') && !pat.ends_with('*') {
            leaf.ends_with(clean)
        } else if pat.ends_with('*') && !pat.starts_with('*') {
            leaf.starts_with(clean)
        } else {
            leaf == clean || leaf.contains(clean)
        };
    }

    let parts: Vec<&str> = pat.split('*').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return false;
    }
    let mut cursor = 0usize;
    for part in parts {
        let search_from = if part.starts_with('/')
            && cursor > 0
            && normalized_path.as_bytes()[cursor - 1] == b'/'
        {
            cursor - 1
        } else {
            cursor
        };
        let Some(pos) = normalized_path[search_from..].find(part) else {
            return false;
        };
        cursor = search_from + pos + part.len();
    }
    true
}

fn discover_crown_jewels(
    roots: &[PathBuf],
    _allow_git_cmd: bool,
) -> Vec<(CrownJewelAssetKind, PathBuf, &'static str)> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for root in roots {
        if !is_real_dir(root) {
            continue;
        }
        let leaf = root
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if leaf == ".ssh" && has_any_entries(root) && seen.insert(root.clone()) {
            out.push((
                CrownJewelAssetKind::SshKeys,
                root.clone(),
                "SSH private keys (~/.ssh)",
            ));
            continue;
        }
        if leaf == ".gnupg" && has_any_entries(root) && seen.insert(root.clone()) {
            out.push((
                CrownJewelAssetKind::GpgKeys,
                root.clone(),
                "GPG keyring (~/.gnupg)",
            ));
            continue;
        }
        if (leaf == ".docker" || leaf == "volumes")
            && has_any_entries(root)
            && seen.insert(root.clone())
        {
            out.push((
                CrownJewelAssetKind::DockerVolume,
                root.clone(),
                "Docker state/volumes",
            ));
            continue;
        }

        // Bounded walk inside workspace roots for dirty git repos & local SQLite DBs.
        let mut stack = vec![(root.clone(), 0usize)];
        let mut visited = 0usize;
        while let Some((dir, depth)) = stack.pop() {
            if depth > 4 || visited >= 2000 || out.len() >= 128 {
                break;
            }
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                visited += 1;
                if visited > 2000 || out.len() >= 128 {
                    break;
                }
                let p = entry.path();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                let low = name.to_ascii_lowercase();
                if meta.is_dir() {
                    if matches!(
                        low.as_str(),
                        "node_modules" | "target" | ".venv" | "venv" | ".cache"
                    ) {
                        continue;
                    }
                    if name == ".ssh" && has_any_entries(&p) && seen.insert(p.clone()) {
                        out.push((CrownJewelAssetKind::SshKeys, p, "SSH private keys (~/.ssh)"));
                        continue;
                    }
                    if name == ".gnupg" && has_any_entries(&p) && seen.insert(p.clone()) {
                        out.push((CrownJewelAssetKind::GpgKeys, p, "GPG keyring (~/.gnupg)"));
                        continue;
                    }
                    if name == ".git" {
                        if let Some(repo_dir) = p.parent()
                            && seen.insert(repo_dir.to_path_buf())
                            && is_git_repo_dirty_readonly(repo_dir)
                        {
                            out.push((
                                CrownJewelAssetKind::DirtyGitRepo,
                                repo_dir.to_path_buf(),
                                "Dirty Git repository (uncommitted changes)",
                            ));
                        }
                        continue;
                    }
                    if depth < 4 {
                        stack.push((p, depth + 1));
                    }
                } else if meta.is_file()
                    && (low.ends_with(".sqlite")
                        || low.ends_with(".sqlite3")
                        || low.ends_with(".db"))
                    && meta.len() > 0
                    && seen.insert(p.clone())
                {
                    out.push((
                        CrownJewelAssetKind::LocalSqliteDb,
                        p,
                        "Local SQLite database",
                    ));
                }
            }
        }
    }

    out
}

fn is_git_repo_dirty_readonly(repo_dir: &Path) -> bool {
    let git_entry = repo_dir.join(".git");
    if fs::symlink_metadata(&git_entry).is_err() {
        return false;
    }
    // Check `git status --porcelain` with `GIT_OPTIONAL_LOCKS=0`
    // so read-only inspection never acquires `.git/index.lock`.
    let args = [
        std::ffi::OsStr::new("-C"),
        repo_dir.as_os_str(),
        std::ffi::OsStr::new("status"),
        std::ffi::OsStr::new("--porcelain"),
    ];
    let Ok(out) = broomie_platform::cmd::run_command_bounded_os(
        "git",
        &args,
        &[("GIT_OPTIONAL_LOCKS", "0")],
        std::time::Duration::from_secs(5),
        256 * 1024,
    ) else {
        return false;
    };
    out.status.success() && !out.stdout.is_empty()
}

// ---------------------------------------------------------------------------
// Read-Only Local Helpers
// ---------------------------------------------------------------------------

fn env_local_path_if_allowed(
    var_name: &str,
    paths: &StandardPaths,
    is_real_home: bool,
) -> Option<PathBuf> {
    let raw = std::env::var_os(var_name)?;
    let s = raw.to_string_lossy();
    let trimmed = s.trim();
    if trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.starts_with("s3:")
        || trimmed.starts_with("b2:")
        || trimmed.starts_with("rest:")
        || trimmed.starts_with("sftp:")
        || trimmed.starts_with("rclone:")
    {
        return None;
    }
    let p = PathBuf::from(trimmed);
    if !p.is_absolute() {
        return None;
    }
    if !is_real_home && !p.starts_with(&paths.home) {
        return None;
    }
    Some(p)
}

fn dedup_existing_dirs(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for dir in dirs {
        if is_real_dir(dir) && seen.insert(dir.clone()) {
            out.push(dir.clone());
        }
    }
    out
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
}

fn is_regular_non_symlink(path: &Path) -> bool {
    regular_non_symlink_meta(path).is_some()
}

fn regular_non_symlink_meta(path: &Path) -> Option<fs::Metadata> {
    let meta = fs::symlink_metadata(path).ok()?;
    (!meta.file_type().is_symlink() && meta.is_file()).then_some(meta)
}

fn has_any_entries(dir: &Path) -> bool {
    fs::read_dir(dir).is_ok_and(|mut it| it.next().is_some())
}

fn read_bounded_text(path: &Path) -> Option<String> {
    let meta = regular_non_symlink_meta(path)?;
    if meta.len() > MAX_METADATA_READ_BYTES {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path).ok()?;
    let opened_meta = file.metadata().ok()?;
    if !opened_meta.is_file() || opened_meta.len() > MAX_METADATA_READ_BYTES {
        return None;
    }
    let mut buf = Vec::with_capacity(usize::try_from(opened_meta.len()).unwrap_or(4096));
    file.take(MAX_METADATA_READ_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if (buf.len() as u64) > MAX_METADATA_READ_BYTES {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn measure_dir_bounded(root: &Path) -> u64 {
    if !is_real_dir(root) {
        return 0;
    }
    let mut total = 0u64;
    let mut visited = 0usize;
    let mut stack = vec![(root.to_path_buf(), 0usize)];

    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH || visited >= MAX_WALK_ENTRIES {
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > MAX_WALK_ENTRIES {
                break;
            }
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            } else if meta.is_dir() && depth < MAX_WALK_DEPTH {
                stack.push((p, depth + 1));
            }
        }
    }
    total
}

fn latest_subdir_file_mtime(root: &Path, subdirs: &[&str]) -> Option<SystemTime> {
    let mut newest: Option<SystemTime> = None;
    let mut check_dir = |dir: &Path| {
        if !is_real_dir(dir) {
            return;
        }
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten().take(256) {
                if let Some(meta) = regular_non_symlink_meta(&entry.path())
                    && let Ok(mt) = meta.modified()
                {
                    newest = Some(newest.map_or(mt, |prev| prev.max(mt)));
                }
            }
        }
    };

    for sub in subdirs {
        check_dir(&root.join(sub));
    }
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten().take(64) {
            let p = entry.path();
            if is_real_dir(&p) {
                for sub in subdirs {
                    check_dir(&p.join(sub));
                }
            }
        }
    }
    newest
}

fn collect_locks_in_dir(
    dir: &Path,
    provider: BackupProviderKind,
    policy: &BackupAuditPolicy,
    now: DateTime<Utc>,
    stale_locks: &mut Vec<BackupStaleLock>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if (name.ends_with(".lock") || name.starts_with("lock."))
            && let Some(meta) = regular_non_symlink_meta(&p)
            && let Ok(mt) = meta.modified()
        {
            let age_hours = hours_since(now, DateTime::<Utc>::from(mt));
            if age_hours >= policy.stale_lock_hours {
                stale_locks.push(BackupStaleLock {
                    provider,
                    lock_path: p,
                    age_hours,
                    detail: format!(
                        "stale {} lock ({age_hours:.1}h old)",
                        provider.display_name()
                    ),
                });
            }
        }
    }
}

fn scan_dir_for_latest_timestamp(dir: &Path) -> Option<DateTime<Utc>> {
    if !is_real_dir(dir) {
        return None;
    }
    let mut latest: Option<DateTime<Utc>> = None;
    let mut entries_seen = 0usize;
    let mut stack = vec![(dir.to_path_buf(), 0usize)];

    while let Some((cur, depth)) = stack.pop() {
        if depth > 3 || entries_seen > 512 {
            break;
        }
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            entries_seen += 1;
            if entries_seen > 512 {
                break;
            }
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() && depth < 3 {
                stack.push((p, depth + 1));
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if name.ends_with(".lock") || name.starts_with("lock.") {
                continue;
            }
            let parsed_from_text = read_bounded_text(&p)
                .map(|raw| extract_timestamps_from_text(&raw))
                .unwrap_or_default();
            if parsed_from_text.is_empty() {
                if (name.ends_with(".log")
                    || name.ends_with(".json")
                    || name.ends_with(".state")
                    || name.ends_with(".status")
                    || name.contains("snapshot")
                    || name.contains("backup")
                    || name.contains("timestamp"))
                    && let Ok(mt) = meta.modified()
                {
                    latest = max_dt(latest, Some(DateTime::<Utc>::from(mt)));
                }
            } else {
                for ts in parsed_from_text {
                    latest = max_dt(latest, Some(ts));
                }
            }
        }
    }
    latest
}

fn parse_rfc3339_utc(raw: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw.trim())
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

fn extract_timestamps_from_text(text: &str) -> Vec<DateTime<Utc>> {
    let mut out = Vec::new();
    for line in text.lines().take(512) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Check tokenised RFC3339 timestamps inside JSON/logs/plist.
        for tok in trimmed.split(['"', '\'', '<', '>', ',', ' ', '\t']) {
            if tok.len() >= 20
                && tok.as_bytes().get(4) == Some(&b'-')
                && tok.as_bytes().get(7) == Some(&b'-')
                && (tok.contains('T') || tok.contains('t'))
                && let Some(dt) = parse_rfc3339_utc(tok)
            {
                out.push(dt);
            }
        }
        if let Some(ts) = extract_tm_stamp(trimmed) {
            out.push(ts);
        }
    }
    out
}

fn hours_since(now: DateTime<Utc>, then: DateTime<Utc>) -> f64 {
    let secs = now.signed_duration_since(then).num_seconds().max(0);
    (secs as f64) / 3600.0
}

fn max_dt(a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}
