use std::collections::HashSet;
use std::ffi::OsStr;
use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};

use broomie_platform::process::{
    ProcessInfo, ProcessInspector, ProcessSignaler, SignalKind, compute_protected_ancestors,
    ensure_not_critical_sleep_target,
};
use broomie_storage::{AppSleepStateRecord, AppSleepUnitRecord, StorageDb};

use crate::error::BroomieError;
use crate::safety::SafetyGuard;

/// Allowed skew (seconds) when comparing a persisted process start time with the live one.
const START_TIME_TOLERANCE_SECS: u64 = 1;

const UNIT_SHELL_METACHARS: &[char] = &[
    ';', '&', '|', '$', '`', '(', ')', '{', '}', '<', '>', '*', '?', '!', '\\', '\'', '"', '~',
    '#', '/', '\0',
];

/// Strict, un-overridable critical OS & Broomie service blocklist.
///
/// App Sleep ALWAYS refuses to pause or stop any unit matching these canonical names
/// (case-insensitive, after stripping `.service`/`.socket`/`.target`/`.timer`/`.plist`),
/// regardless of flags or user overrides.
pub const CRITICAL_SERVICE_BLOCKLIST: &[&str] = &[
    // Linux core init, IPC, networking, login, audio, security
    "systemd",
    "systemd-journald",
    "systemd-udevd",
    "systemd-logind",
    "systemd-resolved",
    "systemd-networkd",
    "systemd-timesyncd",
    "dbus",
    "dbus-daemon",
    "dbus-broker",
    "networkmanager",
    "sshd",
    "ssh",
    "polkit",
    "gdm",
    "sddm",
    "lightdm",
    "pipewire",
    "pipewire-pulse",
    "wireplumber",
    "pulseaudio",
    "init",
    "cron",
    "crond",
    "firewalld",
    "ufw",
    // macOS core daemons & window/audio/security stack
    "launchd",
    "windowserver",
    "coreaudiod",
    "com.apple.windowserver",
    "com.apple.loginwindow",
    "com.apple.coreaudiod",
    "com.apple.opendirectoryd",
    "com.apple.securityd",
    "com.apple.diskarbitrationd",
    "com.apple.configd",
    "com.apple.mds",
    "com.apple.cfprefsd",
    "com.apple.trustd",
    // Windows core SCM, RPC, security, networking, audio
    "rpcss",
    "dcomlaunch",
    "lsm",
    "samss",
    "windefend",
    "mpssvc",
    "bfe",
    "eventlog",
    "plugplay",
    "power",
    "profsvc",
    "schedule",
    "dhcp",
    "dnscache",
    "nlasvc",
    "netman",
    "audiosrv",
    "audioendpointbuilder",
    "trustedinstaller",
    "wuauserv",
    "cryptsvc",
    "wininit",
    "csrss",
    // Broomie's own services
    "broomiehelper",
    "broomie-helper",
    "broomie-daemon",
    "broomie-sentinel",
    "com.broomie.helper",
    "com.broomie.daemon",
    "com.broomie.sentinel",
];

/// OS background service mechanism managed by App Sleep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceUnitKind {
    /// Linux `systemd --user` service/timer unit.
    SystemdUser,
    /// macOS `launchd` per-user agent label.
    LaunchdAgent,
    /// Windows non-critical Service Control Manager service.
    WindowsService,
}

impl ServiceUnitKind {
    /// Canonical `unit_kind` tag stored in the `SCHEMA_V14` `app_sleep_units` table.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SystemdUser => "systemd_user",
            Self::LaunchdAgent => "launchd_agent",
            Self::WindowsService => "windows_service",
        }
    }

    /// Parses a persisted `unit_kind` tag back into a [`ServiceUnitKind`].
    #[must_use]
    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag.trim() {
            "systemd_user" => Some(Self::SystemdUser),
            "launchd_agent" => Some(Self::LaunchdAgent),
            "windows_service" => Some(Self::WindowsService),
            _ => None,
        }
    }

    /// Default service mechanism for the current host platform.
    #[must_use]
    pub const fn current_host_default() -> Self {
        if cfg!(target_os = "macos") {
            Self::LaunchdAgent
        } else if cfg!(target_os = "windows") {
            Self::WindowsService
        } else {
            Self::SystemdUser
        }
    }

    /// Platform tag (`"linux"`, `"macos"`, `"windows"`) matching `app_sleep_units.platform`.
    #[must_use]
    pub const fn platform_tag(self) -> &'static str {
        match self {
            Self::SystemdUser => "linux",
            Self::LaunchdAgent => "macos",
            Self::WindowsService => "windows",
        }
    }

    /// Formats the canonical primary key stored in `app_sleep_units.unit_id`.
    #[must_use]
    pub fn format_unit_id(self, unit_name: &str) -> String {
        match self {
            Self::SystemdUser => format!("systemd:user:{unit_name}"),
            Self::LaunchdAgent => format!("launchd:{unit_name}"),
            Self::WindowsService => format!("windows:service:{unit_name}"),
        }
    }
}

/// Extracts the raw OS unit/service name from a persisted `app_sleep_units.unit_id`.
#[must_use]
pub fn extract_raw_unit_name(unit_id: &str) -> &str {
    unit_id
        .strip_prefix("systemd:user:")
        .or_else(|| unit_id.strip_prefix("launchd:"))
        .or_else(|| unit_id.strip_prefix("windows:service:"))
        .unwrap_or(unit_id)
}

/// Normalizes a service/unit name for blocklist checks (lowercase, stripping known suffixes).
fn canonical_service_stem(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    let stripped = lower
        .strip_suffix(".service")
        .or_else(|| lower.strip_suffix(".socket"))
        .or_else(|| lower.strip_suffix(".target"))
        .or_else(|| lower.strip_suffix(".timer"))
        .or_else(|| lower.strip_suffix(".plist"))
        .unwrap_or(&lower);
    // Handle systemd template units like `dbus@0`.
    stripped
        .split_once('@')
        .map_or(stripped, |(prefix, _)| prefix)
        .to_string()
}

/// Returns `true` when `unit_name` matches the strict un-overridable critical-service blocklist.
#[must_use]
pub fn is_critical_service_unit(unit_name: &str) -> bool {
    let raw_lower = unit_name.trim().to_ascii_lowercase();
    let stem = canonical_service_stem(&raw_lower);
    if stem.is_empty() {
        return true;
    }
    if CRITICAL_SERVICE_BLOCKLIST.contains(&stem.as_str())
        || CRITICAL_SERVICE_BLOCKLIST.contains(&raw_lower.as_str())
    {
        return true;
    }
    // Block all `com.apple.*` system agents/daemons by default.
    if stem.starts_with("com.apple.") || stem.starts_with("org.freedesktop.") {
        return true;
    }
    false
}

/// Validates a service/unit name against injection, traversal, `SafetyGuard`, and the strict
/// un-overridable [`CRITICAL_SERVICE_BLOCKLIST`].
pub fn validate_sleep_service_unit(unit_name: &str) -> Result<String, BroomieError> {
    let trimmed = unit_name.trim();
    if trimmed.is_empty() {
        return Err(BroomieError::Other(
            "service unit name must not be empty".to_string(),
        ));
    }
    if trimmed.starts_with('-') {
        return Err(BroomieError::Other(format!(
            "refusing service unit '{trimmed}': leading '-' option injection rejected"
        )));
    }
    if trimmed.len() > 180
        || trimmed.contains("..")
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || UNIT_SHELL_METACHARS.contains(&c))
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':'))
    {
        return Err(BroomieError::Other(format!(
            "refusing service unit '{trimmed}': contains unsafe characters"
        )));
    }
    if is_critical_service_unit(trimmed) {
        return Err(BroomieError::Other(format!(
            "refusing to sleep critical OS/Broomie service unit '{trimmed}' (blocked by un-overridable critical-service blocklist)"
        )));
    }
    // Defense-in-depth: verify with `SafetyGuard` that a synthetic path for this unit never
    // aliases a protected system root or credential directory.
    if let Ok(paths) = broomie_platform::StandardPaths::resolve() {
        let guard = SafetyGuard::new(&paths, broomie_platform::PrivilegeLevel::User);
        let synthetic_user_unit = std::path::PathBuf::from(trimmed);
        if guard.is_protected_path(&synthetic_user_unit) {
            return Err(BroomieError::Other(format!(
                "refusing to sleep protected service unit '{trimmed}'"
            )));
        }
    }
    Ok(trimmed.to_string())
}

/// Mockable non-shell OS service runner so CI tests NEVER mutate live OS services.
pub trait ServiceSleepRunner: Send + Sync {
    /// Returns the unit mechanism used by this runner (defaults to host platform).
    fn unit_kind(&self) -> ServiceUnitKind {
        ServiceUnitKind::current_host_default()
    }
    /// Queries the current pre-sleep state of `unit_name` (e.g. `"active"`, `"loaded"`, `"running"`).
    fn query_unit_state(
        &self,
        kind: ServiceUnitKind,
        unit_name: &str,
    ) -> Result<String, BroomieError>;
    /// Safely pauses/stops `unit_name` using direct non-shell OS service commands.
    fn pause_unit(&self, kind: ServiceUnitKind, unit_name: &str) -> Result<(), BroomieError>;
    /// Restores/restarts `unit_name` back to its recorded `prior_state`.
    fn restore_unit(
        &self,
        kind: ServiceUnitKind,
        unit_name: &str,
        prior_state: &str,
    ) -> Result<(), BroomieError>;
}

/// Default live non-shell [`ServiceSleepRunner`] for Linux (`systemctl --user`), macOS
/// (`launchctl`), and Windows (`sc.exe`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemServiceSleepRunner;

impl SystemServiceSleepRunner {
    fn run_direct(program: &str, args: &[&str]) -> Result<(i32, String, String), BroomieError> {
        let os_args: Vec<&OsStr> = args.iter().map(|s| OsStr::new(*s)).collect();
        let out = broomie_platform::run_command_bounded_os(
            program,
            &os_args,
            &[],
            Duration::from_secs(30),
            256 * 1024,
        )
        .map_err(|e| BroomieError::Other(format!("failed to invoke {program}: {e}")))?;
        Ok((
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).trim().to_string(),
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ))
    }

    #[cfg(target_os = "macos")]
    fn launchd_domain() -> String {
        let uid = Self::run_direct("id", &["-u"])
            .ok()
            .filter(|(code, out, _)| {
                *code == 0 && !out.is_empty() && out.chars().all(|c| c.is_ascii_digit())
            })
            .map(|(_, out, _)| out)
            .unwrap_or_else(|| "501".to_string());
        format!("gui/{uid}")
    }
}

impl ServiceSleepRunner for SystemServiceSleepRunner {
    fn query_unit_state(
        &self,
        kind: ServiceUnitKind,
        unit_name: &str,
    ) -> Result<String, BroomieError> {
        let clean = validate_sleep_service_unit(unit_name)?;
        match kind {
            ServiceUnitKind::SystemdUser => {
                let (_code, stdout, _) =
                    Self::run_direct("systemctl", &["--user", "is-active", &clean])?;
                if !stdout.is_empty() {
                    Ok(stdout)
                } else {
                    Ok("inactive".to_string())
                }
            }
            ServiceUnitKind::LaunchdAgent => {
                #[cfg(target_os = "macos")]
                let target = format!("{}/{clean}", Self::launchd_domain());
                #[cfg(not(target_os = "macos"))]
                let target = format!("gui/501/{clean}");
                let (code, stdout, _) = Self::run_direct("launchctl", &["print", &target])?;
                if code == 0 {
                    if stdout.contains("state = running") {
                        Ok("running".to_string())
                    } else {
                        Ok("loaded".to_string())
                    }
                } else {
                    Ok("unloaded".to_string())
                }
            }
            ServiceUnitKind::WindowsService => {
                let (code, stdout, _) = Self::run_direct("sc", &["query", &clean])?;
                if code == 0 {
                    if stdout.to_ascii_uppercase().contains("RUNNING") {
                        Ok("running".to_string())
                    } else if stdout.to_ascii_uppercase().contains("STOPPED") {
                        Ok("stopped".to_string())
                    } else {
                        Ok("unknown".to_string())
                    }
                } else {
                    Ok("stopped".to_string())
                }
            }
        }
    }

    fn pause_unit(&self, kind: ServiceUnitKind, unit_name: &str) -> Result<(), BroomieError> {
        let clean = validate_sleep_service_unit(unit_name)?;
        match kind {
            ServiceUnitKind::SystemdUser => {
                let (code, _, stderr) = Self::run_direct("systemctl", &["--user", "stop", &clean])?;
                if code != 0 {
                    return Err(BroomieError::Other(format!(
                        "systemctl --user stop {clean} failed (exit {code}): {stderr}"
                    )));
                }
                Ok(())
            }
            ServiceUnitKind::LaunchdAgent => {
                #[cfg(target_os = "macos")]
                let target = format!("{}/{clean}", Self::launchd_domain());
                #[cfg(not(target_os = "macos"))]
                let target = format!("gui/501/{clean}");
                let (code, _, stderr) =
                    Self::run_direct("launchctl", &["kill", "SIGTERM", &target])?;
                if code != 0 {
                    return Err(BroomieError::Other(format!(
                        "launchctl stop {target} failed (exit {code}): {stderr}"
                    )));
                }
                Ok(())
            }
            ServiceUnitKind::WindowsService => {
                let (code, _, stderr) = Self::run_direct("sc", &["stop", &clean])?;
                if code != 0 {
                    return Err(BroomieError::Other(format!(
                        "sc stop {clean} failed (exit {code}): {stderr}"
                    )));
                }
                Ok(())
            }
        }
    }

    fn restore_unit(
        &self,
        kind: ServiceUnitKind,
        unit_name: &str,
        prior_state: &str,
    ) -> Result<(), BroomieError> {
        let clean = validate_sleep_service_unit(unit_name)?;
        if matches!(
            prior_state.trim().to_ascii_lowercase().as_str(),
            "inactive" | "stopped" | "unloaded"
        ) {
            return Ok(());
        }
        match kind {
            ServiceUnitKind::SystemdUser => {
                let (code, _, stderr) =
                    Self::run_direct("systemctl", &["--user", "start", &clean])?;
                if code != 0 {
                    return Err(BroomieError::Other(format!(
                        "systemctl --user start {clean} failed (exit {code}): {stderr}"
                    )));
                }
                Ok(())
            }
            ServiceUnitKind::LaunchdAgent => {
                #[cfg(target_os = "macos")]
                let target = format!("{}/{clean}", Self::launchd_domain());
                #[cfg(not(target_os = "macos"))]
                let target = format!("gui/501/{clean}");
                let (code, _, stderr) = Self::run_direct("launchctl", &["kickstart", &target])?;
                if code != 0 {
                    return Err(BroomieError::Other(format!(
                        "launchctl kickstart {target} failed (exit {code}): {stderr}"
                    )));
                }
                Ok(())
            }
            ServiceUnitKind::WindowsService => {
                let (code, _, stderr) = Self::run_direct("sc", &["start", &clean])?;
                if code != 0 {
                    return Err(BroomieError::Other(format!(
                        "sc start {clean} failed (exit {code}): {stderr}"
                    )));
                }
                Ok(())
            }
        }
    }
}

/// Summary report returned by [`restore_all_slept_apps`] / `broomie sleep restore-all`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSleepRestoreAllReport {
    /// Application sleep records restored (or previewed in `dry_run`).
    pub restored_apps: Vec<AppSleepStateRecord>,
    /// OS background service units restored (or previewed in `dry_run`).
    pub restored_units: Vec<AppSleepUnitRecord>,
    /// Per-app or per-unit non-fatal failure messages if any target could not be restored.
    #[serde(default)]
    pub failures: Vec<String>,
    /// Whether this invocation ran in dry-run preview mode.
    pub dry_run: bool,
}

fn current_platform_tag() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    }
}

/// Persisted identity of a suspended process: the PID plus its start time, so a recycled PID
/// belonging to an unrelated process is never sent `SIGCONT` on wake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct SuspendedPid {
    pid: u32,
    start_time_secs: u64,
}

/// Accepts both the current `[{pid, start_time_secs}]` encoding and the legacy bare `[pid]`
/// encoding (legacy entries carry an unknown start time of `0`).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum StoredPid {
    Tracked(SuspendedPid),
    Legacy(u32),
}

fn parse_suspended_pids(raw: &str) -> Result<Vec<SuspendedPid>, BroomieError> {
    let entries: Vec<StoredPid> = serde_json::from_str(raw).map_err(|e| {
        BroomieError::Other(format!(
            "corrupt suspended PID list in app sleep state: {e}"
        ))
    })?;
    Ok(entries
        .into_iter()
        .map(|entry| match entry {
            StoredPid::Tracked(tracked) => tracked,
            StoredPid::Legacy(pid) => SuspendedPid {
                pid,
                start_time_secs: 0,
            },
        })
        .collect())
}

/// Returns `true` when `live` is (as far as can be verified) the same process that was
/// suspended: matching start time when both are known, and never a process that started after
/// the app was put to sleep.
fn is_same_process(target: &SuspendedPid, live: &ProcessInfo, slept_at_ms: i64) -> bool {
    if live.pid != target.pid {
        return false;
    }
    if target.start_time_secs != 0 && live.start_time_secs != 0 {
        return live.start_time_secs.abs_diff(target.start_time_secs) <= START_TIME_TOLERANCE_SECS;
    }
    if live.start_time_secs != 0 && slept_at_ms > 0 {
        let slept_at_secs = u64::try_from(slept_at_ms / 1000).unwrap_or(0);
        if live.start_time_secs > slept_at_secs.saturating_add(START_TIME_TOLERANCE_SECS) {
            // Started after the sleep: the original PID was recycled.
            return false;
        }
    }
    true
}

/// Puts an application's target processes and/or non-critical OS background service units to
/// reversible sleep using [`SystemServiceSleepRunner`].
#[allow(clippy::too_many_arguments)]
pub fn sleep_app(
    storage: &StorageDb,
    inspector: &dyn ProcessInspector,
    signaler: &dyn ProcessSignaler,
    app_id: &str,
    display_name: &str,
    pids: &[u32],
    unit_names: &[String],
    dry_run: bool,
) -> Result<AppSleepStateRecord, BroomieError> {
    sleep_app_with_service_runner(
        storage,
        inspector,
        signaler,
        &SystemServiceSleepRunner,
        app_id,
        display_name,
        pids,
        unit_names,
        dry_run,
    )
}

/// Puts an application's target processes (`SignalKind::SigStop`) and/or non-critical OS
/// background service units (`systemd --user`, `launchd` user agents, Windows services) into
/// reversible sleep using an injectable [`ServiceSleepRunner`].
///
/// Persists unit sleep records in the existing `SCHEMA_V14` `app_sleep_units` table so restores
/// survive process and system restarts. Rolls back any paused processes or units if a later step
/// or persistence fails.
#[allow(clippy::too_many_arguments)]
pub fn sleep_app_with_service_runner(
    storage: &StorageDb,
    inspector: &dyn ProcessInspector,
    signaler: &dyn ProcessSignaler,
    service_runner: &dyn ServiceSleepRunner,
    app_id: &str,
    display_name: &str,
    pids: &[u32],
    unit_names: &[String],
    dry_run: bool,
) -> Result<AppSleepStateRecord, BroomieError> {
    let app_id = app_id.trim();
    if app_id.is_empty() {
        return Err(BroomieError::Other(
            "sleep_app requires a non-empty app_id".to_string(),
        ));
    }
    if pids.is_empty() && unit_names.is_empty() {
        return Err(BroomieError::Other(
            "sleep_app requires at least one PID or background service unit".to_string(),
        ));
    }

    // Validate and deduplicate requested service units against the un-overridable blocklist first.
    let mut validated_units: Vec<String> = Vec::with_capacity(unit_names.len());
    let mut seen_units: HashSet<String> = HashSet::new();
    for raw_unit in unit_names {
        let clean = validate_sleep_service_unit(raw_unit)?;
        if seen_units.insert(clean.to_ascii_lowercase()) {
            validated_units.push(clean);
        }
    }

    let mut estimated_ram_bytes = 0u64;
    let mut targets: Vec<SuspendedPid> = Vec::with_capacity(pids.len());
    if !pids.is_empty() {
        let procs = inspector
            .list_processes()
            .map_err(|e| BroomieError::Other(e.to_string()))?;
        let self_pid = std::process::id();
        let protected = compute_protected_ancestors(self_pid, &procs);

        for &pid in pids {
            if pid <= 1 || pid == self_pid || protected.contains(&pid) {
                return Err(BroomieError::Other(format!(
                    "refusing to sleep protected init, self, or ancestor PID {pid}"
                )));
            }
            let Some(info) = procs.iter().find(|p| p.pid == pid) else {
                return Err(BroomieError::Other(format!(
                    "refusing to sleep PID {pid}: process not found (cannot verify it is not critical)"
                )));
            };
            ensure_not_critical_sleep_target(info)
                .map_err(|e| BroomieError::Other(e.to_string()))?;
            if targets.iter().any(|t| t.pid == pid) {
                continue;
            }
            estimated_ram_bytes = estimated_ram_bytes.saturating_add(info.memory_bytes);
            targets.push(SuspendedPid {
                pid,
                start_time_secs: info.start_time_secs,
            });
        }
    }

    let now_ms = Utc::now().timestamp_millis();
    let unit_kind = service_runner.unit_kind();
    let suspended_pids_json =
        serde_json::to_string(&targets).map_err(|e| BroomieError::Other(e.to_string()))?;
    let disabled_units_json =
        serde_json::to_string(&validated_units).map_err(|e| BroomieError::Other(e.to_string()))?;

    if dry_run {
        return Ok(AppSleepStateRecord {
            app_id: app_id.to_string(),
            display_name: display_name.to_string(),
            platform: current_platform_tag().to_string(),
            state: "dry_run_sleep".to_string(),
            suspended_pids_json,
            disabled_units_json,
            estimated_ram_bytes,
            slept_at_ms: now_ms,
            woken_at_ms: None,
        });
    }

    // 1. Pause PIDs first with rollback on failure.
    let mut stopped_pids = Vec::with_capacity(targets.len());
    for target in &targets {
        if let Err(err) = signaler.send_signal(target.pid, SignalKind::SigStop) {
            for &prev_pid in &stopped_pids {
                drop(signaler.send_signal(prev_pid, SignalKind::SigCont));
            }
            return Err(BroomieError::Other(format!(
                "failed to pause PID {} for app '{app_id}': {err}",
                target.pid
            )));
        }
        stopped_pids.push(target.pid);
    }

    // 2. Query prior state and pause each validated non-critical OS service unit with rollback.
    let mut paused_units: Vec<(String, String, AppSleepUnitRecord)> =
        Vec::with_capacity(validated_units.len());
    for unit_name in &validated_units {
        let prior_state = match service_runner.query_unit_state(unit_kind, unit_name) {
            Ok(st) => st,
            Err(err) => {
                rollback_sleep_batch(
                    signaler,
                    service_runner,
                    unit_kind,
                    &stopped_pids,
                    &paused_units,
                );
                return Err(BroomieError::Other(format!(
                    "failed to query service unit '{unit_name}' for app '{app_id}': {err}"
                )));
            }
        };
        if let Err(err) = service_runner.pause_unit(unit_kind, unit_name) {
            rollback_sleep_batch(
                signaler,
                service_runner,
                unit_kind,
                &stopped_pids,
                &paused_units,
            );
            return Err(BroomieError::Other(format!(
                "failed to sleep service unit '{unit_name}' for app '{app_id}': {err}"
            )));
        }
        let unit_rec = AppSleepUnitRecord {
            unit_id: unit_kind.format_unit_id(unit_name),
            app_id: app_id.to_string(),
            platform: unit_kind.platform_tag().to_string(),
            unit_kind: unit_kind.as_str().to_string(),
            prior_state: prior_state.clone(),
            slept_at_ms: now_ms,
            restored_at_ms: None,
        };
        paused_units.push((unit_name.clone(), prior_state, unit_rec));
    }

    // 3. Persist parent app sleep record + `SCHEMA_V14` `app_sleep_units` records.
    let record = AppSleepStateRecord {
        app_id: app_id.to_string(),
        display_name: display_name.to_string(),
        platform: current_platform_tag().to_string(),
        state: "sleeping".to_string(),
        suspended_pids_json,
        disabled_units_json,
        estimated_ram_bytes,
        slept_at_ms: now_ms,
        woken_at_ms: None,
    };
    if let Err(err) = storage.upsert_app_sleep_state(&record) {
        rollback_sleep_batch(
            signaler,
            service_runner,
            unit_kind,
            &stopped_pids,
            &paused_units,
        );
        return Err(err.into());
    }
    for (_, _, unit_rec) in &paused_units {
        if let Err(err) = storage.upsert_app_sleep_unit(unit_rec) {
            rollback_sleep_batch(
                signaler,
                service_runner,
                unit_kind,
                &stopped_pids,
                &paused_units,
            );
            return Err(err.into());
        }
    }

    Ok(record)
}

fn rollback_sleep_batch(
    signaler: &dyn ProcessSignaler,
    service_runner: &dyn ServiceSleepRunner,
    unit_kind: ServiceUnitKind,
    stopped_pids: &[u32],
    paused_units: &[(String, String, AppSleepUnitRecord)],
) {
    for (unit_name, prior_state, _) in paused_units.iter().rev() {
        drop(service_runner.restore_unit(unit_kind, unit_name, prior_state));
    }
    for &pid in stopped_pids {
        drop(signaler.send_signal(pid, SignalKind::SigCont));
    }
}

/// Wakes a previously slept application and restores any persisted `app_sleep_units` rows
/// using [`SystemServiceSleepRunner`].
pub fn wake_app(
    storage: &StorageDb,
    inspector: &dyn ProcessInspector,
    signaler: &dyn ProcessSignaler,
    app_id: &str,
    dry_run: bool,
) -> Result<AppSleepStateRecord, BroomieError> {
    wake_app_with_service_runner(
        storage,
        inspector,
        signaler,
        &SystemServiceSleepRunner,
        app_id,
        dry_run,
    )
}

/// Wakes a previously slept application (`SignalKind::SigCont`) and restores its slept OS
/// background service units persisted in `app_sleep_units`.
pub fn wake_app_with_service_runner(
    storage: &StorageDb,
    inspector: &dyn ProcessInspector,
    signaler: &dyn ProcessSignaler,
    service_runner: &dyn ServiceSleepRunner,
    app_id: &str,
    dry_run: bool,
) -> Result<AppSleepStateRecord, BroomieError> {
    let app_id = app_id.trim();
    if app_id.is_empty() {
        return Err(BroomieError::Other(
            "wake_app requires a non-empty app_id".to_string(),
        ));
    }
    let existing = storage
        .get_app_sleep_state(app_id)?
        .ok_or_else(|| BroomieError::Other(format!("no app sleep state found for '{app_id}'")))?;

    let targets = parse_suspended_pids(&existing.suspended_pids_json)?;
    let unrestored_units = storage.list_app_sleep_units(Some(app_id), true)?;
    let now_ms = Utc::now().timestamp_millis();

    if dry_run {
        let mut preview = existing;
        preview.state = "dry_run_wake".to_string();
        preview.woken_at_ms = Some(now_ms);
        return Ok(preview);
    }

    let mut failed_pids: Vec<SuspendedPid> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    if !targets.is_empty() {
        let live_procs = inspector
            .list_processes()
            .map_err(|e| BroomieError::Other(e.to_string()))?;
        for target in &targets {
            let Some(live) = live_procs.iter().find(|p| p.pid == target.pid) else {
                continue; // Process already exited; nothing to resume.
            };
            if !is_same_process(target, live, existing.slept_at_ms) {
                tracing::warn!(
                    pid = target.pid,
                    app_id,
                    "skipping SIGCONT: PID was recycled by a different process"
                );
                continue;
            }
            if let Err(err) = signaler.send_signal(target.pid, SignalKind::SigCont) {
                warnings.push(format!("PID {}: {err}", target.pid));
                failed_pids.push(*target);
            }
        }
    }

    let mut remaining_units: Vec<String> = Vec::new();
    for unit_rec in &unrestored_units {
        let kind = ServiceUnitKind::from_tag(&unit_rec.unit_kind)
            .unwrap_or_else(|| service_runner.unit_kind());
        let raw_name = extract_raw_unit_name(&unit_rec.unit_id);
        match service_runner.restore_unit(kind, raw_name, &unit_rec.prior_state) {
            Ok(()) => {
                let _ = storage.mark_app_sleep_unit_restored(&unit_rec.unit_id, now_ms)?;
            }
            Err(err) => {
                warnings.push(format!("unit {raw_name}: {err}"));
                remaining_units.push(raw_name.to_string());
            }
        }
    }

    let mut updated = existing;
    if !failed_pids.is_empty() || !remaining_units.is_empty() {
        updated.suspended_pids_json =
            serde_json::to_string(&failed_pids).map_err(|e| BroomieError::Other(e.to_string()))?;
        updated.disabled_units_json = serde_json::to_string(&remaining_units)
            .map_err(|e| BroomieError::Other(e.to_string()))?;
        storage.upsert_app_sleep_state(&updated)?;
        return Err(BroomieError::Other(format!(
            "failed to wake {} target(s) for app '{app_id}': {}",
            failed_pids.len() + remaining_units.len(),
            warnings.join("; ")
        )));
    }

    updated.state = "woken".to_string();
    updated.disabled_units_json = "[]".to_string();
    updated.woken_at_ms = Some(now_ms);
    storage.upsert_app_sleep_state(&updated)?;
    Ok(updated)
}

/// Restores all currently sleeping applications AND any orphaned unrestored `app_sleep_units`
/// rows persisted in `StorageDb` using [`SystemServiceSleepRunner`].
pub fn restore_all_slept_apps(
    storage: &StorageDb,
    inspector: &dyn ProcessInspector,
    signaler: &dyn ProcessSignaler,
    dry_run: bool,
) -> Result<AppSleepRestoreAllReport, BroomieError> {
    restore_all_slept_apps_with_service_runner(
        storage,
        inspector,
        signaler,
        &SystemServiceSleepRunner,
        dry_run,
    )
}

/// Restores all currently sleeping applications and unrestored OS service units using an
/// injectable [`ServiceSleepRunner`].
pub fn restore_all_slept_apps_with_service_runner(
    storage: &StorageDb,
    inspector: &dyn ProcessInspector,
    signaler: &dyn ProcessSignaler,
    service_runner: &dyn ServiceSleepRunner,
    dry_run: bool,
) -> Result<AppSleepRestoreAllReport, BroomieError> {
    let states = storage.list_app_sleep_states()?;
    let sleeping_apps: Vec<AppSleepStateRecord> = states
        .into_iter()
        .filter(|s| s.state == "sleeping")
        .collect();
    let initial_units = storage.list_app_sleep_units(None, true)?;

    let now_ms = Utc::now().timestamp_millis();
    if dry_run {
        return Ok(AppSleepRestoreAllReport {
            restored_apps: sleeping_apps
                .into_iter()
                .map(|mut rec| {
                    rec.state = "dry_run_wake".to_string();
                    rec.woken_at_ms = Some(now_ms);
                    rec
                })
                .collect(),
            restored_units: initial_units,
            failures: Vec::new(),
            dry_run: true,
        });
    }

    let mut restored_apps = Vec::new();
    let mut restored_units = Vec::new();
    let mut failures = Vec::new();
    let mut handled_unit_ids: HashSet<String> = HashSet::new();

    for app in sleeping_apps {
        let app_units = storage.list_app_sleep_units(Some(&app.app_id), true)?;
        match wake_app_with_service_runner(
            storage,
            inspector,
            signaler,
            service_runner,
            &app.app_id,
            false,
        ) {
            Ok(woken) => {
                restored_apps.push(woken);
                for mut u in app_units {
                    handled_unit_ids.insert(u.unit_id.clone());
                    u.restored_at_ms = Some(now_ms);
                    restored_units.push(u);
                }
            }
            Err(err) => {
                failures.push(format!("{}: {err}", app.app_id));
            }
        }
    }

    // Also restore any orphaned unrestored units (e.g. surviving a crash/restart).
    let remaining_units = storage.list_app_sleep_units(None, true)?;
    for mut unit_rec in remaining_units {
        if handled_unit_ids.contains(&unit_rec.unit_id) {
            continue;
        }
        let kind = ServiceUnitKind::from_tag(&unit_rec.unit_kind)
            .unwrap_or_else(|| service_runner.unit_kind());
        let raw_name = extract_raw_unit_name(&unit_rec.unit_id);
        match service_runner.restore_unit(kind, raw_name, &unit_rec.prior_state) {
            Ok(()) => {
                let _ = storage.mark_app_sleep_unit_restored(&unit_rec.unit_id, now_ms)?;
                unit_rec.restored_at_ms = Some(now_ms);
                restored_units.push(unit_rec);
            }
            Err(err) => {
                failures.push(format!("unit {raw_name}: {err}"));
            }
        }
    }

    Ok(AppSleepRestoreAllReport {
        restored_apps,
        restored_units,
        failures,
        dry_run: false,
    })
}

/// Lists all persisted application sleep records.
pub fn list_app_sleep_states(
    storage: &StorageDb,
) -> Result<Vec<AppSleepStateRecord>, BroomieError> {
    Ok(storage.list_app_sleep_states()?)
}

/// Lists persisted OS service unit sleep records from `SCHEMA_V14` `app_sleep_units`.
pub fn list_app_sleep_units(
    storage: &StorageDb,
    app_id: Option<&str>,
    only_unrestored: bool,
) -> Result<Vec<AppSleepUnitRecord>, BroomieError> {
    Ok(storage.list_app_sleep_units(app_id, only_unrestored)?)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use broomie_platform::error::PlatformError;
    use tempfile::TempDir;

    use super::*;

    struct MockInspector(Vec<ProcessInfo>);
    impl ProcessInspector for MockInspector {
        fn list_processes(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
            Ok(self.0.clone())
        }

        fn is_process_alive(&self, pid: u32) -> bool {
            self.0.iter().any(|p| p.pid == pid)
        }

        fn current_pid(&self) -> u32 {
            999_999
        }

        fn protected_ancestor_pids(&self) -> Vec<u32> {
            vec![1, 999_999]
        }
    }

    #[derive(Default)]
    struct MockSignaler(Mutex<Vec<(u32, SignalKind)>>);
    impl ProcessSignaler for MockSignaler {
        fn send_signal(&self, pid: u32, signal: SignalKind) -> Result<(), PlatformError> {
            self.0.lock().unwrap().push((pid, signal));
            Ok(())
        }

        fn send_signal_pgid(&self, pgid: u32, signal: SignalKind) -> Result<(), PlatformError> {
            self.0.lock().unwrap().push((pgid, signal));
            Ok(())
        }

        fn terminate_tree(&self, pid: u32, _force: bool) -> Result<Vec<u32>, PlatformError> {
            Ok(vec![pid])
        }
    }

    struct MockServiceRunner {
        kind: ServiceUnitKind,
        paused: Mutex<Vec<String>>,
        restored: Mutex<Vec<(String, String)>>,
        fail_pause_on: Option<String>,
    }

    impl MockServiceRunner {
        fn new(kind: ServiceUnitKind) -> Self {
            Self {
                kind,
                paused: Mutex::new(Vec::new()),
                restored: Mutex::new(Vec::new()),
                fail_pause_on: None,
            }
        }
    }

    impl ServiceSleepRunner for MockServiceRunner {
        fn unit_kind(&self) -> ServiceUnitKind {
            self.kind
        }

        fn query_unit_state(
            &self,
            _kind: ServiceUnitKind,
            _unit_name: &str,
        ) -> Result<String, BroomieError> {
            Ok("active".to_string())
        }

        fn pause_unit(&self, _kind: ServiceUnitKind, unit_name: &str) -> Result<(), BroomieError> {
            if self.fail_pause_on.as_deref() == Some(unit_name) {
                return Err(BroomieError::Other("simulated pause failure".to_string()));
            }
            self.paused.lock().unwrap().push(unit_name.to_string());
            Ok(())
        }

        fn restore_unit(
            &self,
            _kind: ServiceUnitKind,
            unit_name: &str,
            prior_state: &str,
        ) -> Result<(), BroomieError> {
            self.restored
                .lock()
                .unwrap()
                .push((unit_name.to_string(), prior_state.to_string()));
            Ok(())
        }
    }

    fn proc_with(pid: u32, start: u64) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid: Some(1),
            pgid: Some(pid),
            name: "app".to_string(),
            cmd: vec!["app".to_string()],
            exe: None,
            cwd: None,
            status: broomie_platform::process::ProcessStatus::Running,
            cpu_percent: 0.0,
            memory_bytes: 0,
            written_bytes: 0,
            start_time_secs: start,
            run_time_secs: 0,
            listening_ports: Vec::new(),
        }
    }

    #[test]
    fn parses_legacy_and_tracked_pid_encodings() {
        assert_eq!(
            parse_suspended_pids("[10,11]").unwrap(),
            vec![
                SuspendedPid {
                    pid: 10,
                    start_time_secs: 0
                },
                SuspendedPid {
                    pid: 11,
                    start_time_secs: 0
                }
            ]
        );
        assert_eq!(
            parse_suspended_pids(r#"[{"pid":7,"start_time_secs":99}]"#).unwrap(),
            vec![SuspendedPid {
                pid: 7,
                start_time_secs: 99
            }]
        );
        assert!(parse_suspended_pids("not json").is_err());
    }

    #[test]
    fn recycled_pid_is_not_the_same_process() {
        let target = SuspendedPid {
            pid: 42,
            start_time_secs: 1_000,
        };
        assert!(is_same_process(&target, &proc_with(42, 1_000), 2_000_000));
        assert!(!is_same_process(&target, &proc_with(42, 5_000), 2_000_000));
        // Legacy entry: reject a process that started after the sleep timestamp.
        let legacy = SuspendedPid {
            pid: 42,
            start_time_secs: 0,
        };
        assert!(is_same_process(&legacy, &proc_with(42, 1_000), 2_000_000));
        assert!(!is_same_process(&legacy, &proc_with(42, 3_000), 2_000_000));
    }

    #[test]
    fn critical_service_blocklist_is_strict_and_unoverridable() {
        for critical in [
            "systemd-journald.service",
            "dbus.service",
            "NetworkManager.service",
            "sshd.service",
            "launchd",
            "com.apple.WindowServer.plist",
            "RpcSs",
            "WinDefend",
            "BroomieHelper",
            "broomie-helper.service",
            "--force",
            "../evil.service",
            "foo;rm -rf /",
        ] {
            assert!(
                validate_sleep_service_unit(critical).is_err(),
                "critical or unsafe unit '{critical}' must be rejected"
            );
        }

        assert!(validate_sleep_service_unit("docker-desktop.service").is_ok());
        assert!(validate_sleep_service_unit("com.spotify.webhelper").is_ok());
        assert!(validate_sleep_service_unit("AdobeUpdateService").is_ok());
    }

    #[test]
    fn service_unit_sleep_persists_across_reopen_and_restores_via_restore_all() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("sleep_units.db");
        let inspector = MockInspector(vec![proc_with(5001, 100)]);
        let signaler = MockSignaler::default();

        // 1. Sleep an app with both PID and systemd user service unit.
        {
            let db = StorageDb::open(&db_path).unwrap();
            let runner = MockServiceRunner::new(ServiceUnitKind::SystemdUser);
            let rec = sleep_app_with_service_runner(
                &db,
                &inspector,
                &signaler,
                &runner,
                "docker-desktop",
                "Docker Desktop",
                &[5001],
                &["docker-desktop.service".to_string()],
                false,
            )
            .expect("sleep app with unit");
            assert_eq!(rec.state, "sleeping");
            assert_eq!(
                runner.paused.lock().unwrap().as_slice(),
                ["docker-desktop.service"]
            );
            let units = db
                .list_app_sleep_units(Some("docker-desktop"), true)
                .unwrap();
            assert_eq!(units.len(), 1);
            assert_eq!(units[0].unit_id, "systemd:user:docker-desktop.service");
            assert_eq!(units[0].prior_state, "active");
        }

        // 2. Reopen DB (simulating restart) and run `restore_all_slept_apps_with_service_runner`.
        {
            let db = StorageDb::open(&db_path).unwrap();
            let runner = MockServiceRunner::new(ServiceUnitKind::SystemdUser);
            let report = restore_all_slept_apps_with_service_runner(
                &db, &inspector, &signaler, &runner, false,
            )
            .expect("restore all");
            assert!(report.failures.is_empty());
            assert_eq!(report.restored_apps.len(), 1);
            assert_eq!(report.restored_units.len(), 1);
            assert_eq!(
                runner.restored.lock().unwrap().as_slice(),
                [("docker-desktop.service".to_string(), "active".to_string())]
            );
            assert!(db.list_app_sleep_units(None, true).unwrap().is_empty());
        }
    }

    #[test]
    fn partial_unit_pause_failure_rolls_back_earlier_units_and_pids() {
        let tmp = TempDir::new().unwrap();
        let db = StorageDb::open(&tmp.path().join("rollback.db")).unwrap();
        let inspector = MockInspector(vec![proc_with(6001, 200)]);
        let signaler = MockSignaler::default();
        let mut runner = MockServiceRunner::new(ServiceUnitKind::LaunchdAgent);
        runner.fail_pause_on = Some("com.example.second".to_string());

        let err = sleep_app_with_service_runner(
            &db,
            &inspector,
            &signaler,
            &runner,
            "example",
            "Example",
            &[6001],
            &[
                "com.example.first".to_string(),
                "com.example.second".to_string(),
            ],
            false,
        )
        .expect_err("second unit failure must abort");
        assert!(err.to_string().contains("simulated pause failure"));
        // First unit and stopped PID must both be rolled back!
        assert_eq!(
            runner.restored.lock().unwrap().as_slice(),
            [("com.example.first".to_string(), "active".to_string())]
        );
        let sigs = signaler.0.lock().unwrap();
        assert_eq!(
            sigs.as_slice(),
            [(6001, SignalKind::SigStop), (6001, SignalKind::SigCont)]
        );
        assert!(db.list_app_sleep_units(None, false).unwrap().is_empty());
    }
}
