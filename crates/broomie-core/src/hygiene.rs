use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};

use broomie_cleaners::fs_util::{is_excluded, matching_process_pids, measure_path};
use broomie_cleaners::{CleanItem, CleanMethod, CleanerCategory, ProjectActivityStatus, RiskLevel};
use broomie_monitor::{
    OsTimerCommandRunner, SmartCareDeferReason, TimerCommandRunner, TimerStatus,
};
use broomie_platform::{OsKind, PlatformProfile, ProcessInfo, StandardPaths};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

pub use crate::config::{
    DEFAULT_DEV_CACHE_SWEEP_INTERVAL_HOURS, DEFAULT_DEV_CACHE_SWEEP_STALE_DAYS,
    DEV_CACHE_SWEEP_PROFILE_NAME, DeletionMode, HYGIENE_CADENCE_HOURS, HYGIENE_DEFAULT_RUN_HOUR,
    HYGIENE_DEFAULT_RUN_WEEKDAY, HygieneProfile, default_dev_cache_sweep_profile,
    default_hygiene_profiles,
};
use crate::error::BroomieError;
use crate::safety::SafetyGuard;

const MAX_PROFILE_NAME_LEN: usize = 32;

/// Validates that a hygiene profile name strictly matches `[a-zA-Z0-9_-]{1,32}`
/// to prevent unit-file, XML, or command-argument injection.
pub fn validate_hygiene_profile_name(profile_name: &str) -> Result<(), BroomieError> {
    if profile_name.is_empty()
        || profile_name.len() > MAX_PROFILE_NAME_LEN
        || !profile_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(BroomieError::Other(format!(
            "invalid hygiene profile name `{profile_name}`: must match [a-zA-Z0-9_-]{{1,32}}"
        )));
    }
    Ok(())
}

fn sanitize_profile_name_for_render(profile_name: &str) -> String {
    let filtered: String = profile_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(MAX_PROFILE_NAME_LEN)
        .collect();
    if filtered.is_empty() {
        "default".to_string()
    } else {
        filtered
    }
}

/// Filters `items` for a [`HygieneProfile`] enforcing:
/// - strict `RiskLevel::Safe` only
/// - non-elevated (`requires_elevation.is_none()`)
/// - non-active (`active_pids.is_empty()` and not [`ProjectActivityStatus::Active`])
/// - category membership in `profile.categories`
/// - optional `profile.max_bytes_per_run` cumulative byte cap
pub fn select_hygiene_items(items: &[CleanItem], profile: &HygieneProfile) -> Vec<CleanItem> {
    let mut selected = Vec::new();
    let mut accumulated_bytes = 0u64;

    for item in items {
        let is_active = !item.active_pids.is_empty()
            || matches!(item.activity, Some(ProjectActivityStatus::Active { .. }));
        if item.risk != RiskLevel::Safe || item.requires_elevation.is_some() || is_active {
            continue;
        }
        if !profile.categories.contains(&item.category) {
            continue;
        }
        if let Some(cap) = profile.max_bytes_per_run
            && accumulated_bytes.saturating_add(item.size_bytes) > cap
        {
            continue;
        }
        accumulated_bytes = accumulated_bytes.saturating_add(item.size_bytes);
        selected.push(item.clone());
    }

    selected
}

fn strip_control_chars(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c != '\n' && c != '\r' && c != '\0')
        .collect()
}

fn escape_systemd_exec_arg(raw: &str) -> String {
    strip_control_chars(raw)
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
        .replace('$', "$$")
}

fn escape_xml(raw: &str) -> String {
    strip_control_chars(raw)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn systemd_service_name(profile_name: &str) -> String {
    format!("broomie-hygiene-{profile_name}.service")
}

fn systemd_timer_name(profile_name: &str) -> String {
    format!("broomie-hygiene-{profile_name}.timer")
}

fn launchd_label(profile_name: &str) -> String {
    format!("com.broomie.hygiene.{profile_name}")
}

fn windows_task_name(profile_name: &str) -> String {
    format!("BroomieHygiene-{profile_name}")
}

/// Schedule timing configuration for OS background hygiene timers.
///
/// When `run_hour` is `None`, the scheduler uses relative interval mode (`OnUnitActiveSec`,
/// `StartInterval`, or `schtasks /SC DAILY|HOURLY`). When `run_hour` is `Some(0..=23)`,
/// calendar scheduling runs at that local hour (and on `run_weekday` `1=Mon..=7=Sun` for
/// weekly schedules).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HygieneScheduleSpec {
    pub interval_hours: u64,
    pub run_hour: Option<u8>,
    pub run_weekday: Option<u8>,
}

impl HygieneScheduleSpec {
    #[must_use]
    pub fn from_interval(interval_hours: u64) -> Self {
        Self {
            interval_hours: interval_hours.max(1),
            run_hour: None,
            run_weekday: None,
        }
    }

    #[must_use]
    pub fn from_profile(profile: &HygieneProfile) -> Self {
        Self {
            interval_hours: profile.interval_hours.max(1),
            run_hour: profile.normalized_run_hour(),
            run_weekday: profile.normalized_run_weekday(),
        }
    }

    #[must_use]
    pub fn normalized(self) -> Self {
        Self {
            interval_hours: self.interval_hours.max(1),
            run_hour: self.run_hour.map(|h| h % 24),
            run_weekday: self.run_weekday.map(|d| d.clamp(1, 7)),
        }
    }

    fn describe(self) -> String {
        let s = self.normalized();
        match s.run_hour {
            Some(hour) if s.interval_hours >= 168 => {
                let day =
                    weekday_abbrev_systemd(s.run_weekday.unwrap_or(HYGIENE_DEFAULT_RUN_WEEKDAY));
                format!("weekly on {day} at {hour:02}:00")
            }
            Some(hour) if s.interval_hours == 72 => format!("every 3d at {hour:02}:00"),
            Some(hour) => format!("daily at {hour:02}:00"),
            None => format!("every {}h", s.interval_hours),
        }
    }
}

fn weekday_abbrev_systemd(iso_weekday: u8) -> &'static str {
    match iso_weekday.clamp(1, 7) {
        1 => "Mon",
        2 => "Tue",
        3 => "Wed",
        4 => "Thu",
        5 => "Fri",
        6 => "Sat",
        _ => "Sun",
    }
}

fn weekday_abbrev_windows(iso_weekday: u8) -> &'static str {
    match iso_weekday.clamp(1, 7) {
        1 => "MON",
        2 => "TUE",
        3 => "WED",
        4 => "THU",
        5 => "FRI",
        6 => "SAT",
        _ => "SUN",
    }
}

/// Converts ISO weekday (`1 = Mon .. 7 = Sun`) to launchd weekday (`0 = Sun, 1 = Mon .. 6 = Sat`).
fn iso_weekday_to_launchd(iso_weekday: u8) -> u8 {
    match iso_weekday.clamp(1, 7) {
        7 => 0,
        d => d,
    }
}

/// Formats active Smart Care deferral reasons into a concise human-readable summary string.
#[must_use]
pub fn format_smart_care_defer_reasons(reasons: &[SmartCareDeferReason]) -> String {
    let mut parts = Vec::with_capacity(reasons.len());
    for reason in reasons {
        match reason {
            SmartCareDeferReason::OnBattery { percent } => match percent {
                Some(pct) => parts.push(format!("on battery ({pct:.0}%)")),
                None => parts.push("on battery".to_string()),
            },
            SmartCareDeferReason::QuietHours {
                current_hour,
                start_hour,
                end_hour,
            } => parts.push(format!(
                "quiet hours ({current_hour:02}:00 in {start_hour:02}:00–{end_hour:02}:00)"
            )),
            SmartCareDeferReason::ActiveCodingAgents { count, harnesses } => {
                if harnesses.is_empty() {
                    parts.push(format!("{count} active coding agent(s)"));
                } else {
                    parts.push(format!(
                        "{count} active coding agent(s): {}",
                        harnesses.join(", ")
                    ));
                }
            }
        }
    }
    parts.join("; ")
}

/// Renders the `systemd --user` service unit for an auto-hygiene profile.
pub fn render_systemd_hygiene_service(broomie_bin: &Path, profile_name: &str) -> String {
    let safe_profile = sanitize_profile_name_for_render(profile_name);
    let exe_escaped = escape_systemd_exec_arg(&broomie_bin.to_string_lossy());
    format!(
        "[Unit]\n\
         Description=Broomie Auto-Hygiene ({safe_profile})\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart=\"{exe_escaped}\" hygiene run {safe_profile} --scheduled --yes\n"
    )
}

/// Renders the `systemd --user` timer unit for an auto-hygiene profile (relative interval mode).
pub fn render_systemd_hygiene_timer(profile_name: &str, interval_hours: u64) -> String {
    render_systemd_hygiene_timer_with_spec(
        profile_name,
        HygieneScheduleSpec::from_interval(interval_hours),
    )
}

/// Renders the `systemd --user` timer unit for an auto-hygiene profile using an explicit
/// [`HygieneScheduleSpec`] (supporting both `OnUnitActiveSec` and fixed-time `OnCalendar`).
pub fn render_systemd_hygiene_timer_with_spec(
    profile_name: &str,
    spec: HygieneScheduleSpec,
) -> String {
    let safe_profile = sanitize_profile_name_for_render(profile_name);
    let s = spec.normalized();
    let trigger_lines = match s.run_hour {
        Some(hour) if s.interval_hours >= 168 => {
            let day = weekday_abbrev_systemd(s.run_weekday.unwrap_or(HYGIENE_DEFAULT_RUN_WEEKDAY));
            format!("OnCalendar={day} *-*-* {hour:02}:00:00\n")
        }
        Some(hour) if s.interval_hours == 72 => format!("OnCalendar=*-*-1/3 {hour:02}:00:00\n"),
        Some(hour) => format!("OnCalendar=*-*-* {hour:02}:00:00\n"),
        None => format!("OnBootSec=10min\nOnUnitActiveSec={}h\n", s.interval_hours),
    };
    format!(
        "[Unit]\n\
         Description=Periodic Broomie Auto-Hygiene ({safe_profile})\n\
         \n\
         [Timer]\n\
         {trigger_lines}\
         Persistent=true\n\
         \n\
         [Install]\n\
         WantedBy=timers.target\n"
    )
}

/// Renders the macOS `launchd` LaunchAgent plist for an auto-hygiene profile (relative interval).
pub fn render_launchd_hygiene_plist(
    broomie_bin: &Path,
    profile_name: &str,
    interval_hours: u64,
) -> String {
    render_launchd_hygiene_plist_with_spec(
        broomie_bin,
        profile_name,
        HygieneScheduleSpec::from_interval(interval_hours),
    )
}

/// Renders the macOS `launchd` LaunchAgent plist using an explicit [`HygieneScheduleSpec`].
pub fn render_launchd_hygiene_plist_with_spec(
    broomie_bin: &Path,
    profile_name: &str,
    spec: HygieneScheduleSpec,
) -> String {
    let safe_profile = sanitize_profile_name_for_render(profile_name);
    let label = launchd_label(&safe_profile);
    let exe_escaped = escape_xml(&broomie_bin.to_string_lossy());
    let s = spec.normalized();
    let schedule_xml = match s.run_hour {
        Some(hour) if s.interval_hours >= 168 => {
            let wd = iso_weekday_to_launchd(s.run_weekday.unwrap_or(HYGIENE_DEFAULT_RUN_WEEKDAY));
            format!(
                "  <key>StartCalendarInterval</key>\n\
                   <dict>\n\
                     <key>Weekday</key>\n\
                     <integer>{wd}</integer>\n\
                     <key>Hour</key>\n\
                     <integer>{hour}</integer>\n\
                     <key>Minute</key>\n\
                     <integer>0</integer>\n\
                   </dict>\n"
            )
        }
        Some(hour) if s.interval_hours == 72 => {
            // launchd has no native "every 3 days at HH:00" calendar trigger; keep exact 72h interval.
            let seconds = s.interval_hours.saturating_mul(3600);
            format!(
                "  <key>StartInterval</key>\n\
                   <integer>{seconds}</integer>\n\
                   <key>BroomiePreferredHour</key>\n\
                   <integer>{hour}</integer>\n"
            )
        }
        Some(hour) => format!(
            "  <key>StartCalendarInterval</key>\n\
               <dict>\n\
                 <key>Hour</key>\n\
                 <integer>{hour}</integer>\n\
                 <key>Minute</key>\n\
                 <integer>0</integer>\n\
               </dict>\n"
        ),
        None => {
            let seconds = s.interval_hours.saturating_mul(3600);
            format!(
                "  <key>StartInterval</key>\n\
                   <integer>{seconds}</integer>\n"
            )
        }
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
           <key>Label</key>\n\
           <string>{label}</string>\n\
           <key>ProgramArguments</key>\n\
           <array>\n\
             <string>{exe_escaped}</string>\n\
             <string>hygiene</string>\n\
             <string>run</string>\n\
             <string>{safe_profile}</string>\n\
             <string>--scheduled</string>\n\
             <string>--yes</string>\n\
           </array>\n\
         {schedule_xml}\
           <key>RunAtLoad</key>\n\
           <false/>\n\
         </dict>\n\
         </plist>\n"
    )
}

/// Renders `schtasks.exe` CLI arguments for creating a Windows Task Scheduler auto-hygiene job.
pub fn render_schtasks_hygiene_args(
    broomie_bin: &Path,
    profile_name: &str,
    interval_hours: u64,
) -> Vec<String> {
    render_schtasks_hygiene_args_with_spec(
        broomie_bin,
        profile_name,
        HygieneScheduleSpec::from_interval(interval_hours),
    )
}

/// Renders `schtasks.exe` CLI arguments using an explicit [`HygieneScheduleSpec`].
pub fn render_schtasks_hygiene_args_with_spec(
    broomie_bin: &Path,
    profile_name: &str,
    spec: HygieneScheduleSpec,
) -> Vec<String> {
    let safe_profile = sanitize_profile_name_for_render(profile_name);
    let task_name = windows_task_name(&safe_profile);
    let exe_clean = strip_control_chars(&broomie_bin.to_string_lossy()).replace('"', "");
    let task_cmd = format!("\"{exe_clean}\" hygiene run {safe_profile} --scheduled --yes");
    let s = spec.normalized();

    if let Some(hour) = s.run_hour {
        let start_time = format!("{hour:02}:00");
        if s.interval_hours >= 168 {
            let day = weekday_abbrev_windows(s.run_weekday.unwrap_or(HYGIENE_DEFAULT_RUN_WEEKDAY));
            return vec![
                "/Create".to_string(),
                "/F".to_string(),
                "/TN".to_string(),
                task_name,
                "/SC".to_string(),
                "WEEKLY".to_string(),
                "/D".to_string(),
                day.to_string(),
                "/ST".to_string(),
                start_time,
                "/TR".to_string(),
                task_cmd,
            ];
        }
        let days = s.interval_hours.div_ceil(24).clamp(1, 365);
        return vec![
            "/Create".to_string(),
            "/F".to_string(),
            "/TN".to_string(),
            task_name,
            "/SC".to_string(),
            "DAILY".to_string(),
            "/MO".to_string(),
            days.to_string(),
            "/ST".to_string(),
            start_time,
            "/TR".to_string(),
            task_cmd,
        ];
    }

    let hours = s.interval_hours;
    if hours < 24 {
        vec![
            "/Create".to_string(),
            "/F".to_string(),
            "/TN".to_string(),
            task_name,
            "/SC".to_string(),
            "HOURLY".to_string(),
            "/MO".to_string(),
            hours.to_string(),
            "/TR".to_string(),
            task_cmd,
        ]
    } else {
        let days = hours.div_ceil(24).clamp(1, 365);
        vec![
            "/Create".to_string(),
            "/F".to_string(),
            "/TN".to_string(),
            task_name,
            "/SC".to_string(),
            "DAILY".to_string(),
            "/MO".to_string(),
            days.to_string(),
            "/TR".to_string(),
            task_cmd,
        ]
    }
}

fn macos_launchctl_gui_domain() -> String {
    #[cfg(unix)]
    {
        format!("gui/{}", nix::unistd::geteuid().as_raw())
    }
    #[cfg(not(unix))]
    {
        "gui/501".to_string()
    }
}

fn systemd_user_dir(paths: &StandardPaths) -> PathBuf {
    let config_root = if paths.config_dir.file_name().and_then(|n| n.to_str()) == Some("broomie") {
        paths
            .config_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| paths.home.join(".config"))
    } else {
        paths.config_dir.clone()
    };
    config_root.join("systemd").join("user")
}

fn launchd_plist_path(paths: &StandardPaths, profile_name: &str) -> PathBuf {
    paths
        .home
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{}.plist", launchd_label(profile_name)))
}

fn validate_exe_path(exe_path: &Path) -> Result<(), BroomieError> {
    let raw = exe_path.to_string_lossy();
    if raw.chars().any(|c| c == '\n' || c == '\r' || c == '\0') {
        return Err(BroomieError::Other(
            "executable path contains invalid control characters".to_string(),
        ));
    }
    Ok(())
}

/// Installs an opt-in OS background timer for the named auto-hygiene profile.
///
/// Validates that `profile_name` strictly matches `[a-zA-Z0-9_-]{1,32}` before touching any
/// unit files or invoking OS scheduler tools.
pub fn install_hygiene_timer(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    profile_name: &str,
    interval_hours: u64,
) -> Result<TimerStatus, BroomieError> {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("broomie"));
    install_hygiene_timer_with_runner(
        profile,
        paths,
        profile_name,
        interval_hours,
        &exe,
        &OsTimerCommandRunner,
    )
}

/// Dependency-injected variant of [`install_hygiene_timer`] for unit testing without live OS
/// scheduler side effects.
pub fn install_hygiene_timer_with_runner(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    profile_name: &str,
    interval_hours: u64,
    exe_path: &Path,
    runner: &dyn TimerCommandRunner,
) -> Result<TimerStatus, BroomieError> {
    install_hygiene_timer_with_spec_and_runner(
        profile,
        paths,
        profile_name,
        HygieneScheduleSpec::from_interval(interval_hours),
        exe_path,
        runner,
    )
}

/// Dependency-injected installer accepting an explicit [`HygieneScheduleSpec`] (including
/// optional fixed local hour and weekday).
pub fn install_hygiene_timer_with_spec_and_runner(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    profile_name: &str,
    spec: HygieneScheduleSpec,
    exe_path: &Path,
    runner: &dyn TimerCommandRunner,
) -> Result<TimerStatus, BroomieError> {
    validate_hygiene_profile_name(profile_name)?;
    validate_exe_path(exe_path)?;
    let s = spec.normalized();
    let hours = s.interval_hours;
    let desc = s.describe();
    let interval_minutes = Some(hours.saturating_mul(60));
    let recorded = load_hygiene_run(paths, profile_name);
    let recorded_last_run = recorded
        .as_ref()
        .map(|r| r.last_run_at.clone())
        .filter(|v| !v.is_empty());
    let last_deferred_at = recorded.as_ref().and_then(|r| r.last_deferred_at.clone());
    let last_deferred_reason = recorded
        .as_ref()
        .and_then(|r| r.last_deferred_reason.clone());

    match &profile.os {
        OsKind::Linux(_) => {
            let unit_dir = systemd_user_dir(paths);
            std::fs::create_dir_all(&unit_dir)?;
            let service_name = systemd_service_name(profile_name);
            let timer_name = systemd_timer_name(profile_name);
            let service_path = unit_dir.join(&service_name);
            let timer_path = unit_dir.join(&timer_name);

            std::fs::write(
                &service_path,
                render_systemd_hygiene_service(exe_path, profile_name),
            )?;
            std::fs::write(
                &timer_path,
                render_systemd_hygiene_timer_with_spec(profile_name, s),
            )?;

            runner.run("systemctl", &["--user", "daemon-reload"])?;
            runner.run("systemctl", &["--user", "enable", "--now", &timer_name])?;

            Ok(TimerStatus {
                installed: true,
                backend: "systemd-user".to_string(),
                unit_path: Some(timer_path),
                interval_minutes,
                detail: format!("Installed and enabled {timer_name} ({desc})"),
                active: Some(true),
                last_run_at: recorded_last_run,
                next_run_at: Some(
                    (Utc::now() + ChronoDuration::hours(hours.min(8760) as i64)).to_rfc3339(),
                ),
                last_deferred_at,
                last_deferred_reason,
            })
        }
        OsKind::MacOs { .. } => {
            let plist_path = launchd_plist_path(paths, profile_name);
            if let Some(parent) = plist_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(
                &plist_path,
                render_launchd_hygiene_plist_with_spec(exe_path, profile_name, s),
            )?;
            let plist_str = plist_path.to_string_lossy().into_owned();
            let domain = macos_launchctl_gui_domain();
            if let Err(err) = runner.run("launchctl", &["bootout", &domain, &plist_str]) {
                tracing::debug!(%err, "launchctl bootout before bootstrap returned error (best-effort)");
            }
            runner.run("launchctl", &["bootstrap", &domain, &plist_str])?;

            Ok(TimerStatus {
                installed: true,
                backend: "launchd".to_string(),
                unit_path: Some(plist_path),
                interval_minutes,
                detail: format!(
                    "Installed LaunchAgent {} ({desc})",
                    launchd_label(profile_name)
                ),
                active: Some(true),
                last_run_at: recorded_last_run,
                next_run_at: Some(
                    (Utc::now() + ChronoDuration::hours(hours.min(8760) as i64)).to_rfc3339(),
                ),
                last_deferred_at,
                last_deferred_reason,
            })
        }
        OsKind::Windows { .. } => {
            if exe_path.to_string_lossy().contains('"') {
                return Err(BroomieError::Other(
                    "executable path cannot contain double quotes".to_string(),
                ));
            }
            let args_owned = render_schtasks_hygiene_args_with_spec(exe_path, profile_name, s);
            let args_ref: Vec<&str> = args_owned.iter().map(String::as_str).collect();
            runner.run("schtasks", &args_ref)?;

            Ok(TimerStatus {
                installed: true,
                backend: "windows-task-scheduler".to_string(),
                unit_path: None,
                interval_minutes,
                detail: format!(
                    "Scheduled task {} ({desc})",
                    windows_task_name(profile_name)
                ),
                active: Some(true),
                last_run_at: recorded_last_run,
                next_run_at: Some(
                    (Utc::now() + ChronoDuration::hours(hours.min(8760) as i64)).to_rfc3339(),
                ),
                last_deferred_at,
                last_deferred_reason,
            })
        }
    }
}

/// Uninstalls the OS background timer for the named auto-hygiene profile.
///
/// Validates that `profile_name` strictly matches `[a-zA-Z0-9_-]{1,32}`.
pub fn uninstall_hygiene_timer(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    profile_name: &str,
) -> Result<TimerStatus, BroomieError> {
    uninstall_hygiene_timer_with_runner(profile, paths, profile_name, &OsTimerCommandRunner)
}

/// Dependency-injected variant of [`uninstall_hygiene_timer`] for unit testing.
pub fn uninstall_hygiene_timer_with_runner(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    profile_name: &str,
    runner: &dyn TimerCommandRunner,
) -> Result<TimerStatus, BroomieError> {
    validate_hygiene_profile_name(profile_name)?;

    match &profile.os {
        OsKind::Linux(_) => {
            let unit_dir = systemd_user_dir(paths);
            let service_name = systemd_service_name(profile_name);
            let timer_name = systemd_timer_name(profile_name);
            let service_path = unit_dir.join(&service_name);
            let timer_path = unit_dir.join(&timer_name);

            if let Err(err) = runner.run("systemctl", &["--user", "disable", "--now", &timer_name])
            {
                tracing::debug!(%err, "systemctl disable returned error during hygiene uninstall");
            }
            if timer_path.exists() {
                std::fs::remove_file(&timer_path)?;
            }
            if service_path.exists() {
                std::fs::remove_file(&service_path)?;
            }
            if let Err(err) = runner.run("systemctl", &["--user", "daemon-reload"]) {
                tracing::debug!(%err, "systemctl daemon-reload returned error during hygiene uninstall");
            }

            Ok(TimerStatus {
                installed: false,
                backend: "systemd-user".to_string(),
                unit_path: Some(timer_path),
                interval_minutes: None,
                detail: format!("Removed {timer_name} and {service_name}"),
                active: Some(false),
                last_run_at: load_hygiene_run(paths, profile_name)
                    .map(|r| r.last_run_at)
                    .filter(|v| !v.is_empty()),
                next_run_at: None,
                ..TimerStatus::default()
            })
        }
        OsKind::MacOs { .. } => {
            let plist_path = launchd_plist_path(paths, profile_name);
            let plist_str = plist_path.to_string_lossy().into_owned();
            let domain = macos_launchctl_gui_domain();
            if let Err(err) = runner.run("launchctl", &["bootout", &domain, &plist_str]) {
                tracing::debug!(%err, "launchctl bootout returned error during hygiene uninstall");
            }
            if plist_path.exists() {
                std::fs::remove_file(&plist_path)?;
            }

            Ok(TimerStatus {
                installed: false,
                backend: "launchd".to_string(),
                unit_path: Some(plist_path),
                interval_minutes: None,
                detail: format!(
                    "Unloaded and removed LaunchAgent {}",
                    launchd_label(profile_name)
                ),
                active: Some(false),
                last_run_at: load_hygiene_run(paths, profile_name)
                    .map(|r| r.last_run_at)
                    .filter(|v| !v.is_empty()),
                next_run_at: None,
                ..TimerStatus::default()
            })
        }
        OsKind::Windows { .. } => {
            let task_name = windows_task_name(profile_name);
            let detail = match runner.run("schtasks", &["/Delete", "/F", "/TN", &task_name]) {
                Ok(_) => format!("Deleted scheduled task {task_name}"),
                Err(err) if is_schtasks_missing_error(&err.to_string()) => {
                    tracing::debug!(%err, task_name, "scheduled task already absent during hygiene uninstall");
                    format!("Scheduled task {task_name} was not installed (already absent)")
                }
                Err(err) => return Err(err.into()),
            };
            Ok(TimerStatus {
                installed: false,
                backend: "windows-task-scheduler".to_string(),
                unit_path: None,
                interval_minutes: None,
                detail,
                active: Some(false),
                last_run_at: load_hygiene_run(paths, profile_name)
                    .map(|r| r.last_run_at)
                    .filter(|v| !v.is_empty()),
                next_run_at: None,
                ..TimerStatus::default()
            })
        }
    }
}

fn is_schtasks_missing_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("cannot find")
        || lower.contains("does not exist")
        || lower.contains("not exist")
        || lower.contains("not found")
        || lower.contains("no such")
        || lower.contains("0x80070002")
        || lower.contains("nicht finden")
        || lower.contains("nicht vorhanden")
        || lower.contains("existiert nicht")
        || lower.contains("introuvable")
        || lower.contains("n'existe pas")
        || lower.contains("no se encuentra")
        || lower.contains("encontrar el archivo")
        || lower.contains("no existe")
        || msg.contains("見つかりません")
        || msg.contains("找不到")
        || msg.contains("不存在")
}

fn parse_systemd_hygiene_interval_minutes(content: &str) -> Option<u64> {
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("OnUnitActiveSec=") {
            let v = val.trim();
            if let Some(hours) = v.strip_suffix('h')
                && let Ok(h) = hours.trim().parse::<u64>()
            {
                return Some(h.saturating_mul(60));
            }
            if let Some(mins) = v.strip_suffix('m')
                && let Ok(m) = mins.trim().parse::<u64>()
            {
                return Some(m);
            }
        }
    }
    None
}

fn parse_launchd_hygiene_interval_minutes_bytes(bytes: &[u8]) -> Option<u64> {
    let parsed = broomie_platform::parse_plist_bytes(bytes).ok()?;
    let secs = parsed.get_int("StartInterval")?;
    let secs_u64 = u64::try_from(secs).ok()?;
    Some((secs_u64 / 60).max(1))
}

/// Persisted execution summary for a completed live auto-hygiene run (or last deferral).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HygieneRunRecord {
    pub profile_name: String,
    pub last_run_at: String,
    pub mode: DeletionMode,
    pub succeeded_count: usize,
    pub skipped_count: usize,
    pub failed_count: usize,
    pub freed_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_deferred_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_deferred_reason: Option<String>,
}

/// Atomically persists a deferral marker on the profile's run record without clobbering
/// previous live run stats (`last_run_at`, `freed_bytes`).
pub fn record_hygiene_deferred(
    paths: &StandardPaths,
    profile_name: &str,
    mode: DeletionMode,
    reason: &str,
) -> Result<(), BroomieError> {
    let mut rec = load_hygiene_run(paths, profile_name).unwrap_or(HygieneRunRecord {
        profile_name: profile_name.to_string(),
        last_run_at: String::new(),
        mode,
        succeeded_count: 0,
        skipped_count: 0,
        failed_count: 0,
        freed_bytes: 0,
        last_deferred_at: None,
        last_deferred_reason: None,
    });
    rec.last_deferred_at = Some(Utc::now().to_rfc3339());
    rec.last_deferred_reason = Some(reason.to_string());
    record_hygiene_run(paths, &rec)
}

fn hygiene_run_record_path(
    paths: &StandardPaths,
    profile_name: &str,
) -> Result<PathBuf, BroomieError> {
    validate_hygiene_profile_name(profile_name)?;
    Ok(paths
        .data_dir
        .join("hygiene-runs")
        .join(format!("{profile_name}.json")))
}

/// Atomically persists the most recent live hygiene run record under `paths.data_dir/hygiene-runs/`.
pub fn record_hygiene_run(
    paths: &StandardPaths,
    record: &HygieneRunRecord,
) -> Result<(), BroomieError> {
    let record_path = hygiene_run_record_path(paths, &record.profile_name)?;
    let parent = record_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let serialized = serde_json::to_string_pretty(record)
        .map_err(|e| BroomieError::Other(format!("failed to serialize hygiene run record: {e}")))?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(serialized.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(&record_path).map_err(|e| e.error)?;
    Ok(())
}

/// Loads the most recent persisted live hygiene run record for `profile_name`, if present.
pub fn load_hygiene_run(paths: &StandardPaths, profile_name: &str) -> Option<HygieneRunRecord> {
    let record_path = hygiene_run_record_path(paths, profile_name).ok()?;
    let raw = std::fs::read_to_string(record_path).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Computes an estimated next-run RFC-3339 timestamp from `last_run_at` + `interval_minutes`.
pub fn estimate_next_run_rfc3339(
    last_run_at: Option<&str>,
    interval_minutes: Option<u64>,
) -> Option<String> {
    let mins = interval_minutes?;
    let last_raw = last_run_at?;
    let dt = DateTime::parse_from_rfc3339(last_raw).ok()?;
    let bounded_mins = mins.clamp(1, 365 * 24 * 60) as i64;
    Some((dt.with_timezone(&Utc) + ChronoDuration::minutes(bounded_mins)).to_rfc3339())
}

fn normalize_non_empty_scheduler_ts(val: &str) -> Option<String> {
    let trimmed = val.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("n/a")
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed == "0"
    {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Parses `systemctl --user show <timer> --property=ActiveState,UnitFileState,NextElapseUSecRealtime,LastTriggerUSec`.
pub fn parse_systemd_show_output(raw: &str) -> (Option<bool>, Option<String>, Option<String>) {
    let mut active_state: Option<bool> = None;
    let mut unit_enabled: Option<bool> = None;
    let mut next_run: Option<String> = None;
    let mut last_run: Option<String> = None;

    for line in raw.lines() {
        let Some((key, val)) = line.trim().split_once('=') else {
            continue;
        };
        match key.trim() {
            "ActiveState" => {
                let lower = val.trim().to_ascii_lowercase();
                active_state = Some(matches!(lower.as_str(), "active" | "waiting" | "running"));
            }
            "UnitFileState" => {
                let lower = val.trim().to_ascii_lowercase();
                if lower == "enabled" {
                    unit_enabled = Some(true);
                } else if lower == "disabled" {
                    unit_enabled = Some(false);
                }
            }
            "NextElapseUSecRealtime" => {
                next_run = normalize_non_empty_scheduler_ts(val);
            }
            "LastTriggerUSec" => {
                last_run = normalize_non_empty_scheduler_ts(val);
            }
            _ => {}
        }
    }

    let active = match (active_state, unit_enabled) {
        (Some(a), Some(e)) => Some(a || e),
        (Some(a), None) => Some(a),
        (None, Some(e)) => Some(e),
        (None, None) => None,
    };
    (active, next_run, last_run)
}

/// Parses `schtasks /Query /TN <task> /FO LIST /V` output into `(active, next_run_at, last_run_at)`.
pub fn parse_schtasks_query_list(raw: &str) -> (Option<bool>, Option<String>, Option<String>) {
    let mut active: Option<bool> = None;
    let mut next_run: Option<String> = None;
    let mut last_run: Option<String> = None;

    // Locale-independent `<Enabled>true|false</Enabled>` support when querying `schtasks /XML`.
    if raw.contains("<Enabled>") {
        let lower_raw = raw.to_ascii_lowercase();
        if lower_raw.contains("<enabled>false</enabled>") {
            active = Some(false);
        } else if lower_raw.contains("<enabled>true</enabled>") {
            active = Some(true);
        }
    }

    for line in raw.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let key_norm = key.trim().to_ascii_lowercase();
        let val_norm = val.trim();
        match key_norm.as_str() {
            "status"
            | "scheduled task state"
            | "statut"
            | "état de la tâche planifiée"
            | "estado"
            | "zustand"
            | "状態" => {
                let lower = val_norm.to_ascii_lowercase();
                if lower.contains("disabled")
                    || lower.contains("deaktiviert")
                    || lower.contains("désactiv")
                    || lower.contains("deshabilit")
                    || val_norm.contains("無効")
                {
                    active = Some(false);
                } else if lower.contains("ready")
                    || lower.contains("running")
                    || lower.contains("enabled")
                    || lower.contains("bereit")
                    || lower.contains("wird ausgeführt")
                    || lower.contains("prêt")
                    || lower.contains("listo")
                    || val_norm.contains("準備完了")
                    || val_norm.contains("実行中")
                {
                    active = Some(true);
                }
            }
            "next run time"
            | "nächste laufzeit"
            | "prochaine exécution"
            | "próxima ejecución"
            | "次回実行時刻" => {
                next_run = normalize_non_empty_scheduler_ts(val_norm);
            }
            "last run time"
            | "letzte laufzeit"
            | "dernière exécution"
            | "última ejecución"
            | "前回実行時刻" => {
                last_run = normalize_non_empty_scheduler_ts(val_norm);
            }
            _ => {}
        }
    }
    (active, next_run, last_run)
}

/// Inspects OS timer installation status for the named auto-hygiene profile without mutating state.
pub fn hygiene_timer_status(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    profile_name: &str,
) -> Result<TimerStatus, BroomieError> {
    hygiene_timer_status_with_runner(profile, paths, profile_name, &OsTimerCommandRunner)
}

/// Dependency-injected variant of [`hygiene_timer_status`] for unit testing.
pub fn hygiene_timer_status_with_runner(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    profile_name: &str,
    runner: &dyn TimerCommandRunner,
) -> Result<TimerStatus, BroomieError> {
    hygiene_timer_status_inner(profile, paths, profile_name, runner, paths.is_real_home())
}

/// Inspects OS timer status with explicit control over whether live OS scheduler query commands
/// (`systemctl --user show`, `launchctl list`, `schtasks /Query`) are invoked via `runner`.
pub fn hygiene_timer_status_with_live_query(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    profile_name: &str,
    runner: &dyn TimerCommandRunner,
    query_live_scheduler: bool,
) -> Result<TimerStatus, BroomieError> {
    hygiene_timer_status_inner(profile, paths, profile_name, runner, query_live_scheduler)
}

fn hygiene_timer_status_inner(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    profile_name: &str,
    runner: &dyn TimerCommandRunner,
    query_live_scheduler: bool,
) -> Result<TimerStatus, BroomieError> {
    validate_hygiene_profile_name(profile_name)?;
    let recorded = load_hygiene_run(paths, profile_name);
    let recorded_last_run = recorded
        .as_ref()
        .map(|r| r.last_run_at.clone())
        .filter(|v| !v.is_empty());
    let last_deferred_at = recorded.as_ref().and_then(|r| r.last_deferred_at.clone());
    let last_deferred_reason = recorded
        .as_ref()
        .and_then(|r| r.last_deferred_reason.clone());

    match &profile.os {
        OsKind::Linux(_) => {
            let timer_name = systemd_timer_name(profile_name);
            let timer_path = systemd_user_dir(paths).join(&timer_name);
            if timer_path.is_file() {
                let interval = std::fs::read_to_string(&timer_path)
                    .ok()
                    .and_then(|c| parse_systemd_hygiene_interval_minutes(&c));
                let (mut active, mut next_run_at, mut scheduler_last_run) =
                    (Some(true), None, None);
                if query_live_scheduler
                    && let Ok(out) = runner.run(
                        "systemctl",
                        &[
                            "--user",
                            "show",
                            &timer_name,
                            "--property=ActiveState,UnitFileState,NextElapseUSecRealtime,LastTriggerUSec",
                        ],
                    )
                {
                    let (parsed_active, parsed_next, parsed_last) = parse_systemd_show_output(&out);
                    if let Some(a) = parsed_active {
                        active = Some(a);
                    }
                    next_run_at = parsed_next;
                    scheduler_last_run = parsed_last;
                }
                // `systemctl --user enable --now` writes the unit file before the timer is
                // active/loading; report drift honestly when the unit is known inactive.
                let installed = active != Some(false);
                let last_run_at = recorded_last_run.or(scheduler_last_run);
                if next_run_at.is_none() {
                    next_run_at = estimate_next_run_rfc3339(last_run_at.as_deref(), interval);
                }
                Ok(TimerStatus {
                    installed,
                    backend: "systemd-user".to_string(),
                    unit_path: Some(timer_path),
                    interval_minutes: interval,
                    detail: if installed {
                        format!("systemd --user hygiene timer `{profile_name}` installed")
                    } else {
                        format!(
                            "systemd --user hygiene timer `{profile_name}` is written but not active (run `systemctl --user enable --now {timer_name}`)"
                        )
                    },
                    active,
                    last_run_at,
                    next_run_at,
                    last_deferred_at,
                    last_deferred_reason,
                })
            } else {
                Ok(TimerStatus {
                    installed: false,
                    backend: "systemd-user".to_string(),
                    unit_path: Some(timer_path),
                    interval_minutes: None,
                    detail: format!("systemd --user hygiene timer `{profile_name}` not installed"),
                    active: Some(false),
                    last_run_at: recorded_last_run,
                    next_run_at: None,
                    last_deferred_at,
                    last_deferred_reason,
                })
            }
        }
        OsKind::MacOs { .. } => {
            let plist_path = launchd_plist_path(paths, profile_name);
            let label = launchd_label(profile_name);
            if plist_path.is_file() {
                let interval = std::fs::read(&plist_path)
                    .ok()
                    .and_then(|c| parse_launchd_hygiene_interval_minutes_bytes(&c));
                let active = if query_live_scheduler {
                    Some(runner.run("launchctl", &["list", &label]).is_ok())
                } else {
                    Some(true)
                };
                let next_run_at = estimate_next_run_rfc3339(recorded_last_run.as_deref(), interval);
                Ok(TimerStatus {
                    installed: true,
                    backend: "launchd".to_string(),
                    unit_path: Some(plist_path),
                    interval_minutes: interval,
                    detail: format!("LaunchAgent {label} installed"),
                    active,
                    last_run_at: recorded_last_run,
                    next_run_at,
                    last_deferred_at,
                    last_deferred_reason,
                })
            } else {
                Ok(TimerStatus {
                    installed: false,
                    backend: "launchd".to_string(),
                    unit_path: Some(plist_path),
                    interval_minutes: None,
                    detail: format!("LaunchAgent {label} not installed"),
                    active: Some(false),
                    last_run_at: recorded_last_run,
                    next_run_at: None,
                    last_deferred_at,
                    last_deferred_reason,
                })
            }
        }
        OsKind::Windows { .. } => {
            let task_name = windows_task_name(profile_name);
            if cfg!(target_os = "windows") || query_live_scheduler {
                let xml_out = runner
                    .run("schtasks", &["/Query", "/TN", &task_name, "/XML"])
                    .ok();
                let list_out = runner
                    .run(
                        "schtasks",
                        &["/Query", "/TN", &task_name, "/FO", "LIST", "/V"],
                    )
                    .ok();
                if let Some(out) = list_out.as_ref().or(xml_out.as_ref()) {
                    let (list_active, next_run_at, scheduler_last_run) =
                        parse_schtasks_query_list(out);
                    let xml_active = xml_out
                        .as_deref()
                        .and_then(|x| parse_schtasks_query_list(x).0);
                    return Ok(TimerStatus {
                        installed: true,
                        backend: "windows-task-scheduler".to_string(),
                        unit_path: None,
                        interval_minutes: None,
                        detail: if out.is_empty() {
                            format!("Scheduled task {task_name} present")
                        } else {
                            out.lines()
                                .next()
                                .unwrap_or("Scheduled task present")
                                .to_string()
                        },
                        active: xml_active.or(list_active).or(Some(true)),
                        last_run_at: recorded_last_run.or(scheduler_last_run),
                        next_run_at,
                        last_deferred_at,
                        last_deferred_reason,
                    });
                }
            }
            Ok(TimerStatus {
                installed: false,
                backend: "windows-task-scheduler".to_string(),
                unit_path: None,
                interval_minutes: None,
                detail: format!(
                    "Scheduled task {task_name} not installed (verify with `schtasks /Query /TN {task_name}`)"
                ),
                active: Some(false),
                last_run_at: recorded_last_run,
                next_run_at: None,
                last_deferred_at,
                last_deferred_reason,
            })
        }
    }
}

/// Abstraction for probing/running optional developer maintenance CLI tools during scheduled
/// Dev Cache Sweep (mockable in tests without mutating host toolchains).
pub trait HygieneCliRunner: Send + Sync {
    /// Returns `true` if `program` is installed on PATH / enriched toolchain dirs.
    fn is_available(&self, program: &str) -> bool;

    /// Executes `program` with `args` and returns captured stdout on success.
    fn run(
        &self,
        program: &str,
        args: &[&str],
        cancel: &CancellationToken,
    ) -> Result<String, BroomieError>;
}

/// Live OS implementation of [`HygieneCliRunner`] using enriched PATH lookup and bounded execution.
#[derive(Debug, Default)]
pub struct OsHygieneCliRunner;

impl HygieneCliRunner for OsHygieneCliRunner {
    fn is_available(&self, program: &str) -> bool {
        broomie_platform::find_executable_in_enriched_path(program).is_some()
    }

    fn run(
        &self,
        program: &str,
        args: &[&str],
        cancel: &CancellationToken,
    ) -> Result<String, BroomieError> {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        crate::safety::run_bounded_cli_command(
            program,
            &owned,
            crate::safety::DEFAULT_CLI_TIMEOUT,
            None,
            cancel,
        )
    }
}

/// Metadata describing an included step in the `dev-cache-sweep` scheduled profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevCacheSweepStepInfo {
    pub id: String,
    pub command_hint: Option<String>,
    pub tool_program: Option<String>,
    pub tool_available: bool,
}

/// Returns the ordered maintenance steps executed by `dev-cache-sweep` on this host.
pub fn inspect_dev_cache_sweep_steps(stale_days: u64) -> Vec<DevCacheSweepStepInfo> {
    inspect_dev_cache_sweep_steps_with_runner(stale_days, &OsHygieneCliRunner)
}

/// Dependency-injected variant of [`inspect_dev_cache_sweep_steps`] for testing.
pub fn inspect_dev_cache_sweep_steps_with_runner(
    _stale_days: u64,
    runner: &dyn HygieneCliRunner,
) -> Vec<DevCacheSweepStepInfo> {
    vec![
        DevCacheSweepStepInfo {
            id: "mise_prune".to_string(),
            command_hint: Some("mise prune -y".to_string()),
            tool_program: Some("mise".to_string()),
            tool_available: runner.is_available("mise"),
        },
        DevCacheSweepStepInfo {
            id: "go_clean_cache".to_string(),
            command_hint: Some("go clean -cache".to_string()),
            tool_program: Some("go".to_string()),
            tool_available: runner.is_available("go"),
        },
        DevCacheSweepStepInfo {
            id: "zig_moon_caches".to_string(),
            command_hint: None,
            tool_program: None,
            tool_available: true,
        },
        DevCacheSweepStepInfo {
            id: "agent_scratch_and_global".to_string(),
            command_hint: None,
            tool_program: None,
            tool_available: true,
        },
    ]
}

/// A concrete optional CLI command step planned for `dev-cache-sweep`.
#[derive(Debug, Clone)]
pub struct DevCacheSweepCliStep {
    pub item_id: String,
    pub program: String,
    pub args: Vec<String>,
    pub measure_path: PathBuf,
    pub estimated_bytes: u64,
    pub skip_reason: Option<String>,
}

/// Combined execution plan for `dev-cache-sweep`: optional CLI commands + permanent file targets.
#[derive(Debug, Clone, Default)]
pub struct DevCacheSweepPlan {
    pub cli_steps: Vec<DevCacheSweepCliStep>,
    pub file_items: Vec<CleanItem>,
}

fn resolve_first_existing_dir(paths: &StandardPaths, templates: &[&str]) -> Option<PathBuf> {
    for tmpl in templates {
        if let Some(p) = paths.expand_template(tmpl)
            && std::fs::symlink_metadata(&p).is_ok()
        {
            return Some(p);
        }
    }
    None
}

fn resolve_env_dir_if_scoped(var: &str, subpath: &str, paths: &StandardPaths) -> Option<PathBuf> {
    let raw = std::env::var_os(var)?;
    if raw.is_empty() {
        return None;
    }
    let candidate = if subpath.is_empty() {
        PathBuf::from(raw)
    } else {
        PathBuf::from(raw).join(subpath)
    };
    if !candidate.is_absolute() {
        return None;
    }
    if !paths.is_real_home() && !broomie_platform::path_starts_with(&candidate, &paths.home) {
        return None;
    }
    std::fs::symlink_metadata(&candidate)
        .ok()
        .map(|_| candidate)
}

fn dev_sweep_pattern_matches_os(
    path: &Path,
    trimmed_pattern: &str,
    target_os: broomie_platform::SandboxOs,
) -> bool {
    use broomie_platform::{SandboxOs, is_windows_style_path_str, normalize_sandbox_path_str};

    let pat_path = Path::new(trimmed_pattern);
    if broomie_platform::path_starts_with_os(path, pat_path, target_os) {
        return true;
    }

    let raw_path = path.to_string_lossy();
    let pat_for_norm = if target_os == SandboxOs::Windows {
        trimmed_pattern.replace('\\', "/")
    } else {
        trimmed_pattern.to_string()
    };
    let Ok(norm_pat) = normalize_sandbox_path_str(&pat_for_norm) else {
        return false;
    };
    // Absolute patterns must match as a path prefix only (handled above), never as an interior
    // segment window.
    if norm_pat.starts_with('/') || is_windows_style_path_str(&norm_pat) {
        return false;
    }

    let path_for_norm = if target_os == SandboxOs::Windows {
        raw_path.replace('\\', "/")
    } else {
        raw_path.into_owned()
    };
    let Ok(norm_path) = normalize_sandbox_path_str(&path_for_norm) else {
        return false;
    };

    let pat_segs: Vec<&str> = norm_pat.split('/').filter(|s| !s.is_empty()).collect();
    if pat_segs.is_empty() {
        return false;
    }
    let path_segs: Vec<&str> = norm_path
        .split('/')
        .filter(|s| {
            !s.is_empty()
                && !(s.len() == 2
                    && s.as_bytes()[0].is_ascii_alphabetic()
                    && s.as_bytes()[1] == b':')
        })
        .collect();
    let case_insensitive = target_os != SandboxOs::Linux
        || is_windows_style_path_str(&norm_path)
        || is_windows_style_path_str(trimmed_pattern);

    path_segs.windows(pat_segs.len()).any(|window| {
        window.iter().zip(&pat_segs).all(|(seg, pat)| {
            if case_insensitive {
                seg.eq_ignore_ascii_case(pat)
            } else {
                seg == pat
            }
        })
    })
}

fn is_dev_sweep_excluded(path: &Path, excludes: &[String]) -> bool {
    if is_excluded(path, excludes) {
        return true;
    }
    let target_os = broomie_platform::SandboxOs::current();
    excludes.iter().any(|pattern| {
        let trimmed = pattern.trim();
        !trimmed.is_empty() && dev_sweep_pattern_matches_os(path, trimmed, target_os)
    })
}

fn item_idle_days(item: &CleanItem) -> Option<u64> {
    match item.activity {
        Some(ProjectActivityStatus::Stale { idle_days })
        | Some(ProjectActivityStatus::Recent { idle_days }) => Some(idle_days),
        Some(ProjectActivityStatus::Active { .. }) | None => None,
    }
}

fn artifact_age_days(path: &Path, now: std::time::SystemTime) -> Option<u64> {
    const MAX_DEPTH: usize = 4;
    const MAX_ENTRIES: usize = 256;

    let root_meta = std::fs::symlink_metadata(path).ok()?;
    let mut latest = root_meta.modified().ok()?;
    if !root_meta.is_dir() {
        return now
            .duration_since(latest)
            .ok()
            .map(|d| d.as_secs() / 86_400);
    }

    // Bounded BFS without following symlinks so nested build outputs (e.g. `.zig-cache/o/*`,
    // `.turbo/cache/*`, `.nx/cache/*`, `.moon/cache/*`) update activity age accurately.
    let mut queue = std::collections::VecDeque::from([(path.to_path_buf(), 0usize)]);
    let mut visited = 0usize;
    while let Some((dir, depth)) = queue.pop_front() {
        if depth >= MAX_DEPTH || visited >= MAX_ENTRIES {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if visited >= MAX_ENTRIES {
                break;
            }
            visited += 1;
            let entry_path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&entry_path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if let Ok(mtime) = meta.modified()
                && mtime > latest
            {
                latest = mtime;
            }
            if meta.is_dir() && depth + 1 < MAX_DEPTH {
                queue.push_back((entry_path, depth + 1));
            }
        }
    }

    now.duration_since(latest)
        .ok()
        .map(|d| d.as_secs() / 86_400)
}

fn is_dev_sweep_project_cache(item: &CleanItem) -> bool {
    if item.cleaner_id != "dev.projects" {
        return false;
    }
    item.path.file_name().and_then(|n| n.to_str()) == Some(".zig-cache")
        || item.path.ends_with(".moon/cache")
        || item.path.ends_with(".nx/cache")
        || item.path.ends_with(".nx/workspace-data")
        || item.path.ends_with(".turbo/cache")
}

/// Builds a safety-guarded [`DevCacheSweepPlan`] from pre-scanned developer/agent items.
///
/// Enforces:
/// - Always `RiskLevel::Safe`, `FileDelete` targets only (never deletes source code, `.git`,
///   `.env`, `sessions.db`, `brain/*/*.md`, or active PIDs)
/// - Honors `hygiene_profile.categories` (`DevGlobal` gates the `mise prune`/`go clean -cache`
///   CLI steps, `DevProject` gates stale project caches, `AiAgent` gates safe agent caches)
/// - Optional CLI steps (`mise prune -y`, `go clean -cache`) gracefully skipped when absent from
///   PATH, active, or running inside an isolated test home without an injected CLI runner
/// - Stale project `.zig-cache` / `.moon/cache` / `.nx/{cache,workspace-data}` / `.turbo/cache` (`>= stale_days`)
/// - Safe global dev caches and stale AI agent scratch (`brain/*/scratch` > 24h)
#[allow(clippy::too_many_arguments)]
pub fn build_dev_cache_sweep_plan(
    scanned: &[CleanItem],
    paths: &StandardPaths,
    hygiene_profile: &HygieneProfile,
    fallback_idle_days: u64,
    excludes: &[String],
    guard: &SafetyGuard,
    procs: &[ProcessInfo],
    cli_runner: &dyn HygieneCliRunner,
    allow_live_cli: bool,
    cancel: &CancellationToken,
) -> Result<DevCacheSweepPlan, BroomieError> {
    let stale_days = hygiene_profile.effective_stale_days(fallback_idle_days);
    let now = std::time::SystemTime::now();

    let include_dev_global = hygiene_profile
        .categories
        .contains(&CleanerCategory::DevGlobal);
    let include_dev_project = hygiene_profile
        .categories
        .contains(&CleanerCategory::DevProject);
    let include_ai_agent = hygiene_profile
        .categories
        .contains(&CleanerCategory::AiAgent);

    // 1. Optional `mise prune -y` step
    let mise_measure_path = resolve_env_dir_if_scoped("MISE_DATA_DIR", "installs", paths)
        .or_else(|| {
            resolve_first_existing_dir(
                paths,
                &[
                    "$XDG_DATA_HOME/mise/installs",
                    "~/.local/share/mise/installs",
                    "$XDG_DATA_HOME/mise",
                    "~/.local/share/mise",
                ],
            )
        })
        .unwrap_or_else(|| paths.home.join(".local/share/mise"));
    let mise_active = matching_process_pids(procs, &["mise".to_string()]);
    let mise_available = cli_runner.is_available("mise");
    let mise_skip_reason = if !include_dev_global {
        Some("DevGlobal category not included in this profile; skipped".to_string())
    } else if !mise_available {
        Some("Tool `mise` not installed on PATH; skipped".to_string())
    } else if !allow_live_cli {
        Some("Skipped `mise prune -y` in isolated non-home test environment".to_string())
    } else if !mise_active.is_empty() {
        Some(format!(
            "Active `mise` process running (PIDs: {:?}); skipped",
            mise_active
        ))
    } else {
        None
    };
    let mise_will_run = mise_skip_reason.is_none();

    // 2. Optional `go clean -cache` step
    let go_measure_path = resolve_env_dir_if_scoped("GOCACHE", "", paths)
        .or_else(|| {
            resolve_first_existing_dir(
                paths,
                &[
                    "$XDG_CACHE_HOME/go-build",
                    "~/.cache/go-build",
                    "~/Library/Caches/go-build",
                    "%LOCALAPPDATA%/go-build",
                ],
            )
        })
        .unwrap_or_else(|| paths.cache_dir.join("go-build"));
    let go_active = matching_process_pids(procs, &["go".to_string(), "gopls".to_string()]);
    let go_available = cli_runner.is_available("go");
    let go_skip_reason = if !include_dev_global {
        Some("DevGlobal category not included in this profile; skipped".to_string())
    } else if !go_available {
        Some("Tool `go` not installed on PATH; skipped".to_string())
    } else if !allow_live_cli {
        Some("Skipped `go clean -cache` in isolated non-home test environment".to_string())
    } else if !go_active.is_empty() {
        Some(format!(
            "Active `go` process running (PIDs: {:?}); skipped",
            go_active
        ))
    } else {
        None
    };
    let go_will_run = go_skip_reason.is_none();
    let go_estimated_bytes = if std::fs::symlink_metadata(&go_measure_path).is_ok() {
        measure_path(&go_measure_path, cancel)
            .map(|(b, _)| b)
            .unwrap_or(0)
    } else {
        0
    };

    let cli_steps = vec![
        DevCacheSweepCliStep {
            item_id: "dev_sweep.mise_prune".to_string(),
            program: "mise".to_string(),
            args: vec!["prune".to_string(), "-y".to_string()],
            measure_path: mise_measure_path,
            estimated_bytes: 0,
            skip_reason: mise_skip_reason,
        },
        DevCacheSweepCliStep {
            item_id: "dev_sweep.go_clean_cache".to_string(),
            program: "go".to_string(),
            args: vec!["clean".to_string(), "-cache".to_string()],
            measure_path: go_measure_path.clone(),
            estimated_bytes: go_estimated_bytes,
            skip_reason: go_skip_reason,
        },
    ];

    // 3. Collect FileDelete targets honoring the profile's category selection.
    let mut candidate_items = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();

    for item in scanned {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if item.requires_elevation.is_some()
            || !item.active_pids.is_empty()
            || matches!(item.activity, Some(ProjectActivityStatus::Active { .. }))
        {
            continue;
        }
        if guard.is_protected_path(&item.path) || is_dev_sweep_excluded(&item.path, excludes) {
            continue;
        }

        match item.category {
            CleanerCategory::DevProject => {}
            CleanerCategory::DevGlobal => {
                if !include_dev_global {
                    continue;
                }
                if item.risk != RiskLevel::Safe || !matches!(item.method, CleanMethod::FileDelete) {
                    continue;
                }
                if item.cleaner_id == "dev.mise" && mise_will_run && item.id.contains("install:") {
                    continue;
                }
                if item.cleaner_id == "dev.go" && go_will_run && item.path == go_measure_path {
                    continue;
                }
                if seen_paths.insert(item.path.clone()) {
                    candidate_items.push(item.clone());
                }
            }
            CleanerCategory::AiAgent => {
                if !include_ai_agent {
                    continue;
                }
                if item.risk != RiskLevel::Safe || !matches!(item.method, CleanMethod::FileDelete) {
                    continue;
                }
                if seen_paths.insert(item.path.clone()) {
                    candidate_items.push(item.clone());
                }
            }
            CleanerCategory::System
            | CleanerCategory::Browser
            | CleanerCategory::App
            | CleanerCategory::Privacy => {
                if !hygiene_profile.categories.contains(&item.category) {
                    continue;
                }
                if item.risk != RiskLevel::Safe || !matches!(item.method, CleanMethod::FileDelete) {
                    continue;
                }
                if seen_paths.insert(item.path.clone()) {
                    candidate_items.push(item.clone());
                }
            }
            _ => {}
        }
    }

    // `DevProject` only includes regenerable **Safe** project caches (e.g. `.zig-cache`,
    // `.moon/cache`, `.turbo/cache`). Stale `Moderate` cargo artifacts are intentionally excluded
    // so scheduled cleanup can never auto-delete non-Safe items.
    if include_dev_project {
        for item in scanned {
            if cancel.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            if item.category != CleanerCategory::DevProject
                || item.risk != RiskLevel::Safe
                || !matches!(item.method, CleanMethod::FileDelete)
                || item.requires_elevation.is_some()
                || !item.active_pids.is_empty()
                || matches!(item.activity, Some(ProjectActivityStatus::Active { .. }))
                || guard.is_protected_path(&item.path)
                || is_dev_sweep_excluded(&item.path, excludes)
            {
                continue;
            }
            if is_dev_sweep_project_cache(item)
                && artifact_age_days(&item.path, now)
                    .or_else(|| item_idle_days(item))
                    .is_some_and(|days| days >= stale_days)
                && seen_paths.insert(item.path.clone())
            {
                candidate_items.push(item.clone());
            }
        }
    }

    // Apply optional byte budget cap if configured on the profile.
    let mut file_items = Vec::new();
    let mut accumulated_bytes = 0u64;
    for item in candidate_items {
        if let Some(cap) = hygiene_profile.max_bytes_per_run
            && accumulated_bytes.saturating_add(item.size_bytes) > cap
        {
            continue;
        }
        accumulated_bytes = accumulated_bytes.saturating_add(item.size_bytes);
        file_items.push(item);
    }

    Ok(DevCacheSweepPlan {
        cli_steps,
        file_items,
    })
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::sync::Mutex;

    use broomie_monitor::MonitorError;
    use broomie_platform::PrivilegeLevel;
    use tempfile::TempDir;

    use super::*;

    struct StubRunner {
        result: Mutex<Option<Result<String, MonitorError>>>,
    }

    impl StubRunner {
        fn with_err(msg: &str) -> Self {
            Self {
                result: Mutex::new(Some(Err(MonitorError::TimerCommand(msg.to_string())))),
            }
        }

        fn ok() -> Self {
            Self {
                result: Mutex::new(Some(Ok(String::new()))),
            }
        }
    }

    impl TimerCommandRunner for StubRunner {
        fn run(&self, _program: &str, _args: &[&str]) -> Result<String, MonitorError> {
            self.result
                .lock()
                .expect("lock")
                .take()
                .unwrap_or_else(|| Ok(String::new()))
        }
    }

    fn windows_profile() -> PlatformProfile {
        PlatformProfile {
            os: OsKind::Windows {
                build: "26100".to_string(),
            },
            arch: "x86_64".to_string(),
            hostname: "win-host".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        }
    }

    #[test]
    fn systemd_exec_arg_escapes_dollar_percent_quotes_and_backslashes() {
        let bin = Path::new(r#"/opt/$HOME/my "app"\bin/%u/broomie"#);
        let unit = render_systemd_hygiene_service(bin, "daily-safe");
        assert!(
            unit.contains(
                r#"ExecStart="/opt/$$HOME/my \"app\"\\bin/%%u/broomie" hygiene run daily-safe"#
            ),
            "unexpected systemd unit:\n{unit}"
        );
    }

    #[test]
    fn windows_hygiene_uninstall_is_idempotent_when_task_missing_but_propagates_other_errors() {
        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let profile = windows_profile();

        let ok_status =
            uninstall_hygiene_timer_with_runner(&profile, &paths, "daily-safe", &StubRunner::ok())
                .expect("normal uninstall succeeds");
        assert!(!ok_status.installed);

        for missing_msg in [
            "ERROR: The system cannot find the file specified.",
            "ERROR: The specified task name \"BroomieHygiene-daily-safe\" does not exist in the system.",
        ] {
            let status = uninstall_hygiene_timer_with_runner(
                &profile,
                &paths,
                "daily-safe",
                &StubRunner::with_err(missing_msg),
            )
            .expect("missing scheduled task must uninstall idempotently");
            assert!(!status.installed);
            assert_eq!(status.backend, "windows-task-scheduler");
        }

        let denied = uninstall_hygiene_timer_with_runner(
            &profile,
            &paths,
            "daily-safe",
            &StubRunner::with_err("ERROR: Access is denied."),
        );
        assert!(denied.is_err(), "non-missing errors must still propagate");
    }

    struct MapTimerRunner {
        outputs: std::collections::HashMap<String, String>,
    }

    impl TimerCommandRunner for MapTimerRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<String, MonitorError> {
            let key = format!("{program} {}", args.join(" "));
            Ok(self.outputs.get(&key).cloned().unwrap_or_default())
        }
    }

    struct StubHygieneCli {
        available: Vec<&'static str>,
    }

    impl HygieneCliRunner for StubHygieneCli {
        fn is_available(&self, program: &str) -> bool {
            self.available.contains(&program)
        }

        fn run(
            &self,
            _program: &str,
            _args: &[&str],
            _cancel: &CancellationToken,
        ) -> Result<String, BroomieError> {
            Ok(String::new())
        }
    }

    #[test]
    fn parses_systemd_and_schtasks_timer_metadata_and_persists_last_run() {
        let systemd_raw = "\
ActiveState=active\n\
UnitFileState=enabled\n\
NextElapseUSecRealtime=Mon 2026-12-07 10:00:00 UTC\n\
LastTriggerUSec=n/a\n";
        let (active, next_run, last_run) = parse_systemd_show_output(systemd_raw);
        assert_eq!(active, Some(true));
        assert_eq!(next_run.as_deref(), Some("Mon 2026-12-07 10:00:00 UTC"));
        assert_eq!(last_run, None);

        let sch_raw = "\
TaskName:                             \\BroomieHygiene-dev-cache-sweep\n\
Next Run Time:                        12/8/2026 9:00:00 AM\n\
Last Run Time:                        12/5/2026 9:00:00 AM\n\
Status:                               Ready\n";
        let (s_active, s_next, s_last) = parse_schtasks_query_list(sch_raw);
        assert_eq!(s_active, Some(true));
        assert_eq!(s_next.as_deref(), Some("12/8/2026 9:00:00 AM"));
        assert_eq!(s_last.as_deref(), Some("12/5/2026 9:00:00 AM"));

        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let linux_prof = PlatformProfile {
            os: OsKind::Linux(broomie_platform::LinuxDistro::Arch),
            arch: "x86_64".to_string(),
            hostname: "hyg-unit".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        install_hygiene_timer_with_runner(
            &linux_prof,
            &paths,
            DEV_CACHE_SWEEP_PROFILE_NAME,
            72,
            Path::new("/usr/bin/broomie"),
            &StubRunner::ok(),
        )
        .expect("install timer");

        record_hygiene_run(
            &paths,
            &HygieneRunRecord {
                profile_name: DEV_CACHE_SWEEP_PROFILE_NAME.to_string(),
                last_run_at: "2026-12-05T10:00:00Z".to_string(),
                mode: DeletionMode::Permanent,
                succeeded_count: 4,
                skipped_count: 1,
                failed_count: 0,
                freed_bytes: 1_048_576,
                last_deferred_at: None,
                last_deferred_reason: None,
            },
        )
        .expect("record run");

        let mut outputs = std::collections::HashMap::new();
        outputs.insert(
            "systemctl --user show broomie-hygiene-dev-cache-sweep.timer --property=ActiveState,UnitFileState,NextElapseUSecRealtime,LastTriggerUSec".to_string(),
            systemd_raw.to_string(),
        );
        let status = hygiene_timer_status_with_live_query(
            &linux_prof,
            &paths,
            DEV_CACHE_SWEEP_PROFILE_NAME,
            &MapTimerRunner { outputs },
            true,
        )
        .expect("timer status");
        assert!(status.installed);
        assert_eq!(status.active, Some(true));
        assert_eq!(status.interval_minutes, Some(72 * 60));
        assert_eq!(status.last_run_at.as_deref(), Some("2026-12-05T10:00:00Z"));
        assert_eq!(
            status.next_run_at.as_deref(),
            Some("Mon 2026-12-07 10:00:00 UTC")
        );
    }

    #[test]
    fn written_but_inactive_systemd_timer_reports_drift_not_installed() {
        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let linux_prof = PlatformProfile {
            os: OsKind::Linux(broomie_platform::LinuxDistro::Arch),
            arch: "x86_64".to_string(),
            hostname: "hyg-unit".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        install_hygiene_timer_with_runner(
            &linux_prof,
            &paths,
            "daily-safe",
            24,
            Path::new("/usr/bin/broomie"),
            &StubRunner::ok(),
        )
        .expect("install timer");

        let mut outputs = std::collections::HashMap::new();
        outputs.insert(
            "systemctl --user show broomie-hygiene-daily-safe.timer --property=ActiveState,UnitFileState,NextElapseUSecRealtime,LastTriggerUSec".to_string(),
            "ActiveState=inactive\nUnitFileState=disabled\n".to_string(),
        );
        let status = hygiene_timer_status_with_live_query(
            &linux_prof,
            &paths,
            "daily-safe",
            &MapTimerRunner { outputs },
            true,
        )
        .expect("timer status");
        assert!(
            !status.installed,
            "unit file written but inactive/disabled must report drift"
        );
        assert_eq!(status.active, Some(false));
        assert!(status.detail.contains("not active"));
    }

    #[test]
    fn inspect_dev_cache_sweep_steps_and_legacy_config_migration() {
        let steps = inspect_dev_cache_sweep_steps_with_runner(
            7,
            &StubHygieneCli {
                available: vec!["mise"],
            },
        );
        assert_eq!(steps.len(), 4);
        assert_eq!(steps[0].id, "mise_prune");
        assert_eq!(steps[0].command_hint.as_deref(), Some("mise prune -y"));
        assert!(steps[0].tool_available);
        assert_eq!(steps[1].id, "go_clean_cache");
        assert_eq!(steps[1].command_hint.as_deref(), Some("go clean -cache"));
        assert!(!steps[1].tool_available);
        assert_eq!(steps[2].id, "zig_moon_caches");
        assert_eq!(steps[3].id, "agent_scratch_and_global");

        let tmp = TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("config.toml");
        let legacy_toml = r#"
idle_days = 14

[[hygiene_profiles]]
name = "daily-safe"
description = "Daily safe"
enabled = true
interval_hours = 24
categories = ["System", "Browser", "App"]
dry_run_only = false

[[hygiene_profiles]]
name = "weekly-dev"
description = "Weekly dev"
enabled = false
interval_hours = 168
categories = ["DevGlobal", "DevProject", "AiAgent"]
dry_run_only = false

[[hygiene_profiles]]
name = "privacy-safe"
description = "Privacy safe"
enabled = false
interval_hours = 168
categories = ["Privacy", "Browser"]
dry_run_only = false
"#;
        std::fs::write(&cfg_path, legacy_toml).expect("write legacy config");
        let migrated = crate::config::BroomieConfig::load_from(&cfg_path).expect("load legacy");
        assert_eq!(migrated.hygiene_profiles.len(), 4);
        assert!(migrated.hygiene_profiles[0].enabled);
        let sweep = migrated
            .hygiene_profiles
            .iter()
            .find(|p| p.name == DEV_CACHE_SWEEP_PROFILE_NAME)
            .expect("migrated dev-cache-sweep");
        assert!(!sweep.enabled);
        assert_eq!(sweep.interval_hours, 72);
        assert!(sweep.permanent_delete);
        assert_eq!(sweep.stale_days, Some(7));
        assert_eq!(
            sweep.effective_deletion_mode(false),
            DeletionMode::Permanent
        );
        assert_eq!(sweep.effective_deletion_mode(true), DeletionMode::DryRun);
    }

    #[test]
    fn windows_schtasks_rounds_up_above_24h_and_parses_locale_independent_xml() {
        let args_36h =
            render_schtasks_hygiene_args(Path::new(r"C:\Broomie\broomie.exe"), "daily-safe", 36);
        let mo_pos = args_36h
            .iter()
            .position(|a| a == "/MO")
            .expect("/MO present");
        assert_eq!(args_36h[mo_pos + 1], "2", "36h must not floor to 24h (1d)");
        assert!(args_36h.contains(&"DAILY".to_string()));

        let xml_disabled = "<Task><Settings><Enabled>false</Enabled></Settings></Task>";
        assert_eq!(parse_schtasks_query_list(xml_disabled).0, Some(false));

        let german_list = "Aufgabenname: \\BroomieHygiene-daily-safe\nStatus: Bereit\n";
        assert_eq!(parse_schtasks_query_list(german_list).0, Some(true));
        assert!(is_schtasks_missing_error(
            "FEHLER: Das System kann die angegebene Datei nicht finden."
        ));
        assert!(!is_schtasks_missing_error("FEHLER: Zugriff verweigert."));
    }

    #[test]
    fn fixed_time_schedule_renders_calendar_units_and_persists_deferral() {
        let daily_spec = HygieneScheduleSpec {
            interval_hours: 24,
            run_hour: Some(3),
            run_weekday: None,
        };
        let weekly_spec = HygieneScheduleSpec {
            interval_hours: 168,
            run_hour: Some(4),
            run_weekday: Some(3), // Wed
        };
        let three_day_spec = HygieneScheduleSpec {
            interval_hours: 72,
            run_hour: Some(2),
            run_weekday: None,
        };

        let systemd_daily = render_systemd_hygiene_timer_with_spec("daily-safe", daily_spec);
        assert!(systemd_daily.contains("OnCalendar=*-*-* 03:00:00"));
        let systemd_weekly = render_systemd_hygiene_timer_with_spec("weekly-dev", weekly_spec);
        assert!(systemd_weekly.contains("OnCalendar=Wed *-*-* 04:00:00"));
        let systemd_3d = render_systemd_hygiene_timer_with_spec("dev-cache-sweep", three_day_spec);
        assert!(systemd_3d.contains("OnCalendar=*-*-1/3 02:00:00"));
        let svc = render_systemd_hygiene_service(Path::new("/usr/bin/broomie"), "daily-safe");
        assert!(svc.contains("--scheduled --yes"));

        let plist = render_launchd_hygiene_plist_with_spec(
            Path::new("/usr/local/bin/broomie"),
            "weekly-dev",
            weekly_spec,
        );
        assert!(plist.contains("<key>StartCalendarInterval</key>"));
        assert!(
            plist.contains("<key>Weekday</key>\n      <integer>3</integer>")
                || plist.contains("<key>Weekday</key>")
        );
        assert!(plist.contains("<string>--scheduled</string>"));

        let schtasks_weekly = render_schtasks_hygiene_args_with_spec(
            Path::new(r"C:\Broomie\broomie.exe"),
            "weekly-dev",
            weekly_spec,
        );
        assert!(schtasks_weekly.contains(&"WEEKLY".to_string()));
        assert!(schtasks_weekly.contains(&"WED".to_string()));
        assert!(schtasks_weekly.contains(&"04:00".to_string()));
        assert!(
            schtasks_weekly
                .iter()
                .any(|a| a.contains("--scheduled --yes"))
        );

        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        record_hygiene_deferred(
            &paths,
            "daily-safe",
            DeletionMode::Trash,
            "on battery (62%)",
        )
        .expect("record deferred");
        let rec = load_hygiene_run(&paths, "daily-safe").expect("load record");
        assert_eq!(
            rec.last_deferred_reason.as_deref(),
            Some("on battery (62%)")
        );
        assert!(rec.last_deferred_at.is_some());
    }

    #[test]
    fn is_dev_sweep_excluded_uses_component_matching_not_substring() {
        let excludes = vec!["keep".to_string(), r"C:\Work\Pinned".to_string()];
        assert!(is_dev_sweep_excluded(
            Path::new("/work/keep/target"),
            &excludes
        ));
        assert!(
            !is_dev_sweep_excluded(Path::new("/work/bookkeeper/target"), &excludes),
            "exclude pattern must match component boundary, not arbitrary substring"
        );
        assert!(is_dev_sweep_excluded(
            Path::new(r"\\?\c:\work\pinned\node_modules"),
            &excludes
        ));

        use broomie_platform::SandboxOs;
        // Case folding follows OS semantics.
        assert!(dev_sweep_pattern_matches_os(
            Path::new("/work/keep/target"),
            "Keep",
            SandboxOs::Macos
        ));
        assert!(dev_sweep_pattern_matches_os(
            Path::new(r"C:\Work\keep\target"),
            "Keep",
            SandboxOs::Windows
        ));
        assert!(!dev_sweep_pattern_matches_os(
            Path::new("/work/keep/target"),
            "Keep",
            SandboxOs::Linux
        ));

        // Multi-component relative patterns match on component boundaries.
        assert!(dev_sweep_pattern_matches_os(
            Path::new("/home/dev/work/keep/target"),
            "work/keep",
            SandboxOs::Linux
        ));
        assert!(dev_sweep_pattern_matches_os(
            Path::new(r"C:\Users\dev\Work\Keep\target"),
            "work/keep",
            SandboxOs::Windows
        ));
        assert!(dev_sweep_pattern_matches_os(
            Path::new(r"C:\Users\dev\Work\Keep\target"),
            r"work\keep",
            SandboxOs::Windows
        ));
        assert!(!dev_sweep_pattern_matches_os(
            Path::new("/home/dev/work/other/keep/target"),
            "work/keep",
            SandboxOs::Linux
        ));
        assert!(!dev_sweep_pattern_matches_os(
            Path::new("/home/dev/work/keeper/target"),
            "work/keep",
            SandboxOs::Linux
        ));
        // Absolute patterns match only from root prefix, not interior component windows.
        assert!(dev_sweep_pattern_matches_os(
            Path::new("/work/keep/target"),
            "/work/keep",
            SandboxOs::Linux
        ));
        assert!(!dev_sweep_pattern_matches_os(
            Path::new("/other/work/keep/target"),
            "/work/keep",
            SandboxOs::Linux
        ));
    }
}
