use std::path::{Path, PathBuf};

use broomie_platform::{OsKind, PlatformProfile, StandardPaths};
use serde::{Deserialize, Serialize};

use crate::error::MonitorError;

const SYSTEMD_SERVICE_NAME: &str = "broomie-radar.service";
const SYSTEMD_TIMER_NAME: &str = "broomie-radar.timer";
const LAUNCHD_LABEL: &str = "com.broomie.radar";
const WINDOWS_TASK_NAME: &str = "BroomieJunkRadar";

/// Current installation status of an opt-in OS background timer (Junk Radar or Auto-Hygiene).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TimerStatus {
    /// Whether the periodic timer is currently installed.
    pub installed: bool,
    /// OS scheduler backend (`"systemd-user"`, `"launchd"`, or `"windows-task-scheduler"`).
    pub backend: String,
    /// Path to generated unit/plist file, if applicable.
    pub unit_path: Option<PathBuf>,
    /// Configured snapshot interval in minutes, if known.
    pub interval_minutes: Option<u64>,
    /// Human-readable status summary.
    pub detail: String,
    /// Whether the timer is currently active/enabled in the OS scheduler, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    /// RFC-3339 or scheduler-reported timestamp of the last recorded run, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_at: Option<String>,
    /// RFC-3339 or scheduler-reported timestamp of the next scheduled run, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_run_at: Option<String>,
    /// RFC-3339 timestamp when the most recent `--scheduled` run was deferred by Smart Care rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_deferred_at: Option<String>,
    /// Human-readable reason the most recent `--scheduled` run was deferred.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_deferred_reason: Option<String>,
}

/// Command execution abstraction for installing/uninstalling OS timers cleanly in tests.
pub trait TimerCommandRunner: Send + Sync {
    /// Runs `program` with `args` and returns stdout on success.
    fn run(&self, program: &str, args: &[&str]) -> Result<String, MonitorError>;
}

/// Live OS implementation of [`TimerCommandRunner`] backed by `std::process::Command`.
#[derive(Debug, Default)]
pub struct OsTimerCommandRunner;

impl TimerCommandRunner for OsTimerCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<String, MonitorError> {
        let output = broomie_platform::cmd::run_command_bounded(
            program,
            args,
            &[],
            std::time::Duration::from_secs(15),
            2 * 1024 * 1024,
        )
        .map_err(|err| MonitorError::TimerCommand(format!("`{program}` failed: {err}")))?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            Err(MonitorError::TimerCommand(format!(
                "`{} {}` exited with {}: {}",
                program,
                args.join(" "),
                output.status,
                detail
            )))
        }
    }
}

/// Installs an opt-in periodic background timer invoking `broomie radar snapshot`.
pub fn install_radar_timer(
    interval_minutes: u64,
    profile: &PlatformProfile,
    paths: &StandardPaths,
    exe_path: &Path,
    runner: &dyn TimerCommandRunner,
) -> Result<TimerStatus, MonitorError> {
    let interval = interval_minutes.max(1);
    match &profile.os {
        OsKind::Linux(_) => install_systemd_user(interval, paths, exe_path, runner),
        OsKind::MacOs { .. } => install_launchd(interval, paths, exe_path, runner),
        OsKind::Windows { .. } => install_windows_task(interval, exe_path, runner),
    }
}

/// Uninstalls the periodic background Junk Radar timer and cleans up unit files.
pub fn uninstall_radar_timer(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    runner: &dyn TimerCommandRunner,
) -> Result<TimerStatus, MonitorError> {
    match &profile.os {
        OsKind::Linux(_) => uninstall_systemd_user(paths, runner),
        OsKind::MacOs { .. } => uninstall_launchd(paths, runner),
        OsKind::Windows { .. } => uninstall_windows_task(runner),
    }
}

/// Inspects unit/plist/task presence and live OS scheduler state to report current [`TimerStatus`]
/// without mutating OS state.
pub fn radar_timer_status(profile: &PlatformProfile, paths: &StandardPaths) -> TimerStatus {
    radar_timer_status_with_runner(profile, paths, &OsTimerCommandRunner)
}

pub(crate) fn current_launchd_gui_domain() -> String {
    #[cfg(unix)]
    {
        // SAFETY: `geteuid` is always safe to call and returns the effective UID.
        let uid = unsafe { libc::geteuid() };
        format!("gui/{uid}")
    }
    #[cfg(not(unix))]
    {
        "gui/0".to_string()
    }
}

pub(crate) fn current_launchd_gui_domain_target(label: &str) -> String {
    format!("{}/{label}", current_launchd_gui_domain())
}

pub(crate) fn install_launchd_agent(
    runner: &dyn TimerCommandRunner,
    plist_str: &str,
    label: &str,
) -> Result<(), MonitorError> {
    let domain = current_launchd_gui_domain();
    let target = current_launchd_gui_domain_target(label);
    // Clear any stale loaded instance cleanly before bootstrap; ignore errors when not loaded.
    drop(runner.run("launchctl", &["bootout", &target]));
    if let Err(bootstrap_err) = runner.run("launchctl", &["bootstrap", &domain, plist_str]) {
        tracing::debug!(%bootstrap_err, "launchctl bootstrap failed, trying legacy load -w fallback");
        if runner.run("launchctl", &["load", "-w", plist_str]).is_err() {
            return Err(bootstrap_err);
        }
    }
    Ok(())
}

pub(crate) fn uninstall_launchd_agent(
    runner: &dyn TimerCommandRunner,
    plist_str: &str,
    label: &str,
) {
    let target = current_launchd_gui_domain_target(label);
    if let Err(err) = runner.run("launchctl", &["bootout", &target]) {
        tracing::debug!(%err, "launchctl bootout failed, trying legacy unload -w fallback");
        if let Err(unload_err) = runner.run("launchctl", &["unload", "-w", plist_str]) {
            tracing::debug!(%unload_err, "launchctl unload fallback returned error during uninstall");
        }
    }
}

pub(crate) fn parse_systemd_is_active_result(res: Result<String, MonitorError>) -> Option<bool> {
    match res {
        Ok(out) => {
            let state = out.trim().to_ascii_lowercase();
            match state.as_str() {
                "active" | "reloading" => Some(true),
                "inactive" | "failed" | "deactivating" | "activating" | "unknown" => Some(false),
                _ => None,
            }
        }
        Err(MonitorError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(MonitorError::TimerCommand(msg)) => {
            let tail = msg
                .rsplit(':')
                .next()
                .map(str::trim)
                .unwrap_or("")
                .to_ascii_lowercase();
            match tail.as_str() {
                "inactive" | "failed" | "deactivating" | "activating" | "unknown" => Some(false),
                "active" | "reloading" => Some(true),
                _ => None,
            }
        }
        Err(_) => None,
    }
}

pub(crate) fn parse_launchctl_print_result(res: Result<String, MonitorError>) -> Option<bool> {
    match res {
        Ok(out) => {
            let mut explicit = None;
            for line in out.lines() {
                let lower = line.trim().to_ascii_lowercase();
                if lower.starts_with("state =") {
                    if lower.contains("not running") || lower.contains("disabled") {
                        explicit = Some(false);
                    } else if lower.contains("running")
                        || lower.contains("waiting")
                        || lower.contains("spawn scheduled")
                    {
                        explicit = Some(true);
                    }
                }
            }
            explicit.or_else(|| {
                if out.trim().is_empty() {
                    None
                } else {
                    Some(true)
                }
            })
        }
        Err(MonitorError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(MonitorError::TimerCommand(msg)) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("could not find service")
                || lower.contains("service not found")
                || lower.contains("exited with") && (lower.contains("113") || lower.contains("3"))
            {
                Some(false)
            } else {
                None
            }
        }
        Err(_) => None,
    }
}

pub(crate) fn parse_launchctl_print_timestamps(raw: &str) -> (Option<String>, Option<String>) {
    let mut last_run = None;
    let mut next_run = None;
    for line in raw.lines() {
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key = lhs.trim().to_ascii_lowercase();
        let val = rhs.trim();
        if val.is_empty()
            || val == "0"
            || val.eq_ignore_ascii_case("(never)")
            || val.eq_ignore_ascii_case("never")
            || val.eq_ignore_ascii_case("n/a")
        {
            continue;
        }
        match key.as_str() {
            "last run" | "last run time" | "last trigger" | "last exit time" | "spawn time"
                if last_run.is_none() =>
            {
                last_run = Some(val.to_string());
            }
            "next run" | "next run time" | "next scheduled" | "next trigger" | "next fire date"
                if next_run.is_none() =>
            {
                next_run = Some(val.to_string());
            }
            _ => {}
        }
    }
    (last_run, next_run)
}

pub(crate) fn parse_schtasks_repeat_interval_minutes(raw: &str) -> Option<u64> {
    for line in raw.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        let Some(rest) = lower.strip_prefix("repeat: every:") else {
            continue;
        };
        let val = rest.trim();
        if val.is_empty()
            || val.eq_ignore_ascii_case("disabled")
            || val.eq_ignore_ascii_case("none")
            || val.eq_ignore_ascii_case("n/a")
        {
            return None;
        }
        let mut total_minutes = 0u64;
        let mut matched_any = false;
        let mut pending_num: Option<u64> = None;
        for token in val.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
            if token.is_empty() {
                continue;
            }
            if let Ok(n) = token.parse::<u64>() {
                pending_num = Some(n);
                continue;
            }
            if let Some(n) = pending_num.take() {
                let unit = token.trim_matches(|c: char| !c.is_ascii_alphabetic());
                if unit.starts_with("day") || unit == "d" {
                    total_minutes = total_minutes.saturating_add(n.saturating_mul(1440));
                    matched_any = true;
                } else if unit.starts_with("hour") || unit.starts_with("hr") || unit == "h" {
                    total_minutes = total_minutes.saturating_add(n.saturating_mul(60));
                    matched_any = true;
                } else if unit.starts_with("min") || unit == "m" {
                    total_minutes = total_minutes.saturating_add(n);
                    matched_any = true;
                } else if (unit.starts_with("sec") || unit == "s") && n > 0 {
                    total_minutes = total_minutes.saturating_add((n / 60).max(1));
                    matched_any = true;
                }
            }
        }
        if matched_any && total_minutes > 0 {
            return Some(total_minutes);
        }
    }
    None
}

pub(crate) fn parse_schtasks_query_output(
    raw: &str,
) -> (Option<bool>, Option<String>, Option<String>) {
    let mut active = None;
    let mut last_run = None;
    let mut next_run = None;

    for line in raw.lines() {
        let Some((lhs, rhs)) = line.split_once(':') else {
            continue;
        };
        let key = lhs.trim().to_ascii_lowercase();
        let val = rhs.trim();
        if val.is_empty() {
            continue;
        }
        match key.as_str() {
            "status" => {
                let v = val.to_ascii_lowercase();
                if v == "ready" || v == "running" {
                    active = Some(true);
                } else if v == "disabled" {
                    active = Some(false);
                }
            }
            "last run time" if !val.eq_ignore_ascii_case("N/A") => {
                last_run = Some(val.to_string());
            }
            "next run time" if !val.eq_ignore_ascii_case("N/A") => {
                next_run = Some(val.to_string());
            }
            _ => {}
        }
    }

    (active, last_run, next_run)
}

fn parse_systemd_show_timestamps(raw: &str) -> (Option<String>, Option<String>) {
    let mut last_run = None;
    let mut next_run = None;
    for line in raw.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let val = v.trim();
        if val.is_empty() || val == "n/a" || val == "0" {
            continue;
        }
        if k.trim() == "LastTriggerUSec" {
            last_run = Some(val.to_string());
        } else if k.trim() == "NextElapseUSecRealtime" {
            next_run = Some(val.to_string());
        }
    }
    (last_run, next_run)
}

/// Inspects unit/plist/task state using a caller-supplied [`TimerCommandRunner`].
pub fn radar_timer_status_with_runner(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    runner: &dyn TimerCommandRunner,
) -> TimerStatus {
    match &profile.os {
        OsKind::Linux(_) => {
            let timer_path = systemd_user_dir(paths).join(SYSTEMD_TIMER_NAME);
            if timer_path.is_file() {
                let interval = std::fs::read_to_string(&timer_path)
                    .ok()
                    .and_then(|c| parse_systemd_interval(&c));
                let active = parse_systemd_is_active_result(
                    runner.run("systemctl", &["--user", "is-active", SYSTEMD_TIMER_NAME]),
                );
                let (last_run_at, next_run_at) = runner
                    .run(
                        "systemctl",
                        &[
                            "--user",
                            "show",
                            SYSTEMD_TIMER_NAME,
                            "--property=LastTriggerUSec,NextElapseUSecRealtime",
                        ],
                    )
                    .map(|out| parse_systemd_show_timestamps(&out))
                    .unwrap_or((None, None));
                let detail = match active {
                    Some(true) => "systemd --user timer unit present and active".to_string(),
                    Some(false) => "systemd --user timer unit present (inactive)".to_string(),
                    None => "systemd --user timer unit present".to_string(),
                };
                TimerStatus {
                    installed: true,
                    backend: "systemd-user".to_string(),
                    unit_path: Some(timer_path),
                    interval_minutes: interval,
                    detail,
                    active,
                    last_run_at,
                    next_run_at,
                    ..TimerStatus::default()
                }
            } else {
                TimerStatus {
                    installed: false,
                    backend: "systemd-user".to_string(),
                    unit_path: Some(timer_path),
                    interval_minutes: None,
                    detail: "systemd --user timer not installed".to_string(),
                    active: Some(false),
                    ..TimerStatus::default()
                }
            }
        }
        OsKind::MacOs { .. } => {
            let plist_path = launchd_plist_path(paths);
            if plist_path.is_file() {
                let interval = std::fs::read_to_string(&plist_path)
                    .ok()
                    .and_then(|c| parse_launchd_interval(&c));
                let target = current_launchd_gui_domain_target(LAUNCHD_LABEL);
                let launchctl_res = runner.run("launchctl", &["print", &target]);
                let (last_run_at, next_run_at) = launchctl_res
                    .as_ref()
                    .ok()
                    .map(|out| parse_launchctl_print_timestamps(out))
                    .unwrap_or((None, None));
                let active = parse_launchctl_print_result(launchctl_res);
                let detail = match active {
                    Some(true) => "LaunchAgent plist present and loaded".to_string(),
                    Some(false) => "LaunchAgent plist present (not loaded)".to_string(),
                    None => "LaunchAgent plist present".to_string(),
                };
                TimerStatus {
                    installed: true,
                    backend: "launchd".to_string(),
                    unit_path: Some(plist_path),
                    interval_minutes: interval,
                    detail,
                    active,
                    last_run_at,
                    next_run_at,
                    ..TimerStatus::default()
                }
            } else {
                TimerStatus {
                    installed: false,
                    backend: "launchd".to_string(),
                    unit_path: Some(plist_path),
                    interval_minutes: None,
                    detail: "LaunchAgent plist not installed".to_string(),
                    active: Some(false),
                    ..TimerStatus::default()
                }
            }
        }
        OsKind::Windows { .. } => {
            match runner.run(
                "schtasks",
                &["/Query", "/TN", WINDOWS_TASK_NAME, "/FO", "LIST", "/V"],
            ) {
                Ok(out) => {
                    let (active, last_run_at, next_run_at) = parse_schtasks_query_output(&out);
                    let interval_minutes = parse_schtasks_repeat_interval_minutes(&out);
                    let detail = out
                        .lines()
                        .map(str::trim)
                        .find(|l| !l.is_empty())
                        .map(ToString::to_string)
                        .unwrap_or_else(|| format!("Scheduled task {WINDOWS_TASK_NAME} present"));
                    TimerStatus {
                        installed: true,
                        backend: "windows-task-scheduler".to_string(),
                        unit_path: None,
                        interval_minutes,
                        detail,
                        active,
                        last_run_at,
                        next_run_at,
                        ..TimerStatus::default()
                    }
                }
                Err(_) => TimerStatus {
                    installed: false,
                    backend: "windows-task-scheduler".to_string(),
                    unit_path: None,
                    interval_minutes: None,
                    detail:
                        "Use `schtasks /Query /TN BroomieJunkRadar` to verify scheduled task status"
                            .to_string(),
                    active: Some(false),
                    ..TimerStatus::default()
                },
            }
        }
    }
}

pub(crate) fn systemd_user_dir(paths: &StandardPaths) -> PathBuf {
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

fn launchd_plist_path(paths: &StandardPaths) -> PathBuf {
    paths
        .home
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LAUNCHD_LABEL}.plist"))
}

fn install_systemd_user(
    interval_minutes: u64,
    paths: &StandardPaths,
    exe_path: &Path,
    runner: &dyn TimerCommandRunner,
) -> Result<TimerStatus, MonitorError> {
    let unit_dir = systemd_user_dir(paths);
    std::fs::create_dir_all(&unit_dir)?;

    let service_path = unit_dir.join(SYSTEMD_SERVICE_NAME);
    let timer_path = unit_dir.join(SYSTEMD_TIMER_NAME);

    let exe_escaped = escape_systemd_exec_arg(&exe_path.to_string_lossy())?;
    let service_content = format!(
        "[Unit]\n\
         Description=Broomie Junk Radar Snapshot\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart=\"{exe_escaped}\" radar snapshot\n"
    );
    let timer_content = format!(
        "[Unit]\n\
         Description=Periodic Broomie Junk Radar Snapshot\n\
         \n\
         [Timer]\n\
         OnBootSec=5min\n\
         OnUnitActiveSec={interval_minutes}m\n\
         Persistent=true\n\
         \n\
         [Install]\n\
         WantedBy=timers.target\n"
    );

    std::fs::write(&service_path, service_content)?;
    std::fs::write(&timer_path, timer_content)?;

    runner.run("systemctl", &["--user", "daemon-reload"])?;
    runner.run(
        "systemctl",
        &["--user", "enable", "--now", SYSTEMD_TIMER_NAME],
    )?;

    Ok(TimerStatus {
        installed: true,
        backend: "systemd-user".to_string(),
        unit_path: Some(timer_path),
        interval_minutes: Some(interval_minutes),
        detail: format!("Installed and enabled {SYSTEMD_TIMER_NAME} every {interval_minutes}m"),
        active: Some(true),
        ..TimerStatus::default()
    })
}

fn uninstall_systemd_user(
    paths: &StandardPaths,
    runner: &dyn TimerCommandRunner,
) -> Result<TimerStatus, MonitorError> {
    let unit_dir = systemd_user_dir(paths);
    let service_path = unit_dir.join(SYSTEMD_SERVICE_NAME);
    let timer_path = unit_dir.join(SYSTEMD_TIMER_NAME);

    if let Err(err) = runner.run(
        "systemctl",
        &["--user", "disable", "--now", SYSTEMD_TIMER_NAME],
    ) {
        tracing::debug!(%err, "systemctl disable returned error during uninstall");
    }
    if timer_path.exists() {
        std::fs::remove_file(&timer_path)?;
    }
    if service_path.exists() {
        std::fs::remove_file(&service_path)?;
    }
    if let Err(err) = runner.run("systemctl", &["--user", "daemon-reload"]) {
        tracing::debug!(%err, "systemctl daemon-reload returned error during uninstall");
    }

    Ok(TimerStatus {
        installed: false,
        backend: "systemd-user".to_string(),
        unit_path: Some(timer_path),
        interval_minutes: None,
        detail: format!("Removed {SYSTEMD_TIMER_NAME} and {SYSTEMD_SERVICE_NAME}"),
        active: Some(false),
        ..TimerStatus::default()
    })
}

fn install_launchd(
    interval_minutes: u64,
    paths: &StandardPaths,
    exe_path: &Path,
    runner: &dyn TimerCommandRunner,
) -> Result<TimerStatus, MonitorError> {
    let plist_path = launchd_plist_path(paths);
    if let Some(parent) = plist_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let seconds = interval_minutes.saturating_mul(60);
    let exe_raw = exe_path.to_string_lossy();
    validate_no_control_chars(&exe_raw)?;
    let exe_escaped = escape_xml(&exe_raw);
    let plist_content = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
           <key>Label</key>\n\
           <string>{LAUNCHD_LABEL}</string>\n\
           <key>ProgramArguments</key>\n\
           <array>\n\
             <string>{exe_escaped}</string>\n\
             <string>radar</string>\n\
             <string>snapshot</string>\n\
           </array>\n\
           <key>StartInterval</key>\n\
           <integer>{seconds}</integer>\n\
           <key>RunAtLoad</key>\n\
           <true/>\n\
         </dict>\n\
         </plist>\n"
    );

    std::fs::write(&plist_path, plist_content)?;
    let plist_str = plist_path.to_string_lossy().into_owned();
    install_launchd_agent(runner, &plist_str, LAUNCHD_LABEL)?;

    Ok(TimerStatus {
        installed: true,
        backend: "launchd".to_string(),
        unit_path: Some(plist_path),
        interval_minutes: Some(interval_minutes),
        detail: format!("Installed LaunchAgent {LAUNCHD_LABEL} every {interval_minutes}m"),
        active: Some(true),
        ..TimerStatus::default()
    })
}

fn uninstall_launchd(
    paths: &StandardPaths,
    runner: &dyn TimerCommandRunner,
) -> Result<TimerStatus, MonitorError> {
    let plist_path = launchd_plist_path(paths);
    let plist_str = plist_path.to_string_lossy().into_owned();
    uninstall_launchd_agent(runner, &plist_str, LAUNCHD_LABEL);
    if plist_path.exists() {
        std::fs::remove_file(&plist_path)?;
    }

    Ok(TimerStatus {
        installed: false,
        backend: "launchd".to_string(),
        unit_path: Some(plist_path),
        interval_minutes: None,
        detail: format!("Unloaded and removed LaunchAgent {LAUNCHD_LABEL}"),
        active: Some(false),
        ..TimerStatus::default()
    })
}

fn install_windows_task(
    interval_minutes: u64,
    exe_path: &Path,
    runner: &dyn TimerCommandRunner,
) -> Result<TimerStatus, MonitorError> {
    let exe_raw = exe_path.to_string_lossy();
    validate_no_control_chars(&exe_raw)?;
    if exe_raw.contains('"') {
        return Err(MonitorError::InvalidAction(
            "executable path cannot contain double quotes".to_string(),
        ));
    }
    // `schtasks /SC MINUTE /MO` accepts 1..=1439 minutes.
    let bounded_interval = interval_minutes.clamp(1, 1439);
    let interval_str = bounded_interval.to_string();
    let task_cmd = format!("\"{exe_raw}\" radar snapshot");
    runner.run(
        "schtasks",
        &[
            "/Create",
            "/F",
            "/TN",
            WINDOWS_TASK_NAME,
            "/SC",
            "MINUTE",
            "/MO",
            &interval_str,
            "/TR",
            &task_cmd,
        ],
    )?;

    Ok(TimerStatus {
        installed: true,
        backend: "windows-task-scheduler".to_string(),
        unit_path: None,
        interval_minutes: Some(bounded_interval),
        detail: format!("Scheduled task {WINDOWS_TASK_NAME} every {bounded_interval}m"),
        active: Some(true),
        ..TimerStatus::default()
    })
}

fn uninstall_windows_task(runner: &dyn TimerCommandRunner) -> Result<TimerStatus, MonitorError> {
    runner.run("schtasks", &["/Delete", "/F", "/TN", WINDOWS_TASK_NAME])?;
    Ok(TimerStatus {
        installed: false,
        backend: "windows-task-scheduler".to_string(),
        unit_path: None,
        interval_minutes: None,
        detail: format!("Deleted scheduled task {WINDOWS_TASK_NAME}"),
        active: Some(false),
        ..TimerStatus::default()
    })
}

fn parse_systemd_interval(content: &str) -> Option<u64> {
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("OnUnitActiveSec=") {
            let v = val.trim().to_ascii_lowercase();
            let digit_end = v.find(|c: char| !c.is_ascii_digit()).unwrap_or(v.len());
            if digit_end == 0 {
                continue;
            }
            let Ok(num) = v[..digit_end].parse::<u64>() else {
                continue;
            };
            let suffix = v[digit_end..].trim();
            let mins = match suffix {
                "" | "m" | "min" | "mins" | "minute" | "minutes" => num,
                "h" | "hr" | "hrs" | "hour" | "hours" => num.saturating_mul(60),
                "d" | "day" | "days" => num.saturating_mul(1440),
                "s" | "sec" | "secs" | "second" | "seconds" => {
                    if num == 0 {
                        return None;
                    }
                    (num / 60).max(1)
                }
                _ => continue,
            };
            return Some(mins);
        }
    }
    None
}

fn parse_launchd_interval(content: &str) -> Option<u64> {
    let marker = "<key>StartInterval</key>";
    let idx = content.find(marker)?;
    let rest = content[idx + marker.len()..].trim_start();
    let after_open = rest.strip_prefix("<integer>")?;
    let end = after_open.find("</integer>")?;
    let secs = after_open[..end].trim().parse::<u64>().ok()?;
    Some((secs / 60).max(1))
}

pub(crate) fn validate_no_control_chars(raw: &str) -> Result<(), MonitorError> {
    if raw.chars().any(|c| c == '\n' || c == '\r' || c == '\0') {
        return Err(MonitorError::InvalidAction(
            "executable path contains invalid control characters".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn escape_systemd_exec_arg(raw: &str) -> Result<String, MonitorError> {
    validate_no_control_chars(raw)?;
    Ok(raw
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "$$")
        .replace('%', "%%"))
}

pub(crate) fn escape_xml(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use broomie_platform::{LinuxDistro, OsKind};
    use std::sync::Mutex;
    use tempfile::TempDir;

    type RunnerHandler = Box<dyn Fn(&str, &[&str]) -> Result<String, MonitorError> + Send + Sync>;

    struct ScriptedRunner {
        handler: RunnerHandler,
        calls: Mutex<Vec<(String, Vec<String>)>>,
    }

    impl ScriptedRunner {
        fn new<F>(f: F) -> Self
        where
            F: Fn(&str, &[&str]) -> Result<String, MonitorError> + Send + Sync + 'static,
        {
            Self {
                handler: Box::new(f),
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl TimerCommandRunner for ScriptedRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<String, MonitorError> {
            if let Ok(mut g) = self.calls.lock() {
                g.push((
                    program.to_string(),
                    args.iter().map(|s| (*s).to_string()).collect(),
                ));
            }
            (self.handler)(program, args)
        }
    }

    #[test]
    fn timer_status_queries_real_active_state_via_runner_across_oses() {
        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let mut profile = PlatformProfile::detect();

        // Linux: unit file present, `systemctl --user is-active` returns `inactive` -> active == Some(false)
        profile.os = OsKind::Linux(LinuxDistro::Ubuntu);
        let unit_dir = systemd_user_dir(&paths);
        std::fs::create_dir_all(&unit_dir).expect("mkdir systemd");
        std::fs::write(
            unit_dir.join(SYSTEMD_TIMER_NAME),
            "[Timer]\nOnUnitActiveSec=15m\n",
        )
        .expect("write timer");

        let inactive_linux = ScriptedRunner::new(|prog, args| {
            if prog == "systemctl" && args.contains(&"is-active") {
                Err(MonitorError::TimerCommand(
                    "`systemctl --user is-active broomie-radar.timer` exited with 3: inactive"
                        .to_string(),
                ))
            } else {
                Ok(String::new())
            }
        });
        let st_inactive = radar_timer_status_with_runner(&profile, &paths, &inactive_linux);
        assert!(st_inactive.installed);
        assert_eq!(st_inactive.active, Some(false));
        assert_eq!(st_inactive.interval_minutes, Some(15));

        let active_linux = ScriptedRunner::new(|prog, args| {
            if prog == "systemctl" && args.contains(&"is-active") {
                Ok("active".to_string())
            } else if prog == "systemctl" && args.contains(&"show") {
                Ok("LastTriggerUSec=2026-12-06 10:00:00 UTC\nNextElapseUSecRealtime=2026-12-06 10:15:00 UTC\n".to_string())
            } else {
                Ok(String::new())
            }
        });
        let st_active = radar_timer_status_with_runner(&profile, &paths, &active_linux);
        assert!(st_active.installed);
        assert_eq!(st_active.active, Some(true));
        assert_eq!(
            st_active.last_run_at.as_deref(),
            Some("2026-12-06 10:00:00 UTC")
        );

        // macOS: plist present, `launchctl print` reports `state = not running` -> active == Some(false)
        profile.os = OsKind::MacOs {
            version: "15.2".to_string(),
        };
        let plist_path = launchd_plist_path(&paths);
        std::fs::create_dir_all(plist_path.parent().expect("parent")).expect("mkdir launchagents");
        std::fs::write(
            &plist_path,
            "<key>StartInterval</key><integer>1800</integer>",
        )
        .expect("write plist");

        let mac_inactive = ScriptedRunner::new(|prog, args| {
            assert_eq!(prog, "launchctl");
            assert_eq!(args[0], "print");
            Ok("gui/501/com.broomie.radar = {\n\tstate = not running\n}".to_string())
        });
        let mac_st = radar_timer_status_with_runner(&profile, &paths, &mac_inactive);
        assert!(mac_st.installed);
        assert_eq!(mac_st.active, Some(false));

        let mac_active = ScriptedRunner::new(|_, _| {
            Ok("gui/501/com.broomie.radar = {\n\tstate = waiting\n}".to_string())
        });
        assert_eq!(
            radar_timer_status_with_runner(&profile, &paths, &mac_active).active,
            Some(true)
        );

        // Windows: `schtasks /Query /TN BroomieJunkRadar /FO LIST /V` parses Disabled vs Ready
        profile.os = OsKind::Windows {
            build: "26100".to_string(),
        };
        let win_disabled = ScriptedRunner::new(|prog, args| {
            assert_eq!(prog, "schtasks");
            assert!(args.contains(&"/Query"));
            Ok("TaskName: \\BroomieJunkRadar\nStatus: Disabled\nLast Run Time: N/A\nNext Run Time: Disabled\n".to_string())
        });
        let win_st = radar_timer_status_with_runner(&profile, &paths, &win_disabled);
        assert!(win_st.installed);
        assert_eq!(win_st.active, Some(false));
        assert_eq!(win_st.last_run_at, None);
    }

    #[test]
    fn mon21_launchctl_uses_bootstrap_bootout_and_systemd_escapes_dollar() {
        let escaped = escape_systemd_exec_arg("/opt/$APP/bin%v")
            .unwrap_or_else(|e| panic!("escape failed: {e}"));
        assert_eq!(escaped, "/opt/$$APP/bin%%v");

        let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let mut profile = PlatformProfile::detect();
        profile.os = OsKind::MacOs {
            version: "15.2".into(),
        };
        let runner = ScriptedRunner::new(|_, _| Ok(String::new()));
        assert!(
            install_radar_timer(
                15,
                &profile,
                &paths,
                Path::new("/usr/local/bin/broomie"),
                &runner
            )
            .is_ok()
        );
        assert!(uninstall_radar_timer(&profile, &paths, &runner).is_ok());

        let calls = runner
            .calls
            .lock()
            .unwrap_or_else(|e| panic!("lock failed: {e}"));
        assert!(
            calls.iter().any(|(p, args)| p == "launchctl"
                && args.first().map(String::as_str) == Some("bootstrap"))
        );
        assert!(calls.iter().any(
            |(p, args)| p == "launchctl" && args.first().map(String::as_str) == Some("bootout")
        ));
    }

    #[test]
    fn timer_parsers_extract_launchd_timestamps_windows_repeat_and_systemd_suffixes() {
        // systemd suffixes: m/min/h/s/d
        assert_eq!(parse_systemd_interval("OnUnitActiveSec=15m\n"), Some(15));
        assert_eq!(parse_systemd_interval("OnUnitActiveSec=30min\n"), Some(30));
        assert_eq!(parse_systemd_interval("OnUnitActiveSec=2h\n"), Some(120));
        assert_eq!(parse_systemd_interval("OnUnitActiveSec=1d\n"), Some(1440));
        assert_eq!(parse_systemd_interval("OnUnitActiveSec=90s\n"), Some(1));
        assert_eq!(parse_systemd_interval("OnUnitActiveSec=300s\n"), Some(5));
        assert_eq!(parse_systemd_interval("OnUnitActiveSec=30s\n"), Some(1));
        assert_eq!(parse_systemd_interval("OnUnitActiveSec=0s\n"), None);

        // macOS launchctl print timestamps
        let lc_out = "\
gui/501/com.broomie.radar = {
\tstate = waiting
\tlast run = 2026-12-20 09:00:00 +0000
\tnext scheduled = 2026-12-20 09:15:00 +0000
}";
        assert_eq!(
            parse_launchctl_print_timestamps(lc_out),
            (
                Some("2026-12-20 09:00:00 +0000".to_string()),
                Some("2026-12-20 09:15:00 +0000".to_string()),
            )
        );
        assert_eq!(
            parse_launchctl_print_timestamps("last run = (never)\nnext run = 0\n"),
            (None, None)
        );

        // Windows schtasks Repeat: Every:
        let win_out = "\
TaskName: \\BroomieJunkRadar
Status: Ready
Repeat: Every: 0 Hour(s), 15 Minute(s)
Last Run Time: 12/20/2026 9:00:00 AM
Next Run Time: 12/20/2026 9:15:00 AM
";
        assert_eq!(parse_schtasks_repeat_interval_minutes(win_out), Some(15));
        assert_eq!(
            parse_schtasks_repeat_interval_minutes("Repeat: Every: 2 Hour(s), 30 Minute(s)\n"),
            Some(150)
        );
        assert_eq!(
            parse_schtasks_repeat_interval_minutes("Repeat: Every: Disabled\n"),
            None
        );

        // End-to-end through radar_timer_status_with_runner
        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let mut profile = PlatformProfile::detect();
        profile.os = OsKind::MacOs {
            version: "15.2".to_string(),
        };
        let plist_path = launchd_plist_path(&paths);
        std::fs::create_dir_all(plist_path.parent().expect("parent")).expect("mkdir");
        std::fs::write(
            &plist_path,
            "<key>StartInterval</key><integer>900</integer>",
        )
        .expect("write plist");
        let lc_runner = ScriptedRunner::new(|_, _| {
            Ok(
                "state = waiting\nlast run = 2026-12-20 09:00:00\nnext run = 2026-12-20 09:15:00\n"
                    .to_string(),
            )
        });
        let mac_st = radar_timer_status_with_runner(&profile, &paths, &lc_runner);
        assert_eq!(mac_st.last_run_at.as_deref(), Some("2026-12-20 09:00:00"));
        assert_eq!(mac_st.next_run_at.as_deref(), Some("2026-12-20 09:15:00"));

        profile.os = OsKind::Windows {
            build: "26100".to_string(),
        };
        let win_runner = ScriptedRunner::new(move |_, _| Ok(win_out.to_string()));
        let win_st = radar_timer_status_with_runner(&profile, &paths, &win_runner);
        assert_eq!(win_st.interval_minutes, Some(15));
    }
}
