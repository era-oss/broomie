use std::path::{Path, PathBuf};
use std::process::Command;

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
        let output = Command::new(program).args(args).output()?;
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

/// Inspects unit/plist presence to report current [`TimerStatus`] without mutating OS state.
pub fn radar_timer_status(profile: &PlatformProfile, paths: &StandardPaths) -> TimerStatus {
    match &profile.os {
        OsKind::Linux(_) => {
            let timer_path = systemd_user_dir(paths).join(SYSTEMD_TIMER_NAME);
            if timer_path.is_file() {
                let interval = std::fs::read_to_string(&timer_path)
                    .ok()
                    .and_then(|c| parse_systemd_interval(&c));
                TimerStatus {
                    installed: true,
                    backend: "systemd-user".to_string(),
                    unit_path: Some(timer_path),
                    interval_minutes: interval,
                    detail: "systemd --user timer unit present".to_string(),
                    active: Some(true),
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
                TimerStatus {
                    installed: true,
                    backend: "launchd".to_string(),
                    unit_path: Some(plist_path),
                    interval_minutes: interval,
                    detail: "LaunchAgent plist present".to_string(),
                    active: Some(true),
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
            #[cfg(target_os = "windows")]
            {
                if let Ok(out) =
                    OsTimerCommandRunner.run("schtasks", &["/Query", "/TN", WINDOWS_TASK_NAME])
                {
                    return TimerStatus {
                        installed: true,
                        backend: "windows-task-scheduler".to_string(),
                        unit_path: None,
                        interval_minutes: None,
                        detail: if out.is_empty() {
                            format!("Scheduled task {WINDOWS_TASK_NAME} present")
                        } else {
                            out.lines()
                                .next()
                                .unwrap_or("Scheduled task present")
                                .to_string()
                        },
                        active: Some(true),
                        ..TimerStatus::default()
                    };
                }
            }
            TimerStatus {
                installed: false,
                backend: "windows-task-scheduler".to_string(),
                unit_path: None,
                interval_minutes: None,
                detail:
                    "Use `schtasks /Query /TN BroomieJunkRadar` to verify scheduled task status"
                        .to_string(),
                active: Some(false),
                ..TimerStatus::default()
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
    runner.run("launchctl", &["load", "-w", &plist_str])?;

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
    if let Err(err) = runner.run("launchctl", &["unload", "-w", &plist_str]) {
        tracing::debug!(%err, "launchctl unload returned error during uninstall");
    }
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
            let num_str = val.trim().trim_end_matches("min").trim_end_matches('m');
            if let Ok(mins) = num_str.parse::<u64>() {
                return Some(mins);
            }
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
        .replace('%', "%%"))
}

pub(crate) fn escape_xml(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
