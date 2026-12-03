use std::path::{Path, PathBuf};

use broomie_cleaners::{CleanItem, ProjectActivityStatus, RiskLevel};
use broomie_monitor::{OsTimerCommandRunner, TimerCommandRunner, TimerStatus};
use broomie_platform::{OsKind, PlatformProfile, StandardPaths};

pub use crate::config::{HygieneProfile, default_hygiene_profiles};
use crate::error::BroomieError;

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

/// Renders the `systemd --user` oneshot service unit for an auto-hygiene profile.
pub fn render_systemd_hygiene_service(broomie_bin: &Path, profile_name: &str) -> String {
    let safe_profile = sanitize_profile_name_for_render(profile_name);
    let exe_escaped = escape_systemd_exec_arg(&broomie_bin.to_string_lossy());
    format!(
        "[Unit]\n\
         Description=Broomie Auto-Hygiene ({safe_profile})\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart=\"{exe_escaped}\" hygiene run {safe_profile}\n"
    )
}

/// Renders the `systemd --user` timer unit for an auto-hygiene profile.
pub fn render_systemd_hygiene_timer(profile_name: &str, interval_hours: u64) -> String {
    let safe_profile = sanitize_profile_name_for_render(profile_name);
    let hours = interval_hours.max(1);
    format!(
        "[Unit]\n\
         Description=Periodic Broomie Auto-Hygiene ({safe_profile})\n\
         \n\
         [Timer]\n\
         OnBootSec=10min\n\
         OnUnitActiveSec={hours}h\n\
         Persistent=true\n\
         \n\
         [Install]\n\
         WantedBy=timers.target\n"
    )
}

/// Renders the macOS `launchd` LaunchAgent plist for an auto-hygiene profile.
pub fn render_launchd_hygiene_plist(
    broomie_bin: &Path,
    profile_name: &str,
    interval_hours: u64,
) -> String {
    let safe_profile = sanitize_profile_name_for_render(profile_name);
    let label = launchd_label(&safe_profile);
    let exe_escaped = escape_xml(&broomie_bin.to_string_lossy());
    let seconds = interval_hours.max(1).saturating_mul(3600);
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
           </array>\n\
           <key>StartInterval</key>\n\
           <integer>{seconds}</integer>\n\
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
    let safe_profile = sanitize_profile_name_for_render(profile_name);
    let task_name = windows_task_name(&safe_profile);
    let exe_clean = strip_control_chars(&broomie_bin.to_string_lossy()).replace('"', "");
    let task_cmd = format!("\"{exe_clean}\" hygiene run {safe_profile}");
    let hours = interval_hours.max(1);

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
        let days = (hours / 24).clamp(1, 365);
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
    validate_hygiene_profile_name(profile_name)?;
    validate_exe_path(exe_path)?;
    let hours = interval_hours.max(1);
    let interval_minutes = Some(hours.saturating_mul(60));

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
                render_systemd_hygiene_timer(profile_name, hours),
            )?;

            runner.run("systemctl", &["--user", "daemon-reload"])?;
            runner.run("systemctl", &["--user", "enable", "--now", &timer_name])?;

            Ok(TimerStatus {
                installed: true,
                backend: "systemd-user".to_string(),
                unit_path: Some(timer_path),
                interval_minutes,
                detail: format!("Installed and enabled {timer_name} every {hours}h"),
            })
        }
        OsKind::MacOs { .. } => {
            let plist_path = launchd_plist_path(paths, profile_name);
            if let Some(parent) = plist_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(
                &plist_path,
                render_launchd_hygiene_plist(exe_path, profile_name, hours),
            )?;
            let plist_str = plist_path.to_string_lossy().into_owned();
            runner.run("launchctl", &["load", "-w", &plist_str])?;

            Ok(TimerStatus {
                installed: true,
                backend: "launchd".to_string(),
                unit_path: Some(plist_path),
                interval_minutes,
                detail: format!(
                    "Installed LaunchAgent {} every {hours}h",
                    launchd_label(profile_name)
                ),
            })
        }
        OsKind::Windows { .. } => {
            if exe_path.to_string_lossy().contains('"') {
                return Err(BroomieError::Other(
                    "executable path cannot contain double quotes".to_string(),
                ));
            }
            let args_owned = render_schtasks_hygiene_args(exe_path, profile_name, hours);
            let args_ref: Vec<&str> = args_owned.iter().map(String::as_str).collect();
            runner.run("schtasks", &args_ref)?;

            Ok(TimerStatus {
                installed: true,
                backend: "windows-task-scheduler".to_string(),
                unit_path: None,
                interval_minutes,
                detail: format!(
                    "Scheduled task {} every {hours}h",
                    windows_task_name(profile_name)
                ),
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
            })
        }
        OsKind::MacOs { .. } => {
            let plist_path = launchd_plist_path(paths, profile_name);
            let plist_str = plist_path.to_string_lossy().into_owned();
            if let Err(err) = runner.run("launchctl", &["unload", "-w", &plist_str]) {
                tracing::debug!(%err, "launchctl unload returned error during hygiene uninstall");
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

fn parse_launchd_hygiene_interval_minutes(content: &str) -> Option<u64> {
    let idx = content.find("<key>StartInterval</key>")?;
    let rest = &content[idx + "<key>StartInterval</key>".len()..];
    let open = rest.find("<integer>")?;
    let after_open = &rest[open + "<integer>".len()..];
    let close = after_open.find("</integer>")?;
    let secs = after_open[..close].trim().parse::<u64>().ok()?;
    Some((secs / 60).max(1))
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
    validate_hygiene_profile_name(profile_name)?;

    match &profile.os {
        OsKind::Linux(_) => {
            let timer_path = systemd_user_dir(paths).join(systemd_timer_name(profile_name));
            if timer_path.is_file() {
                let interval = std::fs::read_to_string(&timer_path)
                    .ok()
                    .and_then(|c| parse_systemd_hygiene_interval_minutes(&c));
                Ok(TimerStatus {
                    installed: true,
                    backend: "systemd-user".to_string(),
                    unit_path: Some(timer_path),
                    interval_minutes: interval,
                    detail: format!("systemd --user hygiene timer `{profile_name}` installed"),
                })
            } else {
                Ok(TimerStatus {
                    installed: false,
                    backend: "systemd-user".to_string(),
                    unit_path: Some(timer_path),
                    interval_minutes: None,
                    detail: format!("systemd --user hygiene timer `{profile_name}` not installed"),
                })
            }
        }
        OsKind::MacOs { .. } => {
            let plist_path = launchd_plist_path(paths, profile_name);
            if plist_path.is_file() {
                let interval = std::fs::read_to_string(&plist_path)
                    .ok()
                    .and_then(|c| parse_launchd_hygiene_interval_minutes(&c));
                Ok(TimerStatus {
                    installed: true,
                    backend: "launchd".to_string(),
                    unit_path: Some(plist_path),
                    interval_minutes: interval,
                    detail: format!("LaunchAgent {} installed", launchd_label(profile_name)),
                })
            } else {
                Ok(TimerStatus {
                    installed: false,
                    backend: "launchd".to_string(),
                    unit_path: Some(plist_path),
                    interval_minutes: None,
                    detail: format!("LaunchAgent {} not installed", launchd_label(profile_name)),
                })
            }
        }
        OsKind::Windows { .. } => {
            let task_name = windows_task_name(profile_name);
            #[cfg(target_os = "windows")]
            {
                if let Ok(out) = runner.run("schtasks", &["/Query", "/TN", &task_name]) {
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
                    });
                }
            }
            let _ = runner;
            Ok(TimerStatus {
                installed: false,
                backend: "windows-task-scheduler".to_string(),
                unit_path: None,
                interval_minutes: None,
                detail: format!(
                    "Scheduled task {task_name} not installed (verify with `schtasks /Query /TN {task_name}`)"
                ),
            })
        }
    }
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
}
