//! Opt-in Sentinel Trash-Watcher daemon for detecting uninstalled or trashed apps.
//!
//! **Safety invariant:** Sentinel is strictly opt-in and **never** auto-deletes
//! or auto-trashes any user files. It only watches application install, launcher,
//! and Trash directories, classifies removal/trash events into [`SentinelCandidate`]
//! reports for the caller, and sends best-effort desktop notifications.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use broomie_platform::StandardPaths;
use notify::event::{ModifyKind, RemoveKind, RenameMode};
use notify::{EventKind, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::MonitorError;
use crate::junk_radar::timer::{
    current_launchd_gui_domain_target, escape_systemd_exec_arg, escape_xml, install_launchd_agent,
    parse_launchctl_print_result, parse_schtasks_query_output, parse_systemd_is_active_result,
    systemd_user_dir, uninstall_launchd_agent, validate_no_control_chars,
};
use crate::junk_radar::{OsTimerCommandRunner, TimerCommandRunner};

const DEDUPE_COOLDOWN: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(200);
const MAX_QUEUED_FS_EVENTS: usize = 512;
const NOTIFICATION_TIMEOUT: Duration = Duration::from_secs(5);

const SYSTEMD_SENTINEL_SERVICE: &str = "broomie-sentinel.service";
const LAUNCHD_SENTINEL_LABEL: &str = "com.broomie.sentinel";
const WINDOWS_SENTINEL_TASK: &str = "BroomieSentinel";

/// Classification of how an application removal or trashing was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SentinelTriggerKind {
    /// An application bundle or program directory was removed outside Trash.
    AppRemoved,
    /// An application bundle, desktop entry, or program directory was moved into Trash.
    AppTrashed,
    /// A launcher shortcut (`.desktop` or `.lnk`) was removed.
    DesktopEntryRemoved,
}

/// Candidate application removal/trash event emitted by Sentinel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentinelCandidate {
    /// Human-readable application name inferred from the trigger filename.
    pub app_name: String,
    /// Filesystem path associated with the observed event.
    pub trigger_path: PathBuf,
    /// How the application removal/trash was detected.
    pub trigger_kind: SentinelTriggerKind,
}

/// Current configuration and background-service status for Sentinel.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentinelStatus {
    /// Existing watch directories active on this host.
    pub watch_paths: Vec<PathBuf>,
    /// Whether the opt-in background service is installed.
    pub service_installed: bool,
    /// OS service backend (`"systemd-user"`, `"launchd"`, or `"windows-task-scheduler"`).
    pub backend: String,
    /// Path to generated unit/plist file, if applicable.
    pub unit_path: Option<PathBuf>,
    /// Human-readable status summary.
    pub detail: String,
    /// Whether the Sentinel background service is currently active/enabled in the OS scheduler.
    #[serde(default)]
    pub active: Option<bool>,
}

#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SentinelOs {
    Linux,
    MacOs,
    Windows,
}

fn current_os() -> SentinelOs {
    #[cfg(target_os = "macos")]
    {
        SentinelOs::MacOs
    }
    #[cfg(target_os = "windows")]
    {
        SentinelOs::Windows
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        SentinelOs::Linux
    }
}

/// Returns the default directories Sentinel watches for the current OS.
pub fn default_sentinel_watch_paths(paths: &StandardPaths) -> Vec<PathBuf> {
    default_sentinel_watch_paths_for_os(current_os(), paths)
}

fn default_sentinel_watch_paths_for_os(os: SentinelOs, paths: &StandardPaths) -> Vec<PathBuf> {
    match os {
        SentinelOs::MacOs => vec![
            PathBuf::from("/Applications"),
            paths.home.join("Applications"),
            paths.home.join(".Trash"),
        ],
        SentinelOs::Linux => vec![
            PathBuf::from("/usr/share/applications"),
            paths.home.join(".local/share/applications"),
            paths.home.join(".local/share/Trash/files"),
        ],
        SentinelOs::Windows => vec![
            paths.home.join("AppData/Local/Programs"),
            paths
                .home
                .join("AppData/Roaming/Microsoft/Windows/Start Menu/Programs"),
            PathBuf::from(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs"),
        ],
    }
}

/// Filters [`default_sentinel_watch_paths`] to paths that currently exist as directories.
pub fn existing_sentinel_watch_paths(paths: &StandardPaths) -> Vec<PathBuf> {
    default_sentinel_watch_paths(paths)
        .into_iter()
        .filter(|p| p.is_dir())
        .collect()
}

/// Pure, deterministic classifier for filesystem events observed in Sentinel watch directories.
///
/// Path inspection normalizes both `/` and `\` separators so macOS, Linux, and Windows
/// path styles classify identically across all platforms.
///
/// For Linux `.desktop` files, reverse-DNS stems of at least three dot-separated segments
/// starting with a lowercase 2–4 letter TLD segment (such as `com.slack.Slack` or
/// `org.gnome.Calculator`) are normalized to their final segment (`Slack`, `Calculator`)
/// when that segment begins with an alphabetic character.
pub fn classify_sentinel_fs_event(
    event_kind: &EventKind,
    paths: &[PathBuf],
) -> Option<SentinelCandidate> {
    match event_kind {
        EventKind::Remove(_) | EventKind::Modify(ModifyKind::Name(RenameMode::From)) => paths
            .iter()
            .find_map(|p| classify_removal_path(p, event_kind)),
        EventKind::Create(_) | EventKind::Modify(ModifyKind::Name(RenameMode::To)) => {
            paths.iter().find_map(|p| classify_trash_path(p))
        }
        EventKind::Modify(ModifyKind::Name(RenameMode::Any)) => {
            if let Some(trashed) = paths.iter().find_map(|p| classify_trash_path(p)) {
                return Some(trashed);
            }
            // macOS FSEvents and Windows ReadDirectoryChangesW frequently emit `RenameMode::Any`
            // with a single path when an app bundle/entry is moved out or unlinked. Only classify
            // as a removal if the path is no longer present on disk so new installs are never flagged.
            paths
                .iter()
                .filter(|p| !p.exists())
                .find_map(|p| classify_removal_path(p, event_kind))
        }
        EventKind::Modify(ModifyKind::Name(RenameMode::Both)) => {
            if let Some(trashed) = paths.iter().rev().find_map(|p| classify_trash_path(p)) {
                return Some(trashed);
            }
            if paths.len() >= 2
                && let Some(from) = paths.first()
                && let Some(to) = paths.get(1)
                && !is_in_install_dir(to)
            {
                return classify_removal_path(from, event_kind);
            }
            None
        }
        _ => None,
    }
}

fn split_path_components(raw: &str) -> Vec<&str> {
    raw.split(['/', '\\'])
        .filter(|part| !part.is_empty() && *part != ".")
        .collect()
}

fn ends_with_ascii_ci(haystack: &str, suffix: &str) -> bool {
    haystack.len() >= suffix.len()
        && haystack.is_char_boundary(haystack.len() - suffix.len())
        && haystack[haystack.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

fn is_noise_file_name(name: &str) -> bool {
    if name.is_empty()
        || name.starts_with('.')
        || name.ends_with('~')
        || (name.starts_with('#') && name.ends_with('#'))
    {
        return true;
    }

    if let Some((_, ext)) = name.rsplit_once('.') {
        return ext.eq_ignore_ascii_case("tmp")
            || ext.eq_ignore_ascii_case("swp")
            || ext.eq_ignore_ascii_case("swo")
            || ext.eq_ignore_ascii_case("part")
            || ext.eq_ignore_ascii_case("crdownload")
            || ext.eq_ignore_ascii_case("trashinfo")
            || ext.eq_ignore_ascii_case("bak")
            || ext.eq_ignore_ascii_case("lock");
    }

    false
}

fn split_stem_and_ext(file_name: &str) -> (&str, Option<&str>) {
    match file_name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => (stem, Some(ext)),
        _ => (file_name, None),
    }
}

/// Normalizes reverse-DNS `.desktop` stems (e.g. `com.slack.Slack` -> `Slack`)
/// while preserving plain stems (e.g. `firefox`, `google-chrome`) and versioned names.
fn normalize_desktop_app_name(stem: &str) -> String {
    let segments: Vec<&str> = stem.split('.').collect();
    if segments.len() >= 3
        && let Some(first) = segments.first()
        && let Some(last) = segments.last()
        && (2..=4).contains(&first.len())
        && first.bytes().all(|b| b.is_ascii_lowercase())
        && segments.iter().all(|s| !s.is_empty())
        && last.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
    {
        return (*last).to_string();
    }
    stem.to_string()
}

fn is_in_trash(ancestors: &[&str]) -> bool {
    ancestors.contains(&".Trash")
        || ancestors
            .windows(2)
            .any(|w| w[0] == "Trash" && w[1] == "files")
}

fn is_in_applications_dir(ancestors: &[&str]) -> bool {
    ancestors.contains(&"applications")
}

fn is_in_start_menu_programs(ancestors: &[&str]) -> bool {
    ancestors
        .windows(2)
        .any(|w| w[0].eq_ignore_ascii_case("Start Menu") && w[1].eq_ignore_ascii_case("Programs"))
}

fn is_in_local_programs(ancestors: &[&str]) -> bool {
    ancestors.len() >= 2
        && ancestors[ancestors.len() - 2].eq_ignore_ascii_case("Local")
        && ancestors[ancestors.len() - 1].eq_ignore_ascii_case("Programs")
}

fn is_in_macos_applications(ancestors: &[&str]) -> bool {
    ancestors.contains(&"Applications") && !ancestors.iter().any(|c| ends_with_ascii_ci(c, ".app"))
}

fn is_in_install_dir(path: &Path) -> bool {
    let lossy = path.to_string_lossy();
    let parts = split_path_components(&lossy);
    if parts.len() < 2 {
        return false;
    }
    let ancestors = &parts[..parts.len() - 1];
    is_in_macos_applications(ancestors)
        || is_in_applications_dir(ancestors)
        || is_in_start_menu_programs(ancestors)
        || is_in_local_programs(ancestors)
}

fn classify_trash_path(path: &Path) -> Option<SentinelCandidate> {
    let lossy = path.to_string_lossy();
    let parts = split_path_components(&lossy);
    if parts.len() < 2 {
        return None;
    }
    let file_name = *parts.last()?;
    let ancestors = &parts[..parts.len() - 1];

    if !is_in_trash(ancestors)
        || is_noise_file_name(file_name)
        || ancestors.iter().any(|c| ends_with_ascii_ci(c, ".app"))
    {
        return None;
    }

    let (stem, ext) = split_stem_and_ext(file_name);
    let app_name = if let Some(ext) = ext {
        if ext.eq_ignore_ascii_case("app")
            || ext.eq_ignore_ascii_case("lnk")
            || ext.eq_ignore_ascii_case("appimage")
        {
            stem.to_string()
        } else if ext.eq_ignore_ascii_case("desktop") {
            normalize_desktop_app_name(stem)
        } else if path.is_dir() && path.join("Contents").join("Info.plist").is_file() {
            file_name.to_string()
        } else {
            return None;
        }
    } else if path.is_dir() && path.join("Contents").join("Info.plist").is_file() {
        file_name.to_string()
    } else {
        return None;
    };

    Some(SentinelCandidate {
        app_name,
        trigger_path: path.to_path_buf(),
        trigger_kind: SentinelTriggerKind::AppTrashed,
    })
}

fn classify_removal_path(path: &Path, event_kind: &EventKind) -> Option<SentinelCandidate> {
    let lossy = path.to_string_lossy();
    let parts = split_path_components(&lossy);
    if parts.len() < 2 {
        return None;
    }
    let file_name = *parts.last()?;
    let ancestors = &parts[..parts.len() - 1];

    if is_in_trash(ancestors) || is_noise_file_name(file_name) {
        return None;
    }

    let (stem, ext) = split_stem_and_ext(file_name);

    if let Some(ext) = ext {
        if ext.eq_ignore_ascii_case("app")
            && !ancestors.iter().any(|c| ends_with_ascii_ci(c, ".app"))
        {
            return Some(SentinelCandidate {
                app_name: stem.to_string(),
                trigger_path: path.to_path_buf(),
                trigger_kind: SentinelTriggerKind::AppRemoved,
            });
        }
        if ext.eq_ignore_ascii_case("desktop") && is_in_applications_dir(ancestors) {
            return Some(SentinelCandidate {
                app_name: normalize_desktop_app_name(stem),
                trigger_path: path.to_path_buf(),
                trigger_kind: SentinelTriggerKind::DesktopEntryRemoved,
            });
        }
        if ext.eq_ignore_ascii_case("lnk") && is_in_start_menu_programs(ancestors) {
            return Some(SentinelCandidate {
                app_name: stem.to_string(),
                trigger_path: path.to_path_buf(),
                trigger_kind: SentinelTriggerKind::DesktopEntryRemoved,
            });
        }
    }

    let is_ignored_local_file = ext.is_some_and(|e| {
        e.eq_ignore_ascii_case("exe")
            || e.eq_ignore_ascii_case("msi")
            || e.eq_ignore_ascii_case("dll")
            || e.eq_ignore_ascii_case("lnk")
            || e.eq_ignore_ascii_case("desktop")
            || e.eq_ignore_ascii_case("ini")
            || e.eq_ignore_ascii_case("log")
            || e.eq_ignore_ascii_case("txt")
            || e.eq_ignore_ascii_case("json")
            || e.eq_ignore_ascii_case("xml")
    });
    if is_in_local_programs(ancestors)
        && !matches!(event_kind, EventKind::Remove(RemoveKind::File))
        && matches!(
            event_kind,
            EventKind::Remove(RemoveKind::Folder | RemoveKind::Any | RemoveKind::Other)
                | EventKind::Modify(ModifyKind::Name(
                    RenameMode::From | RenameMode::Both | RenameMode::Any
                ))
        )
        && !is_ignored_local_file
    {
        return Some(SentinelCandidate {
            app_name: file_name.to_string(),
            trigger_path: path.to_path_buf(),
            trigger_kind: SentinelTriggerKind::AppRemoved,
        });
    }

    None
}

fn watch_mode_for_dir(dir: &Path) -> RecursiveMode {
    let lossy = dir.to_string_lossy();
    let parts = split_path_components(&lossy);
    let is_trash_root = parts.last().is_some_and(|&c| c == ".Trash")
        || parts
            .windows(2)
            .last()
            .is_some_and(|w| w[0] == "Trash" && w[1] == "files");
    let is_local_programs = is_in_local_programs(&parts);
    let is_macos_apps_root = parts.last().is_some_and(|&c| c == "Applications");
    if is_trash_root || is_local_programs || is_macos_apps_root {
        RecursiveMode::NonRecursive
    } else {
        RecursiveMode::Recursive
    }
}
///
/// Returns `true` if the OS notification command exited with status 0, or `false`
/// on failure/headless systems. Never panics or returns an error.
pub fn send_sentinel_notification(title: &str, body: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        run_notification_command(
            "notify-send",
            &["--app-name=Broomie", "--", title, body],
            &[],
            NOTIFICATION_TIMEOUT,
        )
    }
    #[cfg(target_os = "macos")]
    {
        run_notification_command(
            "osascript",
            &[
                "-e",
                "on run argv",
                "-e",
                "display notification (item 2 of argv) with title (item 1 of argv)",
                "-e",
                "end run",
                "--",
                title,
                body,
            ],
            &[],
            NOTIFICATION_TIMEOUT,
        )
    }
    #[cfg(target_os = "windows")]
    {
        const PS_BALLOON_SCRIPT: &str = "\
            Add-Type -AssemblyName System.Windows.Forms; \
            $n = New-Object System.Windows.Forms.NotifyIcon; \
            $n.Icon = [System.Drawing.SystemIcons]::Information; \
            $n.BalloonTipTitle = $env:BROOMIE_NOTIFY_TITLE; \
            $n.BalloonTipText = $env:BROOMIE_NOTIFY_BODY; \
            $n.Visible = $true; \
            $n.ShowBalloonTip(5000); \
            Start-Sleep -Milliseconds 200; \
            $n.Dispose()";
        run_notification_command(
            "powershell",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                PS_BALLOON_SCRIPT,
            ],
            &[
                ("BROOMIE_NOTIFY_TITLE", title),
                ("BROOMIE_NOTIFY_BODY", body),
            ],
            NOTIFICATION_TIMEOUT,
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (title, body);
        false
    }
}

fn run_notification_command(
    program: &str,
    args: &[&str],
    envs: &[(&str, &str)],
    timeout: Duration,
) -> bool {
    if timeout.is_zero() {
        return false;
    }

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (k, v) in envs {
        cmd.env(k, v);
    }

    let Ok(mut child) = cmd.spawn() else {
        return false;
    };

    let deadline = Instant::now() + timeout;
    let mut poll_step = Duration::from_millis(2);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    crate::cmd::kill_and_reap_bounded(child, Duration::from_millis(200));
                    return false;
                }
                std::thread::sleep(deadline.saturating_duration_since(now).min(poll_step));
                poll_step = (poll_step * 2).min(Duration::from_millis(20));
            }
            Err(_) => {
                crate::cmd::kill_and_reap_bounded(child, Duration::from_millis(200));
                return false;
            }
        }
    }
}

struct SentinelEventQueue {
    events: VecDeque<notify::Result<notify::Event>>,
    cancelled: bool,
}

struct AbortJoinHandleGuard(Option<tokio::task::JoinHandle<()>>);

impl Drop for AbortJoinHandleGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// Runs the blocking Sentinel filesystem watcher loop until `cancel` is triggered.
///
/// Watches each existing directory in `watch_paths` with [`RecursiveMode::NonRecursive`]
/// for Trash, `Local\Programs`, and macOS `Applications` roots, deduplicates bursts for the
/// same `(app_name.to_lowercase(), trigger_kind)` within a 10-second cooldown window, and
/// invokes `on_candidate` for each unique candidate.
pub fn run_sentinel_watcher<F>(
    watch_paths: &[PathBuf],
    cancel: &CancellationToken,
    on_candidate: F,
) -> Result<(), MonitorError>
where
    F: FnMut(SentinelCandidate),
{
    run_sentinel_watcher_with_ready(watch_paths, cancel, || {}, on_candidate)
}

/// Variant of [`run_sentinel_watcher`] that invokes `on_ready` immediately after all OS
/// directory watches have been registered and before waiting for filesystem events.
pub fn run_sentinel_watcher_with_ready<F, R>(
    watch_paths: &[PathBuf],
    cancel: &CancellationToken,
    on_ready: R,
    mut on_candidate: F,
) -> Result<(), MonitorError>
where
    F: FnMut(SentinelCandidate),
    R: FnOnce(),
{
    if cancel.is_cancelled() {
        return Ok(());
    }

    let existing_dirs: Vec<&PathBuf> = watch_paths.iter().filter(|p| p.is_dir()).collect();
    if existing_dirs.is_empty() {
        return Err(MonitorError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no watchable sentinel directories found",
        )));
    }

    let queue = Arc::new((
        Mutex::new(SentinelEventQueue {
            events: VecDeque::new(),
            cancelled: false,
        }),
        Condvar::new(),
    ));
    let queue_tx = Arc::clone(&queue);
    let mut watcher = notify::recommended_watcher(move |res| {
        if let Ok(mut guard) = queue_tx.0.lock() {
            if guard.cancelled {
                return;
            }
            if guard.events.len() >= MAX_QUEUED_FS_EVENTS {
                guard.events.pop_front();
            }
            guard.events.push_back(res);
            queue_tx.1.notify_one();
        }
    })?;

    let mut watched_count = 0usize;
    for dir in existing_dirs {
        let mode = watch_mode_for_dir(dir);
        if let Err(err) = watcher.watch(dir, mode) {
            tracing::warn!(path = %dir.display(), %err, "failed to watch sentinel directory");
        } else {
            watched_count += 1;
        }
    }

    if watched_count == 0 {
        return Err(MonitorError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no watchable sentinel directories found",
        )));
    }

    on_ready();

    // Wake the condvar immediately when `cancel` fires if a Tokio runtime is available,
    // avoiding 5 Hz idle polling in daemon/CLI deployments.
    let mut has_async_cancel_bridge = false;
    let _cancel_bridge = if let Ok(handle) = tokio::runtime::Handle::try_current() {
        has_async_cancel_bridge = true;
        let cancel_clone = cancel.clone();
        let queue_cancel = Arc::clone(&queue);
        AbortJoinHandleGuard(Some(handle.spawn(async move {
            cancel_clone.cancelled().await;
            if let Ok(mut guard) = queue_cancel.0.lock() {
                guard.cancelled = true;
            }
            queue_cancel.1.notify_all();
        })))
    } else {
        AbortJoinHandleGuard(None)
    };

    let mut last_seen: HashMap<(String, SentinelTriggerKind), Instant> = HashMap::new();

    loop {
        if cancel.is_cancelled() {
            break;
        }

        let next_event = {
            let mut guard = match queue.0.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            while guard.events.is_empty() && !guard.cancelled && !cancel.is_cancelled() {
                if has_async_cancel_bridge {
                    guard = match queue.1.wait(guard) {
                        Ok(g) => g,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                } else {
                    let (g, _) = match queue.1.wait_timeout(guard, POLL_INTERVAL) {
                        Ok(pair) => pair,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    guard = g;
                    break;
                }
            }
            if guard.cancelled || cancel.is_cancelled() {
                break;
            }
            guard.events.pop_front()
        };

        let Some(event_res) = next_event else {
            continue;
        };

        match event_res {
            Ok(event) => {
                if let Some(candidate) = classify_sentinel_fs_event(&event.kind, &event.paths) {
                    let key = (candidate.app_name.to_lowercase(), candidate.trigger_kind);
                    let now = Instant::now();
                    let is_duplicate = last_seen
                        .get(&key)
                        .is_some_and(|prev| now.duration_since(*prev) < DEDUPE_COOLDOWN);
                    if !is_duplicate {
                        if last_seen.len() > 256 {
                            last_seen.retain(|_, ts| now.duration_since(*ts) < DEDUPE_COOLDOWN);
                        }
                        last_seen.insert(key, now);
                        on_candidate(candidate);
                    }
                }
            }
            Err(err) => {
                tracing::debug!(%err, "sentinel watcher received filesystem error event");
            }
        }
    }

    Ok(())
}

/// Inspects unit/plist/task state to report current [`SentinelStatus`] without mutating OS state.
pub fn sentinel_service_status(paths: &StandardPaths) -> SentinelStatus {
    sentinel_service_status_for_os_with_runner(current_os(), paths, Some(&OsTimerCommandRunner))
}

/// Inspects unit/plist/task state using a caller-supplied [`TimerCommandRunner`].
pub fn sentinel_service_status_with_runner(
    paths: &StandardPaths,
    runner: &dyn TimerCommandRunner,
) -> SentinelStatus {
    sentinel_service_status_for_os_with_runner(current_os(), paths, Some(runner))
}

/// Installs the opt-in Sentinel background service (`broomie sentinel run`).
pub fn install_sentinel_service(
    paths: &StandardPaths,
    exe_path: &Path,
    runner: &dyn TimerCommandRunner,
) -> Result<SentinelStatus, MonitorError> {
    install_sentinel_service_for_os(current_os(), paths, exe_path, runner)
}

/// Uninstalls the opt-in Sentinel background service and cleans up any generated unit/plist file.
pub fn uninstall_sentinel_service(
    paths: &StandardPaths,
    runner: &dyn TimerCommandRunner,
) -> Result<SentinelStatus, MonitorError> {
    uninstall_sentinel_service_for_os(current_os(), paths, runner)
}

fn launchd_sentinel_plist_path(paths: &StandardPaths) -> PathBuf {
    paths
        .home
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LAUNCHD_SENTINEL_LABEL}.plist"))
}

#[cfg_attr(not(test), allow(dead_code))]
fn sentinel_service_status_for_os(os: SentinelOs, paths: &StandardPaths) -> SentinelStatus {
    sentinel_service_status_for_os_with_runner(os, paths, None)
}

fn sentinel_service_status_for_os_with_runner(
    os: SentinelOs,
    paths: &StandardPaths,
    runner: Option<&dyn TimerCommandRunner>,
) -> SentinelStatus {
    let watch_paths = existing_sentinel_watch_paths(paths);
    match os {
        SentinelOs::Linux => {
            let service_path = systemd_user_dir(paths).join(SYSTEMD_SENTINEL_SERVICE);
            let installed = service_path.is_file();
            let active = if installed {
                runner.and_then(|r| {
                    parse_systemd_is_active_result(r.run(
                        "systemctl",
                        &["--user", "is-active", SYSTEMD_SENTINEL_SERVICE],
                    ))
                })
            } else {
                Some(false)
            };
            let detail = if installed {
                match active {
                    Some(true) => "systemd --user sentinel service active".to_string(),
                    Some(false) => {
                        "systemd --user sentinel service installed (inactive)".to_string()
                    }
                    None => "systemd --user sentinel service unit present".to_string(),
                }
            } else {
                "systemd --user sentinel service not installed".to_string()
            };
            SentinelStatus {
                watch_paths,
                service_installed: installed,
                backend: "systemd-user".to_string(),
                unit_path: Some(service_path),
                detail,
                active,
            }
        }
        SentinelOs::MacOs => {
            let plist_path = launchd_sentinel_plist_path(paths);
            let installed = plist_path.is_file();
            let active = if installed {
                let target = current_launchd_gui_domain_target(LAUNCHD_SENTINEL_LABEL);
                runner.and_then(|r| {
                    parse_launchctl_print_result(r.run("launchctl", &["print", &target]))
                })
            } else {
                Some(false)
            };
            let detail = if installed {
                match active {
                    Some(true) => "LaunchAgent sentinel plist loaded and active".to_string(),
                    Some(false) => "LaunchAgent sentinel plist present (not loaded)".to_string(),
                    None => "LaunchAgent sentinel plist present".to_string(),
                }
            } else {
                "LaunchAgent sentinel plist not installed".to_string()
            };
            SentinelStatus {
                watch_paths,
                service_installed: installed,
                backend: "launchd".to_string(),
                unit_path: Some(plist_path),
                detail,
                active,
            }
        }
        SentinelOs::Windows => {
            if let Some(cmd_runner) = runner
                && let Ok(out) = cmd_runner.run(
                    "schtasks",
                    &["/Query", "/TN", WINDOWS_SENTINEL_TASK, "/FO", "LIST", "/V"],
                )
            {
                let (active, _, _) = parse_schtasks_query_output(&out);
                let detail = out
                    .lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| format!("Scheduled task {WINDOWS_SENTINEL_TASK} present"));
                return SentinelStatus {
                    watch_paths,
                    service_installed: true,
                    backend: "windows-task-scheduler".to_string(),
                    unit_path: None,
                    detail,
                    active,
                };
            }
            SentinelStatus {
                watch_paths,
                service_installed: false,
                backend: "windows-task-scheduler".to_string(),
                unit_path: None,
                detail: format!(
                    "Use `schtasks /Query /TN {WINDOWS_SENTINEL_TASK}` to verify scheduled task status"
                ),
                active: Some(false),
            }
        }
    }
}

fn install_sentinel_service_for_os(
    os: SentinelOs,
    paths: &StandardPaths,
    exe_path: &Path,
    runner: &dyn TimerCommandRunner,
) -> Result<SentinelStatus, MonitorError> {
    let watch_paths = existing_sentinel_watch_paths(paths);
    match os {
        SentinelOs::Linux => {
            let unit_dir = systemd_user_dir(paths);
            std::fs::create_dir_all(&unit_dir)?;
            let service_path = unit_dir.join(SYSTEMD_SENTINEL_SERVICE);

            let exe_escaped = escape_systemd_exec_arg(&exe_path.to_string_lossy())?;
            let service_content = format!(
                "[Unit]\n\
                 Description=Broomie Sentinel Trash-Watcher (Read-Only Notifications)\n\
                 \n\
                 [Service]\n\
                 ExecStart=\"{exe_escaped}\" sentinel run\n\
                 Restart=on-failure\n\
                 RestartSec=5\n\
                 \n\
                 [Install]\n\
                 WantedBy=default.target\n"
            );
            std::fs::write(&service_path, service_content)?;

            runner.run("systemctl", &["--user", "daemon-reload"])?;
            runner.run(
                "systemctl",
                &["--user", "enable", "--now", SYSTEMD_SENTINEL_SERVICE],
            )?;

            Ok(SentinelStatus {
                watch_paths,
                service_installed: true,
                backend: "systemd-user".to_string(),
                unit_path: Some(service_path),
                detail: format!("Installed and enabled {SYSTEMD_SENTINEL_SERVICE}"),
                active: Some(true),
            })
        }
        SentinelOs::MacOs => {
            let plist_path = launchd_sentinel_plist_path(paths);
            if let Some(parent) = plist_path.parent() {
                std::fs::create_dir_all(parent)?;
            }

            let exe_raw = exe_path.to_string_lossy();
            validate_no_control_chars(&exe_raw)?;
            let exe_escaped = escape_xml(&exe_raw);
            let plist_content = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                 <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
                 <plist version=\"1.0\">\n\
                 <dict>\n\
                   <key>Label</key>\n\
                   <string>{LAUNCHD_SENTINEL_LABEL}</string>\n\
                   <key>ProgramArguments</key>\n\
                   <array>\n\
                     <string>{exe_escaped}</string>\n\
                     <string>sentinel</string>\n\
                     <string>run</string>\n\
                   </array>\n\
                   <key>KeepAlive</key>\n\
                   <true/>\n\
                   <key>RunAtLoad</key>\n\
                   <true/>\n\
                 </dict>\n\
                 </plist>\n"
            );
            std::fs::write(&plist_path, plist_content)?;
            let plist_str = plist_path.to_string_lossy().into_owned();
            install_launchd_agent(runner, &plist_str, LAUNCHD_SENTINEL_LABEL)?;

            Ok(SentinelStatus {
                watch_paths,
                service_installed: true,
                backend: "launchd".to_string(),
                unit_path: Some(plist_path),
                detail: format!("Installed LaunchAgent {LAUNCHD_SENTINEL_LABEL}"),
                active: Some(true),
            })
        }
        SentinelOs::Windows => {
            let exe_raw = exe_path.to_string_lossy();
            validate_no_control_chars(&exe_raw)?;
            if exe_raw.trim().is_empty() {
                return Err(MonitorError::InvalidAction(
                    "executable path cannot be empty".to_string(),
                ));
            }
            if exe_raw.contains('"') {
                return Err(MonitorError::InvalidAction(
                    "executable path cannot contain double quotes".to_string(),
                ));
            }
            let task_cmd = format!("\"{exe_raw}\" sentinel run");
            runner.run(
                "schtasks",
                &[
                    "/Create",
                    "/F",
                    "/SC",
                    "ONLOGON",
                    "/TN",
                    WINDOWS_SENTINEL_TASK,
                    "/TR",
                    &task_cmd,
                ],
            )?;

            Ok(SentinelStatus {
                watch_paths,
                service_installed: true,
                backend: "windows-task-scheduler".to_string(),
                unit_path: None,
                detail: format!("Scheduled logon task {WINDOWS_SENTINEL_TASK}"),
                active: Some(true),
            })
        }
    }
}

fn uninstall_sentinel_service_for_os(
    os: SentinelOs,
    paths: &StandardPaths,
    runner: &dyn TimerCommandRunner,
) -> Result<SentinelStatus, MonitorError> {
    let watch_paths = existing_sentinel_watch_paths(paths);
    match os {
        SentinelOs::Linux => {
            let service_path = systemd_user_dir(paths).join(SYSTEMD_SENTINEL_SERVICE);
            if let Err(err) = runner.run(
                "systemctl",
                &["--user", "disable", "--now", SYSTEMD_SENTINEL_SERVICE],
            ) {
                tracing::debug!(%err, "systemctl disable returned error during sentinel uninstall");
            }
            if service_path.exists() {
                std::fs::remove_file(&service_path)?;
            }
            if let Err(err) = runner.run("systemctl", &["--user", "daemon-reload"]) {
                tracing::debug!(%err, "systemctl daemon-reload returned error during sentinel uninstall");
            }

            Ok(SentinelStatus {
                watch_paths,
                service_installed: false,
                backend: "systemd-user".to_string(),
                unit_path: Some(service_path),
                detail: format!("Removed {SYSTEMD_SENTINEL_SERVICE}"),
                active: Some(false),
            })
        }
        SentinelOs::MacOs => {
            let plist_path = launchd_sentinel_plist_path(paths);
            let plist_str = plist_path.to_string_lossy().into_owned();
            uninstall_launchd_agent(runner, &plist_str, LAUNCHD_SENTINEL_LABEL);
            if plist_path.exists() {
                std::fs::remove_file(&plist_path)?;
            }

            Ok(SentinelStatus {
                watch_paths,
                service_installed: false,
                backend: "launchd".to_string(),
                unit_path: Some(plist_path),
                detail: format!("Unloaded and removed LaunchAgent {LAUNCHD_SENTINEL_LABEL}"),
                active: Some(false),
            })
        }
        SentinelOs::Windows => {
            if let Err(err) =
                runner.run("schtasks", &["/Delete", "/F", "/TN", WINDOWS_SENTINEL_TASK])
            {
                tracing::debug!(%err, "schtasks delete returned error during sentinel uninstall");
            }
            Ok(SentinelStatus {
                watch_paths,
                service_installed: false,
                backend: "windows-task-scheduler".to_string(),
                unit_path: None,
                detail: format!("Deleted scheduled task {WINDOWS_SENTINEL_TASK}"),
                active: Some(false),
            })
        }
    }
}

/// Classification of OS startup/persistence location monitored by the `BlockBlock`-style
/// user-space persistence watchdog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistenceLocationKind {
    /// macOS `LaunchAgents` / `LaunchDaemons` `.plist` entries.
    LaunchAgent,
    /// Linux `systemd/user` unit/timer files.
    SystemdUserUnit,
    /// Cron tables and `/etc/cron*` / `var/spool/cron` entries.
    CronEntry,
    /// Shell initialization profiles (`.zshrc`, `.bashrc`, `.profile`, etc.).
    ShellProfile,
    /// Windows registry `Run` / `RunOnce` persistence keys.
    WindowsRunKey,
}

impl PersistenceLocationKind {
    /// Stable lowercase identifier for alerts and telemetry.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LaunchAgent => "launch_agent",
            Self::SystemdUserUnit => "systemd_user_unit",
            Self::CronEntry => "cron_entry",
            Self::ShellProfile => "shell_profile",
            Self::WindowsRunKey => "windows_run_key",
        }
    }
}

/// Snapshot entry representing a single persistence artifact observed by a [`PersistenceProbe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceEntryObservation {
    /// Normalized location path or Windows registry key/value path.
    pub target_path: String,
    /// Persistence category.
    pub kind: PersistenceLocationKind,
    /// Content digest or modification fingerprint used to detect live creates/modifications.
    pub fingerprint: String,
    /// Optional writer PID if reported by the OS event source or process correlation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer_pid: Option<u32>,
    /// Optional writer process executable name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer_name: Option<String>,
    /// Optional writer executable path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer_binary: Option<PathBuf>,
    /// Optional parent PID of the writer process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_pid: Option<u32>,
    /// Optional parent process name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_name: Option<String>,
}

/// Live persistence write alert emitted by the user-space `Sentinel` persistence watchdog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceWriteEvent {
    /// Deterministic deduplication identifier for Daemon Pub/Sub.
    pub id: String,
    /// Persistence location class.
    pub kind: PersistenceLocationKind,
    /// Target file path or Windows Run key that was created or modified.
    pub target_path: String,
    /// Writer process ID, if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer_pid: Option<u32>,
    /// Writer process name, if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer_name: Option<String>,
    /// Writer executable path, if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer_binary: Option<PathBuf>,
    /// Parent process ID of the writer, if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_pid: Option<u32>,
    /// Parent process name of the writer, if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_name: Option<String>,
    /// Detection timestamp in Unix epoch milliseconds.
    pub detected_at_ms: i64,
    /// Human-readable alert detail.
    pub summary: String,
}

/// Mockable user-space persistence watcher/probe trait so CI never touches live OS files or
/// Windows registry keys.
pub trait PersistenceProbe: Send + Sync {
    /// Captures the current persistence entries visible to the user-space watchdog.
    fn snapshot_entries(&self) -> Result<Vec<PersistenceEntryObservation>, MonitorError>;
}

/// Classifies a POSIX, macOS, or Windows path/registry key into a [`PersistenceLocationKind`].
#[must_use]
pub fn classify_persistence_path(raw_path: &str) -> Option<PersistenceLocationKind> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parts = split_path_components(trimmed);
    let file_name = *parts.last()?;
    let lower_path = trimmed.replace('\\', "/").to_ascii_lowercase();
    let lower_file = file_name.to_ascii_lowercase();

    // Windows Run / RunOnce registry keys (HKCU/HKLM)
    if lower_path.contains("microsoft/windows/currentversion/run")
        || lower_path.contains("currentversion/runonce")
    {
        return Some(PersistenceLocationKind::WindowsRunKey);
    }

    // macOS LaunchAgents / LaunchDaemons
    if lower_path.contains("/library/launchagents/")
        || lower_path.contains("/library/launchdaemons/")
        || lower_path.starts_with("library/launchagents/")
    {
        if lower_file.ends_with(".plist") && !is_noise_file_name(file_name) {
            return Some(PersistenceLocationKind::LaunchAgent);
        }
        return None;
    }

    // Linux systemd user units
    if lower_path.contains("systemd/user/") {
        let is_unit = lower_file.ends_with(".service")
            || lower_file.ends_with(".timer")
            || lower_file.ends_with(".socket")
            || lower_file.ends_with(".path");
        if is_unit && !is_noise_file_name(file_name) {
            return Some(PersistenceLocationKind::SystemdUserUnit);
        }
        return None;
    }

    // Cron entries
    if lower_path.contains("/etc/cron")
        || lower_path.contains("/var/spool/cron")
        || lower_file == "crontab"
    {
        if !is_noise_file_name(file_name) {
            return Some(PersistenceLocationKind::CronEntry);
        }
        return None;
    }

    // Shell startup profiles (`.zshrc`, `.bashrc`, `.bash_profile`, `.zprofile`, `.profile`)
    if matches!(
        lower_file.as_str(),
        ".zshrc" | ".zshenv" | ".zprofile" | ".bashrc" | ".bash_profile" | ".profile"
    ) {
        return Some(PersistenceLocationKind::ShellProfile);
    }

    None
}

/// Diffs a `baseline` and `current` persistence snapshot, enriching any writer PID with parent
/// process metadata from `live_processes`, and emits [`PersistenceWriteEvent`]s for every newly
/// created or modified persistence entry.
#[must_use]
pub fn diff_persistence_snapshots(
    baseline: &[PersistenceEntryObservation],
    current: &[PersistenceEntryObservation],
    live_processes: &[broomie_platform::ProcessInfo],
    detected_at_ms: i64,
) -> Vec<PersistenceWriteEvent> {
    let base_map: HashMap<&str, &str> = baseline
        .iter()
        .map(|e| (e.target_path.as_str(), e.fingerprint.as_str()))
        .collect();
    let proc_by_pid: HashMap<u32, &broomie_platform::ProcessInfo> =
        live_processes.iter().map(|p| (p.pid, p)).collect();

    let mut events = Vec::new();
    for obs in current {
        let changed = match base_map.get(obs.target_path.as_str()) {
            None => true,
            Some(&prev_fp) => prev_fp != obs.fingerprint,
        };
        if !changed {
            continue;
        }
        let writer_proc = obs
            .writer_pid
            .and_then(|pid| proc_by_pid.get(&pid).copied());
        let writer_name = obs
            .writer_name
            .clone()
            .or_else(|| writer_proc.map(|p| p.name.clone()));
        let writer_binary = obs
            .writer_binary
            .clone()
            .or_else(|| writer_proc.and_then(|p| p.exe.clone()));
        let parent_pid = obs.parent_pid.or_else(|| writer_proc.and_then(|p| p.ppid));
        let parent_name = obs.parent_name.clone().or_else(|| {
            parent_pid
                .and_then(|ppid| proc_by_pid.get(&ppid))
                .map(|p| p.name.clone())
        });

        let verb = if base_map.contains_key(obs.target_path.as_str()) {
            "modified"
        } else {
            "created"
        };
        let actor = match (&writer_name, obs.writer_pid) {
            (Some(name), Some(pid)) => format!(" by {name} (PID {pid})"),
            (Some(name), None) => format!(" by {name}"),
            (None, Some(pid)) => format!(" by PID {pid}"),
            (None, None) => String::new(),
        };
        let parent_clause = match (&parent_name, parent_pid) {
            (Some(pname), Some(ppid)) => format!(" [parent {pname} PID {ppid}]"),
            (None, Some(ppid)) => format!(" [parent PID {ppid}]"),
            _ => String::new(),
        };
        let summary = format!(
            "Persistence {} {} ({}){}{}",
            obs.kind.as_str(),
            verb,
            obs.target_path,
            actor,
            parent_clause
        );
        let id = format!(
            "sentinel.persistence:{}:{}:{}",
            obs.kind.as_str(),
            obs.target_path,
            obs.fingerprint
        );
        events.push(PersistenceWriteEvent {
            id,
            kind: obs.kind,
            target_path: obs.target_path.clone(),
            writer_pid: obs.writer_pid,
            writer_name,
            writer_binary,
            parent_pid,
            parent_name,
            detected_at_ms,
            summary,
        });
    }
    events.sort_by(|a, b| a.target_path.cmp(&b.target_path));
    events
}

/// Evaluates the live user-space persistence watchdog against `baseline` using a mockable
/// [`PersistenceProbe`], returning newly detected [`PersistenceWriteEvent`]s and the updated
/// baseline snapshot.
pub fn evaluate_persistence_watchdog_with_probe(
    probe: &dyn PersistenceProbe,
    baseline: &[PersistenceEntryObservation],
    live_processes: &[broomie_platform::ProcessInfo],
    detected_at_ms: i64,
) -> Result<(Vec<PersistenceWriteEvent>, Vec<PersistenceEntryObservation>), MonitorError> {
    let current = probe.snapshot_entries()?;
    let events = diff_persistence_snapshots(baseline, &current, live_processes, detected_at_ms);
    Ok((events, current))
}

#[cfg(test)]
mod tests {
    use super::*;
    use notify::event::{AccessKind, CreateKind, DataChange, MetadataKind};
    use std::sync::{Arc, Mutex};
    use tempfile::TempDir;

    #[derive(Default)]
    struct MockRunner {
        commands: Mutex<Vec<(String, Vec<String>)>>,
    }

    impl MockRunner {
        fn recorded(&self) -> Vec<(String, Vec<String>)> {
            self.commands.lock().map(|g| g.clone()).unwrap_or_default()
        }
    }

    impl TimerCommandRunner for MockRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<String, MonitorError> {
            let mut guard = self
                .commands
                .lock()
                .map_err(|_| MonitorError::TimerCommand("mock mutex poisoned".to_string()))?;
            guard.push((
                program.to_string(),
                args.iter().map(|s| (*s).to_string()).collect(),
            ));
            Ok(String::new())
        }
    }

    #[test]
    fn default_watch_paths_cover_all_platforms() {
        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());

        let mac = default_sentinel_watch_paths_for_os(SentinelOs::MacOs, &paths);
        assert_eq!(
            mac,
            vec![
                PathBuf::from("/Applications"),
                paths.home.join("Applications"),
                paths.home.join(".Trash"),
            ]
        );

        let linux = default_sentinel_watch_paths_for_os(SentinelOs::Linux, &paths);
        assert_eq!(
            linux,
            vec![
                PathBuf::from("/usr/share/applications"),
                paths.home.join(".local/share/applications"),
                paths.home.join(".local/share/Trash/files"),
            ]
        );

        let win = default_sentinel_watch_paths_for_os(SentinelOs::Windows, &paths);
        assert_eq!(
            win,
            vec![
                paths.home.join("AppData/Local/Programs"),
                paths
                    .home
                    .join("AppData/Roaming/Microsoft/Windows/Start Menu/Programs"),
                PathBuf::from(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs"),
            ]
        );
    }

    #[test]
    fn classify_macos_app_remove_and_trash() {
        let removed = classify_sentinel_fs_event(
            &EventKind::Remove(RemoveKind::Folder),
            &[PathBuf::from("/Applications/Slack.app")],
        )
        .expect("app remove");
        assert_eq!(
            removed,
            SentinelCandidate {
                app_name: "Slack".to_string(),
                trigger_path: PathBuf::from("/Applications/Slack.app"),
                trigger_kind: SentinelTriggerKind::AppRemoved,
            }
        );

        let renamed_out = classify_sentinel_fs_event(
            &EventKind::Modify(ModifyKind::Name(RenameMode::From)),
            &[PathBuf::from("/Users/alice/Applications/Figma.app")],
        )
        .expect("app rename from");
        assert_eq!(renamed_out.app_name, "Figma");
        assert_eq!(renamed_out.trigger_kind, SentinelTriggerKind::AppRemoved);

        let trashed_create = classify_sentinel_fs_event(
            &EventKind::Create(CreateKind::Folder),
            &[PathBuf::from("/Users/alice/.Trash/Slack.app")],
        )
        .expect("app trashed create");
        assert_eq!(trashed_create.app_name, "Slack");
        assert_eq!(trashed_create.trigger_kind, SentinelTriggerKind::AppTrashed);

        let trashed_move = classify_sentinel_fs_event(
            &EventKind::Modify(ModifyKind::Name(RenameMode::Both)),
            &[
                PathBuf::from("/Applications/Discord.app"),
                PathBuf::from("/Users/alice/.Trash/Discord.app"),
            ],
        )
        .expect("app moved to trash");
        assert_eq!(trashed_move.app_name, "Discord");
        assert_eq!(trashed_move.trigger_kind, SentinelTriggerKind::AppTrashed);
        assert_eq!(
            trashed_move.trigger_path,
            PathBuf::from("/Users/alice/.Trash/Discord.app")
        );

        // Creating an app in /Applications is an install, not an uninstall.
        assert!(
            classify_sentinel_fs_event(
                &EventKind::Create(CreateKind::Folder),
                &[PathBuf::from("/Applications/NewApp.app")],
            )
            .is_none()
        );
    }

    #[test]
    fn classify_linux_desktop_remove_and_trash() {
        let removed_plain = classify_sentinel_fs_event(
            &EventKind::Remove(RemoveKind::File),
            &[PathBuf::from("/usr/share/applications/firefox.desktop")],
        )
        .expect("desktop remove");
        assert_eq!(removed_plain.app_name, "firefox");
        assert_eq!(
            removed_plain.trigger_kind,
            SentinelTriggerKind::DesktopEntryRemoved
        );

        let removed_rdns = classify_sentinel_fs_event(
            &EventKind::Remove(RemoveKind::File),
            &[PathBuf::from(
                "/home/alice/.local/share/applications/com.slack.Slack.desktop",
            )],
        )
        .expect("rdns desktop remove");
        assert_eq!(removed_rdns.app_name, "Slack");
        assert_eq!(
            removed_rdns.trigger_kind,
            SentinelTriggerKind::DesktopEntryRemoved
        );

        let trashed_desktop = classify_sentinel_fs_event(
            &EventKind::Modify(ModifyKind::Name(RenameMode::To)),
            &[PathBuf::from(
                "/home/alice/.local/share/Trash/files/org.gnome.Calculator.desktop",
            )],
        )
        .expect("desktop trashed");
        assert_eq!(trashed_desktop.app_name, "Calculator");
        assert_eq!(
            trashed_desktop.trigger_kind,
            SentinelTriggerKind::AppTrashed
        );

        // Arbitrary extensionless directories in Trash must NOT be flagged as AppTrashed.
        assert!(
            classify_sentinel_fs_event(
                &EventKind::Create(CreateKind::Folder),
                &[PathBuf::from("/home/alice/.local/share/Trash/files/MyApp")],
            )
            .is_none()
        );
        assert!(
            classify_sentinel_fs_event(
                &EventKind::Create(CreateKind::Folder),
                &[PathBuf::from("/Users/alice/.Trash/photos")],
            )
            .is_none()
        );
    }

    #[test]
    fn classify_trash_ignores_arbitrary_dirs_and_detects_bundles_and_apps() {
        let tmp = TempDir::new().expect("tempdir");
        let trash = tmp.path().join(".Trash");
        let photos_dir = trash.join("photos");
        std::fs::create_dir_all(&photos_dir).expect("create photos dir");

        // Real extensionless directory on disk without Contents/Info.plist is ignored.
        assert!(
            classify_sentinel_fs_event(&EventKind::Create(CreateKind::Folder), &[photos_dir])
                .is_none()
        );

        // .app, .desktop, .AppImage, .lnk entries in Trash are detected.
        let slack = classify_sentinel_fs_event(
            &EventKind::Create(CreateKind::Folder),
            &[trash.join("Slack.app")],
        )
        .expect("Slack.app trashed");
        assert_eq!(slack.app_name, "Slack");
        assert_eq!(slack.trigger_kind, SentinelTriggerKind::AppTrashed);

        let desktop = classify_sentinel_fs_event(
            &EventKind::Create(CreateKind::File),
            &[trash.join("org.app.desktop")],
        )
        .expect("org.app.desktop trashed");
        assert_eq!(desktop.app_name, "org.app");
        assert_eq!(desktop.trigger_kind, SentinelTriggerKind::AppTrashed);

        let appimage = classify_sentinel_fs_event(
            &EventKind::Create(CreateKind::File),
            &[trash.join("Cursor.AppImage")],
        )
        .expect("Cursor.AppImage trashed");
        assert_eq!(appimage.app_name, "Cursor");
        assert_eq!(appimage.trigger_kind, SentinelTriggerKind::AppTrashed);

        // Extensionless directory on disk containing Contents/Info.plist is detected.
        let bundle_dir = trash.join("CustomBundle");
        std::fs::create_dir_all(bundle_dir.join("Contents")).expect("create bundle Contents");
        std::fs::write(bundle_dir.join("Contents").join("Info.plist"), "<plist/>")
            .expect("write Info.plist");
        let bundle =
            classify_sentinel_fs_event(&EventKind::Create(CreateKind::Folder), &[bundle_dir])
                .expect("bundle with Info.plist trashed");
        assert_eq!(bundle.app_name, "CustomBundle");
        assert_eq!(bundle.trigger_kind, SentinelTriggerKind::AppTrashed);
    }

    #[test]
    fn run_sentinel_watcher_errors_when_no_watchable_dirs_exist() {
        let cancel = CancellationToken::new();
        let err = run_sentinel_watcher(&[], &cancel, |_| {})
            .expect_err("empty watch_paths must return NotFound error");
        assert!(
            matches!(err, MonitorError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::NotFound),
            "expected NotFound IO error, got {err:?}"
        );

        let tmp = TempDir::new().expect("tempdir");
        let missing = tmp.path().join("does-not-exist");
        let err_missing = run_sentinel_watcher(&[missing], &cancel, |_| {})
            .expect_err("nonexistent watch_paths must return NotFound error");
        assert!(
            matches!(err_missing, MonitorError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::NotFound),
            "expected NotFound IO error, got {err_missing:?}"
        );
    }

    #[test]
    fn classify_windows_lnk_and_program_dir_remove() {
        let lnk_removed = classify_sentinel_fs_event(
            &EventKind::Remove(RemoveKind::File),
            &[PathBuf::from(
                r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Slack.lnk",
            )],
        )
        .expect("lnk remove");
        assert_eq!(lnk_removed.app_name, "Slack");
        assert_eq!(
            lnk_removed.trigger_kind,
            SentinelTriggerKind::DesktopEntryRemoved
        );

        let program_data_lnk = classify_sentinel_fs_event(
            &EventKind::Remove(RemoveKind::File),
            &[PathBuf::from(
                r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Zoom.lnk",
            )],
        )
        .expect("programdata lnk remove");
        assert_eq!(program_data_lnk.app_name, "Zoom");
        assert_eq!(
            program_data_lnk.trigger_kind,
            SentinelTriggerKind::DesktopEntryRemoved
        );

        let local_prog_removed = classify_sentinel_fs_event(
            &EventKind::Remove(RemoveKind::Folder),
            &[PathBuf::from(
                r"C:\Users\alice\AppData\Local\Programs\Visual Studio Code",
            )],
        )
        .expect("local programs dir remove");
        assert_eq!(local_prog_removed.app_name, "Visual Studio Code");
        assert_eq!(
            local_prog_removed.trigger_kind,
            SentinelTriggerKind::AppRemoved
        );
    }

    #[test]
    fn classify_suppresses_noise_and_irrelevant_events() {
        let noise_paths = [
            PathBuf::from("/Applications/.DS_Store"),
            PathBuf::from("/Users/alice/.Trash/.DS_Store"),
            PathBuf::from("/home/alice/.local/share/Trash/files/.Trashinfo"),
            PathBuf::from("/home/alice/.local/share/Trash/files/foo.trashinfo"),
            PathBuf::from("/home/alice/.local/share/applications/slack.desktop.tmp"),
            PathBuf::from("/home/alice/.local/share/applications/.slack.desktop.swp"),
            PathBuf::from("/home/alice/.local/share/applications/slack.desktop.part"),
            PathBuf::from("/home/alice/.local/share/applications/slack.desktop~"),
            PathBuf::from("/home/alice/.local/share/Trash/files/notes.txt"),
        ];

        for path in noise_paths {
            assert!(
                classify_sentinel_fs_event(
                    &EventKind::Remove(RemoveKind::Any),
                    std::slice::from_ref(&path),
                )
                .is_none(),
                "expected noise remove to be ignored: {}",
                path.display()
            );
            assert!(
                classify_sentinel_fs_event(
                    &EventKind::Create(CreateKind::Any),
                    std::slice::from_ref(&path),
                )
                .is_none(),
                "expected noise create to be ignored: {}",
                path.display()
            );
        }

        // Non-Create/Remove/Name events must be ignored even for real app paths.
        let app_path = [PathBuf::from("/Applications/Slack.app")];
        assert!(
            classify_sentinel_fs_event(&EventKind::Access(AccessKind::Any), &app_path).is_none()
        );
        assert!(
            classify_sentinel_fs_event(
                &EventKind::Modify(ModifyKind::Data(DataChange::Any)),
                &app_path
            )
            .is_none()
        );
        assert!(
            classify_sentinel_fs_event(
                &EventKind::Modify(ModifyKind::Metadata(MetadataKind::Any)),
                &app_path
            )
            .is_none()
        );
    }

    #[test]
    fn live_watcher_detects_desktop_removal_dedupes_and_cancels_cleanly() {
        let tmp = TempDir::new().expect("tempdir");
        let apps_dir = tmp.path().join("applications");
        std::fs::create_dir_all(&apps_dir).expect("create applications dir");

        let desktop_file = apps_dir.join("com.example.DemoApp.desktop");
        std::fs::write(&desktop_file, "[Desktop Entry]\nName=DemoApp\n").expect("write desktop");

        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();
        let received: Arc<Mutex<Vec<SentinelCandidate>>> = Arc::new(Mutex::new(Vec::new()));
        let received_clone = Arc::clone(&received);
        let watch_dirs = vec![apps_dir.clone()];

        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            run_sentinel_watcher_with_ready(
                &watch_dirs,
                &cancel_clone,
                move || {
                    if ready_tx.send(()).is_err() {
                        // Receiver already dropped.
                    }
                },
                |cand| {
                    if let Ok(mut guard) = received_clone.lock() {
                        guard.push(cand);
                    }
                },
            )
        });

        ready_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("watcher should register OS watch promptly");

        // Remove twice in rapid succession; dedupe must keep only 1 callback.
        std::fs::remove_file(&desktop_file).expect("remove desktop 1");
        std::thread::sleep(Duration::from_millis(150));
        std::fs::write(&desktop_file, "[Desktop Entry]\nName=DemoApp\n").expect("recreate desktop");
        std::thread::sleep(Duration::from_millis(80));
        std::fs::remove_file(&desktop_file).expect("remove desktop 2");

        let wait_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < wait_deadline {
            if received.lock().map(|g| !g.is_empty()).unwrap_or(false) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        // Allow any duplicate event from the second remove to settle briefly, then cancel.
        std::thread::sleep(Duration::from_millis(150));
        let cancel_start = Instant::now();
        cancel.cancel();
        let watcher_res = handle.join().expect("watcher thread join");
        assert!(
            watcher_res.is_ok(),
            "watcher returned error: {watcher_res:?}"
        );
        assert!(
            cancel_start.elapsed() < Duration::from_secs(5),
            "watcher took too long to shut down after cancel"
        );

        let events = received.lock().expect("lock received").clone();
        assert_eq!(events.len(), 1, "expected 1 deduped event, got {events:?}");
        assert_eq!(events[0].app_name, "DemoApp");
        assert_eq!(
            events[0].trigger_kind,
            SentinelTriggerKind::DesktopEntryRemoved
        );
        assert_eq!(events[0].trigger_path, desktop_file);
    }

    #[test]
    fn sentinel_service_install_status_and_uninstall_across_platforms() {
        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let exe = Path::new("/usr/local/bin/broomie");

        // Linux systemd-user
        let runner = MockRunner::default();
        let initial = sentinel_service_status_for_os(SentinelOs::Linux, &paths);
        assert!(!initial.service_installed);
        assert_eq!(initial.backend, "systemd-user");

        let installed = install_sentinel_service_for_os(SentinelOs::Linux, &paths, exe, &runner)
            .expect("install systemd sentinel");
        assert!(installed.service_installed);
        assert_eq!(installed.backend, "systemd-user");
        let unit_path = installed.unit_path.clone().expect("unit path");
        assert!(unit_path.is_file());
        let unit_body = std::fs::read_to_string(&unit_path).expect("read unit");
        assert!(unit_body.contains("ExecStart=\"/usr/local/bin/broomie\" sentinel run"));
        assert!(unit_body.contains("Restart=on-failure"));
        assert!(unit_body.contains("WantedBy=default.target"));

        let checked = sentinel_service_status_for_os(SentinelOs::Linux, &paths);
        assert!(checked.service_installed);

        let uninstalled = uninstall_sentinel_service_for_os(SentinelOs::Linux, &paths, &runner)
            .expect("uninstall systemd sentinel");
        assert!(!uninstalled.service_installed);
        assert!(!unit_path.exists());

        // Idempotent second uninstall
        let uninstalled_again =
            uninstall_sentinel_service_for_os(SentinelOs::Linux, &paths, &runner)
                .expect("idempotent uninstall systemd sentinel");
        assert!(!uninstalled_again.service_installed);

        let cmds = runner.recorded();
        assert!(cmds.iter().any(|(p, a)| {
            p == "systemctl" && a == &["--user", "enable", "--now", "broomie-sentinel.service"]
        }));
        assert!(cmds.iter().any(|(p, a)| {
            p == "systemctl" && a == &["--user", "disable", "--now", "broomie-sentinel.service"]
        }));

        // macOS launchd
        let mac_runner = MockRunner::default();
        let mac_installed =
            install_sentinel_service_for_os(SentinelOs::MacOs, &paths, exe, &mac_runner)
                .expect("install launchd sentinel");
        assert!(mac_installed.service_installed);
        assert_eq!(mac_installed.backend, "launchd");
        let plist_path = mac_installed.unit_path.clone().expect("plist path");
        assert!(plist_path.is_file());
        let plist_body = std::fs::read_to_string(&plist_path).expect("read plist");
        assert!(plist_body.contains("<string>com.broomie.sentinel</string>"));
        assert!(plist_body.contains("<string>sentinel</string>"));
        assert!(plist_body.contains("<string>run</string>"));
        assert!(plist_body.contains("<key>KeepAlive</key>"));
        assert!(plist_body.contains("<key>RunAtLoad</key>"));
        assert!(sentinel_service_status_for_os(SentinelOs::MacOs, &paths).service_installed);

        let mac_uninstalled =
            uninstall_sentinel_service_for_os(SentinelOs::MacOs, &paths, &mac_runner)
                .expect("uninstall launchd sentinel");
        assert!(!mac_uninstalled.service_installed);
        assert!(!plist_path.exists());

        // Windows schtasks
        let win_runner = MockRunner::default();
        let win_exe = Path::new(r"C:\Program Files\Broomie\broomie.exe");
        let win_installed =
            install_sentinel_service_for_os(SentinelOs::Windows, &paths, win_exe, &win_runner)
                .expect("install schtasks sentinel");
        assert!(win_installed.service_installed);
        assert_eq!(win_installed.backend, "windows-task-scheduler");
        let win_uninstalled =
            uninstall_sentinel_service_for_os(SentinelOs::Windows, &paths, &win_runner)
                .expect("uninstall schtasks sentinel");
        assert!(!win_uninstalled.service_installed);
        let win_cmds = win_runner.recorded();
        assert_eq!(win_cmds[0].0, "schtasks");
        assert!(win_cmds[0].1.contains(&"/SC".to_string()));
        assert!(win_cmds[0].1.contains(&"ONLOGON".to_string()));
        assert!(win_cmds[0].1.contains(&"BroomieSentinel".to_string()));
        assert_eq!(win_cmds[1].0, "schtasks");
        assert!(win_cmds[1].1.contains(&"/Delete".to_string()));

        // Public host-OS API smoke test
        let host_runner = MockRunner::default();
        let host_installed =
            install_sentinel_service(&paths, exe, &host_runner).expect("host install");
        assert!(host_installed.service_installed);
        assert!(sentinel_service_status_with_runner(&paths, &host_runner).service_installed);
        let host_uninstalled =
            uninstall_sentinel_service(&paths, &host_runner).expect("host uninstall");
        assert!(!host_uninstalled.service_installed);
    }

    #[test]
    fn existing_watch_paths_and_notification_helper_are_safe() {
        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let expected_existing = paths.home.join(".local/share/applications");
        std::fs::create_dir_all(&expected_existing).expect("create local applications");

        let existing = existing_sentinel_watch_paths(&paths);
        if cfg!(target_os = "linux") {
            assert!(existing.contains(&expected_existing));
            assert!(!existing.contains(&paths.home.join(".local/share/Trash/files")));
        }

        // Nonexistent binary and zero timeout must safely return false without panicking.
        assert!(!run_notification_command(
            "broomie-nonexistent-notifier-binary-xyz",
            &["title", "body"],
            &[],
            Duration::from_secs(1),
        ));
        assert!(!run_notification_command(
            "echo",
            &["hi"],
            &[],
            Duration::ZERO,
        ));

        // Reverse-DNS preservation for versioned names
        assert_eq!(normalize_desktop_app_name("my.app.1.0"), "my.app.1.0");
        assert_eq!(normalize_desktop_app_name("google-chrome"), "google-chrome");
        assert_eq!(normalize_desktop_app_name("com.slack.Slack"), "Slack");
    }

    #[test]
    fn macos_fsevents_and_windows_recursive_edge_cases_classify_accurately() {
        // macOS FSEvents often reports deletions/moves out of /Applications as RenameMode::Any.
        let mac_any = classify_sentinel_fs_event(
            &EventKind::Modify(ModifyKind::Name(RenameMode::Any)),
            &[PathBuf::from("/Applications/NonExistentRemovedApp.app")],
        )
        .expect("macOS FSEvents RenameMode::Any removal");
        assert_eq!(mac_any.app_name, "NonExistentRemovedApp");
        assert_eq!(mac_any.trigger_kind, SentinelTriggerKind::AppRemoved);

        // Existing path under RenameMode::Any must NOT fire AppRemoved (e.g., new app install).
        let tmp = TempDir::new().expect("tempdir");
        let existing_app = tmp.path().join("Applications/InstalledApp.app");
        std::fs::create_dir_all(&existing_app).expect("create existing .app");
        assert!(
            classify_sentinel_fs_event(
                &EventKind::Modify(ModifyKind::Name(RenameMode::Any)),
                &[existing_app],
            )
            .is_none()
        );

        // Inner helper .app inside another .app bundle must NOT trigger top-level AppRemoved.
        assert!(
            classify_sentinel_fs_event(
                &EventKind::Remove(RemoveKind::Folder),
                &[PathBuf::from(
                    "/Applications/Slack.app/Contents/Library/LoginItems/Helper.app"
                )],
            )
            .is_none()
        );

        // Windows nested Start Menu shortcut & Local\Programs folder with dots (e.g. Python3.12).
        let nested_lnk = classify_sentinel_fs_event(
            &EventKind::Remove(RemoveKind::File),
            &[PathBuf::from(
                r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Git\Git Bash.lnk",
            )],
        )
        .expect("nested Start Menu .lnk remove");
        assert_eq!(nested_lnk.app_name, "Git Bash");
        assert_eq!(
            nested_lnk.trigger_kind,
            SentinelTriggerKind::DesktopEntryRemoved
        );

        let dotted_local_prog = classify_sentinel_fs_event(
            &EventKind::Remove(RemoveKind::Folder),
            &[PathBuf::from(
                r"C:\Users\alice\AppData\Local\Programs\Python3.12",
            )],
        )
        .expect("dotted Local\\Programs folder remove");
        assert_eq!(dotted_local_prog.app_name, "Python3.12");
        assert_eq!(
            dotted_local_prog.trigger_kind,
            SentinelTriggerKind::AppRemoved
        );

        // Internal subfolder inside Local\Programs\<App> must NOT fire AppRemoved.
        assert!(
            classify_sentinel_fs_event(
                &EventKind::Remove(RemoveKind::Folder),
                &[PathBuf::from(
                    r"C:\Users\alice\AppData\Local\Programs\VSCode\resources\app"
                )],
            )
            .is_none()
        );

        // Watch modes: Trash, Local\Programs, and macOS Applications roots are NonRecursive;
        // nested launcher roots (.desktop / Start Menu\Programs) are Recursive.
        assert_eq!(
            watch_mode_for_dir(Path::new("/Applications")),
            RecursiveMode::NonRecursive
        );
        assert_eq!(
            watch_mode_for_dir(Path::new("/Users/alice/Applications")),
            RecursiveMode::NonRecursive
        );
        assert_eq!(
            watch_mode_for_dir(Path::new("/Users/alice/.Trash")),
            RecursiveMode::NonRecursive
        );
        assert_eq!(
            watch_mode_for_dir(Path::new(r"C:\Users\alice\AppData\Local\Programs")),
            RecursiveMode::NonRecursive
        );
        assert_eq!(
            watch_mode_for_dir(Path::new(
                r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs"
            )),
            RecursiveMode::Recursive
        );
    }

    #[test]
    fn sentinel_status_queries_real_scheduler_active_state_via_runner() {
        struct QueryRunner {
            resp: Result<String, String>,
        }
        impl TimerCommandRunner for QueryRunner {
            fn run(&self, _program: &str, _args: &[&str]) -> Result<String, MonitorError> {
                self.resp.clone().map_err(MonitorError::TimerCommand)
            }
        }

        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let exe = Path::new("/usr/local/bin/broomie");

        // Install Linux service unit so `installed == true`.
        let install_runner = MockRunner::default();
        install_sentinel_service_for_os(SentinelOs::Linux, &paths, exe, &install_runner)
            .expect("install");

        let linux_inactive = QueryRunner {
            resp: Err(
                "`systemctl --user is-active broomie-sentinel.service` exited with 3: inactive"
                    .to_string(),
            ),
        };
        let st_inact = sentinel_service_status_for_os_with_runner(
            SentinelOs::Linux,
            &paths,
            Some(&linux_inactive),
        );
        assert!(st_inact.service_installed);
        assert_eq!(st_inact.active, Some(false));

        let linux_active = QueryRunner {
            resp: Ok("active\n".to_string()),
        };
        let st_act = sentinel_service_status_for_os_with_runner(
            SentinelOs::Linux,
            &paths,
            Some(&linux_active),
        );
        assert!(st_act.service_installed);
        assert_eq!(st_act.active, Some(true));

        // macOS launchctl print
        install_sentinel_service_for_os(SentinelOs::MacOs, &paths, exe, &install_runner)
            .expect("install mac");
        let mac_running = QueryRunner {
            resp: Ok("gui/501/com.broomie.sentinel = {\n\tstate = running\n}".to_string()),
        };
        assert_eq!(
            sentinel_service_status_for_os_with_runner(
                SentinelOs::MacOs,
                &paths,
                Some(&mac_running)
            )
            .active,
            Some(true)
        );
        let mac_not_running = QueryRunner {
            resp: Ok("gui/501/com.broomie.sentinel = {\n\tstate = not running\n}".to_string()),
        };
        assert_eq!(
            sentinel_service_status_for_os_with_runner(
                SentinelOs::MacOs,
                &paths,
                Some(&mac_not_running)
            )
            .active,
            Some(false)
        );

        // Windows schtasks Status: Ready vs Disabled
        let win_ready = QueryRunner {
            resp: Ok("TaskName: \\BroomieSentinel\nStatus: Ready\n".to_string()),
        };
        let win_st = sentinel_service_status_for_os_with_runner(
            SentinelOs::Windows,
            &paths,
            Some(&win_ready),
        );
        assert!(win_st.service_installed);
        assert_eq!(win_st.active, Some(true));

        let win_disabled = QueryRunner {
            resp: Ok("TaskName: \\BroomieSentinel\nStatus: Disabled\n".to_string()),
        };
        assert_eq!(
            sentinel_service_status_for_os_with_runner(
                SentinelOs::Windows,
                &paths,
                Some(&win_disabled)
            )
            .active,
            Some(false)
        );
    }

    #[test]
    fn mon21_nested_helper_app_in_trash_does_not_fire_app_trashed() {
        let nested_in_trash =
            PathBuf::from("/Users/alice/.Trash/Slack.app/Contents/Library/LoginItems/Helper.app");
        assert!(
            classify_sentinel_fs_event(
                &EventKind::Create(notify::event::CreateKind::Folder),
                &[nested_in_trash]
            )
            .is_none()
        );
        let top_level_in_trash = PathBuf::from("/Users/alice/.Trash/Slack.app");
        let cand = classify_sentinel_fs_event(
            &EventKind::Create(notify::event::CreateKind::Folder),
            &[top_level_in_trash],
        )
        .unwrap_or_else(|| panic!("top-level trashed .app should still trigger"));
        assert_eq!(cand.app_name, "Slack");
        assert_eq!(cand.trigger_kind, SentinelTriggerKind::AppTrashed);
    }

    #[test]
    fn persistence_watchdog_classifies_all_five_locations_and_attaches_writer_parent_metadata() {
        assert_eq!(
            classify_persistence_path("/Users/alice/Library/LaunchAgents/com.evil.agent.plist"),
            Some(PersistenceLocationKind::LaunchAgent)
        );
        assert_eq!(
            classify_persistence_path("/home/alice/.config/systemd/user/updater.service"),
            Some(PersistenceLocationKind::SystemdUserUnit)
        );
        assert_eq!(
            classify_persistence_path("/etc/cron.d/nightly-sync"),
            Some(PersistenceLocationKind::CronEntry)
        );
        assert_eq!(
            classify_persistence_path("/home/alice/.zshrc"),
            Some(PersistenceLocationKind::ShellProfile)
        );
        assert_eq!(
            classify_persistence_path("/home/alice/.bashrc"),
            Some(PersistenceLocationKind::ShellProfile)
        );
        assert_eq!(
            classify_persistence_path(
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater"
            ),
            Some(PersistenceLocationKind::WindowsRunKey)
        );
        assert_eq!(classify_persistence_path("/tmp/normal.txt"), None);

        struct MockPersistenceProbe(Vec<PersistenceEntryObservation>);
        impl PersistenceProbe for MockPersistenceProbe {
            fn snapshot_entries(&self) -> Result<Vec<PersistenceEntryObservation>, MonitorError> {
                Ok(self.0.clone())
            }
        }

        let baseline = vec![PersistenceEntryObservation {
            target_path: "/home/alice/.zshrc".to_string(),
            kind: PersistenceLocationKind::ShellProfile,
            fingerprint: "sha256:aaa".to_string(),
            writer_pid: None,
            writer_name: None,
            writer_binary: None,
            parent_pid: None,
            parent_name: None,
        }];
        let probe = MockPersistenceProbe(vec![
            PersistenceEntryObservation {
                target_path: "/home/alice/.zshrc".to_string(),
                kind: PersistenceLocationKind::ShellProfile,
                fingerprint: "sha256:bbb".to_string(),
                writer_pid: Some(4200),
                writer_name: None,
                writer_binary: None,
                parent_pid: None,
                parent_name: None,
            },
            PersistenceEntryObservation {
                target_path: "/Users/alice/Library/LaunchAgents/com.suspicious.plist".to_string(),
                kind: PersistenceLocationKind::LaunchAgent,
                fingerprint: "sha256:ccc".to_string(),
                writer_pid: Some(4200),
                writer_name: None,
                writer_binary: None,
                parent_pid: None,
                parent_name: None,
            },
        ]);
        let procs = vec![
            broomie_platform::ProcessInfo {
                pid: 4100,
                ppid: Some(1),
                pgid: Some(4100),
                name: "zsh".to_string(),
                cmd: vec!["zsh".to_string()],
                exe: Some(PathBuf::from("/bin/zsh")),
                cwd: None,
                status: broomie_platform::ProcessStatus::Running,
                cpu_percent: 0.0,
                memory_bytes: 0,
                written_bytes: 0,
                start_time_secs: 100,
                run_time_secs: 10,
                listening_ports: Vec::new(),
            },
            broomie_platform::ProcessInfo {
                pid: 4200,
                ppid: Some(4100),
                pgid: Some(4200),
                name: "curl-installer".to_string(),
                cmd: vec!["curl-installer".to_string()],
                exe: Some(PathBuf::from("/tmp/curl-installer")),
                cwd: None,
                status: broomie_platform::ProcessStatus::Running,
                cpu_percent: 1.0,
                memory_bytes: 0,
                written_bytes: 0,
                start_time_secs: 110,
                run_time_secs: 2,
                listening_ports: Vec::new(),
            },
        ];

        let (events, _next) =
            evaluate_persistence_watchdog_with_probe(&probe, &baseline, &procs, 1_700_000_000_000)
                .expect("watchdog eval");
        assert_eq!(events.len(), 2);
        let zshrc_ev = events
            .iter()
            .find(|e| e.target_path == "/home/alice/.zshrc")
            .expect("zshrc event");
        assert_eq!(zshrc_ev.writer_pid, Some(4200));
        assert_eq!(zshrc_ev.writer_name.as_deref(), Some("curl-installer"));
        assert_eq!(
            zshrc_ev.writer_binary.as_deref(),
            Some(Path::new("/tmp/curl-installer"))
        );
        assert_eq!(zshrc_ev.parent_pid, Some(4100));
        assert_eq!(zshrc_ev.parent_name.as_deref(), Some("zsh"));
        assert!(zshrc_ev.summary.contains("modified"));
    }
}
