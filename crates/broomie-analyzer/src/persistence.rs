//! Cross-platform OS persistence & code-signature security audit (F13).
//!
//! Enumerates user and system persistence mechanisms across Linux, macOS, and Windows,
//! verifies local binary trust via [`broomie_platform::trust::verify_binary_trust_local`],
//! and flags suspicious executable locations or command-line patterns.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use broomie_platform::trust::{BinaryTrustInfo, TrustStatus, verify_binary_trust_local};
use broomie_platform::{StandardPaths, is_real_home_dir};
use serde::{Deserialize, Serialize};

use crate::startup::parse_launch_agent_plist;
#[cfg(target_os = "linux")]
use crate::startup::parse_xdg_autostart_desktop;
use crate::uninstaller::extract_plist_string;

/// Scope of an audited persistence mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PersistenceScope {
    /// User-level persistence (runs in user session / home directory).
    User,
    /// System-wide persistence (runs at boot or for all users).
    System,
}

/// Specific OS persistence mechanism category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PersistenceCategory {
    /// macOS Login Item.
    LoginItem,
    /// macOS LaunchAgent property list.
    LaunchAgent,
    /// macOS LaunchDaemon property list.
    LaunchDaemon,
    /// macOS System Extension (`/Library/SystemExtensions/db.plist`).
    SystemExtension,
    /// macOS Background Task Management (`sfltool dumpbtm`).
    BackgroundTaskBtm,
    /// Windows Registry Run / RunOnce / Startup folder item.
    WindowsRunKey,
    /// Windows Task Scheduler task (`schtasks`).
    WindowsScheduledTask,
    /// Windows System Service.
    WindowsService,
    /// Windows Explorer Shell Context Menu handler.
    WindowsShellContextMenu,
    /// Linux `systemd --user` service unit.
    SystemdUserUnit,
    /// Linux system-wide `systemd` service unit.
    SystemdSystemUnit,
    /// Linux `systemd` `.timer` unit.
    SystemdTimer,
    /// Linux XDG autostart `.desktop` entry.
    XdgAutostart,
    /// Linux user or `/etc/cron.d` cron job.
    CronJob,
    /// Coding-agent or IDE workspace shell hook (`.claude/settings*.json`, `hooks.json`, `.kiro/hooks/*.json`, `.vscode/tasks.json`).
    AgentHook,
}

/// Single persistence entry enriched with local code-signature/package trust and risk notes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceEntry {
    /// Stable identifier (unit name, label, task path, service name, or cron identifier).
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Persistence mechanism category.
    pub category: PersistenceCategory,
    /// User vs system scope.
    pub scope: PersistenceScope,
    /// Whether the persistence entry is currently enabled.
    pub enabled: bool,
    /// Path to the defining unit/plist/desktop/cron file, if file-backed.
    pub definition_path: Option<PathBuf>,
    /// Extracted primary executable path, if resolvable.
    pub executable_path: Option<PathBuf>,
    /// Raw command line or launch arguments, if available.
    pub command_line: Option<String>,
    /// Local code-signature / OS package-owner trust verdict.
    pub trust: BinaryTrustInfo,
    /// Security risk notes (unsigned, missing binary, temp dir, dotfile, encoded/pipe shell).
    pub risk_notes: Vec<String>,
}

/// Aggregated cross-platform persistence audit report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceAuditReport {
    /// Audited persistence entries (with `VerifiedOs` entries omitted when `hide_verified_os == true`).
    pub entries: Vec<PersistenceEntry>,
    /// Total entries audited before `hide_verified_os` filtering.
    pub total_count: usize,
    /// Count of entries verified as OS-vendor / system-package binaries.
    pub verified_os_count: usize,
    /// Count of entries verified as third-party signed binaries.
    pub verified_third_party_count: usize,
    /// Count of entries whose executable is unsigned / unowned.
    pub unsigned_count: usize,
    /// Count of entries with tampered or invalid code signatures.
    pub invalid_sig_count: usize,
    /// Count of entries referencing a missing executable on disk.
    pub missing_binary_count: usize,
}

/// Builds a [`PersistenceAuditReport`] from raw entries, computing summary counts over all
/// entries before optionally filtering out [`TrustStatus::VerifiedOs`] entries.
#[must_use]
pub fn build_persistence_report(
    mut entries: Vec<PersistenceEntry>,
    hide_verified_os: bool,
) -> PersistenceAuditReport {
    entries.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });

    let total_count = entries.len();
    let mut verified_os_count = 0usize;
    let mut verified_third_party_count = 0usize;
    let mut unsigned_count = 0usize;
    let mut invalid_sig_count = 0usize;
    let mut missing_binary_count = 0usize;

    for entry in &entries {
        match entry.trust.status {
            TrustStatus::VerifiedOs => verified_os_count += 1,
            TrustStatus::VerifiedThirdParty => verified_third_party_count += 1,
            TrustStatus::Unsigned => unsigned_count += 1,
            TrustStatus::InvalidSignature => invalid_sig_count += 1,
            TrustStatus::MissingBinary => missing_binary_count += 1,
            TrustStatus::Unknown => {}
        }
    }

    if hide_verified_os {
        entries.retain(|e| e.trust.status != TrustStatus::VerifiedOs);
    }

    PersistenceAuditReport {
        entries,
        total_count,
        verified_os_count,
        verified_third_party_count,
        unsigned_count,
        invalid_sig_count,
        missing_binary_count,
    }
}

/// Options controlling OS persistence audit behavior.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PersistenceAuditOptions {
    /// Whether to omit [`TrustStatus::VerifiedOs`] entries from the returned `entries` list.
    pub hide_verified_os: bool,
    /// macOS-only opt-in: whether to query `sfltool dumpbtm` for Background Task Management
    /// entries.
    ///
    /// Defaults to `false` because macOS Sequoia/27.x repeatedly displays an interactive
    /// "Allow" prompt for `sfltool` even after prior user approval, whereas LaunchAgents,
    /// LaunchDaemons, and SystemExtensions are already audited directly from disk without prompts.
    pub include_macos_btm: bool,
}

impl PersistenceAuditOptions {
    /// Returns whether macOS `sfltool dumpbtm` inspection should be invoked.
    #[must_use]
    pub const fn should_query_macos_btm(&self) -> bool {
        self.include_macos_btm
    }
}

/// Audits OS persistence mechanisms for the current platform using `paths` for user-scoped
/// directories (supporting synthetic test homes via [`StandardPaths::for_home`]).
///
/// Uses default [`PersistenceAuditOptions`] (`include_macos_btm: false`), so routine macOS
/// scans never spawn `sfltool dumpbtm`.
#[must_use]
pub fn audit_persistence(paths: &StandardPaths, hide_verified_os: bool) -> PersistenceAuditReport {
    audit_persistence_with_options(
        paths,
        PersistenceAuditOptions {
            hide_verified_os,
            ..PersistenceAuditOptions::default()
        },
    )
}

/// Audits OS persistence mechanisms using explicit [`PersistenceAuditOptions`].
#[must_use]
pub fn audit_persistence_with_options(
    paths: &StandardPaths,
    options: PersistenceAuditOptions,
) -> PersistenceAuditReport {
    let mut entries = Vec::new();

    #[cfg(target_os = "linux")]
    {
        collect_linux_persistence(paths, &mut entries);
    }
    #[cfg(target_os = "macos")]
    {
        collect_macos_persistence(paths, options, &mut entries);
    }
    #[cfg(target_os = "windows")]
    {
        collect_windows_persistence(paths, &mut entries);
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = paths;
    }

    collect_agent_hook_persistence(paths, &mut entries);

    build_persistence_report(entries, options.hide_verified_os)
}

/// Evaluates suspicious indicators for a persistence entry and returns human-readable risk notes.
#[must_use]
pub fn evaluate_persistence_risk_notes(
    executable_path: Option<&Path>,
    command_line: Option<&str>,
    trust: &BinaryTrustInfo,
) -> Vec<String> {
    let mut notes = Vec::new();

    match trust.status {
        TrustStatus::Unsigned => {
            notes.push("Unsigned or unverified executable".to_string());
        }
        TrustStatus::InvalidSignature => {
            notes.push("Invalid or tampered code signature".to_string());
        }
        TrustStatus::MissingBinary => {
            notes.push("Referenced executable binary is missing on disk".to_string());
        }
        TrustStatus::VerifiedOs | TrustStatus::VerifiedThirdParty | TrustStatus::Unknown => {}
    }

    let mut added_temp_note = false;
    if let Some(exec) = executable_path {
        let exec_str = exec.to_string_lossy();
        let lower = exec_str.to_ascii_lowercase();
        if is_temp_executable_path(&lower) {
            notes.push(format!(
                "Executable resides in temporary directory: {}",
                exec.display()
            ));
            added_temp_note = true;
        }
        if is_hidden_dotfile_path(exec) {
            notes.push(format!(
                "Executable uses hidden dotfile path: {}",
                exec.display()
            ));
        }
    }

    if let Some(cmd) = command_line {
        if is_suspicious_command_line(cmd) {
            notes.push(
                "Suspicious command-line pattern (download-pipe-to-shell or encoded execution)"
                    .to_string(),
            );
        }
        if !added_temp_note && command_references_temp_dir(cmd) {
            notes
                .push("Command references executable or script in temporary directory".to_string());
        }
    }

    if let Some(daemon_note) = identify_agent_daemon_note("", "", executable_path, command_line) {
        notes.push(daemon_note);
    }

    notes
}

fn is_temp_executable_path(lower_path: &str) -> bool {
    let norm = lower_path.replace('\\', "/");
    norm.starts_with("/tmp/")
        || norm.starts_with("/var/tmp/")
        || norm.starts_with("/private/tmp/")
        || norm.starts_with("/private/var/tmp/")
        || norm.starts_with("/dev/shm/")
        || norm.contains("/appdata/local/temp/")
        || norm.contains("/windows/temp/")
        || norm.contains("%temp%")
        || norm.contains("%tmp%")
}

fn is_hidden_dotfile_path(path: &Path) -> bool {
    let file_hidden = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with('.') && n != "." && n != "..");
    if file_hidden {
        return true;
    }

    const ALLOWED_DOT_DIRS: &[&str] = &[
        ".local", ".config", ".cargo", ".rustup", ".nvm", ".pyenv", ".rbenv", ".sdkman", ".vscode",
    ];
    for comp in path.components() {
        if let std::path::Component::Normal(seg) = comp
            && let Some(s) = seg.to_str()
            && s.starts_with('.')
            && !ALLOWED_DOT_DIRS.contains(&s)
        {
            return true;
        }
    }
    false
}

fn is_suspicious_command_line(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    let has_pipe_shell = (lower.contains("curl ") || lower.contains("wget "))
        && (lower.contains("| sh")
            || lower.contains("|sh")
            || lower.contains("| bash")
            || lower.contains("|bash")
            || lower.contains("| zsh")
            || lower.contains("|zsh"));

    let has_powershell_enc = lower.contains("powershell")
        && (lower.contains(" -enc ")
            || lower.contains(" -encodedcommand ")
            || lower.ends_with(" -enc")
            || lower.contains(" -e "));

    let has_base64_pipe = lower.contains("base64")
        && (lower.contains("| sh") || lower.contains("| bash") || lower.contains("|sh"));

    has_pipe_shell || has_powershell_enc || has_base64_pipe
}

fn command_references_temp_dir(cmd: &str) -> bool {
    let norm = cmd.to_ascii_lowercase().replace('\\', "/");
    [
        "/tmp/",
        "/var/tmp/",
        "/private/tmp/",
        "/private/var/tmp/",
        "/dev/shm/",
        "/appdata/local/temp/",
        "/windows/temp/",
    ]
    .iter()
    .any(|prefix| {
        norm.starts_with(prefix)
            || norm.contains(&format!(" {prefix}"))
            || norm.contains(&format!("\"{prefix}"))
            || norm.contains(&format!("'{prefix}"))
    })
}

fn identify_agent_daemon_note(
    id: &str,
    name: &str,
    executable_path: Option<&Path>,
    command_line: Option<&str>,
) -> Option<String> {
    const DAEMONS: &[(&str, &str)] = &[
        (
            "openclaw-gateway",
            "Persistent AI coding-agent daemon detected: OpenClaw Gateway (openclaw-gateway)",
        ),
        (
            "goosed",
            "Persistent AI coding-agent daemon detected: Goose Daemon (goosed)",
        ),
        (
            "conductor",
            "Persistent AI coding-agent daemon detected: Conductor (conductor)",
        ),
        (
            "orca",
            "Persistent AI coding-agent daemon detected: Orca (orca)",
        ),
    ];

    let mut haystacks = vec![id, name];
    let exec_str = executable_path.map(|p| p.to_string_lossy());
    if let Some(ref s) = exec_str {
        haystacks.push(s.as_ref());
    }
    if let Some(cmd) = command_line {
        haystacks.push(cmd);
    }

    for text in haystacks {
        for token in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '-') {
            let lower = token.to_ascii_lowercase();
            for &(needle, note) in DAEMONS {
                if lower == needle {
                    return Some(note.to_string());
                }
            }
        }
    }
    None
}

/// Extracts the primary executable path from a command line, stripping quotes, systemd prefixes,
/// and common `env` wrappers.
#[must_use]
pub fn extract_executable_path(command_line: &str) -> Option<PathBuf> {
    let mut trimmed = command_line.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Strip systemd ExecStart modifiers (`-`, `@`, `+`, `!`, `!!`).
    while let Some(rest) = trimmed
        .strip_prefix("!!")
        .or_else(|| trimmed.strip_prefix('-'))
        .or_else(|| trimmed.strip_prefix('@'))
        .or_else(|| trimmed.strip_prefix('+'))
        .or_else(|| trimmed.strip_prefix('!'))
    {
        trimmed = rest.trim_start();
    }
    if trimmed.is_empty() {
        return None;
    }

    let first_token = split_first_command_token(trimmed)?;
    if (first_token == "env" || first_token == "/usr/bin/env")
        && let Some(rest) = trimmed.strip_prefix(&first_token)
    {
        let mut cursor = rest.trim_start();
        while let Some(tok) = split_first_command_token(cursor) {
            cursor = cursor[tok.len()..].trim_start();
            // Handle quoted advancement roughly by advancing past matching quotes if needed.
            if tok.contains('=') || tok.starts_with('-') {
                continue;
            }
            return Some(PathBuf::from(tok));
        }
    }

    Some(PathBuf::from(first_token))
}

fn split_first_command_token(input: &str) -> Option<String> {
    let trimmed = input.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        let end = after_quote.find('"')?;
        let tok = after_quote[..end].trim();
        return (!tok.is_empty()).then(|| tok.to_string());
    }
    if let Some(after_quote) = trimmed.strip_prefix('\'') {
        let end = after_quote.find('\'')?;
        let tok = after_quote[..end].trim();
        return (!tok.is_empty()).then(|| tok.to_string());
    }

    // Handle Windows unquoted paths containing spaces when an `.exe` / `.bat` / `.cmd` / `.dll` suffix appears.
    let lower = trimmed.to_ascii_lowercase();
    if (lower.starts_with("c:\\") || lower.starts_with("d:\\") || lower.starts_with('%'))
        && let Some(ext_pos) = [".exe", ".bat", ".cmd", ".ps1", ".dll"]
            .iter()
            .filter_map(|ext| lower.find(ext).map(|p| p + ext.len()))
            .min()
    {
        let after = &trimmed[ext_pos..];
        if after.is_empty() || after.starts_with(char::is_whitespace) {
            return Some(trimmed[..ext_pos].to_string());
        }
    }

    let tok = trimmed.split_whitespace().next()?;
    (!tok.is_empty()).then(|| tok.to_string())
}

fn resolve_executable_trust(exec_path: Option<&Path>) -> BinaryTrustInfo {
    let Some(path) = exec_path else {
        return BinaryTrustInfo {
            status: TrustStatus::Unknown,
            publisher: None,
            authority: None,
            sha256: None,
            detail: "no executable path extracted".to_string(),
        };
    };

    let raw = path.to_string_lossy();
    let looks_windows_path = raw.starts_with(r"\\")
        || (raw.as_bytes().get(1) == Some(&b':')
            && raw.as_bytes().first().is_some_and(u8::is_ascii_alphabetic))
        || raw.starts_with('%');

    if looks_windows_path && !cfg!(target_os = "windows") {
        return BinaryTrustInfo {
            status: TrustStatus::Unknown,
            publisher: None,
            authority: None,
            sha256: None,
            detail: "Windows binary trust check unavailable on non-Windows host".to_string(),
        };
    }

    if path.is_absolute() {
        return verify_binary_trust_local(path);
    }

    if let Some(resolved) = find_in_path(path) {
        return verify_binary_trust_local(&resolved);
    }

    BinaryTrustInfo {
        status: TrustStatus::Unknown,
        publisher: None,
        authority: None,
        sha256: None,
        detail: format!("relative command `{}` not found in PATH", path.display()),
    }
}

fn find_in_path(cmd: &Path) -> Option<PathBuf> {
    let name = cmd.file_name()?;
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn finalize_entry(
    id: String,
    name: String,
    category: PersistenceCategory,
    scope: PersistenceScope,
    enabled: bool,
    definition_path: Option<PathBuf>,
    command_line: Option<String>,
    explicit_exec: Option<PathBuf>,
) -> PersistenceEntry {
    let executable_path =
        explicit_exec.or_else(|| command_line.as_deref().and_then(extract_executable_path));
    let trust = resolve_executable_trust(executable_path.as_deref());
    let mut risk_notes = evaluate_persistence_risk_notes(
        executable_path.as_deref(),
        command_line.as_deref(),
        &trust,
    );
    if let Some(daemon_note) = identify_agent_daemon_note(
        &id,
        &name,
        executable_path.as_deref(),
        command_line.as_deref(),
    ) && !risk_notes.contains(&daemon_note)
    {
        risk_notes.push(daemon_note);
    }

    PersistenceEntry {
        id,
        name,
        category,
        scope,
        enabled,
        definition_path,
        executable_path,
        command_line,
        trust,
        risk_notes,
    }
}

#[cfg(target_os = "linux")]
fn xdg_config_root(paths: &StandardPaths) -> PathBuf {
    if paths.config_dir.file_name().and_then(|n| n.to_str()) == Some("broomie")
        && let Some(parent) = paths.config_dir.parent()
    {
        return parent.to_path_buf();
    }
    paths.config_dir.clone()
}

fn is_real_home(home: &Path) -> bool {
    is_real_home_dir(home)
}

// ---------------------------------------------------------------------------
// Linux persistence collectors & pure parsers
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn collect_linux_persistence(paths: &StandardPaths, out: &mut Vec<PersistenceEntry>) {
    let real_home = is_real_home(&paths.home);
    let config_root = xdg_config_root(paths);

    // 1. XDG autostart (user + system).
    collect_xdg_autostart_persistence(&config_root.join("autostart"), PersistenceScope::User, out);
    if real_home {
        collect_xdg_autostart_persistence(
            Path::new("/etc/xdg/autostart"),
            PersistenceScope::System,
            out,
        );
    }

    // 2. Systemd user & system services/timers.
    collect_systemd_dir_persistence(
        &config_root.join("systemd").join("user"),
        PersistenceScope::User,
        out,
    );
    if real_home {
        collect_systemd_dir_persistence(
            Path::new("/etc/systemd/system"),
            PersistenceScope::System,
            out,
        );
    }

    // 3. Cron jobs (user crontab + /etc/cron.d/*).
    if real_home {
        if let Ok(output) = broomie_platform::run_command_bounded(
            "crontab",
            &["-l"],
            &[],
            std::time::Duration::from_secs(3),
            1024 * 1024,
        ) && output.status.success()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            out.extend(parse_cron_entries(
                &text,
                None,
                PersistenceScope::User,
                false,
            ));
        }
        if let Ok(entries) = std::fs::read_dir("/etc/cron.d") {
            for item in entries.flatten() {
                let path = item.path();
                if path.is_file()
                    && let Ok(content) = std::fs::read_to_string(&path)
                {
                    out.extend(parse_cron_entries(
                        &content,
                        Some(&path),
                        PersistenceScope::System,
                        true,
                    ));
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn collect_xdg_autostart_persistence(
    dir: &Path,
    scope: PersistenceScope,
    out: &mut Vec<PersistenceEntry>,
) {
    let Ok(items) = std::fs::read_dir(dir) else {
        return;
    };
    for item in items.flatten() {
        let path = item.path();
        if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&path) else {
            continue;
        };
        if let Some(startup) = parse_xdg_autostart_desktop(&content, &path) {
            out.push(finalize_entry(
                startup.id,
                startup.name,
                PersistenceCategory::XdgAutostart,
                scope,
                startup.enabled,
                Some(path),
                Some(startup.command),
                None,
            ));
        }
    }
}

#[cfg(target_os = "linux")]
fn collect_systemd_dir_persistence(
    dir: &Path,
    scope: PersistenceScope,
    out: &mut Vec<PersistenceEntry>,
) {
    let mut enabled_wants = HashSet::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for item in entries.flatten() {
            let p = item.path();
            if p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".wants"))
                && let Ok(wants) = std::fs::read_dir(&p)
            {
                for w in wants.flatten() {
                    if let Some(name) = w.file_name().to_str() {
                        enabled_wants.insert(name.to_string());
                    }
                }
            }
        }
    }

    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for item in entries.flatten() {
        let path = item.path();
        let ext = path.extension().and_then(|e| e.to_str());
        if ext != Some("service") && ext != Some("timer") {
            continue;
        }
        if std::fs::read_link(&path).is_ok_and(|t| t == Path::new("/dev/null")) {
            continue;
        }
        let Some(unit_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Ok(content) = std::fs::read_to_string(&path) else {
            continue;
        };
        let enabled = enabled_wants.contains(unit_name);
        if let Some(entry) = parse_systemd_unit_persistence(&content, &path, scope, enabled) {
            out.push(entry);
        }
    }
}

/// Parses a Linux `systemd` `.service` or `.timer` unit file into a [`PersistenceEntry`].
#[must_use]
pub fn parse_systemd_unit_persistence(
    content: &str,
    path: &Path,
    scope: PersistenceScope,
    enabled: bool,
) -> Option<PersistenceEntry> {
    let unit_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())?;
    let is_timer = path.extension().and_then(|e| e.to_str()) == Some("timer");

    let mut section = String::new();
    let mut description: Option<String> = None;
    let mut exec_start: Option<String> = None;
    let mut timer_spec: Option<String> = None;
    let mut target_unit: Option<String> = None;

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line.to_string();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match (section.as_str(), key) {
                ("[Unit]" | "", "Description") if description.is_none() && !val.is_empty() => {
                    description = Some(val.to_string());
                }
                ("[Service]" | "", "ExecStart") => {
                    exec_start = (!val.is_empty()).then(|| val.to_string());
                }
                ("[Timer]" | "", "OnCalendar" | "OnBootSec" | "OnUnitActiveSec")
                    if timer_spec.is_none() && !val.is_empty() =>
                {
                    timer_spec = Some(format!("{key}={val}"));
                }
                ("[Timer]" | "", "Unit") if target_unit.is_none() && !val.is_empty() => {
                    target_unit = Some(val.to_string());
                }
                _ => {}
            }
        }
    }

    let category = if is_timer {
        PersistenceCategory::SystemdTimer
    } else if scope == PersistenceScope::User {
        PersistenceCategory::SystemdUserUnit
    } else {
        PersistenceCategory::SystemdSystemUnit
    };

    let command_line = if is_timer {
        timer_spec.or(target_unit)
    } else {
        exec_start
    };

    if is_timer {
        // Timers trigger another unit rather than executing a binary directly.
        return Some(PersistenceEntry {
            id: unit_name.clone(),
            name: description.unwrap_or(unit_name),
            category,
            scope,
            enabled,
            definition_path: Some(path.to_path_buf()),
            executable_path: None,
            command_line,
            trust: BinaryTrustInfo {
                status: TrustStatus::Unknown,
                publisher: None,
                authority: None,
                sha256: None,
                detail: "systemd timer unit (triggers companion service)".to_string(),
            },
            risk_notes: Vec::new(),
        });
    }

    Some(finalize_entry(
        unit_name.clone(),
        description.unwrap_or(unit_name),
        category,
        scope,
        enabled,
        Some(path.to_path_buf()),
        command_line,
        None,
    ))
}

/// Parses crontab or `/etc/cron.d/*` text into [`PersistenceEntry`] records.
///
/// Set `has_user_field = true` for system `/etc/cron.d/*` files where the 6th column is the
/// username; set `false` for user `crontab -l` entries.
#[must_use]
pub fn parse_cron_entries(
    content: &str,
    source_path: Option<&Path>,
    scope: PersistenceScope,
    has_user_field: bool,
) -> Vec<PersistenceEntry> {
    let mut entries = Vec::new();
    let stem = source_path
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "user-crontab".to_string());

    for (line_idx, raw) in content.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Skip cron environment variable assignments like `PATH=/usr/bin:/bin`.
        if let Some((left, _)) = line.split_once('=')
            && !left.contains(char::is_whitespace)
            && !line.starts_with('@')
        {
            continue;
        }

        let command = if line.starts_with('@') {
            // `@reboot [user] command...`
            let mut parts = line.split_whitespace();
            let _macro_name = parts.next();
            if has_user_field {
                let _user = parts.next();
            }
            let rest: Vec<&str> = parts.collect();
            if rest.is_empty() {
                continue;
            }
            rest.join(" ")
        } else {
            let needed = if has_user_field { 6 } else { 5 };
            let mut tokens = line.split_whitespace();
            let mut valid = true;
            for _ in 0..needed {
                if tokens.next().is_none() {
                    valid = false;
                    break;
                }
            }
            if !valid {
                continue;
            }
            let rest: Vec<&str> = tokens.collect();
            if rest.is_empty() {
                continue;
            }
            rest.join(" ")
        };

        let id = format!("cron:{stem}:{}", line_idx + 1);
        let name = extract_executable_path(&command)
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| id.clone());

        entries.push(finalize_entry(
            id,
            name,
            PersistenceCategory::CronJob,
            scope,
            true,
            source_path.map(Path::to_path_buf),
            Some(command),
            None,
        ));
    }

    entries
}

// ---------------------------------------------------------------------------
// macOS persistence collectors & pure parsers
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
fn collect_macos_persistence(
    paths: &StandardPaths,
    options: PersistenceAuditOptions,
    out: &mut Vec<PersistenceEntry>,
) {
    let real_home = is_real_home(&paths.home);
    let mut plist_dirs = vec![(
        paths.home.join("Library").join("LaunchAgents"),
        PersistenceCategory::LaunchAgent,
        PersistenceScope::User,
    )];

    if real_home {
        plist_dirs.push((
            PathBuf::from("/Library/LaunchAgents"),
            PersistenceCategory::LaunchAgent,
            PersistenceScope::System,
        ));
        plist_dirs.push((
            PathBuf::from("/Library/LaunchDaemons"),
            PersistenceCategory::LaunchDaemon,
            PersistenceScope::System,
        ));
        plist_dirs.push((
            PathBuf::from("/System/Library/LaunchDaemons"),
            PersistenceCategory::LaunchDaemon,
            PersistenceScope::System,
        ));
    }

    for (dir, category, scope) in plist_dirs {
        let Ok(items) = std::fs::read_dir(&dir) else {
            continue;
        };
        for item in items.flatten() {
            let path = item.path();
            if path.extension().and_then(|e| e.to_str()) != Some("plist") {
                continue;
            }
            if let Some(content) = read_plist_as_xml_text(&path)
                && let Some(entry) =
                    parse_launch_plist_persistence(&content, &path, category, scope)
            {
                out.push(entry);
            }
        }
    }

    if real_home {
        // Do NOT spawn `sfltool dumpbtm` during routine/default persistence scans:
        // macOS Sequoia/27.x repeatedly prompts the user to "Allow" `sfltool` even
        // after prior approvals, while LaunchAgents/LaunchDaemons/SystemExtensions
        // are already read directly from disk without prompting.
        if options.should_query_macos_btm() {
            collect_macos_btm_entries(out);
        }

        let sys_ext_path = Path::new("/Library/SystemExtensions/db.plist");
        if let Some(content) = read_plist_as_xml_text(sys_ext_path) {
            out.extend(parse_macos_system_extensions_plist(&content, sys_ext_path));
        }
    }
}

#[cfg(target_os = "macos")]
fn collect_macos_btm_entries(out: &mut Vec<PersistenceEntry>) {
    if let Ok(output) = broomie_platform::run_command_bounded(
        "sfltool",
        &["dumpbtm"],
        &[],
        std::time::Duration::from_secs(3),
        4 * 1024 * 1024,
    ) && output.status.success()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        out.extend(parse_sfltool_dumpbtm(&text));
    }
}

#[cfg(target_os = "macos")]
fn read_plist_as_xml_text(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    if bytes.starts_with(b"bplist") {
        let args = [
            std::ffi::OsStr::new("-convert"),
            std::ffi::OsStr::new("xml1"),
            std::ffi::OsStr::new("-o"),
            std::ffi::OsStr::new("-"),
            path.as_os_str(),
        ];
        let output = broomie_platform::run_command_bounded_os(
            "plutil",
            &args,
            &[],
            std::time::Duration::from_secs(3),
            2 * 1024 * 1024,
        )
        .ok()?;
        if output.status.success() {
            return String::from_utf8(output.stdout).ok();
        }
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// Parses a macOS LaunchAgent / LaunchDaemon XML `.plist` into a [`PersistenceEntry`].
#[must_use]
pub fn parse_launch_plist_persistence(
    content: &str,
    path: &Path,
    category: PersistenceCategory,
    scope: PersistenceScope,
) -> Option<PersistenceEntry> {
    let startup = parse_launch_agent_plist(content, path)?;
    Some(finalize_entry(
        startup.id,
        startup.name,
        category,
        scope,
        startup.enabled,
        Some(path.to_path_buf()),
        Some(startup.command),
        None,
    ))
}

/// Parses `sfltool dumpbtm` text output on macOS into [`PersistenceEntry`] records.
#[must_use]
pub fn parse_sfltool_dumpbtm(output: &str) -> Vec<PersistenceEntry> {
    #[derive(Default)]
    struct BtmBlock {
        name: Option<String>,
        identifier: Option<String>,
        item_type: Option<String>,
        disposition: Option<String>,
        url: Option<String>,
        executable_path: Option<String>,
    }

    impl BtmBlock {
        fn into_entry(self) -> Option<PersistenceEntry> {
            let id = self.identifier.clone().or_else(|| self.name.clone())?;
            let name = self.name.unwrap_or_else(|| id.clone());
            let type_lower = self.item_type.as_deref().unwrap_or("").to_ascii_lowercase();

            let category = if type_lower.contains("login") {
                PersistenceCategory::LoginItem
            } else if type_lower.contains("daemon") {
                PersistenceCategory::LaunchDaemon
            } else if type_lower.contains("agent") {
                PersistenceCategory::LaunchAgent
            } else {
                PersistenceCategory::BackgroundTaskBtm
            };

            let disp_lower = self
                .disposition
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase();
            let enabled = !(disp_lower.contains("disabled") || disp_lower.contains("not allowed"));

            let url_path = self.url.as_deref().and_then(|u| {
                u.strip_prefix("file://")
                    .map(|p| PathBuf::from(p.trim_end_matches('/')))
            });
            let exec_path = self
                .executable_path
                .as_deref()
                .map(PathBuf::from)
                .or_else(|| url_path.clone());

            let scope = if category == PersistenceCategory::LaunchDaemon
                || exec_path
                    .as_deref()
                    .is_some_and(|p| p.starts_with("/Library") || p.starts_with("/System"))
            {
                PersistenceScope::System
            } else {
                PersistenceScope::User
            };

            let cmd = exec_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .or(self.url);

            Some(finalize_entry(
                id, name, category, scope, enabled, url_path, cmd, exec_path,
            ))
        }
    }

    let mut entries = Vec::new();
    let mut current: Option<BtmBlock> = None;

    for raw in output.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        // Item headers look like `#1:` or `#12:` in `sfltool dumpbtm`.
        if line.starts_with('#')
            && line.ends_with(':')
            && line[1..line.len() - 1].chars().all(|c| c.is_ascii_digit())
        {
            if let Some(prev) = current.take()
                && let Some(entry) = prev.into_entry()
            {
                entries.push(entry);
            }
            current = Some(BtmBlock::default());
            continue;
        }

        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if val.is_empty() || val == "(null)" {
            continue;
        }

        if key == "UUID" && current.is_none() {
            current = Some(BtmBlock::default());
        }
        let Some(block) = current.as_mut() else {
            continue;
        };
        match key {
            "Name" => block.name = Some(val.to_string()),
            "Identifier" => block.identifier = Some(val.to_string()),
            "Type" => block.item_type = Some(val.to_string()),
            "Disposition" => block.disposition = Some(val.to_string()),
            "URL" => block.url = Some(val.to_string()),
            "Executable Path" => block.executable_path = Some(val.to_string()),
            _ => {}
        }
    }

    if let Some(last) = current
        && let Some(entry) = last.into_entry()
    {
        entries.push(entry);
    }

    entries
}

/// Parses macOS `/Library/SystemExtensions/db.plist` XML into [`PersistenceEntry`] records.
#[must_use]
pub fn parse_macos_system_extensions_plist(content: &str, path: &Path) -> Vec<PersistenceEntry> {
    let mut entries = Vec::new();
    let key_tag = "<key>extensions</key>";
    let slice = if let Some(idx) = content.find(key_tag) {
        &content[idx + key_tag.len()..]
    } else {
        content
    };

    // Walk each `<dict> ... </dict>` extension entry inside the extensions array.
    let mut rest = slice;
    while let Some(dict_start) = rest.find("<dict>") {
        let after_open = &rest[dict_start..];
        let Some(dict_end) = find_matching_dict_end(after_open) else {
            break;
        };
        let block = &after_open[..dict_end];
        rest = &after_open[dict_end..];

        let Some(identifier) = extract_plist_string(block, "identifier") else {
            continue;
        };
        let state = extract_plist_string(block, "state").unwrap_or_default();
        let enabled = state.contains("activated");
        let origin_path = extract_plist_string(block, "originPath")
            .or_else(|| extract_plist_string(block, "relative"));
        let exec_path = origin_path.as_deref().map(PathBuf::from);
        let team_id = extract_plist_string(block, "teamID");

        let mut entry = finalize_entry(
            identifier.clone(),
            identifier,
            PersistenceCategory::SystemExtension,
            PersistenceScope::System,
            enabled,
            Some(path.to_path_buf()),
            origin_path,
            exec_path,
        );
        if let Some(tid) = team_id
            && entry.trust.authority.is_none()
        {
            entry.trust.authority = Some(tid);
        }
        entries.push(entry);
    }

    entries
}

fn find_matching_dict_end(s: &str) -> Option<usize> {
    let mut depth = 0usize;
    let mut idx = 0usize;
    while idx < s.len() {
        if s[idx..].starts_with("<dict>") {
            depth += 1;
            idx += "<dict>".len();
        } else if s[idx..].starts_with("</dict>") {
            depth = depth.saturating_sub(1);
            idx += "</dict>".len();
            if depth == 0 {
                return Some(idx);
            }
        } else {
            let step = s[idx..].chars().next().map_or(1, char::len_utf8);
            idx += step;
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Windows persistence collectors & pure parsers
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
fn collect_windows_persistence(paths: &StandardPaths, out: &mut Vec<PersistenceEntry>) {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    // 1. Reuse startup folder & Run keys (plus RunOnce).
    let profile = broomie_platform::PlatformProfile::detect();
    if let Ok(startup_items) = crate::startup::list_startup_entries(&profile, paths) {
        for s in startup_items {
            let scope = if s.source_path.as_deref().is_some_and(|p| {
                p.to_string_lossy()
                    .to_ascii_lowercase()
                    .contains("programdata")
            }) {
                PersistenceScope::System
            } else {
                PersistenceScope::User
            };
            out.push(finalize_entry(
                s.id,
                s.name,
                PersistenceCategory::WindowsRunKey,
                scope,
                s.enabled,
                s.source_path,
                Some(s.command),
                None,
            ));
        }
    }

    if is_real_home(&paths.home) {
        for (root, subkey, scope) in [
            (
                HKEY_CURRENT_USER,
                "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                PersistenceScope::User,
            ),
            (
                HKEY_LOCAL_MACHINE,
                "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                PersistenceScope::System,
            ),
        ] {
            for (name, cmd) in read_windows_reg_string_values(root, subkey) {
                out.push(finalize_entry(
                    format!("RunOnce:{name}"),
                    name,
                    PersistenceCategory::WindowsRunKey,
                    scope,
                    true,
                    None,
                    Some(cmd),
                    None,
                ));
            }
        }

        // 2. Scheduled Tasks via `schtasks` CSV verbose output.
        if let Ok(output) = broomie_platform::run_command_bounded(
            "schtasks",
            &["/Query", concat!("/F", "O"), "CSV", "/V"],
            &[],
            std::time::Duration::from_secs(5),
            8 * 1024 * 1024,
        ) && output.status.success()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            out.extend(parse_windows_schtasks_csv(&text));
        }

        // 3. Services via `HKLM\SYSTEM\CurrentControlSet\Services`.
        collect_windows_registry_services(out);

        // 4. Shell Context Menu handlers via `reg query` / registry.
        for (hive_label, subkey, scope) in [
            (
                "HKCU",
                r"HKCU\Software\Classes\*\shellex\ContextMenuHandlers",
                PersistenceScope::User,
            ),
            (
                "HKLM",
                r"HKLM\Software\Classes\*\shellex\ContextMenuHandlers",
                PersistenceScope::System,
            ),
            (
                "HKCU",
                r"HKCU\Software\Classes\Directory\Background\shell",
                PersistenceScope::User,
            ),
            (
                "HKLM",
                r"HKLM\Software\Classes\Directory\Background\shell",
                PersistenceScope::System,
            ),
        ] {
            let _ = (hive_label, scope);
            if let Ok(output) = broomie_platform::run_command_bounded(
                "reg",
                &["query", subkey, "/s"],
                &[],
                std::time::Duration::from_secs(3),
                4 * 1024 * 1024,
            ) && output.status.success()
            {
                let text = String::from_utf8_lossy(&output.stdout);
                out.extend(parse_windows_shell_context_menu_text(&text));
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn read_windows_reg_string_values(
    root: windows_sys::Win32::System::Registry::HKEY,
    subkey: &str,
) -> Vec<(String, String)> {
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY, KEY_READ, REG_EXPAND_SZ, REG_SZ, RegCloseKey, RegEnumValueW, RegOpenKeyExW,
    };

    let mut out = Vec::new();
    let wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey: HKEY = std::ptr::null_mut();
    // SAFETY: `wide` is null-terminated UTF-16 and `hkey` receives the opened handle.
    let rc = unsafe { RegOpenKeyExW(root, wide.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != ERROR_SUCCESS || hkey.is_null() {
        return out;
    }

    let mut idx = 0u32;
    let mut name_buf = vec![0u16; 512];
    let mut data_buf = vec![0u8; 4096];
    loop {
        let mut name_len = name_buf.len() as u32;
        let mut val_type = 0u32;
        let mut data_bytes = data_buf.len() as u32;
        // SAFETY: `hkey` is valid and buffer lengths match their capacities.
        let step = unsafe {
            RegEnumValueW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                &mut val_type,
                data_buf.as_mut_ptr(),
                &mut data_bytes,
            )
        };
        if step == ERROR_NO_MORE_ITEMS || step != ERROR_SUCCESS {
            break;
        }
        idx = idx.saturating_add(1);
        if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
            continue;
        }
        let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let wide_slice: Vec<u16> = data_buf[..(data_bytes as usize).min(data_buf.len())]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .take_while(|&ch| ch != 0)
            .collect();
        let val = String::from_utf16_lossy(&wide_slice);
        out.push((name, val));
    }

    // SAFETY: `hkey` was opened with `RegOpenKeyExW`.
    unsafe {
        RegCloseKey(hkey);
    }
    out
}

#[cfg(target_os = "windows")]
fn collect_windows_registry_services(out: &mut Vec<PersistenceEntry>) {
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ, RegCloseKey,
        RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
    };

    let base_subkey = "SYSTEM\\CurrentControlSet\\Services";
    let wide_base: Vec<u16> = base_subkey
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut base_hkey: HKEY = std::ptr::null_mut();
    // SAFETY: `wide_base` is null-terminated UTF-16.
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide_base.as_ptr(),
            0,
            KEY_READ,
            &mut base_hkey,
        )
    } != ERROR_SUCCESS
        || base_hkey.is_null()
    {
        return;
    }

    let mut idx = 0u32;
    let mut name_buf = vec![0u16; 256];
    loop {
        let mut name_len = name_buf.len() as u32;
        // SAFETY: `base_hkey` is open and `name_buf` capacity is `name_len`.
        let rc = unsafe {
            RegEnumKeyExW(
                base_hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc == ERROR_NO_MORE_ITEMS || rc != ERROR_SUCCESS {
            break;
        }
        idx = idx.saturating_add(1);
        let svc_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let svc_path = format!("{base_subkey}\\{svc_name}");
        let wide_svc: Vec<u16> = svc_path.encode_utf16().chain(std::iter::once(0)).collect();
        let mut svc_hkey: HKEY = std::ptr::null_mut();
        // SAFETY: `wide_svc` is null-terminated UTF-16.
        if unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                wide_svc.as_ptr(),
                0,
                KEY_READ,
                &mut svc_hkey,
            )
        } != ERROR_SUCCESS
            || svc_hkey.is_null()
        {
            continue;
        }

        let query_str = |val_name: &str| -> Option<String> {
            let w: Vec<u16> = val_name.encode_utf16().chain(std::iter::once(0)).collect();
            let mut ty = 0u32;
            let mut buf = vec![0u8; 2048];
            let mut sz = buf.len() as u32;
            // SAFETY: `svc_hkey` is open and `w` is null-terminated.
            let r = unsafe {
                RegQueryValueExW(
                    svc_hkey,
                    w.as_ptr(),
                    std::ptr::null_mut(),
                    &mut ty,
                    buf.as_mut_ptr(),
                    &mut sz,
                )
            };
            if r != ERROR_SUCCESS || (ty != REG_SZ && ty != REG_EXPAND_SZ) {
                return None;
            }
            let wide_slice: Vec<u16> = buf[..(sz as usize).min(buf.len())]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .take_while(|&ch| ch != 0)
                .collect();
            Some(String::from_utf16_lossy(&wide_slice))
        };

        let query_dword = |val_name: &str| -> Option<u32> {
            let w: Vec<u16> = val_name.encode_utf16().chain(std::iter::once(0)).collect();
            let mut ty = 0u32;
            let mut bytes = [0u8; 4];
            let mut sz = 4u32;
            // SAFETY: `svc_hkey` is open and `bytes` holds 4 bytes for a DWORD.
            let r = unsafe {
                RegQueryValueExW(
                    svc_hkey,
                    w.as_ptr(),
                    std::ptr::null_mut(),
                    &mut ty,
                    bytes.as_mut_ptr(),
                    &mut sz,
                )
            };
            (r == ERROR_SUCCESS && ty == REG_DWORD && sz == 4).then(|| u32::from_le_bytes(bytes))
        };

        if let Some(image_path) = query_str("ImagePath") {
            let display_name = query_str("DisplayName").unwrap_or_else(|| svc_name.clone());
            let start = query_dword("Start").unwrap_or(3);
            let enabled = start != 4;
            out.push(finalize_entry(
                svc_name,
                display_name,
                PersistenceCategory::WindowsService,
                PersistenceScope::System,
                enabled,
                None,
                Some(image_path),
                None,
            ));
        }

        // SAFETY: `svc_hkey` was opened via `RegOpenKeyExW`.
        unsafe {
            RegCloseKey(svc_hkey);
        }
    }

    // SAFETY: `base_hkey` was opened via `RegOpenKeyExW`.
    unsafe {
        RegCloseKey(base_hkey);
    }
}

/// Parses Windows `schtasks` verbose CSV query output into [`PersistenceEntry`] records.
#[must_use]
pub fn parse_windows_schtasks_csv(csv: &str) -> Vec<PersistenceEntry> {
    let mut rows = parse_csv_rows(csv);
    if rows.is_empty() {
        return Vec::new();
    }

    let header = rows.remove(0);
    let col_idx = |names: &[&str]| -> Option<usize> {
        header.iter().position(|h| {
            let clean = h.trim().trim_start_matches('\u{feff}');
            names.iter().any(|n| clean.eq_ignore_ascii_case(n))
        })
    };

    let task_name_idx = col_idx(&["TaskName", "Task Name"]);
    let task_run_idx = col_idx(&["Task To Run", "Command"]);
    let state_idx = col_idx(&["Scheduled Task State", "State"]);
    let status_idx = col_idx(&["Status"]);
    let author_idx = col_idx(&["Author"]);

    let Some(name_i) = task_name_idx else {
        return Vec::new();
    };

    let mut entries = Vec::new();
    let mut seen_ids = HashSet::new();

    for row in rows {
        let Some(task_name) = row.get(name_i).map(|s| s.trim()).filter(|s| !s.is_empty()) else {
            continue;
        };
        // `schtasks /v` sometimes repeats header rows or emits informational rows.
        if task_name.eq_ignore_ascii_case("TaskName") || task_name.eq_ignore_ascii_case("Task Name")
        {
            continue;
        }
        let command = task_run_idx
            .and_then(|i| row.get(i))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("N/A"));

        let Some(cmd) = command else {
            continue;
        };

        if !seen_ids.insert(task_name.to_string()) {
            continue;
        }

        let state_val = state_idx
            .and_then(|i| row.get(i))
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let status_val = status_idx
            .and_then(|i| row.get(i))
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();

        let enabled = !state_val.contains("disabled") && status_val != "disabled";

        let author = author_idx
            .and_then(|i| row.get(i))
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let scope = if task_name.starts_with(r"\Microsoft\")
            || author.contains("microsoft")
            || author == "system"
        {
            PersistenceScope::System
        } else {
            PersistenceScope::User
        };

        let display_name = task_name
            .rsplit('\\')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(task_name)
            .to_string();

        entries.push(finalize_entry(
            task_name.to_string(),
            display_name,
            PersistenceCategory::WindowsScheduledTask,
            scope,
            enabled,
            None,
            Some(cmd),
            None,
        ));
    }

    entries
}

fn parse_csv_rows(input: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for raw_line in input.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let mut fields = Vec::new();
        let mut cur = String::new();
        let mut in_quotes = false;
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            if in_quotes {
                if c == '"' {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        cur.push('"');
                    } else {
                        in_quotes = false;
                    }
                } else {
                    cur.push(c);
                }
            } else if c == '"' {
                in_quotes = true;
            } else if c == ',' {
                fields.push(std::mem::take(&mut cur));
            } else {
                cur.push(c);
            }
        }
        fields.push(cur);
        rows.push(fields);
    }
    rows
}

/// Parses `sc qc` / multi-service key-value output into [`PersistenceEntry`] records.
#[must_use]
pub fn parse_windows_services_text(output: &str) -> Vec<PersistenceEntry> {
    #[derive(Default)]
    struct SvcBlock {
        name: Option<String>,
        display_name: Option<String>,
        binary_path: Option<String>,
        start_type: Option<String>,
    }

    impl SvcBlock {
        fn into_entry(self) -> Option<PersistenceEntry> {
            let name = self.name?;
            let display = self.display_name.unwrap_or_else(|| name.clone());
            let start_lower = self
                .start_type
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase();
            let enabled = !start_lower.contains("disabled") && start_lower != "4";
            Some(finalize_entry(
                name,
                display,
                PersistenceCategory::WindowsService,
                PersistenceScope::System,
                enabled,
                None,
                self.binary_path,
                None,
            ))
        }
    }

    let mut entries = Vec::new();
    let mut cur = SvcBlock::default();

    for raw in output.lines() {
        let line = raw.trim();
        if line.is_empty() {
            if cur.name.is_some()
                && let Some(entry) = std::mem::take(&mut cur).into_entry()
            {
                entries.push(entry);
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_uppercase();
            let val = v.trim();
            match key.as_str() {
                "SERVICE_NAME" => {
                    if cur.name.is_some()
                        && let Some(entry) = std::mem::take(&mut cur).into_entry()
                    {
                        entries.push(entry);
                    }
                    cur.name = Some(val.to_string());
                }
                "DISPLAY_NAME" => cur.display_name = Some(val.to_string()),
                "BINARY_PATH_NAME" => cur.binary_path = Some(val.to_string()),
                "START_TYPE" => cur.start_type = Some(val.to_string()),
                _ => {}
            }
        }
    }

    if cur.name.is_some()
        && let Some(entry) = cur.into_entry()
    {
        entries.push(entry);
    }

    entries
}

/// Parses `reg query ... /s` output for Windows Shell Context Menu handlers
/// (`ContextMenuHandlers` / `Directory\Background\shell`) into [`PersistenceEntry`] records.
#[must_use]
pub fn parse_windows_shell_context_menu_text(output: &str) -> Vec<PersistenceEntry> {
    let mut entries = Vec::new();
    let mut current_key: Option<String> = None;

    let mut flush = |key: &str, value: Option<String>| {
        let leaf = key.rsplit('\\').next().unwrap_or(key);
        // Skip parent container keys and nested `command` subkeys that already belong to the verb.
        let lower = key.to_ascii_lowercase();
        if leaf.eq_ignore_ascii_case("ContextMenuHandlers") || leaf.eq_ignore_ascii_case("shell") {
            return;
        }
        let scope = if lower.starts_with("hkey_local_machine") || lower.starts_with("hklm") {
            PersistenceScope::System
        } else {
            PersistenceScope::User
        };

        let handler_name = if leaf.eq_ignore_ascii_case("command") {
            key.rsplit('\\').nth(1).unwrap_or(leaf).to_string()
        } else {
            leaf.to_string()
        };

        entries.push(finalize_entry(
            key.to_string(),
            handler_name,
            PersistenceCategory::WindowsShellContextMenu,
            scope,
            true,
            None,
            value,
            None,
        ));
    };

    let mut pending_value: Option<String> = None;
    for raw in output.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("HKEY_")
            || trimmed.starts_with("HKCU\\")
            || trimmed.starts_with("HKLM\\")
        {
            if let Some(prev) = current_key.take()
                && pending_value.is_some()
            {
                flush(&prev, pending_value.take());
            }
            pending_value = None;
            current_key = Some(trimmed.to_string());
        } else if current_key.is_some()
            && (trimmed.starts_with("(Default)")
                || trimmed.contains("REG_SZ")
                || trimmed.contains("REG_EXPAND_SZ"))
        {
            // Format: `(Default)    REG_SZ    {CLSID}` or `C:\path\tool.exe "%V"`
            if let Some(idx) = trimmed
                .find("REG_EXPAND_SZ")
                .or_else(|| trimmed.find("REG_SZ"))
            {
                let after = trimmed[idx..]
                    .trim_start_matches("REG_EXPAND_SZ")
                    .trim_start_matches("REG_SZ")
                    .trim();
                if !after.is_empty() && after != "(value not set)" {
                    pending_value = Some(after.to_string());
                }
            }
        }
    }

    if let Some(last) = current_key
        && pending_value.is_some()
    {
        flush(&last, pending_value);
    }

    entries
}

// ---------------------------------------------------------------------------
// Coding-agent & IDE shell hook collectors & pure parsers
// ---------------------------------------------------------------------------

fn collect_agent_hook_persistence(paths: &StandardPaths, out: &mut Vec<PersistenceEntry>) {
    const MAX_HOOK_FILE_BYTES: u64 = 1024 * 1024;
    let mut candidate_files = Vec::new();

    let claude_dir = paths.home.join(".claude");
    if claude_dir.is_dir()
        && let Ok(items) = std::fs::read_dir(&claude_dir)
    {
        for item in items.flatten() {
            let p = item.path();
            if let Some(name) = p.file_name().and_then(|n| n.to_str())
                && name.starts_with("settings")
                && name.ends_with(".json")
            {
                candidate_files.push(p);
            }
        }
    }

    candidate_files.push(paths.home.join(".trae").join("hooks.json"));

    let kiro_hooks_dir = paths.home.join(".kiro").join("hooks");
    if kiro_hooks_dir.is_dir()
        && let Ok(items) = std::fs::read_dir(&kiro_hooks_dir)
    {
        for item in items.flatten() {
            let p = item.path();
            let ext = p.extension().and_then(|e| e.to_str());
            if matches!(ext, Some("json" | "hook")) {
                candidate_files.push(p);
            }
        }
    }

    for path in candidate_files {
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_HOOK_FILE_BYTES {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(&path) {
            out.extend(parse_agent_hooks_json(&path, &raw));
        }
    }
}

fn scope_for_hook_path(path: &Path) -> PersistenceScope {
    let norm = path.to_string_lossy().replace('\\', "/");
    if norm.starts_with("/etc/") || norm.starts_with("/Library/") || norm.starts_with("/System/") {
        PersistenceScope::System
    } else {
        PersistenceScope::User
    }
}

fn entry_enabled_from_json(obj: &serde_json::Map<String, serde_json::Value>) -> bool {
    if obj
        .get("disabled")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        return false;
    }
    obj.get("enabled")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true)
}

fn extract_task_command_line(obj: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    let cmd = obj
        .get("command")
        .and_then(serde_json::Value::as_str)?
        .trim();
    if cmd.is_empty() {
        return None;
    }
    let Some(args) = obj.get("args").and_then(serde_json::Value::as_array) else {
        return Some(cmd.to_string());
    };
    let mut parts = vec![cmd.to_string()];
    for arg in args {
        if let Some(s) = arg.as_str() {
            parts.push(s.to_string());
        } else if let Some(s) = arg.get("value").and_then(serde_json::Value::as_str) {
            parts.push(s.to_string());
        }
    }
    Some(parts.join(" "))
}

/// Parses coding-agent and IDE shell hook JSON/JSONC files into [`PersistenceEntry`] records
/// with [`PersistenceCategory::AgentHook`].
///
/// Supports:
/// - Claude Code `.claude/settings*.json` (`hooks.<Event>[*].hooks[*].command`)
/// - Trae `hooks.json` (`hooks` object or array)
/// - Kiro `.kiro/hooks/*.json` (`then.command` / `action.command`)
/// - VS Code `.vscode/tasks.json` tasks configured with `"runOn": "folderOpen"`
#[must_use]
pub fn parse_agent_hooks_json(path: &Path, raw: &str) -> Vec<PersistenceEntry> {
    let Some(root) = crate::secret_hygiene::parse_json_lenient(raw) else {
        return Vec::new();
    };
    let scope = scope_for_hook_path(path);
    let stem = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("hooks.json");
    let mut entries = Vec::new();

    // 1. Claude / Trae `hooks` object or array.
    if let Some(hooks_val) = root.get("hooks") {
        if let Some(hooks_obj) = hooks_val.as_object() {
            for (event_name, event_list) in hooks_obj {
                let Some(arr) = event_list.as_array() else {
                    continue;
                };
                for (block_idx, block) in arr.iter().enumerate() {
                    let Some(block_obj) = block.as_object() else {
                        if let Some(cmd) = block.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            entries.push(finalize_entry(
                                format!("agent-hook:{stem}:{event_name}:{block_idx}"),
                                format!("Agent hook ({event_name})"),
                                PersistenceCategory::AgentHook,
                                scope,
                                true,
                                Some(path.to_path_buf()),
                                Some(cmd.to_string()),
                                None,
                            ));
                        }
                        continue;
                    };

                    let block_enabled = entry_enabled_from_json(block_obj);
                    let matcher = block_obj
                        .get("matcher")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());

                    if let Some(nested) =
                        block_obj.get("hooks").and_then(serde_json::Value::as_array)
                    {
                        for (hook_idx, hook_item) in nested.iter().enumerate() {
                            let Some(hook_obj) = hook_item.as_object() else {
                                continue;
                            };
                            let Some(cmd) = hook_obj
                                .get("command")
                                .and_then(serde_json::Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            else {
                                continue;
                            };
                            let label = match matcher {
                                Some(m) => format!("Agent hook ({event_name}: {m})"),
                                None => format!("Agent hook ({event_name})"),
                            };
                            entries.push(finalize_entry(
                                format!("agent-hook:{stem}:{event_name}:{block_idx}:{hook_idx}"),
                                label,
                                PersistenceCategory::AgentHook,
                                scope,
                                block_enabled && entry_enabled_from_json(hook_obj),
                                Some(path.to_path_buf()),
                                Some(cmd.to_string()),
                                None,
                            ));
                        }
                    } else if let Some(cmd) = block_obj
                        .get("command")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let label = block_obj
                            .get("name")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_string)
                            .unwrap_or_else(|| match matcher {
                                Some(m) => format!("Agent hook ({event_name}: {m})"),
                                None => format!("Agent hook ({event_name})"),
                            });
                        entries.push(finalize_entry(
                            format!("agent-hook:{stem}:{event_name}:{block_idx}"),
                            label,
                            PersistenceCategory::AgentHook,
                            scope,
                            block_enabled,
                            Some(path.to_path_buf()),
                            Some(cmd.to_string()),
                            None,
                        ));
                    }
                }
            }
        } else if let Some(hooks_arr) = hooks_val.as_array() {
            collect_flat_hook_array(hooks_arr, stem, path, scope, &mut entries);
        }
    } else if let Some(top_arr) = root.as_array() {
        collect_flat_hook_array(top_arr, stem, path, scope, &mut entries);
    }

    // 2. Kiro `.kiro/hooks/*.json` (`then.command` / `action.command`).
    if let Some(root_obj) = root.as_object() {
        let action_obj = root_obj
            .get("then")
            .or_else(|| root_obj.get("action"))
            .and_then(serde_json::Value::as_object);
        let kiro_cmd = action_obj
            .and_then(|a| a.get("command").and_then(serde_json::Value::as_str))
            .or_else(|| {
                if root_obj.contains_key("when") {
                    root_obj.get("command").and_then(serde_json::Value::as_str)
                } else {
                    None
                }
            })
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if let Some(cmd) = kiro_cmd {
            let name = root_obj
                .get("name")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(stem)
                .to_string();
            entries.push(finalize_entry(
                format!("agent-hook:kiro:{stem}"),
                name,
                PersistenceCategory::AgentHook,
                scope,
                entry_enabled_from_json(root_obj),
                Some(path.to_path_buf()),
                Some(cmd.to_string()),
                None,
            ));
        }

        // 3. VS Code `.vscode/tasks.json` (`"runOn": "folderOpen"`).
        if let Some(tasks) = root_obj.get("tasks").and_then(serde_json::Value::as_array) {
            for (idx, task) in tasks.iter().enumerate() {
                let Some(task_obj) = task.as_object() else {
                    continue;
                };
                let run_on = task_obj
                    .get("runOptions")
                    .and_then(serde_json::Value::as_object)
                    .and_then(|ro| ro.get("runOn"))
                    .or_else(|| task_obj.get("runOn"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if !run_on.eq_ignore_ascii_case("folderOpen") {
                    continue;
                }
                let Some(cmd) = extract_task_command_line(task_obj) else {
                    continue;
                };
                let label = task_obj
                    .get("label")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("VS Code folderOpen task #{idx}"));
                entries.push(finalize_entry(
                    format!("agent-hook:vscode-task:{stem}:{idx}"),
                    label,
                    PersistenceCategory::AgentHook,
                    scope,
                    entry_enabled_from_json(task_obj),
                    Some(path.to_path_buf()),
                    Some(cmd),
                    None,
                ));
            }
        }
    }

    entries
}

fn collect_flat_hook_array(
    arr: &[serde_json::Value],
    stem: &str,
    path: &Path,
    scope: PersistenceScope,
    out: &mut Vec<PersistenceEntry>,
) {
    for (idx, item) in arr.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(cmd) = obj
            .get("command")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let name = obj
            .get("name")
            .or_else(|| obj.get("event"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("Agent hook #{idx}"));
        out.push(finalize_entry(
            format!("agent-hook:{stem}:{idx}"),
            name,
            PersistenceCategory::AgentHook,
            scope,
            entry_enabled_from_json(obj),
            Some(path.to_path_buf()),
            Some(cmd.to_string()),
            None,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_persistence_options_never_query_macos_btm() {
        let defaults = PersistenceAuditOptions::default();
        assert!(!defaults.hide_verified_os);
        assert!(!defaults.include_macos_btm);
        assert!(!defaults.should_query_macos_btm());

        let opt_in = PersistenceAuditOptions {
            include_macos_btm: true,
            ..PersistenceAuditOptions::default()
        };
        assert!(opt_in.should_query_macos_btm());
    }

    #[test]
    fn parse_sfltool_dumpbtm_preserves_parser_behavior() {
        let sample = "\
 #1:
                 Name: Sample Agent
                 Type: agent (0x8)
          Disposition: [enabled, allowed]
           Identifier: com.example.agent
      Executable Path: /tmp/sample-agent
";
        let entries = parse_sfltool_dumpbtm(sample);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, "com.example.agent");
        assert_eq!(entries[0].category, PersistenceCategory::LaunchAgent);
        assert!(entries[0].enabled);
    }

    #[test]
    fn audit_persistence_uses_default_non_btm_options() {
        let temp = tempfile::tempdir().expect("tempdir");
        let paths = StandardPaths::for_home(temp.path().to_path_buf());
        let report_default = audit_persistence(&paths, false);
        let report_explicit =
            audit_persistence_with_options(&paths, PersistenceAuditOptions::default());
        assert_eq!(report_default, report_explicit);
    }
}
