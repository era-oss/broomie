//! Cross-platform OS persistence & code-signature security audit (F13).
//!
//! Enumerates user and system persistence mechanisms across Linux, macOS, and Windows,
//! verifies local binary trust via [`broomie_platform::trust::verify_binary_trust_local`],
//! and flags suspicious executable locations or command-line patterns.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};

use broomie_platform::trust::{BinaryTrustInfo, TrustStatus, verify_binary_trust_local};
use broomie_platform::{StandardPaths, is_real_home_dir};
use serde::{Deserialize, Serialize};

use crate::startup::parse_launch_agent_plist;
#[cfg(target_os = "linux")]
use crate::startup::parse_xdg_autostart_desktop;
use crate::uninstaller::extract_plist_string;

#[cfg(target_os = "linux")]
const MAX_PERSISTENCE_TEXT_BYTES: u64 = 256 * 1024;
#[cfg(target_os = "macos")]
const MAX_PLIST_BYTES: u64 = 2 * 1024 * 1024;

#[allow(dead_code)]
fn read_bounded_utf8_file(path: &Path, max_bytes: u64, reject_symlink: bool) -> Option<String> {
    let meta = if reject_symlink {
        std::fs::symlink_metadata(path).ok()?
    } else {
        std::fs::metadata(path).ok()?
    };
    if (reject_symlink && meta.file_type().is_symlink())
        || !meta.is_file()
        || meta.len() > max_bytes
    {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let cap = usize::try_from(meta.len().min(max_bytes)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn normalize_windows_service_image_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let lower = trimmed.to_ascii_lowercase();
    let pre = if let Some(rest) = trimmed.strip_prefix(r"\??\") {
        rest.to_string()
    } else if lower.starts_with(r"\systemroot\") {
        format!(r"%SystemRoot%\{}", &trimmed[r"\systemroot\".len()..])
    } else if lower.starts_with("system32\\") {
        format!(r"%SystemRoot%\{trimmed}")
    } else {
        trimmed.to_string()
    };
    crate::uninstaller::expand_windows_env_vars(&pre)
}

fn percent_decode_file_url_path(url: &str) -> Option<PathBuf> {
    let rest = url
        .strip_prefix("file://localhost")
        .or_else(|| url.strip_prefix("file://"))?;
    let bytes = rest.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            decoded.push(((hi << 4) | lo) as u8);
            i += 3;
            continue;
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    let text = String::from_utf8_lossy(&decoded);
    let trimmed = if text.len() > 1 {
        text.trim_end_matches('/')
    } else {
        text.as_ref()
    };
    (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
}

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
    crate::dropper_detect::is_shell_dropper_command(cmd)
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

    let is_gnome_orca = haystacks.iter().any(|h| {
        let l = h.to_ascii_lowercase();
        l.contains("orca-autostart")
            || l.contains("orca.desktop")
            || l.contains("screen reader")
            || l.contains("screen-reader")
            || l.contains("at-spi")
            || l.contains("gnome")
            || l.split_whitespace().any(|tok| {
                let t = tok.trim_matches(|c| c == '"' || c == '\'' || c == '=');
                t == "/usr/bin/orca"
                    || t == "/bin/orca"
                    || t.strip_prefix("exec=")
                        .is_some_and(|v| v == "/usr/bin/orca" || v == "/bin/orca")
            })
    });

    for text in haystacks {
        for token in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '-') {
            let lower = token.to_ascii_lowercase();
            for &(needle, note) in DAEMONS {
                if needle == "orca" && is_gnome_orca {
                    continue;
                }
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

    let normalized_service_owned = normalize_windows_service_image_path(trimmed);
    let parse_target = if normalized_service_owned != trimmed {
        normalized_service_owned.as_str()
    } else {
        trimmed
    };

    let (first_token, mut cursor) = split_first_command_token(parse_target)?;
    if first_token == "env" || first_token == "/usr/bin/env" {
        while let Some((tok, rest)) = split_first_command_token(cursor) {
            cursor = rest;
            if tok.contains('=') || tok.starts_with('-') {
                continue;
            }
            return Some(PathBuf::from(tok));
        }
    }

    Some(PathBuf::from(first_token))
}

fn split_first_command_token(input: &str) -> Option<(String, &str)> {
    let trimmed = input.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        let end = after_quote.find('"')?;
        let tok = after_quote[..end].trim();
        return (!tok.is_empty()).then(|| (tok.to_string(), after_quote[end + 1..].trim_start()));
    }
    if let Some(after_quote) = trimmed.strip_prefix('\'') {
        let end = after_quote.find('\'')?;
        let tok = after_quote[..end].trim();
        return (!tok.is_empty()).then(|| (tok.to_string(), after_quote[end + 1..].trim_start()));
    }

    // Handle Windows unquoted paths containing spaces when an executable extension appears on any drive letter.
    let bytes = trimmed.as_bytes();
    let has_drive_prefix = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    let lower = trimmed.to_ascii_lowercase();
    if (has_drive_prefix || lower.starts_with('%'))
        && let Some(ext_pos) = [".exe", ".bat", ".cmd", ".ps1", ".dll"]
            .iter()
            .filter_map(|ext| lower.find(ext).map(|p| p + ext.len()))
            .min()
        && trimmed.is_char_boundary(ext_pos)
    {
        let after = &trimmed[ext_pos..];
        if after.is_empty() || after.starts_with(char::is_whitespace) {
            return Some((trimmed[..ext_pos].to_string(), after.trim_start()));
        }
    }

    let tok_end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
    let tok = &trimmed[..tok_end];
    (!tok.is_empty()).then(|| (tok.to_string(), trimmed[tok_end..].trim_start()))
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
                if let Some(content) =
                    read_bounded_utf8_file(&path, MAX_PERSISTENCE_TEXT_BYTES, true)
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
        let Some(content) = read_bounded_utf8_file(&path, MAX_PERSISTENCE_TEXT_BYTES, true) else {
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
        let Some(content) = read_bounded_utf8_file(&path, MAX_PERSISTENCE_TEXT_BYTES, false) else {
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
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_PLIST_BYTES {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_PLIST_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_PLIST_BYTES {
        return None;
    }
    if bytes.starts_with(b"bplist") {
        let args = [
            std::ffi::OsStr::new("-convert"),
            std::ffi::OsStr::new("xml1"),
            std::ffi::OsStr::new("-o"),
            std::ffi::OsStr::new("-"),
            std::ffi::OsStr::new("--"),
            path.as_os_str(),
        ];
        let output = broomie_platform::run_command_bounded_os(
            "plutil",
            &args,
            &[],
            std::time::Duration::from_secs(3),
            MAX_PLIST_BYTES as usize,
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

            let url_path = self.url.as_deref().and_then(percent_decode_file_url_path);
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

        // 2. Scheduled Tasks via locale-independent `schtasks /Query /XML`, with CSV fallback.
        let mut loaded_schtasks_xml = false;
        if let Ok(output) = broomie_platform::run_command_bounded(
            "schtasks",
            &["/Query", "/XML"],
            &[],
            std::time::Duration::from_secs(5),
            8 * 1024 * 1024,
        ) && output.status.success()
        {
            let xml_text = String::from_utf8_lossy(&output.stdout);
            let parsed_xml = parse_windows_schtasks_xml(&xml_text);
            if !parsed_xml.is_empty() {
                out.extend(parsed_xml);
                loaded_schtasks_xml = true;
            }
        }
        if !loaded_schtasks_xml
            && let Ok(output) = broomie_platform::run_command_bounded(
                "schtasks",
                &["/Query", concat!("/F", "O"), "CSV", "/V"],
                &[],
                std::time::Duration::from_secs(5),
                8 * 1024 * 1024,
            )
            && output.status.success()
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
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY, KEY_READ, REG_EXPAND_SZ, REG_SZ, RegCloseKey, RegEnumValueW, RegOpenKeyExW,
    };

    const MAX_REG_ENUM_RETRIES: u32 = 8;
    const MAX_REG_NAME_CHARS: usize = 16 * 1024;
    const MAX_REG_DATA_BYTES: usize = 1024 * 1024;

    let mut out = Vec::new();
    let wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey: HKEY = std::ptr::null_mut();
    // SAFETY: `wide` is null-terminated UTF-16 and `hkey` receives the opened handle.
    let rc = unsafe { RegOpenKeyExW(root, wide.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != ERROR_SUCCESS || hkey.is_null() {
        return out;
    }

    let mut idx = 0u32;
    let mut retries = 0u32;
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
        if step == ERROR_MORE_DATA {
            retries += 1;
            if retries <= MAX_REG_ENUM_RETRIES {
                let target_name = (name_len as usize)
                    .saturating_add(1)
                    .min(MAX_REG_NAME_CHARS);
                let target_data = (data_bytes as usize).min(MAX_REG_DATA_BYTES);
                if target_name > name_buf.len() {
                    name_buf.resize(target_name, 0);
                } else if name_buf.len() < MAX_REG_NAME_CHARS {
                    name_buf.resize((name_buf.len() * 2).min(MAX_REG_NAME_CHARS), 0);
                }
                if target_data > data_buf.len() {
                    data_buf.resize(target_data, 0);
                } else if data_buf.len() < MAX_REG_DATA_BYTES {
                    data_buf.resize((data_buf.len() * 2).min(MAX_REG_DATA_BYTES), 0);
                }
                continue;
            }
            retries = 0;
            idx = idx.saturating_add(1);
            continue;
        }
        if step == ERROR_NO_MORE_ITEMS || step != ERROR_SUCCESS {
            break;
        }
        retries = 0;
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
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ, RegCloseKey,
        RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
    };

    const MAX_REG_KEY_CHARS: usize = 4096;
    const MAX_SVC_VALUE_BYTES: usize = 64 * 1024;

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
    let mut retries = 0u32;
    let mut name_buf = vec![0u16; 512];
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
        if rc == ERROR_MORE_DATA {
            retries += 1;
            if retries <= 4 && name_buf.len() < MAX_REG_KEY_CHARS {
                name_buf.resize((name_buf.len() * 2).min(MAX_REG_KEY_CHARS), 0);
                continue;
            }
            retries = 0;
            idx = idx.saturating_add(1);
            continue;
        }
        if rc == ERROR_NO_MORE_ITEMS || rc != ERROR_SUCCESS {
            break;
        }
        retries = 0;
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
            let mut r = unsafe {
                RegQueryValueExW(
                    svc_hkey,
                    w.as_ptr(),
                    std::ptr::null_mut(),
                    &mut ty,
                    buf.as_mut_ptr(),
                    &mut sz,
                )
            };
            if r == ERROR_MORE_DATA && (sz as usize) <= MAX_SVC_VALUE_BYTES {
                buf.resize(sz as usize, 0);
                sz = buf.len() as u32;
                // SAFETY: `buf` was resized to the byte count reported by `RegQueryValueExW`.
                r = unsafe {
                    RegQueryValueExW(
                        svc_hkey,
                        w.as_ptr(),
                        std::ptr::null_mut(),
                        &mut ty,
                        buf.as_mut_ptr(),
                        &mut sz,
                    )
                };
            }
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

        if let Some(raw_image_path) = query_str("ImagePath") {
            let image_path = normalize_windows_service_image_path(&raw_image_path);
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

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn unescape_schtasks_xml_text(raw: &str) -> String {
    raw.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn extract_simple_xml_tag(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let idx = block.find(&open)?;
    let after = &block[idx + open.len()..];
    let first = after.chars().next()?;
    if first != '>' && !first.is_whitespace() {
        return None;
    }
    let gt = after.find('>')?;
    let body = &after[gt + 1..];
    let close = format!("</{tag}>");
    let end = body.find(&close)?;
    let val = unescape_schtasks_xml_text(body[..end].trim());
    let trimmed = val.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// Parses locale-independent Windows `schtasks /Query /XML` output into [`PersistenceEntry`] records.
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub(crate) fn parse_windows_schtasks_xml(xml: &str) -> Vec<PersistenceEntry> {
    let mut entries = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut cursor = xml;
    let mut synth_idx = 0usize;

    while let Some(start) = cursor.find("<Task") {
        let before = &cursor[..start];
        let after = &cursor[start..];
        let Some(next_ch) = after["<Task".len()..].chars().next() else {
            break;
        };
        if next_ch != '>' && !next_ch.is_whitespace() {
            cursor = &after["<Task".len()..];
            continue;
        }
        let Some(gt) = after.find('>') else {
            break;
        };
        let Some(end_rel) = after.find("</Task>") else {
            break;
        };
        if gt + 1 > end_rel {
            break;
        }
        let block = &after[gt + 1..end_rel];
        cursor = &after[end_rel + "</Task>".len()..];
        synth_idx += 1;

        let comment_uri = before
            .rsplit("<!--")
            .next()
            .and_then(|tail| tail.split("-->").next())
            .map(str::trim)
            .filter(|s| s.starts_with('\\') && !s.contains('\n'))
            .map(str::to_string);
        let uri_tag = extract_simple_xml_tag(block, "URI");
        let task_name = uri_tag
            .or(comment_uri)
            .unwrap_or_else(|| format!("\\Task#{synth_idx}"));

        let Some(exec_cmd) = extract_simple_xml_tag(block, "Command") else {
            continue;
        };
        if !seen_ids.insert(task_name.clone()) {
            continue;
        }
        let args = extract_simple_xml_tag(block, "Arguments");
        let cmd = match args {
            Some(a) => {
                if exec_cmd.contains(' ') && !exec_cmd.starts_with('"') {
                    format!("\"{exec_cmd}\" {a}")
                } else {
                    format!("{exec_cmd} {a}")
                }
            }
            None => exec_cmd,
        };

        let enabled = !extract_simple_xml_tag(block, "Enabled")
            .is_some_and(|v| v.eq_ignore_ascii_case("false") || v == "0");
        let author = extract_simple_xml_tag(block, "Author")
            .unwrap_or_default()
            .to_ascii_lowercase();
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
            .unwrap_or(&task_name)
            .to_string();

        entries.push(finalize_entry(
            task_name,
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
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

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
        } else {
            match c {
                '"' => in_quotes = true,
                ',' => fields.push(std::mem::take(&mut cur)),
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    fields.push(std::mem::take(&mut cur));
                    if fields.iter().any(|f| !f.trim().is_empty()) {
                        rows.push(std::mem::take(&mut fields));
                    } else {
                        fields.clear();
                    }
                }
                '\n' => {
                    fields.push(std::mem::take(&mut cur));
                    if fields.iter().any(|f| !f.trim().is_empty()) {
                        rows.push(std::mem::take(&mut fields));
                    } else {
                        fields.clear();
                    }
                }
                other => cur.push(other),
            }
        }
    }

    fields.push(cur);
    if fields.iter().any(|f| !f.trim().is_empty()) {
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
            let binary_path = self
                .binary_path
                .as_deref()
                .map(normalize_windows_service_image_path)
                .filter(|s| !s.is_empty());
            Some(finalize_entry(
                name,
                display,
                PersistenceCategory::WindowsService,
                PersistenceScope::System,
                enabled,
                None,
                binary_path,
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
                || trimmed.starts_with('(')
                || trimmed.starts_with('@'))
            && (trimmed.contains("REG_SZ") || trimmed.contains("REG_EXPAND_SZ"))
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

    #[test]
    fn persistence_utf8_env_drive_letters_gnome_orca_btm_url_schtasks_xml_and_ctx_menu() {
        // SEC-03: non-ASCII UTF-8 bytes in env/command wrapper must not panic on cursor advance.
        assert_eq!(
            extract_executable_path("/usr/bin/env FOO=\"café\" /opt/café/run --flag"),
            Some(PathBuf::from("/opt/café/run"))
        );

        // SEC-35: Windows unquoted paths on non-C/D drives (e.g. E:\Games\...) extract cleanly.
        assert_eq!(
            extract_executable_path(r"E:\Program Files\Demo\agent daemon.exe --bg"),
            Some(PathBuf::from(r"E:\Program Files\Demo\agent daemon.exe"))
        );

        // SEC-23.1: Windows service ImagePath kernel prefixes normalize cleanly.
        assert_eq!(
            normalize_windows_service_image_path(r"\??\E:\Drivers\svc.sys"),
            r"E:\Drivers\svc.sys"
        );
        assert!(
            normalize_windows_service_image_path(r"\SystemRoot\System32\svchost.exe -k netsvcs")
                .ends_with(r"\System32\svchost.exe -k netsvcs")
        );

        // SEC-23.3: locale-independent XML schtasks + RFC 4180 multi-line CSV.
        let xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Tasks>
  <!-- \MyApp\Helper -->
  <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
    <RegistrationInfo><Author>Contoso</Author></RegistrationInfo>
    <Settings><Enabled>true</Enabled></Settings>
    <Actions><Exec><Command>E:\Tools\helper &amp; go.exe</Command><Arguments>--bg</Arguments></Exec></Actions>
  </Task>
</Tasks>"#;
        let xml_entries = parse_windows_schtasks_xml(xml);
        assert_eq!(xml_entries.len(), 1);
        assert_eq!(xml_entries[0].id, r"\MyApp\Helper");
        assert!(xml_entries[0].enabled);

        let multiline_csv = "\"TaskName\",\"Task To Run\",\"Scheduled Task State\",\"Author\"\n\"\\Multi\\Job\",\"C:\\Tools\\run.exe\n --note\",\"Enabled\",\"Me\"\n";
        let csv_entries = parse_windows_schtasks_csv(multiline_csv);
        assert_eq!(csv_entries.len(), 1);

        // SEC-23.4: DelegateExecute must not overwrite (Default) handler value.
        let reg_ctx = "HKEY_CURRENT_USER\\Software\\Classes\\Directory\\shell\\MyApp\\command\n    (Default)    REG_SZ    \"C:\\Tools\\app.exe\" \"%1\"\n    DelegateExecute    REG_SZ    {11111111-2222-3333-4444-555555555555}\n";
        let ctx_entries = parse_windows_shell_context_menu_text(reg_ctx);
        assert_eq!(ctx_entries.len(), 1);
        assert!(
            ctx_entries[0]
                .command_line
                .as_deref()
                .is_some_and(|c| c.contains("app.exe"))
        );

        // SEC-23.5: file:// URL percent-decoding handles UTF-8 & spaces cleanly.
        assert_eq!(
            percent_decode_file_url_path("file:///Applications/My%20App%20%C3%A9.app/"),
            Some(PathBuf::from("/Applications/My App é.app"))
        );

        // SEC-23.6: GNOME Orca autostart does not get misattributed as AI coding-agent daemon.
        let gnome_orca = "[Desktop Entry]\nName=Orca Screen Reader\nExec=/usr/bin/orca\n";
        assert!(
            identify_agent_daemon_note(
                "orca-autostart",
                "Orca Screen Reader",
                Some(Path::new("/usr/bin/orca")),
                Some(gnome_orca)
            )
            .is_none()
        );

        // Bounded UTF-8 reader enforces byte limit cleanly.
        let tmp = tempfile::tempdir().expect("tempdir");
        let p = tmp.path().join("ok.txt");
        std::fs::write(&p, b"hello").unwrap();
        assert_eq!(
            read_bounded_utf8_file(&p, 5, true).as_deref(),
            Some("hello")
        );
        assert!(read_bounded_utf8_file(&p, 4, true).is_none());
    }
}
