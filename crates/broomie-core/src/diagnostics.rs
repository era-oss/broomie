//! Shared in-memory diagnostic/error ring buffer, `tracing` subscriber bridge,
//! persisted log tail reader, and Markdown bug-report formatter.

use std::collections::VecDeque;
use std::fmt;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use broomie_platform::{LinuxDistro, OsKind, PlatformProfile, StandardPaths};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tracing::field::{Field, Visit};

/// Default capacity of the global diagnostic ring buffer.
pub const DEFAULT_DIAGNOSTIC_CAPACITY: usize = 500;
const MAX_MESSAGE_CHARS: usize = 512;
const MAX_DETAIL_CHARS: usize = 4096;
const MAX_LOG_TAIL_BYTES: u64 = 256 * 1024;
const DIAGNOSTICS_STATE_FILENAME: &str = "diagnostics_state.json";

/// Origin indicating whether a [`DiagnosticEntry`] was captured live in the current session
/// or loaded from the persisted `broomie.log` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticOrigin {
    #[default]
    Live,
    PersistedFile,
}

/// Severity level for a recorded [`DiagnosticEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DiagnosticLevel {
    Info,
    Warn,
    Error,
}

impl DiagnosticLevel {
    /// Returns a stable uppercase label for display and formatting.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

impl fmt::Display for DiagnosticLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single diagnostic or error record captured from `tracing` or Broomie subsystems.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticEntry {
    pub id: u64,
    pub timestamp: DateTime<Utc>,
    pub level: DiagnosticLevel,
    pub source: String,
    pub message: String,
    pub detail: Option<String>,
    #[serde(default)]
    pub origin: DiagnosticOrigin,
}

impl DiagnosticEntry {
    /// Returns `true` when this entry was loaded from the persisted `broomie.log` file
    /// rather than captured live in the current session.
    pub fn is_persisted_history(&self) -> bool {
        self.origin == DiagnosticOrigin::PersistedFile
    }
}

/// Summary counts of entries currently retained in a [`DiagnosticLogStore`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticCounts {
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
}

/// Thread-safe bounded ring buffer storing recent [`DiagnosticEntry`] records.
pub struct DiagnosticLogStore {
    entries: Mutex<VecDeque<DiagnosticEntry>>,
    next_id: AtomicU64,
    capacity: usize,
}

impl Default for DiagnosticLogStore {
    fn default() -> Self {
        Self::new(DEFAULT_DIAGNOSTIC_CAPACITY)
    }
}

impl DiagnosticLogStore {
    /// Creates a new bounded ring buffer with the given capacity (minimum `1`).
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            entries: Mutex::new(VecDeque::with_capacity(
                capacity.min(DEFAULT_DIAGNOSTIC_CAPACITY),
            )),
            next_id: AtomicU64::new(1),
            capacity,
        }
    }

    /// Records a diagnostic entry, evicting the oldest entry if at capacity.
    pub fn record(
        &self,
        level: DiagnosticLevel,
        source: impl Into<String>,
        message: impl Into<String>,
        detail: Option<String>,
    ) -> DiagnosticEntry {
        let source = source.into();
        let raw_message = message.into();
        let message = truncate_chars(&raw_message, MAX_MESSAGE_CHARS);
        let detail = detail
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty())
            .map(|d| truncate_chars(&d, MAX_DETAIL_CHARS));
        let timestamp = Utc::now();

        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let entry = DiagnosticEntry {
            id,
            timestamp,
            level,
            source,
            message,
            detail,
            origin: DiagnosticOrigin::Live,
        };
        while guard.len() >= self.capacity {
            guard.pop_front();
        }
        guard.push_back(entry.clone());
        entry
    }

    /// Returns all retained entries ordered newest-first.
    pub fn snapshot(&self) -> Vec<DiagnosticEntry> {
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.iter().rev().cloned().collect()
    }

    /// Returns entries with `id > after_id` in chronological ascending `id` order.
    pub fn entries_since(&self, after_id: u64) -> Vec<DiagnosticEntry> {
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.iter().filter(|e| e.id > after_id).cloned().collect()
    }

    /// Returns the most recently assigned monotonic entry ID (`0` if none recorded yet).
    pub fn latest_id(&self) -> u64 {
        self.next_id.load(Ordering::Acquire).saturating_sub(1)
    }

    /// Clears all retained entries from the ring buffer while preserving monotonic IDs.
    pub fn clear(&self) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }

    /// Returns severity counts for the entries currently retained in the buffer.
    pub fn counts(&self) -> DiagnosticCounts {
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let mut counts = DiagnosticCounts::default();
        for entry in guard.iter() {
            match entry.level {
                DiagnosticLevel::Error => counts.errors += 1,
                DiagnosticLevel::Warn => counts.warnings += 1,
                DiagnosticLevel::Info => counts.infos += 1,
            }
        }
        counts
    }
}

static GLOBAL_DIAGNOSTICS: OnceLock<DiagnosticLogStore> = OnceLock::new();

/// Returns the process-wide [`DiagnosticLogStore`] singleton.
pub fn global_diagnostics() -> &'static DiagnosticLogStore {
    GLOBAL_DIAGNOSTICS.get_or_init(DiagnosticLogStore::default)
}

/// Records an entry directly into [`global_diagnostics`].
pub fn record_diagnostic(
    level: DiagnosticLevel,
    source: impl Into<String>,
    message: impl Into<String>,
    detail: Option<String>,
) -> DiagnosticEntry {
    global_diagnostics().record(level, source, message, detail)
}

/// Formats a [`DiagnosticEntry`] and host [`PlatformProfile`] as a copy-ready Markdown bug report.
pub fn format_bug_report(entry: &DiagnosticEntry, profile: &PlatformProfile) -> String {
    let mut env_flags = Vec::new();
    if profile.is_wsl {
        env_flags.push("WSL");
    }
    if profile.is_container {
        env_flags.push("Container");
    }
    let env_suffix = if env_flags.is_empty() {
        String::new()
    } else {
        format!(" [{}]", env_flags.join(", "))
    };

    let (version_line, origin_line) = match entry.origin {
        DiagnosticOrigin::Live => (
            env!("CARGO_PKG_VERSION").to_string(),
            "- **Session**: Current session".to_string(),
        ),
        DiagnosticOrigin::PersistedFile => (
            format!(
                "{} (current app; entry loaded from persisted broomie.log)",
                env!("CARGO_PKG_VERSION")
            ),
            "- **Origin**: Persisted broomie.log (previous session)".to_string(),
        ),
    };

    let mut out = format!(
        "## Broomie Diagnostic Report\n\n\
         - **Broomie Version**: {}\n\
         {}\n\
         - **OS / Arch**: {} / {}{}\n\
         - **Privilege**: {:?}\n\
         - **Timestamp**: {}\n\
         - **Severity**: {}\n\
         - **Source**: `{}`\n\n\
         ### Message\n\n{}\n",
        version_line,
        origin_line,
        format_os(&profile.os),
        profile.arch,
        env_suffix,
        profile.privilege,
        entry.timestamp.to_rfc3339(),
        entry.level,
        entry.source,
        entry.message,
    );

    if let Some(detail) = &entry.detail
        && !detail.trim().is_empty()
    {
        out.push_str("\n### Details\n\n```text\n");
        out.push_str(detail);
        if !detail.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("```\n");
    }

    out
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct PersistedDiagnosticsState {
    logs_cleared_after: Option<DateTime<Utc>>,
}

/// Returns the path to the persisted diagnostic state file (`paths.state_dir/diagnostics_state.json`).
pub fn diagnostics_state_path(paths: &StandardPaths) -> PathBuf {
    paths.state_dir.join(DIAGNOSTICS_STATE_FILENAME)
}

/// Loads the persisted `logs_cleared_after` watermark timestamp without creating or modifying files.
pub fn load_logs_cleared_after(paths: &StandardPaths) -> Option<DateTime<Utc>> {
    let state_path = diagnostics_state_path(paths);
    let raw = std::fs::read_to_string(&state_path).ok()?;
    let parsed: PersistedDiagnosticsState = serde_json::from_str(&raw).ok()?;
    parsed.logs_cleared_after
}

/// Atomically persists `logs_cleared_after` into `paths.state_dir/diagnostics_state.json`.
pub fn save_logs_cleared_after(
    paths: &StandardPaths,
    cleared_at: DateTime<Utc>,
) -> std::io::Result<()> {
    use std::io::Write;

    let state_path = diagnostics_state_path(paths);
    let parent = state_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let payload = PersistedDiagnosticsState {
        logs_cleared_after: Some(cleared_at),
    };
    let serialized = serde_json::to_vec_pretty(&payload)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(&serialized)?;
    tmp.as_file().sync_all()?;
    tmp.persist(&state_path).map_err(|e| e.error)?;
    Ok(())
}

/// Persists the `logs_cleared_after` watermark and performs a best-effort truncation of
/// `paths.broomie_log_file()`.
///
/// Never fails if `broomie.log` does not exist or cannot be truncated due to an open file
/// lock (e.g. on Windows), because the persisted watermark guarantees older lines remain
/// suppressed across reloads and restarts.
pub fn clear_persisted_logs(
    paths: &StandardPaths,
    cleared_at: DateTime<Utc>,
) -> std::io::Result<()> {
    save_logs_cleared_after(paths, cleared_at)?;
    let log_path = paths.broomie_log_file();
    if let Ok(meta) = std::fs::symlink_metadata(&log_path)
        && meta.is_file()
    {
        drop(
            std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&log_path),
        );
    }
    Ok(())
}

/// Reads recent `tracing_subscriber::fmt` lines from the tail (up to 256 KiB) of `log_path`
/// without ever creating or modifying the file. Returns entries newest-first, capped at `max_entries`.
pub fn read_recent_log_file(log_path: &Path, max_entries: usize) -> Vec<DiagnosticEntry> {
    read_recent_log_file_after(log_path, max_entries, None)
}

/// Reads recent `tracing_subscriber::fmt` lines from the tail (up to 256 KiB) of `log_path`
/// strictly newer than `after` (when provided) without ever creating or modifying the file.
/// Returns entries newest-first, capped at `max_entries`.
pub fn read_recent_log_file_after(
    log_path: &Path,
    max_entries: usize,
    after: Option<DateTime<Utc>>,
) -> Vec<DiagnosticEntry> {
    if max_entries == 0 {
        return Vec::new();
    }

    let Ok(mut file) = File::open(log_path) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    let len = meta.len();
    let sought_mid_file = len > MAX_LOG_TAIL_BYTES;
    if sought_mid_file
        && file
            .seek(SeekFrom::End(-(MAX_LOG_TAIL_BYTES as i64)))
            .is_err()
    {
        return Vec::new();
    }

    let mut buf = Vec::with_capacity(len.min(MAX_LOG_TAIL_BYTES) as usize);
    if file.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }

    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.lines();
    if sought_mid_file {
        // Drop the potentially partial first line after seeking into the middle of the file.
        let _ = lines.next();
    }

    let mut parsed = Vec::new();
    for raw_line in lines {
        if let Some(entry) = parse_fmt_log_line(raw_line, parsed.len() as u64)
            && after.is_none_or(|cutoff| entry.timestamp > cutoff)
        {
            parsed.push(entry);
        }
    }

    parsed.reverse();
    parsed.truncate(max_entries);
    parsed
}

#[derive(Clone)]
enum StoreHandle {
    Static(&'static DiagnosticLogStore),
    Shared(Arc<DiagnosticLogStore>),
}

impl StoreHandle {
    fn as_store(&self) -> &DiagnosticLogStore {
        match self {
            Self::Static(s) => s,
            Self::Shared(s) => s.as_ref(),
        }
    }
}

/// `tracing_subscriber::Layer` that forwards live `ERROR`, `WARN`, and `broomie*` `INFO` events
/// into a [`DiagnosticLogStore`] while redacting sensitive field keys.
#[derive(Clone)]
pub struct TracingDiagnosticLayer {
    store: StoreHandle,
}

impl Default for TracingDiagnosticLayer {
    fn default() -> Self {
        Self::global()
    }
}

impl TracingDiagnosticLayer {
    /// Creates a layer connected to [`global_diagnostics`].
    pub fn global() -> Self {
        Self {
            store: StoreHandle::Static(global_diagnostics()),
        }
    }

    /// Creates a layer connected to an explicit [`DiagnosticLogStore`] (for isolated tests).
    pub fn with_store(store: Arc<DiagnosticLogStore>) -> Self {
        Self {
            store: StoreHandle::Shared(store),
        }
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for TracingDiagnosticLayer {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let meta = event.metadata();
        let level = match *meta.level() {
            tracing::Level::ERROR => DiagnosticLevel::Error,
            tracing::Level::WARN => DiagnosticLevel::Warn,
            tracing::Level::INFO if meta.target().starts_with("broomie") => DiagnosticLevel::Info,
            _ => return,
        };

        let mut visitor = DiagnosticFieldVisitor::default();
        event.record(&mut visitor);

        let (message, detail) = match visitor.message {
            Some(msg) => {
                let detail = if visitor.fields.is_empty() {
                    None
                } else {
                    Some(visitor.fields.join("\n"))
                };
                (msg, detail)
            }
            None => {
                if visitor.fields.is_empty() {
                    (meta.name().to_string(), None)
                } else {
                    let msg = visitor.fields.join(", ");
                    (msg, None)
                }
            }
        };

        self.store
            .as_store()
            .record(level, meta.target(), message, detail);
    }
}

#[derive(Default)]
struct DiagnosticFieldVisitor {
    message: Option<String>,
    fields: Vec<String>,
}

impl DiagnosticFieldVisitor {
    fn push_field(&mut self, field: &Field, value: String) {
        let name = field.name();
        if is_sensitive_key(name) {
            self.fields.push(format!("{name}=[REDACTED]"));
            return;
        }
        if name == "message" {
            self.message = Some(value);
        } else {
            self.fields.push(format!("{name}={value}"));
        }
    }
}

impl Visit for DiagnosticFieldVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if is_sensitive_key(field.name()) {
            self.fields.push(format!("{}=[REDACTED]", field.name()));
            return;
        }
        self.push_field(field, format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if is_sensitive_key(field.name()) {
            self.fields.push(format!("{}=[REDACTED]", field.name()));
            return;
        }
        self.push_field(field, value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.push_field(field, value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.push_field(field, value.to_string());
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        self.push_field(field, value.to_string());
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        self.push_field(field, value.to_string());
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.push_field(field, value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.push_field(field, value.to_string());
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        if is_sensitive_key(field.name()) {
            self.fields.push(format!("{}=[REDACTED]", field.name()));
            return;
        }
        self.push_field(field, value.to_string());
    }
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("password")
        || lower.contains("passphrase")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("credential")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("authorization")
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if s.char_indices().nth(max_chars).is_none() {
        return s.to_string();
    }
    let cut_chars = max_chars.saturating_sub(1);
    let cut_byte = s
        .char_indices()
        .nth(cut_chars)
        .map(|(idx, _)| idx)
        .unwrap_or(0);
    let mut out = String::with_capacity(cut_byte + '…'.len_utf8());
    out.push_str(&s[..cut_byte]);
    out.push('…');
    out
}

fn format_os(os: &OsKind) -> String {
    match os {
        OsKind::Linux(distro) => match distro {
            LinuxDistro::Arch => "Linux (Arch)".to_string(),
            LinuxDistro::Omarchy => "Linux (Omarchy)".to_string(),
            LinuxDistro::Debian => "Linux (Debian)".to_string(),
            LinuxDistro::Ubuntu => "Linux (Ubuntu)".to_string(),
            LinuxDistro::Fedora => "Linux (Fedora)".to_string(),
            LinuxDistro::NixOs => "Linux (NixOS)".to_string(),
            LinuxDistro::OpenSuse => "Linux (openSUSE)".to_string(),
            LinuxDistro::Alpine => "Linux (Alpine)".to_string(),
            LinuxDistro::Other(name) => format!("Linux ({name})"),
        },
        OsKind::MacOs { version } => format!("macOS {version}"),
        OsKind::Windows { build } => format!("Windows {build}"),
    }
}

fn strip_ansi_codes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if matches!(chars.peek(), Some('[')) {
                chars.next();
                for esc_ch in chars.by_ref() {
                    if esc_ch.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn parse_fmt_log_line(raw_line: &str, synthetic_id: u64) -> Option<DiagnosticEntry> {
    let clean = strip_ansi_codes(raw_line);
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (first, after_first) = split_next_token(trimmed)?;
    let (timestamp, rest) = if let Ok(dt) = DateTime::parse_from_rfc3339(first) {
        (dt.with_timezone(&Utc), after_first.trim_start())
    } else if matches!(first, "ERROR" | "WARN" | "INFO") {
        (Utc::now(), trimmed)
    } else {
        return None;
    };

    let (level_tok, after_level) = split_next_token(rest)?;
    let level = match level_tok {
        "ERROR" => DiagnosticLevel::Error,
        "WARN" => DiagnosticLevel::Warn,
        "INFO" => DiagnosticLevel::Info,
        _ => return None,
    };

    let remainder = after_level.trim_start();
    if remainder.is_empty() {
        return None;
    }

    let (source, message) = extract_source_and_message(remainder);
    if message.is_empty() {
        return None;
    }

    Some(DiagnosticEntry {
        id: synthetic_id,
        timestamp,
        level,
        source,
        message: truncate_chars(message, MAX_MESSAGE_CHARS),
        detail: None,
        origin: DiagnosticOrigin::PersistedFile,
    })
}

fn split_next_token(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    if s.is_empty() {
        return None;
    }
    match s.find(char::is_whitespace) {
        Some(idx) => Some((&s[..idx], &s[idx..])),
        None => Some((s, "")),
    }
}

fn extract_source_and_message(mut remainder: &str) -> (String, &str) {
    // Skip any leading span prefixes (e.g. `span_name{k=v}: target: message`).
    while let Some((prefix, after)) = remainder.split_once(": ") {
        if prefix.ends_with('}') {
            remainder = after.trim_start();
            continue;
        }
        if !prefix.contains(char::is_whitespace) {
            return (prefix.to_string(), after.trim_start());
        }
        break;
    }
    ("broomie".to_string(), remainder.trim())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::io::Write;

    use broomie_platform::{OsKind, PrivilegeLevel};
    use tempfile::TempDir;
    use tracing_subscriber::prelude::*;

    use super::*;

    fn test_profile() -> PlatformProfile {
        PlatformProfile {
            os: OsKind::Linux(LinuxDistro::Omarchy),
            arch: "x86_64".to_string(),
            hostname: "test-host".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: Some("Hyprland".to_string()),
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        }
    }

    #[test]
    fn store_ring_buffer_ordering_counts_and_clear() {
        let store = DiagnosticLogStore::new(3);
        assert_eq!(store.latest_id(), 0);

        let e1 = store.record(DiagnosticLevel::Info, "broomie_core", "first", None);
        let e2 = store.record(
            DiagnosticLevel::Warn,
            "broomie_cleaners",
            "second",
            Some("path=/tmp".to_string()),
        );
        let e3 = store.record(DiagnosticLevel::Error, "broomie_cli", "third", None);
        let e4 = store.record(DiagnosticLevel::Error, "broomie_core", "fourth", None);

        assert_eq!(e1.id, 1);
        assert_eq!(e2.id, 2);
        assert_eq!(e3.id, 3);
        assert_eq!(e4.id, 4);
        assert_eq!(store.latest_id(), 4);

        // Newest-first snapshot after e1 was evicted
        let snap = store.snapshot();
        assert_eq!(snap.len(), 3);
        assert_eq!(snap.iter().map(|e| e.id).collect::<Vec<_>>(), vec![4, 3, 2]);

        // Chronological ascending entries_since
        let since_2 = store.entries_since(2);
        assert_eq!(since_2.iter().map(|e| e.id).collect::<Vec<_>>(), vec![3, 4]);

        assert_eq!(
            store.counts(),
            DiagnosticCounts {
                errors: 2,
                warnings: 1,
                infos: 0,
            }
        );

        store.clear();
        assert!(store.snapshot().is_empty());
        assert!(store.entries_since(0).is_empty());
        assert_eq!(store.counts(), DiagnosticCounts::default());
        assert_eq!(store.latest_id(), 4);

        let e5 = store.record(DiagnosticLevel::Info, "broomie_core", "fifth", None);
        assert_eq!(e5.id, 5);
    }

    #[test]
    fn store_truncates_utf8_boundaries_and_enforces_min_capacity() {
        let store = DiagnosticLogStore::new(0);
        let long_msg = "đ".repeat(600);
        let long_detail = "🔥".repeat(5000);

        let first = store.record(DiagnosticLevel::Warn, "broomie", "kept?", None);
        assert_eq!(first.id, 1);
        let second = store.record(
            DiagnosticLevel::Error,
            "broomie",
            long_msg,
            Some(long_detail),
        );

        // Minimum capacity 1 retains only the newest entry
        let snap = store.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].id, 2);
        assert_eq!(second.message.chars().count(), MAX_MESSAGE_CHARS);
        assert!(second.message.ends_with('…'));
        let detail = second.detail.expect("detail present");
        assert_eq!(detail.chars().count(), MAX_DETAIL_CHARS);
        assert!(detail.ends_with('…'));
    }

    #[test]
    fn tracing_layer_filters_targets_extracts_fields_and_redacts_secrets() {
        let store = Arc::new(DiagnosticLogStore::new(32));
        let subscriber =
            tracing_subscriber::registry().with(TracingDiagnosticLayer::with_store(store.clone()));

        tracing::subscriber::with_default(subscriber, || {
            tracing::error!(
                target: "broomie_core::safety",
                err = "permission denied",
                path = "/var/cache/pkg",
                "failed to clean"
            );
            tracing::warn!(
                target: "reqwest::connect",
                pid = 42u64,
                "upstream slow response"
            );
            tracing::info!(
                target: "broomie_cli::commands",
                "scan started"
            );
            tracing::info!(
                target: "hyper::proto::h1",
                "noisy third-party info should be skipped"
            );
            tracing::debug!(
                target: "broomie_core::engine",
                "debug should be skipped"
            );
            tracing::warn!(
                target: "broomie_core::elevation",
                password = "my-super-password",
                ssh_passphrase = "my-ssh-passphrase",
                api_token = "tok_live_999",
                api_key = "key_live_123",
                myApiKey = "key_live_456",
                authorization = "Bearer secret_jwt",
                client_Secret = "sec_abc",
                sudo_credential = "cred_xyz",
                user = "alice",
                "authentication retry"
            );
        });

        let snap = store.snapshot();
        assert_eq!(snap.len(), 4);

        // Redaction check (newest)
        let redacted = &snap[0];
        assert_eq!(redacted.level, DiagnosticLevel::Warn);
        assert_eq!(redacted.source, "broomie_core::elevation");
        assert_eq!(redacted.message, "authentication retry");
        let detail = redacted.detail.as_deref().expect("detail");
        assert!(detail.contains("password=[REDACTED]"));
        assert!(detail.contains("ssh_passphrase=[REDACTED]"));
        assert!(detail.contains("api_token=[REDACTED]"));
        assert!(detail.contains("api_key=[REDACTED]"));
        assert!(detail.contains("myApiKey=[REDACTED]"));
        assert!(detail.contains("authorization=[REDACTED]"));
        assert!(detail.contains("client_Secret=[REDACTED]"));
        assert!(detail.contains("sudo_credential=[REDACTED]"));
        assert!(detail.contains("user=alice"));
        assert!(!detail.contains("my-super-password"));
        assert!(!detail.contains("my-ssh-passphrase"));
        assert!(!detail.contains("tok_live_999"));
        assert!(!detail.contains("key_live_123"));
        assert!(!detail.contains("key_live_456"));
        assert!(!detail.contains("Bearer secret_jwt"));
        assert!(!detail.contains("sec_abc"));
        assert!(!detail.contains("cred_xyz"));

        // broomie* INFO captured, third-party INFO and DEBUG skipped
        assert_eq!(snap[1].level, DiagnosticLevel::Info);
        assert_eq!(snap[1].source, "broomie_cli::commands");
        assert_eq!(snap[1].message, "scan started");

        // Third-party WARN captured
        assert_eq!(snap[2].level, DiagnosticLevel::Warn);
        assert_eq!(snap[2].source, "reqwest::connect");
        assert!(
            snap[2]
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("pid=42"))
        );

        // ERROR captured with structured fields
        assert_eq!(snap[3].level, DiagnosticLevel::Error);
        assert_eq!(snap[3].source, "broomie_core::safety");
        assert_eq!(snap[3].message, "failed to clean");
        let err_detail = snap[3].detail.as_deref().expect("err detail");
        assert!(err_detail.contains("err=permission denied"));
        assert!(err_detail.contains("path=/var/cache/pkg"));
    }

    #[test]
    fn format_bug_report_includes_metadata_and_optional_details() {
        let profile = test_profile();
        let entry = DiagnosticEntry {
            id: 7,
            timestamp: Utc::now(),
            level: DiagnosticLevel::Error,
            source: "broomie_core::safety".to_string(),
            message: "Refused to remove protected path".to_string(),
            detail: Some("path=/etc/passwd".to_string()),
            origin: DiagnosticOrigin::Live,
        };

        let report = format_bug_report(&entry, &profile);
        assert!(report.contains(&format!(
            "- **Broomie Version**: {}\n",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(report.contains("- **Session**: Current session"));
        assert!(report.contains("Linux (Omarchy)"));
        assert!(report.contains("x86_64"));
        assert!(report.contains("User"));
        assert!(report.contains(&entry.timestamp.to_rfc3339()));
        assert!(report.contains("ERROR"));
        assert!(report.contains("broomie_core::safety"));
        assert!(report.contains("Refused to remove protected path"));
        assert!(report.contains("```text\npath=/etc/passwd\n```"));

        let persisted = DiagnosticEntry {
            origin: DiagnosticOrigin::PersistedFile,
            ..entry.clone()
        };
        let persisted_report = format_bug_report(&persisted, &profile);
        assert!(persisted_report.contains(&format!(
            "- **Broomie Version**: {} (current app; entry loaded from persisted broomie.log)",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(
            persisted_report.contains("- **Origin**: Persisted broomie.log (previous session)")
        );

        let no_detail = DiagnosticEntry {
            detail: None,
            ..entry
        };
        let compact = format_bug_report(&no_detail, &profile);
        assert!(!compact.contains("### Details"));
    }

    #[test]
    fn diagnostic_entry_origin_serde_defaults_to_live_for_backward_compat() {
        let legacy_json = serde_json::json!({
            "id": 42,
            "timestamp": "2026-12-04T14:17:00Z",
            "level": "Error",
            "source": "broomie_core::safety",
            "message": "legacy entry",
            "detail": null
        });
        let decoded: DiagnosticEntry =
            serde_json::from_value(legacy_json).expect("deserialize legacy DiagnosticEntry");
        assert_eq!(decoded.origin, DiagnosticOrigin::Live);
        assert!(!decoded.is_persisted_history());

        let persisted_entry = DiagnosticEntry {
            origin: DiagnosticOrigin::PersistedFile,
            ..decoded
        };
        let roundtrip_json = serde_json::to_string(&persisted_entry).expect("serialize");
        let roundtrip: DiagnosticEntry = serde_json::from_str(&roundtrip_json).expect("roundtrip");
        assert_eq!(roundtrip.origin, DiagnosticOrigin::PersistedFile);
        assert!(roundtrip.is_persisted_history());
    }

    #[test]
    fn clear_persisted_logs_saves_watermark_truncates_and_filters_older_lines() {
        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().join("home"));
        assert_eq!(load_logs_cleared_after(&paths), None);
        assert!(!paths.state_dir.exists());

        let log_path = paths.broomie_log_file();
        std::fs::create_dir_all(log_path.parent().expect("parent")).expect("mkdir");
        std::fs::write(
            &log_path,
            "2026-12-04T14:17:00Z ERROR broomie_old: old v0.5.0 failure\n\
             2026-12-04T14:21:00Z  WARN broomie_old: old v0.6.0 warning\n",
        )
        .expect("write old log lines");

        let cleared_at = DateTime::parse_from_rfc3339("2026-12-05T01:00:00Z")
            .expect("valid ts")
            .with_timezone(&Utc);
        clear_persisted_logs(&paths, cleared_at).expect("clear persisted logs");

        assert_eq!(load_logs_cleared_after(&paths), Some(cleared_at));
        assert_eq!(
            std::fs::read_to_string(&log_path).expect("read truncated log"),
            ""
        );

        // Even if an external process re-writes or failed to truncate old lines <= watermark,
        // `read_recent_log_file_after` filters them out while keeping lines written after `cleared_at`.
        std::fs::write(
            &log_path,
            "2026-12-04T14:17:00Z ERROR broomie_old: locked file still has ancient error\n\
             2026-12-05T01:00:00Z ERROR broomie_old: exact boundary error\n\
             2026-12-05T01:00:05Z ERROR broomie_new: fresh error after clear\n",
        )
        .expect("rewrite simulated unlocked/locked log");

        let reloaded = read_recent_log_file_after(&log_path, 50, load_logs_cleared_after(&paths));
        assert_eq!(reloaded.len(), 1);
        assert_eq!(reloaded[0].message, "fresh error after clear");
        assert!(reloaded[0].is_persisted_history());
    }

    #[test]
    fn read_recent_log_file_parses_tail_without_creating_missing_file() {
        let tmp = TempDir::new().expect("tempdir");
        let missing = tmp.path().join("does-not-exist/broomie.log");
        assert!(read_recent_log_file(&missing, 50).is_empty());
        assert!(!missing.exists());
        assert!(!missing.parent().expect("parent").exists());

        let log_path = tmp.path().join("broomie.log");
        {
            let mut f = File::create(&log_path).expect("create log");
            // Write an old line at the start, then > 260 KiB of INFO padding so tail seek drops it.
            writeln!(
                f,
                "2026-12-01T00:00:00Z ERROR broomie_old: should be outside 256KiB tail"
            )
            .expect("write");
            let pad = "2026-12-01T01:00:00Z  INFO broomie_pad: filler message for tail boundary padding line 0123456789abcdef\n";
            for _ in 0..3200 {
                f.write_all(pad.as_bytes()).expect("write pad");
            }
            writeln!(
                f,
                "\x1b[2m2026-12-02T10:00:00Z\x1b[0m \x1b[33m WARN\x1b[0m \x1b[2mbroomie_cleaners::dev::docker\x1b[0m: daemon unavailable"
            )
            .expect("write warn");
            writeln!(
                f,
                "2026-12-02T10:05:00Z ERROR broomie_core::safety: failed: permission denied"
            )
            .expect("write error");
        }

        let entries = read_recent_log_file(&log_path, 3);
        assert_eq!(entries.len(), 3);
        assert!(
            !entries.iter().any(|e| e.source == "broomie_old"),
            "entry before 256 KiB tail should not be read"
        );
        // Newest-first
        assert_eq!(entries[0].level, DiagnosticLevel::Error);
        assert_eq!(entries[0].source, "broomie_core::safety");
        assert_eq!(entries[0].message, "failed: permission denied");

        assert_eq!(entries[1].level, DiagnosticLevel::Warn);
        assert_eq!(entries[1].source, "broomie_cleaners::dev::docker");
        assert_eq!(entries[1].message, "daemon unavailable");

        assert_eq!(entries[2].level, DiagnosticLevel::Info);
        assert_eq!(entries[2].source, "broomie_pad");
    }
}
