//! Shared in-memory diagnostic/error ring buffer, `tracing` subscriber bridge,
//! persisted log rotation & tail parser, secret redactor, breadcrumb ring buffer,
//! and Markdown bug-report formatter.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once, OnceLock};

use broomie_platform::{LinuxDistro, OsKind, PlatformProfile, StandardPaths};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tracing::field::{Field, Visit};
use tracing_subscriber::registry::LookupSpan;

/// Default capacity of the global diagnostic ring buffer.
pub const DEFAULT_DIAGNOSTIC_CAPACITY: usize = 500;
/// Default capacity of the global breadcrumb ring buffer.
pub const DEFAULT_BREADCRUMB_CAPACITY: usize = 15;
/// Default startup size threshold (5 MiB) before `broomie.log` rotates to `broomie.log.1`.
pub const DEFAULT_LOG_ROTATE_BYTES: u64 = 5 * 1024 * 1024;
/// Maximum number of saved diagnostic report files retained in `<log_dir>/reports`.
pub const MAX_SAVED_DIAGNOSTIC_REPORTS: usize = 30;
const MAX_MESSAGE_CHARS: usize = 512;
const MAX_DETAIL_CHARS: usize = 4096;
const MAX_BREADCRUMB_SUMMARY_CHARS: usize = 160;
const MAX_SPAN_TRACE_FRAMES: usize = 6;
const MAX_SPAN_SUMMARY_CHARS: usize = 128;
const BURST_DEDUP_WINDOW_SECS: i64 = 60;
const BURST_DEDUP_SCAN_DEPTH: usize = 32;
const MAX_LATEST_SAMPLE_CHARS: usize = 160;
const MAX_LOG_TAIL_BYTES: u64 = 256 * 1024;
const DIAGNOSTICS_STATE_FILENAME: &str = "diagnostics_state.json";
const WINIT_MACOS_WINDOW_DELEGATE_TARGET: &str = "winit::platform_impl::macos::window_delegate";
const WINIT_INVALID_DISPLAY_ID_MSG: &str = "got screen with invalid display ID";

fn is_routine_session_banner(level: DiagnosticLevel, source: &str, message: &str) -> bool {
    let msg = message.trim();
    level == DiagnosticLevel::Info
        && source.starts_with("broomie")
        && msg.starts_with("broomie-")
        && msg.ends_with(" session started")
}

/// Returns `true` for known benign upstream third-party warnings (never `ERROR`, never
/// `broomie*` sources) that should be suppressed from live diagnostics, persisted `broomie.log`,
/// and UI logs.
#[must_use]
pub fn is_benign_upstream_diagnostic(level: DiagnosticLevel, source: &str, message: &str) -> bool {
    level == DiagnosticLevel::Warn
        && source == WINIT_MACOS_WINDOW_DELEGATE_TARGET
        && message.contains(WINIT_INVALID_DISPLAY_ID_MSG)
}

/// Persisted `broomie.log` messages that older builds emitted at `WARN` but that the current tree no
/// longer produces: the `jwalk` busy-timeout path is `debug!` since the isolated-pool serial fallback
/// landed, so these lines only reappear when history is read back from `broomie.log`.
const RETIRED_PERSISTED_WARN_PREFIXES: [&str; 1] = ["jwalk busy timeout"];

/// Returns `true` for a warning an older Broomie build logged and that the current tree cannot
/// reproduce, so re-surfacing it from persisted history would report a bug that is already fixed.
///
/// Live warnings are never suppressed: the caller only consults this for
/// [`DiagnosticOrigin::PersistedFile`] entries.
#[must_use]
pub fn is_retired_persisted_warning(entry: &DiagnosticEntry) -> bool {
    entry.origin == DiagnosticOrigin::PersistedFile
        && entry.level == DiagnosticLevel::Warn
        && entry.source.starts_with("broomie")
        && RETIRED_PERSISTED_WARN_PREFIXES
            .iter()
            .any(|prefix| entry.message.trim_start().starts_with(prefix))
}

/// Parses `(found_db_schema, logged_supported_schema)` from a persisted
/// `database schema version <F> is newer than supported version <S>` warning.
fn parse_newer_schema_warning_versions(text: &str) -> Option<(i64, i64)> {
    let after_found = text.split_once("database schema version ")?.1;
    let (found_str, after_mid) = after_found.split_once(" is newer than supported version ")?;
    let found: i64 = found_str.trim().parse().ok()?;
    let trimmed_after = after_mid.trim_start();
    let sign_len = usize::from(trimmed_after.starts_with('-'));
    let digit_len = trimmed_after[sign_len..]
        .bytes()
        .take_while(u8::is_ascii_digit)
        .count();
    if digit_len == 0 {
        return None;
    }
    let supported: i64 = trimmed_after[..sign_len + digit_len].parse().ok()?;
    Some((found, supported))
}

/// Returns `true` when `entry` is a persisted historical schema-version mismatch warning emitted by
/// an older Broomie build whose schema ceiling is strictly below `current_schema_version`, AND
/// the reported DB schema version is now supported by this build.
///
/// Never suppresses `Live` warnings or unresolved future-schema mismatches (`found > current`).
#[must_use]
pub fn is_resolved_historical_schema_warning(
    entry: &DiagnosticEntry,
    current_schema_version: i64,
) -> bool {
    if entry.origin != DiagnosticOrigin::PersistedFile
        || entry.level != DiagnosticLevel::Warn
        || !entry.source.starts_with("broomie")
    {
        return false;
    }
    let versions = parse_newer_schema_warning_versions(&entry.message).or_else(|| {
        entry
            .detail
            .as_deref()
            .and_then(parse_newer_schema_warning_versions)
    });
    matches!(
        versions,
        Some((found, logged_supported))
            if found >= 0
                && logged_supported >= 0
                && found <= current_schema_version
                && logged_supported < current_schema_version
    )
}

fn should_skip_persisted_entry(entry: &DiagnosticEntry) -> bool {
    is_benign_upstream_diagnostic(entry.level, &entry.source, &entry.message)
        || is_resolved_historical_schema_warning(entry, broomie_storage::LATEST_SCHEMA_VERSION)
        || is_retired_persisted_warning(entry)
}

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

/// High-level subsystem category for filtering, icon/pill color, and bug triage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticCategory {
    #[default]
    General,
    Ipc,
    FsWalk,
    TccPermission,
    CloudPlaceholder,
    Update,
    Database,
    Cleaner,
    Recovery,
    Daemon,
    Elevation,
    Security,
}

impl DiagnosticCategory {
    /// Returns a stable `snake_case` identifier matching serialization and i18n keys.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::General => "general",
            Self::Ipc => "ipc",
            Self::FsWalk => "fs_walk",
            Self::TccPermission => "tcc_permission",
            Self::CloudPlaceholder => "cloud_placeholder",
            Self::Update => "update",
            Self::Database => "database",
            Self::Cleaner => "cleaner",
            Self::Recovery => "recovery",
            Self::Daemon => "daemon",
            Self::Elevation => "elevation",
            Self::Security => "security",
        }
    }
}

impl fmt::Display for DiagnosticCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    let nb = needle.as_bytes();
    if nb.is_empty() {
        return true;
    }
    haystack
        .as_bytes()
        .windows(nb.len())
        .any(|w| w.eq_ignore_ascii_case(nb))
}

/// Stable error code for elevated destructive commands refused in Trash deletion mode.
pub const ELEVATED_TRASH_UNSUPPORTED_ERROR_CODE: &str = "ELEVATED_TRASH_UNSUPPORTED";
/// Stable error code for cleaner permission / TCC access failures.
pub const CLEAN_PERMISSION_DENIED_ERROR_CODE: &str = "FS_EPERM";
/// Stable generic error code for cleaner execution failures.
pub const CLEAN_FAILED_ERROR_CODE: &str = "CLEAN_FAILED";

fn is_macos_trash_permission_message(text: &str) -> bool {
    let has_permission_phrase = contains_ascii_ignore_case(text, "don’t have permission")
        || contains_ascii_ignore_case(text, "don't have permission")
        || contains_ascii_ignore_case(text, "NSFileWriteNoPermissionError");
    has_permission_phrase
        && (contains_ascii_ignore_case(text, "trashItemAtURL")
            || contains_ascii_ignore_case(text, "moved to the trash")
            || contains_ascii_ignore_case(text, "to Trash")
            || contains_ascii_ignore_case(text, "NSFileWriteNoPermissionError"))
}

fn is_tcc_permission_text(text: &str) -> bool {
    text.contains("TCC")
        || text.contains("Full Disk Access")
        || text.contains("Operation not permitted")
        || is_macos_trash_permission_message(text)
}

fn is_generic_permission_denied_text(text: &str) -> bool {
    contains_ascii_ignore_case(text, "permission denied")
        || text.contains("PermissionDenied")
        || text.contains(CLEAN_PERMISSION_DENIED_ERROR_CODE)
        || contains_ascii_ignore_case(text, "access is denied")
        || text.contains("EACCES")
        || text.contains("EPERM")
}

/// Classifies a failed clean item error string into `(DiagnosticCategory, error_code)`.
#[must_use]
pub fn classify_clean_outcome_error(error_msg: &str) -> (DiagnosticCategory, &'static str) {
    if error_msg.contains("Refused elevated destructive command in Trash mode")
        || error_msg.contains(ELEVATED_TRASH_UNSUPPORTED_ERROR_CODE)
    {
        (
            DiagnosticCategory::Elevation,
            ELEVATED_TRASH_UNSUPPORTED_ERROR_CODE,
        )
    } else if is_tcc_permission_text(error_msg) {
        (
            DiagnosticCategory::TccPermission,
            CLEAN_PERMISSION_DENIED_ERROR_CODE,
        )
    } else if is_generic_permission_denied_text(error_msg) {
        (
            DiagnosticCategory::Cleaner,
            CLEAN_PERMISSION_DENIED_ERROR_CODE,
        )
    } else {
        (DiagnosticCategory::Cleaner, CLEAN_FAILED_ERROR_CODE)
    }
}

fn extract_error_code_from_detail(detail: Option<&str>) -> Option<&str> {
    let detail = detail?;
    for line in detail.lines() {
        if let Some(code) = line.split_whitespace().find_map(|tok| {
            let raw_val = tok.strip_prefix("error_code=")?;
            let val = raw_val
                .trim()
                .trim_end_matches([',', ';'])
                .trim_matches(['"', '\'']);
            (!val.is_empty()).then_some(val)
        }) {
            return Some(code);
        }
    }
    None
}

/// Infers a [`DiagnosticCategory`] deterministically from event source, message, detail, and OS errno.
#[must_use]
pub fn infer_diagnostic_category(
    source: &str,
    message: &str,
    detail: Option<&str>,
    os_errno: Option<i32>,
) -> DiagnosticCategory {
    let text_has =
        |needle: &str| message.contains(needle) || detail.is_some_and(|d| d.contains(needle));
    let is_tcc_signal = os_errno == Some(1)
        || is_tcc_permission_text(message)
        || detail.is_some_and(is_tcc_permission_text);

    if let Some(code) = extract_error_code_from_detail(detail) {
        if code == ELEVATED_TRASH_UNSUPPORTED_ERROR_CODE {
            return DiagnosticCategory::Elevation;
        }
        if code.starts_with("IPC_") {
            return DiagnosticCategory::Ipc;
        }
        if code.starts_with("DAEMON_") {
            return DiagnosticCategory::Daemon;
        }
        if code.starts_with("FS_WALK_") {
            return DiagnosticCategory::FsWalk;
        }
        if code.starts_with("UPDATE_") {
            return DiagnosticCategory::Update;
        }
        if code.starts_with("DB_") {
            return DiagnosticCategory::Database;
        }
        if code == "FS_EPERM" {
            if is_tcc_signal {
                return DiagnosticCategory::TccPermission;
            }
            if source.contains("fs_util") {
                return DiagnosticCategory::FsWalk;
            }
            return DiagnosticCategory::Cleaner;
        }
        if code == "FS_IO" {
            if source.contains("fs_util") {
                return DiagnosticCategory::FsWalk;
            }
            if source.contains("storage") {
                return DiagnosticCategory::Database;
            }
            if source.contains("recovery") {
                return DiagnosticCategory::Recovery;
            }
            if source.contains("daemon") {
                return DiagnosticCategory::Daemon;
            }
            return DiagnosticCategory::Cleaner;
        }
        if code.starts_with("CLEAN") {
            return DiagnosticCategory::Cleaner;
        }
    }

    if message.contains("Cloud-only")
        || text_has("SF_DATALESS")
        || contains_ascii_ignore_case(message, "dataless")
        || source.contains("::cloud")
    {
        return DiagnosticCategory::CloudPlaceholder;
    }
    if source.contains("daemon::client")
        || source.contains("daemon::protocol")
        || text_has("NDJSON")
    {
        return DiagnosticCategory::Ipc;
    }
    if source.contains("daemon") {
        return DiagnosticCategory::Daemon;
    }
    if is_tcc_signal {
        return DiagnosticCategory::TccPermission;
    }
    if source.contains("elevation")
        || source.contains("touchid")
        || source.contains("helper")
        || text_has("Refused elevated destructive command")
        || text_has(ELEVATED_TRASH_UNSUPPORTED_ERROR_CODE)
    {
        return DiagnosticCategory::Elevation;
    }
    if source.contains("fs_util") || message.contains("jwalk") {
        return DiagnosticCategory::FsWalk;
    }
    if source.contains("update") || source.contains("macos_signing") {
        return DiagnosticCategory::Update;
    }
    if source.contains("storage") {
        return DiagnosticCategory::Database;
    }
    if source.contains("recovery") {
        return DiagnosticCategory::Recovery;
    }
    if source.contains("security")
        || source.contains("firewall")
        || source.contains("mcp")
        || source.contains("secret")
    {
        return DiagnosticCategory::Security;
    }
    if source.contains("clean") || source.contains("safety") {
        return DiagnosticCategory::Cleaner;
    }
    if text_has("jwalk") {
        return DiagnosticCategory::FsWalk;
    }
    if text_has("schema version") || text_has("SQLite") {
        return DiagnosticCategory::Database;
    }
    if detail.is_some_and(|d| contains_ascii_ignore_case(d, "dataless")) {
        return DiagnosticCategory::CloudPlaceholder;
    }
    DiagnosticCategory::General
}

fn is_default_category(category: &DiagnosticCategory) -> bool {
    *category == DiagnosticCategory::General
}

fn default_occurrence_count() -> u32 {
    1
}

fn is_one(v: &u32) -> bool {
    *v <= 1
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
    /// Subsystem category (auto-inferred from target/message/errno if not explicitly set).
    #[serde(default, skip_serializing_if = "is_default_category")]
    pub category: DiagnosticCategory,
    /// Stable short error code (e.g. `"IPC_DECODE"`, `"FS_WALK_IO"`, `"DB_SCHEMA_NEWER"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// Raw OS error code from `std::io::Error::raw_os_error()`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_errno: Option<i32>,
    /// Rust source callsite (`"crates/broomie-core/src/daemon/client.rs:781"`), normalized relative to workspace root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callsite: Option<String>,
    /// Rust module path (`meta.module_path()`), when distinct from `source`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_path: Option<String>,
    /// Name of the OS/Tokio/Rayon thread that emitted the event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_name: Option<String>,
    /// Active `tracing` span chain outermost -> innermost (capped at 6 spans).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub span_trace: Vec<String>,
    /// Process launch session ID (e.g. `"gui-12345-a1b2c3"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Broomie version that emitted this entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    /// Storage schema version of the process that emitted this entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<i64>,
    /// Number of collapsed identical occurrences within the burst deduplication window (`>= 1`).
    #[serde(default = "default_occurrence_count", skip_serializing_if = "is_one")]
    pub occurrence_count: u32,
    /// Timestamp of the first occurrence in a collapsed burst (`None` when `occurrence_count == 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen_at: Option<DateTime<Utc>>,
    /// Timestamp of the most recent occurrence in a collapsed burst (`None` when `occurrence_count == 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<DateTime<Utc>>,
}

impl Default for DiagnosticEntry {
    fn default() -> Self {
        Self {
            id: 0,
            timestamp: DateTime::<Utc>::UNIX_EPOCH,
            level: DiagnosticLevel::Info,
            source: String::new(),
            message: String::new(),
            detail: None,
            origin: DiagnosticOrigin::Live,
            category: DiagnosticCategory::General,
            error_code: None,
            os_errno: None,
            callsite: None,
            module_path: None,
            thread_name: None,
            span_trace: Vec::new(),
            session_id: None,
            app_version: None,
            schema_version: None,
            occurrence_count: 1,
            first_seen_at: None,
            last_seen_at: None,
        }
    }
}

impl DiagnosticEntry {
    /// Constructs a [`DiagnosticEntry`] from its 7 core fields with defaults for all
    /// structured traceability metadata and auto-inferred [`Self::category`].
    #[must_use]
    pub fn new(
        id: u64,
        timestamp: DateTime<Utc>,
        level: DiagnosticLevel,
        source: impl Into<String>,
        message: impl Into<String>,
        detail: Option<String>,
        origin: DiagnosticOrigin,
    ) -> Self {
        let source = source.into();
        let message = message.into();
        let category = infer_diagnostic_category(&source, &message, detail.as_deref(), None);
        Self {
            id,
            timestamp,
            level,
            source,
            message,
            detail,
            origin,
            category,
            ..Self::default()
        }
    }

    /// Returns `true` when this entry was loaded from the persisted `broomie.log` file
    /// rather than captured live in the current session.
    pub fn is_persisted_history(&self) -> bool {
        self.origin == DiagnosticOrigin::PersistedFile
    }
}

static PROCESS_SESSION_ID: OnceLock<String> = OnceLock::new();

fn generate_process_session_id(frontend: &str) -> String {
    let sanitized: String = frontend
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let tag = if sanitized.is_empty() {
        "core"
    } else {
        sanitized.as_str()
    };
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mixed = ((nanos as u64).wrapping_add((nanos >> 64) as u64)
        ^ u64::from(pid).wrapping_mul(0x9e37_79b9_7f4a_7c15))
    .wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let hex6 = (mixed ^ (mixed >> 27)) & 0x00ff_ffff;
    format!("{tag}-{pid}-{hex6:06x}")
}

/// Initializes the process-wide launch session ID for `frontend` (e.g. `"gui"`, `"tui"`, `"cli"`, `"daemon"`).
///
/// Subsequent calls return the already-initialized session ID without mutating it.
pub fn init_process_session(frontend: &str) -> &'static str {
    PROCESS_SESSION_ID
        .get_or_init(|| generate_process_session_id(frontend))
        .as_str()
}

/// Returns the process-wide launch session ID, lazily defaulting to `core-<pid>-<6hex>` if
/// [`init_process_session`] was not called first.
#[must_use]
pub fn current_session_id() -> &'static str {
    PROCESS_SESSION_ID
        .get_or_init(|| generate_process_session_id("core"))
        .as_str()
}

/// Returns the compile-time build profile and target triple (e.g. `"release / x86_64-unknown-linux-gnu"`).
#[must_use]
pub fn current_build_target() -> String {
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let target = option_env!("BROOMIE_BUILD_TARGET")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(std::env::consts::ARCH);
    format!("{profile} / {target}")
}

/// Returns the optional short Git commit SHA embedded at build time via `BROOMIE_GIT_SHA`.
#[must_use]
pub fn current_git_sha() -> Option<String> {
    option_env!("BROOMIE_GIT_SHA")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Rotates `path` to `<path>.1` (overwriting any previous `.1`) when `path` is a regular file
/// whose byte size exceeds `max_bytes`.
///
/// Returns `Ok(true)` if rotation was performed, `Ok(false)` if missing, non-regular (e.g.
/// symlink), or at/below `max_bytes`.
pub fn rotate_log_file_if_oversized(path: &Path, max_bytes: u64) -> std::io::Result<bool> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() <= max_bytes {
        return Ok(false);
    }

    let mut backup_os = path.as_os_str().to_os_string();
    backup_os.push(".1");
    let backup = PathBuf::from(backup_os);
    if let Ok(backup_meta) = std::fs::symlink_metadata(&backup)
        && backup_meta.file_type().is_symlink()
    {
        std::fs::remove_file(&backup)?;
    }

    std::fs::rename(path, &backup)?;
    Ok(true)
}

/// Classification for lightweight in-memory [`DiagnosticBreadcrumb`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreadcrumbKind {
    Lifecycle,
    Nav,
    Action,
    Cmd,
    Event,
}

impl BreadcrumbKind {
    /// Returns a concise stable label for report formatting.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lifecycle => "lifecycle",
            Self::Nav => "nav",
            Self::Action => "action",
            Self::Cmd => "cmd",
            Self::Event => "event",
        }
    }
}

/// A single lightweight high-level breadcrumb entry leading up to a diagnostic event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticBreadcrumb {
    pub timestamp: DateTime<Utc>,
    pub kind: BreadcrumbKind,
    pub summary: String,
}

/// Thread-safe bounded ring buffer storing recent [`DiagnosticBreadcrumb`] events (newest last).
pub struct BreadcrumbStore {
    entries: Mutex<VecDeque<DiagnosticBreadcrumb>>,
    capacity: usize,
}

impl Default for BreadcrumbStore {
    fn default() -> Self {
        Self::new(DEFAULT_BREADCRUMB_CAPACITY)
    }
}

impl BreadcrumbStore {
    /// Creates a bounded [`BreadcrumbStore`] with capacity clamped to at least `1`.
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            entries: Mutex::new(VecDeque::with_capacity(
                capacity.min(DEFAULT_BREADCRUMB_CAPACITY),
            )),
            capacity,
        }
    }

    /// Records a scrubbed single-line breadcrumb into the ring buffer.
    pub fn record(&self, kind: BreadcrumbKind, summary: impl Into<String>) -> DiagnosticBreadcrumb {
        let raw = summary.into();
        let single_line = raw.replace(['\r', '\n', '\t'], " ");
        let scrubbed = scrub_secret_value(single_line.trim());
        let summary = truncate_chars(scrubbed.trim(), MAX_BREADCRUMB_SUMMARY_CHARS);
        let crumb = DiagnosticBreadcrumb {
            timestamp: Utc::now(),
            kind,
            summary,
        };

        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        while guard.len() >= self.capacity {
            guard.pop_front();
        }
        guard.push_back(crumb.clone());
        crumb
    }

    /// Returns retained breadcrumbs ordered oldest-first (newest last).
    pub fn snapshot(&self) -> Vec<DiagnosticBreadcrumb> {
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.iter().cloned().collect()
    }

    /// Clears all retained breadcrumbs.
    pub fn clear(&self) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }
}

static GLOBAL_BREADCRUMBS: OnceLock<BreadcrumbStore> = OnceLock::new();

/// Returns the process-wide [`BreadcrumbStore`] singleton (capacity 15).
pub fn global_breadcrumbs() -> &'static BreadcrumbStore {
    GLOBAL_BREADCRUMBS.get_or_init(BreadcrumbStore::default)
}

/// Records a scrubbed breadcrumb into [`global_breadcrumbs`].
pub fn record_breadcrumb(kind: BreadcrumbKind, summary: impl Into<String>) -> DiagnosticBreadcrumb {
    global_breadcrumbs().record(kind, summary)
}

/// Snapshot of live runtime context attached to Markdown bug reports and diagnostic bundles.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiagnosticEnvironment {
    /// Frontend emitting the report (`"GUI"`, `"TUI"`, `"CLI"`, `"Daemon"`).
    pub ui_frontend: String,
    /// Shared core build fingerprint (`broomie_core::daemon::build_id()`).
    pub build_id: String,
    /// Optional short Git SHA if compiled with `BROOMIE_GIT_SHA` (otherwise omitted).
    pub git_sha: Option<String>,
    /// Build profile & Rust target triple (e.g. `"release / aarch64-apple-darwin"`).
    pub build_target: String,
    /// Current process session ID (`current_session_id()`).
    pub session_id: String,
    /// Local storage schema version (`broomie_storage::LATEST_SCHEMA_VERSION`).
    pub schema_version: i64,
    /// Active backend runtime mode (e.g. `"Daemon (pid=48215, gen=1)"` or `"Standalone"`).
    pub runtime_mode: String,
    /// Detected install target/method (e.g. `"MacAppBundle"`, `"HomebrewCask"`, `"StandaloneBinary"`).
    pub install_source: String,
    /// macOS code-signing mode, `None` on non-macOS.
    pub macos_signing_mode: Option<String>,
    /// macOS Full Disk Access status cached from existing Permissions snapshot, `None` on non-macOS.
    pub tcc_fda_status: Option<String>,
    /// Progressive disclosure mode (`"Standard"` or `"Power"`).
    pub ui_mode: String,
    /// Current active view path (e.g. `"Storage -> Large & Old Files"`).
    pub active_view: String,
    /// Active UI locale (`"en"` or `"vi"`).
    pub locale: String,
    /// Recent high-level user/command/event breadcrumbs (newest last, capped at 15).
    pub breadcrumbs: Vec<DiagnosticBreadcrumb>,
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

    /// Records a diagnostic entry, collapsing live bursts within 60 seconds and evicting the
    /// oldest distinct entry when at capacity.
    pub fn record(
        &self,
        level: DiagnosticLevel,
        source: impl Into<String>,
        message: impl Into<String>,
        detail: Option<String>,
    ) -> DiagnosticEntry {
        let mut entry = DiagnosticEntry::new(
            0,
            Utc::now(),
            level,
            source,
            message,
            detail,
            DiagnosticOrigin::Live,
        );
        entry.session_id = Some(current_session_id().to_string());
        entry.app_version = Some(env!("CARGO_PKG_VERSION").to_string());
        entry.schema_version = Some(broomie_storage::LATEST_SCHEMA_VERSION);
        entry.thread_name = std::thread::current().name().map(str::to_string);
        self.record_entry(entry)
    }

    /// Records a pre-populated [`DiagnosticEntry`], scrubbing secret values, inferring category
    /// if `General`, and collapsing identical live bursts within 60 seconds without evicting
    /// earlier distinct entries.
    pub fn record_entry(&self, mut entry: DiagnosticEntry) -> DiagnosticEntry {
        let scrubbed_msg = scrub_secret_value(&entry.message);
        entry.message = truncate_chars(&scrubbed_msg, MAX_MESSAGE_CHARS);
        entry.detail = entry
            .detail
            .take()
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty())
            .map(|d| truncate_chars(&scrub_secret_value(&d), MAX_DETAIL_CHARS));
        if entry.category == DiagnosticCategory::General {
            entry.category = infer_diagnostic_category(
                &entry.source,
                &entry.message,
                entry.detail.as_deref(),
                entry.os_errno,
            );
        }
        entry.occurrence_count = entry.occurrence_count.max(1);

        let _reentry = DiagnosticReentryGuard::enter();
        let in_panic_hook = IN_DIAGNOSTIC_PANIC_HOOK.with(std::cell::Cell::get);
        let mut guard = if in_panic_hook {
            match self.entries.try_lock() {
                Ok(guard) => guard,
                Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => {
                    entry.id = self.next_id.fetch_add(1, Ordering::SeqCst);
                    return entry;
                }
            }
        } else {
            self.entries.lock().unwrap_or_else(|e| e.into_inner())
        };
        if entry.origin == DiagnosticOrigin::Live {
            let match_pos = guard
                .iter()
                .rev()
                .take(BURST_DEDUP_SCAN_DEPTH)
                .position(|existing| {
                    existing.origin == DiagnosticOrigin::Live
                        && existing.level == entry.level
                        && existing.source == entry.source
                        && existing.message == entry.message
                        && existing.category == entry.category
                        && existing.callsite == entry.callsite
                        && (entry.timestamp - existing.timestamp).num_seconds().abs()
                            <= BURST_DEDUP_WINDOW_SECS
                })
                .map(|rev_idx| guard.len() - 1 - rev_idx);

            if let Some(idx) = match_pos
                && let Some(mut existing) = guard.remove(idx)
            {
                let first_ts = existing.first_seen_at.unwrap_or(existing.timestamp);
                let last_ts = existing.last_seen_at.unwrap_or(existing.timestamp);
                existing.occurrence_count = existing.occurrence_count.saturating_add(1);
                existing.first_seen_at = Some(first_ts.min(entry.timestamp));
                existing.last_seen_at = Some(last_ts.max(entry.timestamp));
                existing.timestamp = entry.timestamp;

                if existing.error_code.is_none() {
                    existing.error_code = entry.error_code;
                }
                if existing.os_errno.is_none() {
                    existing.os_errno = entry.os_errno;
                }
                if existing.module_path.is_none() {
                    existing.module_path = entry.module_path;
                }
                if existing.thread_name.is_none() {
                    existing.thread_name = entry.thread_name;
                }
                if existing.span_trace.is_empty() {
                    existing.span_trace = entry.span_trace;
                }
                if existing.session_id.is_none() {
                    existing.session_id = entry.session_id;
                }
                if existing.app_version.is_none() {
                    existing.app_version = entry.app_version;
                }
                if existing.schema_version.is_none() {
                    existing.schema_version = entry.schema_version;
                }

                match (&mut existing.detail, entry.detail) {
                    (None, Some(new_d)) => existing.detail = Some(new_d),
                    (Some(existing_d), Some(new_d))
                        if *existing_d != new_d && !existing_d.contains("latest_sample:") =>
                    {
                        let compact = new_d.replace(['\r', '\n'], " ");
                        let sample = truncate_chars(compact.trim(), MAX_LATEST_SAMPLE_CHARS);
                        let combined = format!("{existing_d}\nlatest_sample: {sample}");
                        *existing_d = truncate_chars(&combined, MAX_DETAIL_CHARS);
                    }
                    _ => {}
                }

                // Refresh monotonic ID so `entries_since(after_id)` consumers receive updated burst counts.
                existing.id = self.next_id.fetch_add(1, Ordering::SeqCst);
                guard.push_back(existing.clone());
                return existing;
            }
        }

        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        entry.id = id;
        while guard.len() >= self.capacity {
            guard.pop_front();
        }
        guard.push_back(entry.clone());
        entry
    }

    /// Returns all retained entries ordered newest-first.
    pub fn snapshot(&self) -> Vec<DiagnosticEntry> {
        let _reentry = DiagnosticReentryGuard::enter();
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.iter().rev().cloned().collect()
    }

    /// Returns entries with `id > after_id` in chronological ascending `id` order.
    pub fn entries_since(&self, after_id: u64) -> Vec<DiagnosticEntry> {
        let _reentry = DiagnosticReentryGuard::enter();
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.iter().filter(|e| e.id > after_id).cloned().collect()
    }

    /// Returns the most recently assigned monotonic entry ID (`0` if none recorded yet).
    pub fn latest_id(&self) -> u64 {
        self.next_id.load(Ordering::Acquire).saturating_sub(1)
    }

    /// Clears all retained entries from the ring buffer while preserving monotonic IDs.
    pub fn clear(&self) {
        let _reentry = DiagnosticReentryGuard::enter();
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }

    /// Returns severity counts for the entries currently retained in the buffer.
    pub fn counts(&self) -> DiagnosticCounts {
        let _reentry = DiagnosticReentryGuard::enter();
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

static DIAGNOSTIC_PANIC_HOOK_ONCE: Once = Once::new();

thread_local! {
    static IN_DIAGNOSTIC_PANIC_HOOK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static DIAGNOSTIC_REENTRY_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct DiagnosticReentryGuard;

impl DiagnosticReentryGuard {
    fn enter() -> Self {
        DIAGNOSTIC_REENTRY_DEPTH.with(|depth| depth.set(depth.get().saturating_add(1)));
        Self
    }
}

impl Drop for DiagnosticReentryGuard {
    fn drop(&mut self) {
        DIAGNOSTIC_REENTRY_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

fn in_diagnostic_reentry() -> bool {
    DIAGNOSTIC_REENTRY_DEPTH.with(|depth| depth.get() > 0)
}

fn format_panic_payload(info: &std::panic::PanicHookInfo<'_>) -> String {
    let raw = if let Some(s) = info.payload().downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = info.payload().downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    };
    let single_line = raw.replace(['\r', '\n'], " ");
    truncate_chars(&scrub_secret_value(single_line.trim()), MAX_MESSAGE_CHARS)
}

fn format_panic_location(info: &std::panic::PanicHookInfo<'_>) -> String {
    match info.location() {
        Some(loc) => scrub_secret_value(&format!("{}:{}:{}", loc.file(), loc.line(), loc.column())),
        None => "unknown".to_string(),
    }
}

/// Installs an idempotent process-wide panic hook that emits a scrubbed `tracing::error!`
/// event (`error_code = "PANIC"`) before chaining onto the previous panic hook.
///
/// Ensures panics in detached daemons (whose `stderr` is `/dev/null`), TUI, or GUI always
/// persist into `broomie.log` and [`global_diagnostics`] without losing default panic output.
pub fn install_diagnostic_panic_hook() {
    DIAGNOSTIC_PANIC_HOOK_ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            struct ResetGuard;
            impl Drop for ResetGuard {
                fn drop(&mut self) {
                    IN_DIAGNOSTIC_PANIC_HOOK.with(|flag| flag.set(false));
                }
            }

            if !in_diagnostic_reentry() {
                let reentered = IN_DIAGNOSTIC_PANIC_HOOK.with(|flag| flag.replace(true));
                if !reentered {
                    let _reset = ResetGuard;
                    let location = format_panic_location(info);
                    let payload = format_panic_payload(info);
                    let thread = std::thread::current()
                        .name()
                        .unwrap_or("unnamed")
                        .to_string();
                    tracing::error!(
                        error_code = "PANIC",
                        location = %location,
                        payload = %payload,
                        thread = %thread,
                        "unhandled panic"
                    );
                }
            }
            prev(info);
        }));
    });
}

fn format_env_flags(profile: &PlatformProfile) -> String {
    let mut env_flags = Vec::new();
    if profile.is_wsl {
        env_flags.push("WSL");
    }
    if profile.is_container {
        env_flags.push("Container");
    }
    if env_flags.is_empty() {
        String::new()
    } else {
        format!(" [{}]", env_flags.join(", "))
    }
}

fn format_entry_timestamp_line(entry: &DiagnosticEntry) -> String {
    if entry.occurrence_count > 1 {
        let first = entry
            .first_seen_at
            .unwrap_or(entry.timestamp)
            .format("%H:%M:%SZ");
        let last = entry
            .last_seen_at
            .unwrap_or(entry.timestamp)
            .format("%H:%M:%SZ");
        format!(
            "{} (×{} occurrences: {first} – {last})",
            entry.timestamp.to_rfc3339(),
            entry.occurrence_count
        )
    } else {
        entry.timestamp.to_rfc3339()
    }
}

fn push_entry_metadata_lines(out: &mut String, entry: &DiagnosticEntry) {
    out.push_str(&format!(
        "- **Timestamp**: {}\n",
        format_entry_timestamp_line(entry)
    ));

    out.push_str(&format!("- **Severity**: {}", entry.level));
    if entry.category != DiagnosticCategory::General {
        out.push_str(&format!(" · **Category**: `{}`", entry.category));
    }
    if let Some(code) = &entry.error_code
        && !code.trim().is_empty()
    {
        out.push_str(&format!(" · **Code**: `{code}`"));
    }
    if let Some(errno) = entry.os_errno {
        out.push_str(&format!(" · **OS Error**: `errno={errno}`"));
    }
    out.push('\n');

    if let Some(callsite) = &entry.callsite
        && !callsite.trim().is_empty()
    {
        out.push_str(&format!(
            "- **Source**: `{}` (`{callsite}`)\n",
            entry.source
        ));
    } else {
        out.push_str(&format!("- **Source**: `{}`\n", entry.source));
    }
    if let Some(thread) = &entry.thread_name
        && !thread.trim().is_empty()
    {
        out.push_str(&format!("- **Thread**: `{thread}`\n"));
    }
    if !entry.span_trace.is_empty() {
        let joined = entry
            .span_trace
            .iter()
            .map(|s| format!("`{s}`"))
            .collect::<Vec<_>>()
            .join(" > ");
        out.push_str(&format!("- **Spans**: {joined}\n"));
    }
}

fn push_environment_lines(
    out: &mut String,
    env: &DiagnosticEnvironment,
    session_prefix: Option<DiagnosticOrigin>,
    entry: Option<&DiagnosticEntry>,
) {
    let mut ver_details = Vec::new();
    if !env.build_id.trim().is_empty() {
        ver_details.push(format!("`{}`", env.build_id));
    }
    if !env.build_target.trim().is_empty() {
        ver_details.push(env.build_target.clone());
    }
    if let Some(sha) = &env.git_sha
        && !sha.trim().is_empty()
    {
        ver_details.push(format!("sha {sha}"));
    }
    if ver_details.is_empty() {
        out.push_str(&format!(
            "- **Broomie Version**: {}\n",
            env!("CARGO_PKG_VERSION")
        ));
    } else {
        out.push_str(&format!(
            "- **Broomie Version**: {} ({})\n",
            env!("CARGO_PKG_VERSION"),
            ver_details.join(", ")
        ));
    }

    match session_prefix {
        Some(DiagnosticOrigin::Live) => {
            let sid = entry
                .and_then(|e| e.session_id.as_deref())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(env.session_id.as_str());
            let schema = entry
                .and_then(|e| e.schema_version)
                .unwrap_or(env.schema_version);
            if sid.is_empty() {
                out.push_str(&format!(
                    "- **Session**: Current session (schema v{schema})\n"
                ));
            } else {
                out.push_str(&format!(
                    "- **Session**: Current session (`{sid}`, schema v{schema})\n"
                ));
            }
        }
        Some(DiagnosticOrigin::PersistedFile) => {
            let mut meta_parts = Vec::new();
            if let Some(sid) = entry.and_then(|e| e.session_id.as_deref()) {
                meta_parts.push(format!("`{sid}`"));
            }
            if let Some(ver) = entry.and_then(|e| e.app_version.as_deref()) {
                meta_parts.push(format!("v{ver}"));
            }
            if let Some(schema) = entry.and_then(|e| e.schema_version) {
                meta_parts.push(format!("schema v{schema}"));
            }
            if meta_parts.is_empty() {
                out.push_str("- **Origin**: Persisted broomie.log (previous session)\n");
            } else {
                out.push_str(&format!(
                    "- **Origin**: Persisted broomie.log (previous session: {})\n",
                    meta_parts.join(", ")
                ));
            }
        }
        None => {
            if !env.session_id.trim().is_empty() {
                out.push_str(&format!(
                    "- **Session**: `{}` (schema v{})\n",
                    env.session_id, env.schema_version
                ));
            }
        }
    }

    let mut runtime_parts = Vec::new();
    if !env.runtime_mode.trim().is_empty() {
        runtime_parts.push(env.runtime_mode.clone());
    }
    let mut ui_parts = Vec::new();
    if !env.ui_mode.trim().is_empty() {
        ui_parts.push(env.ui_mode.clone());
    }
    if !env.locale.trim().is_empty() {
        ui_parts.push(format!("`{}`", env.locale));
    }
    let frontend_desc = if env.ui_frontend.trim().is_empty() {
        String::new()
    } else if ui_parts.is_empty() {
        env.ui_frontend.clone()
    } else {
        format!("{} ({})", env.ui_frontend, ui_parts.join(", "))
    };
    if !frontend_desc.is_empty() {
        runtime_parts.push(frontend_desc);
    }
    if !runtime_parts.is_empty() {
        out.push_str(&format!("- **Runtime**: {}\n", runtime_parts.join(" · ")));
    }

    let mut install_parts = Vec::new();
    if !env.install_source.trim().is_empty() {
        install_parts.push(env.install_source.clone());
    }
    if let Some(signing) = &env.macos_signing_mode
        && !signing.trim().is_empty()
    {
        install_parts.push(signing.clone());
    }
    if !install_parts.is_empty() {
        let mut line = format!("- **Install / Signing**: {}", install_parts.join(" · "));
        if let Some(fda) = &env.tcc_fda_status
            && !fda.trim().is_empty()
        {
            line.push_str(&format!(" (TCC FDA: {fda})"));
        }
        line.push('\n');
        out.push_str(&line);
    } else if let Some(fda) = &env.tcc_fda_status
        && !fda.trim().is_empty()
    {
        out.push_str(&format!("- **TCC FDA**: {fda}\n"));
    }

    if !env.active_view.trim().is_empty() {
        out.push_str(&format!("- **Active View**: {}\n", env.active_view));
    }
}

fn push_breadcrumbs_section(out: &mut String, breadcrumbs: &[DiagnosticBreadcrumb]) {
    if breadcrumbs.is_empty() {
        return;
    }
    out.push_str("\n### Recent Breadcrumbs\n\n```text\n");
    for crumb in breadcrumbs {
        let ts = crumb.timestamp.format("%H:%M:%S%.3f");
        let kind_tag = format!("[{}]", crumb.kind.as_str());
        out.push_str(&format!("{ts} {kind_tag:<11} {}\n", crumb.summary));
    }
    out.push_str("```\n");
}

/// Formats a [`DiagnosticEntry`] and host [`PlatformProfile`] as a copy-ready Markdown bug report.
pub fn format_bug_report(entry: &DiagnosticEntry, profile: &PlatformProfile) -> String {
    format_bug_report_with_env(entry, profile, None)
}

/// Formats a [`DiagnosticEntry`], host [`PlatformProfile`], and optional runtime
/// [`DiagnosticEnvironment`] as a Markdown diagnostic report (including breadcrumbs when present).
pub fn format_bug_report_with_env(
    entry: &DiagnosticEntry,
    profile: &PlatformProfile,
    env: Option<&DiagnosticEnvironment>,
) -> String {
    let env_suffix = format_env_flags(profile);
    let mut out = String::from("## Broomie Diagnostic Report\n\n");

    if let Some(env) = env {
        push_environment_lines(&mut out, env, Some(entry.origin), Some(entry));
    } else {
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
        out.push_str(&format!(
            "- **Broomie Version**: {version_line}\n{origin_line}\n"
        ));
        if entry.session_id.is_some() || entry.app_version.is_some() {
            let mut parts = Vec::new();
            if let Some(sid) = &entry.session_id {
                parts.push(format!("`{sid}`"));
            }
            if let Some(ver) = &entry.app_version {
                parts.push(format!("v{ver}"));
            }
            if let Some(schema) = entry.schema_version {
                parts.push(format!("schema v{schema}"));
            }
            out.push_str(&format!("- **Session Info**: {}\n", parts.join(", ")));
        }
    }

    out.push_str(&format!(
        "- **OS / Arch**: {} / {}{}\n\
         - **Privilege**: {:?}\n",
        format_os(&profile.os),
        profile.arch,
        env_suffix,
        profile.privilege,
    ));
    push_entry_metadata_lines(&mut out, entry);
    out.push_str(&format!("\n### Message\n\n{}\n", entry.message));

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

    if let Some(env) = env {
        push_breadcrumbs_section(&mut out, &env.breadcrumbs);
    }

    out
}

/// Formats multiple filtered [`DiagnosticEntry`] records as a multi-entry Markdown diagnostic bundle.
pub fn format_bundle_report(
    entries: &[&DiagnosticEntry],
    profile: &PlatformProfile,
    env: Option<&DiagnosticEnvironment>,
    filter_summary: Option<&str>,
) -> String {
    let env_suffix = format_env_flags(profile);
    let live_count = entries.iter().filter(|e| !e.is_persisted_history()).count();
    let history_count = entries.len().saturating_sub(live_count);
    let entry_word = if entries.len() == 1 {
        "entry"
    } else {
        "entries"
    };

    let mut out = format!(
        "## Broomie Diagnostic Report ({} {entry_word})\n\n",
        entries.len()
    );
    if let Some(env) = env {
        push_environment_lines(&mut out, env, None, None);
    } else {
        out.push_str(&format!(
            "- **Broomie Version**: {}\n",
            env!("CARGO_PKG_VERSION")
        ));
    }
    out.push_str(&format!(
        "- **Entries Origin**: {live_count} current session, {history_count} persisted broomie.log\n\
         - **OS / Arch**: {} / {}{}\n\
         - **Privilege**: {:?}\n",
        format_os(&profile.os),
        profile.arch,
        env_suffix,
        profile.privilege,
    ));
    if let Some(summary) = filter_summary
        && !summary.trim().is_empty()
    {
        out.push_str(&format!("- **Filters**: {summary}\n"));
    }
    out.push_str(&format!("- **Entries**: {}\n", entries.len()));

    for (idx, entry) in entries.iter().enumerate() {
        let origin_line = match entry.origin {
            DiagnosticOrigin::Live => {
                if let Some(sid) = &entry.session_id {
                    format!("- **Session**: Current session (`{sid}`)")
                } else {
                    "- **Session**: Current session".to_string()
                }
            }
            DiagnosticOrigin::PersistedFile => {
                let mut parts = Vec::new();
                if let Some(sid) = &entry.session_id {
                    parts.push(format!("`{sid}`"));
                }
                if let Some(ver) = &entry.app_version {
                    parts.push(format!("v{ver}"));
                }
                if let Some(schema) = entry.schema_version {
                    parts.push(format!("schema v{schema}"));
                }
                if parts.is_empty() {
                    "- **Origin**: Persisted broomie.log (previous session)".to_string()
                } else {
                    format!(
                        "- **Origin**: Persisted broomie.log (previous session: {})",
                        parts.join(", ")
                    )
                }
            }
        };

        out.push_str(&format!(
            "\n---\n\n\
             ### Entry {} — [{}] `{}`\n\n\
             {}\n",
            idx + 1,
            entry.level,
            entry.source,
            origin_line,
        ));
        push_entry_metadata_lines(&mut out, entry);
        out.push_str(&format!("\n#### Message\n\n{}\n", entry.message));
        if let Some(detail) = &entry.detail
            && !detail.trim().is_empty()
        {
            out.push_str("\n#### Details\n\n```text\n");
            out.push_str(detail);
            if !detail.ends_with('\n') {
                out.push('\n');
            }
            out.push_str("```\n");
        }
    }

    if let Some(env) = env {
        push_breadcrumbs_section(&mut out, &env.breadcrumbs);
    }

    out
}

/// Returns the diagnostic report directory under the configured log directory (`<log_dir>/reports`).
#[must_use]
pub fn diagnostic_reports_dir(paths: &StandardPaths) -> PathBuf {
    paths
        .broomie_log_file()
        .parent()
        .map_or_else(|| paths.state_dir.clone(), Path::to_path_buf)
        .join("reports")
}

/// Saves a redacted Markdown diagnostic report to `<reports_dir>/diagnostic-report-<YYYYMMDD-HHMMSS>.md`
/// and prunes older report files so at most [`MAX_SAVED_DIAGNOSTIC_REPORTS`] (30) remain.
pub fn save_diagnostic_report_to_dir(
    reports_dir: &Path,
    report: &str,
    now: DateTime<Utc>,
) -> std::io::Result<PathBuf> {
    use std::io::Write as _;

    std::fs::create_dir_all(reports_dir)?;
    let base_stem = format!("diagnostic-report-{}", now.format("%Y%m%d-%H%M%S"));
    let mut suffix = 0usize;
    let candidate = loop {
        let path = if suffix == 0 {
            reports_dir.join(format!("{base_stem}.md"))
        } else {
            reports_dir.join(format!("{base_stem}-{suffix:02}.md"))
        };
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        match opts.open(&path) {
            Ok(mut file) => {
                file.write_all(report.as_bytes())?;
                file.flush()?;
                break path;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                suffix = suffix.saturating_add(1);
                if suffix > 9999 {
                    return Err(err);
                }
            }
            Err(err) => return Err(err),
        }
    };

    prune_old_diagnostic_reports(reports_dir, MAX_SAVED_DIAGNOSTIC_REPORTS);
    Ok(candidate)
}

fn prune_old_diagnostic_reports(reports_dir: &Path, max_keep: usize) {
    let Ok(entries) = std::fs::read_dir(reports_dir) else {
        return;
    };
    let mut report_files: Vec<(std::time::SystemTime, String, PathBuf)> = entries
        .flatten()
        .filter_map(|entry| {
            let name_os = entry.file_name();
            let name = name_os.to_str()?.to_string();
            if !name.starts_with("diagnostic-report-") || !name.ends_with(".md") {
                return None;
            }
            let path = entry.path();
            let meta = entry.metadata().ok()?;
            if !meta.is_file() {
                return None;
            }
            let modified = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            Some((modified, name, path))
        })
        .collect();

    if report_files.len() <= max_keep {
        return;
    }

    // Sort newest-first (by mtime, then filename) so excess oldest files are removed cleanly.
    report_files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    for (_, _, stale_path) in report_files.into_iter().skip(max_keep) {
        if let Err(err) = std::fs::remove_file(&stale_path) {
            tracing::debug!(%err, path = %stale_path.display(), "failed pruning stale diagnostic report");
        }
    }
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
    save_logs_cleared_after(paths, cleared_at)?;
    Ok(())
}

/// Reads recent `tracing_subscriber::fmt` lines from the tail (up to 256 KiB) of `log_path`
/// without ever creating or modifying the file. Returns entries newest-first, capped at `max_entries`.
pub fn read_recent_log_file(log_path: &Path, max_entries: usize) -> Vec<DiagnosticEntry> {
    read_recent_log_file_after(log_path, max_entries, None)
}

#[derive(Clone, Default)]
struct ParsedSessionBanner {
    session_id: Option<String>,
    app_version: Option<String>,
    schema_version: Option<i64>,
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
    let mut active_banner: Option<ParsedSessionBanner> = None;
    let mut pending: Option<DiagnosticEntry> = None;

    let flush_pending = |pending: &mut Option<DiagnosticEntry>,
                         parsed: &mut Vec<DiagnosticEntry>| {
        if let Some(mut entry) = pending.take() {
            entry.category = infer_diagnostic_category(
                &entry.source,
                &entry.message,
                entry.detail.as_deref(),
                entry.os_errno,
            );
            if after.is_none_or(|cutoff| entry.timestamp > cutoff)
                && !should_skip_persisted_entry(&entry)
            {
                entry.id = parsed.len() as u64;
                parsed.push(entry);
            }
        }
    };

    let mut in_pem_private_key = false;
    for raw_line in lines {
        if let Some(mut line_parsed) = parse_fmt_log_line_with_fields(raw_line, 0) {
            flush_pending(&mut pending, &mut parsed);

            let clean_lower = strip_ansi_codes(raw_line).to_ascii_lowercase();
            in_pem_private_key = update_pem_private_key_state(false, &clean_lower);

            if let Some(banner) = extract_session_banner(&line_parsed.entry, &line_parsed.fields) {
                active_banner = Some(banner);
            }
            if let Some(ref banner) = active_banner {
                if line_parsed.entry.session_id.is_none() {
                    line_parsed.entry.session_id = banner.session_id.clone();
                }
                if line_parsed.entry.app_version.is_none() {
                    line_parsed.entry.app_version = banner.app_version.clone();
                }
                if line_parsed.entry.schema_version.is_none() {
                    line_parsed.entry.schema_version = banner.schema_version;
                }
            }
            pending = Some(line_parsed.entry);
        } else if is_new_log_record_boundary(raw_line) {
            flush_pending(&mut pending, &mut parsed);
            in_pem_private_key = false;
        } else if let Some(ref mut prev) = pending {
            let clean = strip_ansi_codes(raw_line);
            let trimmed_end = clean.trim_end();
            let lower = trimmed_end.to_ascii_lowercase();
            let enters_pem = line_enters_pem_private_key(&lower);
            let exits_pem = line_exits_pem_private_key(&lower);
            let pem_active = in_pem_private_key || enters_pem || exits_pem;
            in_pem_private_key = update_pem_private_key_state(in_pem_private_key, &lower);
            if !trimmed_end.trim().is_empty() {
                let scrubbed = if pem_active {
                    "[REDACTED]".to_string()
                } else {
                    scrub_secret_value(trimmed_end)
                };
                let combined = match &prev.detail {
                    Some(existing) if !existing.is_empty() => format!("{existing}\n{scrubbed}"),
                    _ => scrubbed,
                };
                prev.detail = Some(truncate_chars(&combined, MAX_DETAIL_CHARS));
            }
        }
    }
    flush_pending(&mut pending, &mut parsed);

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

fn is_benign_upstream_tracing_event(event: &tracing::Event<'_>) -> bool {
    let meta = event.metadata();
    if *meta.level() != tracing::Level::WARN || meta.target() != WINIT_MACOS_WINDOW_DELEGATE_TARGET
    {
        return false;
    }
    struct MsgMatchVisitor(bool);
    impl Visit for MsgMatchVisitor {
        fn record_str(&mut self, field: &Field, value: &str) {
            if !self.0 && field.name() == "message" && value.contains(WINIT_INVALID_DISPLAY_ID_MSG)
            {
                self.0 = true;
            }
        }

        fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
            if !self.0
                && field.name() == "message"
                && format!("{value:?}").contains(WINIT_INVALID_DISPLAY_ID_MSG)
            {
                self.0 = true;
            }
        }
    }
    let mut visitor = MsgMatchVisitor(false);
    event.record(&mut visitor);
    visitor.0
}

/// `tracing_subscriber::Layer` wrapper that drops strictly matched benign upstream noise (e.g.
/// `WARN winit::platform_impl::macos::window_delegate: got screen with invalid display ID`)
/// before formatting to `broomie.log`, even when `RUST_LOG` is elevated.
#[derive(Debug, Clone)]
pub struct SuppressBenignUpstreamLayer<L>(L);

impl<L> SuppressBenignUpstreamLayer<L> {
    /// Wraps `inner` to filter out known benign upstream tracing events.
    pub fn new(inner: L) -> Self {
        Self(inner)
    }
}

impl<S, L> tracing_subscriber::Layer<S> for SuppressBenignUpstreamLayer<L>
where
    S: tracing::Subscriber,
    L: tracing_subscriber::Layer<S>,
{
    fn on_register_dispatch(&self, subscriber: &tracing::Dispatch) {
        self.0.on_register_dispatch(subscriber);
    }

    fn on_layer(&mut self, subscriber: &mut S) {
        self.0.on_layer(subscriber);
    }

    fn register_callsite(
        &self,
        metadata: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        self.0.register_callsite(metadata)
    }

    fn enabled(
        &self,
        metadata: &tracing::Metadata<'_>,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        self.0.enabled(metadata, ctx)
    }

    fn max_level_hint(&self) -> Option<tracing_subscriber::filter::LevelFilter> {
        self.0.max_level_hint()
    }

    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        self.0.on_new_span(attrs, id, ctx);
    }

    fn on_record(
        &self,
        span: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        self.0.on_record(span, values, ctx);
    }

    fn on_follows_from(
        &self,
        span: &tracing::span::Id,
        follows: &tracing::span::Id,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        self.0.on_follows_from(span, follows, ctx);
    }

    fn event_enabled(
        &self,
        event: &tracing::Event<'_>,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        self.0.event_enabled(event, ctx)
    }

    fn on_event(&self, event: &tracing::Event<'_>, ctx: tracing_subscriber::layer::Context<'_, S>) {
        if is_benign_upstream_tracing_event(event) {
            return;
        }
        self.0.on_event(event, ctx);
    }

    fn on_enter(&self, id: &tracing::span::Id, ctx: tracing_subscriber::layer::Context<'_, S>) {
        self.0.on_enter(id, ctx);
    }

    fn on_exit(&self, id: &tracing::span::Id, ctx: tracing_subscriber::layer::Context<'_, S>) {
        self.0.on_exit(id, ctx);
    }

    fn on_close(&self, id: tracing::span::Id, ctx: tracing_subscriber::layer::Context<'_, S>) {
        self.0.on_close(id, ctx);
    }

    fn on_id_change(
        &self,
        old: &tracing::span::Id,
        new: &tracing::span::Id,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        self.0.on_id_change(old, new, ctx);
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

#[derive(Clone, Default)]
struct SpanSummary {
    name: &'static str,
    fields: Vec<String>,
}

impl SpanSummary {
    fn rendered(&self) -> String {
        let raw = if self.fields.is_empty() {
            self.name.to_string()
        } else {
            format!("{}{{{}}}", self.name, self.fields.join(", "))
        };
        truncate_chars(&raw, MAX_SPAN_SUMMARY_CHARS)
    }
}

#[derive(Default)]
struct SpanFieldVisitor {
    fields: Vec<String>,
}

impl SpanFieldVisitor {
    fn push(&mut self, field: &Field, value: String, quote_ws: bool) {
        let name = field.name();
        if is_sensitive_key(name) {
            self.fields.push(format!("{name}=[REDACTED]"));
            return;
        }
        let scrubbed = scrub_secret_value(&value);
        if quote_ws && scrubbed.contains(char::is_whitespace) {
            self.fields.push(format!("{name}=\"{scrubbed}\""));
        } else {
            self.fields.push(format!("{name}={scrubbed}"));
        }
    }
}

impl Visit for SpanFieldVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.push(field, format!("{value:?}"), false);
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.push(field, value.to_string(), true);
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.push(field, value.to_string(), false);
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.push(field, value.to_string(), false);
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        self.push(field, value.to_string(), false);
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        self.push(field, value.to_string(), false);
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.push(field, value.to_string(), false);
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.push(field, value.to_string(), false);
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.push(field, value.to_string(), true);
    }
}

impl<S> tracing_subscriber::Layer<S> for TracingDiagnosticLayer
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let _reentry = DiagnosticReentryGuard::enter();
        let Some(span) = ctx.span(id) else {
            return;
        };
        let mut visitor = SpanFieldVisitor::default();
        attrs.record(&mut visitor);
        let summary = SpanSummary {
            name: attrs.metadata().name(),
            fields: visitor.fields,
        };
        span.extensions_mut().insert(summary);
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let _reentry = DiagnosticReentryGuard::enter();
        let Some(span) = ctx.span(id) else {
            return;
        };
        let mut visitor = SpanFieldVisitor::default();
        values.record(&mut visitor);
        if visitor.fields.is_empty() {
            return;
        }
        let mut exts = span.extensions_mut();
        if let Some(summary) = exts.get_mut::<SpanSummary>() {
            summary.fields.extend(visitor.fields);
        } else {
            exts.insert(SpanSummary {
                name: span.metadata().name(),
                fields: visitor.fields,
            });
        }
    }

    fn on_event(&self, event: &tracing::Event<'_>, ctx: tracing_subscriber::layer::Context<'_, S>) {
        let _reentry = DiagnosticReentryGuard::enter();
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

        if is_benign_upstream_diagnostic(level, meta.target(), &message)
            || is_routine_session_banner(level, meta.target(), &message)
        {
            return;
        }

        let mut span_trace: Vec<String> = ctx
            .event_scope(event)
            .map(|scope| {
                scope
                    .from_root()
                    .map(|span| {
                        let ext = span.extensions();
                        ext.get::<SpanSummary>().map_or_else(
                            || span.metadata().name().to_string(),
                            SpanSummary::rendered,
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        if span_trace.len() > MAX_SPAN_TRACE_FRAMES {
            span_trace.drain(..span_trace.len() - MAX_SPAN_TRACE_FRAMES);
        }

        let callsite = meta
            .file()
            .and_then(|f| normalize_workspace_file(f, meta.line()));
        let module_path = meta
            .module_path()
            .filter(|mp| *mp != meta.target())
            .map(str::to_string);
        let thread_name = std::thread::current().name().map(str::to_string);
        let os_errno = visitor.os_errno;
        let error_code = visitor.error_code;
        let category =
            infer_diagnostic_category(meta.target(), &message, detail.as_deref(), os_errno);

        let entry = DiagnosticEntry {
            id: 0,
            timestamp: Utc::now(),
            level,
            source: meta.target().to_string(),
            message,
            detail,
            origin: DiagnosticOrigin::Live,
            category,
            error_code,
            os_errno,
            callsite,
            module_path,
            thread_name,
            span_trace,
            session_id: Some(current_session_id().to_string()),
            app_version: Some(env!("CARGO_PKG_VERSION").to_string()),
            schema_version: Some(broomie_storage::LATEST_SCHEMA_VERSION),
            occurrence_count: 1,
            first_seen_at: None,
            last_seen_at: None,
        };

        self.store.as_store().record_entry(entry);
    }
}

#[derive(Default)]
struct DiagnosticFieldVisitor {
    message: Option<String>,
    fields: Vec<String>,
    os_errno: Option<i32>,
    error_code: Option<String>,
}

fn unquote_debug(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

impl DiagnosticFieldVisitor {
    fn push_field(&mut self, field: &Field, value: String) {
        let name = field.name();
        if is_sensitive_key(name) {
            self.fields.push(format!("{name}=[REDACTED]"));
            return;
        }
        let scrubbed = scrub_secret_value(&value);
        if name == "message" {
            self.message = Some(scrubbed);
        } else {
            if name == "error_code" && self.error_code.is_none() {
                let code = unquote_debug(&scrubbed);
                if !code.is_empty() {
                    self.error_code = Some(code);
                }
            } else if name == "os_errno"
                && self.os_errno.is_none()
                && let Ok(code) = unquote_debug(&scrubbed).parse::<i32>()
            {
                self.os_errno = Some(code);
            }
            self.fields.push(format!("{name}={scrubbed}"));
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
        if field.name() == "os_errno" && self.os_errno.is_none() {
            self.os_errno = i32::try_from(value).ok();
        }
        self.push_field(field, value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        if field.name() == "os_errno" && self.os_errno.is_none() {
            self.os_errno = i32::try_from(value).ok();
        }
        self.push_field(field, value.to_string());
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        if field.name() == "os_errno" && self.os_errno.is_none() {
            self.os_errno = i32::try_from(value).ok();
        }
        self.push_field(field, value.to_string());
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        if field.name() == "os_errno" && self.os_errno.is_none() {
            self.os_errno = i32::try_from(value).ok();
        }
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

/// Normalizes a Rust source file path relative to the workspace `crates/` root and appends `:line`,
/// redacting any leading developer home directory segments on non-workspace paths.
fn normalize_workspace_file(file: &str, line: Option<u32>) -> Option<String> {
    let trimmed = file.trim();
    if trimmed.is_empty() {
        return None;
    }
    let slash = trimmed.replace('\\', "/");
    let normalized = if slash.starts_with("crates/") {
        slash
    } else if let Some(idx) = slash.find("/crates/") {
        slash[idx + 1..].to_string()
    } else {
        redact_home_segments(&slash)
    };
    Some(match line {
        Some(n) => format!("{normalized}:{n}"),
        None => normalized,
    })
}

const TOKEN_PREFIX_MIN_LEN: [(&str, usize); 15] = [
    ("ghp_", 6),
    ("gho_", 6),
    ("ghu_", 6),
    ("ghs_", 6),
    ("ghr_", 6),
    ("github_pat_", 6),
    ("sk-", 16),
    ("gsk_", 6),
    ("xai-", 6),
    ("ABSK", 6),
    ("hf_", 6),
    ("xoxb-", 6),
    ("xoxp-", 6),
    ("xoxa-", 6),
    ("AIza", 6),
];

const SECRET_KV_KEYS: [&str; 27] = [
    "virustotal_api_key",
    "explainer_byok_api_key",
    "aws_secret_access_key",
    "aws_session_token",
    "access_token",
    "refresh_token",
    "auth_token",
    "oauth_token",
    "client_secret",
    "client-secret",
    "private_key",
    "private-key",
    "private key",
    "secret_key",
    "secret-key",
    "api_key",
    "api-key",
    "apikey",
    "x-goog-api-key",
    "x-apikey",
    "x-api-key",
    "authorization",
    "password",
    "passwd",
    "pwd",
    "token",
    "secret",
];

const QUERY_SECRET_KEYS: [&str; 15] = [
    "x-amz-signature",
    "x-amz-security-token",
    "x-amz-credential",
    "access_token",
    "refresh_token",
    "auth_token",
    "client_secret",
    "api_key",
    "apikey",
    "signature",
    "password",
    "secret",
    "token",
    "sig",
    "key",
];

fn find_token_prefix_span(
    line: &str,
    prefix: &str,
    min_len: usize,
    from: usize,
) -> Option<(usize, usize)> {
    let bytes = line.as_bytes();
    let mut start = from;
    while let Some(rel) = line[start..].find(prefix) {
        let idx = start + rel;
        let boundary_ok = idx == 0
            || !matches!(
                bytes[idx - 1],
                b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' | b'_' | b'-'
            );
        let after = &line[idx + prefix.len()..];
        let token_len = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            .count();
        if boundary_ok && token_len >= min_len {
            return Some((idx, idx + prefix.len() + token_len));
        }
        start = idx + prefix.len();
    }
    None
}

fn find_aws_access_key_span(line: &str, from: usize) -> Option<(usize, usize)> {
    let bytes = line.as_bytes();
    for prefix in ["AKIA", "ASIA"] {
        let mut start = from;
        while let Some(rel) = line[start..].find(prefix) {
            let idx = start + rel;
            let left_ok = idx == 0
                || !matches!(
                    bytes[idx - 1],
                    b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' | b'_'
                );
            let after_start = idx + 4;
            let after_end = after_start + 16;
            if left_ok
                && after_end <= bytes.len()
                && bytes[after_start..after_end]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                let right_ok = after_end == bytes.len()
                    || !matches!(
                        bytes[after_end],
                        b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' | b'_'
                    );
                if right_ok {
                    return Some((idx, after_end));
                }
            }
            start = idx + 4;
        }
    }
    None
}

fn find_query_secret_value_span(lower: &str, from: usize) -> Option<(usize, usize)> {
    let bytes = lower.as_bytes();
    if !bytes.contains(&b'=') || !(bytes.contains(&b'?') || bytes.contains(&b'&')) {
        return None;
    }
    let mut pat_buf = [0u8; 32];
    for key in QUERY_SECRET_KEYS {
        let key_bytes = key.as_bytes();
        let pat_len = key_bytes.len() + 2;
        debug_assert!(pat_len <= pat_buf.len());
        pat_buf[1..1 + key_bytes.len()].copy_from_slice(key_bytes);
        pat_buf[1 + key_bytes.len()] = b'=';
        for sep in *b"?&" {
            pat_buf[0] = sep;
            // ASCII prefix/suffix + ASCII key is always valid UTF-8.
            let pat = std::str::from_utf8(&pat_buf[..pat_len]).unwrap_or_default();
            let mut start = from;
            while let Some(rel) = lower[start..].find(pat) {
                let val_start = start + rel + pat_len;
                if lower[val_start..].starts_with("[redacted]") {
                    start = val_start + "[redacted]".len();
                    continue;
                }
                let val_end = lower[val_start..]
                    .find(|c: char| {
                        c.is_whitespace() || matches!(c, '&' | '#' | '"' | '\'' | ')' | ']' | '>')
                    })
                    .map_or(lower.len(), |i| val_start + i);
                if val_end > val_start {
                    return Some((val_start, val_end));
                }
                start = val_start;
            }
        }
    }
    None
}

fn find_bearer_token_span(lower: &str, from: usize) -> Option<(usize, usize)> {
    let bytes = lower.as_bytes();
    let mut start = from;
    while let Some(rel) = lower[start..].find("bearer ") {
        let idx = start + rel;
        let after_kw = idx + "bearer ".len();
        start = after_kw;
        let boundary_ok = idx == 0
            || !matches!(
                bytes[idx - 1],
                b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'/' | b'\\'
            );
        if !boundary_ok {
            continue;
        }
        let ws_len = lower[after_kw..]
            .bytes()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        let tok_start = after_kw + ws_len;
        let rest = &lower[tok_start..];
        if rest.starts_with("[redacted]") {
            continue;
        }
        let tok_end = rest
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '>')
            })
            .unwrap_or(rest.len());
        let tok = &rest[..tok_end];
        if tok.len() >= 8
            && (tok.len() >= 20
                || tok.bytes().any(|b| {
                    b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'+' | b'/' | b'=' | b'-')
                }))
        {
            return Some((tok_start, tok_start + tok_end));
        }
    }
    None
}

fn is_redacted_placeholder_value(rest: &str) -> bool {
    let trimmed = rest.trim_start();
    let after_quote = trimmed
        .strip_prefix('"')
        .or_else(|| trimmed.strip_prefix('\''))
        .unwrap_or(trimmed);
    after_quote
        .as_bytes()
        .get(.."[redacted]".len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"[redacted]"))
}

fn find_secret_kv_value_span(lower: &str) -> Option<(usize, usize)> {
    let bytes = lower.as_bytes();
    for key in SECRET_KV_KEYS {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(key) {
            let idx = search_from + rel;
            search_from = idx + key.len();

            let mut pos = idx + key.len();
            let quoted_key = if idx > 0
                && matches!(bytes[idx - 1], b'"' | b'\'')
                && pos < bytes.len()
                && bytes[pos] == bytes[idx - 1]
            {
                pos += 1;
                true
            } else {
                false
            };

            while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
                pos += 1;
            }
            let Some(&sep) = bytes.get(pos) else {
                continue;
            };
            if !matches!(sep, b'=' | b':') {
                continue;
            }
            pos += 1;

            while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
                pos += 1;
            }
            if pos >= bytes.len() {
                continue;
            }

            let boundary_ok = if quoted_key {
                let q_idx = idx - 1;
                q_idx == 0 || !matches!(bytes[q_idx - 1], b'/' | b'\\')
            } else if sep == b'=' {
                let mut ident_start = idx;
                while ident_start > 0
                    && matches!(
                        bytes[ident_start - 1],
                        b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'
                    )
                {
                    ident_start -= 1;
                }
                ident_start == 0 || !matches!(bytes[ident_start - 1], b'/' | b'\\')
            } else {
                idx == 0
                    || !matches!(
                        bytes[idx - 1],
                        b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'/' | b'\\'
                    )
            };
            if boundary_ok && !is_redacted_placeholder_value(&lower[pos..]) {
                let val_end = if matches!(bytes[pos], b'"' | b'\'') {
                    let quote = bytes[pos];
                    let mut i = pos + 1;
                    let mut escaped = false;
                    let mut end = lower.len();
                    while i < bytes.len() {
                        let b = bytes[i];
                        if escaped {
                            escaped = false;
                        } else if b == b'\\' {
                            escaped = true;
                        } else if b == quote {
                            end = i + 1;
                            break;
                        }
                        i += 1;
                    }
                    end
                } else {
                    lower[pos..]
                        .find(['\n', '\r', ',', ';'])
                        .unwrap_or(lower.len() - pos)
                        + pos
                };
                return Some((pos, val_end));
            }
        }
    }
    None
}

fn find_url_credentials_span(line: &str, from: usize) -> Option<(usize, usize)> {
    let mut search_from = from;
    while let Some(rel) = line[search_from..].find("://") {
        let auth_start = search_from + rel + 3;
        let rest = &line[auth_start..];
        let auth_end = rest
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')' | ']' | '>')
            })
            .unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        if let Some((userinfo, _host)) = authority.rsplit_once('@')
            && userinfo.contains(':')
            && userinfo != "[REDACTED]"
        {
            return Some((auth_start, auth_start + userinfo.len()));
        }
        search_from = auth_start;
    }
    None
}

fn find_last_pem_private_key_marker(lower: &str, marker_prefix: &str) -> Option<usize> {
    let mut from = 0usize;
    let mut last = None;
    while let Some(rel) = lower[from..].find(marker_prefix) {
        let marker_start = from + rel;
        let label_start = marker_start + marker_prefix.len();
        let label_end = lower[label_start..]
            .find("-----")
            .map_or(lower.len(), |i| label_start + i);
        if lower[label_start..label_end].contains("private key") {
            last = Some(marker_start);
        }
        from = label_end;
    }
    last
}

fn line_enters_pem_private_key(lower: &str) -> bool {
    find_last_pem_private_key_marker(lower, "-----begin ").is_some()
}

fn line_exits_pem_private_key(lower: &str) -> bool {
    find_last_pem_private_key_marker(lower, "-----end ").is_some()
}

fn update_pem_private_key_state(in_pem: bool, lower: &str) -> bool {
    let last_begin = find_last_pem_private_key_marker(lower, "-----begin ");
    let last_end = find_last_pem_private_key_marker(lower, "-----end ");
    match (last_begin, last_end) {
        (Some(b), Some(e)) => b > e,
        (Some(_), None) => true,
        (None, Some(_)) => false,
        (None, None) => in_pem,
    }
}

fn is_pem_boundary_break(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed == "```"
        || trimmed == "---"
        || line.starts_with("## ")
        || line.starts_with("### ")
        || line.starts_with("#### ")
        || parse_fmt_log_line_with_fields(line, 0).is_some()
}

#[inline]
fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    let n = needle_lower.len();
    if n == 0 || haystack.len() < n {
        return false;
    }
    let first = needle_lower[0];
    let limit = haystack.len() - n;
    let mut i = 0;
    while i <= limit {
        if haystack[i].to_ascii_lowercase() == first {
            let mut j = 1;
            while j < n && haystack[i + j].to_ascii_lowercase() == needle_lower[j] {
                j += 1;
            }
            if j == n {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Zero-allocation conservative prefilter for all secret detectors (`find_url_credentials_span`,
/// `find_query_secret_value_span`, `find_bearer_token_span`, `TOKEN_PREFIX_MIN_LEN`,
/// `find_aws_access_key_span`, PEM private keys, and `find_secret_kv_value_span`).
///
/// Must NEVER return `false` for any input that any detector would match (zero false negatives).
fn may_contain_secret(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut has_colon = false;
    let mut has_eq = false;
    let mut has_at = false;
    let mut has_dash = false;
    let mut has_underscore = false;
    let mut has_upper_a = false;
    let mut has_q_or_amp = false;
    let mut has_space = false;

    for &b in bytes {
        match b {
            b':' => has_colon = true,
            b'=' => has_eq = true,
            b'@' => has_at = true,
            b'-' => has_dash = true,
            b'_' => has_underscore = true,
            b'A' => has_upper_a = true,
            b'?' | b'&' => has_q_or_amp = true,
            b' ' => has_space = true,
            _ => {}
        }
    }

    if has_colon && has_at && raw.contains("://") {
        return true;
    }
    if has_dash && raw.contains("-----") {
        return true;
    }
    if has_space && contains_ascii_ci(bytes, b"bearer ") {
        return true;
    }
    if has_upper_a
        && (raw.contains("AKIA")
            || raw.contains("ASIA")
            || raw.contains("ABSK")
            || raw.contains("AIza"))
    {
        return true;
    }
    if has_underscore
        && (raw.contains("ghp_")
            || raw.contains("gho_")
            || raw.contains("ghu_")
            || raw.contains("ghs_")
            || raw.contains("ghr_")
            || raw.contains("github_pat_")
            || raw.contains("gsk_")
            || raw.contains("hf_"))
    {
        return true;
    }
    if has_dash
        && (raw.contains("sk-")
            || raw.contains("xai-")
            || raw.contains("xoxb-")
            || raw.contains("xoxp-")
            || raw.contains("xoxa-"))
    {
        return true;
    }
    if (has_eq || has_colon)
        && (contains_ascii_ci(bytes, b"key")
            || contains_ascii_ci(bytes, b"token")
            || contains_ascii_ci(bytes, b"secret")
            || contains_ascii_ci(bytes, b"auth")
            || contains_ascii_ci(bytes, b"pass")
            || contains_ascii_ci(bytes, b"pwd"))
    {
        return true;
    }
    if has_eq
        && has_q_or_amp
        && (contains_ascii_ci(bytes, b"sig") || contains_ascii_ci(bytes, b"cred"))
    {
        return true;
    }
    false
}

fn line_has_sensitive_secret_with_lower(line: &str, lower: &str) -> bool {
    if line_enters_pem_private_key(lower) || line_exits_pem_private_key(lower) {
        return true;
    }
    if find_secret_kv_value_span(lower).is_some()
        || find_query_secret_value_span(lower, 0).is_some()
        || find_bearer_token_span(lower, 0).is_some()
    {
        return true;
    }
    if find_url_credentials_span(line, 0).is_some() || find_aws_access_key_span(line, 0).is_some() {
        return true;
    }
    TOKEN_PREFIX_MIN_LEN
        .iter()
        .any(|(p, min_len)| find_token_prefix_span(line, p, *min_len, 0).is_some())
}

fn line_has_sensitive_secret(line: &str) -> bool {
    if !may_contain_secret(line) {
        return false;
    }
    let lower = line.to_ascii_lowercase();
    line_has_sensitive_secret_with_lower(line, &lower)
}

fn redact_home_segment_at(s: &mut String, start: usize) -> usize {
    if s[start..].starts_with("<user>") {
        return start + "<user>".len();
    }
    let end_rel = s[start..]
        .char_indices()
        .find(|&(_, ch)| {
            ch.is_whitespace()
                || matches!(
                    ch,
                    '/' | '\\' | ':' | ';' | ',' | '"' | '\'' | ')' | ']' | '>' | '`'
                )
        })
        .map(|(idx, _)| idx)
        .unwrap_or(s.len() - start);
    let end = start + end_rel;
    if end > start {
        s.replace_range(start..end, "<user>");
        start + "<user>".len()
    } else {
        start
    }
}

fn redact_home_segments(line: &str) -> String {
    let mut s = line.to_string();

    // Redact `<drive>:\Users\<name>`, `<drive>:\\Users\\<name>`, and `<drive>:/Users/<name>`
    // for any ASCII drive letter (`A`..=`Z` / `a`..=`z`) while preserving `<user>` guards.
    for drive_pattern in [":\\\\users\\\\", ":\\users\\", ":/users/"] {
        let mut search_from = 0usize;
        while search_from < s.len() {
            let hay = s[search_from..].to_ascii_lowercase();
            let Some(rel) = hay.find(drive_pattern) else {
                break;
            };
            let colon_pos = search_from + rel;
            let has_valid_drive_letter = colon_pos > 0
                && s.as_bytes()[colon_pos - 1].is_ascii_alphabetic()
                && (colon_pos == 1 || !s.as_bytes()[colon_pos - 2].is_ascii_alphanumeric());
            let start = colon_pos + drive_pattern.len();
            if !has_valid_drive_letter {
                search_from = start;
                continue;
            }
            search_from = redact_home_segment_at(&mut s, start);
        }
    }

    let prefixes: [(&str, bool); 4] = [
        ("/Users/", false),
        ("/home/", false),
        ("\\\\users\\\\", true),
        ("\\users\\", true),
    ];
    for (prefix, case_insensitive) in prefixes {
        let mut search_from = 0usize;
        while search_from < s.len() {
            let hay = if case_insensitive {
                s[search_from..].to_ascii_lowercase()
            } else {
                s[search_from..].to_string()
            };
            let Some(rel) = hay.find(prefix) else {
                break;
            };
            let match_start = search_from + rel;
            if prefix == "\\users\\"
                && match_start > 0
                && matches!(s.as_bytes()[match_start - 1], b':' | b'\\')
            {
                search_from = match_start + prefix.len();
                continue;
            }
            if prefix == "\\\\users\\\\" && match_start > 0 && s.as_bytes()[match_start - 1] == b':'
            {
                search_from = match_start + prefix.len();
                continue;
            }
            let start = match_start + prefix.len();
            search_from = redact_home_segment_at(&mut s, start);
        }
    }
    s
}

/// Scrubs secret values inline at capture time (URL credentials, query-string tokens,
/// `Bearer` tokens, API key prefixes, AWS keys, PEM private keys, and embedded secret `k=v` pairs)
/// while keeping local file paths intact for local diagnostics inspection.
#[must_use]
pub fn scrub_secret_value(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    // Zero-allocation fast path for ordinary messages without any secret indicator.
    // Inputs containing `\r` fall through so `\r\n` normalization matches the full path.
    if !raw.as_bytes().contains(&b'\r') && !may_contain_secret(raw) {
        return raw.to_string();
    }

    let mut s = raw.to_string();

    let mut from = 0;
    while let Some((start, end)) = find_url_credentials_span(&s, from) {
        s.replace_range(start..end, "[REDACTED]");
        from = start + "[REDACTED]".len();
    }

    // Maintain a single lowercase shadow buffer in lockstep with `s` (`to_ascii_lowercase`
    // is strictly 1:1 byte-preserving and `"[REDACTED]".len() == "[redacted]".len()`).
    let mut lower = s.to_ascii_lowercase();

    while let Some((start, end)) = find_query_secret_value_span(&lower, 0) {
        s.replace_range(start..end, "[REDACTED]");
        lower.replace_range(start..end, "[redacted]");
    }

    if lower.contains("bearer ") {
        while let Some((start, end)) = find_bearer_token_span(&lower, 0) {
            s.replace_range(start..end, "[REDACTED]");
            lower.replace_range(start..end, "[redacted]");
        }
    }

    for (prefix, min_len) in TOKEN_PREFIX_MIN_LEN {
        let mut pos = 0;
        while let Some((start, end)) = find_token_prefix_span(&s, prefix, min_len, pos) {
            s.replace_range(start..end, "[REDACTED]");
            lower.replace_range(start..end, "[redacted]");
            pos = start + "[REDACTED]".len();
        }
    }
    let mut aws_pos = 0;
    while let Some((start, end)) = find_aws_access_key_span(&s, aws_pos) {
        s.replace_range(start..end, "[REDACTED]");
        lower.replace_range(start..end, "[redacted]");
        aws_pos = start + "[REDACTED]".len();
    }

    let mut out = String::with_capacity(s.len());
    let mut line_lower_buf = String::new();
    let mut in_pem_private_key = false;
    let mut first_line = true;
    for (line, lower_raw) in s.lines().zip(lower.lines()) {
        if !first_line {
            out.push('\n');
        }
        first_line = false;

        let enters_pem = line_enters_pem_private_key(lower_raw);
        let exits_pem = line_exits_pem_private_key(lower_raw);
        let pem_active = in_pem_private_key || enters_pem || exits_pem;
        in_pem_private_key = update_pem_private_key_state(in_pem_private_key, lower_raw);
        if pem_active {
            out.push_str("[REDACTED]");
            continue;
        }

        if !may_contain_secret(line) {
            out.push_str(line);
            continue;
        }

        let mut scrubbed_line = line.to_string();
        line_lower_buf.clear();
        line_lower_buf.push_str(lower_raw);
        for _ in 0..8 {
            let Some((start, end)) = find_secret_kv_value_span(&line_lower_buf) else {
                break;
            };
            scrubbed_line.replace_range(start..end, "[REDACTED]");
            line_lower_buf.replace_range(start..end, "[redacted]");
        }
        if line_has_sensitive_secret_with_lower(&scrubbed_line, &line_lower_buf) {
            out.push_str("[REDACTED]");
        } else {
            out.push_str(&scrubbed_line);
        }
    }
    if s.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Redacts lines containing credentials, API keys, tokens, URL userinfo, or PEM private keys
/// (and optionally home-directory usernames when `redact_home_paths == true`) before exporting,
/// copying, or filing bug reports.
#[must_use]
pub fn redact_diagnostic_text(raw: &str, redact_home_paths: bool) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(raw.len());
    let mut in_pem_private_key = false;
    for line in raw.lines() {
        let lower_raw = line.to_ascii_lowercase();
        let enters_pem = line_enters_pem_private_key(&lower_raw);
        let exits_pem = line_exits_pem_private_key(&lower_raw);
        if in_pem_private_key && !enters_pem && !exits_pem && is_pem_boundary_break(line) {
            in_pem_private_key = false;
        }
        let pem_active = in_pem_private_key || enters_pem || exits_pem;
        in_pem_private_key = update_pem_private_key_state(in_pem_private_key, &lower_raw);
        if pem_active {
            out.push_str("[REDACTED SECRET LINE]\n");
            continue;
        }

        let processed = if redact_home_paths {
            redact_home_segments(line)
        } else {
            line.to_string()
        };
        if line_has_sensitive_secret(&processed) {
            out.push_str("[REDACTED SECRET LINE]");
        } else {
            out.push_str(&processed);
        }
        out.push('\n');
    }
    out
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

struct ParsedFmtLine {
    entry: DiagnosticEntry,
    fields: BTreeMap<String, String>,
}

#[cfg(test)]
#[allow(dead_code)]
fn parse_fmt_log_line(raw_line: &str, synthetic_id: u64) -> Option<DiagnosticEntry> {
    parse_fmt_log_line_with_fields(raw_line, synthetic_id).map(|p| p.entry)
}

fn parse_fmt_log_line_with_fields(raw_line: &str, synthetic_id: u64) -> Option<ParsedFmtLine> {
    let clean = strip_ansi_codes(raw_line);
    let has_leading_ws = clean.starts_with(char::is_whitespace);
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (first, after_first) = split_next_token(trimmed)?;
    let (timestamp, rest) = if let Ok(dt) = DateTime::parse_from_rfc3339(first) {
        (dt.with_timezone(&Utc), after_first.trim_start())
    } else if !has_leading_ws && matches!(first, "ERROR" | "WARN" | "INFO") {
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

    let (span_trace, after_spans) = split_span_prefixes(remainder);
    let (source, after_source) = extract_source_and_message(after_spans);
    let (callsite, body) = extract_callsite_prefix(after_source);
    if body.is_empty() {
        return None;
    }

    let (msg_raw, kv_pairs) = split_message_and_kv_fields(body);
    let mut fields_map = BTreeMap::new();
    let mut detail_lines = Vec::new();
    let mut os_errno = None;
    let mut error_code = None;

    for (k, v) in kv_pairs {
        if is_sensitive_key(&k) {
            detail_lines.push(format!("{k}=[REDACTED]"));
            continue;
        }
        let scrubbed_val = scrub_secret_value(&v);
        let unquoted = unquote_debug(&scrubbed_val);
        if k == "os_errno"
            && os_errno.is_none()
            && let Ok(code) = unquoted.parse::<i32>()
        {
            os_errno = Some(code);
        } else if k == "error_code" && error_code.is_none() && !unquoted.is_empty() {
            error_code = Some(unquoted.clone());
        }
        fields_map.insert(k.clone(), unquoted);
        detail_lines.push(format!("{k}={scrubbed_val}"));
    }

    let final_callsite = callsite.or_else(|| {
        fields_map
            .get("callsite")
            .and_then(|c| normalize_workspace_file(c, None))
    });

    let (message, detail) = if !msg_raw.is_empty() {
        let detail = if detail_lines.is_empty() {
            None
        } else {
            Some(truncate_chars(&detail_lines.join("\n"), MAX_DETAIL_CHARS))
        };
        (
            truncate_chars(&scrub_secret_value(msg_raw), MAX_MESSAGE_CHARS),
            detail,
        )
    } else if !detail_lines.is_empty() {
        (
            truncate_chars(&detail_lines.join(", "), MAX_MESSAGE_CHARS),
            None,
        )
    } else {
        return None;
    };

    let category = infer_diagnostic_category(&source, &message, detail.as_deref(), os_errno);

    let entry = DiagnosticEntry {
        id: synthetic_id,
        timestamp,
        level,
        source,
        message,
        detail,
        origin: DiagnosticOrigin::PersistedFile,
        category,
        error_code,
        os_errno,
        callsite: final_callsite,
        span_trace,
        ..DiagnosticEntry::default()
    };

    Some(ParsedFmtLine {
        entry,
        fields: fields_map,
    })
}

fn extract_session_banner(
    entry: &DiagnosticEntry,
    fields: &BTreeMap<String, String>,
) -> Option<ParsedSessionBanner> {
    if entry.level != DiagnosticLevel::Info
        || !entry.source.starts_with("broomie")
        || !entry.message.contains("session started")
    {
        return None;
    }
    let session_id = fields.get("session_id").filter(|s| !s.is_empty()).cloned();
    let app_version = fields.get("version").filter(|s| !s.is_empty()).cloned();
    let schema_version = fields.get("schema").and_then(|s| s.parse::<i64>().ok());
    if session_id.is_none() && app_version.is_none() && schema_version.is_none() {
        return None;
    }
    Some(ParsedSessionBanner {
        session_id,
        app_version,
        schema_version,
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

fn split_span_prefixes(remainder: &str) -> (Vec<String>, &str) {
    let bytes = remainder.as_bytes();
    let mut pos = 0usize;
    let mut spans = Vec::new();

    loop {
        let mut cursor = pos;
        let mut saw_brace = false;
        let mut saw_colon = false;
        while cursor < bytes.len() {
            let b = bytes[cursor];
            if b == b'{' {
                saw_brace = true;
                break;
            }
            if b == b':' {
                saw_colon = true;
                break;
            }
            if b.is_ascii_whitespace() {
                break;
            }
            cursor += 1;
        }
        if !saw_brace {
            // Allow bare span names (e.g. `read_frame:`) inside an already-started braced span chain.
            if !spans.is_empty() && saw_colon && cursor > pos {
                let seg = &remainder[pos..cursor];
                spans.push(seg.to_string());
                pos = cursor + 1;
                if pos < bytes.len() && bytes[pos] == b' ' {
                    let rest = remainder[pos..].trim_start();
                    if spans.len() > MAX_SPAN_TRACE_FRAMES {
                        spans.drain(..spans.len() - MAX_SPAN_TRACE_FRAMES);
                    }
                    return (spans, rest);
                }
                continue;
            }
            break;
        }
        let mut depth = 0usize;
        let mut in_quotes = false;
        let mut escaped = false;
        let mut closed_idx = None;
        while cursor < bytes.len() {
            let b = bytes[cursor];
            if in_quotes {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_quotes = false;
                }
            } else if b == b'"' {
                in_quotes = true;
            } else if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    closed_idx = Some(cursor);
                    break;
                }
            }
            cursor += 1;
        }

        let Some(brace_end) = closed_idx else {
            break;
        };
        if bytes.get(brace_end + 1) != Some(&b':') {
            break;
        }
        let span_str = scrub_secret_value(&remainder[pos..=brace_end]);
        spans.push(span_str);
        pos = brace_end + 2;
        if pos < bytes.len() && bytes[pos] == b' ' {
            let rest = remainder[pos..].trim_start();
            if spans.len() > MAX_SPAN_TRACE_FRAMES {
                spans.drain(..spans.len() - MAX_SPAN_TRACE_FRAMES);
            }
            return (spans, rest);
        }
    }

    (Vec::new(), remainder)
}

fn extract_source_and_message(mut remainder: &str) -> (String, &str) {
    // Skip any uncaptured span prefixes ending in `}` if encountered.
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

fn extract_callsite_prefix(input: &str) -> (Option<String>, &str) {
    let Some((prefix, after)) = input.split_once(": ") else {
        return (None, input);
    };
    if prefix.contains(char::is_whitespace) || prefix.contains("://") {
        return (None, input);
    }
    let Some((file_part, line_part)) = prefix.rsplit_once(':') else {
        return (None, input);
    };
    if line_part.is_empty()
        || !line_part.bytes().all(|b| b.is_ascii_digit())
        || !(file_part.ends_with(".rs") || file_part.contains('/') || file_part.contains('\\'))
    {
        return (None, input);
    }
    let Ok(line_num) = line_part.parse::<u32>() else {
        return (None, input);
    };
    let normalized = normalize_workspace_file(file_part, Some(line_num));
    (normalized, after.trim_start())
}

fn parse_field_key_at(s: &str, idx: usize) -> Option<(&str, usize)> {
    let bytes = s.as_bytes();
    if idx >= bytes.len() {
        return None;
    }
    let first = bytes[idx];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return None;
    }
    let mut end = idx + 1;
    while end < bytes.len() {
        let b = bytes[end];
        if b == b'=' {
            return Some((&s[idx..end], end + 1));
        }
        if b.is_ascii_alphanumeric() || b == b'_' || b == b'.' {
            end += 1;
        } else {
            return None;
        }
    }
    None
}

fn split_message_and_kv_fields(body: &str) -> (&str, Vec<(String, String)>) {
    let bytes = body.as_bytes();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;

    let mut field_starts: Vec<(usize, String, usize)> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            i += 1;
            continue;
        }

        match b {
            b'"' => in_quotes = true,
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            _ => {}
        }

        let at_token_start = i == 0 || bytes[i - 1] == b' ';
        if at_token_start
            && paren_depth == 0
            && bracket_depth == 0
            && brace_depth == 0
            && !in_quotes
            && let Some((key, val_start)) = parse_field_key_at(body, i)
        {
            field_starts.push((i, key.to_string(), val_start));
            i = val_start;
            continue;
        }
        i += 1;
    }

    if field_starts.is_empty() {
        return (body.trim(), Vec::new());
    }

    let first_start = field_starts[0].0;
    let message = body[..first_start].trim();
    let mut pairs = Vec::with_capacity(field_starts.len());
    for (idx, (_, key, val_start)) in field_starts.iter().enumerate() {
        let val_end = if idx + 1 < field_starts.len() {
            field_starts[idx + 1].0
        } else {
            body.len()
        };
        let val = body[*val_start..val_end].trim();
        pairs.push((key.clone(), val.to_string()));
    }
    (message, pairs)
}

fn starts_with_rfc3339_timestamp(token: &str) -> bool {
    let b = token.as_bytes();
    b.len() >= 19
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
        && b[10] == b'T'
        && b[11..13].iter().all(u8::is_ascii_digit)
        && b[13] == b':'
        && b[14..16].iter().all(u8::is_ascii_digit)
        && b[16] == b':'
        && b[17..19].iter().all(u8::is_ascii_digit)
}

fn is_new_log_record_boundary(raw_line: &str) -> bool {
    let clean = strip_ansi_codes(raw_line);
    let has_leading_ws = clean.starts_with(char::is_whitespace);
    let trimmed = clean.trim_start();
    let Some((first, _)) = split_next_token(trimmed) else {
        return false;
    };
    if DateTime::parse_from_rfc3339(first).is_ok() || starts_with_rfc3339_timestamp(first) {
        return true;
    }
    !has_leading_ws && matches!(first, "ERROR" | "WARN" | "INFO" | "DEBUG" | "TRACE")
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
            ..DiagnosticEntry::default()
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

    #[test]
    fn suppress_benign_upstream_layer_and_diag_layer_drop_only_winit_invalid_display_id_warn() {
        #[derive(Clone, Default)]
        struct SharedBuf(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("lock").extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuf {
            type Writer = Self;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        let buf = SharedBuf::default();
        let store = Arc::new(DiagnosticLogStore::new(32));
        let fmt_layer = SuppressBenignUpstreamLayer::new(
            tracing_subscriber::fmt::layer()
                .with_writer(buf.clone())
                .with_ansi(false),
        )
        .with_filter(tracing_subscriber::EnvFilter::new("info"));

        let subscriber = tracing_subscriber::registry()
            .with(fmt_layer)
            .with(TracingDiagnosticLayer::with_store(store.clone()));

        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(
                target: "winit::platform_impl::macos::window_delegate",
                display_id = 12u32,
                "got screen with invalid display ID"
            );
            tracing::warn!(
                target: "winit::platform_impl::macos::window_delegate",
                message = "got screen with invalid display ID"
            );
            tracing::error!(
                target: "winit::platform_impl::macos::window_delegate",
                display_id = 12u32,
                "got screen with invalid display ID"
            );
            tracing::warn!(
                target: "winit::platform_impl::macos::window_delegate",
                "failed to determine the theme of the appearance"
            );
            tracing::warn!(
                target: "broomie_gui::clean",
                "real broomie warning"
            );
        });

        let log_text = String::from_utf8(buf.0.lock().expect("lock").clone()).expect("utf8");
        assert!(
            !log_text.contains("WARN winit::platform_impl::macos::window_delegate: got screen with invalid display ID"),
            "benign winit WARN must not be written to log file: {log_text}"
        );
        assert!(
            log_text.contains("ERROR winit::platform_impl::macos::window_delegate"),
            "winit ERROR must be preserved: {log_text}"
        );
        assert!(
            log_text.contains("failed to determine the theme of the appearance"),
            "other winit WARNs must be preserved: {log_text}"
        );
        assert!(
            log_text.contains("real broomie warning"),
            "broomie* WARNs must be preserved: {log_text}"
        );

        let snap = store.snapshot();
        assert_eq!(snap.len(), 3);
        assert!(snap.iter().all(|e| !(e.level == DiagnosticLevel::Warn
            && e.source == "winit::platform_impl::macos::window_delegate"
            && e.message.contains("got screen with invalid display ID"))));
        assert!(snap.iter().any(|e| e.level == DiagnosticLevel::Error
            && e.source == "winit::platform_impl::macos::window_delegate"));
        assert!(snap.iter().any(|e| e.level == DiagnosticLevel::Warn
            && e.message.contains("failed to determine the theme")));
        assert!(
            snap.iter()
                .any(|e| e.level == DiagnosticLevel::Warn && e.source == "broomie_gui::clean")
        );
    }

    #[test]
    fn persisted_log_filters_benign_winit_and_resolved_schema_warnings_preserving_future_and_live()
    {
        let tmp = TempDir::new().expect("tempdir");
        let log_path = tmp.path().join("broomie.log");
        std::fs::write(
            &log_path,
            "2026-12-07T16:10:00Z  WARN winit::platform_impl::macos::window_delegate: got screen with invalid display ID display_id=1\n\
             2026-12-07T16:10:01Z ERROR winit::platform_impl::macos::window_delegate: got screen with invalid display ID display_id=2\n\
             2026-12-07T16:10:02Z  WARN winit::platform_impl::macos::window_delegate: failed to determine the theme of the appearance\n\
             2026-12-07T16:10:03Z  WARN broomie_core::engine: telemetry database uses a newer schema version than supported by this build; continuing with local telemetry storage disabled err=invalid stored data: database schema version 7 is newer than supported version 1 path=/Users/a/telemetry.db supported_schema=1\n\
             2026-12-07T16:10:04Z  WARN broomie_core::engine: telemetry database uses a newer schema version than supported by this build; continuing with local telemetry storage disabled err=invalid stored data: database schema version 99 is newer than supported version 11 path=/Users/a/telemetry.db supported_schema=11\n\
             2026-12-07T16:10:05Z  WARN broomie_old: real historical v0.5.0 warning\n\
             2026-12-07T16:10:06Z  WARN broomie_cleaners::fs_util: jwalk busy timeout during safe directory measurement path=/var/folders/abc error=rayon thread-pool too busy\n\
             2026-12-07T16:10:07Z  WARN broomie_cleaners::fs_util: jwalk busy timeout during safe directory measurement path=/var/folders/def\n",
        )
        .expect("write synthetic log");

        let entries = read_recent_log_file_after(&log_path, 50, None);
        assert_eq!(entries.len(), 4);
        assert!(!entries.iter().any(|e| e.level == DiagnosticLevel::Warn
            && e.source == "winit::platform_impl::macos::window_delegate"
            && e.message.contains("invalid display ID")));
        assert!(!entries.iter().any(|e| {
            e.message
                .contains("database schema version 7 is newer than supported version 1")
        }));
        assert!(entries.iter().any(|e| e.level == DiagnosticLevel::Error
            && e.source == "winit::platform_impl::macos::window_delegate"));
        assert!(
            entries
                .iter()
                .any(|e| e.message.contains("failed to determine the theme"))
        );
        assert!(entries.iter().any(|e| {
            e.message
                .contains("database schema version 99 is newer than supported version 11")
                || e.detail.as_deref().is_some_and(|d| {
                    d.contains("database schema version 99 is newer than supported version 11")
                })
        }));
        assert!(
            entries
                .iter()
                .any(|e| e.message.contains("real historical v0.5.0 warning"))
        );

        // v1.1.0 logged `jwalk busy timeout` at WARN; the current tree only emits it at debug
        // (`fs_util`), so the persisted copy must not resurface as an open `fs_walk` warning.
        assert!(
            !entries
                .iter()
                .any(|e| e.message.contains("jwalk busy timeout"))
        );

        let retired_busy = DiagnosticEntry {
            id: 0,
            timestamp: Utc::now(),
            level: DiagnosticLevel::Warn,
            source: "broomie_cleaners::fs_util".to_string(),
            message: "jwalk busy timeout during safe directory measurement".to_string(),
            detail: Some("path=/var/folders/abc".to_string()),
            origin: DiagnosticOrigin::PersistedFile,
            ..DiagnosticEntry::default()
        };
        assert!(is_retired_persisted_warning(&retired_busy));
        assert!(should_skip_persisted_entry(&retired_busy));

        // A live warning carrying the same text is a current-session signal and must survive.
        let live_busy = DiagnosticEntry {
            origin: DiagnosticOrigin::Live,
            ..retired_busy.clone()
        };
        assert!(!is_retired_persisted_warning(&live_busy));
        assert!(!should_skip_persisted_entry(&live_busy));

        // Only WARN is retired; an ERROR from the same source is never suppressed.
        let persisted_busy_error = DiagnosticEntry {
            level: DiagnosticLevel::Error,
            ..retired_busy
        };
        assert!(!is_retired_persisted_warning(&persisted_busy_error));
        // Live schema warnings are NEVER suppressed by `is_resolved_historical_schema_warning`,
        // even if text matches v7/v1.
        let live_schema_warn = DiagnosticEntry {
            id: 1,
            timestamp: Utc::now(),
            level: DiagnosticLevel::Warn,
            source: "broomie_core::engine".to_string(),
            message: "database schema version 7 is newer than supported version 1".to_string(),
            detail: None,
            origin: DiagnosticOrigin::Live,
            ..DiagnosticEntry::default()
        };
        assert!(!is_resolved_historical_schema_warning(
            &live_schema_warn,
            broomie_storage::LATEST_SCHEMA_VERSION
        ));

        let persisted_v7_v1 = DiagnosticEntry {
            origin: DiagnosticOrigin::PersistedFile,
            ..live_schema_warn.clone()
        };
        assert!(is_resolved_historical_schema_warning(
            &persisted_v7_v1,
            broomie_storage::LATEST_SCHEMA_VERSION
        ));

        let persisted_v99_v11 = DiagnosticEntry {
            origin: DiagnosticOrigin::PersistedFile,
            message: "database schema version 99 is newer than supported version 11".to_string(),
            ..live_schema_warn
        };
        assert!(!is_resolved_historical_schema_warning(
            &persisted_v99_v11,
            broomie_storage::LATEST_SCHEMA_VERSION
        ));
    }

    #[test]
    fn legacy_diagnostic_entry_json_deserializes_with_defaults() {
        let legacy_json = serde_json::json!({
            "id": 99,
            "timestamp": "2026-12-04T14:17:00Z",
            "level": "Warn",
            "source": "broomie_core::daemon::client",
            "message": "legacy warning without new metadata",
            "detail": "generation=1"
        });
        let entry: DiagnosticEntry =
            serde_json::from_value(legacy_json).expect("deserialize legacy JSON");
        assert_eq!(entry.id, 99);
        assert_eq!(entry.origin, DiagnosticOrigin::Live);
        assert_eq!(entry.category, DiagnosticCategory::General);
        assert_eq!(entry.occurrence_count, 1);
        assert!(entry.span_trace.is_empty());
        assert!(entry.error_code.is_none());
        assert!(entry.os_errno.is_none());
        assert!(entry.callsite.is_none());
        assert!(entry.module_path.is_none());
        assert!(entry.thread_name.is_none());
        assert!(entry.session_id.is_none());
        assert!(entry.app_version.is_none());
        assert!(entry.schema_version.is_none());
        assert!(entry.first_seen_at.is_none());
        assert!(entry.last_seen_at.is_none());
    }

    #[test]
    fn tracing_layer_captures_callsite_thread_span_chain_errno_and_scrubs_value_secrets() {
        let store = Arc::new(DiagnosticLogStore::new(32));
        let subscriber =
            tracing_subscriber::registry().with(TracingDiagnosticLayer::with_store(store.clone()));

        tracing::subscriber::with_default(subscriber, || {
            let outer = tracing::info_span!("core_cmd", feature = "Cleaner -> CleanItems");
            let _outer_guard = outer.enter();
            let inner =
                tracing::info_span!("clean_item", mode = "Trash", token = "ghp_spansecret123456");
            let _inner_guard = inner.enter();
            tracing::error!(
                os_errno = 1i32,
                error_code = "FS_EPERM",
                err = "request to https://alice:hunter2@proxy.internal/dl?token=tok_q_123&X-Amz-Signature=sig_val_99 failed with ghp_1234567890abcdef and AKIAIOSFODNN7EXAMPLE",
                "operation not permitted"
            );
        });

        let snap = store.snapshot();
        assert_eq!(snap.len(), 1);
        let entry = &snap[0];
        assert_eq!(entry.level, DiagnosticLevel::Error);
        assert_eq!(entry.category, DiagnosticCategory::TccPermission);
        assert_eq!(entry.os_errno, Some(1));
        assert_eq!(entry.error_code.as_deref(), Some("FS_EPERM"));
        let callsite = entry.callsite.as_deref().expect("callsite");
        assert!(
            callsite.starts_with("crates/broomie-core/src/diagnostics.rs:"),
            "expected workspace-normalized callsite, got {callsite}"
        );
        assert!(entry.thread_name.is_some(), "thread_name must be captured");
        assert_eq!(entry.span_trace.len(), 2);
        assert!(entry.span_trace[0].starts_with("core_cmd{"));
        assert!(entry.span_trace[1].contains("token=[REDACTED]"));
        assert!(entry.session_id.is_some());
        assert_eq!(
            entry.app_version.as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(
            entry.schema_version,
            Some(broomie_storage::LATEST_SCHEMA_VERSION)
        );

        let detail = entry.detail.as_deref().expect("detail");
        assert!(detail.contains("proxy.internal/dl"));
        for leaked in [
            "hunter2",
            "tok_q_123",
            "sig_val_99",
            "ghp_1234567890abcdef",
            "AKIAIOSFODNN7EXAMPLE",
            "ghp_spansecret123456",
        ] {
            assert!(
                !detail.contains(leaked)
                    && !entry.message.contains(leaked)
                    && !entry.span_trace.iter().any(|s| s.contains(leaked)),
                "secret `{leaked}` leaked in captured entry: {entry:?}"
            );
        }
    }

    #[test]
    fn burst_dedup_collapses_identical_events_and_tracks_first_last_timestamps() {
        let store = DiagnosticLogStore::new(3);
        let base_ts = DateTime::parse_from_rfc3339("2026-12-08T11:00:00Z")
            .expect("ts")
            .with_timezone(&Utc);

        let root_cause = store.record_entry(DiagnosticEntry {
            timestamp: base_ts - chrono::Duration::seconds(10),
            level: DiagnosticLevel::Error,
            source: "broomie_core::daemon::client".to_string(),
            message: "initial root-cause error".to_string(),
            origin: DiagnosticOrigin::Live,
            ..DiagnosticEntry::default()
        });
        assert_eq!(root_cause.id, 1);

        let mut first_burst_id = 0;
        for i in 0..10 {
            let ts = base_ts + chrono::Duration::milliseconds(i * 500);
            let recorded = store.record_entry(DiagnosticEntry {
                timestamp: ts,
                level: DiagnosticLevel::Warn,
                source: "broomie_cleaners::fs_util".to_string(),
                message: "Operation not permitted".to_string(),
                detail: Some(format!("path=/tmp/locked-{i}")),
                callsite: Some("crates/broomie-cleaners/src/fs_util.rs:284".to_string()),
                origin: DiagnosticOrigin::Live,
                ..DiagnosticEntry::default()
            });
            if i == 0 {
                first_burst_id = recorded.id;
            }
        }

        let snap = store.snapshot();
        assert_eq!(
            snap.len(),
            2,
            "burst must collapse to 1 entry and preserve earlier root cause"
        );
        assert_eq!(snap[0].message, "Operation not permitted");
        assert_eq!(snap[0].occurrence_count, 10);
        assert_eq!(snap[0].first_seen_at, Some(base_ts));
        assert_eq!(
            snap[0].last_seen_at,
            Some(base_ts + chrono::Duration::milliseconds(4500))
        );
        assert!(snap[0].first_seen_at <= snap[0].last_seen_at);
        assert!(
            snap[0]
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("latest_sample:")),
            "distinct detail sample should be recorded once"
        );
        assert_eq!(snap[1].message, "initial root-cause error");

        let updates = store.entries_since(first_burst_id);
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].occurrence_count, 10);

        // An occurrence > 60s later creates a fresh entry instead of collapsing.
        let after_window = store.record_entry(DiagnosticEntry {
            timestamp: base_ts + chrono::Duration::seconds(70),
            level: DiagnosticLevel::Warn,
            source: "broomie_cleaners::fs_util".to_string(),
            message: "Operation not permitted".to_string(),
            callsite: Some("crates/broomie-cleaners/src/fs_util.rs:284".to_string()),
            origin: DiagnosticOrigin::Live,
            ..DiagnosticEntry::default()
        });
        assert_eq!(after_window.occurrence_count, 1);
        assert_eq!(store.snapshot().len(), 3);
    }

    #[test]
    fn persisted_log_parser_attributes_session_banner_spans_callsite_and_structured_details() {
        let tmp = TempDir::new().expect("tempdir");
        let log_path = tmp.path().join("broomie.log");
        std::fs::write(
            &log_path,
            "2026-12-08T10:00:00Z  INFO broomie_cli: crates/broomie-cli/src/main.rs:150: broomie-tui session started session_id=tui-100-aaa111 version=0.9.0 build_id=core:0.9.0-p1-1111 schema=7 target=linux arch=x86_64\n\
             2026-12-08T10:01:00Z  WARN core_cmd{feature=\"Cleaner -> CleanItems\"}: broomie_core::safety: crates/broomie-core/src/safety.rs:2349: failed to trash item path=/tmp/protected os_errno=1 error_code=\"FS_EPERM\"\n\
             \tcaused by: Operation not permitted\n\
             2026-12-08T11:00:00Z  INFO broomie_gui: crates/broomie-gui/src/main.rs:134: broomie-gui session started session_id=gui-200-bbb222 version=1.0.1 build_id=core:1.0.1-p1-2222 schema=11 target=macos arch=aarch64\n\
             2026-12-08T11:05:00Z ERROR daemon_reader{gen=1}:read_frame: broomie_core::daemon::client: /Users/devuser/src/broomie/crates/broomie-core/src/daemon/client.rs:781: daemon IPC reader error generation=1 error_code=IPC_READ os_errno=13\n",
        )
        .expect("write multi-session log");

        let entries = read_recent_log_file_after(&log_path, 50, None);
        // Newest-first: 2 warnings/errors + 2 session banners = 4 entries
        assert_eq!(entries.len(), 4);

        let latest = &entries[0];
        assert_eq!(latest.level, DiagnosticLevel::Error);
        assert_eq!(latest.session_id.as_deref(), Some("gui-200-bbb222"));
        assert_eq!(latest.app_version.as_deref(), Some("1.0.1"));
        assert_eq!(latest.schema_version, Some(11));
        assert_eq!(
            latest.callsite.as_deref(),
            Some("crates/broomie-core/src/daemon/client.rs:781")
        );
        assert_eq!(
            latest.span_trace,
            vec!["daemon_reader{gen=1}".to_string(), "read_frame".to_string()]
        );
        assert_eq!(latest.error_code.as_deref(), Some("IPC_READ"));
        assert_eq!(latest.os_errno, Some(13));
        assert_eq!(latest.category, DiagnosticCategory::Ipc);
        assert_eq!(latest.message, "daemon IPC reader error");
        let latest_detail = latest.detail.as_deref().expect("latest detail");
        assert!(latest_detail.contains("generation=1"));

        let older_warn = &entries[2];
        assert_eq!(older_warn.level, DiagnosticLevel::Warn);
        assert_eq!(older_warn.session_id.as_deref(), Some("tui-100-aaa111"));
        assert_eq!(older_warn.app_version.as_deref(), Some("0.9.0"));
        assert_eq!(older_warn.schema_version, Some(7));
        assert_eq!(
            older_warn.callsite.as_deref(),
            Some("crates/broomie-core/src/safety.rs:2349")
        );
        assert_eq!(
            older_warn.span_trace,
            vec!["core_cmd{feature=\"Cleaner -> CleanItems\"}".to_string()]
        );
        assert_eq!(older_warn.os_errno, Some(1));
        assert_eq!(older_warn.error_code.as_deref(), Some("FS_EPERM"));
        assert_eq!(older_warn.category, DiagnosticCategory::TccPermission);
        assert_eq!(older_warn.message, "failed to trash item");
        let older_detail = older_warn.detail.as_deref().expect("older detail");
        assert!(older_detail.contains("path=/tmp/protected"));
        assert!(older_detail.contains("caused by: Operation not permitted"));
    }

    #[test]
    fn breadcrumb_store_caps_at_15_and_renders_in_redacted_report() {
        let store = BreadcrumbStore::default();
        for i in 0..18 {
            if i == 17 {
                store.record(
                    BreadcrumbKind::Cmd,
                    "Fetch https://bob:superpass@example.com/dl?api_key=vt999",
                );
            } else {
                store.record(BreadcrumbKind::Nav, format!("Section -> View {i}"));
            }
        }
        let crumbs = store.snapshot();
        assert_eq!(crumbs.len(), DEFAULT_BREADCRUMB_CAPACITY);
        assert_eq!(crumbs[0].summary, "Section -> View 3");
        let last_summary = &crumbs[14].summary;
        assert!(!last_summary.contains("superpass"));
        assert!(!last_summary.contains("vt999"));
        assert!(last_summary.contains("example.com"));

        let profile = test_profile();
        let env = DiagnosticEnvironment {
            ui_frontend: "GUI".to_string(),
            build_id: "core:1.0.1-p1-abcd".to_string(),
            git_sha: Some("deadbeef".to_string()),
            build_target: "release / x86_64-unknown-linux-gnu".to_string(),
            session_id: "gui-123-456abc".to_string(),
            schema_version: 11,
            runtime_mode: "Daemon (pid=42, gen=1)".to_string(),
            install_source: "StandaloneBinary".to_string(),
            macos_signing_mode: Some("LocalCertificate".to_string()),
            tcc_fda_status: Some("Granted".to_string()),
            ui_mode: "Power".to_string(),
            active_view: "Storage -> Large & Old Files".to_string(),
            locale: "en".to_string(),
            breadcrumbs: crumbs,
        };

        let mut entry = DiagnosticEntry::new(
            7,
            Utc::now(),
            DiagnosticLevel::Error,
            "broomie_core::safety",
            "Authentication failed: wrong password",
            Some(
                "safe_path=/etc/passwd\n\
                 mac_path=/Users/alice/.ssh/id_ed25519\n\
                 win_path=C:\\Users\\bob\\AppData\\Local\n\
                 unc_path=\\\\Users\\\\carol\\Cache\n\
                 leak_gh=ghp_1234567890abcdef\n\
                 leak_aws=AKIAIOSFODNN7EXAMPLE\n\
                 leak_q=https://example.invalid/x?token=secret123&sig=abc123\n\
                 leak_url=https://alice:toppass@proxy.internal:8080/api\n\
                 -----BEGIN OPENSSH PRIVATE KEY-----"
                    .to_string(),
            ),
            DiagnosticOrigin::Live,
        );
        entry.error_code = Some("FS_EPERM".to_string());
        entry.os_errno = Some(1);
        entry.callsite = Some("crates/broomie-core/src/safety.rs:2349".to_string());
        entry.thread_name = Some("tokio-runtime-worker".to_string());
        entry.span_trace = vec!["core_cmd{feature=\"Clean\"}".to_string()];
        entry.occurrence_count = 3;

        let single_raw = format_bug_report_with_env(&entry, &profile, Some(&env));
        let single_redacted = redact_diagnostic_text(&single_raw, true);
        assert!(single_redacted.contains("core:1.0.1-p1-abcd"));
        assert!(single_redacted.contains("sha deadbeef"));
        assert!(single_redacted.contains("Daemon (pid=42, gen=1)"));
        assert!(single_redacted.contains("Storage -> Large & Old Files"));
        assert!(single_redacted.contains("### Recent Breadcrumbs"));
        assert!(single_redacted.contains("Authentication failed: wrong password"));
        assert!(single_redacted.contains("safe_path=/etc/passwd"));
        assert!(single_redacted.contains("/Users/<user>/.ssh/id_ed25519"));
        assert!(single_redacted.contains("C:\\Users\\<user>\\AppData\\Local"));
        assert!(single_redacted.contains("\\\\Users\\\\<user>\\Cache"));

        for secret in [
            "alice",
            "ghp_1234567890abcdef",
            "AKIAIOSFODNN7EXAMPLE",
            "secret123",
            "abc123",
            "toppass",
            "OPENSSH PRIVATE KEY",
        ] {
            assert!(
                !single_redacted.contains(secret),
                "sensitive text `{secret}` must be redacted:\n{single_redacted}"
            );
        }

        let bundle_raw =
            format_bundle_report(&[&entry], &profile, Some(&env), Some("Severity=Errors"));
        let bundle_redacted = redact_diagnostic_text(&bundle_raw, true);
        assert!(bundle_redacted.contains("## Broomie Diagnostic Report (1 entry)"));
        assert!(bundle_redacted.contains("Severity=Errors"));
        assert!(bundle_redacted.contains("### Recent Breadcrumbs"));
        assert!(!bundle_redacted.contains("ghp_1234567890abcdef"));
    }

    #[test]
    fn rotate_log_file_if_oversized_rotates_to_dot_1_without_losing_new_writes() {
        let tmp = TempDir::new().expect("tempdir");
        let log_path = tmp.path().join("broomie.log");
        let rotated_path = tmp.path().join("broomie.log.1");

        // Missing file is a no-op.
        assert!(!rotate_log_file_if_oversized(&log_path, 128).expect("missing"));

        // Under-threshold file is not rotated.
        std::fs::write(&log_path, b"small log\n").expect("write small");
        assert!(!rotate_log_file_if_oversized(&log_path, 128).expect("under limit"));
        assert!(log_path.exists());
        assert!(!rotated_path.exists());

        // Over-threshold file rotates to `.1` and preserves subsequent writes to fresh file.
        let oversized = vec![b'x'; 256];
        std::fs::write(&log_path, &oversized).expect("write oversized");
        assert!(rotate_log_file_if_oversized(&log_path, 128).expect("oversized"));
        assert!(!log_path.exists());
        assert_eq!(std::fs::read(&rotated_path).expect("read .1"), oversized);

        std::fs::write(&log_path, b"new session line\n").expect("write new session");
        assert_eq!(
            std::fs::read_to_string(&log_path).expect("read new"),
            "new session line\n"
        );
        assert_eq!(
            std::fs::read(&rotated_path).expect("read .1 kept"),
            oversized
        );
    }

    #[test]
    fn redacts_multiline_pem_private_key_bodies_across_report_and_persisted_logs() {
        let pem_text = "\
safe_before=true
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-128-CBC,0123456789ABCDEF

AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY=
-----END OPENSSH PRIVATE KEY-----
safe_after=true";

        let redacted_report = redact_diagnostic_text(pem_text, true);
        assert!(redacted_report.contains("safe_before=true"));
        assert!(redacted_report.contains("safe_after=true"));
        for secret in [
            "OPENSSH PRIVATE KEY",
            "b3BlbnNzaC1rZXktdjE",
            "Proc-Type",
            "DEK-Info",
            "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY=",
        ] {
            assert!(
                !redacted_report.contains(secret),
                "PEM line `{secret}` leaked in redact_diagnostic_text:\n{redacted_report}"
            );
        }

        let scrubbed = scrub_secret_value(pem_text);
        assert!(scrubbed.contains("safe_before=true"));
        assert!(scrubbed.contains("safe_after=true"));
        assert!(!scrubbed.contains("b3BlbnNzaC1rZXktdjE"));
        assert!(!scrubbed.contains("AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY="));

        let tmp = TempDir::new().expect("tempdir");
        let log_path = tmp.path().join("broomie.log");
        std::fs::write(
            &log_path,
            "2026-12-08T12:00:00Z ERROR broomie_core::auth: key load failed path=/etc/ssh\n\
             -----BEGIN RSA PRIVATE KEY-----\n\
             MIIEowIBAAKCAQEAsecretbase64bodyline1\n\
             MIIEowIBAAKCAQEAsecretbase64bodyline2\n\
             -----END RSA PRIVATE KEY-----\n\
             caused by: permission denied\n\
             2026-12-08T12:00:01Z  WARN broomie_core::auth: inline pem=-----BEGIN EC PRIVATE KEY-----\n\
             MHcCAQEEIInlineEcBodySecretLine\n\
             -----END EC PRIVATE KEY-----\n\
             trailing ok line\n",
        )
        .expect("write log");

        let entries = read_recent_log_file_after(&log_path, 20, None);
        assert_eq!(entries.len(), 2);
        for entry in &entries {
            let detail = entry.detail.as_deref().unwrap_or("");
            for secret in [
                "RSA PRIVATE KEY",
                "EC PRIVATE KEY",
                "secretbase64bodyline1",
                "secretbase64bodyline2",
                "MHcCAQEEIInlineEcBodySecretLine",
            ] {
                assert!(
                    !entry.message.contains(secret) && !detail.contains(secret),
                    "PEM line `{secret}` leaked in persisted log entry: {entry:?}"
                );
            }
        }
        assert!(
            entries[1]
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("caused by: permission denied"))
        );
        assert!(
            entries[0]
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("trailing ok line"))
        );
    }

    #[test]
    fn redacts_arbitrary_windows_drive_home_paths_and_escaped_quotes_in_secret_kv() {
        let paths_input = "\
d_win=D:\\Users\\alice\\AppData\\Local\n\
d_slash=D:/Users/bob/.ssh/id_ed25519\n\
z_escaped=z:\\\\Users\\\\carol\\\\Documents\n\
e_file=file:///E:/Users/dave/cache\n\
already=D:\\Users\\<user>\\kept\n\
unc=\\\\Users\\\\erin\\Share\n\
rel=\\Users\\frank\\Docs";
        let redacted_paths = redact_diagnostic_text(paths_input, true);
        assert!(redacted_paths.contains("D:\\Users\\<user>\\AppData\\Local"));
        assert!(redacted_paths.contains("D:/Users/<user>/.ssh/id_ed25519"));
        assert!(redacted_paths.contains("z:\\\\Users\\\\<user>\\\\Documents"));
        assert!(redacted_paths.contains("file:///E:/Users/<user>/cache"));
        assert!(redacted_paths.contains("already=D:\\Users\\<user>\\kept"));
        assert!(redacted_paths.contains("unc=\\\\Users\\\\<user>\\Share"));
        assert!(redacted_paths.contains("rel=\\Users\\<user>\\Docs"));
        for user in ["alice", "bob", "carol", "dave", "erin", "frank"] {
            assert!(
                !redacted_paths.contains(user),
                "username `{user}` leaked:\n{redacted_paths}"
            );
        }

        let escaped_secret_line =
            r#"{"password":"abc\"tail_secret_123","api_key":"k\\","safe":"visible_ok"}"#;
        let scrubbed = scrub_secret_value(escaped_secret_line);
        assert!(
            !scrubbed.contains("tail_secret_123") && !scrubbed.contains("abc"),
            "escaped quote tail leaked in scrub_secret_value: {scrubbed}"
        );
        assert!(
            scrubbed.contains("\"safe\":\"visible_ok\""),
            "escaped backslash before closing quote over-redacted safe sibling field: {scrubbed}"
        );

        let redacted_kv = redact_diagnostic_text(r#"password="part1\"part2_secret""#, false);
        assert_eq!(redacted_kv.trim_end(), "[REDACTED SECRET LINE]");
    }

    #[test]
    fn persisted_log_parser_stops_continuation_on_debug_lines_and_categorizes_fs_io_as_cleaner() {
        let tmp = TempDir::new().expect("tempdir");
        let log_path = tmp.path().join("broomie.log");
        std::fs::write(
            &log_path,
            "2026-12-08T09:00:00Z  INFO broomie::commands::daemon: crates/broomie-cli/src/commands/daemon.rs:243: broomie-daemon session started session_id=daemon-3113499-dabcec version=1.0.0 build_id=core:1.0.0-p1-test schema=11 target=linux arch=x86_64\n\
             2026-12-08T09:05:08.708791Z  WARN broomie_core::safety: crates/broomie-core/src/safety.rs:4027: clean target I/O failure path=/home/dev/target/debug/incremental/broomie_gui-abc io_kind=DirectoryNotEmpty os_errno=39 error_code=\"FS_IO\" source=Directory not empty (os error 39)\n\
             2026-12-08T09:32:30.387721Z DEBUG broomie_core::daemon::server: crates/broomie-core/src/daemon/server.rs:970: periodic daemon SQLite maintenance completed pruned=0\n\
             \tdebug continuation detail that must never bleed into earlier WARN\n\
             2026-12-08T10:02:30.352295Z DEBUG broomie_core::daemon::server: crates/broomie-core/src/daemon/server.rs:970: periodic daemon SQLite maintenance completed pruned=0\n\
             2026-12-08T10:32:30.344292Z TRACE broomie_core::daemon::server: trace heartbeat SQLite ok\n\
             2026-12-08T11:05:00Z  WARN broomie_core::safety: crates/broomie-core/src/safety.rs:4027: clean target I/O failure path=/tmp/SQLite/cache.db io_kind=Other os_errno=5 error_code=\"FS_IO\"\n",
        )
        .expect("write log");

        let entries = read_recent_log_file_after(&log_path, 50, None);
        // 2 WARNs + 1 INFO session banner = 3 entries (DEBUG/TRACE lines dropped cleanly)
        assert_eq!(entries.len(), 3);

        let newer_warn = &entries[0];
        assert_eq!(newer_warn.level, DiagnosticLevel::Warn);
        assert_eq!(newer_warn.category, DiagnosticCategory::Cleaner);
        assert_eq!(newer_warn.error_code.as_deref(), Some("FS_IO"));

        let older_warn = &entries[1];
        assert_eq!(older_warn.level, DiagnosticLevel::Warn);
        assert_eq!(
            older_warn.session_id.as_deref(),
            Some("daemon-3113499-dabcec")
        );
        assert_eq!(older_warn.error_code.as_deref(), Some("FS_IO"));
        assert_eq!(older_warn.os_errno, Some(39));
        assert_eq!(older_warn.category, DiagnosticCategory::Cleaner);
        assert_ne!(older_warn.category, DiagnosticCategory::Database);

        let detail = older_warn.detail.as_deref().expect("warn detail");
        assert!(detail.contains("io_kind=DirectoryNotEmpty"));
        assert!(!detail.contains("SQLite"));
        assert!(!detail.contains("DEBUG"));
        assert!(!detail.contains("TRACE"));
        assert!(!detail.contains("must never bleed"));

        // Explicit error_code and source precedence over incidental keywords in detail
        assert_eq!(
            infer_diagnostic_category(
                "broomie_core::safety",
                "clean target I/O failure",
                Some("path=/tmp/SQLite/cache.db\nerror_code=\"FS_IO\""),
                Some(39),
            ),
            DiagnosticCategory::Cleaner
        );
        assert_eq!(
            infer_diagnostic_category(
                "broomie_cleaners::fs_util",
                "walk failed",
                Some("path=/tmp/SQLite\nerror_code=\"FS_WALK_IO\""),
                Some(5),
            ),
            DiagnosticCategory::FsWalk
        );
        assert_eq!(
            infer_diagnostic_category(
                "broomie_core::daemon::server",
                "frame error",
                Some("detail=SQLite\nerror_code=\"IPC_READ\""),
                Some(13),
            ),
            DiagnosticCategory::Ipc
        );
        assert_eq!(
            infer_diagnostic_category(
                "broomie_core::engine",
                "db open failed",
                Some("error_code=\"DB_OPEN_IO\""),
                Some(5),
            ),
            DiagnosticCategory::Database
        );
        assert_eq!(
            infer_diagnostic_category(
                "broomie_core::update",
                "check failed",
                Some("error_code=\"UPDATE_CHECK\""),
                None,
            ),
            DiagnosticCategory::Update
        );
    }

    #[test]
    fn tracing_layer_skips_routine_session_started_banners_while_preserving_log_attribution() {
        #[derive(Clone, Default)]
        struct SharedBuf(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("lock").extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuf {
            type Writer = Self;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        let buf = SharedBuf::default();
        let store = Arc::new(DiagnosticLogStore::new(32));
        let fmt_layer = SuppressBenignUpstreamLayer::new(
            tracing_subscriber::fmt::layer()
                .with_writer(buf.clone())
                .with_ansi(false),
        )
        .with_filter(tracing_subscriber::EnvFilter::new("info"));

        let subscriber = tracing_subscriber::registry()
            .with(fmt_layer)
            .with(TracingDiagnosticLayer::with_store(store.clone()));

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(
                target: "broomie::commands::daemon",
                session_id = "daemon-999-abc123",
                version = "1.0.0",
                build_id = "core:1.0.0-test",
                schema = 11i64,
                target = "linux",
                arch = "x86_64",
                "broomie-daemon session started"
            );
            tracing::info!(
                target: "broomie_cli",
                session_id = "tui-888-def456",
                version = "1.0.0",
                schema = 11i64,
                "broomie-tui session started"
            );
            tracing::info!(
                target: "broomie_core::clean",
                "real info event"
            );
            tracing::warn!(
                target: "broomie_core::safety",
                error_code = "FS_IO",
                "real warning event"
            );
        });

        let snap = store.snapshot();
        assert_eq!(snap.len(), 2);
        assert!(
            !snap.iter().any(|e| e.message.contains("session started")),
            "routine session started banners must not enter live DiagnosticLogStore: {snap:?}"
        );
        assert!(snap.iter().any(|e| e.message == "real info event"));
        assert!(snap.iter().any(|e| e.message == "real warning event"));

        let tmp = TempDir::new().expect("tempdir");
        let log_path = tmp.path().join("broomie.log");
        let log_text = String::from_utf8(buf.0.lock().expect("lock").clone()).expect("utf8");
        assert!(
            log_text.contains("broomie-daemon session started"),
            "session banner must still be written to broomie.log: {log_text}"
        );
        std::fs::write(&log_path, &log_text).expect("write log");

        let parsed = read_recent_log_file_after(&log_path, 50, None);
        let warn_only: Vec<_> = parsed
            .into_iter()
            .filter(|e| e.level >= DiagnosticLevel::Warn)
            .collect();
        assert_eq!(warn_only.len(), 1);
        assert_eq!(warn_only[0].message, "real warning event");
        assert_eq!(warn_only[0].session_id.as_deref(), Some("tui-888-def456"));
        assert_eq!(warn_only[0].app_version.as_deref(), Some("1.0.0"));
        assert_eq!(warn_only[0].schema_version, Some(11));
    }

    #[test]
    fn extract_error_code_from_detail_handles_first_token_and_trailing_punctuation() {
        assert_eq!(
            extract_error_code_from_detail(Some(r#"error_code="FS_IO", source=SQLite"#)),
            Some("FS_IO")
        );
        assert_eq!(
            extract_error_code_from_detail(Some(r#"error_code="FS_IO"; detail=other"#)),
            Some("FS_IO")
        );
        assert_eq!(
            extract_error_code_from_detail(Some("path=/tmp/SQLite error_code='IPC_READ', errno=5")),
            Some("IPC_READ")
        );
        assert_eq!(
            infer_diagnostic_category(
                "broomie_core::safety",
                "clean target I/O failure",
                Some(r#"error_code="FS_IO", source=SQLite"#),
                Some(39),
            ),
            DiagnosticCategory::Cleaner
        );
    }

    #[test]
    fn redacts_byok_llm_tokens_headers_and_gemini_query_keys() {
        for (label, sample, secret) in [
            ("groq", "token gsk_abc123456789 ok", "gsk_abc123456789"),
            ("xai", "token xai-secret998877 ok", "xai-secret998877"),
            (
                "aws_bedrock",
                "token ABSKbedrockToken123 ok",
                "ABSKbedrockToken123",
            ),
            (
                "huggingface",
                "token hf_huggingFaceSecret99 ok",
                "hf_huggingFaceSecret99",
            ),
            (
                "gemini_hdr",
                "x-goog-api-key: gemini-header-secret-42",
                "gemini-header-secret-42",
            ),
            (
                "byok_cfg",
                "explainer_byok_api_key = \"byok-legacy-secret-77\"",
                "byok-legacy-secret-77",
            ),
            (
                "gemini_query",
                "GET https://generativelanguage.googleapis.com/v1beta/models?key=AIzaSyTestQueryKey123&alt=json",
                "AIzaSyTestQueryKey123",
            ),
        ] {
            let redacted = redact_diagnostic_text(sample, false);
            assert!(
                !redacted.contains(secret),
                "{label}: secret leaked in redacted output `{redacted}`"
            );
            assert!(
                redacted.contains("[REDACTED SECRET LINE]"),
                "{label}: expected redacted marker, got `{redacted}`"
            );
        }
    }

    #[test]
    fn macos_trash_permission_error_classifies_as_tcc_permission_fs_eperm() {
        let err = "failed to move /Users/alice/Library/Caches/TeamViewer Host to Trash: Error during a trash operation: Unknown { description: \"While deleting '\\\"/Users/alice/Library/Caches/TeamViewer Host\\\"', trashItemAtURL failed: “TeamViewer Host” couldn’t be moved to the trash because you don’t have permission to access it.\" }";
        assert_eq!(
            classify_clean_outcome_error(err),
            (
                DiagnosticCategory::TccPermission,
                CLEAN_PERMISSION_DENIED_ERROR_CODE
            )
        );
        assert_eq!(
            infer_diagnostic_category(
                "broomie_gui::smart_care",
                err,
                Some("item_id=system.macos:cache_TeamViewer_Host_8c7c021c16657e14 outcome=Failed"),
                None,
            ),
            DiagnosticCategory::TccPermission
        );
    }

    #[test]
    fn core6_scrub_secret_prefilter_zero_false_negatives_and_fast_path_exactness() {
        // Every secret pattern class (including case variations, `pwd=`, `sig=`, AWS keys,
        // all 15 token prefixes, URL credentials, Bearer, and PEM blocks) must be caught.
        let secret_cases = [
            (
                "url_creds",
                "https://alice:TopSecret99@example.com/api",
                "TopSecret99",
            ),
            (
                "query_sig",
                "https://cdn.example.com/file?sig=deadbeef123456&v=1",
                "deadbeef123456",
            ),
            (
                "query_cred_upper",
                "https://s3.example.com/x?X-Amz-Credential=AKIASECRET123&x=1",
                "AKIASECRET123",
            ),
            (
                "bearer_mixed",
                "Authorization: BeArEr eyJhbGciOiJIUzI1NiJ9.payload.sig",
                "eyJhbGciOiJIUzI1NiJ9",
            ),
            ("kv_pwd", "db_pwd=mySuperSecret123", "mySuperSecret123"),
            (
                "kv_upper_key",
                "API_KEY: super_secret_987",
                "super_secret_987",
            ),
            (
                "aws_akia",
                "aws AKIAIOSFODNN7EXAMPLE done",
                "AKIAIOSFODNN7EXAMPLE",
            ),
            (
                "aws_asia",
                "tmp ASIA1234567890ABCDEF done",
                "ASIA1234567890ABCDEF",
            ),
            (
                "pem_block",
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK\n-----END RSA PRIVATE KEY-----",
                "MIIEowIBAAK",
            ),
            ("ghp", "ghp_abcdef1234567890", "ghp_abcdef1234567890"),
            ("gho", "gho_abcdef1234567890", "gho_abcdef1234567890"),
            ("ghu", "ghu_abcdef1234567890", "ghu_abcdef1234567890"),
            ("ghs", "ghs_abcdef1234567890", "ghs_abcdef1234567890"),
            ("ghr", "ghr_abcdef1234567890", "ghr_abcdef1234567890"),
            (
                "github_pat",
                "github_pat_abcdef123456",
                "github_pat_abcdef123456",
            ),
            ("sk", "sk-1234567890abcdefghij", "sk-1234567890abcdefghij"),
            ("gsk", "gsk_1234567890ab", "gsk_1234567890ab"),
            ("xai", "xai-1234567890ab", "xai-1234567890ab"),
            ("absk", "ABSK1234567890ab", "ABSK1234567890ab"),
            ("hf", "hf_1234567890ab", "hf_1234567890ab"),
            ("xoxb", "xoxb-1234567890ab", "xoxb-1234567890ab"),
            ("xoxp", "xoxp-1234567890ab", "xoxp-1234567890ab"),
            ("xoxa", "xoxa-1234567890ab", "xoxa-1234567890ab"),
            ("aiza", "AIzaSyAbCdEfGhIj123", "AIzaSyAbCdEfGhIj123"),
        ];

        for (label, input, leaked) in secret_cases {
            assert!(
                may_contain_secret(input),
                "{label}: prefilter must return true for `{input}`"
            );
            let scrubbed = scrub_secret_value(input);
            assert!(
                !scrubbed.contains(leaked),
                "{label}: secret `{leaked}` leaked in `{scrubbed}`"
            );
            assert!(
                scrubbed.contains("[REDACTED]"),
                "{label}: expected [REDACTED] in `{scrubbed}`"
            );
        }

        // Ordinary non-secret log messages take the zero-alloc prefilter fast path unchanged.
        let clean = "Scanned 1428 files in /var/cache/pkg (24.5 MiB) in 18ms";
        assert!(!may_contain_secret(clean));
        assert_eq!(scrub_secret_value(clean), clean);
        assert_eq!(scrub_secret_value("line1\r\nline2"), "line1\nline2");
    }

    #[test]
    fn install_diagnostic_panic_hook_is_idempotent_and_logs_scrubbed_panic_diagnostic() {
        use tracing_subscriber::prelude::*;

        install_diagnostic_panic_hook();
        install_diagnostic_panic_hook();

        let store = Arc::new(DiagnosticLogStore::new(32));
        let subscriber =
            tracing_subscriber::registry().with(TracingDiagnosticLayer::with_store(store.clone()));

        let caught = tracing::subscriber::with_default(subscriber, || {
            std::panic::catch_unwind(|| {
                panic!("synthetic crash with Bearer super-secret-token-9876543210");
            })
        });
        assert!(caught.is_err(), "panic must still unwind normally");

        let entries = store.snapshot();
        let panic_entry = entries
            .iter()
            .find(|e| e.error_code.as_deref() == Some("PANIC"))
            .unwrap_or_else(|| panic!("expected PANIC diagnostic entry, got: {entries:?}"));
        assert_eq!(panic_entry.level, DiagnosticLevel::Error);
        assert_eq!(panic_entry.message, "unhandled panic");
        let detail = panic_entry
            .detail
            .as_deref()
            .expect("panic entry must include structured detail");
        assert!(
            detail.contains("synthetic crash"),
            "expected panic payload summary in detail: {detail}"
        );
        assert!(
            detail.contains("location="),
            "expected panic location in detail: {detail}"
        );
        assert!(
            !detail.contains("super-secret-token-9876543210"),
            "panic payload secret must be scrubbed: {detail}"
        );
        assert!(
            detail.contains("[REDACTED]"),
            "expected redaction marker in scrubbed panic detail: {detail}"
        );
    }

    #[test]
    fn panic_inside_tracing_layer_or_diagnostic_lock_does_not_deadlock() {
        use std::fmt;
        use tracing_subscriber::prelude::*;

        struct PanickingField;
        impl fmt::Display for PanickingField {
            fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
                panic!("synthetic panic inside tracing field formatter");
            }
        }

        install_diagnostic_panic_hook();

        let store = Arc::new(DiagnosticLogStore::new(16));

        // 1. A panic inside `TracingDiagnosticLayer::on_event` (field formatting) must skip
        //    re-entrant `tracing::error!` and unwind cleanly without deadlocking.
        let subscriber_one =
            tracing_subscriber::registry().with(TracingDiagnosticLayer::with_store(store.clone()));
        let caught_layer = tracing::subscriber::with_default(subscriber_one, || {
            std::panic::catch_unwind(|| {
                let bad = PanickingField;
                tracing::error!(bad = %bad, "triggering layer panic");
            })
        });
        assert!(caught_layer.is_err(), "layer panic must unwind cleanly");
        assert!(
            !in_diagnostic_reentry(),
            "re-entry depth must reset to zero after unwind"
        );
        assert!(
            store.snapshot().is_empty(),
            "re-entrant panic inside TracingDiagnosticLayer must skip tracing::error!"
        );

        // 2. While `IN_DIAGNOSTIC_PANIC_HOOK` is set and `DiagnosticLogStore::entries` is already
        //    locked on this thread, `record_entry` must use `try_lock()` and bail out instead of
        //    self-deadlocking.
        let held = store.entries.lock().expect("hold entries lock");
        let prev_flag = IN_DIAGNOSTIC_PANIC_HOOK.with(|flag| flag.replace(true));
        let entry = store.record(
            DiagnosticLevel::Error,
            "broomie::panic_test",
            "non-blocking panic record",
            None,
        );
        IN_DIAGNOSTIC_PANIC_HOOK.with(|flag| flag.set(prev_flag));
        drop(held);
        assert!(entry.id > 0);
        assert!(
            store.snapshot().is_empty(),
            "WouldBlock during panic hook must return without storing or deadlocking"
        );

        // 3. Subsequent normal panics still log cleanly after guarded panics unwound.
        let subscriber_two =
            tracing_subscriber::registry().with(TracingDiagnosticLayer::with_store(store.clone()));
        let caught_after = tracing::subscriber::with_default(subscriber_two, || {
            std::panic::catch_unwind(|| {
                panic!("follow-up normal panic");
            })
        });
        assert!(caught_after.is_err());
        assert!(
            store
                .snapshot()
                .iter()
                .any(|e| e.error_code.as_deref() == Some("PANIC")),
            "panic hook must remain operational after guarded re-entrant panic"
        );
    }
}
