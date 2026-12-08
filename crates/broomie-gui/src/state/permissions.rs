//! Cross-platform permission readiness model, live probing, and Grant/Request orchestration
//! for the dedicated Settings -> Permissions tab.

use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::Path;
use std::time::Duration;

use broomie_core::platform::{
    ElevationTool, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths, run_command_bounded_os,
};
use broomie_core::{
    Language, MacosSignatureInfo, MacosSigningKind, TouchIdStatus, inspect_current_app_signature,
    inspect_touchid_status,
};
use broomie_i18n::{tr, tr_args, tr_fmt, tr_pick};

/// macOS System Settings Privacy & Security deep-links.
pub const MACOS_SETTINGS_FULL_DISK_ACCESS: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";
pub const MACOS_SETTINGS_FILES_AND_FOLDERS: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_FilesAndFolders";
pub const MACOS_SETTINGS_APP_MANAGEMENT: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_AppBundles";

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const PROBE_MAX_BYTES: usize = 512 * 1024;
const MACOS_BUNDLE_ID: &str = "dev.broomie.app";
const MACOS_SYSTEM_TCC_DB: &str = "/Library/Application Support/com.apple.TCC/TCC.db";

/// Stable identifier for every system/OS permission surfaced in Settings -> Permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PermissionId {
    /// macOS Full Disk Access (`~/.Trash`, `~/Library/Safari`, `TCC.db`, protected containers).
    FullDiskAccess,
    /// Personal folders (`~/Desktop`, `~/Documents`, `~/Downloads`).
    UserFolders,
    /// macOS App Management (`/Applications` bundle modification, uninstaller, app slimmer).
    AppManagement,
    /// External / removable drives (`/Volumes` on macOS, removable mounts elsewhere).
    RemovableVolumes,
    /// Touch ID PAM integration (`/etc/pam.d/sudo_local`) on macOS.
    TouchIdSudo,
    /// On-demand per-action administrator elevation (`osascript`, `pkexec`, `sudo`, UAC).
    AdminElevation,
}

impl PermissionId {
    /// Canonical display order in Settings -> Permissions.
    pub const ALL: [Self; 6] = [
        Self::FullDiskAccess,
        Self::UserFolders,
        Self::AppManagement,
        Self::RemovableVolumes,
        Self::TouchIdSudo,
        Self::AdminElevation,
    ];

    /// Stable key suffix for UI widget keys and tests.
    #[must_use]
    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::FullDiskAccess => "full-disk-access",
            Self::UserFolders => "user-folders",
            Self::AppManagement => "app-management",
            Self::RemovableVolumes => "removable-volumes",
            Self::TouchIdSudo => "touchid-sudo",
            Self::AdminElevation => "admin-elevation",
        }
    }

    /// Localized title for this permission row.
    #[must_use]
    pub fn title(self, lang: Language) -> &'static str {
        match self {
            Self::FullDiskAccess => tr(lang, "gui.perm.full_disk_access"),
            Self::UserFolders => tr(lang, "gui.perm.files_folders_desktop_documents_down"),
            Self::AppManagement => tr(lang, "gui.perm.app_management"),
            Self::RemovableVolumes => tr(lang, "gui.perm.removable_external_volumes"),
            Self::TouchIdSudo => tr(lang, "gui.perm.touch_id_for_administrator_actions"),
            Self::AdminElevation => tr(lang, "gui.perm.on_demand_administrator_elevation"),
        }
    }

    /// Localized explanation of why Broomie needs this permission and which features rely on it.
    #[must_use]
    pub fn description(self, lang: Language) -> &'static str {
        match self {
            Self::FullDiskAccess => tr(lang, "gui.perm.needed_on_macos_to_inspect"),
            Self::UserFolders => tr(lang, "gui.perm.allows_cleaner_space_lens_duplicate"),
            Self::AppManagement => tr(lang, "gui.perm.allows_uninstaller_and_universal_app"),
            Self::RemovableVolumes => tr(lang, "gui.perm.allows_external_volume_cleaner_space"),
            Self::TouchIdSudo => tr(lang, "gui.perm.configures_pam_tid_so_in"),
            Self::AdminElevation => tr(lang, "gui.perm.broomie_stays_unprivileged_by_default"),
        }
    }

    /// Requirement tier for this permission.
    #[must_use]
    pub const fn requirement(self) -> PermissionRequirement {
        match self {
            Self::FullDiskAccess | Self::UserFolders => PermissionRequirement::Required,
            Self::AppManagement | Self::AdminElevation => PermissionRequirement::Recommended,
            Self::RemovableVolumes | Self::TouchIdSudo => PermissionRequirement::Optional,
        }
    }

    /// Localized label for the individual grant/request button.
    #[must_use]
    pub fn action_label(self, status: PermissionStatus, lang: Language) -> &'static str {
        match (self, status) {
            (_, PermissionStatus::NotRequired) => tr(lang, "gui.perm.not_needed"),
            (Self::FullDiskAccess, PermissionStatus::Granted) => tr(lang, "gui.perm.open_settings"),
            (Self::FullDiskAccess, _) => tr(lang, "gui.perm.grant_access"),
            (Self::UserFolders, PermissionStatus::Granted) => tr(lang, "gui.perm.verify_folders"),
            (Self::UserFolders, _) => tr(lang, "gui.perm.grant_folders"),
            (Self::AppManagement, PermissionStatus::Granted) => tr(lang, "gui.perm.open_settings"),
            (Self::AppManagement, _) => tr(lang, "gui.perm.grant_access"),
            (Self::RemovableVolumes, PermissionStatus::Granted) => {
                tr(lang, "gui.perm.verify_drives")
            }
            (Self::RemovableVolumes, _) => tr(lang, "gui.perm.grant_access"),
            (Self::TouchIdSudo, PermissionStatus::Granted) => tr(lang, "macos.touchid_enabled"),
            (Self::TouchIdSudo, _) => tr(lang, "macos.touchid_enable"),
            (Self::AdminElevation, PermissionStatus::Granted) => tr(lang, "gui.perm.verified"),
            (Self::AdminElevation, _) => tr(lang, "gui.perm.check_tools"),
        }
    }
}

/// How strongly Broomie depends on a given permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionRequirement {
    Required,
    Recommended,
    Optional,
}

impl PermissionRequirement {
    #[must_use]
    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Required => tr(lang, "gui.perm.required"),
            Self::Recommended => tr(lang, "gui.perm.recommended"),
            Self::Optional => tr(lang, "gui.perm.optional"),
        }
    }
}

/// Current verification status of a permission item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionStatus {
    /// Confirmed readable/enabled on the host.
    Granted,
    /// Confirmed denied, missing, or disabled; requires user grant or System Settings toggle.
    ActionRequired,
    /// Not yet prompted / requires OS prompt or System Settings verification.
    PromptOnRequest,
    /// Not applicable on the current host OS.
    NotRequired,
}

impl PermissionStatus {
    #[must_use]
    pub const fn is_granted(self) -> bool {
        matches!(self, Self::Granted)
    }

    #[must_use]
    pub const fn is_actionable(self) -> bool {
        matches!(self, Self::ActionRequired | Self::PromptOnRequest)
    }

    #[must_use]
    pub const fn counts_toward_readiness(self) -> bool {
        !matches!(self, Self::NotRequired)
    }

    #[must_use]
    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Granted => tr_pick(lang, "Granted", "Đã cấp quyền"),
            Self::ActionRequired => tr(lang, "gui.perm.missing"),
            Self::PromptOnRequest => tr(lang, "gui.perm.needs_grant"),
            Self::NotRequired => tr(lang, "gui.perm.not_required"),
        }
    }
}

/// Snapshot entry for a single permission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionEntry {
    pub id: PermissionId,
    pub requirement: PermissionRequirement,
    pub status: PermissionStatus,
    pub detail: String,
    pub settings_url: Option<&'static str>,
    pub can_grant: bool,
}

/// Aggregated state of all permissions shown in Settings -> Permissions.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SystemPermissionsSnapshot {
    pub entries: Vec<PermissionEntry>,
    pub checked_at_label: Option<String>,
    pub last_action_note: Option<String>,
    pub folders_probed: bool,
    /// Inspected macOS code-signing identity for the running bundle/executable.
    pub macos_signing: Option<MacosSignatureInfo>,
    /// True when Full Disk Access failed on macOS and a stale TCC entry is likely present.
    pub stale_tcc_likely: bool,
}

impl SystemPermissionsSnapshot {
    /// Zero-I/O baseline snapshot derived strictly from [`PlatformProfile`] and optional [`TouchIdStatus`].
    #[must_use]
    pub fn baseline_for_profile(
        profile: &PlatformProfile,
        touchid: Option<&TouchIdStatus>,
    ) -> Self {
        Self::baseline_for_profile_localized(profile, touchid, Language::En)
    }

    /// Zero-I/O baseline snapshot localized for `lang`.
    #[must_use]
    pub fn baseline_for_profile_localized(
        profile: &PlatformProfile,
        touchid: Option<&TouchIdStatus>,
        lang: Language,
    ) -> Self {
        let is_macos = matches!(profile.os, OsKind::MacOs { .. });
        let elev_granted =
            profile.privilege != PrivilegeLevel::User || profile.preferred_elevation().is_some();

        let entries = PermissionId::ALL
            .into_iter()
            .map(|id| match id {
                PermissionId::FullDiskAccess => PermissionEntry {
                    id,
                    requirement: id.requirement(),
                    status: if is_macos {
                        PermissionStatus::PromptOnRequest
                    } else {
                        PermissionStatus::NotRequired
                    },
                    detail: if is_macos {
                        "Click Refresh or Grant to inspect ~/.Trash & System Settings".to_string()
                    } else {
                        "macOS TCC only — standard filesystem permissions apply".to_string()
                    },
                    settings_url: is_macos.then_some(MACOS_SETTINGS_FULL_DISK_ACCESS),
                    can_grant: is_macos,
                },
                PermissionId::UserFolders => PermissionEntry {
                    id,
                    requirement: id.requirement(),
                    status: if is_macos {
                        PermissionStatus::PromptOnRequest
                    } else {
                        PermissionStatus::Granted
                    },
                    detail: if is_macos {
                        "Click Grant Folders or Grant All to request Desktop, Documents & Downloads"
                            .to_string()
                    } else {
                        "Standard user home directory permissions".to_string()
                    },
                    settings_url: is_macos.then_some(MACOS_SETTINGS_FILES_AND_FOLDERS),
                    can_grant: true,
                },
                PermissionId::AppManagement => PermissionEntry {
                    id,
                    requirement: id.requirement(),
                    status: if is_macos {
                        PermissionStatus::PromptOnRequest
                    } else {
                        PermissionStatus::NotRequired
                    },
                    detail: if is_macos {
                        "Required to modify or move /Applications/*.app bundles".to_string()
                    } else {
                        "macOS App Management TCC only".to_string()
                    },
                    settings_url: is_macos.then_some(MACOS_SETTINGS_APP_MANAGEMENT),
                    can_grant: is_macos,
                },
                PermissionId::RemovableVolumes => PermissionEntry {
                    id,
                    requirement: id.requirement(),
                    status: if is_macos {
                        PermissionStatus::PromptOnRequest
                    } else {
                        PermissionStatus::Granted
                    },
                    detail: if is_macos {
                        "/Volumes access for external USB/Thunderbolt drives".to_string()
                    } else {
                        "External mounts checked via standard OS permissions".to_string()
                    },
                    settings_url: is_macos.then_some(MACOS_SETTINGS_FILES_AND_FOLDERS),
                    can_grant: is_macos,
                },
                PermissionId::TouchIdSudo => {
                    let (status, detail) = if !is_macos {
                        (
                            PermissionStatus::NotRequired,
                            "macOS Touch ID PAM (/etc/pam.d/sudo_local) only".to_string(),
                        )
                    } else if touchid.is_some_and(|t| t.enabled) {
                        (
                            PermissionStatus::Granted,
                            "pam_tid.so enabled in /etc/pam.d/sudo_local".to_string(),
                        )
                    } else {
                        (
                            PermissionStatus::ActionRequired,
                            "Optional: enable Touch ID in /etc/pam.d/sudo_local".to_string(),
                        )
                    };
                    PermissionEntry {
                        id,
                        requirement: id.requirement(),
                        status,
                        detail,
                        settings_url: None,
                        can_grant: is_macos && !status.is_granted(),
                    }
                }
                PermissionId::AdminElevation => PermissionEntry {
                    id,
                    requirement: id.requirement(),
                    status: if elev_granted {
                        PermissionStatus::Granted
                    } else {
                        PermissionStatus::ActionRequired
                    },
                    detail: elevation_detail_localized(profile, false, lang),
                    settings_url: None,
                    can_grant: !elev_granted,
                },
            })
            .collect();

        Self {
            entries,
            checked_at_label: None,
            last_action_note: None,
            folders_probed: false,
            macos_signing: None,
            stale_tcc_likely: false,
        }
    }

    /// Number of applicable permissions currently verified `Granted`.
    #[must_use]
    pub fn granted_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.status == PermissionStatus::Granted)
            .count()
    }

    /// Number of permissions applicable on the current host OS.
    #[must_use]
    pub fn applicable_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.status.counts_toward_readiness())
            .count()
    }

    /// Number of `Required` permissions that are not yet granted.
    #[must_use]
    pub fn missing_required_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| {
                e.requirement == PermissionRequirement::Required && e.status.is_actionable()
            })
            .count()
    }

    /// Number of applicable permissions (any requirement tier) that are still actionable.
    #[must_use]
    pub fn missing_actionable_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.status.is_actionable())
            .count()
    }

    /// Returns `true` when every `Required` permission is `Granted`.
    #[must_use]
    pub fn all_required_granted(&self) -> bool {
        self.missing_required_count() == 0
    }

    /// Ratio of granted to applicable permissions in `0.0..=1.0`.
    #[must_use]
    pub fn readiness_fraction(&self) -> f32 {
        let total = self.applicable_count();
        if total == 0 {
            1.0
        } else {
            (self.granted_count() as f32 / total as f32).clamp(0.0, 1.0)
        }
    }

    /// Finds an entry by [`PermissionId`].
    #[must_use]
    pub fn entry(&self, id: PermissionId) -> Option<&PermissionEntry> {
        self.entries.iter().find(|e| e.id == id)
    }
}

/// Outcome of probing a filesystem target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathProbeOutcome {
    Accessible,
    PermissionDenied,
    NotPresent,
}

/// Injectable OS probe/opener interface so permission detection & Grant flows are 100% unit-testable.
pub trait PermissionHostProbe {
    fn probe_dir(&self, path: &Path) -> PathProbeOutcome;
    fn probe_file_read(&self, path: &Path) -> PathProbeOutcome;
    fn path_exists(&self, path: &Path) -> bool;
    fn touchid_status(&self, profile: &PlatformProfile) -> TouchIdStatus;
    /// Queries macOS TCC preflight status for the running process without prompting or needing FDA.
    fn macos_tcc_preflight(&self, service: &str) -> Option<bool> {
        let _ = service;
        None
    }
    fn query_macos_tcc_client_allowed(&self, tcc_db: &Path, service: &str) -> Option<bool>;
    fn macos_app_signature(&self) -> Option<MacosSignatureInfo> {
        None
    }
    fn open_macos_settings_url(&self, url: &str) -> Result<(), String>;
}

/// Production OS probe implementation.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemPermissionProbe;

impl PermissionHostProbe for SystemPermissionProbe {
    fn probe_dir(&self, path: &Path) -> PathProbeOutcome {
        match std::fs::read_dir(path) {
            Ok(_) => PathProbeOutcome::Accessible,
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                PathProbeOutcome::PermissionDenied
            }
            Err(_) => PathProbeOutcome::NotPresent,
        }
    }

    fn probe_file_read(&self, path: &Path) -> PathProbeOutcome {
        match std::fs::File::open(path) {
            Ok(_) => PathProbeOutcome::Accessible,
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                PathProbeOutcome::PermissionDenied
            }
            Err(_) => PathProbeOutcome::NotPresent,
        }
    }

    fn path_exists(&self, path: &Path) -> bool {
        // `symlink_metadata` checks existence without opening the directory or triggering TCC folder prompts.
        std::fs::symlink_metadata(path).is_ok()
    }

    fn touchid_status(&self, profile: &PlatformProfile) -> TouchIdStatus {
        inspect_touchid_status(profile)
    }

    fn macos_tcc_preflight(&self, service: &str) -> Option<bool> {
        query_macos_tcc_preflight_native(service)
    }

    fn query_macos_tcc_client_allowed(&self, tcc_db: &Path, service: &str) -> Option<bool> {
        if service.is_empty()
            || !service
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return None;
        }
        let query = format!("SELECT client, auth_value FROM access WHERE service = '{service}';");
        let text = run_sqlite_readonly_query(tcc_db, &query)?;
        let exact_clients = current_macos_client_identifiers();
        let exact_refs: Vec<&str> = exact_clients.iter().map(String::as_str).collect();
        parse_tcc_allowed_rows_for_clients(&text, &exact_refs)
    }

    fn macos_app_signature(&self) -> Option<MacosSignatureInfo> {
        inspect_current_app_signature()
    }

    fn open_macos_settings_url(&self, url: &str) -> Result<(), String> {
        if !matches!(
            url,
            MACOS_SETTINGS_FULL_DISK_ACCESS
                | MACOS_SETTINGS_FILES_AND_FOLDERS
                | MACOS_SETTINGS_APP_MANAGEMENT
        ) {
            return Err(format!("refused unexpected System Settings URL: {url}"));
        }
        let args = [OsStr::new(url)];
        let out =
            run_command_bounded_os("/usr/bin/open", &args, &[], PROBE_TIMEOUT, PROBE_MAX_BYTES)
                .or_else(|_| {
                    run_command_bounded_os("open", &args, &[], PROBE_TIMEOUT, PROBE_MAX_BYTES)
                })
                .map_err(|e| format!("failed to launch System Settings: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(if stderr.is_empty() {
                format!("open exited with status {}", out.status)
            } else {
                stderr
            })
        }
    }
}

/// Parses `client|auth_value` output from `sqlite3` on macOS `TCC.db`.
#[must_use]
pub fn parse_tcc_allowed_rows(output: &str) -> Option<bool> {
    let mut saw_row = false;
    for raw in output.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let Some((_, auth)) = line.split_once('|') else {
            continue;
        };
        saw_row = true;
        if is_tcc_auth_allowed(auth) {
            return Some(true);
        }
    }
    saw_row.then_some(false)
}

/// Parses `client|auth_value` rows from `TCC.db`, matching `exact_clients` first and falling
/// back to case-insensitive `"broomie"` substring matches so unrelated apps never pollute status.
#[must_use]
pub fn parse_tcc_allowed_rows_for_clients(output: &str, exact_clients: &[&str]) -> Option<bool> {
    let mut saw_exact = false;
    let mut saw_fallback = false;
    let mut fallback_allowed = false;

    for raw in output.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let Some((client_raw, auth)) = line.split_once('|') else {
            continue;
        };
        let client = client_raw.trim();
        if client.is_empty() {
            continue;
        }
        let allowed = is_tcc_auth_allowed(auth);
        if exact_clients.contains(&client) {
            saw_exact = true;
            if allowed {
                return Some(true);
            }
        } else if client.to_ascii_lowercase().contains("broomie") {
            saw_fallback = true;
            if allowed {
                fallback_allowed = true;
            }
        }
    }

    if saw_exact {
        Some(false)
    } else if saw_fallback {
        Some(fallback_allowed)
    } else {
        None
    }
}

fn is_tcc_auth_allowed(auth: &str) -> bool {
    let norm = auth.trim().to_ascii_lowercase();
    matches!(norm.as_str(), "2" | "3" | "allowed" | "true")
}

fn current_macos_client_identifiers() -> Vec<String> {
    let mut ids = vec![MACOS_BUNDLE_ID.to_string()];
    if let Ok(exe) = std::env::current_exe() {
        let exe_str = exe.to_string_lossy().into_owned();
        if !ids.contains(&exe_str) {
            ids.push(exe_str);
        }
        for ancestor in exe.ancestors() {
            if ancestor.extension().and_then(OsStr::to_str) == Some("app") {
                let app_str = ancestor.to_string_lossy().into_owned();
                if !ids.contains(&app_str) {
                    ids.push(app_str);
                }
                break;
            }
        }
    }
    ids
}

fn sqlite_immutable_uri(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut encoded = String::with_capacity(raw.len() + 24);
    if raw.starts_with('/') {
        encoded.push_str("file://");
    } else {
        encoded.push_str("file:");
    }
    for byte in raw.as_bytes() {
        match *byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                encoded.push(*byte as char);
            }
            b => {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                encoded.push('%');
                encoded.push(HEX[(b >> 4) as usize] as char);
                encoded.push(HEX[(b & 0x0F) as usize] as char);
            }
        }
    }
    encoded.push_str("?immutable=1");
    encoded
}

fn run_sqlite_readonly_query(tcc_db: &Path, query: &str) -> Option<String> {
    let args = [
        OsStr::new("-readonly"),
        OsStr::new("-separator"),
        OsStr::new("|"),
        tcc_db.as_os_str(),
        OsStr::new(query),
    ];
    if let Ok(out) = run_command_bounded_os("sqlite3", &args, &[], PROBE_TIMEOUT, PROBE_MAX_BYTES)
        && out.status.success()
    {
        return Some(String::from_utf8_lossy(&out.stdout).into_owned());
    }

    // `TCC.db` uses WAL mode inside a TCC/SIP-protected folder where `-shm` creation can fail
    // even with `-readonly`; retry with `?immutable=1` so SQLite skips WAL/shm lock files.
    let uri = sqlite_immutable_uri(tcc_db);
    let uri_args = [
        OsStr::new("-readonly"),
        OsStr::new("-separator"),
        OsStr::new("|"),
        OsStr::new(&uri),
        OsStr::new(query),
    ];
    let out =
        run_command_bounded_os("sqlite3", &uri_args, &[], PROBE_TIMEOUT, PROBE_MAX_BYTES).ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(target_os = "macos")]
fn query_macos_tcc_preflight_native(service: &str) -> Option<bool> {
    use std::ffi::{CStr, CString, c_char, c_int, c_void};
    use std::ptr;

    const RTLD_LAZY: c_int = 0x1;
    const RTLD_LOCAL: c_int = 0x4;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_TCC_ACCESS_PREFLIGHT_GRANTED: c_int = 0;
    const K_TCC_ACCESS_PREFLIGHT_DENIED: c_int = 1;

    unsafe extern "C" {
        fn dlopen(filename: *const c_char, mode: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> c_int;
    }

    type CfStringCreateWithCStringFn =
        unsafe extern "C" fn(*const c_void, *const c_char, u32) -> *const c_void;
    type CfReleaseFn = unsafe extern "C" fn(*const c_void);
    type TccAccessPreflightFn = unsafe extern "C" fn(*const c_void, *const c_void) -> c_int;

    let service_c = CString::new(service).ok()?;

    let cf_handle = [
        c"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
        c"/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation",
    ]
    .into_iter()
    .find_map(|path: &CStr| {
        // SAFETY: `path` is a static NUL-terminated framework path; `dlopen` returns null on failure.
        let h = unsafe { dlopen(path.as_ptr(), RTLD_LAZY | RTLD_LOCAL) };
        (!h.is_null()).then_some(h)
    })?;

    let tcc_handle = [
        c"/System/Library/PrivateFrameworks/TCC.framework/TCC",
        c"/System/Library/PrivateFrameworks/TCC.framework/Versions/A/TCC",
    ]
    .into_iter()
    .find_map(|path: &CStr| {
        // SAFETY: `path` is a static NUL-terminated framework path; `dlopen` returns null on failure.
        let h = unsafe { dlopen(path.as_ptr(), RTLD_LAZY | RTLD_LOCAL) };
        (!h.is_null()).then_some(h)
    });
    let Some(tcc_handle) = tcc_handle else {
        // SAFETY: `cf_handle` was opened by `dlopen` above and is non-null.
        unsafe {
            dlclose(cf_handle);
        }
        return None;
    };

    let result = (|| {
        // SAFETY: `cf_handle` is a valid `dlopen` handle and symbol name is static NUL-terminated.
        let cf_create_ptr = unsafe { dlsym(cf_handle, c"CFStringCreateWithCString".as_ptr()) };
        // SAFETY: `cf_handle` is a valid `dlopen` handle and symbol name is static NUL-terminated.
        let cf_release_ptr = unsafe { dlsym(cf_handle, c"CFRelease".as_ptr()) };
        // SAFETY: `tcc_handle` is a valid `dlopen` handle and symbol name is static NUL-terminated.
        let preflight_ptr = unsafe { dlsym(tcc_handle, c"TCCAccessPreflight".as_ptr()) };

        if cf_create_ptr.is_null() || cf_release_ptr.is_null() || preflight_ptr.is_null() {
            return None;
        }

        // SAFETY: Symbol matches CoreFoundation's `CFStringCreateWithCString` C ABI signature.
        let cf_create = unsafe {
            std::mem::transmute::<*mut c_void, CfStringCreateWithCStringFn>(cf_create_ptr)
        };
        // SAFETY: Symbol matches CoreFoundation's `CFRelease` C ABI signature.
        let cf_release = unsafe { std::mem::transmute::<*mut c_void, CfReleaseFn>(cf_release_ptr) };
        // SAFETY: Symbol matches TCC.framework's `TCCAccessPreflight` C ABI signature.
        let preflight =
            unsafe { std::mem::transmute::<*mut c_void, TccAccessPreflightFn>(preflight_ptr) };

        // SAFETY: `service_c` is a valid NUL-terminated UTF-8 string; `cf_create` returns an owned `CFStringRef` or null.
        let cf_service =
            unsafe { cf_create(ptr::null(), service_c.as_ptr(), K_CF_STRING_ENCODING_UTF8) };
        if cf_service.is_null() {
            return None;
        }

        // SAFETY: `cf_service` is a valid `CFStringRef`; `options` is NULL for a non-prompting preflight check.
        let status = unsafe { preflight(cf_service, ptr::null()) };
        // SAFETY: `cf_service` was created via `CFStringCreateWithCString` and must be released once.
        unsafe {
            cf_release(cf_service);
        }

        match status {
            K_TCC_ACCESS_PREFLIGHT_GRANTED => Some(true),
            K_TCC_ACCESS_PREFLIGHT_DENIED => Some(false),
            _ => None,
        }
    })();

    // SAFETY: Both `tcc_handle` and `cf_handle` were opened via `dlopen` in this function.
    unsafe {
        dlclose(tcc_handle);
        dlclose(cf_handle);
    }
    result
}

#[cfg(not(target_os = "macos"))]
fn query_macos_tcc_preflight_native(_service: &str) -> Option<bool> {
    None
}

fn format_elevation_tool(tool: ElevationTool) -> &'static str {
    match tool {
        ElevationTool::Pkexec => "pkexec",
        ElevationTool::Sudo => "sudo",
        ElevationTool::Osascript => "osascript",
        ElevationTool::WindowsUac => "UAC",
    }
}

fn elevation_detail_localized(
    profile: &PlatformProfile,
    has_passwordless: bool,
    lang: Language,
) -> String {
    if profile.privilege != PrivilegeLevel::User {
        return tr_fmt(
            lang,
            "elevation.detail.running_elevated",
            &[(
                "level",
                super::format_privilege_level_localized(lang, profile.privilege),
            )],
        );
    }
    if has_passwordless {
        return tr(lang, "elevation.detail.active_sudo").to_string();
    }
    if profile.elevation_tools.is_empty() {
        return tr(lang, "elevation.detail.no_tools").to_string();
    }
    let tools: Vec<&'static str> = profile
        .elevation_tools
        .iter()
        .map(|&t| format_elevation_tool(t))
        .collect();
    tr_fmt(
        lang,
        "elevation.detail.ready_via",
        &[("tools", &tools.join(", "))],
    )
}

#[allow(dead_code)]
fn elevation_detail(profile: &PlatformProfile, has_passwordless: bool) -> String {
    elevation_detail_localized(profile, has_passwordless, Language::En)
}

/// Probes live OS permissions using `probe` without triggering unrequested macOS folder dialogs
/// unless `probe_folders` is `true` (or FDA is already granted / host is non-macOS).
pub fn inspect_system_permissions_with<P: PermissionHostProbe>(
    probe: &P,
    profile: &PlatformProfile,
    paths: &StandardPaths,
    has_passwordless_elevation: bool,
    probe_folders: bool,
    previous_note: Option<String>,
) -> SystemPermissionsSnapshot {
    inspect_system_permissions_with_lang(
        probe,
        profile,
        paths,
        has_passwordless_elevation,
        probe_folders,
        previous_note,
        Language::En,
    )
}

/// Probes live OS permissions using `probe` and localizes elevation summaries for `lang`.
pub fn inspect_system_permissions_with_lang<P: PermissionHostProbe>(
    probe: &P,
    profile: &PlatformProfile,
    paths: &StandardPaths,
    has_passwordless_elevation: bool,
    probe_folders: bool,
    previous_note: Option<String>,
    lang: Language,
) -> SystemPermissionsSnapshot {
    let is_macos = matches!(profile.os, OsKind::MacOs { .. });
    let tcc_db = paths
        .home
        .join("Library")
        .join("Application Support")
        .join("com.apple.TCC")
        .join("TCC.db");

    let mut fda_granted = false;
    let fda_entry = if is_macos {
        let trash_dir = paths.home.join(".Trash");
        let safari_dir = paths.home.join("Library").join("Safari");
        let mut denied_targets = Vec::new();
        let mut accessible_targets = Vec::new();

        for (label, outcome) in [
            ("~/.Trash", probe.probe_dir(&trash_dir)),
            ("~/Library/Safari", probe.probe_dir(&safari_dir)),
            ("TCC.db", probe.probe_file_read(&tcc_db)),
        ] {
            match outcome {
                PathProbeOutcome::Accessible => accessible_targets.push(label),
                PathProbeOutcome::PermissionDenied => denied_targets.push(label),
                PathProbeOutcome::NotPresent => {}
            }
        }

        let (status, detail) = if !denied_targets.is_empty() {
            (
                PermissionStatus::ActionRequired,
                format!(
                    "Blocked ({}) — enable Full Disk Access in System Settings",
                    denied_targets.join(", ")
                ),
            )
        } else if !accessible_targets.is_empty() {
            fda_granted = true;
            (
                PermissionStatus::Granted,
                format!("Readable: {}", accessible_targets.join(", ")),
            )
        } else {
            match probe.macos_tcc_preflight("kTCCServiceSystemPolicyAllFiles") {
                Some(true) => {
                    fda_granted = true;
                    (
                        PermissionStatus::Granted,
                        "Allowed in macOS Full Disk Access TCC".to_string(),
                    )
                }
                Some(false) => (
                    PermissionStatus::ActionRequired,
                    "Denied in Full Disk Access — enable in System Settings".to_string(),
                ),
                None => (
                    PermissionStatus::PromptOnRequest,
                    "No protected macOS targets found to verify; open System Settings to confirm"
                        .to_string(),
                ),
            }
        };

        PermissionEntry {
            id: PermissionId::FullDiskAccess,
            requirement: PermissionId::FullDiskAccess.requirement(),
            status,
            detail,
            settings_url: Some(MACOS_SETTINGS_FULL_DISK_ACCESS),
            can_grant: true,
        }
    } else {
        PermissionEntry {
            id: PermissionId::FullDiskAccess,
            requirement: PermissionId::FullDiskAccess.requirement(),
            status: PermissionStatus::NotRequired,
            detail: "macOS TCC only — standard OS permissions apply".to_string(),
            settings_url: None,
            can_grant: false,
        }
    };

    // User Folders (`Desktop`, `Documents`, `Downloads`):
    // - On Linux/Windows or when FDA is already granted or `probe_folders` is requested, run `probe_dir`.
    // - Otherwise on macOS without FDA, check non-prompting existence (`path_exists`) + optional TCC.db hint.
    let should_probe_user_folders = !is_macos || fda_granted || probe_folders;
    let folders_entry = if should_probe_user_folders {
        let mut ok = Vec::new();
        let mut denied = Vec::new();
        for name in ["Desktop", "Documents", "Downloads"] {
            let dir = paths.home.join(name);
            match probe.probe_dir(&dir) {
                PathProbeOutcome::Accessible => ok.push(name),
                PathProbeOutcome::PermissionDenied => denied.push(name),
                PathProbeOutcome::NotPresent => {}
            }
        }
        if !denied.is_empty() {
            PermissionEntry {
                id: PermissionId::UserFolders,
                requirement: PermissionId::UserFolders.requirement(),
                status: PermissionStatus::ActionRequired,
                detail: format!(
                    "Denied: {} (allow in System Settings -> Files & Folders)",
                    denied.join(", ")
                ),
                settings_url: is_macos.then_some(MACOS_SETTINGS_FILES_AND_FOLDERS),
                can_grant: true,
            }
        } else if !ok.is_empty() {
            PermissionEntry {
                id: PermissionId::UserFolders,
                requirement: PermissionId::UserFolders.requirement(),
                status: PermissionStatus::Granted,
                detail: format!("Accessible: {}", ok.join(", ")),
                settings_url: is_macos.then_some(MACOS_SETTINGS_FILES_AND_FOLDERS),
                can_grant: true,
            }
        } else {
            PermissionEntry {
                id: PermissionId::UserFolders,
                requirement: PermissionId::UserFolders.requirement(),
                status: PermissionStatus::Granted,
                detail: "Standard personal folders verified".to_string(),
                settings_url: is_macos.then_some(MACOS_SETTINGS_FILES_AND_FOLDERS),
                can_grant: true,
            }
        }
    } else {
        let mut present = Vec::new();
        let mut preflight_granted = Vec::new();
        let mut preflight_denied = Vec::new();
        for (name, service) in [
            ("Desktop", "kTCCServiceSystemPolicyDesktopFolder"),
            ("Documents", "kTCCServiceSystemPolicyDocumentsFolder"),
            ("Downloads", "kTCCServiceSystemPolicyDownloadsFolder"),
        ] {
            if probe.path_exists(&paths.home.join(name)) {
                present.push(name);
                match probe.macos_tcc_preflight(service) {
                    Some(true) => preflight_granted.push(name),
                    Some(false) => preflight_denied.push(name),
                    None => {}
                }
            }
        }
        let (status, detail) = if !preflight_denied.is_empty() {
            (
                PermissionStatus::ActionRequired,
                format!(
                    "Denied: {} (allow in System Settings -> Files & Folders)",
                    preflight_denied.join(", ")
                ),
            )
        } else if !present.is_empty() && preflight_granted.len() == present.len() {
            (
                PermissionStatus::Granted,
                format!("Allowed in macOS TCC: {}", preflight_granted.join(", ")),
            )
        } else if present.is_empty() {
            (
                PermissionStatus::PromptOnRequest,
                "Click Grant Folders to verify personal folder access".to_string(),
            )
        } else {
            (
                PermissionStatus::PromptOnRequest,
                format!(
                    "Click Grant Folders or Grant All to prompt: {}",
                    present.join(", ")
                ),
            )
        };
        PermissionEntry {
            id: PermissionId::UserFolders,
            requirement: PermissionId::UserFolders.requirement(),
            status,
            detail,
            settings_url: Some(MACOS_SETTINGS_FILES_AND_FOLDERS),
            can_grant: true,
        }
    };

    let system_tcc_db = Path::new(MACOS_SYSTEM_TCC_DB);
    let user_tcc_readable =
        fda_granted || probe.probe_file_read(&tcc_db) == PathProbeOutcome::Accessible;
    let system_tcc_readable = probe.probe_file_read(system_tcc_db) == PathProbeOutcome::Accessible;

    let query_macos_service = |service: &str| -> Option<bool> {
        if let Some(preflight) = probe.macos_tcc_preflight(service) {
            return Some(preflight);
        }
        if user_tcc_readable
            && let Some(allowed) = probe.query_macos_tcc_client_allowed(&tcc_db, service)
        {
            return Some(allowed);
        }
        if system_tcc_readable
            && let Some(allowed) = probe.query_macos_tcc_client_allowed(system_tcc_db, service)
        {
            return Some(allowed);
        }
        None
    };

    // App Management (macOS 13+ TCC `kTCCServiceSystemPolicyAppBundles`)
    let app_mgmt_entry = if is_macos {
        let tcc_allowed = query_macos_service("kTCCServiceSystemPolicyAppBundles");
        let (status, detail) = if profile.privilege == PrivilegeLevel::Root {
            (
                PermissionStatus::Granted,
                "Running with root privileges".to_string(),
            )
        } else if tcc_allowed == Some(true) {
            (
                PermissionStatus::Granted,
                "Allowed in macOS App Management TCC".to_string(),
            )
        } else if tcc_allowed == Some(false) {
            (
                PermissionStatus::ActionRequired,
                "Denied in App Management — enable in System Settings".to_string(),
            )
        } else {
            (
                PermissionStatus::PromptOnRequest,
                "Grant in System Settings -> App Management (if already enabled, grant Full Disk Access or click Refresh)"
                    .to_string(),
            )
        };
        PermissionEntry {
            id: PermissionId::AppManagement,
            requirement: PermissionId::AppManagement.requirement(),
            status,
            detail,
            settings_url: Some(MACOS_SETTINGS_APP_MANAGEMENT),
            can_grant: true,
        }
    } else {
        PermissionEntry {
            id: PermissionId::AppManagement,
            requirement: PermissionId::AppManagement.requirement(),
            status: PermissionStatus::NotRequired,
            detail: "macOS App Management TCC only".to_string(),
            settings_url: None,
            can_grant: false,
        }
    };

    // Removable & External Volumes
    let volumes_entry = if is_macos {
        let tcc_allowed = query_macos_service("kTCCServiceSystemPolicyRemovableVolumes");
        let (status, detail) = if tcc_allowed == Some(true) || fda_granted {
            (
                PermissionStatus::Granted,
                "External /Volumes access ready".to_string(),
            )
        } else if tcc_allowed == Some(false) {
            (
                PermissionStatus::ActionRequired,
                "Denied for removable volumes — allow in System Settings".to_string(),
            )
        } else if probe_folders {
            let vol_root = Path::new("/Volumes");
            match probe.probe_dir(vol_root) {
                PathProbeOutcome::PermissionDenied => (
                    PermissionStatus::ActionRequired,
                    "Blocked opening /Volumes — allow in System Settings".to_string(),
                ),
                PathProbeOutcome::Accessible | PathProbeOutcome::NotPresent => (
                    PermissionStatus::Granted,
                    "/Volumes directory readable (external mounts prompt on first access)"
                        .to_string(),
                ),
            }
        } else {
            (
                PermissionStatus::PromptOnRequest,
                "Click Grant Access or Grant All to verify external /Volumes access".to_string(),
            )
        };
        PermissionEntry {
            id: PermissionId::RemovableVolumes,
            requirement: PermissionId::RemovableVolumes.requirement(),
            status,
            detail,
            settings_url: Some(MACOS_SETTINGS_FILES_AND_FOLDERS),
            can_grant: true,
        }
    } else {
        PermissionEntry {
            id: PermissionId::RemovableVolumes,
            requirement: PermissionId::RemovableVolumes.requirement(),
            status: PermissionStatus::Granted,
            detail: "External mounts follow standard OS permissions".to_string(),
            settings_url: None,
            can_grant: false,
        }
    };

    // Touch ID for sudo
    let tid = probe.touchid_status(profile);
    let touchid_entry = if is_macos {
        let (status, detail) = if tid.enabled {
            (
                PermissionStatus::Granted,
                format!("Active via {}", tid.sudo_local_path.display()),
            )
        } else {
            (
                PermissionStatus::ActionRequired,
                "Disabled — enable Touch ID for quick sudo confirmation".to_string(),
            )
        };
        PermissionEntry {
            id: PermissionId::TouchIdSudo,
            requirement: PermissionId::TouchIdSudo.requirement(),
            status,
            detail,
            settings_url: None,
            can_grant: !tid.enabled,
        }
    } else {
        PermissionEntry {
            id: PermissionId::TouchIdSudo,
            requirement: PermissionId::TouchIdSudo.requirement(),
            status: PermissionStatus::NotRequired,
            detail: "macOS Touch ID PAM only".to_string(),
            settings_url: None,
            can_grant: false,
        }
    };

    // Administrator Elevation
    let elev_ready =
        profile.privilege != PrivilegeLevel::User || profile.preferred_elevation().is_some();
    let admin_entry = PermissionEntry {
        id: PermissionId::AdminElevation,
        requirement: PermissionId::AdminElevation.requirement(),
        status: if elev_ready {
            PermissionStatus::Granted
        } else {
            PermissionStatus::ActionRequired
        },
        detail: elevation_detail_localized(profile, has_passwordless_elevation, lang),
        settings_url: None,
        can_grant: !elev_ready,
    };

    let macos_signing = if is_macos {
        probe.macos_app_signature()
    } else {
        None
    };
    let stale_tcc_likely = is_macos
        && fda_entry.status == PermissionStatus::ActionRequired
        && (probe.query_macos_tcc_client_allowed(&tcc_db, "kTCCServiceSystemPolicyAllFiles")
            == Some(true)
            || macos_signing.as_ref().is_none_or(|sig| {
                matches!(
                    sig.kind,
                    MacosSigningKind::AdHoc { .. } | MacosSigningKind::Unsigned
                )
            }));

    SystemPermissionsSnapshot {
        entries: vec![
            fda_entry,
            folders_entry,
            app_mgmt_entry,
            volumes_entry,
            touchid_entry,
            admin_entry,
        ],
        checked_at_label: Some(chrono::Utc::now().format("%H:%M:%S UTC").to_string()),
        last_action_note: previous_note,
        folders_probed: probe_folders || fda_granted || !is_macos,
        macos_signing,
        stale_tcc_likely,
    }
}

/// Request/Grant a single permission item and return an updated [`SystemPermissionsSnapshot`].
/// Note: `PermissionId::TouchIdSudo` is handled via [`GuiAction::RunTouchId`] by the caller when
/// not yet enabled, while this handles OS probes and System Settings deep-links cleanly.
pub fn grant_single_permission_with<P: PermissionHostProbe>(
    probe: &P,
    profile: &PlatformProfile,
    paths: &StandardPaths,
    has_passwordless_elevation: bool,
    id: PermissionId,
    lang: Language,
) -> SystemPermissionsSnapshot {
    let is_macos = matches!(profile.os, OsKind::MacOs { .. });
    let mut probe_folders = matches!(
        id,
        PermissionId::UserFolders | PermissionId::RemovableVolumes
    );
    let mut snapshot = inspect_system_permissions_with_lang(
        probe,
        profile,
        paths,
        has_passwordless_elevation,
        probe_folders,
        None,
        lang,
    );

    let note = match id {
        PermissionId::FullDiskAccess => {
            if is_macos {
                match probe.open_macos_settings_url(MACOS_SETTINGS_FULL_DISK_ACCESS) {
                    Ok(()) => {
                        Some(tr(lang, "gui.perm.opened_system_settings_privacy_secure").to_string())
                    }
                    Err(err) => Some(err),
                }
            } else {
                Some("Full Disk Access is only required on macOS.".to_string())
            }
        }
        PermissionId::UserFolders => {
            probe_folders = true;
            let status = snapshot.entry(PermissionId::UserFolders).map(|e| e.status);
            if is_macos && status == Some(PermissionStatus::ActionRequired) {
                let open_res = probe.open_macos_settings_url(MACOS_SETTINGS_FILES_AND_FOLDERS);
                match open_res {
                    Ok(()) => Some(tr(lang, "gui.perm.one_or_more_personal_folders").to_string()),
                    Err(err) => Some(err),
                }
            } else {
                Some(tr(lang, "gui.perm.verified_access_to_desktop_documents").to_string())
            }
        }
        PermissionId::AppManagement => {
            if is_macos {
                match probe.open_macos_settings_url(MACOS_SETTINGS_APP_MANAGEMENT) {
                    Ok(()) => Some(
                        tr(lang, "gui.perm.opened_system_settings_privacy_secure_2").to_string(),
                    ),
                    Err(err) => Some(err),
                }
            } else {
                Some("App Management TCC is only required on macOS.".to_string())
            }
        }
        PermissionId::RemovableVolumes => {
            if is_macos {
                let need_settings = snapshot
                    .entry(PermissionId::RemovableVolumes)
                    .is_some_and(|e| e.status != PermissionStatus::Granted);
                if need_settings
                    && let Err(err) =
                        probe.open_macos_settings_url(MACOS_SETTINGS_FILES_AND_FOLDERS)
                {
                    snapshot.last_action_note = Some(err);
                    return snapshot;
                }
                Some(tr(lang, "gui.perm.checked_removable_volumes_allow_broo").to_string())
            } else {
                Some("Removable volume permissions are managed natively by the OS.".to_string())
            }
        }
        PermissionId::TouchIdSudo => {
            Some(tr(lang, "gui.perm.touch_id_sudo_status_refreshed").to_string())
        }
        PermissionId::AdminElevation => {
            let msg = elevation_detail_localized(profile, has_passwordless_elevation, lang);
            Some(msg)
        }
    };

    let _ = probe_folders;
    snapshot.last_action_note = note;
    snapshot
}

/// Requests all missing permissions in one sweep:
/// 1. Probes personal folders & removable volumes to trigger native OS Allow prompts immediately.
/// 2. Re-evaluates all permission states.
/// 3. Opens the highest-priority remaining macOS System Settings Privacy pane (Full Disk Access ->
///    Files & Folders -> App Management) once, and summarizes any remaining manual toggles.
pub fn grant_all_missing_permissions_with<P: PermissionHostProbe>(
    probe: &P,
    profile: &PlatformProfile,
    paths: &StandardPaths,
    has_passwordless_elevation: bool,
    lang: Language,
) -> SystemPermissionsSnapshot {
    let is_macos = matches!(profile.os, OsKind::MacOs { .. });
    let mut snapshot = inspect_system_permissions_with_lang(
        probe,
        profile,
        paths,
        has_passwordless_elevation,
        true,
        None,
        lang,
    );

    if !is_macos {
        snapshot.last_action_note = Some(tr_args(
            lang,
            "gui.perm.verified_all_permissions_ready",
            &[
                &snapshot.granted_count().to_string(),
                &snapshot.applicable_count().to_string(),
            ],
        ));
        return snapshot;
    }

    let fda_missing = snapshot
        .entry(PermissionId::FullDiskAccess)
        .is_some_and(|e| e.status.is_actionable());
    let folders_denied = snapshot
        .entry(PermissionId::UserFolders)
        .is_some_and(|e| e.status == PermissionStatus::ActionRequired);
    let app_mgmt_missing = snapshot
        .entry(PermissionId::AppManagement)
        .is_some_and(|e| e.status.is_actionable());

    let primary_url = if fda_missing {
        Some((
            MACOS_SETTINGS_FULL_DISK_ACCESS,
            tr(lang, "gui.perm.full_disk_access"),
        ))
    } else if folders_denied {
        Some((
            MACOS_SETTINGS_FILES_AND_FOLDERS,
            tr(lang, "gui.perm.files_folders"),
        ))
    } else if app_mgmt_missing {
        Some((
            MACOS_SETTINGS_APP_MANAGEMENT,
            tr(lang, "gui.perm.app_management"),
        ))
    } else {
        None
    };

    let mut remaining_labels: Vec<&str> = Vec::new();
    if fda_missing {
        remaining_labels.push(PermissionId::FullDiskAccess.title(lang));
    }
    if folders_denied {
        remaining_labels.push(PermissionId::UserFolders.title(lang));
    }
    if app_mgmt_missing {
        remaining_labels.push(PermissionId::AppManagement.title(lang));
    }

    snapshot.last_action_note = if let Some((url, opened_label)) = primary_url {
        match probe.open_macos_settings_url(url) {
            Ok(()) => Some(
                tr_args(
                    lang,
                    "gui.perm.prompted_folder_access_and_opened",
                    &[&remaining_labels.join(", ")],
                )
                .replace("{opened_label}", opened_label),
            ),
            Err(err) => Some(err),
        }
    } else {
        Some(tr_args(
            lang,
            "gui.perm.all_required_macos_permissions_are",
            &[
                &snapshot.granted_count().to_string(),
                &snapshot.applicable_count().to_string(),
            ],
        ))
    };

    snapshot
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    use broomie_core::platform::{ElevationTool, LinuxDistro};

    use super::*;

    struct MockProbe {
        dirs: BTreeMap<PathBuf, PathProbeOutcome>,
        files: BTreeMap<PathBuf, PathProbeOutcome>,
        existing: BTreeSet<PathBuf>,
        touchid_enabled: bool,
        tcc_preflight: BTreeMap<String, bool>,
        tcc_allowed: BTreeMap<(PathBuf, String), bool>,
        opened_urls: RefCell<Vec<String>>,
        probed_dirs: RefCell<Vec<PathBuf>>,
    }

    impl MockProbe {
        fn new() -> Self {
            Self {
                dirs: BTreeMap::new(),
                files: BTreeMap::new(),
                existing: BTreeSet::new(),
                touchid_enabled: false,
                tcc_preflight: BTreeMap::new(),
                tcc_allowed: BTreeMap::new(),
                opened_urls: RefCell::new(Vec::new()),
                probed_dirs: RefCell::new(Vec::new()),
            }
        }
    }

    impl PermissionHostProbe for MockProbe {
        fn probe_dir(&self, path: &Path) -> PathProbeOutcome {
            self.probed_dirs.borrow_mut().push(path.to_path_buf());
            self.dirs
                .get(path)
                .copied()
                .unwrap_or(PathProbeOutcome::NotPresent)
        }

        fn probe_file_read(&self, path: &Path) -> PathProbeOutcome {
            self.files
                .get(path)
                .copied()
                .unwrap_or(PathProbeOutcome::NotPresent)
        }

        fn path_exists(&self, path: &Path) -> bool {
            self.existing.contains(path) || self.dirs.contains_key(path)
        }

        fn touchid_status(&self, profile: &PlatformProfile) -> TouchIdStatus {
            TouchIdStatus {
                supported_os: matches!(profile.os, OsKind::MacOs { .. }),
                enabled: self.touchid_enabled,
                legacy_sudo_has_tid: false,
                sudo_local_path: PathBuf::from("/etc/pam.d/sudo_local"),
            }
        }

        fn macos_tcc_preflight(&self, service: &str) -> Option<bool> {
            self.tcc_preflight.get(service).copied()
        }

        fn query_macos_tcc_client_allowed(&self, tcc_db: &Path, service: &str) -> Option<bool> {
            self.tcc_allowed
                .get(&(tcc_db.to_path_buf(), service.to_string()))
                .copied()
        }

        fn open_macos_settings_url(&self, url: &str) -> Result<(), String> {
            self.opened_urls.borrow_mut().push(url.to_string());
            Ok(())
        }
    }

    fn macos_profile() -> PlatformProfile {
        PlatformProfile {
            os: OsKind::MacOs {
                version: "27.2".to_string(),
            },
            arch: "aarch64".to_string(),
            hostname: "macbook".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: Some("Aqua".to_string()),
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: vec![ElevationTool::Osascript, ElevationTool::Sudo],
        }
    }

    fn linux_profile() -> PlatformProfile {
        PlatformProfile {
            os: OsKind::Linux(LinuxDistro::Arch),
            arch: "x86_64".to_string(),
            hostname: "archbox".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: Some("Hyprland".to_string()),
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: vec![ElevationTool::Pkexec, ElevationTool::Sudo],
        }
    }

    #[test]
    fn macos_passive_inspect_does_not_probe_user_folders_before_user_clicks_grant() {
        let home = PathBuf::from("/Users/alice");
        let paths = StandardPaths::for_home(home.clone());
        let profile = macos_profile();

        let mut probe = MockProbe::new();
        probe
            .dirs
            .insert(home.join(".Trash"), PathProbeOutcome::PermissionDenied);
        probe
            .dirs
            .insert(home.join("Desktop"), PathProbeOutcome::Accessible);
        probe
            .dirs
            .insert(home.join("Documents"), PathProbeOutcome::Accessible);
        probe
            .dirs
            .insert(home.join("Downloads"), PathProbeOutcome::Accessible);

        let snap = inspect_system_permissions_with(&probe, &profile, &paths, false, false, None);
        assert_eq!(
            snap.entry(PermissionId::FullDiskAccess).map(|e| e.status),
            Some(PermissionStatus::ActionRequired)
        );
        assert_eq!(
            snap.entry(PermissionId::UserFolders).map(|e| e.status),
            Some(PermissionStatus::PromptOnRequest)
        );
        assert!(
            !probe
                .probed_dirs
                .borrow()
                .iter()
                .any(|p| p == &home.join("Desktop")),
            "passive inspect must not trigger Desktop TCC dialog before user requests it"
        );
        assert_eq!(snap.missing_required_count(), 2);
        assert!(!snap.all_required_granted());
    }

    #[test]
    fn macos_grant_all_probes_folders_and_opens_highest_priority_missing_settings_pane() {
        let home = PathBuf::from("/Users/alice");
        let paths = StandardPaths::for_home(home.clone());
        let profile = macos_profile();

        let mut probe = MockProbe::new();
        probe
            .dirs
            .insert(home.join(".Trash"), PathProbeOutcome::PermissionDenied);
        probe
            .dirs
            .insert(home.join("Desktop"), PathProbeOutcome::Accessible);
        probe
            .dirs
            .insert(home.join("Documents"), PathProbeOutcome::Accessible);
        probe
            .dirs
            .insert(home.join("Downloads"), PathProbeOutcome::Accessible);

        let snap =
            grant_all_missing_permissions_with(&probe, &profile, &paths, false, Language::En);
        assert_eq!(
            snap.entry(PermissionId::UserFolders).map(|e| e.status),
            Some(PermissionStatus::Granted)
        );
        assert_eq!(
            snap.entry(PermissionId::FullDiskAccess).map(|e| e.status),
            Some(PermissionStatus::ActionRequired)
        );
        assert_eq!(
            probe.opened_urls.borrow().as_slice(),
            &[MACOS_SETTINGS_FULL_DISK_ACCESS.to_string()]
        );
        assert!(
            snap.last_action_note
                .as_deref()
                .is_some_and(|n| n.contains("Full Disk Access"))
        );
    }

    #[test]
    fn macos_all_granted_reads_tcc_and_requires_zero_settings_launches() {
        let home = PathBuf::from("/Users/alice");
        let paths = StandardPaths::for_home(home.clone());
        let profile = macos_profile();

        let mut probe = MockProbe::new();
        probe
            .dirs
            .insert(home.join(".Trash"), PathProbeOutcome::Accessible);
        let user_tcc_db = home.join("Library/Application Support/com.apple.TCC/TCC.db");
        probe
            .files
            .insert(user_tcc_db.clone(), PathProbeOutcome::Accessible);
        probe
            .dirs
            .insert(home.join("Desktop"), PathProbeOutcome::Accessible);
        probe
            .dirs
            .insert(home.join("Documents"), PathProbeOutcome::Accessible);
        probe
            .dirs
            .insert(home.join("Downloads"), PathProbeOutcome::Accessible);
        probe.tcc_allowed.insert(
            (
                user_tcc_db.clone(),
                "kTCCServiceSystemPolicyAppBundles".to_string(),
            ),
            true,
        );
        probe.tcc_allowed.insert(
            (
                user_tcc_db,
                "kTCCServiceSystemPolicyRemovableVolumes".to_string(),
            ),
            true,
        );
        probe.touchid_enabled = true;

        let snap = grant_all_missing_permissions_with(&probe, &profile, &paths, true, Language::Vi);
        assert!(snap.all_required_granted());
        assert_eq!(snap.missing_actionable_count(), 0);
        assert_eq!(snap.granted_count(), 6);
        assert_eq!(snap.applicable_count(), 6);
        assert!(probe.opened_urls.borrow().is_empty());
        assert!(
            snap.last_action_note
                .as_deref()
                .is_some_and(|n| n.contains("6/6"))
        );
    }

    #[test]
    fn macos_denied_folder_grant_opens_files_and_folders_pane() {
        let home = PathBuf::from("/Users/alice");
        let paths = StandardPaths::for_home(home.clone());
        let profile = macos_profile();

        let mut probe = MockProbe::new();
        probe
            .dirs
            .insert(home.join(".Trash"), PathProbeOutcome::PermissionDenied);
        probe
            .dirs
            .insert(home.join("Desktop"), PathProbeOutcome::PermissionDenied);
        probe
            .dirs
            .insert(home.join("Documents"), PathProbeOutcome::Accessible);

        let snap = grant_single_permission_with(
            &probe,
            &profile,
            &paths,
            false,
            PermissionId::UserFolders,
            Language::En,
        );
        assert_eq!(
            snap.entry(PermissionId::UserFolders).map(|e| e.status),
            Some(PermissionStatus::ActionRequired)
        );
        assert_eq!(
            probe.opened_urls.borrow().as_slice(),
            &[MACOS_SETTINGS_FILES_AND_FOLDERS.to_string()]
        );
    }

    #[test]
    fn linux_marks_macos_tcc_items_not_required_and_reports_readiness() {
        let home = PathBuf::from("/home/alice");
        let paths = StandardPaths::for_home(home.clone());
        let profile = linux_profile();

        let mut probe = MockProbe::new();
        probe
            .dirs
            .insert(home.join("Desktop"), PathProbeOutcome::Accessible);
        probe
            .dirs
            .insert(home.join("Downloads"), PathProbeOutcome::Accessible);

        let snap = inspect_system_permissions_with(&probe, &profile, &paths, false, false, None);
        assert_eq!(
            snap.entry(PermissionId::FullDiskAccess).map(|e| e.status),
            Some(PermissionStatus::NotRequired)
        );
        assert_eq!(
            snap.entry(PermissionId::AppManagement).map(|e| e.status),
            Some(PermissionStatus::NotRequired)
        );
        assert_eq!(
            snap.entry(PermissionId::TouchIdSudo).map(|e| e.status),
            Some(PermissionStatus::NotRequired)
        );
        assert_eq!(
            snap.entry(PermissionId::UserFolders).map(|e| e.status),
            Some(PermissionStatus::Granted)
        );
        assert_eq!(
            snap.entry(PermissionId::AdminElevation).map(|e| e.status),
            Some(PermissionStatus::Granted)
        );
        assert!(snap.all_required_granted());
    }

    #[test]
    fn parse_tcc_allowed_rows_handles_granted_and_denied() {
        assert_eq!(parse_tcc_allowed_rows("dev.broomie.app|2\n"), Some(true));
        assert_eq!(parse_tcc_allowed_rows("dev.broomie.app|0\n"), Some(false));
        assert_eq!(parse_tcc_allowed_rows(""), None);
    }

    #[test]
    fn macos_app_management_granted_via_preflight_without_full_disk_access() {
        let home = PathBuf::from("/Users/alice");
        let paths = StandardPaths::for_home(home.clone());
        let profile = macos_profile();

        let mut probe = MockProbe::new();
        probe
            .dirs
            .insert(home.join(".Trash"), PathProbeOutcome::PermissionDenied);
        probe.files.insert(
            home.join("Library/Application Support/com.apple.TCC/TCC.db"),
            PathProbeOutcome::PermissionDenied,
        );
        probe
            .tcc_preflight
            .insert("kTCCServiceSystemPolicyAppBundles".to_string(), true);

        let snap = inspect_system_permissions_with(&probe, &profile, &paths, false, false, None);
        assert_eq!(
            snap.entry(PermissionId::FullDiskAccess).map(|e| e.status),
            Some(PermissionStatus::ActionRequired)
        );
        assert_eq!(
            snap.entry(PermissionId::AppManagement).map(|e| e.status),
            Some(PermissionStatus::Granted)
        );
    }

    #[test]
    fn macos_app_management_denied_via_preflight_without_full_disk_access() {
        let home = PathBuf::from("/Users/alice");
        let paths = StandardPaths::for_home(home.clone());
        let profile = macos_profile();

        let mut probe = MockProbe::new();
        probe
            .dirs
            .insert(home.join(".Trash"), PathProbeOutcome::PermissionDenied);
        probe
            .tcc_preflight
            .insert("kTCCServiceSystemPolicyAppBundles".to_string(), false);

        let snap = inspect_system_permissions_with(&probe, &profile, &paths, false, false, None);
        assert_eq!(
            snap.entry(PermissionId::AppManagement).map(|e| e.status),
            Some(PermissionStatus::ActionRequired)
        );
    }

    #[test]
    fn macos_app_management_falls_back_to_system_tcc_db() {
        let home = PathBuf::from("/Users/alice");
        let paths = StandardPaths::for_home(home.clone());
        let profile = macos_profile();

        let mut probe = MockProbe::new();
        probe
            .dirs
            .insert(home.join(".Trash"), PathProbeOutcome::Accessible);
        let sys_tcc = PathBuf::from(MACOS_SYSTEM_TCC_DB);
        probe
            .files
            .insert(sys_tcc.clone(), PathProbeOutcome::Accessible);
        probe.tcc_allowed.insert(
            (sys_tcc, "kTCCServiceSystemPolicyAppBundles".to_string()),
            true,
        );

        let snap = inspect_system_permissions_with(&probe, &profile, &paths, false, false, None);
        assert_eq!(
            snap.entry(PermissionId::AppManagement).map(|e| e.status),
            Some(PermissionStatus::Granted)
        );
    }

    #[test]
    fn macos_fda_uses_preflight_when_targets_not_present() {
        let home = PathBuf::from("/Users/alice");
        let paths = StandardPaths::for_home(home);
        let profile = macos_profile();

        let mut probe = MockProbe::new();
        probe
            .tcc_preflight
            .insert("kTCCServiceSystemPolicyAllFiles".to_string(), true);

        let snap = inspect_system_permissions_with(&probe, &profile, &paths, false, false, None);
        assert_eq!(
            snap.entry(PermissionId::FullDiskAccess).map(|e| e.status),
            Some(PermissionStatus::Granted)
        );
    }

    #[test]
    fn macos_passive_folders_use_preflight_without_triggering_dir_probes() {
        let home = PathBuf::from("/Users/alice");
        let paths = StandardPaths::for_home(home.clone());
        let profile = macos_profile();

        let mut probe = MockProbe::new();
        probe
            .dirs
            .insert(home.join(".Trash"), PathProbeOutcome::PermissionDenied);
        probe.existing.insert(home.join("Desktop"));
        probe.existing.insert(home.join("Downloads"));
        probe
            .tcc_preflight
            .insert("kTCCServiceSystemPolicyDesktopFolder".to_string(), true);
        probe
            .tcc_preflight
            .insert("kTCCServiceSystemPolicyDownloadsFolder".to_string(), true);

        let snap = inspect_system_permissions_with(&probe, &profile, &paths, false, false, None);
        assert_eq!(
            snap.entry(PermissionId::FullDiskAccess).map(|e| e.status),
            Some(PermissionStatus::ActionRequired)
        );
        assert_eq!(
            snap.entry(PermissionId::UserFolders).map(|e| e.status),
            Some(PermissionStatus::Granted)
        );
        assert!(
            !probe
                .probed_dirs
                .borrow()
                .iter()
                .any(|p| p == &home.join("Desktop")),
            "preflight-confirmed UserFolders must not call read_dir on passive inspect"
        );
    }

    #[test]
    fn parse_tcc_allowed_rows_for_clients_prioritizes_exact_and_filters_unrelated() {
        let rows = "\
com.example.other|2
/tmp/old-broomie-cli|0
dev.broomie.app|2
";
        assert_eq!(
            parse_tcc_allowed_rows_for_clients(rows, &["dev.broomie.app"]),
            Some(true)
        );

        let denied_exact = "dev.broomie.app|0\ncom.example.broomie.helper|2\n";
        assert_eq!(
            parse_tcc_allowed_rows_for_clients(denied_exact, &["dev.broomie.app"]),
            Some(false)
        );

        let fallback_allowed = "/Applications/Broomie.app/Contents/MacOS/broomie-gui|2\n";
        assert_eq!(
            parse_tcc_allowed_rows_for_clients(fallback_allowed, &["dev.broomie.app"]),
            Some(true)
        );

        let unrelated_only = "com.apple.Terminal|2\n";
        assert_eq!(
            parse_tcc_allowed_rows_for_clients(unrelated_only, &["dev.broomie.app"]),
            None
        );

        assert_eq!(
            sqlite_immutable_uri(Path::new(
                "/Users/alice/Library/Application Support/com.apple.TCC/TCC.db"
            )),
            "file:///Users/alice/Library/Application%20Support/com.apple.TCC/TCC.db?immutable=1"
        );
    }
}
