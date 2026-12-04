//! Cross-platform permission readiness model, live probing, and Grant/Request orchestration
//! for the dedicated Settings -> Permissions tab.

use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::Path;
use std::time::Duration;

use broomie_core::platform::{
    OsKind, PlatformProfile, PrivilegeLevel, StandardPaths, run_command_bounded_os,
};
use broomie_core::{Language, TouchIdStatus, inspect_touchid_status};

/// macOS System Settings Privacy & Security deep-links.
pub const MACOS_SETTINGS_FULL_DISK_ACCESS: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";
pub const MACOS_SETTINGS_FILES_AND_FOLDERS: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_FilesAndFolders";
pub const MACOS_SETTINGS_APP_MANAGEMENT: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_AppBundles";

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const PROBE_MAX_BYTES: usize = 512 * 1024;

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
    pub const fn title(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::FullDiskAccess, Language::En) => "Full Disk Access",
            (Self::FullDiskAccess, Language::Vi) => "Truy cập toàn bộ ổ đĩa (Full Disk Access)",
            (Self::UserFolders, Language::En) => "Files & Folders (Desktop, Documents, Downloads)",
            (Self::UserFolders, Language::Vi) => "Tệp & Thư mục (Desktop, Documents, Downloads)",
            (Self::AppManagement, Language::En) => "App Management",
            (Self::AppManagement, Language::Vi) => "Quản lý ứng dụng (App Management)",
            (Self::RemovableVolumes, Language::En) => "Removable & External Volumes",
            (Self::RemovableVolumes, Language::Vi) => "Ổ đĩa rời & Thiết bị gắn ngoài",
            (Self::TouchIdSudo, Language::En) => "Touch ID for Administrator Actions",
            (Self::TouchIdSudo, Language::Vi) => "Touch ID cho tác vụ quản trị (sudo)",
            (Self::AdminElevation, Language::En) => "On-Demand Administrator Elevation",
            (Self::AdminElevation, Language::Vi) => "Nâng quyền quản trị theo từng tác vụ",
        }
    }

    /// Localized explanation of why Broomie needs this permission and which features rely on it.
    #[must_use]
    pub const fn description(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::FullDiskAccess, Language::En) => {
                "Needed on macOS to inspect & restore Trash (~/.Trash), clean Safari caches, audit user TCC permissions, and scan protected app containers."
            }
            (Self::FullDiskAccess, Language::Vi) => {
                "Cần trên macOS để quét & khôi phục Thùng rác (~/.Trash), dọn bộ nhớ đệm Safari, kiểm tra quyền TCC và quét vùng chứa ứng dụng được bảo vệ."
            }
            (Self::UserFolders, Language::En) => {
                "Allows Cleaner, Space Lens, Duplicate Finder, and Recovery Vault to scan your Desktop, Documents, and Downloads folders."
            }
            (Self::UserFolders, Language::Vi) => {
                "Cho phép Dọn dẹp, Space Lens, Tìm tệp trùng và Kho khôi phục quét các thư mục Desktop, Documents và Downloads."
            }
            (Self::AppManagement, Language::En) => {
                "Allows Uninstaller and Universal App Slimmer to update or move app bundles inside /Applications on macOS."
            }
            (Self::AppManagement, Language::Vi) => {
                "Cho phép Trình gỡ cài đặt và Thu gọn ứng dụng cập nhật hoặc chuyển gói ứng dụng trong /Applications trên macOS."
            }
            (Self::RemovableVolumes, Language::En) => {
                "Allows External Volume Cleaner, Space Lens, and Drive Recovery to inspect USB and external drives."
            }
            (Self::RemovableVolumes, Language::Vi) => {
                "Cho phép Dọn ổ ngoài, Space Lens và Khôi phục dữ liệu truy cập ổ USB và ổ cứng gắn ngoài."
            }
            (Self::TouchIdSudo, Language::En) => {
                "Configures pam_tid.so in /etc/pam.d/sudo_local so elevated cleanup and maintenance can authenticate with Touch ID."
            }
            (Self::TouchIdSudo, Language::Vi) => {
                "Cấu hình pam_tid.so trong /etc/pam.d/sudo_local để xác thực tác vụ dọn dẹp nâng quyền bằng Touch ID."
            }
            (Self::AdminElevation, Language::En) => {
                "Broomie stays unprivileged by default and prompts per-action only for system caches, Time Machine snapshots, or OS optimizations."
            }
            (Self::AdminElevation, Language::Vi) => {
                "Broomie chạy quyền thường mặc định và chỉ xin nâng quyền theo từng tác vụ cho bộ nhớ đệm hệ thống, bản chụp Time Machine hoặc tối ưu OS."
            }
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
    pub const fn action_label(self, status: PermissionStatus, lang: Language) -> &'static str {
        match (self, status, lang) {
            (_, PermissionStatus::NotRequired, Language::En) => "Not Needed",
            (_, PermissionStatus::NotRequired, Language::Vi) => "Không cần",
            (Self::FullDiskAccess, PermissionStatus::Granted, Language::En) => "Open Settings",
            (Self::FullDiskAccess, PermissionStatus::Granted, Language::Vi) => "Mở Cài đặt",
            (Self::FullDiskAccess, _, Language::En) => "Grant Access",
            (Self::FullDiskAccess, _, Language::Vi) => "Cấp quyền",
            (Self::UserFolders, PermissionStatus::Granted, Language::En) => "Verify Folders",
            (Self::UserFolders, PermissionStatus::Granted, Language::Vi) => "Kiểm tra lại",
            (Self::UserFolders, _, Language::En) => "Grant Folders",
            (Self::UserFolders, _, Language::Vi) => "Xin quyền thư mục",
            (Self::AppManagement, PermissionStatus::Granted, Language::En) => "Open Settings",
            (Self::AppManagement, PermissionStatus::Granted, Language::Vi) => "Mở Cài đặt",
            (Self::AppManagement, _, Language::En) => "Grant Access",
            (Self::AppManagement, _, Language::Vi) => "Cấp quyền",
            (Self::RemovableVolumes, PermissionStatus::Granted, Language::En) => "Verify Drives",
            (Self::RemovableVolumes, PermissionStatus::Granted, Language::Vi) => "Kiểm tra lại",
            (Self::RemovableVolumes, _, Language::En) => "Grant Access",
            (Self::RemovableVolumes, _, Language::Vi) => "Cấp quyền",
            (Self::TouchIdSudo, PermissionStatus::Granted, Language::En) => "Enabled",
            (Self::TouchIdSudo, PermissionStatus::Granted, Language::Vi) => "Đã bật",
            (Self::TouchIdSudo, _, Language::En) => "Enable Touch ID",
            (Self::TouchIdSudo, _, Language::Vi) => "Bật Touch ID",
            (Self::AdminElevation, PermissionStatus::Granted, Language::En) => "Verified",
            (Self::AdminElevation, PermissionStatus::Granted, Language::Vi) => "Đã sẵn sàng",
            (Self::AdminElevation, _, Language::En) => "Check Tools",
            (Self::AdminElevation, _, Language::Vi) => "Kiểm tra",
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
    pub const fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Required, Language::En) => "Required",
            (Self::Required, Language::Vi) => "Bắt buộc",
            (Self::Recommended, Language::En) => "Recommended",
            (Self::Recommended, Language::Vi) => "Khuyến nghị",
            (Self::Optional, Language::En) => "Optional",
            (Self::Optional, Language::Vi) => "Tùy chọn",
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
    pub const fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Granted, Language::En) => "Granted",
            (Self::Granted, Language::Vi) => "Đã cấp quyền",
            (Self::ActionRequired, Language::En) => "Missing",
            (Self::ActionRequired, Language::Vi) => "Chưa cấp quyền",
            (Self::PromptOnRequest, Language::En) => "Needs Grant",
            (Self::PromptOnRequest, Language::Vi) => "Cần xin quyền",
            (Self::NotRequired, Language::En) => "Not Required",
            (Self::NotRequired, Language::Vi) => "Không yêu cầu",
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
}

impl SystemPermissionsSnapshot {
    /// Zero-I/O baseline snapshot derived strictly from [`PlatformProfile`] and optional [`TouchIdStatus`].
    #[must_use]
    pub fn baseline_for_profile(
        profile: &PlatformProfile,
        touchid: Option<&TouchIdStatus>,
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
                    detail: elevation_detail(profile, false),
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
    fn query_macos_tcc_client_allowed(&self, tcc_db: &Path, service: &str) -> Option<bool>;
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

    fn query_macos_tcc_client_allowed(&self, tcc_db: &Path, service: &str) -> Option<bool> {
        let query = format!(
            "SELECT client, auth_value FROM access WHERE service = '{service}' AND (client LIKE '%broomie%' OR client = 'dev.broomie.app');"
        );
        let args = [
            OsStr::new("-readonly"),
            OsStr::new("-separator"),
            OsStr::new("|"),
            tcc_db.as_os_str(),
            OsStr::new(&query),
        ];
        let out =
            run_command_bounded_os("sqlite3", &args, &[], PROBE_TIMEOUT, PROBE_MAX_BYTES).ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        parse_tcc_allowed_rows(&text)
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
        let norm = auth.trim().to_ascii_lowercase();
        if matches!(norm.as_str(), "2" | "3" | "allowed" | "true") {
            return Some(true);
        }
    }
    saw_row.then_some(false)
}

fn elevation_detail(profile: &PlatformProfile, has_passwordless: bool) -> String {
    if profile.privilege != PrivilegeLevel::User {
        return format!("Running elevated ({:?})", profile.privilege);
    }
    if has_passwordless {
        return "Passwordless sudo/elevation ready".to_string();
    }
    if profile.elevation_tools.is_empty() {
        return "No elevation tool detected (pkexec/sudo/osascript)".to_string();
    }
    let tools: Vec<String> = profile
        .elevation_tools
        .iter()
        .map(|t| format!("{t:?}"))
        .collect();
    format!("Ready on-demand via {}", tools.join(", "))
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
            (
                PermissionStatus::PromptOnRequest,
                "No protected macOS targets found to verify; open System Settings to confirm"
                    .to_string(),
            )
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
        let present: Vec<&str> = ["Desktop", "Documents", "Downloads"]
            .into_iter()
            .filter(|name| probe.path_exists(&paths.home.join(name)))
            .collect();
        let detail = if present.is_empty() {
            "Click Grant Folders to verify personal folder access".to_string()
        } else {
            format!(
                "Click Grant Folders or Grant All to prompt: {}",
                present.join(", ")
            )
        };
        PermissionEntry {
            id: PermissionId::UserFolders,
            requirement: PermissionId::UserFolders.requirement(),
            status: PermissionStatus::PromptOnRequest,
            detail,
            settings_url: Some(MACOS_SETTINGS_FILES_AND_FOLDERS),
            can_grant: true,
        }
    };

    // App Management (macOS 13+ TCC `kTCCServiceSystemPolicyAppBundles`)
    let app_mgmt_entry = if is_macos {
        let tcc_allowed = if fda_granted {
            probe.query_macos_tcc_client_allowed(&tcc_db, "kTCCServiceSystemPolicyAppBundles")
        } else {
            None
        };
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
                "Grant in System Settings -> App Management (needed to uninstall/slim /Applications)"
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
        let tcc_allowed = if fda_granted {
            probe.query_macos_tcc_client_allowed(&tcc_db, "kTCCServiceSystemPolicyRemovableVolumes")
        } else {
            None
        };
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
        detail: elevation_detail(profile, has_passwordless_elevation),
        settings_url: None,
        can_grant: !elev_ready,
    };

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
    let mut snapshot = inspect_system_permissions_with(
        probe,
        profile,
        paths,
        has_passwordless_elevation,
        probe_folders,
        None,
    );

    let note = match id {
        PermissionId::FullDiskAccess => {
            if is_macos {
                match probe.open_macos_settings_url(MACOS_SETTINGS_FULL_DISK_ACCESS) {
                    Ok(()) => match lang {
                        Language::En => Some(
                            "Opened System Settings -> Privacy & Security -> Full Disk Access. Toggle Broomie ON, then quit & reopen Broomie and click Refresh."
                                .to_string(),
                        ),
                        Language::Vi => Some(
                            "Đã mở Cài đặt hệ thống -> Quyền riêng tư & Bảo mật -> Quyền truy cập toàn bộ ổ đĩa. Hãy bật Broomie, sau đó mở lại ứng dụng và nhấn Làm mới."
                                .to_string(),
                        ),
                    },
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
                    Ok(()) => match lang {
                        Language::En => Some(
                            "One or more personal folders were denied; opened System Settings -> Files & Folders so you can allow Broomie."
                                .to_string(),
                        ),
                        Language::Vi => Some(
                            "Một số thư mục cá nhân bị từ chối; đã mở Cài đặt hệ thống -> Tệp & Thư mục để bạn bật quyền cho Broomie."
                                .to_string(),
                        ),
                    },
                    Err(err) => Some(err),
                }
            } else {
                match lang {
                    Language::En => {
                        Some("Verified access to Desktop, Documents, and Downloads.".to_string())
                    }
                    Language::Vi => Some(
                        "Đã kiểm tra quyền truy cập Desktop, Documents và Downloads.".to_string(),
                    ),
                }
            }
        }
        PermissionId::AppManagement => {
            if is_macos {
                match probe.open_macos_settings_url(MACOS_SETTINGS_APP_MANAGEMENT) {
                    Ok(()) => match lang {
                        Language::En => Some(
                            "Opened System Settings -> Privacy & Security -> App Management. Allow Broomie to uninstall or slim apps in /Applications."
                                .to_string(),
                        ),
                        Language::Vi => Some(
                            "Đã mở Cài đặt hệ thống -> Quyền riêng tư & Bảo mật -> Quản lý ứng dụng. Hãy cho phép Broomie gỡ cài đặt hoặc thu gọn ứng dụng."
                                .to_string(),
                        ),
                    },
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
                match lang {
                    Language::En => Some(
                        "Checked Removable Volumes; allow Broomie under Files & Folders in System Settings if external drives are blocked."
                            .to_string(),
                    ),
                    Language::Vi => Some(
                        "Đã kiểm tra quyền ổ đĩa rời; nếu ổ ngoài bị chặn, hãy bật Broomie trong Tệp & Thư mục của Cài đặt hệ thống."
                            .to_string(),
                    ),
                }
            } else {
                Some("Removable volume permissions are managed natively by the OS.".to_string())
            }
        }
        PermissionId::TouchIdSudo => match lang {
            Language::En => Some("Touch ID sudo status refreshed.".to_string()),
            Language::Vi => Some("Đã cập nhật trạng thái Touch ID sudo.".to_string()),
        },
        PermissionId::AdminElevation => {
            let msg = elevation_detail(profile, has_passwordless_elevation);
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
    let mut snapshot = inspect_system_permissions_with(
        probe,
        profile,
        paths,
        has_passwordless_elevation,
        true,
        None,
    );

    if !is_macos {
        snapshot.last_action_note = Some(match lang {
            Language::En => format!(
                "Verified all permissions ({}/{} ready).",
                snapshot.granted_count(),
                snapshot.applicable_count()
            ),
            Language::Vi => format!(
                "Đã kiểm tra toàn bộ quyền ({}/{} sẵn sàng).",
                snapshot.granted_count(),
                snapshot.applicable_count()
            ),
        });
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
            match lang {
                Language::En => "Full Disk Access",
                Language::Vi => "Truy cập toàn bộ ổ đĩa (Full Disk Access)",
            },
        ))
    } else if folders_denied {
        Some((
            MACOS_SETTINGS_FILES_AND_FOLDERS,
            match lang {
                Language::En => "Files & Folders",
                Language::Vi => "Tệp & Thư mục (Files & Folders)",
            },
        ))
    } else if app_mgmt_missing {
        Some((
            MACOS_SETTINGS_APP_MANAGEMENT,
            match lang {
                Language::En => "App Management",
                Language::Vi => "Quản lý ứng dụng (App Management)",
            },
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
            Ok(()) => Some(match lang {
                Language::En => format!(
                    "Prompted folder access and opened System Settings -> {opened_label}. Toggle Broomie ON for: {}. Then reopen Broomie and click Refresh.",
                    remaining_labels.join(", ")
                ),
                Language::Vi => format!(
                    "Đã kiểm tra hộp thoại thư mục và mở Cài đặt hệ thống -> {opened_label}. Hãy bật Broomie cho: {}. Sau đó mở lại ứng dụng và nhấn Làm mới.",
                    remaining_labels.join(", ")
                ),
            }),
            Err(err) => Some(err),
        }
    } else {
        Some(match lang {
            Language::En => format!(
                "All required macOS permissions are granted ({}/{} ready).",
                snapshot.granted_count(),
                snapshot.applicable_count()
            ),
            Language::Vi => format!(
                "Tất cả quyền macOS cần thiết đã được cấp ({}/{} sẵn sàng).",
                snapshot.granted_count(),
                snapshot.applicable_count()
            ),
        })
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
        tcc_allowed: BTreeMap<String, bool>,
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

        fn query_macos_tcc_client_allowed(&self, _tcc_db: &Path, service: &str) -> Option<bool> {
            self.tcc_allowed.get(service).copied()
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
        probe.files.insert(
            home.join("Library/Application Support/com.apple.TCC/TCC.db"),
            PathProbeOutcome::Accessible,
        );
        probe
            .dirs
            .insert(home.join("Desktop"), PathProbeOutcome::Accessible);
        probe
            .dirs
            .insert(home.join("Documents"), PathProbeOutcome::Accessible);
        probe
            .dirs
            .insert(home.join("Downloads"), PathProbeOutcome::Accessible);
        probe
            .tcc_allowed
            .insert("kTCCServiceSystemPolicyAppBundles".to_string(), true);
        probe
            .tcc_allowed
            .insert("kTCCServiceSystemPolicyRemovableVolumes".to_string(), true);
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
}
