//! Cross-platform OS permission checklist, read-only probing, and macOS/Windows/Linux
//! readiness diagnostics shared across CLI, TUI, GUI, and MCP.

use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::detect::{ElevationTool, OsKind, PlatformProfile, PrivilegeLevel};
use crate::i18n::Language;
use crate::paths::StandardPaths;

/// macOS System Settings Privacy & Security deep-links.
pub const MACOS_SETTINGS_FULL_DISK_ACCESS: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";
pub const MACOS_SETTINGS_FILES_AND_FOLDERS: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_FilesAndFolders";
pub const MACOS_SETTINGS_APP_MANAGEMENT: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_AppBundles";
pub const MACOS_SETTINGS_AUTOMATION: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_Automation";
pub const MACOS_SETTINGS_ACCESSIBILITY: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility";

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const PROBE_MAX_BYTES: usize = 512 * 1024;
const MACOS_BUNDLE_ID: &str = "dev.broomie.app";
const MACOS_SYSTEM_TCC_DB: &str = "/Library/Application Support/com.apple.TCC/TCC.db";

/// Stable identifier for every OS permission / capability surfaced by `Tools -> Permissions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PermissionId {
    /// macOS Full Disk Access (`~/.Trash`, `~/Library/Safari`, `TCC.db`, protected containers).
    FullDiskAccess,
    /// Personal folders (`~/Desktop`, `~/Documents`, `~/Downloads`).
    UserFolders,
    /// macOS App Management (`/Applications` bundle modification, uninstaller, app slimmer).
    AppManagement,
    /// External / removable drives (`/Volumes` on macOS, removable mounts elsewhere).
    RemovableVolumes,
    /// macOS Automation / AppleEvents (`System Events` / graceful `.app` quit).
    Automation,
    /// macOS Accessibility (`AXIsProcessTrusted` / UI window & assistive inspection).
    Accessibility,
    /// Touch ID PAM integration (`/etc/pam.d/sudo_local`) on macOS.
    TouchIdSudo,
    /// Persistent macOS code signature preserving TCC grants across updates.
    CodeSigning,
    /// Opt-in minimal-privilege `broomie-helper` daemon/service across Linux, macOS, and Windows.
    HelperService,
    /// On-demand per-action administrator elevation (`pkexec`, `sudo`, `osascript`, UAC).
    AdminElevation,
    /// Windows `SeBackupPrivilege` token capability for protected read/recovery inspection.
    WindowsBackupPrivilege,
    /// Windows raw volume / VSS shadow-copy access capability.
    WindowsRawDiskAccess,
}

impl PermissionId {
    /// Canonical display order covering the full 3-OS superset.
    pub const ALL: [Self; 12] = [
        Self::FullDiskAccess,
        Self::UserFolders,
        Self::AppManagement,
        Self::RemovableVolumes,
        Self::Automation,
        Self::Accessibility,
        Self::TouchIdSudo,
        Self::CodeSigning,
        Self::HelperService,
        Self::AdminElevation,
        Self::WindowsBackupPrivilege,
        Self::WindowsRawDiskAccess,
    ];

    /// Legacy 6-row core permission subset used by minimal views.
    pub const CORE_UI: [Self; 6] = [
        Self::FullDiskAccess,
        Self::UserFolders,
        Self::AppManagement,
        Self::RemovableVolumes,
        Self::TouchIdSudo,
        Self::AdminElevation,
    ];

    /// Stable key suffix for UI widget keys, CLI output, and tests.
    #[must_use]
    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::FullDiskAccess => "full-disk-access",
            Self::UserFolders => "user-folders",
            Self::AppManagement => "app-management",
            Self::RemovableVolumes => "removable-volumes",
            Self::Automation => "automation",
            Self::Accessibility => "accessibility",
            Self::TouchIdSudo => "touchid-sudo",
            Self::CodeSigning => "code-signing",
            Self::HelperService => "helper-service",
            Self::AdminElevation => "admin-elevation",
            Self::WindowsBackupPrivilege => "windows-backup-privilege",
            Self::WindowsRawDiskAccess => "windows-raw-disk-access",
        }
    }

    /// Returns `true` when this permission applies to `os`.
    #[must_use]
    pub const fn is_applicable_to(self, os: &OsKind) -> bool {
        match os {
            OsKind::MacOs { .. } => !matches!(
                self,
                Self::WindowsBackupPrivilege | Self::WindowsRawDiskAccess
            ),
            OsKind::Windows { .. } => matches!(
                self,
                Self::UserFolders
                    | Self::RemovableVolumes
                    | Self::HelperService
                    | Self::AdminElevation
                    | Self::WindowsBackupPrivilege
                    | Self::WindowsRawDiskAccess
            ),
            OsKind::Linux(_) => matches!(
                self,
                Self::UserFolders
                    | Self::RemovableVolumes
                    | Self::HelperService
                    | Self::AdminElevation
            ),
        }
    }

    /// Localized title for this permission row.
    #[must_use]
    pub fn title(self, lang: Language) -> &'static str {
        match self {
            Self::FullDiskAccess => lang.pick("Full Disk Access", "Truy cập toàn bộ ổ đĩa (FDA)"),
            Self::UserFolders => lang.pick(
                "Files & Folders (Desktop/Documents/Downloads)",
                "Tệp & Thư mục (Desktop/Documents/Downloads)",
            ),
            Self::AppManagement => lang.pick("App Management", "Quản lý ứng dụng (App Management)"),
            Self::RemovableVolumes => lang.pick(
                "Removable & External Volumes",
                "Ổ đĩa rời & Thiết bị gắn ngoài",
            ),
            Self::Automation => lang.pick("Automation (AppleEvents)", "Tự động hóa (AppleEvents)"),
            Self::Accessibility => lang.pick("Accessibility", "Trợ năng (Accessibility)"),
            Self::TouchIdSudo => lang.pick(
                "Touch ID for Administrator Actions",
                "Touch ID cho tác vụ quản trị (sudo)",
            ),
            Self::CodeSigning => lang.pick("Code Signing Identity", "Chứng chỉ ký mã ứng dụng"),
            Self::HelperService => lang.pick(
                "Privileged Helper Service",
                "Dịch vụ Helper đặc quyền tối thiểu",
            ),
            Self::AdminElevation => lang.pick(
                "On-Demand Administrator Elevation",
                "Nâng quyền quản trị theo tác vụ",
            ),
            Self::WindowsBackupPrivilege => lang.pick(
                "Windows Backup Privilege (SeBackupPrivilege)",
                "Quyền sao lưu Windows (SeBackupPrivilege)",
            ),
            Self::WindowsRawDiskAccess => lang.pick(
                "Windows Raw Volume & VSS Access",
                "Truy cập ổ đĩa thô & VSS trên Windows",
            ),
        }
    }

    /// Localized explanation of why Broomie needs this permission and which features rely on it.
    #[must_use]
    pub fn description(self, lang: Language) -> &'static str {
        match self {
            Self::FullDiskAccess => lang.pick(
                "Needed on macOS to inspect/restore ~/.Trash, Safari caches, TCC audit, and protected containers.",
                "Cần trên macOS để quét/khôi phục ~/.Trash, bộ nhớ đệm Safari, kiểm tra TCC và vùng chứa được bảo vệ.",
            ),
            Self::UserFolders => lang.pick(
                "Allows Cleaner, Space Lens, Duplicate Finder, and Vault to access Desktop, Documents, and Downloads.",
                "Cho phép Dọn dẹp, Space Lens, Tìm tệp trùng và Kho khôi phục truy cập Desktop, Documents và Downloads.",
            ),
            Self::AppManagement => lang.pick(
                "Allows Uninstaller and Universal App Slimmer to update or trash bundles in /Applications (macOS).",
                "Cho phép Trình gỡ cài đặt và Thu gọn ứng dụng cập nhật hoặc xóa gói ứng dụng trong /Applications (macOS).",
            ),
            Self::RemovableVolumes => lang.pick(
                "Allows External Volume Cleaner, Space Lens, and Recovery to access removable drives.",
                "Cho phép Dọn ổ ngoài, Space Lens và Khôi phục truy cập ổ đĩa gắn ngoài.",
            ),
            Self::Automation => lang.pick(
                "Allows graceful quit requests for running macOS apps via System Events during cleanup.",
                "Cho phép gửi yêu cầu thoát ứng dụng nhẹ nhàng qua System Events khi dọn dẹp trên macOS.",
            ),
            Self::Accessibility => lang.pick(
                "Optional macOS assistive permission for advanced UI/window inspection.",
                "Quyền Trợ năng tùy chọn trên macOS cho tính năng kiểm tra cửa sổ nâng cao.",
            ),
            Self::TouchIdSudo => lang.pick(
                "Configures pam_tid.so in /etc/pam.d/sudo_local for Touch ID authentication on macOS sudo.",
                "Cấu hình pam_tid.so trong /etc/pam.d/sudo_local để xác thực sudo bằng Touch ID trên macOS.",
            ),
            Self::CodeSigning => lang.pick(
                "Persistent Developer ID or local keychain certificate keeps macOS TCC permissions intact across updates.",
                "Chứng chỉ ký bền vững giúp giữ nguyên quyền TCC trên macOS sau khi cập nhật.",
            ),
            Self::HelperService => lang.pick(
                "Optional opt-in broomie-helper daemon/service for system-wide file lock, safe nice, and sensor telemetry.",
                "Dịch vụ broomie-helper tùy chọn để kiểm tra khóa tệp hệ thống, giảm ưu tiên tiến trình và đọc cảm biến.",
            ),
            Self::AdminElevation => lang.pick(
                "Runs unprivileged by default; requests elevation on demand only for system caches, snapshots, or tuning.",
                "Chạy quyền thường mặc định; chỉ xin nâng quyền theo yêu cầu cho bộ nhớ đệm hệ thống hoặc tối ưu OS.",
            ),
            Self::WindowsBackupPrivilege => lang.pick(
                "Enables read-only traversal of protected system directories and NTFS recovery structures on Windows.",
                "Cho phép duyệt chỉ-đọc các thư mục hệ thống được bảo vệ và cấu trúc khôi phục NTFS trên Windows.",
            ),
            Self::WindowsRawDiskAccess => lang.pick(
                "Allows Windows Volume Shadow Copy (VSS) inspection and raw physical/volume reads during recovery.",
                "Cho phép kiểm tra bản sao lưu VSS và đọc ổ đĩa thô khi khôi phục dữ liệu trên Windows.",
            ),
        }
    }

    /// Requirement tier for this permission.
    #[must_use]
    pub const fn requirement(self) -> PermissionRequirement {
        match self {
            Self::FullDiskAccess | Self::UserFolders => PermissionRequirement::Required,
            Self::AppManagement
            | Self::Automation
            | Self::CodeSigning
            | Self::AdminElevation
            | Self::WindowsBackupPrivilege => PermissionRequirement::Recommended,
            Self::RemovableVolumes
            | Self::Accessibility
            | Self::TouchIdSudo
            | Self::HelperService
            | Self::WindowsRawDiskAccess => PermissionRequirement::Optional,
        }
    }

    /// macOS System Settings deep-link URL when applicable.
    #[must_use]
    pub const fn settings_url(self) -> Option<&'static str> {
        match self {
            Self::FullDiskAccess => Some(MACOS_SETTINGS_FULL_DISK_ACCESS),
            Self::UserFolders | Self::RemovableVolumes => Some(MACOS_SETTINGS_FILES_AND_FOLDERS),
            Self::AppManagement => Some(MACOS_SETTINGS_APP_MANAGEMENT),
            Self::Automation => Some(MACOS_SETTINGS_AUTOMATION),
            Self::Accessibility => Some(MACOS_SETTINGS_ACCESSIBILITY),
            Self::TouchIdSudo
            | Self::CodeSigning
            | Self::HelperService
            | Self::AdminElevation
            | Self::WindowsBackupPrivilege
            | Self::WindowsRawDiskAccess => None,
        }
    }

    /// Localized label for an individual grant/verify button.
    #[must_use]
    pub fn action_label(self, status: PermissionStatus, lang: Language) -> &'static str {
        if status == PermissionStatus::NotRequired {
            return lang.pick("Not Needed", "Không cần");
        }
        match (self, status) {
            (
                Self::FullDiskAccess | Self::AppManagement | Self::Automation | Self::Accessibility,
                PermissionStatus::Granted,
            ) => lang.pick("Open Settings", "Mở Cài đặt"),
            (
                Self::FullDiskAccess | Self::AppManagement | Self::Automation | Self::Accessibility,
                _,
            ) => lang.pick("Grant Access", "Cấp quyền"),
            (Self::UserFolders, PermissionStatus::Granted) => {
                lang.pick("Verify Folders", "Kiểm tra thư mục")
            }
            (Self::UserFolders, _) => lang.pick("Grant Folders", "Cấp quyền thư mục"),
            (Self::RemovableVolumes, PermissionStatus::Granted) => {
                lang.pick("Verify Drives", "Kiểm tra ổ đĩa")
            }
            (Self::RemovableVolumes, _) => lang.pick("Grant Access", "Cấp quyền"),
            (Self::TouchIdSudo, PermissionStatus::Granted) => {
                lang.pick("Touch ID Enabled", "Đã bật Touch ID")
            }
            (Self::TouchIdSudo, _) => lang.pick("Enable Touch ID", "Bật Touch ID"),
            (Self::CodeSigning, PermissionStatus::Granted) => {
                lang.pick("Signing Stable", "Chữ ký ổn định")
            }
            (Self::CodeSigning, _) => lang.pick("Stabilize Signing", "Ổn định chữ ký"),
            (Self::HelperService, PermissionStatus::Granted) => {
                lang.pick("Helper Active", "Helper đang chạy")
            }
            (Self::HelperService, _) => lang.pick("Check Helper", "Kiểm tra Helper"),
            (
                Self::AdminElevation | Self::WindowsBackupPrivilege | Self::WindowsRawDiskAccess,
                PermissionStatus::Granted,
            ) => lang.pick("Verified", "Đã xác minh"),
            (
                Self::AdminElevation | Self::WindowsBackupPrivilege | Self::WindowsRawDiskAccess,
                _,
            ) => lang.pick("Check Tools", "Kiểm tra công cụ"),
        }
    }
}

/// How strongly Broomie depends on a given permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PermissionRequirement {
    Required,
    Recommended,
    Optional,
}

impl PermissionRequirement {
    #[must_use]
    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Required => lang.pick("Required", "Bắt buộc"),
            Self::Recommended => lang.pick("Recommended", "Khuyến nghị"),
            Self::Optional => lang.pick("Optional", "Tùy chọn"),
        }
    }
}

/// Current verification status of a permission item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
            Self::Granted => lang.pick("Granted", "Đã cấp quyền"),
            Self::ActionRequired => lang.pick("Needs Action", "Cần cấp quyền"),
            Self::PromptOnRequest => lang.pick("Prompt / Verify", "Hỏi khi dùng / Kiểm tra"),
            Self::NotRequired => lang.pick("Not Needed", "Không cần"),
        }
    }
}

/// Snapshot entry for a single permission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionEntry {
    pub id: PermissionId,
    pub requirement: PermissionRequirement,
    pub status: PermissionStatus,
    pub detail: String,
    pub settings_url: Option<String>,
    pub can_grant: bool,
}

/// Lightweight Touch ID (`pam_tid.so`) probe status for macOS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TouchIdProbeStatus {
    pub supported_os: bool,
    pub enabled: bool,
    pub legacy_sudo_has_tid: bool,
    pub sudo_local_path: PathBuf,
}

impl Default for TouchIdProbeStatus {
    fn default() -> Self {
        Self {
            supported_os: false,
            enabled: false,
            legacy_sudo_has_tid: false,
            sudo_local_path: PathBuf::from("/etc/pam.d/sudo_local"),
        }
    }
}

/// Classification of a macOS Mach-O binary or `.app` bundle signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MacosSigningKindSummary {
    AppleDeveloperId {
        authority: String,
        team_id: Option<String>,
    },
    LocalCertificate {
        authority: String,
        cert_sha1: Option<String>,
    },
    AdHoc {
        cdhash: Option<String>,
    },
    Unsigned,
}

/// Inspected macOS code-signature metadata relevant to TCC stability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosSignatureProbeInfo {
    pub kind: MacosSigningKindSummary,
    pub identifier: Option<String>,
    pub designated_requirement: Option<String>,
    pub preserves_tcc_across_updates: bool,
}

/// Probe state for the opt-in `broomie-helper` daemon/service.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HelperProbeStatus {
    pub installed: bool,
    pub running: bool,
    pub endpoint: Option<PathBuf>,
    pub detail: String,
}

/// Probe state for Windows-specific token privileges and raw/VSS capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WindowsPrivilegeProbeStatus {
    pub is_elevated: bool,
    pub has_backup_privilege: bool,
    pub backup_privilege_enabled: bool,
    pub has_manage_volume_privilege: bool,
    pub raw_disk_accessible: bool,
    pub vss_service_available: bool,
}

/// Aggregated state of all permissions shown in `Tools / Settings -> Permissions`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SystemPermissionsSnapshot {
    pub is_macos: bool,
    pub is_windows: bool,
    pub is_linux: bool,
    pub entries: Vec<PermissionEntry>,
    pub checked_at_label: Option<String>,
    pub last_action_note: Option<String>,
    pub folders_probed: bool,
    pub macos_signature: Option<MacosSignatureProbeInfo>,
    pub stale_tcc_likely: bool,
    pub helper_status: HelperProbeStatus,
    pub windows_privileges: WindowsPrivilegeProbeStatus,
}

impl SystemPermissionsSnapshot {
    /// Zero-I/O baseline snapshot derived strictly from [`PlatformProfile`] and optional [`TouchIdProbeStatus`].
    #[must_use]
    pub fn baseline_for_profile(
        profile: &PlatformProfile,
        touchid: Option<&TouchIdProbeStatus>,
        lang: Language,
    ) -> Self {
        let is_macos = matches!(profile.os, OsKind::MacOs { .. });
        let is_windows = matches!(profile.os, OsKind::Windows { .. });
        let is_linux = matches!(profile.os, OsKind::Linux(_));
        let elev_granted =
            profile.privilege != PrivilegeLevel::User || profile.preferred_elevation().is_some();

        let entries = PermissionId::ALL
            .into_iter()
            .map(|id| Self::baseline_entry(id, profile, touchid, elev_granted, lang))
            .collect();

        Self {
            is_macos,
            is_windows,
            is_linux,
            entries,
            checked_at_label: None,
            last_action_note: None,
            folders_probed: !is_macos,
            macos_signature: None,
            stale_tcc_likely: false,
            helper_status: HelperProbeStatus::default(),
            windows_privileges: WindowsPrivilegeProbeStatus {
                is_elevated: profile.privilege == PrivilegeLevel::Administrator,
                ..WindowsPrivilegeProbeStatus::default()
            },
        }
    }

    fn baseline_entry(
        id: PermissionId,
        profile: &PlatformProfile,
        touchid: Option<&TouchIdProbeStatus>,
        elev_granted: bool,
        lang: Language,
    ) -> PermissionEntry {
        let is_macos = matches!(profile.os, OsKind::MacOs { .. });
        let is_windows = matches!(profile.os, OsKind::Windows { .. });
        let settings_url = if is_macos {
            id.settings_url().map(str::to_string)
        } else {
            None
        };

        match id {
            PermissionId::FullDiskAccess => PermissionEntry {
                id,
                requirement: id.requirement(),
                status: if is_macos {
                    PermissionStatus::PromptOnRequest
                } else {
                    PermissionStatus::NotRequired
                },
                detail: if is_macos {
                    lang.pick(
                        "Refresh or Grant to inspect ~/.Trash & TCC.db",
                        "Làm mới hoặc Cấp quyền để kiểm tra ~/.Trash & TCC.db",
                    )
                    .to_string()
                } else {
                    lang.pick(
                        "macOS TCC only — standard OS filesystem permissions apply",
                        "Chỉ dành cho macOS TCC — áp dụng quyền tệp chuẩn của hệ điều hành",
                    )
                    .to_string()
                },
                settings_url,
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
                    lang.pick(
                        "Grant Folders to verify Desktop, Documents & Downloads",
                        "Cấp quyền thư mục để kiểm tra Desktop, Documents & Downloads",
                    )
                    .to_string()
                } else {
                    lang.pick(
                        "Standard user home directory permissions",
                        "Quyền thư mục người dùng tiêu chuẩn",
                    )
                    .to_string()
                },
                settings_url,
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
                    lang.pick(
                        "Required to modify or move /Applications/*.app bundles",
                        "Cần thiết để sửa đổi hoặc di chuyển các gói /Applications/*.app",
                    )
                    .to_string()
                } else {
                    lang.pick(
                        "macOS App Management TCC only",
                        "Chỉ dành cho macOS App Management TCC",
                    )
                    .to_string()
                },
                settings_url,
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
                    lang.pick(
                        "/Volumes access for external USB/Thunderbolt drives",
                        "Quyền truy cập /Volumes cho ổ USB/Thunderbolt gắn ngoài",
                    )
                    .to_string()
                } else {
                    lang.pick(
                        "External mounts follow standard OS permissions",
                        "Ổ gắn ngoài tuân theo quyền chuẩn của hệ điều hành",
                    )
                    .to_string()
                },
                settings_url,
                can_grant: is_macos,
            },
            PermissionId::Automation => PermissionEntry {
                id,
                requirement: id.requirement(),
                status: if is_macos {
                    PermissionStatus::PromptOnRequest
                } else {
                    PermissionStatus::NotRequired
                },
                detail: if is_macos {
                    lang.pick(
                        "AppleEvents automation for graceful .app quit via System Events",
                        "Tự động hóa AppleEvents để đóng ứng dụng nhẹ nhàng qua System Events",
                    )
                    .to_string()
                } else {
                    lang.pick(
                        "macOS Automation TCC only",
                        "Chỉ dành cho macOS Automation TCC",
                    )
                    .to_string()
                },
                settings_url,
                can_grant: is_macos,
            },
            PermissionId::Accessibility => PermissionEntry {
                id,
                requirement: id.requirement(),
                status: if is_macos {
                    PermissionStatus::PromptOnRequest
                } else {
                    PermissionStatus::NotRequired
                },
                detail: if is_macos {
                    lang.pick(
                        "Optional macOS Accessibility permission for window inspection",
                        "Quyền Trợ năng macOS tùy chọn cho kiểm tra cửa sổ",
                    )
                    .to_string()
                } else {
                    lang.pick(
                        "macOS Accessibility TCC only",
                        "Chỉ dành cho macOS Accessibility TCC",
                    )
                    .to_string()
                },
                settings_url,
                can_grant: is_macos,
            },
            PermissionId::TouchIdSudo => {
                let (status, detail) = if !is_macos {
                    (
                        PermissionStatus::NotRequired,
                        lang.pick(
                            "macOS Touch ID PAM (/etc/pam.d/sudo_local) only",
                            "Chỉ dành cho macOS Touch ID PAM (/etc/pam.d/sudo_local)",
                        )
                        .to_string(),
                    )
                } else if touchid.is_some_and(|t| t.enabled) {
                    (
                        PermissionStatus::Granted,
                        lang.pick(
                            "pam_tid.so enabled in /etc/pam.d/sudo_local",
                            "Đã bật pam_tid.so trong /etc/pam.d/sudo_local",
                        )
                        .to_string(),
                    )
                } else {
                    (
                        PermissionStatus::ActionRequired,
                        lang.pick(
                            "Optional: enable Touch ID in /etc/pam.d/sudo_local",
                            "Tùy chọn: bật Touch ID trong /etc/pam.d/sudo_local",
                        )
                        .to_string(),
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
            PermissionId::CodeSigning => PermissionEntry {
                id,
                requirement: id.requirement(),
                status: if is_macos {
                    PermissionStatus::PromptOnRequest
                } else {
                    PermissionStatus::NotRequired
                },
                detail: if is_macos {
                    lang.pick(
                        "Refresh to inspect macOS code-signing identity stability",
                        "Làm mới để kiểm tra tính ổn định chứng chỉ ký mã macOS",
                    )
                    .to_string()
                } else {
                    lang.pick(
                        "macOS bundle code-signing stability only",
                        "Chỉ dành cho tính ổn định chữ ký gói macOS",
                    )
                    .to_string()
                },
                settings_url: None,
                can_grant: is_macos,
            },
            PermissionId::HelperService => PermissionEntry {
                id,
                requirement: id.requirement(),
                status: PermissionStatus::PromptOnRequest,
                detail: lang
                    .pick(
                        "Optional opt-in broomie-helper daemon/service not yet probed",
                        "Dịch vụ broomie-helper tùy chọn chưa được kiểm tra",
                    )
                    .to_string(),
                settings_url: None,
                can_grant: true,
            },
            PermissionId::AdminElevation => PermissionEntry {
                id,
                requirement: id.requirement(),
                status: if elev_granted {
                    PermissionStatus::Granted
                } else {
                    PermissionStatus::ActionRequired
                },
                detail: elevation_detail(profile, false, lang),
                settings_url: None,
                can_grant: !elev_granted,
            },
            PermissionId::WindowsBackupPrivilege => PermissionEntry {
                id,
                requirement: id.requirement(),
                status: if !is_windows {
                    PermissionStatus::NotRequired
                } else if profile.privilege == PrivilegeLevel::Administrator {
                    PermissionStatus::Granted
                } else {
                    PermissionStatus::PromptOnRequest
                },
                detail: if !is_windows {
                    lang.pick(
                        "Windows token privilege only",
                        "Chỉ dành cho quyền token Windows",
                    )
                    .to_string()
                } else {
                    lang.pick(
                        "Available via Administrator UAC or BroomieHelper LocalService",
                        "Khả dụng qua UAC Quản trị viên hoặc dịch vụ BroomieHelper",
                    )
                    .to_string()
                },
                settings_url: None,
                can_grant: is_windows,
            },
            PermissionId::WindowsRawDiskAccess => PermissionEntry {
                id,
                requirement: id.requirement(),
                status: if !is_windows {
                    PermissionStatus::NotRequired
                } else if profile.privilege == PrivilegeLevel::Administrator {
                    PermissionStatus::Granted
                } else {
                    PermissionStatus::PromptOnRequest
                },
                detail: if !is_windows {
                    lang.pick(
                        "Windows VSS/Raw volume access only",
                        "Chỉ dành cho truy cập VSS/ổ đĩa thô Windows",
                    )
                    .to_string()
                } else {
                    lang.pick(
                        "Requires elevated Administrator token for raw drive / VSS access",
                        "Cần quyền Quản trị viên để truy cập ổ đĩa thô / VSS",
                    )
                    .to_string()
                },
                settings_url: None,
                can_grant: is_windows,
            },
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

    /// Number of permissions either `Granted` or `NotRequired`.
    #[must_use]
    pub fn satisfied_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| {
                matches!(
                    e.status,
                    PermissionStatus::Granted | PermissionStatus::NotRequired
                )
            })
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

    /// Number of `Required` permissions that are still actionable (`ActionRequired` / `PromptOnRequest`).
    #[must_use]
    pub fn missing_required_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| {
                e.requirement == PermissionRequirement::Required && e.status.is_actionable()
            })
            .count()
    }

    /// Number of applicable permissions (any tier) that are still actionable.
    #[must_use]
    pub fn missing_actionable_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.status.is_actionable())
            .count()
    }

    /// Returns `true` when every `Required` permission is `Granted` (or `NotRequired`).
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

    /// Returns all entries applicable to the snapshot's host OS (excluding `NotRequired`).
    pub fn applicable_entries(&self) -> impl Iterator<Item = &PermissionEntry> {
        self.entries
            .iter()
            .filter(|e| e.status.counts_toward_readiness())
    }
}

/// Outcome of probing a filesystem target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PathProbeOutcome {
    Accessible,
    PermissionDenied,
    NotPresent,
}

/// Injectable OS probe/opener interface so permission probing & grant flows are 100% unit-testable.
pub trait PermissionHostProbe {
    fn probe_dir(&self, path: &Path) -> PathProbeOutcome;
    fn probe_file_read(&self, path: &Path) -> PathProbeOutcome;
    fn path_exists(&self, path: &Path) -> bool;
    fn touchid_status(&self, profile: &PlatformProfile) -> TouchIdProbeStatus;

    /// Queries macOS TCC preflight status for the running process without prompting.
    fn macos_tcc_preflight(&self, service: &str) -> Option<bool> {
        let _ = service;
        None
    }

    /// Queries macOS `AXIsProcessTrusted()` without prompting.
    fn macos_accessibility_trusted(&self) -> Option<bool> {
        None
    }

    fn query_macos_tcc_client_allowed(&self, tcc_db: &Path, service: &str) -> Option<bool>;

    fn macos_app_signature(&self) -> Option<MacosSignatureProbeInfo> {
        None
    }

    fn probe_helper_status(&self, profile: &PlatformProfile) -> HelperProbeStatus {
        let _ = profile;
        HelperProbeStatus::default()
    }

    fn probe_windows_privileges(&self, profile: &PlatformProfile) -> WindowsPrivilegeProbeStatus {
        WindowsPrivilegeProbeStatus {
            is_elevated: profile.privilege == PrivilegeLevel::Administrator,
            ..WindowsPrivilegeProbeStatus::default()
        }
    }

    fn open_macos_settings_url(&self, url: &str) -> Result<(), String>;
}

/// Production OS probe implementation.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemPermissionProbe;

impl PermissionHostProbe for SystemPermissionProbe {
    fn probe_dir(&self, path: &Path) -> PathProbeOutcome {
        match std::fs::read_dir(path) {
            Ok(mut iter) => match iter.next() {
                Some(Err(err)) if err.kind() == ErrorKind::PermissionDenied => {
                    PathProbeOutcome::PermissionDenied
                }
                _ => PathProbeOutcome::Accessible,
            },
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

    fn touchid_status(&self, profile: &PlatformProfile) -> TouchIdProbeStatus {
        inspect_touchid_probe_status(profile)
    }

    fn macos_tcc_preflight(&self, service: &str) -> Option<bool> {
        query_macos_tcc_preflight_native(service)
    }

    fn macos_accessibility_trusted(&self) -> Option<bool> {
        query_macos_accessibility_trusted_native()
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

    fn macos_app_signature(&self) -> Option<MacosSignatureProbeInfo> {
        inspect_current_macos_signature()
    }

    fn probe_helper_status(&self, profile: &PlatformProfile) -> HelperProbeStatus {
        probe_helper_status_native(profile)
    }

    fn probe_windows_privileges(&self, profile: &PlatformProfile) -> WindowsPrivilegeProbeStatus {
        probe_windows_privileges_native(profile)
    }

    fn open_macos_settings_url(&self, url: &str) -> Result<(), String> {
        if !matches!(
            url,
            MACOS_SETTINGS_FULL_DISK_ACCESS
                | MACOS_SETTINGS_FILES_AND_FOLDERS
                | MACOS_SETTINGS_APP_MANAGEMENT
                | MACOS_SETTINGS_AUTOMATION
                | MACOS_SETTINGS_ACCESSIBILITY
        ) {
            return Err(format!("refused unexpected System Settings URL: {url}"));
        }
        let args = [OsStr::new(url)];
        let out = crate::cmd::run_command_bounded_os(
            "/usr/bin/open",
            &args,
            &[],
            PROBE_TIMEOUT,
            PROBE_MAX_BYTES,
        )
        .or_else(|_| {
            crate::cmd::run_command_bounded_os("open", &args, &[], PROBE_TIMEOUT, PROBE_MAX_BYTES)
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

/// Checks whether PAM configuration content contains an active `pam_tid.so` rule.
#[must_use]
pub fn parse_pam_tid_enabled(content: &str) -> bool {
    content.lines().any(|line| {
        let without_comment = line.split('#').next().unwrap_or("").trim();
        if without_comment.is_empty() {
            return false;
        }
        let mut parts = without_comment.split_whitespace();
        let (Some(module_type), Some(control), Some(module_path)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        module_type == "auth"
            && matches!(control, "sufficient" | "required")
            && (module_path == "pam_tid.so" || module_path.ends_with("/pam_tid.so"))
    })
}

/// Inspects `/etc/pam.d/sudo_local` and `/etc/pam.d/sudo` for Touch ID sudo support.
#[must_use]
pub fn inspect_touchid_probe_status(profile: &PlatformProfile) -> TouchIdProbeStatus {
    inspect_touchid_probe_status_at(
        profile,
        Path::new("/etc/pam.d/sudo_local"),
        Path::new("/etc/pam.d/sudo"),
    )
}

/// Inspects custom PAM paths for Touch ID sudo support (deterministic for tests).
#[must_use]
pub fn inspect_touchid_probe_status_at(
    profile: &PlatformProfile,
    sudo_local_path: &Path,
    legacy_sudo_path: &Path,
) -> TouchIdProbeStatus {
    if !matches!(profile.os, OsKind::MacOs { .. }) {
        return TouchIdProbeStatus {
            supported_os: false,
            enabled: false,
            legacy_sudo_has_tid: false,
            sudo_local_path: sudo_local_path.to_path_buf(),
        };
    }
    let sudo_local_has_tid = std::fs::read_to_string(sudo_local_path)
        .map(|s| parse_pam_tid_enabled(&s))
        .unwrap_or(false);
    let legacy_sudo_has_tid = std::fs::read_to_string(legacy_sudo_path)
        .map(|s| parse_pam_tid_enabled(&s))
        .unwrap_or(false);
    TouchIdProbeStatus {
        supported_os: true,
        enabled: sudo_local_has_tid || legacy_sudo_has_tid,
        legacy_sudo_has_tid,
        sudo_local_path: sudo_local_path.to_path_buf(),
    }
}

/// Parses `codesign -dv --verbose=4` (stderr) and `codesign -d -r-` (stdout) into [`MacosSignatureProbeInfo`].
#[must_use]
pub fn parse_macos_codesign_output(dv_stderr: &str, dr_stdout: &str) -> MacosSignatureProbeInfo {
    let designated_requirement = dr_stdout.lines().find_map(|raw| {
        let trimmed = raw
            .trim()
            .strip_prefix('#')
            .map(str::trim_start)
            .unwrap_or(raw.trim());
        trimmed
            .starts_with("designated =>")
            .then(|| trimmed.to_string())
    });

    if dv_stderr.contains("code object is not signed at all") && designated_requirement.is_none() {
        return MacosSignatureProbeInfo {
            kind: MacosSigningKindSummary::Unsigned,
            identifier: None,
            designated_requirement: None,
            preserves_tcc_across_updates: false,
        };
    }

    let mut identifier: Option<String> = None;
    let mut team_id: Option<String> = None;
    let mut cdhash: Option<String> = None;
    let mut is_adhoc = false;
    let mut authorities: Vec<String> = Vec::new();

    for line in dv_stderr.lines().map(str::trim) {
        if let Some(val) = line.strip_prefix("Identifier=") {
            let v = val.trim();
            if !v.is_empty() {
                identifier = Some(v.to_string());
            }
        } else if let Some(val) = line.strip_prefix("TeamIdentifier=") {
            let v = val.trim();
            if !v.is_empty() && !v.eq_ignore_ascii_case("not set") {
                team_id = Some(v.to_string());
            }
        } else if let Some(val) = line.strip_prefix("CDHash=") {
            let v = val.trim();
            if !v.is_empty() {
                cdhash = Some(v.to_ascii_lowercase());
            }
        } else if let Some(val) = line.strip_prefix("Signature=") {
            if val.trim().eq_ignore_ascii_case("adhoc") {
                is_adhoc = true;
            }
        } else if let Some(val) = line.strip_prefix("Authority=") {
            let v = val.trim();
            if !v.is_empty() {
                authorities.push(v.to_string());
            }
        }
    }

    let dr_is_cdhash = designated_requirement.as_deref().is_some_and(|line| {
        let lower = line.to_ascii_lowercase();
        lower.contains("cdhash h\"") || lower.contains("cdhash ")
    });

    if authorities.is_empty() {
        let kind = if is_adhoc || dr_is_cdhash || cdhash.is_some() || identifier.is_some() {
            MacosSigningKindSummary::AdHoc { cdhash }
        } else {
            MacosSigningKindSummary::Unsigned
        };
        return MacosSignatureProbeInfo {
            kind,
            identifier,
            designated_requirement,
            preserves_tcc_across_updates: false,
        };
    }

    let top_authority = authorities[0].clone();
    let is_apple_dev_id = top_authority.starts_with("Developer ID Application:")
        || top_authority.starts_with("Apple Distribution:")
        || authorities
            .iter()
            .any(|a| a == "Developer ID Certification Authority");

    if is_apple_dev_id {
        let stable_dr = designated_requirement
            .as_deref()
            .is_none_or(|dr| !dr.to_ascii_lowercase().contains("cdhash "));
        return MacosSignatureProbeInfo {
            kind: MacosSigningKindSummary::AppleDeveloperId {
                authority: top_authority,
                team_id,
            },
            identifier,
            designated_requirement,
            preserves_tcc_across_updates: stable_dr,
        };
    }

    let cert_sha1 = designated_requirement.as_deref().and_then(|dr| {
        for marker in [
            "certificate root = H\"",
            "certificate leaf = H\"",
            "certificate root=H\"",
            "certificate leaf=H\"",
        ] {
            if let Some(idx) = dr.find(marker) {
                let after = &dr[idx + marker.len()..];
                if let Some(end) = after.find('"') {
                    let cand = after[..end].trim();
                    if cand.len() == 40 && cand.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Some(cand.to_ascii_lowercase());
                    }
                }
            }
        }
        None
    });
    let preserves_tcc_across_updates = cert_sha1.is_some() && !dr_is_cdhash;
    MacosSignatureProbeInfo {
        kind: MacosSigningKindSummary::LocalCertificate {
            authority: top_authority,
            cert_sha1,
        },
        identifier,
        designated_requirement,
        preserves_tcc_across_updates,
    }
}

#[cfg(target_os = "macos")]
fn inspect_current_macos_signature() -> Option<MacosSignatureProbeInfo> {
    let exe = std::env::current_exe().ok()?;
    let target = exe
        .ancestors()
        .find(|p| p.extension().and_then(OsStr::to_str) == Some("app"))
        .map(Path::to_path_buf)
        .unwrap_or_else(|| {
            let app = PathBuf::from("/Applications/Broomie.app");
            if app.is_dir() { app } else { exe }
        });
    let dv_args = [
        OsStr::new("-dv"),
        OsStr::new("--verbose=4"),
        target.as_os_str(),
    ];
    let dv = crate::cmd::run_command_bounded_os(
        "/usr/bin/codesign",
        &dv_args,
        &[],
        PROBE_TIMEOUT,
        PROBE_MAX_BYTES,
    )
    .ok()?;
    let dr_args = [OsStr::new("-d"), OsStr::new("-r-"), target.as_os_str()];
    let dr = crate::cmd::run_command_bounded_os(
        "/usr/bin/codesign",
        &dr_args,
        &[],
        PROBE_TIMEOUT,
        PROBE_MAX_BYTES,
    )
    .ok();
    let dr_combined = dr
        .map(|o| {
            let out = String::from_utf8_lossy(&o.stdout);
            if out.trim().is_empty() {
                String::from_utf8_lossy(&o.stderr).into_owned()
            } else {
                format!("{out}\n{}", String::from_utf8_lossy(&o.stderr))
            }
        })
        .unwrap_or_default();
    Some(parse_macos_codesign_output(
        &String::from_utf8_lossy(&dv.stderr),
        &dr_combined,
    ))
}

#[cfg(not(target_os = "macos"))]
fn inspect_current_macos_signature() -> Option<MacosSignatureProbeInfo> {
    None
}

fn probe_helper_status_native(profile: &PlatformProfile) -> HelperProbeStatus {
    let env_socket = std::env::var_os("BROOMIE_HELPER_SOCKET")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty());

    match &profile.os {
        OsKind::Linux(_) => {
            let socket =
                env_socket.unwrap_or_else(|| PathBuf::from("/run/broomie-helper/helper.sock"));
            let socket_exists = std::fs::symlink_metadata(&socket).is_ok();
            let unit_installed = [
                "/etc/systemd/system/broomie-helper.service",
                "/usr/lib/systemd/system/broomie-helper.service",
                "/lib/systemd/system/broomie-helper.service",
            ]
            .iter()
            .any(|p| Path::new(p).exists());
            let detail = if socket_exists {
                format!("Helper socket active at {}", socket.display())
            } else if unit_installed {
                "systemd unit installed (service stopped)".to_string()
            } else {
                "Optional broomie-helper systemd unit not installed".to_string()
            };
            HelperProbeStatus {
                installed: socket_exists || unit_installed,
                running: socket_exists,
                endpoint: Some(socket),
                detail,
            }
        }
        OsKind::MacOs { .. } => {
            let socket =
                env_socket.unwrap_or_else(|| PathBuf::from("/var/run/broomie-helper/helper.sock"));
            let socket_exists = std::fs::symlink_metadata(&socket).is_ok();
            let plist_installed =
                Path::new("/Library/LaunchDaemons/dev.broomie.helper.plist").exists();
            let detail = if socket_exists {
                format!("Helper socket active at {}", socket.display())
            } else if plist_installed {
                "LaunchDaemon installed (helper stopped)".to_string()
            } else {
                "Optional broomie-helper LaunchDaemon not installed".to_string()
            };
            HelperProbeStatus {
                installed: socket_exists || plist_installed,
                running: socket_exists,
                endpoint: Some(socket),
                detail,
            }
        }
        OsKind::Windows { .. } => probe_windows_helper_status(env_socket),
    }
}

#[cfg(target_os = "windows")]
fn probe_windows_helper_status(env_socket: Option<PathBuf>) -> HelperProbeStatus {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetFileAttributesW;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
        SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS_PROCESS,
    };

    const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
    let pipe = env_socket.unwrap_or_else(|| PathBuf::from(r"\\.\pipe\broomie-helper"));
    let mut pipe_w: Vec<u16> = pipe.as_os_str().encode_wide().collect();
    pipe_w.push(0);
    // SAFETY: `pipe_w` is NUL-terminated UTF-16; `GetFileAttributesW` checks pipe object existence without blocking.
    let pipe_exists = unsafe { GetFileAttributesW(pipe_w.as_ptr()) } != INVALID_FILE_ATTRIBUTES;

    let mut installed = pipe_exists;
    let mut running = pipe_exists;

    // SAFETY: Connecting to local SCM read-only with `SC_MANAGER_CONNECT`.
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if !scm.is_null() {
        let svc_name: Vec<u16> = "BroomieHelper\0".encode_utf16().collect();
        // SAFETY: `scm` is valid and `svc_name` is NUL-terminated UTF-16.
        let svc = unsafe { OpenServiceW(scm, svc_name.as_ptr(), SERVICE_QUERY_STATUS) };
        if !svc.is_null() {
            installed = true;
            // SAFETY: `SERVICE_STATUS_PROCESS` is POD and valid when zeroed.
            let mut ssp: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
            let mut needed: u32 = 0;
            // SAFETY: `svc` is valid and `ssp` holds `size_of::<SERVICE_STATUS_PROCESS>()` bytes.
            let ok = unsafe {
                QueryServiceStatusEx(
                    svc,
                    SC_STATUS_PROCESS_INFO,
                    (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast(),
                    std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                    &mut needed,
                )
            };
            if ok != 0 && ssp.dwCurrentState == SERVICE_RUNNING {
                running = true;
            }
            // SAFETY: `svc` was opened by `OpenServiceW`.
            unsafe {
                CloseServiceHandle(svc);
            }
        }
        // SAFETY: `scm` was opened by `OpenSCManagerW`.
        unsafe {
            CloseServiceHandle(scm);
        }
    }

    let detail = if running {
        format!("BroomieHelper service active ({})", pipe.display())
    } else if installed {
        "BroomieHelper service installed (stopped)".to_string()
    } else {
        "Optional BroomieHelper Windows Service not installed".to_string()
    };

    HelperProbeStatus {
        installed,
        running,
        endpoint: Some(pipe),
        detail,
    }
}

#[cfg(not(target_os = "windows"))]
fn probe_windows_helper_status(env_socket: Option<PathBuf>) -> HelperProbeStatus {
    let pipe = env_socket.unwrap_or_else(|| PathBuf::from(r"\\.\pipe\broomie-helper"));
    HelperProbeStatus {
        installed: false,
        running: false,
        endpoint: Some(pipe),
        detail: "Optional BroomieHelper Windows Service not installed".to_string(),
    }
}

#[cfg(target_os = "windows")]
fn probe_windows_privileges_native(profile: &PlatformProfile) -> WindowsPrivilegeProbeStatus {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, LUID};
    use windows_sys::Win32::Security::{
        GetTokenInformation, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
        SE_PRIVILEGE_ENABLED_BY_DEFAULT, TOKEN_PRIVILEGES, TOKEN_QUERY, TokenPrivileges,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut status = WindowsPrivilegeProbeStatus {
        is_elevated: profile.privilege == PrivilegeLevel::Administrator,
        ..WindowsPrivilegeProbeStatus::default()
    };

    let lookup_luid = |name: &[u16]| -> Option<LUID> {
        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        // SAFETY: `name` is static NUL-terminated UTF-16 privilege constant.
        let ok = unsafe { LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut luid) };
        (ok != 0).then_some(luid)
    };
    let backup_luid = lookup_luid(&"SeBackupPrivilege\0".encode_utf16().collect::<Vec<u16>>());
    let manage_luid = lookup_luid(
        &"SeManageVolumePrivilege\0"
            .encode_utf16()
            .collect::<Vec<u16>>(),
    );

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` is a pseudo-handle; `token` is closed below on success.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } != 0
        && !token.is_null()
    {
        let mut needed: u32 = 0;
        // SAFETY: Size-query call with null buffer.
        unsafe {
            GetTokenInformation(token, TokenPrivileges, std::ptr::null_mut(), 0, &mut needed);
        }
        if needed >= std::mem::size_of::<u32>() as u32 {
            let mut buf = vec![0u8; needed as usize];
            // SAFETY: `buf` holds `needed` bytes for `TOKEN_PRIVILEGES`.
            if unsafe {
                GetTokenInformation(
                    token,
                    TokenPrivileges,
                    buf.as_mut_ptr().cast(),
                    needed,
                    &mut needed,
                )
            } != 0
            {
                // SAFETY: `buf` starts with `u32` `PrivilegeCount` followed by `LUID_AND_ATTRIBUTES`.
                let count =
                    unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<u32>()) } as usize;
                let header = std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges);
                let elem_size = std::mem::size_of::<LUID_AND_ATTRIBUTES>();
                for i in 0..count {
                    let off = header + i * elem_size;
                    if off + elem_size > buf.len() {
                        break;
                    }
                    // SAFETY: Bounds checked (`off + elem_size <= buf.len()`).
                    let entry = unsafe {
                        std::ptr::read_unaligned(
                            buf.as_ptr().add(off).cast::<LUID_AND_ATTRIBUTES>(),
                        )
                    };
                    let enabled = (entry.Attributes
                        & (SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT))
                        != 0;
                    if backup_luid.is_some_and(|l| {
                        l.LowPart == entry.Luid.LowPart && l.HighPart == entry.Luid.HighPart
                    }) {
                        status.has_backup_privilege = true;
                        status.backup_privilege_enabled = enabled;
                    }
                    if manage_luid.is_some_and(|l| {
                        l.LowPart == entry.Luid.LowPart && l.HighPart == entry.Luid.HighPart
                    }) {
                        status.has_manage_volume_privilege = true;
                    }
                }
            }
        }
        // SAFETY: `token` was opened by `OpenProcessToken`.
        unsafe {
            CloseHandle(token);
        }
    }

    // Read-only metadata check on PhysicalDrive0 to verify raw disk access without writing.
    let drive0: Vec<u16> = r"\\.\PhysicalDrive0\0".encode_utf16().collect();
    // SAFETY: `drive0` is NUL-terminated UTF-16; `dwDesiredAccess = 0` queries device access safely.
    let dev_handle = unsafe {
        CreateFileW(
            drive0.as_ptr(),
            0x8000_0000, // GENERIC_READ
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if dev_handle != INVALID_HANDLE_VALUE && !dev_handle.is_null() {
        status.raw_disk_accessible = true;
        // SAFETY: `dev_handle` is a valid device handle.
        unsafe {
            CloseHandle(dev_handle);
        }
    }

    // Check whether Windows Volume Shadow Copy (VSS) service exists in SCM.
    // SAFETY: Read-only `SC_MANAGER_CONNECT` lookup.
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if !scm.is_null() {
        let vss_name: Vec<u16> = "VSS\0".encode_utf16().collect();
        // SAFETY: `scm` is valid and `vss_name` is NUL-terminated UTF-16.
        let vss = unsafe { OpenServiceW(scm, vss_name.as_ptr(), SERVICE_QUERY_STATUS) };
        if !vss.is_null() {
            status.vss_service_available = true;
            // SAFETY: `vss` was opened by `OpenServiceW`.
            unsafe {
                CloseServiceHandle(vss);
            }
        }
        // SAFETY: `scm` was opened by `OpenSCManagerW`.
        unsafe {
            CloseServiceHandle(scm);
        }
    }

    status
}

#[cfg(not(target_os = "windows"))]
fn probe_windows_privileges_native(profile: &PlatformProfile) -> WindowsPrivilegeProbeStatus {
    WindowsPrivilegeProbeStatus {
        is_elevated: profile.privilege == PrivilegeLevel::Administrator,
        ..WindowsPrivilegeProbeStatus::default()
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
/// back to case-insensitive `"broomie"` matches so unrelated apps never pollute status.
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

/// Encodes a filesystem path as a read-only `file://...?immutable=1` SQLite URI.
#[must_use]
pub fn sqlite_immutable_uri(path: &Path) -> String {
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
    if let Ok(out) =
        crate::cmd::run_command_bounded_os("sqlite3", &args, &[], PROBE_TIMEOUT, PROBE_MAX_BYTES)
        && out.status.success()
    {
        return Some(String::from_utf8_lossy(&out.stdout).into_owned());
    }

    let uri = sqlite_immutable_uri(tcc_db);
    let uri_args = [
        OsStr::new("-readonly"),
        OsStr::new("-separator"),
        OsStr::new("|"),
        OsStr::new(&uri),
        OsStr::new(query),
    ];
    let out = crate::cmd::run_command_bounded_os(
        "sqlite3",
        &uri_args,
        &[],
        PROBE_TIMEOUT,
        PROBE_MAX_BYTES,
    )
    .ok()?;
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
        // SAFETY: `path` is a static NUL-terminated framework path.
        let h = unsafe { dlopen(path.as_ptr(), RTLD_LAZY | RTLD_LOCAL) };
        (!h.is_null()).then_some(h)
    })?;

    let tcc_handle = [
        c"/System/Library/PrivateFrameworks/TCC.framework/TCC",
        c"/System/Library/PrivateFrameworks/TCC.framework/Versions/A/TCC",
    ]
    .into_iter()
    .find_map(|path: &CStr| {
        // SAFETY: `path` is a static NUL-terminated framework path.
        let h = unsafe { dlopen(path.as_ptr(), RTLD_LAZY | RTLD_LOCAL) };
        (!h.is_null()).then_some(h)
    });
    let Some(tcc_handle) = tcc_handle else {
        // SAFETY: `cf_handle` was opened by `dlopen`.
        unsafe { dlclose(cf_handle) };
        return None;
    };

    let result = (|| {
        // SAFETY: `cf_handle` is valid and symbol names are static NUL-terminated.
        let cf_create_ptr = unsafe { dlsym(cf_handle, c"CFStringCreateWithCString".as_ptr()) };
        // SAFETY: Same valid `cf_handle`.
        let cf_release_ptr = unsafe { dlsym(cf_handle, c"CFRelease".as_ptr()) };
        // SAFETY: `tcc_handle` is valid.
        let preflight_ptr = unsafe { dlsym(tcc_handle, c"TCCAccessPreflight".as_ptr()) };

        if cf_create_ptr.is_null() || cf_release_ptr.is_null() || preflight_ptr.is_null() {
            return None;
        }

        // SAFETY: Signatures match CoreFoundation / TCC.framework C ABIs.
        let cf_create: CfStringCreateWithCStringFn = unsafe { std::mem::transmute(cf_create_ptr) };
        // SAFETY: Matches `CFRelease`.
        let cf_release: CfReleaseFn = unsafe { std::mem::transmute(cf_release_ptr) };
        // SAFETY: Matches `TCCAccessPreflight`.
        let preflight: TccAccessPreflightFn = unsafe { std::mem::transmute(preflight_ptr) };

        // SAFETY: `service_c` is NUL-terminated UTF-8.
        let cf_service =
            unsafe { cf_create(ptr::null(), service_c.as_ptr(), K_CF_STRING_ENCODING_UTF8) };
        if cf_service.is_null() {
            return None;
        }

        // SAFETY: `cf_service` is a valid `CFStringRef`.
        let status = unsafe { preflight(cf_service, ptr::null()) };
        // SAFETY: `cf_service` must be released once.
        unsafe { cf_release(cf_service) };

        match status {
            K_TCC_ACCESS_PREFLIGHT_GRANTED => Some(true),
            K_TCC_ACCESS_PREFLIGHT_DENIED => Some(false),
            _ => None,
        }
    })();

    // SAFETY: Both handles were opened via `dlopen` above.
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

#[cfg(target_os = "macos")]
fn query_macos_accessibility_trusted_native() -> Option<bool> {
    use std::ffi::{CStr, c_char, c_int, c_void};

    const RTLD_LAZY: c_int = 0x1;
    const RTLD_LOCAL: c_int = 0x4;

    unsafe extern "C" {
        fn dlopen(filename: *const c_char, mode: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> c_int;
    }

    type AxIsProcessTrustedFn = unsafe extern "C" fn() -> u8;

    let app_svc = [
        c"/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices",
        c"/System/Library/Frameworks/ApplicationServices.framework/Versions/A/ApplicationServices",
    ]
    .into_iter()
    .find_map(|path: &CStr| {
        // SAFETY: Static NUL-terminated Apple framework path.
        let h = unsafe { dlopen(path.as_ptr(), RTLD_LAZY | RTLD_LOCAL) };
        (!h.is_null()).then_some(h)
    })?;

    // SAFETY: `app_svc` is valid and symbol name is static NUL-terminated.
    let sym = unsafe { dlsym(app_svc, c"AXIsProcessTrusted".as_ptr()) };
    let trusted = if sym.is_null() {
        None
    } else {
        // SAFETY: Matches `Boolean AXIsProcessTrusted(void)`.
        let ax_fn: AxIsProcessTrustedFn = unsafe { std::mem::transmute(sym) };
        // SAFETY: Pure non-prompting Accessibility check.
        Some(unsafe { ax_fn() } != 0)
    };

    // SAFETY: `app_svc` was opened via `dlopen`.
    unsafe {
        dlclose(app_svc);
    }
    trusted
}

#[cfg(not(target_os = "macos"))]
fn query_macos_accessibility_trusted_native() -> Option<bool> {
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

fn elevation_detail(profile: &PlatformProfile, has_passwordless: bool, lang: Language) -> String {
    if profile.privilege != PrivilegeLevel::User {
        let level = match profile.privilege {
            PrivilegeLevel::Root => "root",
            PrivilegeLevel::Administrator => "Administrator",
            PrivilegeLevel::User => "User",
        };
        return lang
            .pick(
                &format!("Running with {level} privileges"),
                &format!("Đang chạy với quyền {level}"),
            )
            .to_string();
    }
    if has_passwordless {
        return lang
            .pick(
                "Passwordless sudo active for this session",
                "Đang bật sudo không cần mật khẩu cho phiên này",
            )
            .to_string();
    }
    if profile.elevation_tools.is_empty() {
        return lang
            .pick(
                "No elevation tool detected (pkexec/sudo/osascript/UAC)",
                "Không tìm thấy công cụ nâng quyền (pkexec/sudo/osascript/UAC)",
            )
            .to_string();
    }
    let tools: Vec<&'static str> = profile
        .elevation_tools
        .iter()
        .map(|&t| format_elevation_tool(t))
        .collect();
    let joined = tools.join(", ");
    lang.pick(
        &format!("On-demand elevation ready via {joined}"),
        &format!("Sẵn sàng nâng quyền khi cần qua {joined}"),
    )
    .to_string()
}

fn format_utc_hms(epoch_secs: u64) -> String {
    let day_secs = epoch_secs % 86_400;
    let h = day_secs / 3_600;
    let m = (day_secs % 3_600) / 60;
    let s = day_secs % 60;
    format!("{h:02}:{m:02}:{s:02} UTC")
}

/// Performs a live OS permission probe using the production [`SystemPermissionProbe`].
#[must_use]
pub fn probe_system_permissions(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    has_passwordless_elevation: bool,
    probe_user_folders: bool,
    touchid_override: Option<&TouchIdProbeStatus>,
    lang: Language,
) -> SystemPermissionsSnapshot {
    inspect_system_permissions_with_opts(
        &SystemPermissionProbe,
        profile,
        paths,
        has_passwordless_elevation,
        probe_user_folders,
        None,
        touchid_override,
        lang,
    )
}

/// Probes live OS permissions using `probe` without triggering unrequested macOS folder dialogs
/// unless `probe_folders` is `true` (or FDA is already granted / host is non-macOS).
#[must_use]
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

/// Probes live OS permissions using `probe` and localizes summaries for `lang`.
#[must_use]
pub fn inspect_system_permissions_with_lang<P: PermissionHostProbe>(
    probe: &P,
    profile: &PlatformProfile,
    paths: &StandardPaths,
    has_passwordless_elevation: bool,
    probe_folders: bool,
    previous_note: Option<String>,
    lang: Language,
) -> SystemPermissionsSnapshot {
    inspect_system_permissions_with_opts(
        probe,
        profile,
        paths,
        has_passwordless_elevation,
        probe_folders,
        previous_note,
        None,
        lang,
    )
}

#[allow(clippy::too_many_arguments)]
fn inspect_system_permissions_with_opts<P: PermissionHostProbe>(
    probe: &P,
    profile: &PlatformProfile,
    paths: &StandardPaths,
    has_passwordless_elevation: bool,
    probe_folders: bool,
    previous_note: Option<String>,
    touchid_override: Option<&TouchIdProbeStatus>,
    lang: Language,
) -> SystemPermissionsSnapshot {
    let is_macos = matches!(profile.os, OsKind::MacOs { .. });
    let is_windows = matches!(profile.os, OsKind::Windows { .. });
    let is_linux = matches!(profile.os, OsKind::Linux(_));

    let tcc_db = paths
        .home
        .join("Library")
        .join("Application Support")
        .join("com.apple.TCC")
        .join("TCC.db");

    // 1. Full Disk Access (macOS only)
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
            settings_url: Some(MACOS_SETTINGS_FULL_DISK_ACCESS.to_string()),
            can_grant: true,
        }
    } else {
        PermissionEntry {
            id: PermissionId::FullDiskAccess,
            requirement: PermissionId::FullDiskAccess.requirement(),
            status: PermissionStatus::NotRequired,
            detail: lang
                .pick(
                    "macOS TCC only — standard OS permissions apply",
                    "Chỉ dành cho macOS TCC — áp dụng quyền chuẩn của hệ điều hành",
                )
                .to_string(),
            settings_url: None,
            can_grant: false,
        }
    };

    // 2. User Folders (Desktop, Documents, Downloads)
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
                    "Denied: {}{}",
                    denied.join(", "),
                    if is_macos {
                        " (allow in System Settings -> Files & Folders)"
                    } else {
                        ""
                    }
                ),
                settings_url: is_macos.then(|| MACOS_SETTINGS_FILES_AND_FOLDERS.to_string()),
                can_grant: true,
            }
        } else if !ok.is_empty() {
            PermissionEntry {
                id: PermissionId::UserFolders,
                requirement: PermissionId::UserFolders.requirement(),
                status: PermissionStatus::Granted,
                detail: format!("Accessible: {}", ok.join(", ")),
                settings_url: is_macos.then(|| MACOS_SETTINGS_FILES_AND_FOLDERS.to_string()),
                can_grant: true,
            }
        } else {
            PermissionEntry {
                id: PermissionId::UserFolders,
                requirement: PermissionId::UserFolders.requirement(),
                status: PermissionStatus::Granted,
                detail: lang
                    .pick(
                        "Standard personal folders verified",
                        "Đã xác minh quyền thư mục cá nhân chuẩn",
                    )
                    .to_string(),
                settings_url: is_macos.then(|| MACOS_SETTINGS_FILES_AND_FOLDERS.to_string()),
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
            settings_url: Some(MACOS_SETTINGS_FILES_AND_FOLDERS.to_string()),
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

    // 3. App Management (macOS 13+ TCC)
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
            settings_url: Some(MACOS_SETTINGS_APP_MANAGEMENT.to_string()),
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

    // 4. Removable & External Volumes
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
            settings_url: Some(MACOS_SETTINGS_FILES_AND_FOLDERS.to_string()),
            can_grant: true,
        }
    } else {
        PermissionEntry {
            id: PermissionId::RemovableVolumes,
            requirement: PermissionId::RemovableVolumes.requirement(),
            status: PermissionStatus::Granted,
            detail: lang
                .pick(
                    "External mounts follow standard OS permissions",
                    "Ổ gắn ngoài tuân theo quyền chuẩn của hệ điều hành",
                )
                .to_string(),
            settings_url: None,
            can_grant: false,
        }
    };

    // 5. Automation (macOS AppleEvents TCC)
    let automation_entry = if is_macos {
        let tcc_allowed = query_macos_service("kTCCServiceAppleEvents");
        let (status, detail) = if profile.privilege == PrivilegeLevel::Root {
            (
                PermissionStatus::Granted,
                "Running with root privileges".to_string(),
            )
        } else if tcc_allowed == Some(true) {
            (
                PermissionStatus::Granted,
                "Allowed in macOS Automation (AppleEvents) TCC".to_string(),
            )
        } else if tcc_allowed == Some(false) {
            (
                PermissionStatus::ActionRequired,
                "Denied in Automation — allow System Events in System Settings".to_string(),
            )
        } else {
            (
                PermissionStatus::PromptOnRequest,
                "Prompts on first graceful app quit (System Settings -> Automation)".to_string(),
            )
        };
        PermissionEntry {
            id: PermissionId::Automation,
            requirement: PermissionId::Automation.requirement(),
            status,
            detail,
            settings_url: Some(MACOS_SETTINGS_AUTOMATION.to_string()),
            can_grant: true,
        }
    } else {
        PermissionEntry {
            id: PermissionId::Automation,
            requirement: PermissionId::Automation.requirement(),
            status: PermissionStatus::NotRequired,
            detail: "macOS Automation TCC only".to_string(),
            settings_url: None,
            can_grant: false,
        }
    };

    // 6. Accessibility (macOS Accessibility TCC / AXIsProcessTrusted)
    let accessibility_entry = if is_macos {
        let ax_trusted = probe
            .macos_accessibility_trusted()
            .or_else(|| query_macos_service("kTCCServiceAccessibility"));
        let (status, detail) = if profile.privilege == PrivilegeLevel::Root {
            (
                PermissionStatus::Granted,
                "Running with root privileges".to_string(),
            )
        } else if ax_trusted == Some(true) {
            (
                PermissionStatus::Granted,
                "Trusted in macOS Accessibility (AXIsProcessTrusted)".to_string(),
            )
        } else if ax_trusted == Some(false) {
            (
                PermissionStatus::ActionRequired,
                "Not trusted in Accessibility — optional for advanced window picking".to_string(),
            )
        } else {
            (
                PermissionStatus::PromptOnRequest,
                "Optional: verify in System Settings -> Accessibility".to_string(),
            )
        };
        PermissionEntry {
            id: PermissionId::Accessibility,
            requirement: PermissionId::Accessibility.requirement(),
            status,
            detail,
            settings_url: Some(MACOS_SETTINGS_ACCESSIBILITY.to_string()),
            can_grant: true,
        }
    } else {
        PermissionEntry {
            id: PermissionId::Accessibility,
            requirement: PermissionId::Accessibility.requirement(),
            status: PermissionStatus::NotRequired,
            detail: "macOS Accessibility TCC only".to_string(),
            settings_url: None,
            can_grant: false,
        }
    };

    // 7. Touch ID for sudo
    let tid = match touchid_override {
        Some(ov) => ov.clone(),
        None => probe.touchid_status(profile),
    };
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

    // 8. Code Signing Stability (macOS)
    let macos_signature = if is_macos {
        probe.macos_app_signature()
    } else {
        None
    };
    let signing_entry = if is_macos {
        let (status, detail) = match macos_signature.as_ref() {
            Some(sig) if sig.preserves_tcc_across_updates => {
                let auth = match &sig.kind {
                    MacosSigningKindSummary::AppleDeveloperId { authority, .. }
                    | MacosSigningKindSummary::LocalCertificate { authority, .. } => {
                        authority.as_str()
                    }
                    _ => "persistent certificate",
                };
                (
                    PermissionStatus::Granted,
                    format!("Signed with persistent identity ({auth})"),
                )
            }
            Some(sig) => match &sig.kind {
                MacosSigningKindSummary::AdHoc { .. } => (
                    PermissionStatus::ActionRequired,
                    "Ad-hoc signature resets TCC grants on update — stabilize signing".to_string(),
                ),
                MacosSigningKindSummary::Unsigned => (
                    PermissionStatus::ActionRequired,
                    "Unsigned binary — stabilize code signing to preserve macOS TCC".to_string(),
                ),
                MacosSigningKindSummary::LocalCertificate { authority, .. } => (
                    PermissionStatus::ActionRequired,
                    format!("Local cert `{authority}` lacks persistent designated requirement"),
                ),
                MacosSigningKindSummary::AppleDeveloperId { authority, .. } => (
                    PermissionStatus::PromptOnRequest,
                    format!("Developer ID `{authority}` uses cdhash requirement"),
                ),
            },
            None => (
                PermissionStatus::PromptOnRequest,
                "Bundle signature unavailable in current context".to_string(),
            ),
        };
        PermissionEntry {
            id: PermissionId::CodeSigning,
            requirement: PermissionId::CodeSigning.requirement(),
            status,
            detail,
            settings_url: None,
            can_grant: !status.is_granted(),
        }
    } else {
        PermissionEntry {
            id: PermissionId::CodeSigning,
            requirement: PermissionId::CodeSigning.requirement(),
            status: PermissionStatus::NotRequired,
            detail: "macOS bundle code-signing stability only".to_string(),
            settings_url: None,
            can_grant: false,
        }
    };

    // 9. Helper Service (Linux / macOS / Windows)
    let helper_status = probe.probe_helper_status(profile);
    let helper_entry = PermissionEntry {
        id: PermissionId::HelperService,
        requirement: PermissionId::HelperService.requirement(),
        status: if helper_status.running {
            PermissionStatus::Granted
        } else if helper_status.installed {
            PermissionStatus::ActionRequired
        } else {
            PermissionStatus::PromptOnRequest
        },
        detail: if helper_status.detail.is_empty() {
            lang.pick(
                "Optional broomie-helper daemon not installed",
                "Dịch vụ broomie-helper tùy chọn chưa được cài đặt",
            )
            .to_string()
        } else {
            helper_status.detail.clone()
        },
        settings_url: None,
        can_grant: !helper_status.running,
    };

    // 10. Administrator Elevation (Linux / macOS / Windows)
    let elev_ready =
        profile.privilege != PrivilegeLevel::User || profile.preferred_elevation().is_some();
    let admin_entry = PermissionEntry {
        id: PermissionId::AdminElevation,
        requirement: PermissionId::AdminElevation.requirement(),
        status: if elev_ready || has_passwordless_elevation {
            PermissionStatus::Granted
        } else {
            PermissionStatus::ActionRequired
        },
        detail: elevation_detail(profile, has_passwordless_elevation, lang),
        settings_url: None,
        can_grant: !elev_ready && !has_passwordless_elevation,
    };

    // 11 & 12. Windows Backup Privilege & VSS / Raw Disk Access
    let windows_privileges = probe.probe_windows_privileges(profile);
    let win_backup_entry = if is_windows {
        let (status, detail) = if windows_privileges.has_backup_privilege {
            let state = if windows_privileges.backup_privilege_enabled {
                "enabled"
            } else {
                "present (adjusted on demand)"
            };
            (
                PermissionStatus::Granted,
                format!("SeBackupPrivilege {state} in process token"),
            )
        } else if windows_privileges.is_elevated || helper_status.running {
            (
                PermissionStatus::Granted,
                "Privileged backup access available via elevated/helper context".to_string(),
            )
        } else if profile.preferred_elevation() == Some(ElevationTool::WindowsUac) {
            (
                PermissionStatus::PromptOnRequest,
                "SeBackupPrivilege available via UAC elevation or BroomieHelper service"
                    .to_string(),
            )
        } else {
            (
                PermissionStatus::ActionRequired,
                "SeBackupPrivilege missing from current token".to_string(),
            )
        };
        PermissionEntry {
            id: PermissionId::WindowsBackupPrivilege,
            requirement: PermissionId::WindowsBackupPrivilege.requirement(),
            status,
            detail,
            settings_url: None,
            can_grant: !status.is_granted(),
        }
    } else {
        PermissionEntry {
            id: PermissionId::WindowsBackupPrivilege,
            requirement: PermissionId::WindowsBackupPrivilege.requirement(),
            status: PermissionStatus::NotRequired,
            detail: "Windows token privilege only".to_string(),
            settings_url: None,
            can_grant: false,
        }
    };

    let win_raw_entry = if is_windows {
        let (status, detail) = if windows_privileges.raw_disk_accessible {
            (
                PermissionStatus::Granted,
                if windows_privileges.vss_service_available {
                    "Raw volume access verified & VSS service available".to_string()
                } else {
                    "Raw volume access verified".to_string()
                },
            )
        } else if windows_privileges.is_elevated {
            (
                PermissionStatus::Granted,
                "Running as Administrator with raw volume & VSS access".to_string(),
            )
        } else if profile.preferred_elevation() == Some(ElevationTool::WindowsUac) {
            (
                PermissionStatus::PromptOnRequest,
                if windows_privileges.vss_service_available {
                    "VSS available — raw disk access prompts via Windows UAC".to_string()
                } else {
                    "Raw disk access prompts via Windows UAC on demand".to_string()
                },
            )
        } else {
            (
                PermissionStatus::ActionRequired,
                "Raw volume / VSS access requires Administrator elevation".to_string(),
            )
        };
        PermissionEntry {
            id: PermissionId::WindowsRawDiskAccess,
            requirement: PermissionId::WindowsRawDiskAccess.requirement(),
            status,
            detail,
            settings_url: None,
            can_grant: !status.is_granted(),
        }
    } else {
        PermissionEntry {
            id: PermissionId::WindowsRawDiskAccess,
            requirement: PermissionId::WindowsRawDiskAccess.requirement(),
            status: PermissionStatus::NotRequired,
            detail: "Windows VSS/Raw volume access only".to_string(),
            settings_url: None,
            can_grant: false,
        }
    };

    let stale_tcc_likely = is_macos
        && fda_entry.status == PermissionStatus::ActionRequired
        && (probe.query_macos_tcc_client_allowed(&tcc_db, "kTCCServiceSystemPolicyAllFiles")
            == Some(true)
            || macos_signature.as_ref().is_none_or(|sig| {
                matches!(
                    sig.kind,
                    MacosSigningKindSummary::AdHoc { .. } | MacosSigningKindSummary::Unsigned
                )
            }));

    let checked_at_label = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| format_utc_hms(d.as_secs()));

    SystemPermissionsSnapshot {
        is_macos,
        is_windows,
        is_linux,
        entries: vec![
            fda_entry,
            folders_entry,
            app_mgmt_entry,
            volumes_entry,
            automation_entry,
            accessibility_entry,
            touchid_entry,
            signing_entry,
            helper_entry,
            admin_entry,
            win_backup_entry,
            win_raw_entry,
        ],
        checked_at_label,
        last_action_note: previous_note,
        folders_probed: probe_folders || fda_granted || !is_macos,
        macos_signature,
        stale_tcc_likely,
        helper_status,
        windows_privileges,
    }
}

/// Probes + executes a non-elevated permission request or opens macOS System Settings.
#[must_use]
pub fn grant_single_permission(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    has_passwordless_elevation: bool,
    id: PermissionId,
    touchid_override: Option<&TouchIdProbeStatus>,
    lang: Language,
) -> SystemPermissionsSnapshot {
    let probe_folders = matches!(
        id,
        PermissionId::UserFolders | PermissionId::RemovableVolumes
    );
    let mut snapshot = inspect_system_permissions_with_opts(
        &SystemPermissionProbe,
        profile,
        paths,
        has_passwordless_elevation,
        probe_folders,
        None,
        touchid_override,
        lang,
    );
    snapshot.last_action_note =
        execute_single_permission_action(&SystemPermissionProbe, &snapshot, profile, id, lang);
    snapshot
}

/// Request/Grant a single permission item using an injectable `probe`.
#[must_use]
pub fn grant_single_permission_with<P: PermissionHostProbe>(
    probe: &P,
    profile: &PlatformProfile,
    paths: &StandardPaths,
    has_passwordless_elevation: bool,
    id: PermissionId,
    lang: Language,
) -> SystemPermissionsSnapshot {
    let probe_folders = matches!(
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
    snapshot.last_action_note =
        execute_single_permission_action(probe, &snapshot, profile, id, lang);
    snapshot
}

fn execute_single_permission_action<P: PermissionHostProbe>(
    probe: &P,
    snapshot: &SystemPermissionsSnapshot,
    profile: &PlatformProfile,
    id: PermissionId,
    lang: Language,
) -> Option<String> {
    let is_macos = snapshot.is_macos;
    let _ = profile;
    match id {
        PermissionId::FullDiskAccess
        | PermissionId::AppManagement
        | PermissionId::Automation
        | PermissionId::Accessibility => {
            if is_macos {
                let url = id.settings_url().unwrap_or(MACOS_SETTINGS_FULL_DISK_ACCESS);
                match probe.open_macos_settings_url(url) {
                    Ok(()) => Some(
                        lang.pick(
                            "Opened macOS System Settings for Broomie permission. Toggle ON and refresh.",
                            "Đã mở Cài đặt hệ thống macOS. Bật quyền cho Broomie rồi làm mới.",
                        )
                        .to_string(),
                    ),
                    Err(err) => Some(err),
                }
            } else {
                Some(format!("{} is macOS-only.", id.title(lang)))
            }
        }
        PermissionId::UserFolders | PermissionId::RemovableVolumes => {
            let denied = snapshot
                .entry(id)
                .is_some_and(|e| e.status == PermissionStatus::ActionRequired);
            if is_macos && denied {
                let url = id
                    .settings_url()
                    .unwrap_or(MACOS_SETTINGS_FILES_AND_FOLDERS);
                match probe.open_macos_settings_url(url) {
                    Ok(()) => Some(
                        lang.pick(
                            "Opened Files & Folders settings for Broomie.",
                            "Đã mở Cài đặt Tệp & Thư mục cho Broomie.",
                        )
                        .to_string(),
                    ),
                    Err(err) => Some(err),
                }
            } else {
                Some(format!(
                    "{}: {}",
                    lang.pick("Verified", "Đã kiểm tra"),
                    id.title(lang)
                ))
            }
        }
        PermissionId::TouchIdSudo => {
            if is_macos {
                Some(
                    lang.pick(
                        "Switch to System & Settings -> Optimize to toggle Touch ID sudo (/etc/pam.d/sudo_local).",
                        "Chuyển tới Hệ thống & Cài đặt -> Tối ưu để bật/tắt Touch ID sudo (/etc/pam.d/sudo_local).",
                    )
                    .to_string(),
                )
            } else {
                Some("Touch ID sudo is macOS-only.".to_string())
            }
        }
        PermissionId::CodeSigning => {
            if is_macos {
                Some(
                    lang.pick(
                        "Run `broomie permissions stabilize-signing` to pin a local signing identity.",
                        "Chạy `broomie permissions stabilize-signing` để ổn định chứng chỉ ký cục bộ.",
                    )
                    .to_string(),
                )
            } else {
                Some("Code signing stabilization is macOS-only.".to_string())
            }
        }
        PermissionId::HelperService => Some(snapshot.helper_status.detail.clone()),
        PermissionId::AdminElevation => Some(
            lang.pick(
                "Broomie elevates per action via sudo / pkexec / osascript / UAC when required.",
                "Broomie nâng quyền theo từng tác vụ qua sudo / pkexec / osascript / UAC khi cần.",
            )
            .to_string(),
        ),
        PermissionId::WindowsBackupPrivilege | PermissionId::WindowsRawDiskAccess => {
            Some(snapshot.entry(id).map_or_else(
                || "Windows privilege checked.".to_string(),
                |e| e.detail.clone(),
            ))
        }
    }
}

/// Requests all missing permissions in one sweep using the production [`SystemPermissionProbe`].
#[must_use]
pub fn grant_all_missing_permissions(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    has_passwordless_elevation: bool,
    lang: Language,
) -> SystemPermissionsSnapshot {
    grant_all_missing_permissions_with(
        &SystemPermissionProbe,
        profile,
        paths,
        has_passwordless_elevation,
        lang,
    )
}

/// Requests all missing permissions in one sweep using an injectable `probe`.
#[must_use]
pub fn grant_all_missing_permissions_with<P: PermissionHostProbe>(
    probe: &P,
    profile: &PlatformProfile,
    paths: &StandardPaths,
    has_passwordless_elevation: bool,
    lang: Language,
) -> SystemPermissionsSnapshot {
    let mut snapshot = inspect_system_permissions_with_lang(
        probe,
        profile,
        paths,
        has_passwordless_elevation,
        true,
        None,
        lang,
    );

    if !snapshot.is_macos {
        snapshot.last_action_note = Some(format!(
            "{} ({}/{})",
            lang.pick("Verified system permissions", "Đã kiểm tra quyền hệ thống"),
            snapshot.granted_count(),
            snapshot.applicable_count()
        ));
        return snapshot;
    }

    let ordered_panes = [
        PermissionId::FullDiskAccess,
        PermissionId::UserFolders,
        PermissionId::AppManagement,
        PermissionId::Automation,
    ];
    let mut missing_labels: Vec<&str> = Vec::new();
    let mut primary_url: Option<(&str, &str)> = None;
    for id in ordered_panes {
        let is_missing = snapshot.entry(id).is_some_and(|e| match id {
            PermissionId::UserFolders => e.status == PermissionStatus::ActionRequired,
            _ => e.status.is_actionable(),
        });
        if is_missing {
            let title = id.title(lang);
            missing_labels.push(title);
            if primary_url.is_none()
                && let Some(url) = id.settings_url()
            {
                primary_url = Some((url, title));
            }
        }
    }

    snapshot.last_action_note = if let Some((url, opened_label)) = primary_url {
        match probe.open_macos_settings_url(url) {
            Ok(()) => Some(format!(
                "{}: {opened_label} (pending: {})",
                lang.pick("Opened System Settings", "Đã mở Cài đặt hệ thống"),
                missing_labels.join(", ")
            )),
            Err(err) => Some(err),
        }
    } else {
        Some(format!(
            "{} ({}/{})",
            lang.pick(
                "All macOS permissions verified",
                "Đã xác minh toàn bộ quyền macOS"
            ),
            snapshot.granted_count(),
            snapshot.applicable_count()
        ))
    };

    snapshot
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::detect::LinuxDistro;

    struct MockProbe {
        dirs: BTreeMap<PathBuf, PathProbeOutcome>,
        files: BTreeMap<PathBuf, PathProbeOutcome>,
        existing: BTreeSet<PathBuf>,
        touchid_enabled: bool,
        tcc_preflight: BTreeMap<String, bool>,
        tcc_allowed: BTreeMap<(PathBuf, String), bool>,
        ax_trusted: Option<bool>,
        macos_sig: Option<MacosSignatureProbeInfo>,
        helper_status: HelperProbeStatus,
        win_privs: WindowsPrivilegeProbeStatus,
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
                ax_trusted: None,
                macos_sig: None,
                helper_status: HelperProbeStatus::default(),
                win_privs: WindowsPrivilegeProbeStatus::default(),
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

        fn touchid_status(&self, profile: &PlatformProfile) -> TouchIdProbeStatus {
            TouchIdProbeStatus {
                supported_os: matches!(profile.os, OsKind::MacOs { .. }),
                enabled: self.touchid_enabled,
                legacy_sudo_has_tid: false,
                sudo_local_path: PathBuf::from("/etc/pam.d/sudo_local"),
            }
        }

        fn macos_tcc_preflight(&self, service: &str) -> Option<bool> {
            self.tcc_preflight.get(service).copied()
        }

        fn macos_accessibility_trusted(&self) -> Option<bool> {
            self.ax_trusted
        }

        fn query_macos_tcc_client_allowed(&self, tcc_db: &Path, service: &str) -> Option<bool> {
            self.tcc_allowed
                .get(&(tcc_db.to_path_buf(), service.to_string()))
                .copied()
        }

        fn macos_app_signature(&self) -> Option<MacosSignatureProbeInfo> {
            self.macos_sig.clone()
        }

        fn probe_helper_status(&self, _profile: &PlatformProfile) -> HelperProbeStatus {
            self.helper_status.clone()
        }

        fn probe_windows_privileges(
            &self,
            _profile: &PlatformProfile,
        ) -> WindowsPrivilegeProbeStatus {
            self.win_privs.clone()
        }

        fn open_macos_settings_url(&self, url: &str) -> Result<(), String> {
            self.opened_urls.borrow_mut().push(url.to_string());
            Ok(())
        }
    }

    fn macos_profile() -> PlatformProfile {
        PlatformProfile {
            os: OsKind::MacOs {
                version: "15.2".to_string(),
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

    fn windows_profile(elevated: bool) -> PlatformProfile {
        PlatformProfile {
            os: OsKind::Windows {
                build: "26100".to_string(),
            },
            arch: "x86_64".to_string(),
            hostname: "winbox".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: Some("WindowsExplorer".to_string()),
            privilege: if elevated {
                PrivilegeLevel::Administrator
            } else {
                PrivilegeLevel::User
            },
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: vec![ElevationTool::WindowsUac],
        }
    }

    #[test]
    fn macos_probes_full_superset_including_automation_accessibility_signing_and_helper() {
        let home = PathBuf::from("/Users/alice");
        let paths = StandardPaths::for_home(home.clone());
        let profile = macos_profile();

        let mut probe = MockProbe::new();
        probe
            .dirs
            .insert(home.join(".Trash"), PathProbeOutcome::Accessible);
        let user_tcc = home.join("Library/Application Support/com.apple.TCC/TCC.db");
        probe.files.insert(user_tcc, PathProbeOutcome::Accessible);
        probe
            .tcc_preflight
            .insert("kTCCServiceSystemPolicyAppBundles".to_string(), true);
        probe
            .tcc_preflight
            .insert("kTCCServiceAppleEvents".to_string(), true);
        probe.ax_trusted = Some(true);
        probe.touchid_enabled = true;
        probe.macos_sig = Some(MacosSignatureProbeInfo {
            kind: MacosSigningKindSummary::AppleDeveloperId {
                authority: "Developer ID Application: Broomie".to_string(),
                team_id: Some("TEAM123".to_string()),
            },
            identifier: Some("dev.broomie.app".to_string()),
            designated_requirement: Some("designated => anchor apple generic".to_string()),
            preserves_tcc_across_updates: true,
        });
        probe.helper_status = HelperProbeStatus {
            installed: true,
            running: true,
            endpoint: Some(PathBuf::from("/var/run/broomie-helper/helper.sock")),
            detail: "Helper socket active".to_string(),
        };

        let snap = inspect_system_permissions_with(&probe, &profile, &paths, false, false, None);
        assert!(snap.is_macos);
        assert_eq!(
            snap.entry(PermissionId::FullDiskAccess).map(|e| e.status),
            Some(PermissionStatus::Granted)
        );
        assert_eq!(
            snap.entry(PermissionId::Automation).map(|e| e.status),
            Some(PermissionStatus::Granted)
        );
        assert_eq!(
            snap.entry(PermissionId::Accessibility).map(|e| e.status),
            Some(PermissionStatus::Granted)
        );
        assert_eq!(
            snap.entry(PermissionId::CodeSigning).map(|e| e.status),
            Some(PermissionStatus::Granted)
        );
        assert_eq!(
            snap.entry(PermissionId::HelperService).map(|e| e.status),
            Some(PermissionStatus::Granted)
        );
        assert_eq!(
            snap.entry(PermissionId::WindowsBackupPrivilege)
                .map(|e| e.status),
            Some(PermissionStatus::NotRequired)
        );
        assert!(snap.all_required_granted());
    }

    #[test]
    fn windows_probes_elevation_helper_backup_privilege_and_raw_vss() {
        let home = PathBuf::from(r"C:\Users\alice");
        let paths = StandardPaths::for_home(home);
        let profile = windows_profile(true);

        let mut probe = MockProbe::new();
        probe.helper_status = HelperProbeStatus {
            installed: true,
            running: true,
            endpoint: Some(PathBuf::from(r"\\.\pipe\broomie-helper")),
            detail: "BroomieHelper service active".to_string(),
        };
        probe.win_privs = WindowsPrivilegeProbeStatus {
            is_elevated: true,
            has_backup_privilege: true,
            backup_privilege_enabled: true,
            has_manage_volume_privilege: true,
            raw_disk_accessible: true,
            vss_service_available: true,
        };

        let snap = inspect_system_permissions_with_lang(
            &probe,
            &profile,
            &paths,
            false,
            false,
            None,
            Language::Vi,
        );
        assert!(snap.is_windows);
        assert_eq!(
            snap.entry(PermissionId::FullDiskAccess).map(|e| e.status),
            Some(PermissionStatus::NotRequired)
        );
        assert_eq!(
            snap.entry(PermissionId::AdminElevation).map(|e| e.status),
            Some(PermissionStatus::Granted)
        );
        assert_eq!(
            snap.entry(PermissionId::HelperService).map(|e| e.status),
            Some(PermissionStatus::Granted)
        );
        assert_eq!(
            snap.entry(PermissionId::WindowsBackupPrivilege)
                .map(|e| e.status),
            Some(PermissionStatus::Granted)
        );
        assert_eq!(
            snap.entry(PermissionId::WindowsRawDiskAccess)
                .map(|e| e.status),
            Some(PermissionStatus::Granted)
        );
        assert_eq!(snap.applicable_count(), 6);
        assert_eq!(snap.granted_count(), 6);
    }

    #[test]
    fn linux_marks_macos_and_windows_items_not_required_and_checks_helper() {
        let home = PathBuf::from("/home/alice");
        let paths = StandardPaths::for_home(home);
        let profile = linux_profile();

        let mut probe = MockProbe::new();
        probe.helper_status = HelperProbeStatus {
            installed: true,
            running: false,
            endpoint: Some(PathBuf::from("/run/broomie-helper/helper.sock")),
            detail: "systemd unit installed (service stopped)".to_string(),
        };

        let snap = inspect_system_permissions_with(&probe, &profile, &paths, false, false, None);
        assert!(snap.is_linux);
        assert_eq!(snap.applicable_count(), 4);
        assert_eq!(
            snap.entry(PermissionId::HelperService).map(|e| e.status),
            Some(PermissionStatus::ActionRequired)
        );
        assert_eq!(
            snap.entry(PermissionId::WindowsBackupPrivilege)
                .map(|e| e.status),
            Some(PermissionStatus::NotRequired)
        );
        assert_eq!(
            snap.entry(PermissionId::Automation).map(|e| e.status),
            Some(PermissionStatus::NotRequired)
        );
        assert!(snap.all_required_granted());
    }

    #[test]
    fn parse_tcc_and_codesign_outputs_work_cross_os() {
        assert_eq!(parse_tcc_allowed_rows("dev.broomie.app|2\n"), Some(true));
        assert_eq!(parse_tcc_allowed_rows("dev.broomie.app|0\n"), Some(false));
        assert_eq!(parse_tcc_allowed_rows(""), None);

        let rows = "com.example.other|2\ndev.broomie.app|0\ncom.example.broomie|2\n";
        assert_eq!(
            parse_tcc_allowed_rows_for_clients(rows, &["dev.broomie.app"]),
            Some(false)
        );

        let dv = "\
Identifier=dev.broomie.app
Authority=Broomie Local Code Signing
TeamIdentifier=not set
";
        let dr = "# designated => identifier \"dev.broomie.app\" and certificate root = H\"0123456789abcdef0123456789abcdef01234567\"\n";
        let sig = parse_macos_codesign_output(dv, dr);
        assert!(sig.preserves_tcc_across_updates);
        assert!(matches!(
            sig.kind,
            MacosSigningKindSummary::LocalCertificate {
                cert_sha1: Some(_),
                ..
            }
        ));

        assert_eq!(
            sqlite_immutable_uri(Path::new("/Users/alice/Library/Application Support/TCC.db")),
            "file:///Users/alice/Library/Application%20Support/TCC.db?immutable=1"
        );
    }

    #[test]
    fn macos_passive_inspect_does_not_probe_user_folders_before_grant() {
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
                .any(|p| p == &home.join("Desktop"))
        );
        assert!(snap.stale_tcc_likely);

        let granted =
            grant_all_missing_permissions_with(&probe, &profile, &paths, false, Language::En);
        assert_eq!(
            granted.entry(PermissionId::UserFolders).map(|e| e.status),
            Some(PermissionStatus::Granted)
        );
        assert_eq!(
            probe.opened_urls.borrow().as_slice(),
            &[MACOS_SETTINGS_FULL_DISK_ACCESS.to_string()]
        );
    }
}
