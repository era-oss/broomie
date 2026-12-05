//! Cross-platform OS permission checklist, read-only directory probing, and macOS
//! System Settings grant helpers for `[8] Tools -> Permissions`.

use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::Path;
use std::time::Duration;

use broomie_core::platform::{
    OsKind, PlatformProfile, PrivilegeLevel, StandardPaths, run_command_bounded_os,
};
use broomie_core::{Language, TouchIdStatus, inspect_touchid_status};

pub const MACOS_SETTINGS_FULL_DISK_ACCESS: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";
pub const MACOS_SETTINGS_FILES_AND_FOLDERS: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_FilesAndFolders";
pub const MACOS_SETTINGS_APP_MANAGEMENT: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_AppBundles";

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const PROBE_MAX_BYTES: usize = 128 * 1024;
const MACOS_SYSTEM_TCC_DB: &str = "/Library/Application Support/com.apple.TCC/TCC.db";

/// Stable identifier for every OS permission surfaced in `Tools -> Permissions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PermissionId {
    FullDiskAccess,
    UserFolders,
    AppManagement,
    RemovableVolumes,
    TouchIdSudo,
    AdminElevation,
}

impl PermissionId {
    pub const ALL: [Self; 6] = [
        Self::FullDiskAccess,
        Self::UserFolders,
        Self::AppManagement,
        Self::RemovableVolumes,
        Self::TouchIdSudo,
        Self::AdminElevation,
    ];

    #[must_use]
    pub const fn title(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::FullDiskAccess, Language::En) => "Full Disk Access",
            (Self::FullDiskAccess, Language::Vi) => "Truy cập toàn bộ ổ đĩa (FDA)",
            (Self::UserFolders, Language::En) => "Files & Folders (Desktop/Documents/Downloads)",
            (Self::UserFolders, Language::Vi) => "Tệp & Thư mục (Desktop/Documents/Downloads)",
            (Self::AppManagement, Language::En) => "App Management",
            (Self::AppManagement, Language::Vi) => "Quản lý ứng dụng (App Management)",
            (Self::RemovableVolumes, Language::En) => "Removable & External Volumes",
            (Self::RemovableVolumes, Language::Vi) => "Ổ đĩa rời & Thiết bị gắn ngoài",
            (Self::TouchIdSudo, Language::En) => "Touch ID for Administrator Actions",
            (Self::TouchIdSudo, Language::Vi) => "Touch ID cho tác vụ quản trị (sudo)",
            (Self::AdminElevation, Language::En) => "On-Demand Administrator Elevation",
            (Self::AdminElevation, Language::Vi) => "Nâng quyền quản trị theo tác vụ",
        }
    }

    #[must_use]
    pub const fn description(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::FullDiskAccess, Language::En) => {
                "Needed on macOS to inspect/restore ~/.Trash, Safari caches, TCC audit, and protected containers."
            }
            (Self::FullDiskAccess, Language::Vi) => {
                "Cần trên macOS để quét/khôi phục ~/.Trash, bộ nhớ đệm Safari, kiểm tra TCC và vùng chứa được bảo vệ."
            }
            (Self::UserFolders, Language::En) => {
                "Allows Cleaner, Space Lens, Duplicate Finder, and Vault to access Desktop, Documents, and Downloads."
            }
            (Self::UserFolders, Language::Vi) => {
                "Cho phép Dọn dẹp, Space Lens, Tìm tệp trùng và Kho khôi phục truy cập Desktop, Documents và Downloads."
            }
            (Self::AppManagement, Language::En) => {
                "Allows Uninstaller and Universal App Slimmer to update or trash bundles in /Applications (macOS)."
            }
            (Self::AppManagement, Language::Vi) => {
                "Cho phép Trình gỡ cài đặt và Thu gọn ứng dụng cập nhật hoặc xóa gói ứng dụng trong /Applications (macOS)."
            }
            (Self::RemovableVolumes, Language::En) => {
                "Allows External Volume Cleaner, Space Lens, and Recovery to access removable drives."
            }
            (Self::RemovableVolumes, Language::Vi) => {
                "Cho phép Dọn ổ ngoài, Space Lens và Khôi phục truy cập ổ đĩa gắn ngoài."
            }
            (Self::TouchIdSudo, Language::En) => {
                "Configures pam_tid.so in /etc/pam.d/sudo_local for Touch ID authentication on macOS sudo."
            }
            (Self::TouchIdSudo, Language::Vi) => {
                "Cấu hình pam_tid.so trong /etc/pam.d/sudo_local để xác thực sudo bằng Touch ID trên macOS."
            }
            (Self::AdminElevation, Language::En) => {
                "Runs unprivileged by default; requests elevation on demand only for system caches, snapshots, or tuning."
            }
            (Self::AdminElevation, Language::Vi) => {
                "Chạy quyền thường mặc định; chỉ xin nâng quyền theo yêu cầu cho bộ nhớ đệm hệ thống hoặc tối ưu OS."
            }
        }
    }

    #[must_use]
    pub const fn requirement(self) -> PermissionRequirement {
        match self {
            Self::FullDiskAccess | Self::UserFolders => PermissionRequirement::Required,
            Self::AppManagement | Self::AdminElevation => PermissionRequirement::Recommended,
            Self::RemovableVolumes | Self::TouchIdSudo => PermissionRequirement::Optional,
        }
    }

    #[must_use]
    pub const fn settings_url(self) -> Option<&'static str> {
        match self {
            Self::FullDiskAccess => Some(MACOS_SETTINGS_FULL_DISK_ACCESS),
            Self::UserFolders | Self::RemovableVolumes => Some(MACOS_SETTINGS_FILES_AND_FOLDERS),
            Self::AppManagement => Some(MACOS_SETTINGS_APP_MANAGEMENT),
            Self::TouchIdSudo | Self::AdminElevation => None,
        }
    }
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionStatus {
    Granted,
    ActionRequired,
    PromptOnRequest,
    NotRequired,
}

impl PermissionStatus {
    #[must_use]
    pub const fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Granted, Language::En) => "Granted",
            (Self::Granted, Language::Vi) => "Đã cấp",
            (Self::ActionRequired, Language::En) => "Needs Action",
            (Self::ActionRequired, Language::Vi) => "Cần cấp quyền",
            (Self::PromptOnRequest, Language::En) => "Prompt / Verify",
            (Self::PromptOnRequest, Language::Vi) => "Hỏi khi dùng / Kiểm tra",
            (Self::NotRequired, Language::En) => "Not Needed",
            (Self::NotRequired, Language::Vi) => "Không cần",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionEntry {
    pub id: PermissionId,
    pub requirement: PermissionRequirement,
    pub status: PermissionStatus,
    pub detail: String,
    pub settings_url: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemPermissionsSnapshot {
    pub is_macos: bool,
    pub entries: Vec<PermissionEntry>,
    pub last_action_note: Option<String>,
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
                        "Press [r] to probe ~/.Trash & TCC.db or [Enter] to open System Settings"
                            .to_string()
                    } else {
                        "macOS TCC only — standard OS filesystem permissions apply".to_string()
                    },
                    settings_url: is_macos.then_some(MACOS_SETTINGS_FULL_DISK_ACCESS),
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
                        "Press [r] or [Enter] to verify Desktop, Documents & Downloads".to_string()
                    } else {
                        "Standard user home directory permissions".to_string()
                    },
                    settings_url: is_macos.then_some(MACOS_SETTINGS_FILES_AND_FOLDERS),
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
                    }
                }
                PermissionId::AdminElevation => PermissionEntry {
                    id,
                    requirement: id.requirement(),
                    status: if elev_granted {
                        PermissionStatus::Granted
                    } else {
                        PermissionStatus::PromptOnRequest
                    },
                    detail: profile
                        .preferred_elevation()
                        .map(|t| format!("On-demand elevation via {t:?}"))
                        .unwrap_or_else(|| "Standard prompt on demand".to_string()),
                    settings_url: None,
                },
            })
            .collect();

        Self {
            is_macos,
            entries,
            last_action_note: None,
        }
    }

    #[must_use]
    pub fn granted_count(&self) -> usize {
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
}

fn dir_probe_result(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    match std::fs::read_dir(path) {
        Ok(mut iter) => match iter.next() {
            Some(Err(err)) if err.kind() == ErrorKind::PermissionDenied => {
                Err(format!("PermissionDenied on {}", path.display()))
            }
            _ => Ok(()),
        },
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            Err(format!("PermissionDenied on {}", path.display()))
        }
        Err(_) => Ok(()),
    }
}

fn open_macos_settings_url(url: &str) -> Result<(), String> {
    let args = [OsStr::new(url)];
    let out = run_command_bounded_os("open", &args, &[], PROBE_TIMEOUT, PROBE_MAX_BYTES)
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Performs a bounded live filesystem/PAM check across all OS permission rows.
#[must_use]
pub fn probe_system_permissions(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    has_passwordless_elevation: bool,
    probe_user_folders: bool,
    touchid_override: Option<&TouchIdStatus>,
    lang: Language,
) -> SystemPermissionsSnapshot {
    let tid_owned = if matches!(profile.os, OsKind::MacOs { .. }) && touchid_override.is_none() {
        Some(inspect_touchid_status(profile))
    } else {
        None
    };
    let touchid = touchid_override.or(tid_owned.as_ref());
    let mut snap = SystemPermissionsSnapshot::baseline_for_profile(profile, touchid);
    if snap.is_macos {
        for entry in &mut snap.entries {
            match entry.id {
                PermissionId::FullDiskAccess => {
                    let trash_dir = paths.home.join(".Trash");
                    let tcc = Path::new(MACOS_SYSTEM_TCC_DB);
                    let trash_ok = dir_probe_result(&trash_dir).is_ok();
                    let tcc_ok = std::fs::File::open(tcc).is_ok();
                    if trash_ok && (!tcc.exists() || tcc_ok) {
                        entry.status = PermissionStatus::Granted;
                        entry.detail = match lang {
                            Language::En => {
                                "Verified read access to ~/.Trash and TCC database".to_string()
                            }
                            Language::Vi => {
                                "Đã xác minh quyền đọc ~/.Trash và cơ sở dữ liệu TCC".to_string()
                            }
                        };
                    } else {
                        entry.status = PermissionStatus::ActionRequired;
                        entry.detail = match lang {
                            Language::En => {
                                "Enable Broomie in System Settings -> Full Disk Access".to_string()
                            }
                            Language::Vi => {
                                "Bật Broomie trong Cài đặt hệ thống -> Full Disk Access".to_string()
                            }
                        };
                    }
                }
                PermissionId::UserFolders if probe_user_folders => {
                    let folders = [
                        paths.home.join("Desktop"),
                        paths.home.join("Documents"),
                        paths.home.join("Downloads"),
                    ];
                    let denied: Vec<_> = folders
                        .iter()
                        .filter_map(|p| dir_probe_result(p).err().map(|_| p.display().to_string()))
                        .collect();
                    if denied.is_empty() {
                        entry.status = PermissionStatus::Granted;
                        entry.detail = match lang {
                            Language::En => {
                                "Verified access to Desktop, Documents & Downloads".to_string()
                            }
                            Language::Vi => {
                                "Đã xác minh quyền truy cập Desktop, Documents & Downloads"
                                    .to_string()
                            }
                        };
                    } else {
                        entry.status = PermissionStatus::ActionRequired;
                        entry.detail = match lang {
                            Language::En => format!("Denied: {}", denied.join(", ")),
                            Language::Vi => format!("Bị từ chối: {}", denied.join(", ")),
                        };
                    }
                }
                PermissionId::RemovableVolumes if probe_user_folders => {
                    match dir_probe_result(Path::new("/Volumes")) {
                        Ok(()) => {
                            entry.status = PermissionStatus::Granted;
                            entry.detail = match lang {
                                Language::En => "/Volumes accessible".to_string(),
                                Language::Vi => "Có thể truy cập /Volumes".to_string(),
                            };
                        }
                        Err(err) => {
                            entry.status = PermissionStatus::ActionRequired;
                            entry.detail = err;
                        }
                    }
                }
                _ => {}
            }
        }
    } else if has_passwordless_elevation
        && let Some(admin) = snap
            .entries
            .iter_mut()
            .find(|e| e.id == PermissionId::AdminElevation)
    {
        admin.status = PermissionStatus::Granted;
        admin.detail = match lang {
            Language::En => "Passwordless sudo/elevation active".to_string(),
            Language::Vi => "Đã bật nâng quyền không cần mật khẩu".to_string(),
        };
    }
    snap
}

/// Probes + executes a non-elevated permission request or opens macOS System Settings.
#[must_use]
pub fn grant_single_permission(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    has_passwordless_elevation: bool,
    id: PermissionId,
    touchid_override: Option<&TouchIdStatus>,
    lang: Language,
) -> SystemPermissionsSnapshot {
    let probe_folders = matches!(
        id,
        PermissionId::UserFolders | PermissionId::RemovableVolumes
    );
    let mut snap = probe_system_permissions(
        profile,
        paths,
        has_passwordless_elevation,
        probe_folders,
        touchid_override,
        lang,
    );
    let is_macos = snap.is_macos;
    let note = match id {
        PermissionId::FullDiskAccess | PermissionId::AppManagement => {
            if is_macos {
                let url = id.settings_url().unwrap_or(MACOS_SETTINGS_FULL_DISK_ACCESS);
                match open_macos_settings_url(url) {
                    Ok(()) => match lang {
                        Language::En => {
                            "Opened macOS System Settings for Broomie permission. Toggle ON and press [r] to refresh."
                                .to_string()
                        }
                        Language::Vi => {
                            "Đã mở Cài đặt hệ thống macOS. Bật quyền cho Broomie rồi nhấn [r] để làm mới."
                                .to_string()
                        }
                    },
                    Err(err) => err,
                }
            } else {
                match lang {
                    Language::En => format!("{} is macOS-only.", id.title(lang)),
                    Language::Vi => format!("{} chỉ áp dụng trên macOS.", id.title(lang)),
                }
            }
        }
        PermissionId::UserFolders | PermissionId::RemovableVolumes => {
            let entry_denied = snap
                .entries
                .iter()
                .find(|e| e.id == id)
                .is_some_and(|e| e.status == PermissionStatus::ActionRequired);
            if is_macos && entry_denied {
                let url = id
                    .settings_url()
                    .unwrap_or(MACOS_SETTINGS_FILES_AND_FOLDERS);
                match open_macos_settings_url(url) {
                    Ok(()) => match lang {
                        Language::En => "Opened Files & Folders settings for Broomie.".to_string(),
                        Language::Vi => "Đã mở Cài đặt Tệp & Thư mục cho Broomie.".to_string(),
                    },
                    Err(err) => err,
                }
            } else {
                match lang {
                    Language::En => format!("Verified {}.", id.title(lang)),
                    Language::Vi => format!("Đã kiểm tra {}.", id.title(lang)),
                }
            }
        }
        PermissionId::TouchIdSudo => {
            if is_macos {
                match lang {
                    Language::En => "Switch to Tools -> Optimize to toggle Touch ID sudo (/etc/pam.d/sudo_local).".to_string(),
                    Language::Vi => "Chuyển tới Công cụ -> Tối ưu để bật/tắt Touch ID sudo.".to_string(),
                }
            } else {
                match lang {
                    Language::En => "Touch ID sudo is macOS-only.".to_string(),
                    Language::Vi => "Touch ID sudo chỉ hỗ trợ trên macOS.".to_string(),
                }
            }
        }
        PermissionId::AdminElevation => match lang {
            Language::En => {
                "Broomie elevates per action via sudo / pkexec / osascript / UAC when required."
                    .to_string()
            }
            Language::Vi => {
                "Broomie nâng quyền theo từng tác vụ qua sudo / pkexec / osascript / UAC khi cần."
                    .to_string()
            }
        },
    };
    snap.last_action_note = Some(note);
    snap
}
