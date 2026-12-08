//! Cross-platform OS permission checklist, read-only directory probing, and macOS
//! System Settings grant helpers for `[8] Tools -> Permissions`.

use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::Path;
use std::time::Duration;

use broomie_core::platform::{
    OsKind, PlatformProfile, PrivilegeLevel, StandardPaths, run_command_bounded_os,
};
use broomie_core::{
    Language, MacosSignatureInfo, StabilizeSigningReport, TouchIdStatus, inspect_bundle_signature,
    inspect_current_app_signature, inspect_touchid_status, stabilize_installed_target,
};

use crate::i18n::tr_pick;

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
    pub fn title(self, lang: Language) -> &'static str {
        match self {
            Self::FullDiskAccess => {
                tr_pick(lang, "Full Disk Access", "Truy cập toàn bộ ổ đĩa (FDA)")
            }
            Self::UserFolders => tr_pick(
                lang,
                "Files & Folders (Desktop/Documents/Downloads)",
                "Tệp & Thư mục (Desktop/Documents/Downloads)",
            ),
            Self::AppManagement => {
                tr_pick(lang, "App Management", "Quản lý ứng dụng (App Management)")
            }
            Self::RemovableVolumes => tr_pick(
                lang,
                "Removable & External Volumes",
                "Ổ đĩa rời & Thiết bị gắn ngoài",
            ),
            Self::TouchIdSudo => tr_pick(
                lang,
                "Touch ID for Administrator Actions",
                "Touch ID cho tác vụ quản trị (sudo)",
            ),
            Self::AdminElevation => tr_pick(
                lang,
                "On-Demand Administrator Elevation",
                "Nâng quyền quản trị theo tác vụ",
            ),
        }
    }

    #[must_use]
    pub fn description(self, lang: Language) -> &'static str {
        match self {
            Self::FullDiskAccess => tr_pick(
                lang,
                "Needed on macOS to inspect/restore ~/.Trash, Safari caches, TCC audit, and protected containers.",
                "Cần trên macOS để quét/khôi phục ~/.Trash, bộ nhớ đệm Safari, kiểm tra TCC và vùng chứa được bảo vệ.",
            ),
            Self::UserFolders => tr_pick(
                lang,
                "Allows Cleaner, Space Lens, Duplicate Finder, and Vault to access Desktop, Documents, and Downloads.",
                "Cho phép Dọn dẹp, Space Lens, Tìm tệp trùng và Kho khôi phục truy cập Desktop, Documents và Downloads.",
            ),
            Self::AppManagement => tr_pick(
                lang,
                "Allows Uninstaller and Universal App Slimmer to update or trash bundles in /Applications (macOS).",
                "Cho phép Trình gỡ cài đặt và Thu gọn ứng dụng cập nhật hoặc xóa gói ứng dụng trong /Applications (macOS).",
            ),
            Self::RemovableVolumes => tr_pick(
                lang,
                "Allows External Volume Cleaner, Space Lens, and Recovery to access removable drives.",
                "Cho phép Dọn ổ ngoài, Space Lens và Khôi phục truy cập ổ đĩa gắn ngoài.",
            ),
            Self::TouchIdSudo => tr_pick(
                lang,
                "Configures pam_tid.so in /etc/pam.d/sudo_local for Touch ID authentication on macOS sudo.",
                "Cấu hình pam_tid.so trong /etc/pam.d/sudo_local để xác thực sudo bằng Touch ID trên macOS.",
            ),
            Self::AdminElevation => tr_pick(
                lang,
                "Runs unprivileged by default; requests elevation on demand only for system caches, snapshots, or tuning.",
                "Chạy quyền thường mặc định; chỉ xin nâng quyền theo yêu cầu cho bộ nhớ đệm hệ thống hoặc tối ưu OS.",
            ),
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
    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Required => tr_pick(lang, "Required", "Bắt buộc"),
            Self::Recommended => tr_pick(lang, "Recommended", "Khuyến nghị"),
            Self::Optional => tr_pick(lang, "Optional", "Tùy chọn"),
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
    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Granted => tr_pick(lang, "Granted", "Đã cấp"),
            Self::ActionRequired => tr_pick(lang, "Needs Action", "Cần cấp quyền"),
            Self::PromptOnRequest => tr_pick(lang, "Prompt / Verify", "Hỏi khi dùng / Kiểm tra"),
            Self::NotRequired => tr_pick(lang, "Not Needed", "Không cần"),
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
    pub macos_signature: Option<MacosSignatureInfo>,
}

impl SystemPermissionsSnapshot {
    /// Zero-I/O baseline snapshot derived strictly from [`PlatformProfile`] and optional [`TouchIdStatus`].
    #[must_use]
    pub fn baseline_for_profile(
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
                        tr_pick(
                            lang,
                            "Press [r] to probe ~/.Trash & TCC.db or [Enter] to open System Settings",
                            "Nhấn [r] để kiểm tra ~/.Trash & TCC.db hoặc [Enter] mở Cài đặt hệ thống",
                        )
                        .to_string()
                    } else {
                        tr_pick(
                            lang,
                            "macOS TCC only — standard OS filesystem permissions apply",
                            "Chỉ dành cho macOS TCC — áp dụng quyền tệp chuẩn của hệ điều hành",
                        )
                        .to_string()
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
                        tr_pick(
                            lang,
                            "Press [r] or [Enter] to verify Desktop, Documents & Downloads",
                            "Nhấn [r] hoặc [Enter] để kiểm tra Desktop, Documents & Downloads",
                        )
                        .to_string()
                    } else {
                        tr_pick(
                            lang,
                            "Standard user home directory permissions",
                            "Quyền thư mục người dùng tiêu chuẩn",
                        )
                        .to_string()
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
                        tr_pick(
                            lang,
                            "Required to modify or move /Applications/*.app bundles",
                            "Cần thiết để sửa đổi hoặc di chuyển các gói /Applications/*.app",
                        )
                        .to_string()
                    } else {
                        tr_pick(
                            lang,
                            "macOS App Management TCC only",
                            "Chỉ dành cho macOS App Management TCC",
                        )
                        .to_string()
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
                        tr_pick(
                            lang,
                            "/Volumes access for external USB/Thunderbolt drives",
                            "Quyền truy cập /Volumes cho ổ USB/Thunderbolt gắn ngoài",
                        )
                        .to_string()
                    } else {
                        tr_pick(
                            lang,
                            "External mounts checked via standard OS permissions",
                            "Ổ gắn ngoài được kiểm tra theo quyền chuẩn của hệ điều hành",
                        )
                        .to_string()
                    },
                    settings_url: is_macos.then_some(MACOS_SETTINGS_FILES_AND_FOLDERS),
                },
                PermissionId::TouchIdSudo => {
                    let (status, detail) = if !is_macos {
                        (
                            PermissionStatus::NotRequired,
                            tr_pick(
                                lang,
                                "macOS Touch ID PAM (/etc/pam.d/sudo_local) only",
                                "Chỉ dành cho macOS Touch ID PAM (/etc/pam.d/sudo_local)",
                            )
                            .to_string(),
                        )
                    } else if touchid.is_some_and(|t| t.enabled) {
                        (
                            PermissionStatus::Granted,
                            tr_pick(
                                lang,
                                "pam_tid.so enabled in /etc/pam.d/sudo_local",
                                "Đã bật pam_tid.so trong /etc/pam.d/sudo_local",
                            )
                            .to_string(),
                        )
                    } else {
                        (
                            PermissionStatus::ActionRequired,
                            tr_pick(
                                lang,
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
                        .map(|t| {
                            tr_pick(
                                lang,
                                &format!("On-demand elevation via {t:?}"),
                                &format!("Nâng quyền khi cần qua {t:?}"),
                            )
                            .to_string()
                        })
                        .unwrap_or_else(|| {
                            tr_pick(
                                lang,
                                "Standard prompt on demand",
                                "Hỏi xác thực tiêu chuẩn khi cần",
                            )
                            .to_string()
                        }),
                    settings_url: None,
                },
            })
            .collect();

        Self {
            is_macos,
            entries,
            last_action_note: None,
            macos_signature: None,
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
    let mut snap = SystemPermissionsSnapshot::baseline_for_profile(profile, touchid, lang);
    if snap.is_macos {
        snap.macos_signature = resolve_default_macos_signing_target()
            .and_then(|p| inspect_bundle_signature(&p).ok())
            .or_else(inspect_current_app_signature);
        for entry in &mut snap.entries {
            match entry.id {
                PermissionId::FullDiskAccess => {
                    let trash_dir = paths.home.join(".Trash");
                    let tcc = Path::new(MACOS_SYSTEM_TCC_DB);
                    let trash_ok = dir_probe_result(&trash_dir).is_ok();
                    let tcc_ok = std::fs::File::open(tcc).is_ok();
                    if trash_ok && (!tcc.exists() || tcc_ok) {
                        entry.status = PermissionStatus::Granted;
                        entry.detail = tr_pick(
                            lang,
                            "Verified read access to ~/.Trash and TCC database",
                            "Đã xác minh quyền đọc ~/.Trash và cơ sở dữ liệu TCC",
                        )
                        .to_string();
                    } else {
                        entry.status = PermissionStatus::ActionRequired;
                        entry.detail = tr_pick(
                            lang,
                            "Enable Broomie in System Settings -> Full Disk Access",
                            "Bật Broomie trong Cài đặt hệ thống -> Full Disk Access",
                        )
                        .to_string();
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
                        entry.detail = tr_pick(
                            lang,
                            "Verified access to Desktop, Documents & Downloads",
                            "Đã xác minh quyền truy cập Desktop, Documents & Downloads",
                        )
                        .to_string();
                    } else {
                        entry.status = PermissionStatus::ActionRequired;
                        entry.detail = tr_pick(
                            lang,
                            &format!("Denied: {}", denied.join(", ")),
                            &format!("Bị từ chối: {}", denied.join(", ")),
                        )
                        .to_string();
                    }
                }
                PermissionId::RemovableVolumes if probe_user_folders => {
                    match dir_probe_result(Path::new("/Volumes")) {
                        Ok(()) => {
                            entry.status = PermissionStatus::Granted;
                            entry.detail =
                                tr_pick(lang, "/Volumes accessible", "Có thể truy cập /Volumes")
                                    .to_string();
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
    }
    if has_passwordless_elevation
        && let Some(admin) = snap
            .entries
            .iter_mut()
            .find(|e| e.id == PermissionId::AdminElevation)
    {
        admin.status = PermissionStatus::Granted;
        admin.detail = broomie_i18n::tr(lang, "elevation.badge.sudo_active").to_string();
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
                    Ok(()) => tr_pick(
                        lang,
                        "Opened macOS System Settings for Broomie permission. Toggle ON and press [r] to refresh.",
                        "Đã mở Cài đặt hệ thống macOS. Bật quyền cho Broomie rồi nhấn [r] để làm mới.",
                    )
                    .to_string(),
                    Err(err) => err,
                }
            } else {
                tr_pick(
                    lang,
                    &format!("{} is macOS-only.", id.title(lang)),
                    &format!("{} chỉ áp dụng trên macOS.", id.title(lang)),
                )
                .to_string()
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
                    Ok(()) => tr_pick(
                        lang,
                        "Opened Files & Folders settings for Broomie.",
                        "Đã mở Cài đặt Tệp & Thư mục cho Broomie.",
                    )
                    .to_string(),
                    Err(err) => err,
                }
            } else {
                tr_pick(
                    lang,
                    &format!("Verified {}.", id.title(lang)),
                    &format!("Đã kiểm tra {}.", id.title(lang)),
                )
                .to_string()
            }
        }
        PermissionId::TouchIdSudo => {
            if is_macos {
                tr_pick(
                    lang,
                    "Switch to System & Settings -> Optimize to toggle Touch ID sudo (/etc/pam.d/sudo_local).",
                    "Chuyển tới Hệ thống & Cài đặt -> Tối ưu để bật/tắt Touch ID sudo (/etc/pam.d/sudo_local).",
                )
                .to_string()
            } else {
                tr_pick(
                    lang,
                    "Touch ID sudo is macOS-only.",
                    "Touch ID sudo chỉ hỗ trợ trên macOS.",
                )
                .to_string()
            }
        }
        PermissionId::AdminElevation => tr_pick(
            lang,
            "Broomie elevates per action via sudo / pkexec / osascript / UAC when required.",
            "Broomie nâng quyền theo từng tác vụ qua sudo / pkexec / osascript / UAC khi cần.",
        )
        .to_string(),
    };
    snap.last_action_note = Some(note);
    snap
}

/// Resolves the active macOS `.app` bundle or executable target for signing inspection/stabilization.
#[must_use]
pub fn resolve_default_macos_signing_target() -> Option<std::path::PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(bundle) = broomie_core::update_install::enclosing_app_bundle(&exe) {
            return Some(bundle);
        }
        let default_app = std::path::PathBuf::from("/Applications/Broomie.app");
        if default_app.is_dir() {
            return Some(default_app);
        }
        return Some(exe);
    }
    let default_app = std::path::PathBuf::from("/Applications/Broomie.app");
    default_app.is_dir().then_some(default_app)
}

/// Stabilizes the installed macOS bundle/binary using the persistent local signing identity.
pub fn stabilize_macos_signing_for_tui() -> Result<StabilizeSigningReport, String> {
    let target = resolve_default_macos_signing_target()
        .ok_or_else(|| "Could not determine Broomie.app or executable path".to_string())?;
    stabilize_installed_target(&target, false, false).map_err(|e| e.to_string())
}
