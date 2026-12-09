//! Cross-platform permission readiness model, Core probing integration, and Grant/Request
//! orchestration for the dedicated Settings -> Permissions tab.
//!
//! All OS-specific permission detection, TCC probing, code-signature inspection, and grant
//! execution live in [`broomie_core::platform::permissions`] (`broomie-platform`) and run via
//! [`broomie_core::CoreCommand::ProbeSystemPermissions`] / [`broomie_core::CoreEvent::SystemPermissionsProbed`]
//! without duplicating OS probing logic inside `broomie-gui`.

use broomie_core::platform::PlatformProfile;
pub use broomie_core::platform::permissions::{
    HelperProbeStatus, MACOS_SETTINGS_ACCESSIBILITY, MACOS_SETTINGS_APP_MANAGEMENT,
    MACOS_SETTINGS_AUTOMATION, MACOS_SETTINGS_FILES_AND_FOLDERS, MACOS_SETTINGS_FULL_DISK_ACCESS,
    MacosSignatureProbeInfo, MacosSigningKindSummary, PathProbeOutcome, PermissionEntry,
    PermissionHostProbe, PermissionId, PermissionRequirement, PermissionStatus,
    SystemPermissionProbe, SystemPermissionsSnapshot, TouchIdProbeStatus,
    WindowsPrivilegeProbeStatus, grant_all_missing_permissions_with, grant_single_permission_with,
    inspect_system_permissions_with, inspect_system_permissions_with_lang,
};
use broomie_core::{Language, TouchIdStatus};

/// Converts Core's [`TouchIdStatus`] report into [`broomie_core::platform::permissions::TouchIdProbeStatus`].
#[must_use]
pub fn touchid_probe_from_core(status: &TouchIdStatus) -> TouchIdProbeStatus {
    TouchIdProbeStatus {
        supported_os: status.supported_os,
        enabled: status.enabled,
        legacy_sudo_has_tid: status.legacy_sudo_has_tid,
        sudo_local_path: status.sudo_local_path.clone(),
    }
}

/// Builds a zero-I/O baseline [`SystemPermissionsSnapshot`] localized for `lang` from
/// [`PlatformProfile`] and optional [`TouchIdStatus`].
#[must_use]
pub fn baseline_for_profile_with_touchid(
    profile: &PlatformProfile,
    touchid: Option<&TouchIdStatus>,
    lang: Language,
) -> SystemPermissionsSnapshot {
    let probe = touchid.map(touchid_probe_from_core);
    SystemPermissionsSnapshot::baseline_for_profile(profile, probe.as_ref(), lang)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use broomie_core::platform::{
        ElevationTool, LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths,
    };

    use super::*;

    struct FakeProbe {
        accessible_dirs: BTreeSet<PathBuf>,
        denied_dirs: BTreeSet<PathBuf>,
        opened_urls: Mutex<Vec<String>>,
    }

    impl FakeProbe {
        fn new() -> Self {
            Self {
                accessible_dirs: BTreeSet::new(),
                denied_dirs: BTreeSet::new(),
                opened_urls: Mutex::new(Vec::new()),
            }
        }
    }

    impl PermissionHostProbe for FakeProbe {
        fn probe_dir(&self, path: &Path) -> PathProbeOutcome {
            if self.accessible_dirs.contains(path) {
                PathProbeOutcome::Accessible
            } else if self.denied_dirs.contains(path) {
                PathProbeOutcome::PermissionDenied
            } else {
                PathProbeOutcome::NotPresent
            }
        }

        fn probe_file_read(&self, path: &Path) -> PathProbeOutcome {
            self.probe_dir(path)
        }

        fn path_exists(&self, path: &Path) -> bool {
            self.accessible_dirs.contains(path) || self.denied_dirs.contains(path)
        }

        fn touchid_status(&self, profile: &PlatformProfile) -> TouchIdProbeStatus {
            TouchIdProbeStatus {
                supported_os: matches!(profile.os, OsKind::MacOs { .. }),
                enabled: false,
                legacy_sudo_has_tid: false,
                sudo_local_path: PathBuf::from("/etc/pam.d/sudo_local"),
            }
        }

        fn query_macos_tcc_client_allowed(&self, _tcc_db: &Path, _service: &str) -> Option<bool> {
            None
        }

        fn open_macos_settings_url(&self, url: &str) -> Result<(), String> {
            self.opened_urls
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(url.to_string());
            Ok(())
        }
    }

    #[test]
    fn baseline_reflects_touchid_and_platform_readiness() {
        let mut mac_profile = PlatformProfile {
            os: OsKind::MacOs {
                version: "15.2".to_string(),
            },
            arch: "aarch64".to_string(),
            hostname: "test-host".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: vec![ElevationTool::Osascript, ElevationTool::Sudo],
        };
        let touchid = TouchIdStatus {
            supported_os: true,
            enabled: true,
            legacy_sudo_has_tid: false,
            sudo_local_path: PathBuf::from("/etc/pam.d/sudo_local"),
        };
        let snap = baseline_for_profile_with_touchid(&mac_profile, Some(&touchid), Language::En);
        assert!(!snap.folders_probed);
        assert_eq!(
            snap.entry(PermissionId::TouchIdSudo).map(|e| e.status),
            Some(PermissionStatus::Granted)
        );
        assert_eq!(
            snap.entry(PermissionId::FullDiskAccess).map(|e| e.status),
            Some(PermissionStatus::PromptOnRequest)
        );

        mac_profile.os = OsKind::Linux(LinuxDistro::Ubuntu);
        let linux_snap = baseline_for_profile_with_touchid(&mac_profile, None, Language::Vi);
        assert!(linux_snap.folders_probed);
        assert_eq!(
            linux_snap
                .entry(PermissionId::FullDiskAccess)
                .map(|e| e.status),
            Some(PermissionStatus::NotRequired)
        );
        assert_eq!(
            linux_snap
                .entry(PermissionId::UserFolders)
                .map(|e| e.status),
            Some(PermissionStatus::Granted)
        );
    }

    #[test]
    fn grant_single_permission_delegates_to_shared_platform_probe() {
        let profile = PlatformProfile {
            os: OsKind::MacOs {
                version: "15.2".to_string(),
            },
            arch: "aarch64".to_string(),
            hostname: "test-host".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: vec![ElevationTool::Osascript],
        };
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let mut probe = FakeProbe::new();
        probe.denied_dirs.insert(paths.home.join(".Trash"));
        let snap = grant_single_permission_with(
            &probe,
            &profile,
            &paths,
            false,
            PermissionId::FullDiskAccess,
            Language::En,
        );
        assert_eq!(
            snap.entry(PermissionId::FullDiskAccess).map(|e| e.status),
            Some(PermissionStatus::ActionRequired)
        );
        assert_eq!(
            *probe.opened_urls.lock().expect("lock"),
            vec![MACOS_SETTINGS_FULL_DISK_ACCESS.to_string()]
        );
    }
}
