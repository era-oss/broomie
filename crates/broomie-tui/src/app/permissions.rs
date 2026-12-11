//! Cross-platform OS permission checklist, read-only directory probing, and macOS
//! System Settings grant helpers for `[8] Tools / [9] Settings -> Permissions`.
//!
//! All OS probing types and functions delegate directly to [`broomie_core::platform::permissions`]
//! (via Layer 0/1) so zero duplicated permission probing lives in `broomie-tui`.

use broomie_core::{Language, StabilizeSigningReport, TouchIdStatus, stabilize_installed_target};

pub use broomie_core::platform::permissions::{
    MACOS_SETTINGS_ACCESSIBILITY, MACOS_SETTINGS_APP_MANAGEMENT, MACOS_SETTINGS_AUTOMATION,
    MACOS_SETTINGS_FILES_AND_FOLDERS, MACOS_SETTINGS_FULL_DISK_ACCESS, MacosSignatureProbeInfo,
    MacosSigningKindSummary, PermissionEntry, PermissionId, PermissionRequirement,
    PermissionStatus, SystemPermissionsSnapshot, TouchIdProbeStatus, grant_all_missing_permissions,
    grant_single_permission, probe_system_permissions,
};

/// Converts `broomie_core::TouchIdStatus` into the platform-level [`TouchIdProbeStatus`].
#[must_use]
pub fn touchid_probe_from_status(status: &TouchIdStatus) -> TouchIdProbeStatus {
    TouchIdProbeStatus {
        supported_os: status.supported_os,
        enabled: status.enabled,
        legacy_sudo_has_tid: status.legacy_sudo_has_tid,
        sudo_local_path: status.sudo_local_path.clone(),
    }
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
    stabilize_macos_signing_for_tui_lang(Language::En)
}

/// Stabilizes the installed macOS bundle/binary with localized error messages for `lang`.
pub fn stabilize_macos_signing_for_tui_lang(
    lang: Language,
) -> Result<StabilizeSigningReport, String> {
    let target = resolve_default_macos_signing_target()
        .ok_or_else(|| crate::i18n::tr(lang, "tui_m.perm_signing_target_missing").to_string())?;
    stabilize_installed_target(&target, false, false).map_err(|e| e.to_string())
}
