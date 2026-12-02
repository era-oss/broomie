use std::path::{Path, PathBuf};

use broomie_platform::{ElevationPlan, OsKind, PlatformProfile};
use serde::{Deserialize, Serialize};

const SUDO_LOCAL_PATH: &str = "/etc/pam.d/sudo_local";
const LEGACY_SUDO_PATH: &str = "/etc/pam.d/sudo";
const PAM_TID_LINE: &str = "auth       sufficient     pam_tid.so";

/// Snapshot of macOS Touch ID (`pam_tid.so`) configuration in `/etc/pam.d/sudo_local`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TouchIdStatus {
    /// `true` on macOS hosts where `/etc/pam.d/sudo_local` is supported.
    pub supported_os: bool,
    /// `true` if `pam_tid.so` is actively enabled (via `sudo_local` or legacy `sudo`).
    pub enabled: bool,
    /// `true` if `/etc/pam.d/sudo` directly contains an active `pam_tid.so` rule.
    pub legacy_sudo_has_tid: bool,
    /// Canonical path to `sudo_local` (`/etc/pam.d/sudo_local`).
    pub sudo_local_path: PathBuf,
}

fn is_active_pam_tid_line(line: &str) -> bool {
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
}

/// Returns `true` when PAM configuration content contains an uncommented
/// `auth sufficient pam_tid.so` or `auth required pam_tid.so` rule.
pub fn parse_pam_tid_enabled(content: &str) -> bool {
    content.lines().any(is_active_pam_tid_line)
}

/// Idempotently renders `/etc/pam.d/sudo_local` with `auth sufficient pam_tid.so` enabled or
/// disabled while preserving all other user configuration lines and comments.
pub fn render_sudo_local_with_tid(existing: Option<&str>, enable: bool) -> String {
    let raw = existing.unwrap_or("");
    let mut lines: Vec<&str> = raw.lines().collect();

    if enable {
        if parse_pam_tid_enabled(raw) {
            let mut out = lines.join("\n");
            if !out.is_empty() {
                out.push('\n');
            }
            return out;
        }
        lines.push(PAM_TID_LINE);
        let mut out = lines.join("\n");
        out.push('\n');
        out
    } else {
        let filtered: Vec<&str> = lines
            .into_iter()
            .filter(|line| !is_active_pam_tid_line(line))
            .collect();
        if filtered.is_empty() {
            return String::new();
        }
        let mut out = filtered.join("\n");
        out.push('\n');
        out
    }
}

/// Inspects macOS Touch ID status using custom PAM paths (useful for unit testing).
pub fn inspect_touchid_status_at(
    profile: &PlatformProfile,
    sudo_local_path: &Path,
    legacy_sudo_path: &Path,
) -> TouchIdStatus {
    let supported_os = matches!(profile.os, OsKind::MacOs { .. });
    if !supported_os {
        return TouchIdStatus {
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

    TouchIdStatus {
        supported_os: true,
        enabled: sudo_local_has_tid || legacy_sudo_has_tid,
        legacy_sudo_has_tid,
        sudo_local_path: sudo_local_path.to_path_buf(),
    }
}

/// Inspects the host's `/etc/pam.d/sudo_local` and `/etc/pam.d/sudo` for Touch ID sudo support.
pub fn inspect_touchid_status(profile: &PlatformProfile) -> TouchIdStatus {
    inspect_touchid_status_at(
        profile,
        Path::new(SUDO_LOCAL_PATH),
        Path::new(LEGACY_SUDO_PATH),
    )
}

fn shell_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Builds a privilege-elevation plan that atomically writes `rendered_content` to
/// `/etc/pam.d/sudo_local` with `0444` permissions on macOS.
///
/// Returns `None` on non-macOS profiles or if `rendered_content` contains NUL bytes.
pub fn build_touchid_elevation_plan(
    profile: &PlatformProfile,
    enable: bool,
    rendered_content: &str,
) -> Option<ElevationPlan> {
    if !matches!(profile.os, OsKind::MacOs { .. }) || rendered_content.contains('\0') {
        return None;
    }

    let quoted = shell_single_quote(rendered_content);
    let script = format!(
        "tmp=$(mktemp /etc/pam.d/.sudo_local.XXXXXX) && printf '%s' {quoted} > \"$tmp\" && chmod 0444 \"$tmp\" && mv -f \"$tmp\" {SUDO_LOCAL_PATH}"
    );
    let description = if enable {
        "Enable Touch ID for sudo in /etc/pam.d/sudo_local (0444)"
    } else {
        "Disable Touch ID for sudo in /etc/pam.d/sudo_local (0444)"
    };

    ElevationPlan::for_command(profile, "sh", &["-c", &script], description)
}
