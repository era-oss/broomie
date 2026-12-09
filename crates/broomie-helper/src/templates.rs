use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::peer_auth::{
    DEFAULT_LINUX_HELPER_SOCKET, DEFAULT_MACOS_HELPER_SOCKET, DEFAULT_WINDOWS_HELPER_PIPE,
    build_helper_pipe_sddl,
};
use crate::protocol::HelperError;

/// Canonical systemd unit name for the opt-in `broomie-helper` service.
pub const SYSTEMD_HELPER_UNIT_NAME: &str = "broomie-helper.service";

/// Canonical macOS LaunchDaemon / SMAppService label.
pub const MACOS_HELPER_LABEL: &str = "dev.broomie.helper";

/// Canonical macOS parent app bundle identifier for TCC & Login Items attribution.
pub const MACOS_APP_BUNDLE_ID: &str = "dev.broomie.app";

/// Canonical Windows Service name.
pub const WINDOWS_HELPER_SERVICE_NAME: &str = "BroomieHelper";

/// macOS `SMAppService.daemon(plistName:)` + LaunchDaemon installation metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MacosSmAppServicePlan {
    pub label: String,
    pub plist_name: String,
    pub plist_install_path: String,
    pub bundle_program: String,
    pub mach_service_name: String,
    pub socket_path: String,
    pub allowed_uid: u32,
    pub launchd_plist: String,
}

/// Windows minimal Service (`BroomieHelper`) installation plan using LocalService + strict pipe SDDL.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowsHelperServicePlan {
    pub service_name: String,
    pub display_name: String,
    pub binary_path: String,
    pub service_account: String,
    pub required_privileges: Vec<String>,
    pub pipe_name: String,
    pub pipe_sddl: String,
    pub sc_create_args: Vec<String>,
    pub sc_privs_args: Vec<String>,
}

/// Renders a hardened systemd service unit file for the opt-in `broomie-helper` daemon.
pub fn render_systemd_unit(helper_bin: &Path, allowed_uid: u32) -> String {
    let bin_escaped = escape_systemd_arg(&helper_bin.display().to_string());
    format!(
        "\
[Unit]
Description=Broomie Minimal-Privilege Opt-In Helper
Documentation=https://github.com/era-oss/broomie
After=local-fs.target

[Service]
Type=simple
User={allowed_uid}
ExecStart={bin_escaped} --allowed-uid {allowed_uid} --socket {DEFAULT_LINUX_HELPER_SOCKET}
Restart=on-failure
RestartSec=3s
RuntimeDirectory=broomie-helper
RuntimeDirectoryMode=0700

# Minimal capability set (CO-RE eBPF, safe nice, read-only inspection)
AmbientCapabilities=CAP_BPF CAP_PERFMON CAP_SYS_NICE CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_SYS_NICE CAP_DAC_READ_SEARCH

# Hardened sandboxing
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
"
    )
}

/// Renders a hardened macOS LaunchDaemon plist compatible with `launchd` and `SMAppService`.
pub fn render_macos_launchd_plist(helper_bin: &Path, allowed_uid: u32) -> String {
    let bin_xml = escape_xml(&helper_bin.display().to_string());
    let uid_str = allowed_uid.to_string();
    format!(
        "\
<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
    <key>Label</key>
    <string>{MACOS_HELPER_LABEL}</string>
    <key>AssociatedBundleIdentifiers</key>
    <string>{MACOS_APP_BUNDLE_ID}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{bin_xml}</string>
        <string>--allowed-uid</string>
        <string>{uid_str}</string>
        <string>--socket</string>
        <string>{DEFAULT_MACOS_HELPER_SOCKET}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>StandardOutPath</key>
    <string>/var/log/broomie-helper.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/broomie-helper.err.log</string>
</dict>
</plist>
"
    )
}

/// Renders full macOS `SMAppService` + LaunchDaemon registration metadata.
pub fn render_macos_sm_app_service_plan(
    helper_bin: &Path,
    allowed_uid: u32,
) -> MacosSmAppServicePlan {
    MacosSmAppServicePlan {
        label: MACOS_HELPER_LABEL.to_string(),
        plist_name: format!("{MACOS_HELPER_LABEL}.plist"),
        plist_install_path: format!("/Library/LaunchDaemons/{MACOS_HELPER_LABEL}.plist"),
        bundle_program: format!("Contents/Library/LaunchServices/{MACOS_HELPER_LABEL}"),
        mach_service_name: MACOS_HELPER_LABEL.to_string(),
        socket_path: DEFAULT_MACOS_HELPER_SOCKET.to_string(),
        allowed_uid,
        launchd_plist: render_macos_launchd_plist(helper_bin, allowed_uid),
    }
}

fn validate_windows_service_bin_path(helper_bin: &Path) -> Result<String, HelperError> {
    let raw = helper_bin.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() || raw.len() != trimmed.len() {
        return Err(HelperError::InvalidEndpoint(
            "helper binary path must be non-empty without leading/trailing whitespace".to_string(),
        ));
    }
    if raw.chars().any(char::is_control)
        || raw.contains(['"', ';', '&', '|', '`', '$', '<', '>', '%', '^'])
    {
        return Err(HelperError::InvalidEndpoint(format!(
            "helper binary path contains disallowed shell/quoting characters: {raw}"
        )));
    }
    Ok(raw.into_owned())
}

/// Renders a minimal-privilege Windows Service (`BroomieHelper`) installation plan.
pub fn render_windows_service_install_plan(
    helper_bin: &Path,
    user_sid: &str,
) -> Result<WindowsHelperServicePlan, HelperError> {
    let helper_bin_str = validate_windows_service_bin_path(helper_bin)?;
    let pipe_sddl = build_helper_pipe_sddl(user_sid)?;
    let bin_path = format!(
        "\"{helper_bin_str}\" --allowed-sid {user_sid} --socket {DEFAULT_WINDOWS_HELPER_PIPE}",
    );
    let required_privileges = vec![
        "SeIncreaseBasePriorityPrivilege".to_string(),
        "SeBackupPrivilege".to_string(),
    ];
    let priv_arg = required_privileges.join("/");
    Ok(WindowsHelperServicePlan {
        service_name: WINDOWS_HELPER_SERVICE_NAME.to_string(),
        display_name: "Broomie Minimal-Privilege Helper".to_string(),
        binary_path: helper_bin_str,
        service_account: r"NT AUTHORITY\LocalService".to_string(),
        required_privileges,
        pipe_name: DEFAULT_WINDOWS_HELPER_PIPE.to_string(),
        pipe_sddl,
        sc_create_args: vec![
            "create".to_string(),
            WINDOWS_HELPER_SERVICE_NAME.to_string(),
            "binPath=".to_string(),
            bin_path,
            "start=".to_string(),
            "demand".to_string(),
            "obj=".to_string(),
            r"NT AUTHORITY\LocalService".to_string(),
        ],
        sc_privs_args: vec![
            "privs".to_string(),
            WINDOWS_HELPER_SERVICE_NAME.to_string(),
            priv_arg,
        ],
    })
}

fn escape_systemd_arg(raw: &str) -> String {
    if raw.contains([' ', '\t', '"', '\\']) {
        let escaped = raw.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        raw.to_string()
    }
}

fn escape_xml(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_service_plan_rejects_invalid_sid_and_unsafe_bin_path() {
        let valid_bin = Path::new(r"C:\Program Files (x86)\Broomie\broomie-helper.exe");
        assert!(render_windows_service_install_plan(valid_bin, "S-1-5-21-1-2-3-1001").is_ok());

        for bad_sid in [
            "S-1-5-18 & calc.exe",
            "S-1-5-18\" binPath=evil",
            "S-1-5",
            "not-a-sid",
        ] {
            assert!(
                render_windows_service_install_plan(valid_bin, bad_sid).is_err(),
                "invalid SID `{bad_sid}` must error instead of falling back or interpolating"
            );
        }

        let bad_bin = Path::new(r#"C:\Program Files\Broomie\helper.exe" & calc.exe"#);
        assert!(render_windows_service_install_plan(bad_bin, "S-1-5-32-544").is_err());
    }
}
