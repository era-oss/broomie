use serde::{Deserialize, Serialize};

use crate::detect::{ElevationTool, PlatformProfile};

/// Per-action privilege-elevation plan (never elevates the full application).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElevationPlan {
    /// Elevation mechanism selected for the host.
    pub tool: ElevationTool,
    /// Outer elevation binary (e.g. `"pkexec"`, `"sudo"`, `"osascript"`, `"powershell"`).
    pub command: String,
    /// Arguments passed to the elevation binary.
    pub args: Vec<String>,
    /// Human-readable description shown in UI/CLI confirmation prompts.
    pub description: String,
    /// Whether the command needs an interactive TTY (e.g. `sudo` password prompt).
    pub requires_tty: bool,
}

impl ElevationPlan {
    /// Builds an [`ElevationPlan`] for `program` + `args` using the profile's preferred elevation tool.
    pub fn for_command(
        profile: &PlatformProfile,
        program: impl Into<String>,
        args: &[&str],
        description: impl Into<String>,
    ) -> Option<Self> {
        let tool = profile.preferred_elevation()?;
        let program = program.into();
        let description = description.into();

        Some(match tool {
            ElevationTool::Pkexec => {
                let mut full_args = Vec::with_capacity(1 + args.len());
                full_args.push(program);
                full_args.extend(args.iter().map(|s| (*s).to_string()));
                Self {
                    tool,
                    command: "pkexec".to_string(),
                    args: full_args,
                    description,
                    requires_tty: false,
                }
            }
            ElevationTool::Sudo => {
                let mut full_args = Vec::with_capacity(1 + args.len());
                full_args.push(program);
                full_args.extend(args.iter().map(|s| (*s).to_string()));
                Self {
                    tool,
                    command: "sudo".to_string(),
                    args: full_args,
                    description,
                    requires_tty: true,
                }
            }
            ElevationTool::Osascript => {
                let mut parts = Vec::with_capacity(1 + args.len());
                parts.push(shell_quote(&program.replace('\0', "")));
                parts.extend(args.iter().map(|a| shell_quote(&a.replace('\0', ""))));
                let shell_cmd = parts.join(" ");
                let expr = osascript_string_expr(&shell_cmd);
                let script = format!("do shell script {expr} with administrator privileges");
                Self {
                    tool,
                    command: "osascript".to_string(),
                    args: vec!["-e".to_string(), script],
                    description,
                    requires_tty: false,
                }
            }
            ElevationTool::WindowsUac => {
                let prog_b64 = base64_encode(program.as_bytes());
                let ps_cmd = if args.is_empty() {
                    format!(
                        "$p=[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{prog_b64}'));Start-Process -FilePath $p -Verb RunAs -Wait"
                    )
                } else {
                    let arg_line = win32_join_args(&program, args);
                    let args_b64 = base64_encode(arg_line.as_bytes());
                    format!(
                        "$p=[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{prog_b64}'));$a=[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{args_b64}'));Start-Process -FilePath $p -ArgumentList $a -Verb RunAs -Wait"
                    )
                };
                let encoded = encode_powershell_utf16le(&ps_cmd);
                Self {
                    tool,
                    command: "powershell".to_string(),
                    args: vec![
                        "-NoProfile".to_string(),
                        "-EncodedCommand".to_string(),
                        encoded,
                    ],
                    description,
                    requires_tty: false,
                }
            }
        })
    }

    /// Formats the elevation command as a copyable single-line shell command.
    pub fn display_command(&self) -> String {
        let mut parts = Vec::with_capacity(1 + self.args.len());
        parts.push(shell_quote(&self.command));
        for arg in &self.args {
            parts.push(shell_quote(arg));
        }
        parts.join(" ")
    }
}

/// Runtime capability assessment for a cleaner module or action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SupportStatus {
    /// Fully supported and runnable under current user privileges.
    Supported,
    /// Unavailable on this host (missing binary, unsupported OS/distro).
    Unavailable {
        /// Explanation shown in `broomie doctor` / diagnostics.
        reason: String,
    },
    /// Runnable only after per-action privilege elevation.
    NeedsElevation(ElevationPlan),
}

fn shell_quote(arg: &str) -> String {
    if !arg.is_empty()
        && arg.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b':' | b'=')
        })
    {
        arg.to_string()
    } else {
        let escaped = arg.replace('\'', "'\\''");
        format!("'{escaped}'")
    }
}

fn osascript_string_expr(s: &str) -> String {
    if !s.contains(['\r', '\n']) {
        let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
        return format!("\"{escaped}\"");
    }

    let mut pieces = Vec::new();
    let mut current = String::new();
    for ch in s.chars() {
        match ch {
            '\r' => {
                pieces.push(format!("\"{current}\""));
                pieces.push("return".to_string());
                current.clear();
            }
            '\n' => {
                pieces.push(format!("\"{current}\""));
                pieces.push("linefeed".to_string());
                current.clear();
            }
            '\\' => current.push_str("\\\\"),
            '"' => current.push_str("\\\""),
            other => current.push(other),
        }
    }
    if !current.is_empty() || pieces.is_empty() {
        pieces.push(format!("\"{current}\""));
    }
    format!("({})", pieces.join(" & "))
}

fn win32_join_args(program: &str, args: &[&str]) -> String {
    let prog_name = program.rsplit(['\\', '/']).next().unwrap_or(program);
    if (prog_name.eq_ignore_ascii_case("cmd") || prog_name.eq_ignore_ascii_case("cmd.exe"))
        && args.first().is_some_and(|a| a.eq_ignore_ascii_case("/c"))
    {
        return args.join(" ");
    }
    args.iter()
        .map(|a| win32_quote_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

fn win32_quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn encode_powershell_utf16le(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    base64_encode(&bytes)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let triple = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::{LinuxDistro, OsKind, PrivilegeLevel};

    fn fake_profile(os: OsKind, tools: Vec<ElevationTool>) -> PlatformProfile {
        PlatformProfile {
            os,
            arch: "x86_64".to_string(),
            hostname: "test-host".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: tools,
        }
    }

    #[test]
    fn elevation_plan_linux_pkexec_and_sudo() {
        let pkexec_profile = fake_profile(
            OsKind::Linux(LinuxDistro::Arch),
            vec![ElevationTool::Pkexec, ElevationTool::Sudo],
        );
        let plan = ElevationPlan::for_command(
            &pkexec_profile,
            "journalctl",
            &["--vacuum-time=7d"],
            "Vacuum systemd journal logs",
        )
        .expect("should build pkexec plan");
        assert_eq!(plan.tool, ElevationTool::Pkexec);
        assert_eq!(plan.command, "pkexec");
        assert_eq!(plan.args, vec!["journalctl", "--vacuum-time=7d"]);
        assert!(!plan.requires_tty);
        assert_eq!(plan.display_command(), "pkexec journalctl --vacuum-time=7d");

        let sudo_profile = fake_profile(
            OsKind::Linux(LinuxDistro::Ubuntu),
            vec![ElevationTool::Sudo],
        );
        let sudo_plan =
            ElevationPlan::for_command(&sudo_profile, "apt-get", &["clean"], "Clean apt cache")
                .expect("should build sudo plan");
        assert_eq!(sudo_plan.tool, ElevationTool::Sudo);
        assert!(sudo_plan.requires_tty);
        assert_eq!(sudo_plan.display_command(), "sudo apt-get clean");
    }

    #[test]
    fn elevation_plan_macos_and_windows() {
        let mac_profile = fake_profile(
            OsKind::MacOs {
                version: "15.1".to_string(),
            },
            vec![ElevationTool::Osascript],
        );
        let mac_plan = ElevationPlan::for_command(
            &mac_profile,
            "tmutil",
            &["thinlocalsnapshots", "/", "1000000000", "4"],
            "Thin Time Machine local snapshots",
        )
        .expect("should build osascript plan");
        assert_eq!(mac_plan.command, "osascript");
        assert!(!mac_plan.requires_tty);
        assert!(
            mac_plan
                .display_command()
                .contains("administrator privileges")
        );

        let win_profile = fake_profile(
            OsKind::Windows {
                build: "26100".to_string(),
            },
            vec![ElevationTool::WindowsUac],
        );
        let win_plan = ElevationPlan::for_command(
            &win_profile,
            "cleanmgr",
            &["/sagerun:1"],
            "Run Windows Disk Cleanup",
        )
        .expect("should build UAC plan");
        assert_eq!(win_plan.command, "powershell");
        assert_eq!(win_plan.args[0], "-NoProfile");
        assert_eq!(win_plan.args[1], "-EncodedCommand");
        assert!(win_plan.display_command().contains("-EncodedCommand"));

        let decoded_ps = decode_utf16le_base64(&win_plan.args[2]);
        assert!(decoded_ps.contains("Start-Process"));
        assert!(decoded_ps.contains("-Verb RunAs -Wait"));

        // Verify spaces and Unicode smart quotes cannot inject into PowerShell or split Win32 args
        let spaced_plan = ElevationPlan::for_command(
            &win_profile,
            r"C:\Program Files\Tool\tool.exe",
            &[r"C:\Users\Alice’s Files\target dir", r#"a"b"#],
            "Run spaced tool",
        )
        .expect("should build spaced UAC plan");
        let spaced_ps = decode_utf16le_base64(&spaced_plan.args[2]);
        assert!(!spaced_ps.contains('’'));
        assert!(!spaced_ps.contains("Alice"));
        assert_eq!(
            win32_join_args("tool.exe", &[r"C:\Users\Alice Smith\dir", r#"a"b"#]),
            r#""C:\Users\Alice Smith\dir" "a\"b""#
        );

        // Verify osascript escapes CR/LF safely without breaking AppleScript string literal
        let nl_mac_plan = ElevationPlan::for_command(
            &mac_profile,
            "echo",
            &["line1\rline2\nline3"],
            "Newline safety",
        )
        .expect("should build newline osascript plan");
        assert!(!nl_mac_plan.args[1].contains('\r'));
        assert!(!nl_mac_plan.args[1].contains('\n'));
        assert!(nl_mac_plan.args[1].contains("return"));
        assert!(nl_mac_plan.args[1].contains("linefeed"));

        let none_profile = fake_profile(OsKind::Linux(LinuxDistro::Alpine), vec![]);
        assert!(ElevationPlan::for_command(&none_profile, "rm", &[], "none").is_none());
    }

    fn decode_utf16le_base64(b64: &str) -> String {
        fn val(b: u8) -> u8 {
            match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => 0,
            }
        }
        let raw = b64.as_bytes();
        let mut bytes = Vec::new();
        let (chunks, _) = raw.as_chunks::<4>();
        for chunk in chunks {
            let n = ((val(chunk[0]) as u32) << 18)
                | ((val(chunk[1]) as u32) << 12)
                | ((val(chunk[2]) as u32) << 6)
                | (val(chunk[3]) as u32);
            bytes.push(((n >> 16) & 0xFF) as u8);
            if chunk[2] != b'=' {
                bytes.push(((n >> 8) & 0xFF) as u8);
            }
            if chunk[3] != b'=' {
                bytes.push((n & 0xFF) as u8);
            }
        }
        let (pairs, _) = bytes.as_chunks::<2>();
        let units: Vec<u16> = pairs
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&units).expect("valid utf16")
    }
}
