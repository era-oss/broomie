use std::fmt;
#[cfg(unix)]
use std::io::Write;
use std::io::{ErrorKind, IsTerminal, Read};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::detect::{ElevationTool, PlatformProfile};

const MAX_CAPTURED_STDOUT_BYTES: usize = 64 * 1024;
const MAX_CAPTURED_STDERR_BYTES: usize = 8 * 1024;
#[cfg(unix)]
const SUDO_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const POST_EXIT_PIPE_DRAIN_GRACE: Duration = Duration::from_millis(150);
const POST_ABORT_PIPE_DRAIN_GRACE: Duration = Duration::from_millis(40);
const TERMINATE_REAP_GRACE: Duration = Duration::from_millis(150);
#[cfg(unix)]
static SUDO_PROMPT_SEQ: AtomicU64 = AtomicU64::new(1);

fn resolve_fixed_elevation_binary(tool: ElevationTool) -> PathBuf {
    match tool {
        ElevationTool::Sudo => ["/usr/bin/sudo", "/bin/sudo", "/run/wrappers/bin/sudo"]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| p.exists())
            .unwrap_or_else(|| PathBuf::from("/usr/bin/sudo")),
        ElevationTool::Pkexec => ["/usr/bin/pkexec", "/run/wrappers/bin/pkexec"]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| p.exists())
            .unwrap_or_else(|| PathBuf::from("/usr/bin/pkexec")),
        ElevationTool::Osascript => PathBuf::from("/usr/bin/osascript"),
        ElevationTool::WindowsUac => {
            let root = std::env::var_os("SystemRoot")
                .or_else(|| std::env::var_os("WINDIR"))
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
            root.join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe")
        }
    }
}

fn validate_command_matches_tool(plan: &ElevationPlan) -> Result<(), String> {
    let cmd = plan.command.trim();
    if cmd.is_empty() || cmd.contains('\0') {
        return Err("invalid elevation command".to_string());
    }
    let valid = match plan.tool {
        ElevationTool::Pkexec => {
            matches!(
                cmd,
                "pkexec" | "/usr/bin/pkexec" | "/run/wrappers/bin/pkexec"
            )
        }
        ElevationTool::Sudo => matches!(
            cmd,
            "sudo" | "/usr/bin/sudo" | "/bin/sudo" | "/run/wrappers/bin/sudo"
        ),
        ElevationTool::Osascript => matches!(cmd, "osascript" | "/usr/bin/osascript"),
        ElevationTool::WindowsUac => {
            let lower = cmd.to_ascii_lowercase();
            lower == "powershell"
                || lower == "powershell.exe"
                || lower.ends_with("\\windowspowershell\\v1.0\\powershell.exe")
        }
    };
    if !valid {
        return Err(format!(
            "elevation plan command `{}` does not match tool {:?}",
            plan.command, plan.tool
        ));
    }
    Ok(())
}

fn validate_target_program(program: &str) -> Result<(), String> {
    if program.trim().is_empty() {
        return Err("elevation target program is empty".to_string());
    }
    if program.contains('\0') {
        return Err("elevation target program contains NUL byte".to_string());
    }
    if program.starts_with('-') {
        return Err(format!(
            "elevation target program `{program}` must not start with '-'"
        ));
    }
    Ok(())
}

/// Zeroizing wrapper for a sudo/elevation password that never serializes or leaks via `Debug`/`Display`.
pub struct ElevationPassword(Zeroizing<String>);

impl ElevationPassword {
    /// Wraps a raw password string in a zeroizing buffer.
    pub fn new(raw: String) -> Self {
        Self(Zeroizing::new(raw))
    }

    /// Exposes the underlying password slice for authentication checks.
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    /// Returns `true` if the password is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Immediately zeroizes the underlying password buffer in place.
    pub fn clear(&mut self) {
        self.0.zeroize();
    }
}

impl Clone for ElevationPassword {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(self.0.as_str().to_owned()))
    }
}

impl Zeroize for ElevationPassword {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for ElevationPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ElevationPassword([REDACTED])")
    }
}

/// Credential strategy passed to [`ElevationRunner::execute`].
#[derive(Debug, Clone, Default)]
pub enum ElevationCredential {
    /// Use the host's native interactive/graphical elevation prompt (`pkexec`, `osascript`, UAC, TTY `sudo`).
    #[default]
    NativePrompt,
    /// Authenticate non-interactively via `sudo -S` stdin pipe.
    Password(ElevationPassword),
}

/// Outcome of validating credentials or executing an elevated [`ElevationPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ElevationExecOutcome {
    /// Authentication or command execution completed successfully.
    Succeeded,
    /// Elevation rejected the supplied credentials (e.g., wrong password or not in sudoers).
    AuthFailed(String),
    /// Elevation failed for a non-authentication reason (e.g., command error, timeout, cancelled).
    Failed(String),
}

/// Combined outcome and bounded secret-sanitized stdout (up to 64 KiB) from [`ElevationRunner::execute_capturing_output`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElevationCommandOutput {
    pub outcome: ElevationExecOutcome,
    pub stdout: String,
}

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
    /// Target program to elevate (e.g. `"journalctl"`).
    #[serde(default)]
    pub target_program: String,
    /// Arguments passed to the target program.
    #[serde(default)]
    pub target_args: Vec<String>,
    /// Whether password-stdin `sudo -S` elevation is supported on the host profile.
    #[serde(default)]
    pub supports_password_stdin: bool,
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
        if program.trim().is_empty() || program.starts_with('-') {
            return None;
        }
        let description = description.into();
        let target_program = program.clone();
        let target_args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let supports_password_stdin = profile.supports_password_elevation();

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
                    target_program,
                    target_args,
                    supports_password_stdin,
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
                    target_program,
                    target_args,
                    supports_password_stdin,
                }
            }
            ElevationTool::Osascript => {
                let mut parts = Vec::with_capacity(1 + args.len());
                parts.push(shell_quote(&program));
                parts.extend(args.iter().map(|a| shell_quote(a)));
                let shell_cmd = parts.join(" ");
                let expr = osascript_string_expr(&shell_cmd);
                let script = format!("do shell script {expr} with administrator privileges");
                Self {
                    tool,
                    command: "osascript".to_string(),
                    args: vec!["-e".to_string(), script],
                    description,
                    requires_tty: false,
                    target_program,
                    target_args,
                    supports_password_stdin,
                }
            }
            ElevationTool::WindowsUac => {
                let prog_b64 = base64_encode(program.as_bytes());
                let ps_cmd = if args.is_empty() {
                    if is_windows_cmd_exe(&program) {
                        return None;
                    }
                    format!(
                        "$ErrorActionPreference='Stop';$p=[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{prog_b64}'));$proc=Start-Process -FilePath $p -Verb RunAs -Wait -PassThru;if($null -eq $proc -or $null -eq $proc.ExitCode){{exit 1}};exit $proc.ExitCode"
                    )
                } else {
                    let arg_line = win32_try_join_args(&program, args).ok()?;
                    let args_b64 = base64_encode(arg_line.as_bytes());
                    format!(
                        "$ErrorActionPreference='Stop';$p=[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{prog_b64}'));$a=[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{args_b64}'));$proc=Start-Process -FilePath $p -ArgumentList $a -Verb RunAs -Wait -PassThru;if($null -eq $proc -or $null -eq $proc.ExitCode){{exit 1}};exit $proc.ExitCode"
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
                    target_program,
                    target_args,
                    supports_password_stdin,
                }
            }
        })
    }

    /// Returns the unprivileged target `(program, args)` for this plan, with backwards-compatible
    /// fallback for deserialized `sudo`/`pkexec` plans missing `target_program`.
    pub fn target_command(&self) -> Option<(&str, &[String])> {
        if !self.target_program.trim().is_empty() {
            Some((&self.target_program, &self.target_args))
        } else if matches!(self.tool, ElevationTool::Sudo | ElevationTool::Pkexec)
            && (self.command == "sudo" || self.command == "pkexec")
            && !self.args.is_empty()
        {
            Some((&self.args[0], &self.args[1..]))
        } else {
            None
        }
    }

    /// Builds a `sudo -S -p "" -- <target_program> <target_args...>` command if password-stdin
    /// elevation is supported and neither program nor arguments contain NUL bytes.
    pub fn sudo_stdin_command(&self) -> Option<(String, Vec<String>)> {
        if !self.supports_password_stdin && self.tool != ElevationTool::Sudo {
            return None;
        }
        let (program, args) = self.target_command()?;
        if program.trim().is_empty()
            || program.starts_with('-')
            || program.contains('\0')
            || args.iter().any(|arg| arg.contains('\0'))
        {
            return None;
        }
        let mut full_args = Vec::with_capacity(5 + args.len());
        full_args.push("-S".to_string());
        full_args.push("-p".to_string());
        full_args.push(String::new());
        full_args.push("--".to_string());
        full_args.push(program.to_string());
        full_args.extend(args.iter().cloned());
        Some(("sudo".to_string(), full_args))
    }

    /// Builds a `sudo -S -k -p "" -- <target_program> <target_args...>` command so
    /// password-stdin execution ignores any missing/stale TTY timestamp ticket and reads the
    /// password directly in a single `sudo` invocation (essential for GUI apps with no TTY).
    pub fn sudo_stdin_forced_command(&self) -> Option<(String, Vec<String>)> {
        if !self.supports_password_stdin && self.tool != ElevationTool::Sudo {
            return None;
        }
        let (program, args) = self.target_command()?;
        if program.trim().is_empty()
            || program.starts_with('-')
            || program.contains('\0')
            || args.iter().any(|arg| arg.contains('\0'))
        {
            return None;
        }
        let mut full_args = Vec::with_capacity(6 + args.len());
        full_args.push("-S".to_string());
        full_args.push("-k".to_string());
        full_args.push("-p".to_string());
        full_args.push(String::new());
        full_args.push("--".to_string());
        full_args.push(program.to_string());
        full_args.extend(args.iter().cloned());
        Some(("sudo".to_string(), full_args))
    }

    /// Builds a non-interactive `sudo -n -- <target_program> <target_args...>` command so
    /// passwords are never piped to the elevated target process's stdin.
    pub fn sudo_noninteractive_command(&self) -> Option<(String, Vec<String>)> {
        if !self.supports_password_stdin && self.tool != ElevationTool::Sudo {
            return None;
        }
        let (program, args) = self.target_command()?;
        if program.trim().is_empty()
            || program.starts_with('-')
            || program.contains('\0')
            || args.iter().any(|arg| arg.contains('\0'))
        {
            return None;
        }
        let mut full_args = Vec::with_capacity(3 + args.len());
        full_args.push("-n".to_string());
        full_args.push("--".to_string());
        full_args.push(program.to_string());
        full_args.extend(args.iter().cloned());
        Some(("sudo".to_string(), full_args))
    }

    /// Builds a direct interactive `sudo <target_program> <target_args...>` plan without inserting
    /// a `--` separator so `SafetyGuard::validate_elevated_plan` and macOS `pam_tid.so` Touch ID
    /// prompts work cleanly in TTY mode.
    pub fn to_tty_sudo_plan(&self) -> Option<Self> {
        if !self.supports_password_stdin && self.tool != ElevationTool::Sudo {
            return None;
        }
        let (program, args) = self.target_command()?;
        if program.trim().is_empty()
            || program.starts_with('-')
            || program.contains('\0')
            || args.iter().any(|arg| arg.contains('\0'))
        {
            return None;
        }
        let mut full_args = Vec::with_capacity(1 + args.len());
        full_args.push(program.to_string());
        full_args.extend(args.iter().cloned());
        Some(Self {
            tool: ElevationTool::Sudo,
            command: "sudo".to_string(),
            args: full_args,
            description: self.description.clone(),
            requires_tty: true,
            target_program: program.to_string(),
            target_args: args.to_vec(),
            supports_password_stdin: true,
        })
    }

    /// Formats the target command as a shell-quoted string, falling back to [`Self::display_command`].
    pub fn display_target_command(&self) -> String {
        if let Some((program, args)) = self.target_command() {
            join_shell_quoted(std::iter::once(program).chain(args.iter().map(String::as_str)))
        } else {
            self.display_command()
        }
    }

    /// Formats the elevation command as a copyable single-line shell command.
    pub fn display_command(&self) -> String {
        join_shell_quoted(
            std::iter::once(self.command.as_str()).chain(self.args.iter().map(String::as_str)),
        )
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

/// Backend interface for probing, validating, and executing privileged commands.
pub trait ElevationRunner: Send + Sync {
    /// Returns `true` if `sudo` can run non-interactively right now (cached credential or `NOPASSWD`).
    fn has_cached_or_nopasswd_sudo(&self) -> bool;

    /// Validates an elevation password once (e.g. via `sudo -S -p "" -v`).
    fn validate_password(
        &self,
        password: &ElevationPassword,
        timeout: Duration,
        is_cancelled: &(dyn Fn() -> bool + Sync),
    ) -> ElevationExecOutcome;

    /// Executes an [`ElevationPlan`] using the provided [`ElevationCredential`].
    fn execute(
        &self,
        plan: &ElevationPlan,
        credential: &ElevationCredential,
        timeout: Duration,
        is_cancelled: &(dyn Fn() -> bool + Sync),
    ) -> ElevationExecOutcome;

    /// Executes an [`ElevationPlan`] and captures bounded, secret-sanitized stdout (up to 64 KiB).
    fn execute_capturing_output(
        &self,
        plan: &ElevationPlan,
        credential: &ElevationCredential,
        timeout: Duration,
        is_cancelled: &(dyn Fn() -> bool + Sync),
    ) -> ElevationCommandOutput {
        ElevationCommandOutput {
            outcome: self.execute(plan, credential, timeout, is_cancelled),
            stdout: String::new(),
        }
    }
}

/// Production [`ElevationRunner`] executing `sudo -S` and native OS elevation commands.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemElevationRunner;

impl SystemElevationRunner {
    fn execute_with_capture(
        plan: &ElevationPlan,
        credential: &ElevationCredential,
        timeout: Duration,
        is_cancelled: &(dyn Fn() -> bool + Sync),
        capture_stdout: bool,
    ) -> ElevationCommandOutput {
        match credential {
            ElevationCredential::Password(password) => {
                if let Some(err) = validate_password_chars(password) {
                    return ElevationCommandOutput {
                        outcome: err,
                        stdout: String::new(),
                    };
                }
                #[cfg(unix)]
                {
                    if password.is_empty() {
                        let Some((program, args)) = plan.sudo_noninteractive_command() else {
                            return ElevationCommandOutput {
                                outcome: ElevationExecOutcome::Failed(
                                    "elevation plan does not support password-stdin execution"
                                        .to_string(),
                                ),
                                stdout: String::new(),
                            };
                        };
                        if program != "sudo" {
                            return ElevationCommandOutput {
                                outcome: ElevationExecOutcome::Failed(format!(
                                    "unexpected password-stdin program `{program}`"
                                )),
                                stdout: String::new(),
                            };
                        }
                        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                        return run_sudo_noninteractive(
                            &arg_refs,
                            timeout,
                            is_cancelled,
                            capture_stdout,
                            true,
                        );
                    }

                    // Probe auth status first with `sudo -n -v` (never executing the target) so
                    // target stderr containing `"authentication failure"` never triggers a second
                    // execution or leaks the password to target stdin (PLAT-07).
                    if probe_sudo_noninteractive_auth() {
                        let Some((program, args)) = plan.sudo_noninteractive_command() else {
                            return ElevationCommandOutput {
                                outcome: ElevationExecOutcome::Failed(
                                    "elevation plan does not support password-stdin execution"
                                        .to_string(),
                                ),
                                stdout: String::new(),
                            };
                        };
                        if program != "sudo" {
                            return ElevationCommandOutput {
                                outcome: ElevationExecOutcome::Failed(format!(
                                    "unexpected password-stdin program `{program}`"
                                )),
                                stdout: String::new(),
                            };
                        }
                        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                        return run_sudo_noninteractive(
                            &arg_refs,
                            timeout,
                            is_cancelled,
                            capture_stdout,
                            false,
                        );
                    }

                    let Some((stdin_program, stdin_args)) = plan.sudo_stdin_forced_command() else {
                        return ElevationCommandOutput {
                            outcome: ElevationExecOutcome::Failed(
                                "elevation plan does not support password-stdin execution"
                                    .to_string(),
                            ),
                            stdout: String::new(),
                        };
                    };
                    if stdin_program != "sudo" {
                        return ElevationCommandOutput {
                            outcome: ElevationExecOutcome::Failed(format!(
                                "unexpected password-stdin program `{stdin_program}`"
                            )),
                            stdout: String::new(),
                        };
                    }
                    let sentinel = format!(
                        "__BROOMIE_SUDO_AUTH_{}_{}__",
                        std::process::id(),
                        SUDO_PROMPT_SEQ.fetch_add(1, Ordering::Relaxed)
                    );
                    let mut final_args = Vec::with_capacity(stdin_args.len());
                    let mut replace_next_prompt = false;
                    for arg in &stdin_args {
                        if replace_next_prompt {
                            final_args.push(sentinel.as_str());
                            replace_next_prompt = false;
                        } else {
                            if arg == "-p" {
                                replace_next_prompt = true;
                            }
                            final_args.push(arg.as_str());
                        }
                    }
                    run_sudo_stdin(
                        &final_args,
                        password,
                        Some(&sentinel),
                        timeout,
                        is_cancelled,
                        capture_stdout,
                    )
                }
                #[cfg(not(unix))]
                {
                    let _ = (plan, timeout, is_cancelled, capture_stdout);
                    ElevationCommandOutput {
                        outcome: ElevationExecOutcome::Failed(
                            "password stdin elevation is not supported on this OS".to_string(),
                        ),
                        stdout: String::new(),
                    }
                }
            }
            ElevationCredential::NativePrompt => {
                run_native_prompt(plan, timeout, is_cancelled, capture_stdout)
            }
        }
    }
}

impl ElevationRunner for SystemElevationRunner {
    fn has_cached_or_nopasswd_sudo(&self) -> bool {
        #[cfg(unix)]
        {
            probe_sudo_with_args(&["-n", "true"])
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    fn validate_password(
        &self,
        password: &ElevationPassword,
        timeout: Duration,
        is_cancelled: &(dyn Fn() -> bool + Sync),
    ) -> ElevationExecOutcome {
        if let Some(err) = validate_password_chars(password) {
            return err;
        }
        #[cfg(unix)]
        {
            let args = ["-S", "-k", "-p", "", "-v"];
            run_sudo_stdin(&args, password, None, timeout, is_cancelled, false).outcome
        }
        #[cfg(not(unix))]
        {
            let _ = (timeout, is_cancelled);
            ElevationExecOutcome::Failed(
                "password stdin elevation is not supported on this OS".to_string(),
            )
        }
    }

    fn execute(
        &self,
        plan: &ElevationPlan,
        credential: &ElevationCredential,
        timeout: Duration,
        is_cancelled: &(dyn Fn() -> bool + Sync),
    ) -> ElevationExecOutcome {
        Self::execute_with_capture(plan, credential, timeout, is_cancelled, false).outcome
    }

    fn execute_capturing_output(
        &self,
        plan: &ElevationPlan,
        credential: &ElevationCredential,
        timeout: Duration,
        is_cancelled: &(dyn Fn() -> bool + Sync),
    ) -> ElevationCommandOutput {
        Self::execute_with_capture(plan, credential, timeout, is_cancelled, true)
    }
}

fn validate_password_chars(password: &ElevationPassword) -> Option<ElevationExecOutcome> {
    if password.expose().contains(['\0', '\n', '\r']) {
        Some(ElevationExecOutcome::AuthFailed(
            "password cannot contain NUL or newline characters".to_string(),
        ))
    } else {
        None
    }
}

#[cfg(unix)]
fn probe_sudo_with_args(args: &[&str]) -> bool {
    let sudo_bin = resolve_fixed_elevation_binary(ElevationTool::Sudo);
    let Ok(mut child) = Command::new(sudo_bin)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
    else {
        return false;
    };

    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                if started.elapsed() >= SUDO_PROBE_TIMEOUT {
                    terminate_child_or_reap(child);
                    return false;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                terminate_child_or_reap(child);
                return false;
            }
        }
    }
}

#[cfg(unix)]
fn probe_sudo_noninteractive_auth() -> bool {
    probe_sudo_with_args(&["-n", "-v"])
}

#[cfg(unix)]
fn run_sudo_noninteractive(
    args: &[&str],
    timeout: Duration,
    is_cancelled: &(dyn Fn() -> bool + Sync),
    capture_stdout: bool,
    classify_auth_failure: bool,
) -> ElevationCommandOutput {
    if is_cancelled() {
        return ElevationCommandOutput {
            outcome: ElevationExecOutcome::Failed("cancelled".to_string()),
            stdout: String::new(),
        };
    }

    let sudo_bin = resolve_fixed_elevation_binary(ElevationTool::Sudo);
    let child = match Command::new(&sudo_bin)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(if capture_stdout {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            return ElevationCommandOutput {
                outcome: ElevationExecOutcome::Failed(format!(
                    "failed to spawn `{}`: {err}",
                    sudo_bin.display()
                )),
                stdout: String::new(),
            };
        }
    };

    let (wait_res, stdout_bytes, stderr_bytes, _) =
        wait_child_with_bounded_pipes(child, timeout, is_cancelled, None);
    let stdout = if capture_stdout {
        sanitize_stdout(&stdout_bytes, "")
    } else {
        String::new()
    };
    let status = match wait_res {
        Ok(status) => status,
        Err(msg) => {
            return ElevationCommandOutput {
                outcome: ElevationExecOutcome::Failed(msg),
                stdout,
            };
        }
    };

    if status.success() {
        return ElevationCommandOutput {
            outcome: ElevationExecOutcome::Succeeded,
            stdout,
        };
    }

    let raw_stderr = String::from_utf8_lossy(&stderr_bytes);
    let sanitized = sanitize_stderr(
        &raw_stderr,
        "",
        &format!("sudo exited with status {status}"),
    );
    let outcome = if classify_auth_failure && is_sudo_auth_failure(&sanitized) {
        ElevationExecOutcome::AuthFailed(sanitized)
    } else {
        ElevationExecOutcome::Failed(sanitized)
    };
    ElevationCommandOutput { outcome, stdout }
}

#[cfg(unix)]
fn run_sudo_stdin(
    args: &[&str],
    password: &ElevationPassword,
    prompt_sentinel: Option<&str>,
    timeout: Duration,
    is_cancelled: &(dyn Fn() -> bool + Sync),
    capture_stdout: bool,
) -> ElevationCommandOutput {
    if is_cancelled() {
        return ElevationCommandOutput {
            outcome: ElevationExecOutcome::Failed("cancelled".to_string()),
            stdout: String::new(),
        };
    }

    let sudo_bin = resolve_fixed_elevation_binary(ElevationTool::Sudo);
    let mut child = match Command::new(&sudo_bin)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(if capture_stdout {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            return ElevationCommandOutput {
                outcome: ElevationExecOutcome::Failed(format!(
                    "failed to spawn `{}`: {err}",
                    sudo_bin.display()
                )),
                stdout: String::new(),
            };
        }
    };

    let (prompt_tx, prompt_rx) = mpsc::sync_channel::<()>(1);
    if let Some(mut stdin) = child.stdin.take() {
        let raw = password.expose().as_bytes();
        let mut payload = Zeroizing::new(Vec::with_capacity(raw.len() + 1));
        payload.extend_from_slice(raw);
        payload.push(b'\n');

        if prompt_sentinel.is_some() {
            // Wait for `sudo` to emit the unique `-p` prompt sentinel before writing the
            // password, so a command-specific `NOPASSWD` rule never receives the password on stdin (PLAT-07).
            std::thread::spawn(move || {
                if prompt_rx.recv().is_ok() {
                    if let Err(err) = stdin.write_all(&payload)
                        && err.kind() != ErrorKind::BrokenPipe
                    {
                        tracing::debug!(%err, "failed writing password payload to sudo stdin");
                    }
                    if let Err(err) = stdin.flush()
                        && err.kind() != ErrorKind::BrokenPipe
                    {
                        tracing::debug!(%err, "failed flushing sudo stdin");
                    }
                }
                drop(payload);
                drop(stdin);
            });
        } else {
            if let Err(err) = stdin.write_all(&payload)
                && err.kind() != ErrorKind::BrokenPipe
            {
                tracing::debug!(%err, "failed writing password payload to sudo stdin");
            }
            if let Err(err) = stdin.flush()
                && err.kind() != ErrorKind::BrokenPipe
            {
                tracing::debug!(%err, "failed flushing sudo stdin");
            }
            drop(payload);
            drop(stdin);
        }
    }

    let sentinel_watch = prompt_sentinel.map(|s| (s.to_string(), prompt_tx));
    let (wait_res, stdout_bytes, stderr_bytes, prompt_count) =
        wait_child_with_bounded_pipes(child, timeout, is_cancelled, sentinel_watch);
    let stdout = if capture_stdout {
        sanitize_stdout(&stdout_bytes, password.expose())
    } else {
        String::new()
    };
    let status = match wait_res {
        Ok(status) => status,
        Err(msg) => {
            return ElevationCommandOutput {
                outcome: ElevationExecOutcome::Failed(msg),
                stdout,
            };
        }
    };

    if status.success() {
        return ElevationCommandOutput {
            outcome: ElevationExecOutcome::Succeeded,
            stdout,
        };
    }

    let raw_stderr = String::from_utf8_lossy(&stderr_bytes);
    let cleaned_stderr = if let Some(sentinel) = prompt_sentinel {
        raw_stderr.replace(sentinel, "")
    } else {
        raw_stderr.into_owned()
    };
    let sanitized = sanitize_stderr(
        &cleaned_stderr,
        password.expose(),
        &format!("sudo exited with status {status}"),
    );
    let is_auth = if prompt_sentinel.is_some() {
        prompt_count >= 2 || (prompt_count == 1 && is_sudo_auth_failure(&sanitized))
    } else {
        is_sudo_auth_failure(&sanitized)
    };
    let outcome = if is_auth {
        ElevationExecOutcome::AuthFailed(sanitized)
    } else {
        ElevationExecOutcome::Failed(sanitized)
    };
    ElevationCommandOutput { outcome, stdout }
}

fn run_native_prompt(
    plan: &ElevationPlan,
    timeout: Duration,
    is_cancelled: &(dyn Fn() -> bool + Sync),
    capture_stdout: bool,
) -> ElevationCommandOutput {
    if is_cancelled() {
        return ElevationCommandOutput {
            outcome: ElevationExecOutcome::Failed("cancelled".to_string()),
            stdout: String::new(),
        };
    }
    if plan.command.is_empty()
        || plan.command.contains('\0')
        || plan.args.iter().any(|arg| arg.contains('\0'))
        || plan.target_program.contains('\0')
        || plan.target_args.iter().any(|arg| arg.contains('\0'))
    {
        return ElevationCommandOutput {
            outcome: ElevationExecOutcome::Failed("invalid elevation command".to_string()),
            stdout: String::new(),
        };
    }
    if let Err(err) = validate_command_matches_tool(plan) {
        return ElevationCommandOutput {
            outcome: ElevationExecOutcome::Failed(err),
            stdout: String::new(),
        };
    }
    let Some((target_prog, target_args)) = plan.target_command() else {
        return ElevationCommandOutput {
            outcome: ElevationExecOutcome::Failed(
                "elevation plan is missing target_program".to_string(),
            ),
            stdout: String::new(),
        };
    };
    if let Err(err) = validate_target_program(target_prog) {
        return ElevationCommandOutput {
            outcome: ElevationExecOutcome::Failed(err),
            stdout: String::new(),
        };
    }
    let win32_arg_line = if plan.tool == ElevationTool::WindowsUac {
        let arg_refs: Vec<&str> = target_args.iter().map(String::as_str).collect();
        match win32_try_join_args(target_prog, &arg_refs) {
            Ok(line) => Some(line),
            Err(err) => {
                return ElevationCommandOutput {
                    outcome: ElevationExecOutcome::Failed(err),
                    stdout: String::new(),
                };
            }
        }
    } else {
        None
    };
    if plan.requires_tty && !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
        return ElevationCommandOutput {
            outcome: ElevationExecOutcome::Failed(
                "interactive TTY required for native elevation prompt, but no terminal is attached"
                    .to_string(),
            ),
            stdout: String::new(),
        };
    }

    #[cfg(target_os = "windows")]
    if let Some(ref arg_line) = win32_arg_line {
        let _ = capture_stdout;
        return run_windows_uac_shellexecute(target_prog, arg_line, timeout, is_cancelled);
    }
    #[cfg(not(target_os = "windows"))]
    let _ = win32_arg_line;

    let fixed_bin = resolve_fixed_elevation_binary(plan.tool);
    let stdin_cfg = if plan.requires_tty {
        Stdio::inherit()
    } else {
        Stdio::null()
    };

    let mut cmd = Command::new(&fixed_bin);
    if plan.tool == ElevationTool::Sudo && !plan.args.first().is_some_and(|a| a == "--") {
        cmd.arg("--");
    }
    cmd.args(&plan.args)
        .stdin(stdin_cfg)
        .stdout(if capture_stdout {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::piped());
    #[cfg(unix)]
    if !plan.requires_tty {
        // Run non-TTY elevation prompts in their own process group so timeout/cancel kills the
        // entire elevated child tree via killpg(2), while preserving controlling TTY access for
        // interactive terminal `sudo`.
        cmd.process_group(0);
    }

    let child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            return ElevationCommandOutput {
                outcome: ElevationExecOutcome::Failed(format!(
                    "failed to spawn `{}`: {err}",
                    fixed_bin.display()
                )),
                stdout: String::new(),
            };
        }
    };

    let (wait_res, stdout_bytes, stderr_bytes, _) =
        wait_child_with_bounded_pipes(child, timeout, is_cancelled, None);
    let stdout = if capture_stdout {
        sanitize_stdout(&stdout_bytes, "")
    } else {
        String::new()
    };
    let status = match wait_res {
        Ok(status) => status,
        Err(msg) => {
            return ElevationCommandOutput {
                outcome: ElevationExecOutcome::Failed(msg),
                stdout,
            };
        }
    };

    let outcome = if status.success() {
        ElevationExecOutcome::Succeeded
    } else {
        let msg = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
        if msg.is_empty() {
            ElevationExecOutcome::Failed(format!("`{}` exited with status {status}", plan.command))
        } else {
            ElevationExecOutcome::Failed(msg)
        }
    };
    ElevationCommandOutput { outcome, stdout }
}

/// Classifies the exit status of a Windows elevated process AFTER `WaitForSingleObject`
/// returned `WAIT_OBJECT_0` (meaning the kernel confirmed process termination, so `259` /
/// `STILL_ACTIVE` is a real process exit code rather than "still running").
#[cfg(any(target_os = "windows", test))]
pub(crate) fn classify_windows_uac_wait_exit(
    program: &str,
    got_code: bool,
    exit_code: u32,
) -> ElevationCommandOutput {
    if !got_code {
        return ElevationCommandOutput {
            outcome: ElevationExecOutcome::Failed(
                "failed reading elevated process exit code".to_string(),
            ),
            stdout: String::new(),
        };
    }
    if exit_code == 0 {
        ElevationCommandOutput {
            outcome: ElevationExecOutcome::Succeeded,
            stdout: String::new(),
        }
    } else {
        ElevationCommandOutput {
            outcome: ElevationExecOutcome::Failed(format!(
                "elevated `{program}` exited with code {exit_code}"
            )),
            stdout: String::new(),
        }
    }
}

#[cfg(target_os = "windows")]
fn run_windows_uac_shellexecute(
    program: &str,
    arg_line: &str,
    timeout: Duration,
    is_cancelled: &(dyn Fn() -> bool + Sync),
) -> ElevationCommandOutput {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_CANCELLED, GetLastError, WAIT_FAILED, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, TerminateProcess, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NO_CONSOLE, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };

    const SW_SHOWNORMAL: i32 = 1;

    let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();
    let mut file_w: Vec<u16> = std::ffi::OsStr::new(program).encode_wide().collect();
    file_w.push(0);
    let params_w: Vec<u16> = if arg_line.is_empty() {
        Vec::new()
    } else {
        let mut p: Vec<u16> = std::ffi::OsStr::new(arg_line).encode_wide().collect();
        p.push(0);
        p
    };

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: u32::try_from(std::mem::size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0),
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NO_CONSOLE,
        lpVerb: verb_w.as_ptr(),
        lpFile: file_w.as_ptr(),
        lpParameters: if params_w.is_empty() {
            std::ptr::null()
        } else {
            params_w.as_ptr()
        },
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };

    // SAFETY: `sei` points to live NUL-terminated UTF-16 strings for `ShellExecuteExW`.
    if unsafe { ShellExecuteExW(&mut sei) } == 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: `GetLastError` reads thread-local Win32 error code with no preconditions.
        let win_err = unsafe { GetLastError() };
        let reason = if win_err == ERROR_CANCELLED {
            "UAC prompt was cancelled by the user".to_string()
        } else {
            format!("ShellExecuteExW(runas) failed: {err}")
        };
        return ElevationCommandOutput {
            outcome: ElevationExecOutcome::Failed(reason),
            stdout: String::new(),
        };
    }

    if sei.hProcess.is_null() {
        return ElevationCommandOutput {
            outcome: ElevationExecOutcome::Failed(
                "ShellExecuteExW(runas) returned no waitable process handle".to_string(),
            ),
            stdout: String::new(),
        };
    }

    // Best-effort job attachment so accessible non-UIPI child trees terminate together on abort.
    let job_guard = crate::process::WindowsJobGuard::new().ok().filter(|job| {
        // SAFETY: `sei.hProcess` is a live kernel process handle returned by `ShellExecuteExW`.
        unsafe { job.assign_raw_handle(sei.hProcess) }.is_ok()
    });

    let started = Instant::now();
    loop {
        if is_cancelled() {
            // SAFETY: `sei.hProcess` was returned by `ShellExecuteExW`; terminate before closing.
            unsafe {
                let _ = TerminateProcess(sei.hProcess, 1);
                let _ = WaitForSingleObject(sei.hProcess, 50);
                CloseHandle(sei.hProcess);
            }
            if let Some(ref job) = job_guard {
                drop(job.terminate(1));
            }
            return ElevationCommandOutput {
                outcome: ElevationExecOutcome::Failed("cancelled".to_string()),
                stdout: String::new(),
            };
        }
        if started.elapsed() >= timeout {
            // SAFETY: `sei.hProcess` was returned by `ShellExecuteExW`; terminate before closing.
            unsafe {
                let _ = TerminateProcess(sei.hProcess, 1);
                let _ = WaitForSingleObject(sei.hProcess, 50);
                CloseHandle(sei.hProcess);
            }
            if let Some(ref job) = job_guard {
                drop(job.terminate(1));
            }
            return ElevationCommandOutput {
                outcome: ElevationExecOutcome::Failed(format!(
                    "timed out after {}s",
                    timeout.as_secs()
                )),
                stdout: String::new(),
            };
        }
        // SAFETY: `sei.hProcess` is a valid process handle.
        let wait_rc = unsafe { WaitForSingleObject(sei.hProcess, 25) };
        if wait_rc == WAIT_OBJECT_0 {
            break;
        }
        if wait_rc == WAIT_FAILED {
            let err = std::io::Error::last_os_error();
            // SAFETY: `sei.hProcess` must be closed on failure.
            unsafe { CloseHandle(sei.hProcess) };
            return ElevationCommandOutput {
                outcome: ElevationExecOutcome::Failed(format!(
                    "WaitForSingleObject on elevated process failed: {err}"
                )),
                stdout: String::new(),
            };
        }
    }

    let mut exit_code: u32 = 1;
    // SAFETY: `sei.hProcess` has signaled completion via `WAIT_OBJECT_0`.
    let got_code = unsafe { GetExitCodeProcess(sei.hProcess, &mut exit_code) };
    // SAFETY: `sei.hProcess` must be closed once finished.
    unsafe { CloseHandle(sei.hProcess) };
    drop(job_guard);

    classify_windows_uac_wait_exit(program, got_code != 0, exit_code)
}

fn wait_child_with_bounded_pipes(
    mut child: Child,
    timeout: Duration,
    is_cancelled: &(dyn Fn() -> bool + Sync),
    sentinel_watch: Option<(String, mpsc::SyncSender<()>)>,
) -> (
    Result<std::process::ExitStatus, String>,
    Vec<u8>,
    Vec<u8>,
    usize,
) {
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let started = Instant::now();

    let out_rx = stdout_pipe.map(|reader| {
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            read_bounded_drain(reader, MAX_CAPTURED_STDOUT_BYTES, &mut buf, None);
            drop(tx.send(buf));
        });
        rx
    });
    let err_rx = stderr_pipe.map(|reader| {
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let prompts = read_bounded_drain(
                reader,
                MAX_CAPTURED_STDERR_BYTES,
                &mut buf,
                sentinel_watch.as_ref().map(|(s, ch)| (s.as_str(), ch)),
            );
            drop(tx.send((buf, prompts)));
        });
        rx
    });

    let mut aborted = false;
    let wait_res = loop {
        if is_cancelled() {
            aborted = true;
            terminate_child_or_reap(child);
            break Err("cancelled".to_string());
        }
        if started.elapsed() >= timeout {
            aborted = true;
            terminate_child_or_reap(child);
            break Err(format!("timed out after {}s", timeout.as_secs()));
        }
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(err) => {
                aborted = true;
                terminate_child_or_reap(child);
                break Err(format!("failed waiting for elevated process: {err}"));
            }
        }
    };

    let drain_grace = if aborted {
        POST_ABORT_PIPE_DRAIN_GRACE
    } else {
        POST_EXIT_PIPE_DRAIN_GRACE
    };
    let stdout_bytes = out_rx
        .and_then(|rx| rx.recv_timeout(drain_grace).ok())
        .unwrap_or_default();
    let (stderr_bytes, prompt_count) = err_rx
        .and_then(|rx| rx.recv_timeout(drain_grace).ok())
        .unwrap_or_default();
    (wait_res, stdout_bytes, stderr_bytes, prompt_count)
}

fn read_bounded_drain(
    mut reader: impl Read,
    max_bytes: usize,
    out: &mut Vec<u8>,
    sentinel_watch: Option<(&str, &mpsc::SyncSender<()>)>,
) -> usize {
    let mut chunk = [0_u8; 2048];
    let mut prompt_count = 0usize;
    let mut tail = Vec::new();
    let sentinel_bytes = sentinel_watch.map(|(s, _)| s.as_bytes());
    let mut notified = false;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(needle) = sentinel_bytes
                    && !needle.is_empty()
                {
                    tail.extend_from_slice(&chunk[..n]);
                    while let Some(pos) = tail.windows(needle.len()).position(|w| w == needle) {
                        prompt_count += 1;
                        if !notified && let Some((_, tx)) = sentinel_watch {
                            tx.try_send(()).ok();
                            notified = true;
                        }
                        tail.drain(..pos + needle.len());
                    }
                    if tail.len() > needle.len() {
                        let keep_from = tail.len() - (needle.len() - 1);
                        tail.drain(..keep_from);
                    }
                }
                if out.len() < max_bytes {
                    let keep = (max_bytes - out.len()).min(n);
                    out.extend_from_slice(&chunk[..keep]);
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => {
                tracing::debug!(%err, "failed reading elevated command output");
                break;
            }
        }
    }
    prompt_count
}

fn terminate_child_or_reap(mut child: Child) {
    let mut kill_eperm = false;
    #[cfg(unix)]
    {
        if let Ok(raw_pid) = i32::try_from(child.id())
            && raw_pid > 0
        {
            let pid = nix::unistd::Pid::from_raw(raw_pid);
            if nix::unistd::getpgid(Some(pid)) == Ok(pid)
                && let Err(err) = nix::sys::signal::killpg(pid, nix::sys::signal::Signal::SIGKILL)
            {
                if err == nix::errno::Errno::EPERM {
                    kill_eperm = true;
                }
                tracing::debug!(%err, pid = raw_pid, "failed to kill elevated child process group");
            }
        }
    }
    if let Err(err) = child.kill() {
        if err.kind() == ErrorKind::PermissionDenied {
            kill_eperm = true;
        }
        tracing::debug!(%err, "failed to kill elevated child process");
    }

    let grace = if kill_eperm {
        Duration::from_millis(30)
    } else {
        TERMINATE_REAP_GRACE
    };
    let deadline = Instant::now() + grace;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => {
                if Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                tracing::debug!(%err, "failed polling elevated child termination");
                return;
            }
        }
    }

    // Do not block the caller indefinitely when a setuid-root child (`sudo`/`pkexec`) rejects
    // SIGKILL with `EPERM`; hand reaping off to a detached background reaper (PLAT-06).
    std::thread::spawn(move || {
        drop(child.wait());
    });
}

fn redact_secret(raw: &str, secret: &str) -> String {
    if secret.is_empty() {
        raw.to_string()
    } else {
        raw.replace(secret, "[REDACTED]")
    }
}

fn sanitize_stdout(raw_bytes: &[u8], secret: &str) -> String {
    let raw = String::from_utf8_lossy(raw_bytes);
    redact_secret(&raw, secret).trim().to_string()
}

#[cfg(any(unix, test))]
fn sanitize_stderr(raw: &str, secret: &str, fallback: &str) -> String {
    let redacted = redact_secret(raw, secret);
    let trimmed = redacted.trim();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(any(unix, test))]
fn is_sudo_auth_failure(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    const PATTERNS: &[&str] = &[
        "incorrect password",
        "sorry, try again",
        "authentication failure",
        "3 incorrect",
        "no password was provided",
        "not in the sudoers",
        "is not allowed to execute",
        "password is required",
    ];
    PATTERNS.iter().any(|pat| lower.contains(pat))
}

type OutcomeOverrideFn = Arc<dyn Fn(&ElevationPlan) -> Option<ElevationExecOutcome> + Send + Sync>;
type OutputOverrideFn = Arc<dyn Fn(&ElevationPlan) -> Option<ElevationCommandOutput> + Send + Sync>;

#[derive(Default)]
struct MockElevationState {
    expected_password: Option<String>,
    passwordless: bool,
    validate_calls: usize,
    executed_commands: Vec<(String, Vec<String>)>,
}

/// Deterministic in-memory [`ElevationRunner`] for unit and integration tests.
///
/// Records command invocations and validation counts while never storing passwords.
pub struct MockElevationRunner {
    state: Mutex<MockElevationState>,
    outcome_override: Option<OutcomeOverrideFn>,
    output_override: Option<OutputOverrideFn>,
}

impl Default for MockElevationRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for MockElevationRunner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state.lock().ok();
        f.debug_struct("MockElevationRunner")
            .field(
                "has_expected_password",
                &state
                    .as_ref()
                    .is_some_and(|s| s.expected_password.is_some()),
            )
            .field(
                "passwordless",
                &state.as_ref().is_some_and(|s| s.passwordless),
            )
            .field(
                "validate_calls",
                &state.as_ref().map_or(0, |s| s.validate_calls),
            )
            .field(
                "executed_commands_len",
                &state.as_ref().map_or(0, |s| s.executed_commands.len()),
            )
            .finish()
    }
}

impl MockElevationRunner {
    /// Creates a new [`MockElevationRunner`] that accepts any non-empty password.
    pub fn new() -> Self {
        Self {
            state: Mutex::new(MockElevationState::default()),
            outcome_override: None,
            output_override: None,
        }
    }

    /// Configures the expected sudo password for `validate_password` and `execute`.
    pub fn with_expected_password(self, pwd: impl Into<String>) -> Self {
        if let Ok(mut guard) = self.state.lock() {
            guard.expected_password = Some(pwd.into());
        }
        self
    }

    /// Configures whether cached/NOPASSWD sudo is simulated as available.
    pub fn with_passwordless(self, enabled: bool) -> Self {
        if let Ok(mut guard) = self.state.lock() {
            guard.passwordless = enabled;
        }
        self
    }

    /// Configures a predicate causing matching plans to return [`ElevationExecOutcome::Failed`].
    pub fn with_fail_predicate<F>(mut self, pred: F) -> Self
    where
        F: Fn(&ElevationPlan) -> bool + Send + Sync + 'static,
    {
        self.outcome_override = Some(Arc::new(move |plan| {
            if pred(plan) {
                Some(ElevationExecOutcome::Failed(
                    "mock execution failed".to_string(),
                ))
            } else {
                None
            }
        }));
        self
    }

    /// Configures a custom outcome override function for matching [`ElevationPlan`] items.
    pub fn with_outcome_override<F>(mut self, pred: F) -> Self
    where
        F: Fn(&ElevationPlan) -> Option<ElevationExecOutcome> + Send + Sync + 'static,
    {
        self.outcome_override = Some(Arc::new(pred));
        self
    }

    /// Configures a custom [`ElevationCommandOutput`] override for matching [`ElevationPlan`] items.
    pub fn with_output_override<F>(mut self, pred: F) -> Self
    where
        F: Fn(&ElevationPlan) -> Option<ElevationCommandOutput> + Send + Sync + 'static,
    {
        self.output_override = Some(Arc::new(pred));
        self
    }

    /// Returns the number of times [`ElevationRunner::validate_password`] was invoked.
    pub fn validate_calls(&self) -> usize {
        self.state.lock().map_or(0, |g| g.validate_calls)
    }

    /// Returns all executed `(program, args)` invocations recorded (passwords are never recorded).
    pub fn executed_commands(&self) -> Vec<(String, Vec<String>)> {
        self.state
            .lock()
            .map(|g| g.executed_commands.clone())
            .unwrap_or_default()
    }

    fn check_password(
        state: &MockElevationState,
        password: &ElevationPassword,
    ) -> ElevationExecOutcome {
        if let Some(err) = validate_password_chars(password) {
            return err;
        }
        if password.is_empty() {
            return if state.passwordless {
                ElevationExecOutcome::Succeeded
            } else {
                ElevationExecOutcome::AuthFailed("no password was provided".to_string())
            };
        }
        match &state.expected_password {
            Some(expected) => {
                if password.expose() == expected {
                    ElevationExecOutcome::Succeeded
                } else {
                    ElevationExecOutcome::AuthFailed("Sorry, try again.".to_string())
                }
            }
            None => ElevationExecOutcome::Succeeded,
        }
    }
}

impl ElevationRunner for MockElevationRunner {
    fn has_cached_or_nopasswd_sudo(&self) -> bool {
        self.state.lock().is_ok_and(|g| g.passwordless)
    }

    fn validate_password(
        &self,
        password: &ElevationPassword,
        _timeout: Duration,
        is_cancelled: &(dyn Fn() -> bool + Sync),
    ) -> ElevationExecOutcome {
        if is_cancelled() {
            return ElevationExecOutcome::Failed("cancelled".to_string());
        }
        let Ok(mut state) = self.state.lock() else {
            return ElevationExecOutcome::Failed("mock elevation mutex poisoned".to_string());
        };
        state.validate_calls += 1;
        Self::check_password(&state, password)
    }

    fn execute(
        &self,
        plan: &ElevationPlan,
        credential: &ElevationCredential,
        timeout: Duration,
        is_cancelled: &(dyn Fn() -> bool + Sync),
    ) -> ElevationExecOutcome {
        self.execute_capturing_output(plan, credential, timeout, is_cancelled)
            .outcome
    }

    fn execute_capturing_output(
        &self,
        plan: &ElevationPlan,
        credential: &ElevationCredential,
        _timeout: Duration,
        is_cancelled: &(dyn Fn() -> bool + Sync),
    ) -> ElevationCommandOutput {
        if is_cancelled() {
            return ElevationCommandOutput {
                outcome: ElevationExecOutcome::Failed("cancelled".to_string()),
                stdout: String::new(),
            };
        }

        let cmd_to_record = match credential {
            ElevationCredential::Password(password) => {
                let auth_res = {
                    let Ok(state) = self.state.lock() else {
                        return ElevationCommandOutput {
                            outcome: ElevationExecOutcome::Failed(
                                "mock elevation mutex poisoned".to_string(),
                            ),
                            stdout: String::new(),
                        };
                    };
                    Self::check_password(&state, password)
                };
                if auth_res != ElevationExecOutcome::Succeeded {
                    return ElevationCommandOutput {
                        outcome: auth_res,
                        stdout: String::new(),
                    };
                }
                let cmd = if password.is_empty() {
                    plan.sudo_noninteractive_command()
                } else {
                    plan.sudo_stdin_command()
                };
                let Some(cmd) = cmd else {
                    return ElevationCommandOutput {
                        outcome: ElevationExecOutcome::Failed(
                            "elevation plan does not support password-stdin execution".to_string(),
                        ),
                        stdout: String::new(),
                    };
                };
                cmd
            }
            ElevationCredential::NativePrompt => (plan.command.clone(), plan.args.clone()),
        };

        if let Some(ref output_fn) = self.output_override
            && let Some(output) = output_fn(plan)
        {
            if let Ok(mut state) = self.state.lock() {
                state.executed_commands.push(cmd_to_record);
            }
            return output;
        }

        if let Some(ref override_fn) = self.outcome_override
            && let Some(outcome) = override_fn(plan)
        {
            if let Ok(mut state) = self.state.lock() {
                state.executed_commands.push(cmd_to_record);
            }
            return ElevationCommandOutput {
                outcome,
                stdout: String::new(),
            };
        }

        if let Ok(mut state) = self.state.lock() {
            state.executed_commands.push(cmd_to_record);
        }
        ElevationCommandOutput {
            outcome: ElevationExecOutcome::Succeeded,
            stdout: String::new(),
        }
    }
}

fn join_shell_quoted<'a>(parts: impl IntoIterator<Item = &'a str>) -> String {
    parts
        .into_iter()
        .map(|part| shell_quote(&part.replace('\0', "\\0")))
        .collect::<Vec<_>>()
        .join(" ")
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

fn is_windows_cmd_exe(program: &str) -> bool {
    let prog_name = program.rsplit(['\\', '/']).next().unwrap_or(program);
    prog_name.eq_ignore_ascii_case("cmd") || prog_name.eq_ignore_ascii_case("cmd.exe")
}

fn win32_try_join_args(program: &str, args: &[&str]) -> Result<String, String> {
    if is_windows_cmd_exe(program) {
        if args.is_empty() {
            return Err("refusing elevated cmd.exe invocation without arguments".to_string());
        }
        if args
            .first()
            .is_some_and(|a| a.eq_ignore_ascii_case("/c") || a.eq_ignore_ascii_case("/k"))
        {
            let rest: Vec<String> = args[1..]
                .iter()
                .map(|a| win32_quote_cmd_arg(a))
                .collect::<Result<Vec<_>, _>>()?;
            if rest.is_empty() {
                return Ok(args[0].to_string());
            }
            let joined = rest.join(" ");
            if joined.starts_with('"') && joined.ends_with('"') {
                return Ok(format!("{} \"{joined}\"", args[0]));
            }
            return Ok(format!("{} {joined}", args[0]));
        }
        let all: Vec<String> = args
            .iter()
            .map(|a| win32_quote_cmd_arg(a))
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(all.join(" "));
    }
    Ok(args
        .iter()
        .map(|a| win32_quote_arg(a))
        .collect::<Vec<_>>()
        .join(" "))
}

fn win32_quote_cmd_arg(arg: &str) -> Result<String, String> {
    if arg
        .chars()
        .any(|c| matches!(c, '\0' | '\r' | '\n' | '"' | '%' | '!'))
    {
        return Err(
            "cmd.exe argument contains forbidden metacharacters (NUL, CR, LF, '\"', '%', or '!')"
                .to_string(),
        );
    }
    if !arg.is_empty()
        && !arg.chars().any(|c| {
            matches!(
                c,
                ' ' | '\t' | '&' | '|' | '<' | '>' | '(' | ')' | '^' | ';' | ',' | '='
            )
        })
    {
        return Ok(arg.to_string());
    }
    // `cmd.exe` does NOT treat `\"` as an escape sequence; quotes and `%`/`!` are rejected above,
    // so simple double-quoting safely preserves spaces and redirection/chaining operators.
    Ok(format!("\"{arg}\""))
}

fn win32_quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '"')) {
        return arg.to_string();
    }
    win32_quote_arg_force(arg)
}

fn win32_quote_arg_force(arg: &str) -> String {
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
        assert!(decoded_ps.contains("-Verb RunAs -Wait -PassThru"));
        assert!(decoded_ps.contains("exit $proc.ExitCode"));

        // Verify `cmd /c` arguments are properly quoted instead of raw-joined, and unsafe cmd chars are rejected.
        let cmd_c_joined = win32_try_join_args(
            "cmd.exe",
            &["/c", "del", r"C:\Program Files\My App\temp.log", "a&calc"],
        )
        .expect("safe cmd /c args");
        assert!(cmd_c_joined.contains(r#""C:\Program Files\My App\temp.log""#));
        assert!(cmd_c_joined.contains(r#""a&calc""#));
        let cmd_c_quoted_exe = win32_try_join_args(
            "cmd",
            &["/c", r"C:\Program Files\tool.exe", r"C:\My Docs\file"],
        )
        .expect("safe cmd /c quoted exe");
        assert_eq!(
            cmd_c_quoted_exe,
            r#"/c ""C:\Program Files\tool.exe" "C:\My Docs\file"""#
        );

        // Verify `cmd /c` rejects `"`, `%`, `!`, `\r`, `\n`, `\0` (no `\"` injection!).
        for bad in [
            r#"a" & calc"#,
            "foo%COMSPEC%bar",
            "foo!VAR!bar",
            "line1\nline2",
            "line1\rline2",
            "nul\0byte",
        ] {
            assert!(
                win32_try_join_args("cmd.exe", &["/c", "echo", bad]).is_err(),
                "cmd /c must reject `{bad:?}`"
            );
            assert!(
                ElevationPlan::for_command(&win_profile, "cmd.exe", &["/c", "echo", bad], "bad")
                    .is_none(),
                "ElevationPlan::for_command must reject unsafe cmd.exe arg `{bad:?}`"
            );
        }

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
            win32_try_join_args("tool.exe", &[r"C:\Users\Alice Smith\dir", r#"a"b"#])
                .expect("tool.exe args"),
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

    #[test]
    fn elevation_password_and_credential_redact_debug() {
        let secret = "super-secret-password-9876".to_string();
        let pwd = ElevationPassword::new(secret.clone());
        assert_eq!(pwd.expose(), secret);
        assert!(!pwd.is_empty());

        let cloned = pwd.clone();
        assert_eq!(cloned.expose(), secret);

        let dbg_pwd = format!("{pwd:?}");
        assert_eq!(dbg_pwd, "ElevationPassword([REDACTED])");
        assert!(!dbg_pwd.contains(&secret));

        let cred = ElevationCredential::Password(pwd);
        let dbg_cred = format!("{cred:?}");
        assert!(dbg_cred.contains("[REDACTED]"));
        assert!(!dbg_cred.contains(&secret));

        assert!(matches!(
            ElevationCredential::default(),
            ElevationCredential::NativePrompt
        ));
        assert!(ElevationPassword::new(String::new()).is_empty());

        let mut wipeable = ElevationPassword::new(secret.clone());
        let copy = wipeable.clone();
        wipeable.zeroize();
        assert!(wipeable.is_empty());
        assert_eq!(copy.expose(), secret);
    }

    #[test]
    fn elevation_plan_target_fields_and_sudo_stdin_command() {
        let linux_both = fake_profile(
            OsKind::Linux(LinuxDistro::Arch),
            vec![ElevationTool::Pkexec, ElevationTool::Sudo],
        );
        assert!(linux_both.supports_password_elevation());
        let plan_both = ElevationPlan::for_command(
            &linux_both,
            "journalctl",
            &["--vacuum-time=7d", "-n"],
            "Vacuum journal",
        )
        .expect("plan");
        assert_eq!(plan_both.target_program, "journalctl");
        assert_eq!(plan_both.target_args, vec!["--vacuum-time=7d", "-n"]);
        assert!(plan_both.supports_password_stdin);
        assert_eq!(
            plan_both.target_command(),
            Some(("journalctl", plan_both.target_args.as_slice()))
        );
        assert_eq!(
            plan_both.sudo_stdin_command(),
            Some((
                "sudo".to_string(),
                vec![
                    "-S".to_string(),
                    "-p".to_string(),
                    String::new(),
                    "--".to_string(),
                    "journalctl".to_string(),
                    "--vacuum-time=7d".to_string(),
                    "-n".to_string(),
                ]
            ))
        );
        assert_eq!(
            plan_both.display_target_command(),
            "journalctl --vacuum-time=7d -n"
        );

        let linux_pkexec_only = fake_profile(
            OsKind::Linux(LinuxDistro::Ubuntu),
            vec![ElevationTool::Pkexec],
        );
        assert!(!linux_pkexec_only.supports_password_elevation());
        let plan_pkexec_only =
            ElevationPlan::for_command(&linux_pkexec_only, "apt-get", &["clean"], "Clean apt")
                .expect("plan");
        assert!(!plan_pkexec_only.supports_password_stdin);
        assert_eq!(plan_pkexec_only.sudo_stdin_command(), None);

        let mac_both = fake_profile(
            OsKind::MacOs {
                version: "15.2".to_string(),
            },
            vec![ElevationTool::Osascript, ElevationTool::Sudo],
        );
        assert!(mac_both.supports_password_elevation());
        let mac_plan =
            ElevationPlan::for_command(&mac_both, "tmutil", &["listbackups"], "List backups")
                .expect("mac plan");
        assert_eq!(mac_plan.target_program, "tmutil");
        assert_eq!(mac_plan.target_args, vec!["listbackups"]);
        assert!(mac_plan.supports_password_stdin);
        assert!(mac_plan.sudo_stdin_command().is_some());
        assert_eq!(
            mac_plan.sudo_stdin_forced_command(),
            Some((
                "sudo".to_string(),
                vec![
                    "-S".to_string(),
                    "-k".to_string(),
                    "-p".to_string(),
                    String::new(),
                    "--".to_string(),
                    "tmutil".to_string(),
                    "listbackups".to_string(),
                ]
            ))
        );

        let win_profile = fake_profile(
            OsKind::Windows {
                build: "26100".to_string(),
            },
            vec![ElevationTool::WindowsUac],
        );
        assert!(!win_profile.supports_password_elevation());
        let win_plan = ElevationPlan::for_command(&win_profile, "cleanmgr", &[], "Disk cleanup")
            .expect("win plan");
        assert_eq!(win_plan.target_program, "cleanmgr");
        assert!(!win_plan.supports_password_stdin);
        assert_eq!(win_plan.sudo_stdin_command(), None);
    }

    #[test]
    fn elevation_plan_rejects_nul_and_supports_legacy_serde() {
        let linux_sudo = fake_profile(
            OsKind::Linux(LinuxDistro::Debian),
            vec![ElevationTool::Sudo],
        );
        let nul_prog =
            ElevationPlan::for_command(&linux_sudo, "rm\0bad", &["/tmp/a"], "bad").expect("plan");
        assert_eq!(nul_prog.sudo_stdin_command(), None);

        let nul_arg = ElevationPlan::for_command(&linux_sudo, "rm", &["-rf", "/tmp/\0bad"], "bad")
            .expect("plan");
        assert_eq!(nul_arg.sudo_stdin_command(), None);

        let legacy_json = r#"{
            "tool": "Pkexec",
            "command": "pkexec",
            "args": ["apt-get", "clean"],
            "description": "Clean apt",
            "requires_tty": false
        }"#;
        let legacy: ElevationPlan = serde_json::from_str(legacy_json).expect("legacy deserialize");
        assert!(legacy.target_program.is_empty());
        assert_eq!(
            legacy.target_command(),
            Some(("apt-get", &legacy.args[1..]))
        );
        assert_eq!(legacy.display_target_command(), "apt-get clean");
        assert_eq!(legacy.sudo_stdin_command(), None);

        let legacy_sudo_json = r#"{
            "tool": "Sudo",
            "command": "sudo",
            "args": ["pacman", "-Sc"],
            "description": "Clean pacman",
            "requires_tty": true
        }"#;
        let legacy_sudo: ElevationPlan =
            serde_json::from_str(legacy_sudo_json).expect("legacy sudo deserialize");
        assert!(legacy_sudo.sudo_stdin_command().is_some());
    }

    #[test]
    fn elevation_plan_preserves_nul_for_rejection_and_sanitizes_display() {
        let sys = SystemElevationRunner;
        let pwd = ElevationPassword::new("test-password".to_string());

        let profiles = [
            fake_profile(
                OsKind::MacOs {
                    version: "15.1".to_string(),
                },
                vec![ElevationTool::Osascript, ElevationTool::Sudo],
            ),
            fake_profile(
                OsKind::Linux(LinuxDistro::Arch),
                vec![ElevationTool::Pkexec, ElevationTool::Sudo],
            ),
            fake_profile(
                OsKind::Linux(LinuxDistro::Debian),
                vec![ElevationTool::Sudo],
            ),
            fake_profile(
                OsKind::Windows {
                    build: "26100".to_string(),
                },
                vec![ElevationTool::WindowsUac],
            ),
        ];

        for profile in &profiles {
            for (prog, args) in [
                ("rm\0bad", &["/tmp/a"][..]),
                ("rm", &["-rf", "/tmp/\0bad"][..]),
            ] {
                let Some(plan) = ElevationPlan::for_command(profile, prog, args, "bad") else {
                    panic!("expected plan for {profile:?}");
                };

                if plan.tool == ElevationTool::Osascript {
                    assert!(
                        plan.args.iter().any(|a| a.contains('\0')),
                        "osascript plan args must not silently strip NUL bytes"
                    );
                }

                assert!(
                    !plan.display_command().contains('\0'),
                    "display_command must not emit raw NUL bytes"
                );
                assert!(
                    !plan.display_target_command().contains('\0'),
                    "display_target_command must not emit raw NUL bytes"
                );
                assert_eq!(plan.sudo_stdin_command(), None);

                let native_res = sys.execute(
                    &plan,
                    &ElevationCredential::NativePrompt,
                    Duration::from_secs(1),
                    &|| false,
                );
                assert!(
                    matches!(native_res, ElevationExecOutcome::Failed(_)),
                    "expected native prompt rejection for {:?}: {native_res:?}",
                    plan.tool
                );

                let pwd_res = sys.execute(
                    &plan,
                    &ElevationCredential::Password(pwd.clone()),
                    Duration::from_secs(1),
                    &|| false,
                );
                assert!(
                    matches!(pwd_res, ElevationExecOutcome::Failed(_)),
                    "expected password-stdin rejection for {:?}: {pwd_res:?}",
                    plan.tool
                );
            }
        }
    }

    #[test]
    fn sudo_auth_failure_classification_and_mock_runner() {
        for sample in [
            "Sorry, try again.",
            "sudo: 3 incorrect password attempts",
            "sudo: incorrect password",
            "pam_unix(sudo:auth): authentication failure",
            "sudo: no password was provided",
            "alice is not in the sudoers file.",
            "Sorry, user alice is not allowed to execute '/usr/bin/rm' as root",
            "sudo: a password is required",
        ] {
            assert!(
                is_sudo_auth_failure(sample),
                "expected auth failure match for `{sample}`"
            );
        }
        assert!(!is_sudo_auth_failure("journalctl: command not found"));

        let sanitized = sanitize_stderr("bad token mySecret123 here", "mySecret123", "fallback");
        assert!(!sanitized.contains("mySecret123"));
        assert!(sanitized.contains("[REDACTED]"));

        let sys = SystemElevationRunner;
        for bad_pw in ["abc\0def", "abc\ndef", "abc\rdef"] {
            let bad = ElevationPassword::new(bad_pw.to_string());
            assert!(matches!(
                sys.validate_password(&bad, Duration::from_secs(1), &|| false),
                ElevationExecOutcome::AuthFailed(_)
            ));
        }

        let linux = fake_profile(
            OsKind::Linux(LinuxDistro::Arch),
            vec![ElevationTool::Pkexec, ElevationTool::Sudo],
        );
        let plan =
            ElevationPlan::for_command(&linux, "journalctl", &["--vacuum-time=7d"], "Vacuum")
                .expect("plan");
        assert_eq!(
            plan.sudo_noninteractive_command(),
            Some((
                "sudo".to_string(),
                vec![
                    "-n".to_string(),
                    "--".to_string(),
                    "journalctl".to_string(),
                    "--vacuum-time=7d".to_string(),
                ]
            ))
        );
        for bad_pw in ["abc\0def", "abc\ndef", "abc\rdef"] {
            let bad = ElevationPassword::new(bad_pw.to_string());
            assert!(matches!(
                sys.execute(
                    &plan,
                    &ElevationCredential::Password(bad),
                    Duration::from_secs(1),
                    &|| false
                ),
                ElevationExecOutcome::AuthFailed(_)
            ));
        }
        let mock = MockElevationRunner::new()
            .with_expected_password("correct-horse")
            .with_fail_predicate(|p| p.target_program == "failing-cmd");
        assert!(!mock.has_cached_or_nopasswd_sudo());
        assert!(matches!(
            mock.validate_password(
                &ElevationPassword::new("wrong".to_string()),
                Duration::from_secs(1),
                &|| false
            ),
            ElevationExecOutcome::AuthFailed(_)
        ));
        assert!(matches!(
            mock.validate_password(
                &ElevationPassword::new("correct-horse".to_string()),
                Duration::from_secs(1),
                &|| false
            ),
            ElevationExecOutcome::Succeeded
        ));
        assert_eq!(mock.validate_calls(), 2);

        let exec_ok = mock.execute(
            &plan,
            &ElevationCredential::Password(ElevationPassword::new("correct-horse".to_string())),
            Duration::from_secs(1),
            &|| false,
        );
        assert_eq!(exec_ok, ElevationExecOutcome::Succeeded);
        let cmds = mock.executed_commands();
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].0, "sudo");
        assert!(!cmds[0].1.iter().any(|arg| arg.contains("correct-horse")));

        // Verify to_tty_sudo_plan preserves target command/args without `--` for pam_tid.so.
        let mac = fake_profile(
            OsKind::MacOs {
                version: "15.1".to_string(),
            },
            vec![ElevationTool::Osascript, ElevationTool::Sudo],
        );
        let mac_plan =
            ElevationPlan::for_command(&mac, "tee", &["/etc/pam.d/sudo_local"], "Enable Touch ID")
                .expect("mac plan");
        let tty_sudo = mac_plan.to_tty_sudo_plan().expect("tty sudo plan");
        assert_eq!(tty_sudo.tool, ElevationTool::Sudo);
        assert_eq!(tty_sudo.command, "sudo");
        assert_eq!(
            tty_sudo.args,
            vec!["tee".to_string(), "/etc/pam.d/sudo_local".to_string()]
        );
        assert!(tty_sudo.requires_tty);

        // Verify passwordless + expected_password honors non-interactive empty password and rejects when disabled.
        let np_mock = MockElevationRunner::new()
            .with_expected_password("hunter2")
            .with_passwordless(true);
        assert_eq!(
            np_mock.execute(
                &plan,
                &ElevationCredential::Password(ElevationPassword::new(String::new())),
                Duration::from_secs(1),
                &|| false,
            ),
            ElevationExecOutcome::Succeeded
        );
        let np_cmds = np_mock.executed_commands();
        assert_eq!(np_cmds.len(), 1);
        assert_eq!(np_cmds[0].1.first().map(String::as_str), Some("-n"));

        // Verify execute_capturing_output captures mocked stdout while recording command
        let out_mock = MockElevationRunner::new()
            .with_expected_password("secret-pw")
            .with_output_override(|_| {
                Some(ElevationCommandOutput {
                    outcome: ElevationExecOutcome::Succeeded,
                    stdout: "/home: 1.5 GiB (1610612736 bytes) trimmed on /dev/nvme0n1p2"
                        .to_string(),
                })
            });
        let captured = out_mock.execute_capturing_output(
            &plan,
            &ElevationCredential::Password(ElevationPassword::new("secret-pw".to_string())),
            Duration::from_secs(1),
            &|| false,
        );
        assert_eq!(captured.outcome, ElevationExecOutcome::Succeeded);
        assert!(captured.stdout.contains("1610612736 bytes"));
        assert_eq!(out_mock.executed_commands().len(), 1);

        // Verify sanitize_stdout redacts password secrets from captured stdout
        let raw = b"/dev/sda secret-pw trimmed\n";
        let redacted = sanitize_stdout(raw, "secret-pw");
        assert_eq!(redacted, "/dev/sda [REDACTED] trimmed");
    }

    #[cfg(unix)]
    #[test]
    fn elevation_runner_captures_bounded_stdout_and_kills_process_group_on_cancel() {
        use std::sync::atomic::{AtomicBool, Ordering};

        // 1. Bounded stdout capture up to 64 KiB via `wait_child_with_bounded_pipes`
        let big_child = Command::new("/bin/sh")
            .args(["-c", "yes AAAAAAAAAAAAAAAA | head -c 100000"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .expect("spawn big stdout");
        let (wait_res, stdout_bytes, _, _) =
            wait_child_with_bounded_pipes(big_child, Duration::from_secs(5), &|| false, None);
        assert!(wait_res.expect("child exited").success());
        let stdout = sanitize_stdout(&stdout_bytes, "");
        assert_eq!(stdout.len(), MAX_CAPTURED_STDOUT_BYTES);

        // 2. Process-group cleanup kills spawned grandchild process on cancel without hanging
        // even if a pipe writer survived abort.
        let tmp = tempfile::tempdir().expect("tempdir");
        let pid_file = tmp.path().join("child.pid");
        let pid_file_str = pid_file.display().to_string();
        let script = format!("sleep 30 & echo $! > '{pid_file_str}'; wait");
        let cancel_child = Command::new("/bin/sh")
            .args(["-c", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .expect("spawn cancel pgid child");

        let cancel_flag = Arc::new(AtomicBool::new(false));
        let cancel_clone = Arc::clone(&cancel_flag);
        let pid_file_watch = pid_file.clone();
        let waiter = std::thread::spawn(move || {
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(3) {
                if let Ok(raw) = std::fs::read_to_string(&pid_file_watch)
                    && let Ok(pid) = raw.trim().parse::<i32>()
                    && pid > 0
                {
                    cancel_clone.store(true, Ordering::SeqCst);
                    return Some(pid);
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            cancel_clone.store(true, Ordering::SeqCst);
            None
        });

        let (res, _, _, _) = wait_child_with_bounded_pipes(
            cancel_child,
            Duration::from_secs(5),
            &|| cancel_flag.load(Ordering::SeqCst),
            None,
        );
        let child_pid = waiter
            .join()
            .expect("watcher")
            .expect("descendant pid written");
        assert_eq!(res.expect_err("must cancel"), "cancelled");

        // Wait briefly for kernel process teardown and assert the grandchild sleep is dead.
        let pid = nix::unistd::Pid::from_raw(child_pid);
        let deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < deadline {
            if nix::sys::signal::kill(pid, None).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            nix::sys::signal::kill(pid, None).is_err(),
            "killpg must kill backgrounded descendant PID {child_pid}"
        );
    }

    #[test]
    fn elevation_plan_and_runner_reject_leading_dash_and_mismatched_command() {
        let linux_sudo = fake_profile(OsKind::Linux(LinuxDistro::Arch), vec![ElevationTool::Sudo]);
        assert!(
            ElevationPlan::for_command(&linux_sudo, "-u", &["root", "id"], "flag injection")
                .is_none()
        );

        let mismatched = ElevationPlan {
            tool: ElevationTool::Pkexec,
            command: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "id".to_string()],
            description: "bad".to_string(),
            requires_tty: false,
            target_program: "/bin/sh".to_string(),
            target_args: vec!["-c".to_string(), "id".to_string()],
            supports_password_stdin: false,
        };
        let sys = SystemElevationRunner;
        let out = sys.execute(
            &mismatched,
            &ElevationCredential::NativePrompt,
            Duration::from_secs(1),
            &|| false,
        );
        assert!(matches!(out, ElevationExecOutcome::Failed(msg) if msg.contains("does not match")));

        let leading_dash_manual = ElevationPlan {
            tool: ElevationTool::Sudo,
            command: "sudo".to_string(),
            args: vec!["-u".to_string(), "root".to_string()],
            description: "bad".to_string(),
            requires_tty: false,
            target_program: "-u".to_string(),
            target_args: vec!["root".to_string()],
            supports_password_stdin: true,
        };
        assert_eq!(leading_dash_manual.sudo_stdin_command(), None);
        assert_eq!(leading_dash_manual.to_tty_sudo_plan(), None);
        let out2 = sys.execute(
            &leading_dash_manual,
            &ElevationCredential::NativePrompt,
            Duration::from_secs(1),
            &|| false,
        );
        assert!(matches!(out2, ElevationExecOutcome::Failed(_)));

        assert_eq!(
            resolve_fixed_elevation_binary(ElevationTool::Osascript),
            PathBuf::from("/usr/bin/osascript")
        );
    }

    #[test]
    fn native_prompt_fails_closed_when_target_program_empty_on_osascript_or_powershell() {
        let sys = SystemElevationRunner;
        let cases = [
            ElevationPlan {
                tool: ElevationTool::Osascript,
                command: "osascript".to_string(),
                args: vec!["-e".to_string(), "do shell script \"id\"".to_string()],
                description: "empty target on osascript".to_string(),
                requires_tty: false,
                target_program: String::new(),
                target_args: Vec::new(),
                supports_password_stdin: false,
            },
            ElevationPlan {
                tool: ElevationTool::WindowsUac,
                command: "powershell".to_string(),
                args: vec!["-Command".to_string(), "whoami".to_string()],
                description: "whitespace target on powershell".to_string(),
                requires_tty: false,
                target_program: "   ".to_string(),
                target_args: Vec::new(),
                supports_password_stdin: false,
            },
        ];

        for plan in cases {
            assert_eq!(plan.target_command(), None);
            let out = sys.execute(
                &plan,
                &ElevationCredential::NativePrompt,
                Duration::from_secs(1),
                &|| false,
            );
            assert!(
                matches!(out, ElevationExecOutcome::Failed(ref msg) if msg.contains("target_program")),
                "expected fail-closed missing target_program error, got {out:?}"
            );
        }
    }

    #[test]
    fn classify_windows_uac_wait_exit_treats_259_as_real_exit_code_after_wait_object_0() {
        let ok = classify_windows_uac_wait_exit("clean.exe", true, 0);
        assert_eq!(ok.outcome, ElevationExecOutcome::Succeeded);

        let code_259 = classify_windows_uac_wait_exit("clean.exe", true, 259);
        assert!(
            matches!(code_259.outcome, ElevationExecOutcome::Failed(ref msg) if msg.contains("259")),
            "exit code 259 after WAIT_OBJECT_0 must report exit code 259, got {code_259:?}"
        );

        let missing = classify_windows_uac_wait_exit("clean.exe", false, 0);
        assert!(
            matches!(missing.outcome, ElevationExecOutcome::Failed(ref msg) if msg.contains("failed reading")),
            "GetExitCodeProcess failure should still report read failure, got {missing:?}"
        );
    }
}
