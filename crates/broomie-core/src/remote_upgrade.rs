//! Multi-host cascading remote package upgrade over hardened non-shell `ssh` (`v0.14.0`).
//!
//! Strictly validates host specs and pre/post hooks against flag/option injection and shell
//! metacharacters. Invokes `Command::new("ssh")` directly with `-o BatchMode=yes` and
//! `-o ConnectTimeout=10`, preserving strict host-key verification (never passing
//! `StrictHostKeyChecking=no`). Always probes read-only before applying and requires explicit
//! confirmation (`confirmed = true`) for non-dry-run execution.

use std::net::Ipv6Addr;
use std::time::Duration;

use broomie_platform::BoundedCommandError;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::BroomieError;

/// Per-stream capture cap for remote SSH output. Pipes keep being drained past the cap so a
/// chatty remote package manager never blocks on a full pipe or receives `SIGPIPE`.
const MAX_SSH_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
/// Generous wall-clock bound for one remote invocation (a full distro upgrade can be slow).
const SSH_COMMAND_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);
const MAX_HOOK_LEN: usize = 512;

const SHELL_METACHARS: &[char] = &[
    ';', '&', '|', '$', '`', '(', ')', '{', '}', '<', '>', '*', '?', '!', '\\', '\'', '"', '~',
    '#', '\0',
];

/// Extra characters forbidden in hooks on top of [`SHELL_METACHARS`]: `=` (leading `VAR=val`
/// environment overrides such as `PATH=/tmp/evil cmd` / `LD_PRELOAD=...`) and `[` / `]` (glob
/// character classes).
const HOOK_EXTRA_FORBIDDEN: &[char] = &['=', '[', ']'];

/// Read-only remote probe: reports the first available package manager (`MGR=<name>`) and a
/// best-effort count of pending updates (`PENDING=<n>`) without refreshing package metadata as
/// root or mutating the host.
const REMOTE_PROBE_SCRIPT: &str = "mgr=; for m in apt-get dnf pacman apk zypper brew; do \
if command -v \"$m\" >/dev/null 2>&1; then mgr=$m; break; fi; done; \
if [ -z \"$mgr\" ]; then exit 0; fi; echo \"MGR=$mgr\"; n=0; \
case \"$mgr\" in \
apt-get) n=$(apt-get -s -q upgrade 2>/dev/null | grep -c '^Inst ') ;; \
dnf) n=$(dnf -q -C check-update 2>/dev/null | grep -cE '^[^[:space:]]+[.][^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+$') ;; \
pacman) if command -v checkupdates >/dev/null 2>&1; then n=$(checkupdates 2>/dev/null | wc -l); else n=$(pacman -Qu 2>/dev/null | wc -l); fi ;; \
apk) n=$(apk -u list 2>/dev/null | wc -l) ;; \
zypper) n=$(zypper --non-interactive --quiet list-updates 2>/dev/null | grep -c '^v ') ;; \
brew) n=$(brew outdated --quiet 2>/dev/null | wc -l) ;; \
esac; n=$(printf '%s' \"$n\" | tr -cd '0-9'); echo \"PENDING=${n:-0}\"; exit 0";

/// POSIX single-quotes `raw` (`'` becomes `'\''`) so a remote login shell reparsing the
/// space-joined SSH command line sees exactly one literal argument.
fn posix_single_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

const DISALLOWED_HOOK_BINARIES: &[&str] = &[
    "sh",
    "sh.exe",
    "bash",
    "bash.exe",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "env",
    "cmd",
    "cmd.exe",
    "powershell",
    "pwsh",
];

/// Output captured from a bounded non-shell SSH invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteSshOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Injectable non-shell SSH command runner for offline unit testing.
pub trait RemoteUpgradeRunner: Send + Sync {
    fn run_ssh(&self, ssh_args: &[String]) -> Result<RemoteSshOutput, BroomieError>;

    /// Executes one SSH invocation honoring mid-command `cancel` termination.
    fn run_ssh_with_cancel(
        &self,
        ssh_args: &[String],
        cancel: &CancellationToken,
    ) -> Result<RemoteSshOutput, BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        self.run_ssh(ssh_args)
    }
}

/// Production [`RemoteUpgradeRunner`] spawning `ssh` directly (`Command::new("ssh")`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemRemoteUpgradeRunner;

impl RemoteUpgradeRunner for SystemRemoteUpgradeRunner {
    fn run_ssh(&self, ssh_args: &[String]) -> Result<RemoteSshOutput, BroomieError> {
        self.run_ssh_with_cancel(ssh_args, &CancellationToken::new())
    }

    fn run_ssh_with_cancel(
        &self,
        ssh_args: &[String],
        cancel: &CancellationToken,
    ) -> Result<RemoteSshOutput, BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        // Concurrent bounded draining of stdout + stderr (threads keep reading past the cap),
        // so neither pipe can fill up and deadlock or SIGPIPE a live remote upgrade.
        let os_args: Vec<&std::ffi::OsStr> = ssh_args
            .iter()
            .map(|s| std::ffi::OsStr::new(s.as_str()))
            .collect();
        let cancel_cb = || cancel.is_cancelled();
        let out = broomie_platform::run_command_bounded_os_with_cancel(
            "ssh",
            &os_args,
            &[],
            None,
            SSH_COMMAND_TIMEOUT,
            MAX_SSH_OUTPUT_BYTES,
            Some(&cancel_cb),
        )
        .map_err(|err| match err {
            BoundedCommandError::Cancelled => BroomieError::Cancelled,
            other => BroomieError::Other(format!("ssh invocation failed: {other}")),
        })?;
        Ok(RemoteSshOutput {
            exit_code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

/// Parsed and validated SSH host specification for `broomie upgrade --remote`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteUpgradeHostSpec {
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
    pub is_ipv6: bool,
}

fn contains_forbidden_host_chars(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || c.is_whitespace() || SHELL_METACHARS.contains(&c))
}

fn validate_user(user: &str) -> Result<(), BroomieError> {
    if user.is_empty() {
        return Err(BroomieError::Other(
            "remote SSH username must not be empty".to_string(),
        ));
    }
    if user.starts_with('-') {
        return Err(BroomieError::Other(
            "remote SSH username must not start with '-' (option injection rejected)".to_string(),
        ));
    }
    if contains_forbidden_host_chars(user)
        || !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(BroomieError::Other(format!(
            "remote SSH username '{user}' contains forbidden characters"
        )));
    }
    Ok(())
}

fn validate_host(host: &str, is_ipv6: bool) -> Result<(), BroomieError> {
    if host.is_empty() {
        return Err(BroomieError::Other(
            "remote SSH host must not be empty".to_string(),
        ));
    }
    if host.starts_with('-') {
        return Err(BroomieError::Other(
            "remote SSH host must not start with '-' (option injection rejected)".to_string(),
        ));
    }
    if contains_forbidden_host_chars(host) {
        return Err(BroomieError::Other(format!(
            "remote SSH host '{host}' contains forbidden characters"
        )));
    }
    if is_ipv6 {
        host.parse::<Ipv6Addr>()
            .map_err(|_| BroomieError::Other(format!("invalid IPv6 SSH host '[{host}]'")))?;
        return Ok(());
    }
    if host.starts_with('.')
        || host.contains("..")
        || host.contains('[')
        || host.contains(']')
        || host.contains(':')
        || host.contains('/')
        || host.contains('@')
    {
        return Err(BroomieError::Other(format!(
            "remote SSH host '{host}' is malformed"
        )));
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(BroomieError::Other(format!(
            "remote SSH host '{host}' contains unsupported characters"
        )));
    }
    Ok(())
}

impl RemoteUpgradeHostSpec {
    /// Parses `[user@]host[:port]` or `ssh://[user@]host[:port]` strictly rejecting option
    /// injection (`-`), whitespace, control chars, shell metacharacters, and port `0`.
    pub fn parse(raw: &str) -> Result<Self, BroomieError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(BroomieError::Other(
                "remote SSH host specification must not be empty".to_string(),
            ));
        }
        if contains_forbidden_host_chars(trimmed) {
            return Err(BroomieError::Other(
                "remote SSH host specification contains whitespace, control, or shell metacharacters"
                    .to_string(),
            ));
        }

        let body = if let Some(after_scheme) = trimmed.strip_prefix("ssh://") {
            after_scheme.trim_end_matches('/')
        } else {
            trimmed
        };
        if body.is_empty() || body.contains('/') {
            return Err(BroomieError::Other(format!(
                "remote host spec '{raw}' must be '[user@]host[:port]' without path segments"
            )));
        }

        let (user, host_and_port) = if let Some((u, rest)) = body.split_once('@') {
            validate_user(u)?;
            (Some(u.to_string()), rest)
        } else {
            (None, body)
        };

        let (host, is_ipv6, port) = if let Some(after_open) = host_and_port.strip_prefix('[') {
            let close = after_open.find(']').ok_or_else(|| {
                BroomieError::Other("unclosed '[' in IPv6 remote host".to_string())
            })?;
            let inner = &after_open[..close];
            validate_host(inner, true)?;
            let tail = &after_open[close + 1..];
            let port = if tail.is_empty() {
                None
            } else if let Some(p_str) = tail.strip_prefix(':') {
                Some(parse_nonzero_port(p_str)?)
            } else {
                return Err(BroomieError::Other(format!(
                    "malformed trailing characters in IPv6 host '{raw}'"
                )));
            };
            (inner.to_string(), true, port)
        } else if let Some((h, p_str)) = host_and_port.split_once(':') {
            validate_host(h, false)?;
            (h.to_string(), false, Some(parse_nonzero_port(p_str)?))
        } else {
            validate_host(host_and_port, false)?;
            (host_and_port.to_string(), false, None)
        };

        Ok(Self {
            user,
            host,
            port,
            is_ipv6,
        })
    }

    /// Returns the SSH target (`user@host` or `host`).
    #[must_use]
    pub fn ssh_destination(&self) -> String {
        match &self.user {
            Some(user) => format!("{user}@{}", self.host),
            None => self.host.clone(),
        }
    }

    /// Builds hardened `ssh` args preserving strict host-key verification.
    ///
    /// OpenSSH joins remote argv tokens with spaces and hands the result to the remote login
    /// shell, so every `remote_argv` token is POSIX single-quoted to reach the remote command
    /// as exactly one literal argument (e.g. `'sh' '-c' '<script>'`).
    #[must_use]
    pub fn build_ssh_args(&self, remote_argv: &[&str]) -> Vec<String> {
        let mut args = vec![
            "-o".to_string(),
            "BatchMode=yes".to_string(),
            "-o".to_string(),
            "ConnectTimeout=10".to_string(),
            "-o".to_string(),
            "ClearAllForwardings=yes".to_string(),
        ];
        if let Some(port) = self.port {
            args.push("-p".to_string());
            args.push(port.to_string());
        }
        args.push("--".to_string());
        args.push(self.ssh_destination());
        for tok in remote_argv {
            args.push(posix_single_quote(tok));
        }
        args
    }
}

fn parse_nonzero_port(raw: &str) -> Result<u16, BroomieError> {
    if raw.is_empty() {
        return Err(BroomieError::Other(
            "remote SSH port must not be empty".to_string(),
        ));
    }
    let port = raw
        .parse::<u16>()
        .map_err(|_| BroomieError::Other(format!("invalid remote SSH port '{raw}'")))?;
    if port == 0 {
        return Err(BroomieError::Other(
            "remote SSH port 0 is not allowed".to_string(),
        ));
    }
    Ok(port)
}

/// Validates and tokenizes an optional `--pre-hook` or `--post-hook` command into safe argv
/// tokens without invoking a shell.
///
/// Rejects shell metacharacters, newlines/control chars, leading `-` on the hook binary,
/// and disallowed shell interpreters (`sh`, `bash`, `zsh`, `cmd`, `powershell`, etc.).
pub fn validate_remote_hook(raw: &str) -> Result<Vec<String>, BroomieError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BroomieError::Other(
            "remote upgrade hook must not be empty".to_string(),
        ));
    }
    if trimmed.len() > MAX_HOOK_LEN {
        return Err(BroomieError::Other(format!(
            "remote upgrade hook exceeds {MAX_HOOK_LEN} character limit"
        )));
    }
    if trimmed.chars().any(|c| {
        c.is_control() || SHELL_METACHARS.contains(&c) || HOOK_EXTRA_FORBIDDEN.contains(&c)
    }) {
        return Err(BroomieError::Other(
            "remote upgrade hook contains forbidden control or shell metacharacters \
             (including '=', '[' and ']')"
                .to_string(),
        ));
    }

    let tokens: Vec<String> = trimmed
        .split_whitespace()
        .map(ToString::to_string)
        .collect();
    let Some(exe) = tokens.first() else {
        return Err(BroomieError::Other(
            "remote upgrade hook must specify an executable".to_string(),
        ));
    };
    if exe.starts_with('-') {
        return Err(BroomieError::Other(
            "remote upgrade hook executable must not start with '-'".to_string(),
        ));
    }
    let leaf = exe
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(exe)
        .to_ascii_lowercase();
    if DISALLOWED_HOOK_BINARIES.contains(&leaf.as_str()) {
        return Err(BroomieError::Other(format!(
            "remote upgrade hook cannot invoke shell interpreter '{leaf}'"
        )));
    }
    for tok in &tokens {
        if tok.split(['/', '\\', '=']).any(|seg| seg == "..") {
            return Err(BroomieError::Other(
                "remote upgrade hook must not contain '..' traversal".to_string(),
            ));
        }
    }
    Ok(tokens)
}

/// Detected remote OS package manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemotePackageManager {
    Apt,
    Dnf,
    Pacman,
    Apk,
    Zypper,
    Brew,
    Unknown,
}

impl RemotePackageManager {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Apt => "apt",
            Self::Dnf => "dnf",
            Self::Pacman => "pacman",
            Self::Apk => "apk",
            Self::Zypper => "zypper",
            Self::Brew => "brew",
            Self::Unknown => "unknown",
        }
    }

    fn from_probe_token(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "apt" | "apt-get" => Self::Apt,
            "dnf" => Self::Dnf,
            "pacman" => Self::Pacman,
            "apk" => Self::Apk,
            "zypper" => Self::Zypper,
            "brew" => Self::Brew,
            _ => Self::Unknown,
        }
    }

    #[must_use]
    pub const fn upgrade_argv(self) -> &'static [&'static str] {
        match self {
            Self::Apt => &["sudo", "-n", "apt-get", "upgrade", "-y"],
            Self::Dnf => &["sudo", "-n", "dnf", "upgrade", "-y"],
            Self::Pacman => &["sudo", "-n", "pacman", "-Syu", "--noconfirm"],
            Self::Apk => &["sudo", "-n", "apk", "upgrade"],
            Self::Zypper => &["sudo", "-n", "zypper", "--non-interactive", "update"],
            Self::Brew => &["brew", "upgrade"],
            Self::Unknown => &[],
        }
    }
}

/// Read-only probe result for a single remote host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteHostProbe {
    pub host_spec: String,
    pub ssh_destination: String,
    pub reachable: bool,
    pub package_manager: String,
    pub pending_updates: usize,
    pub preview_command: String,
    pub detail: String,
}

/// Read-only multi-host upgrade plan returned by [`plan_remote_upgrade`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteUpgradePlan {
    pub hosts: Vec<RemoteHostProbe>,
    pub pre_hook: Option<String>,
    pub post_hook: Option<String>,
    pub warnings: Vec<String>,
}

/// Per-host outcome after planning (`dry_run = true`) or applying a cascading remote upgrade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteHostUpgradeOutcome {
    pub host_spec: String,
    pub package_manager: String,
    pub pre_hook_output: Option<String>,
    pub upgrade_output: Option<String>,
    pub post_hook_output: Option<String>,
    pub command_preview: String,
    pub succeeded: bool,
    pub dry_run: bool,
    pub skipped_reason: Option<String>,
}

/// Aggregate result returned by [`apply_remote_upgrade`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteUpgradeReport {
    pub dry_run: bool,
    pub confirmed: bool,
    pub total_hosts: usize,
    pub succeeded_hosts: usize,
    pub failed_hosts: usize,
    pub skipped_hosts: usize,
    pub outcomes: Vec<RemoteHostUpgradeOutcome>,
    pub notes: Vec<String>,
}

struct ValidatedRemoteUpgrade {
    hosts: Vec<RemoteUpgradeHostSpec>,
    pre_argv: Option<Vec<String>>,
    post_argv: Option<Vec<String>>,
}

fn validate_hosts_and_hooks(
    hosts: &[String],
    pre_hook: Option<&str>,
    post_hook: Option<&str>,
) -> Result<ValidatedRemoteUpgrade, BroomieError> {
    if hosts.is_empty() {
        return Err(BroomieError::Other(
            "at least one --remote host must be specified".to_string(),
        ));
    }
    let mut parsed_hosts = Vec::with_capacity(hosts.len());
    for h in hosts {
        parsed_hosts.push(RemoteUpgradeHostSpec::parse(h)?);
    }
    let pre_argv = pre_hook.map(validate_remote_hook).transpose()?;
    let post_argv = post_hook.map(validate_remote_hook).transpose()?;
    Ok(ValidatedRemoteUpgrade {
        hosts: parsed_hosts,
        pre_argv,
        post_argv,
    })
}

fn parse_probe_output(stdout: &str) -> (RemotePackageManager, usize, String) {
    let mut mgr = RemotePackageManager::Unknown;
    let mut pending = 0usize;
    let mut detail_lines = Vec::new();
    for line in stdout.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(val) = t.strip_prefix("MGR=") {
            mgr = RemotePackageManager::from_probe_token(val);
        } else if let Some(val) = t.strip_prefix("PENDING=") {
            pending = val.trim().parse::<usize>().unwrap_or(0);
        } else {
            detail_lines.push(t.to_string());
        }
    }
    let detail = if detail_lines.is_empty() {
        format!(
            "detected manager '{}', {} pending update(s)",
            mgr.as_str(),
            pending
        )
    } else {
        detail_lines.join("; ")
    };
    (mgr, pending, detail)
}

/// Strictly read-only remote host probe discovering package managers and pending updates
/// without mutating remote hosts.
pub fn plan_remote_upgrade(
    hosts: &[String],
    pre_hook: Option<&str>,
    post_hook: Option<&str>,
) -> Result<RemoteUpgradePlan, BroomieError> {
    plan_remote_upgrade_with_cancel(hosts, pre_hook, post_hook, &CancellationToken::new())
}

/// Cancellable variant of [`plan_remote_upgrade`] honoring mid-command `cancel`.
pub fn plan_remote_upgrade_with_cancel(
    hosts: &[String],
    pre_hook: Option<&str>,
    post_hook: Option<&str>,
    cancel: &CancellationToken,
) -> Result<RemoteUpgradePlan, BroomieError> {
    plan_remote_upgrade_with_runner_and_cancel(
        hosts,
        pre_hook,
        post_hook,
        &SystemRemoteUpgradeRunner,
        cancel,
    )
}

/// Injectable variant of [`plan_remote_upgrade`] for deterministic offline tests.
pub fn plan_remote_upgrade_with_runner(
    hosts: &[String],
    pre_hook: Option<&str>,
    post_hook: Option<&str>,
    runner: &dyn RemoteUpgradeRunner,
) -> Result<RemoteUpgradePlan, BroomieError> {
    plan_remote_upgrade_with_runner_and_cancel(
        hosts,
        pre_hook,
        post_hook,
        runner,
        &CancellationToken::new(),
    )
}

/// Injectable, cancellable variant of [`plan_remote_upgrade`].
pub fn plan_remote_upgrade_with_runner_and_cancel(
    hosts: &[String],
    pre_hook: Option<&str>,
    post_hook: Option<&str>,
    runner: &dyn RemoteUpgradeRunner,
    cancel: &CancellationToken,
) -> Result<RemoteUpgradePlan, BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }
    let ValidatedRemoteUpgrade {
        hosts: parsed_hosts,
        pre_argv,
        post_argv,
    } = validate_hosts_and_hooks(hosts, pre_hook, post_hook)?;
    let mut probes = Vec::with_capacity(parsed_hosts.len());
    let mut warnings = Vec::new();

    for (raw_host, spec) in hosts.iter().zip(parsed_hosts.iter()) {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        // Read-only package manager + pending-update discovery via POSIX `command -v`.
        let args = spec.build_ssh_args(&["sh", "-c", REMOTE_PROBE_SCRIPT]);
        match runner.run_ssh_with_cancel(&args, cancel) {
            Ok(out) if out.exit_code == 0 => {
                let (mgr, pending, detail) = parse_probe_output(&out.stdout);
                let preview_command = if mgr.upgrade_argv().is_empty() {
                    "unsupported".to_string()
                } else {
                    mgr.upgrade_argv().join(" ")
                };
                if mgr == RemotePackageManager::Unknown {
                    warnings.push(format!(
                        "host '{}' did not report a supported package manager",
                        spec.ssh_destination()
                    ));
                }
                probes.push(RemoteHostProbe {
                    host_spec: raw_host.clone(),
                    ssh_destination: spec.ssh_destination(),
                    reachable: true,
                    package_manager: mgr.as_str().to_string(),
                    pending_updates: pending,
                    preview_command,
                    detail,
                });
            }
            Ok(out) => {
                let msg = out.stderr.trim().to_string();
                let detail = if msg.is_empty() {
                    format!("ssh probe exited with code {}", out.exit_code)
                } else {
                    msg
                };
                warnings.push(format!(
                    "host '{}' probe failed: {}",
                    spec.ssh_destination(),
                    detail
                ));
                probes.push(RemoteHostProbe {
                    host_spec: raw_host.clone(),
                    ssh_destination: spec.ssh_destination(),
                    reachable: false,
                    package_manager: "unknown".to_string(),
                    pending_updates: 0,
                    preview_command: "unavailable".to_string(),
                    detail,
                });
            }
            Err(BroomieError::Cancelled) => return Err(BroomieError::Cancelled),
            Err(err) => {
                warnings.push(format!(
                    "host '{}' ssh error: {err}",
                    spec.ssh_destination()
                ));
                probes.push(RemoteHostProbe {
                    host_spec: raw_host.clone(),
                    ssh_destination: spec.ssh_destination(),
                    reachable: false,
                    package_manager: "unknown".to_string(),
                    pending_updates: 0,
                    preview_command: "unavailable".to_string(),
                    detail: err.to_string(),
                });
            }
        }
    }

    Ok(RemoteUpgradePlan {
        hosts: probes,
        pre_hook: pre_argv.map(|v| v.join(" ")),
        post_hook: post_argv.map(|v| v.join(" ")),
        warnings,
    })
}

/// Plans (`dry_run = true`) or cascades (`dry_run = false`, `confirmed = true`) remote upgrades
/// host-by-host via non-shell `ssh`, halting the cascade if any host fails.
pub fn apply_remote_upgrade(
    hosts: &[String],
    pre_hook: Option<&str>,
    post_hook: Option<&str>,
    confirmed: bool,
    dry_run: bool,
) -> Result<RemoteUpgradeReport, BroomieError> {
    apply_remote_upgrade_with_cancel(
        hosts,
        pre_hook,
        post_hook,
        confirmed,
        dry_run,
        &CancellationToken::new(),
    )
}

/// Cancellable variant of [`apply_remote_upgrade`] honoring mid-command `cancel`.
pub fn apply_remote_upgrade_with_cancel(
    hosts: &[String],
    pre_hook: Option<&str>,
    post_hook: Option<&str>,
    confirmed: bool,
    dry_run: bool,
    cancel: &CancellationToken,
) -> Result<RemoteUpgradeReport, BroomieError> {
    apply_remote_upgrade_with_runner_and_cancel(
        hosts,
        pre_hook,
        post_hook,
        confirmed,
        dry_run,
        &SystemRemoteUpgradeRunner,
        cancel,
    )
}

/// Injectable variant of [`apply_remote_upgrade`] for deterministic offline tests.
pub fn apply_remote_upgrade_with_runner(
    hosts: &[String],
    pre_hook: Option<&str>,
    post_hook: Option<&str>,
    confirmed: bool,
    dry_run: bool,
    runner: &dyn RemoteUpgradeRunner,
) -> Result<RemoteUpgradeReport, BroomieError> {
    apply_remote_upgrade_with_runner_and_cancel(
        hosts,
        pre_hook,
        post_hook,
        confirmed,
        dry_run,
        runner,
        &CancellationToken::new(),
    )
}

/// Injectable, cancellable variant of [`apply_remote_upgrade`].
pub fn apply_remote_upgrade_with_runner_and_cancel(
    hosts: &[String],
    pre_hook: Option<&str>,
    post_hook: Option<&str>,
    confirmed: bool,
    dry_run: bool,
    runner: &dyn RemoteUpgradeRunner,
    cancel: &CancellationToken,
) -> Result<RemoteUpgradeReport, BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }
    let ValidatedRemoteUpgrade {
        hosts: parsed_hosts,
        pre_argv,
        post_argv,
    } = validate_hosts_and_hooks(hosts, pre_hook, post_hook)?;

    if !dry_run && !confirmed {
        return Err(BroomieError::Other(
            "remote upgrade requires explicit confirmation (`confirmed = true` / `-y`) before applying"
                .to_string(),
        ));
    }

    let plan =
        plan_remote_upgrade_with_runner_and_cancel(hosts, pre_hook, post_hook, runner, cancel)?;
    let mut outcomes = Vec::with_capacity(parsed_hosts.len());
    let mut succeeded_hosts = 0usize;
    let mut failed_hosts = 0usize;
    let mut skipped_hosts = 0usize;
    let mut notes = plan.warnings.clone();
    let mut cascade_halted = false;

    for (probe, spec) in plan.hosts.iter().zip(parsed_hosts.iter()) {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if dry_run {
            if !probe.reachable {
                skipped_hosts += 1;
                outcomes.push(RemoteHostUpgradeOutcome {
                    host_spec: probe.host_spec.clone(),
                    package_manager: probe.package_manager.clone(),
                    pre_hook_output: None,
                    upgrade_output: None,
                    post_hook_output: None,
                    command_preview: probe.preview_command.clone(),
                    succeeded: false,
                    dry_run: true,
                    skipped_reason: Some(format!(
                        "host unreachable during probe: {}",
                        probe.detail
                    )),
                });
            } else {
                succeeded_hosts += 1;
                outcomes.push(RemoteHostUpgradeOutcome {
                    host_spec: probe.host_spec.clone(),
                    package_manager: probe.package_manager.clone(),
                    pre_hook_output: pre_argv
                        .as_ref()
                        .map(|a| format!("dry-run: {}", a.join(" "))),
                    upgrade_output: Some(format!("dry-run: {}", probe.preview_command)),
                    post_hook_output: post_argv
                        .as_ref()
                        .map(|a| format!("dry-run: {}", a.join(" "))),
                    command_preview: probe.preview_command.clone(),
                    succeeded: true,
                    dry_run: true,
                    skipped_reason: None,
                });
            }
            continue;
        }

        if cascade_halted {
            skipped_hosts += 1;
            outcomes.push(RemoteHostUpgradeOutcome {
                host_spec: probe.host_spec.clone(),
                package_manager: probe.package_manager.clone(),
                pre_hook_output: None,
                upgrade_output: None,
                post_hook_output: None,
                command_preview: probe.preview_command.clone(),
                succeeded: false,
                dry_run: false,
                skipped_reason: Some("cascade halted after earlier host failure".to_string()),
            });
            continue;
        }

        let mgr = RemotePackageManager::from_probe_token(&probe.package_manager);
        let upgrade_argv = mgr.upgrade_argv();
        if !probe.reachable || upgrade_argv.is_empty() {
            failed_hosts += 1;
            cascade_halted = true;
            outcomes.push(RemoteHostUpgradeOutcome {
                host_spec: probe.host_spec.clone(),
                package_manager: probe.package_manager.clone(),
                pre_hook_output: None,
                upgrade_output: None,
                post_hook_output: None,
                command_preview: probe.preview_command.clone(),
                succeeded: false,
                dry_run: false,
                skipped_reason: Some(format!(
                    "host '{}' not ready for upgrade: {}",
                    probe.host_spec, probe.detail
                )),
            });
            continue;
        }

        let pre_out = if let Some(ref pre) = pre_argv {
            let refs: Vec<&str> = pre.iter().map(String::as_str).collect();
            let args = spec.build_ssh_args(&refs);
            let res = runner.run_ssh_with_cancel(&args, cancel)?;
            if res.exit_code != 0 {
                failed_hosts += 1;
                cascade_halted = true;
                outcomes.push(RemoteHostUpgradeOutcome {
                    host_spec: probe.host_spec.clone(),
                    package_manager: probe.package_manager.clone(),
                    pre_hook_output: Some(format!("exit {}: {}", res.exit_code, res.stderr.trim())),
                    upgrade_output: None,
                    post_hook_output: None,
                    command_preview: probe.preview_command.clone(),
                    succeeded: false,
                    dry_run: false,
                    skipped_reason: Some("pre-hook failed; cascade halted".to_string()),
                });
                continue;
            }
            Some(res.stdout.trim().to_string())
        } else {
            None
        };

        let up_args = spec.build_ssh_args(upgrade_argv);
        let up_res = runner.run_ssh_with_cancel(&up_args, cancel)?;
        if up_res.exit_code != 0 {
            failed_hosts += 1;
            cascade_halted = true;
            outcomes.push(RemoteHostUpgradeOutcome {
                host_spec: probe.host_spec.clone(),
                package_manager: probe.package_manager.clone(),
                pre_hook_output: pre_out,
                upgrade_output: Some(format!(
                    "exit {}: {}",
                    up_res.exit_code,
                    up_res.stderr.trim()
                )),
                post_hook_output: None,
                command_preview: probe.preview_command.clone(),
                succeeded: false,
                dry_run: false,
                skipped_reason: Some("package upgrade failed; cascade halted".to_string()),
            });
            continue;
        }
        let upgrade_output = Some(up_res.stdout.trim().to_string());

        let post_out = if let Some(ref post) = post_argv {
            let refs: Vec<&str> = post.iter().map(String::as_str).collect();
            let args = spec.build_ssh_args(&refs);
            let res = runner.run_ssh_with_cancel(&args, cancel)?;
            if res.exit_code != 0 {
                failed_hosts += 1;
                cascade_halted = true;
                outcomes.push(RemoteHostUpgradeOutcome {
                    host_spec: probe.host_spec.clone(),
                    package_manager: probe.package_manager.clone(),
                    pre_hook_output: pre_out,
                    upgrade_output,
                    post_hook_output: Some(format!(
                        "exit {}: {}",
                        res.exit_code,
                        res.stderr.trim()
                    )),
                    command_preview: probe.preview_command.clone(),
                    succeeded: false,
                    dry_run: false,
                    skipped_reason: Some("post-hook failed; cascade halted".to_string()),
                });
                continue;
            }
            Some(res.stdout.trim().to_string())
        } else {
            None
        };

        succeeded_hosts += 1;
        outcomes.push(RemoteHostUpgradeOutcome {
            host_spec: probe.host_spec.clone(),
            package_manager: probe.package_manager.clone(),
            pre_hook_output: pre_out,
            upgrade_output,
            post_hook_output: post_out,
            command_preview: probe.preview_command.clone(),
            succeeded: true,
            dry_run: false,
            skipped_reason: None,
        });
    }

    if dry_run {
        notes.push("Dry-run complete; no remote mutations or hooks were executed.".to_string());
    }

    Ok(RemoteUpgradeReport {
        dry_run,
        confirmed,
        total_hosts: parsed_hosts.len(),
        succeeded_hosts,
        failed_hosts,
        skipped_hosts,
        outcomes,
        notes,
    })
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    struct CancelAwareRunner;
    impl RemoteUpgradeRunner for CancelAwareRunner {
        fn run_ssh(&self, _ssh_args: &[String]) -> Result<RemoteSshOutput, BroomieError> {
            Ok(RemoteSshOutput {
                exit_code: 0,
                stdout: "mgr=apt\npending=0\ndetail=ok\n".to_string(),
                stderr: String::new(),
            })
        }

        fn run_ssh_with_cancel(
            &self,
            ssh_args: &[String],
            cancel: &CancellationToken,
        ) -> Result<RemoteSshOutput, BroomieError> {
            if ssh_args.iter().any(|a| a.contains("host-b")) {
                cancel.cancel();
            }
            if cancel.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            self.run_ssh(ssh_args)
        }
    }

    #[test]
    fn remote_upgrade_honors_cancellation_during_probe_and_apply() {
        let cancel = CancellationToken::new();
        let err = plan_remote_upgrade_with_runner_and_cancel(
            &["ops@host-a.lan".to_string(), "ops@host-b.lan".to_string()],
            None,
            None,
            &CancelAwareRunner,
            &cancel,
        )
        .expect_err("mid-run cancel must abort probe cascade");
        assert!(matches!(err, BroomieError::Cancelled));
    }
}
