//! Cross-platform OS-native, unprivileged sandbox engine for `broomie sandbox-run` and
//! `broomie secret-run --sandbox`.
//!
//! All policy derivation, `SafetyGuard` sensitive-path blocklist translation, path normalization
//! (including Windows `C:\...`, verbatim `\\?\...`, and long `>= 100`-char paths), Seatbelt SBPL
//! rendering, Linux `bwrap` argument planning, and Windows Restricted Token + Job Object planning
//! live in unconditional cross-platform code tested on every OS.
//!
//! Platform `#[cfg(...)]` blocks are restricted strictly to minimal kernel/OS FFI and process
//! spawning:
//! - **Linux**: Pure Landlock LSM syscalls (`landlock_create_ruleset`, `landlock_add_rule`,
//!   `landlock_restrict_self` + `PR_SET_NO_NEW_PRIVS`, including ABI v4 `handled_access_net`)
//!   with automatic preference for `bubblewrap` (`bwrap --unshare-net`) when `--deny-network`
//!   is requested and fallback to `bwrap` when Landlock is unavailable.
//! - **macOS**: Dynamic Seatbelt SBPL profile synthesis executed via `/usr/bin/sandbox-exec -p`.
//! - **Windows**: Primary AppContainer confinement (`CreateAppContainerProfile` /
//!   `DeriveAppContainerSidFromAppContainerName` + `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` +
//!   scoped path ACLs + Job Object + Win32 pipes) with fail-closed default when AppContainer is
//!   unavailable, plus explicit opt-in `WindowsRestrictedJob` (`CreateRestrictedToken` +
//!   Low Integrity mandatory label `S-1-16-4096` + Job Object + Win32 pipes).
//!
//! 100% unprivileged: zero `broomie-helper` dependency and zero kernel firewall drivers.

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

/// Errors returned while validating, planning, or launching a sandboxed process.
#[derive(Debug, Error)]
pub enum SandboxError {
    /// Target command was empty or contained invalid arguments (e.g., NUL bytes).
    #[error("invalid sandbox command: {0}")]
    InvalidCommand(String),
    /// A configured path was empty, malformed, contained NUL bytes, or traversed past root.
    #[error("invalid sandbox path '{path}': {reason}")]
    InvalidPath { path: String, reason: String },
    /// The requested policy attempted to weaken mandatory credential or OS-root isolation.
    #[error("sandbox policy violation: {0}")]
    PolicyViolation(String),
    /// No supported OS sandbox backend is available on the host.
    #[error("sandbox backend unavailable: {0}")]
    UnsupportedBackend(String),
    /// Spawning the sandboxed child process failed.
    #[error("sandbox spawn failed ({backend}) for '{program}': {reason}")]
    SpawnFailed {
        backend: String,
        program: String,
        reason: String,
    },
    /// Underlying OS I/O error.
    #[error("sandbox I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Target operating system for cross-platform sandbox policy derivation and rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxOs {
    Linux,
    Macos,
    Windows,
}

impl SandboxOs {
    /// Returns the host operating system.
    #[must_use]
    pub const fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::Macos
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Self::Linux
        }
    }

    /// Returns a stable lowercase identifier for serialization and display.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Macos => "macos",
            Self::Windows => "windows",
        }
    }
}

impl fmt::Display for SandboxOs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Concrete unprivileged OS sandbox backend selected for execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxBackend {
    /// Linux kernel Landlock LSM (`landlock_create_ruleset` / `landlock_add_rule` / `landlock_restrict_self`).
    LinuxLandlock,
    /// Linux `bubblewrap` (`bwrap`) mount/network namespace backend.
    LinuxBubblewrap,
    /// macOS Seatbelt dynamic SBPL profile executed via `/usr/bin/sandbox-exec -p`.
    MacosSeatbelt,
    /// Windows AppContainer (`PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` + scoped path ACLs + Job Object).
    WindowsAppContainer,
    /// Windows `CreateRestrictedToken` + Low Integrity + Job Object (explicit degraded opt-in; no per-path FS isolation).
    WindowsRestrictedJob,
}

impl SandboxBackend {
    /// Returns a stable machine-readable backend name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxLandlock => "linux_landlock",
            Self::LinuxBubblewrap => "linux_bubblewrap",
            Self::MacosSeatbelt => "macos_seatbelt",
            Self::WindowsAppContainer => "windows_appcontainer",
            Self::WindowsRestrictedJob => "windows_restricted_job",
        }
    }
}

impl fmt::Display for SandboxBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Optional backend override (primarily for deterministic testing, diagnostics, and explicit opt-in).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxBackendPreference {
    /// Automatically choose the strongest available unprivileged native backend for the host OS.
    #[default]
    Auto,
    /// Require Linux Landlock LSM (fail if unavailable or if `--deny-network` needs ABI >= 4).
    LinuxLandlock,
    /// Require Linux `bubblewrap` (`bwrap`).
    LinuxBubblewrap,
    /// Require macOS Seatbelt (`sandbox-exec`).
    MacosSeatbelt,
    /// Require Windows AppContainer confinement (fail closed if unavailable).
    WindowsAppContainer,
    /// Explicit opt-in to Windows Restricted Token + Low Integrity + Job Object (no per-path FS isolation).
    WindowsRestrictedJob,
}

/// Scope of network isolation enforced by a selected sandbox backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkIsolationScope {
    /// Backend does not enforce network isolation.
    None,
    /// Backend restricts TCP bind/connect (Linux Landlock ABI v4; UDP/raw sockets require `bwrap`).
    TcpOnly,
    /// Backend enforces kernel/namespace-level network isolation (Linux `bwrap --unshare-net`,
    /// macOS Seatbelt `(deny network*)`, Windows AppContainer zero network capability SIDs).
    FullNamespaceOrKernel,
}

/// Honest, machine-readable capability report for a selected sandbox backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxCapabilityReport {
    /// Target operating system.
    pub target_os: SandboxOs,
    /// Selected sandbox backend.
    pub backend: SandboxBackend,
    /// Whether the backend enforces kernel-level filesystem path confinement.
    pub filesystem_isolation: bool,
    /// Whether sensitive credential paths (`~/.ssh`, `~/.aws`, etc.) are blocked by the OS kernel.
    pub credential_path_isolation: bool,
    /// Whether `--deny-network` is enforced by this backend.
    pub network_isolation_supported: bool,
    /// Granularity of network isolation when `--deny-network` is enabled.
    pub network_isolation_scope: NetworkIsolationScope,
    /// Whether piped stdout/stderr capture (for `secret-run --redact-output`) is supported.
    pub stdio_pipe_redaction_supported: bool,
    /// Whether the OS terminates descendant processes automatically when the parent exits.
    pub process_tree_kill_on_close: bool,
    /// Non-empty warning whenever a degraded backend (such as `WindowsRestrictedJob`) is selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub degraded_warning: Option<String>,
}

/// Cross-platform inspectable stdio mode for [`SandboxSpawnOptions`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxStdio {
    /// Inherit the parent's standard stream.
    #[default]
    Inherit,
    /// Connect a private pipe so the parent can read stdout/stderr (e.g. for secret redaction).
    Piped,
    /// Redirect to the OS null device (`/dev/null` or `NUL`).
    Null,
}

impl SandboxStdio {
    /// Converts this cross-platform stdio mode into [`std::process::Stdio`].
    #[must_use]
    pub fn into_std(self) -> Stdio {
        match self {
            Self::Inherit => Stdio::inherit(),
            Self::Piped => Stdio::piped(),
            Self::Null => Stdio::null(),
        }
    }
}

impl From<SandboxStdio> for Stdio {
    fn from(value: SandboxStdio) -> Self {
        value.into_std()
    }
}

/// Windows kernel confinement tier chosen for execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsConfinementMode {
    /// Full AppContainer (`PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` + scoped path ACLs + Job Object).
    AppContainer,
    /// Degraded Restricted Token + Low Integrity + Job Object only (explicit opt-in; no FS isolation).
    RestrictedJobOnly,
}

/// Inspectable Win32 stdio pipe wiring plan tested unconditionally on every OS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsPipeWiringPlan {
    pub stdin_mode: SandboxStdio,
    pub stdout_mode: SandboxStdio,
    pub stderr_mode: SandboxStdio,
    /// Whether `STARTF_USESTDHANDLES` must be set on `STARTUPINFOW`.
    pub use_std_handles: bool,
    /// Whether `bInheritHandles = TRUE` must be passed to `CreateProcess*`.
    pub inherit_handles_flag: bool,
    /// Whether parent's read handle for stdout must have `HANDLE_FLAG_INHERIT` cleared.
    pub clear_parent_read_inherit_stdout: bool,
    /// Whether parent's read handle for stderr must have `HANDLE_FLAG_INHERIT` cleared.
    pub clear_parent_read_inherit_stderr: bool,
    /// Whether parent's write handle for stdin must have `HANDLE_FLAG_INHERIT` cleared.
    pub clear_parent_write_inherit_stdin: bool,
    /// Whether `SandboxedChild::take_stdout_reader` will return `Some(...)`.
    pub stdout_reader_available: bool,
    /// Whether `SandboxedChild::take_stderr_reader` will return `Some(...)`.
    pub stderr_reader_available: bool,
}

/// Builds a deterministic [`WindowsPipeWiringPlan`] from requested stdio modes.
#[must_use]
pub const fn build_windows_pipe_wiring_plan(
    stdin: SandboxStdio,
    stdout: SandboxStdio,
    stderr: SandboxStdio,
) -> WindowsPipeWiringPlan {
    let stdout_piped = matches!(stdout, SandboxStdio::Piped);
    let stderr_piped = matches!(stderr, SandboxStdio::Piped);
    let stdin_piped = matches!(stdin, SandboxStdio::Piped);
    WindowsPipeWiringPlan {
        stdin_mode: stdin,
        stdout_mode: stdout,
        stderr_mode: stderr,
        use_std_handles: true,
        inherit_handles_flag: true,
        clear_parent_read_inherit_stdout: stdout_piped,
        clear_parent_read_inherit_stderr: stderr_piped,
        clear_parent_write_inherit_stdin: stdin_piped,
        stdout_reader_available: stdout_piped,
        stderr_reader_available: stderr_piped,
    }
}

/// Capability profile paths forwarded from an optional MCP declared capability profile.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxCapabilityInput {
    /// Human-readable name of the MCP server or capability profile.
    pub profile_name: String,
    /// Explicitly declared filesystem paths permitted for this profile.
    #[serde(default)]
    pub allowed_paths: Vec<PathBuf>,
    /// When `true`, `allowed_paths` are granted read-only access; otherwise read-write.
    #[serde(default)]
    pub is_read_only: bool,
    /// When `false` and combined with strict network isolation, signals no outbound network needed.
    #[serde(default)]
    pub allow_network: bool,
}

/// Unvalidated user/caller request used to derive a [`SandboxPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicyRequest {
    /// Working directory where the sandboxed command runs (always granted read-write access).
    pub cwd: PathBuf,
    /// User home directory used to derive sensitive credential isolation rules.
    pub home_dir: PathBuf,
    /// Host temporary directory (not granted blanket write access; used for context/metadata).
    pub temp_dir: PathBuf,
    /// Extra paths explicitly granted read-only access (`--allow-read`).
    #[serde(default)]
    pub allow_read: Vec<PathBuf>,
    /// Extra paths explicitly granted read-write access (`--allow-write`).
    #[serde(default)]
    pub allow_write: Vec<PathBuf>,
    /// Optional declared capability profiles (e.g. converted from `McpDeclaredCapabilityProfile`).
    #[serde(default)]
    pub capability_profiles: Vec<SandboxCapabilityInput>,
    /// When `true`, automatically discover and include the enclosing git worktree root under write access.
    #[serde(default = "default_true")]
    pub include_git_worktree_root: bool,
    /// When `true`, disable outbound/inbound network access where the backend supports it.
    #[serde(default)]
    pub deny_network: bool,
}

const fn default_true() -> bool {
    true
}

/// Validated, immutable, deny-by-default cross-platform sandbox policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    /// Target OS this policy was derived for.
    pub target_os: SandboxOs,
    /// Normalized working directory (always writable).
    pub cwd: PathBuf,
    /// Optional active git worktree root enclosing `cwd` (writable when present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_root: Option<PathBuf>,
    /// Normalized user home directory (never granted blanket read or write access).
    pub home_dir: PathBuf,
    /// Normalized temp directory reference.
    pub temp_dir: PathBuf,
    /// System runtime read-only roots required for dynamic linking/executables.
    pub system_read_paths: Vec<PathBuf>,
    /// Explicit user/profile read-only paths (`--allow-read` + read-only MCP profiles).
    pub read_paths: Vec<PathBuf>,
    /// Strictly bounded writable paths (`cwd` + optional git worktree + `--allow-write` + writable profiles).
    pub write_paths: Vec<PathBuf>,
    /// Protected sensitive credential & Broomie state paths denied by default.
    pub denied_paths: Vec<PathBuf>,
    /// Whether network isolation is requested.
    pub deny_network: bool,
}

/// Cross-platform Windows AppContainer / Restricted Token + Job Object execution plan (inspectable on all OSes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsSandboxPlan {
    /// Kernel confinement tier (`AppContainer` by default, or `RestrictedJobOnly` via explicit opt-in).
    pub confinement_mode: WindowsConfinementMode,
    /// Deterministic AppContainer profile name when `confinement_mode == AppContainer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appcontainer_profile_name: Option<String>,
    /// Declared Win32 `SECURITY_CAPABILITIES` SID names (empty when `deny_network == true`).
    #[serde(default)]
    pub security_capabilities: Vec<String>,
    /// Whether `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` + `STARTUPINFOEXW` is used.
    pub use_extended_startup_info: bool,
    /// Whether a Low Mandatory Integrity Level (`S-1-16-4096`) is applied to the child token.
    pub low_integrity_label: bool,
    /// Whether spawning fails closed if AppContainer cannot be initialized.
    pub fail_closed_without_appcontainer: bool,
    /// Whether Win32 inheritable stdio pipes (`CreatePipe` + `STARTF_USESTDHANDLES`) are supported.
    pub stdio_pipes_supported: bool,
    /// `CreateRestrictedToken` with `DISABLE_MAX_PRIVILEGE`.
    pub disable_max_privilege: bool,
    /// `CreateRestrictedToken` with `LUA_TOKEN` (least-privilege user account token).
    pub lua_token: bool,
    /// Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    pub kill_on_job_close: bool,
    /// Job Object `JOBOBJECT_BASIC_UI_RESTRICTIONS` flags applied to the child tree.
    pub ui_restrictions: Vec<String>,
    /// Working directory for process creation.
    pub cwd: PathBuf,
    /// Properly escaped Win32 command line string.
    pub command_line: String,
    /// Validated writable paths.
    pub write_paths: Vec<PathBuf>,
    /// Validated explicit read-only paths.
    pub read_paths: Vec<PathBuf>,
    /// Auto-derived protected sensitive paths.
    pub denied_paths: Vec<PathBuf>,
}

/// Complete serializable dry-run / inspection plan for a sandboxed command invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxExecutionPlan {
    /// Selected OS-native sandbox backend.
    pub backend: SandboxBackend,
    /// Target OS.
    pub target_os: SandboxOs,
    /// Honest isolation capabilities for the selected backend.
    pub capabilities: SandboxCapabilityReport,
    /// Validated sandbox policy.
    pub policy: SandboxPolicy,
    /// Target command and arguments (never contains injected Keychain secrets).
    pub command: Vec<String>,
    /// Deterministic `bwrap` argument vector (populated when target OS is Linux).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux_bwrap_args: Option<Vec<String>>,
    /// Deterministic Seatbelt SBPL profile (populated when target OS is macOS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_seatbelt_profile: Option<String>,
    /// Deterministic Windows AppContainer / Restricted Job plan (populated when target OS is Windows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_plan: Option<WindowsSandboxPlan>,
}

/// Runtime spawn options for [`spawn_sandboxed_command`].
pub struct SandboxSpawnOptions {
    /// Optional extra environment variables injected solely into the child process
    /// (for example `broomie secret-run --sandbox`), stored in `Zeroizing<String>`.
    pub extra_env: Vec<(String, Zeroizing<String>)>,
    /// Child stdin configuration.
    pub stdin: SandboxStdio,
    /// Child stdout configuration.
    pub stdout: SandboxStdio,
    /// Child stderr configuration.
    pub stderr: SandboxStdio,
    /// Optional backend selection override.
    pub backend_preference: SandboxBackendPreference,
}

impl Default for SandboxSpawnOptions {
    fn default() -> Self {
        Self {
            extra_env: Vec::new(),
            stdin: SandboxStdio::Inherit,
            stdout: SandboxStdio::Inherit,
            stderr: SandboxStdio::Inherit,
            backend_preference: SandboxBackendPreference::Auto,
        }
    }
}

/// Handle to a running sandboxed child process across Linux, macOS, and Windows.
pub struct SandboxedChild {
    backend: SandboxBackend,
    inner: SandboxedChildInner,
}

enum SandboxedChildInner {
    #[cfg(not(target_os = "windows"))]
    Std(std::process::Child),
    #[cfg(target_os = "windows")]
    Windows(windows_native::WindowsRestrictedChild),
}

impl SandboxedChild {
    /// Returns the OS-native sandbox backend enforcing this child process.
    #[must_use]
    pub const fn backend(&self) -> SandboxBackend {
        self.backend
    }

    /// Returns the OS process identifier (PID) of the spawned sandboxed child.
    #[must_use]
    pub fn id(&self) -> u32 {
        match &self.inner {
            #[cfg(not(target_os = "windows"))]
            SandboxedChildInner::Std(child) => child.id(),
            #[cfg(target_os = "windows")]
            SandboxedChildInner::Windows(child) => child.id(),
        }
    }

    /// Takes ownership of the child's piped stdout, if configured with `Stdio::piped()`.
    #[cfg(not(target_os = "windows"))]
    pub fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        match &mut self.inner {
            SandboxedChildInner::Std(child) => child.stdout.take(),
        }
    }

    /// Takes ownership of the child's piped stderr, if configured with `Stdio::piped()`.
    #[cfg(not(target_os = "windows"))]
    pub fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
        match &mut self.inner {
            SandboxedChildInner::Std(child) => child.stderr.take(),
        }
    }

    /// Takes ownership of the child's piped stdout as a boxed reader, if available.
    pub fn take_stdout_reader(&mut self) -> Option<Box<dyn std::io::Read + Send>> {
        match &mut self.inner {
            #[cfg(not(target_os = "windows"))]
            SandboxedChildInner::Std(child) => child
                .stdout
                .take()
                .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
            #[cfg(target_os = "windows")]
            SandboxedChildInner::Windows(child) => child.take_stdout_reader(),
        }
    }

    /// Takes ownership of the child's piped stderr as a boxed reader, if available.
    pub fn take_stderr_reader(&mut self) -> Option<Box<dyn std::io::Read + Send>> {
        match &mut self.inner {
            #[cfg(not(target_os = "windows"))]
            SandboxedChildInner::Std(child) => child
                .stderr
                .take()
                .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
            #[cfg(target_os = "windows")]
            SandboxedChildInner::Windows(child) => child.take_stderr_reader(),
        }
    }

    /// Blocks until the sandboxed child exits and returns its [`ExitStatus`].
    pub fn wait(&mut self) -> std::io::Result<ExitStatus> {
        match &mut self.inner {
            #[cfg(not(target_os = "windows"))]
            SandboxedChildInner::Std(child) => child.wait(),
            #[cfg(target_os = "windows")]
            SandboxedChildInner::Windows(child) => child.wait(),
        }
    }

    /// Waits for the child to exit and collects its output (useful in integration tests).
    #[cfg(not(target_os = "windows"))]
    pub fn wait_with_output(self) -> std::io::Result<std::process::Output> {
        match self.inner {
            SandboxedChildInner::Std(child) => child.wait_with_output(),
        }
    }
}

/// Protected credential subdirectories and sensitive dotfiles relative to `$HOME` / `%USERPROFILE%`,
/// translated directly from Broomie's `SafetyGuard` and MCP behavioral firewall protections.
pub const PROTECTED_HOME_SENSITIVE_REL_PATHS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".azure",
    ".config/gh",
    ".config/gcloud",
    ".config/broomie",
    ".local/share/broomie",
    ".docker/config.json",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    ".mcp.json",
    ".claude.json",
    ".env",
];

const MACOS_EXTRA_SENSITIVE_REL_PATHS: &[&str] = &[
    "Library/Keychains",
    "Library/Application Support/Claude",
    "Library/Application Support/Cursor",
    "Library/Application Support/io.broomie.broomie",
];

const WINDOWS_EXTRA_SENSITIVE_REL_PATHS: &[&str] = &[
    "AppData/Roaming/gnupg",
    "AppData/Local/Microsoft/Credentials",
    "AppData/Roaming/Microsoft/Credentials",
    "AppData/Roaming/Microsoft/Protect",
    "AppData/Roaming/Claude",
    "AppData/Roaming/Cursor",
    "AppData/Local/broomie",
    "AppData/Roaming/broomie",
];

const UNIX_PROTECTED_OS_ROOTS: &[&str] = &[
    "/", "/bin", "/sbin", "/usr", "/etc", "/lib", "/lib64", "/boot", "/dev", "/proc", "/sys",
    "/root", "/var",
];

const MACOS_EXTRA_OS_ROOTS: &[&str] = &["/System", "/Library", "/private/etc", "/private/var"];

const UNIX_SENSITIVE_OS_PATHS: &[&str] = &["/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/root"];

const WINDOWS_PROTECTED_OS_ROOTS: &[&str] = &[
    r"C:\Windows",
    r"C:\Program Files",
    r"C:\Program Files (x86)",
    r"C:\ProgramData",
];

const LINUX_SYSTEM_READ_PATHS: &[&str] = &[
    "/usr",
    "/lib",
    "/lib64",
    "/bin",
    "/sbin",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/passwd",
    "/etc/group",
    "/etc/alternatives",
    "/etc/localtime",
    "/dev/null",
    "/dev/zero",
    "/dev/urandom",
    "/dev/random",
    "/proc/self",
    "/proc/cpuinfo",
    "/proc/meminfo",
    "/proc/stat",
    "/nix/store",
];

const MACOS_SYSTEM_READ_PATHS: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/System/Library",
    "/Library/Frameworks",
    "/Library/Developer",
    "/opt/homebrew",
    "/usr/local",
    "/private/etc/ssl",
    "/private/etc/resolv.conf",
    "/private/etc/hosts",
    "/private/etc/localtime",
    "/dev/null",
    "/dev/zero",
    "/dev/urandom",
    "/dev/random",
];

const WINDOWS_SYSTEM_READ_PATHS: &[&str] = &[
    r"C:\Windows\System32",
    r"C:\Windows\SysWOW64",
    r"C:\Windows\Globalization",
    r"C:\Program Files",
    r"C:\Program Files (x86)",
];

const WINDOWS_UI_RESTRICTIONS: &[&str] = &[
    "JOB_OBJECT_UILIMIT_DESKTOP",
    "JOB_OBJECT_UILIMIT_DISPLAYSETTINGS",
    "JOB_OBJECT_UILIMIT_EXITWINDOWS",
    "JOB_OBJECT_UILIMIT_GLOBALATOMS",
    "JOB_OBJECT_UILIMIT_HANDLES",
    "JOB_OBJECT_UILIMIT_READCLIPBOARD",
    "JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS",
    "JOB_OBJECT_UILIMIT_WRITECLIPBOARD",
];

/// Strips Windows verbatim/device prefixes (`\\?\`, `\??\`, `\\.\`, and forward-slash variants)
/// after normalizing backslashes to forward slashes.
fn strip_windows_verbatim_slashes(slash_path: &str) -> (bool, &str) {
    for unc_prefix in ["//?/UNC/", "//?/unc/", "/??/UNC/", "/??/unc/"] {
        if let Some(rest) = slash_path.strip_prefix(unc_prefix) {
            return (true, rest);
        }
    }
    for prefix in ["//?/", "//./", "/??/"] {
        if let Some(rest) = slash_path.strip_prefix(prefix) {
            return (false, rest);
        }
    }
    (false, slash_path)
}

/// Returns `true` when `raw` uses Windows drive, UNC, or verbatim path syntax.
#[must_use]
pub fn is_windows_style_path_str(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.starts_with(r"\\?\")
        || trimmed.starts_with(r"\??\")
        || trimmed.starts_with(r"\\.\")
        || trimmed.starts_with(r"\\")
        || trimmed.starts_with("//?/")
        || trimmed.starts_with("/??/")
        || trimmed.starts_with("//./")
    {
        return true;
    }
    let bytes = trimmed.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'\\' || bytes[2] == b'/')
}

/// Lexically normalizes a POSIX or Windows path into forward-slash canonical form, stripping
/// verbatim `\\?\` / `\??\` prefixes and rejecting NUL bytes, empty inputs, and `..` underflow.
pub fn normalize_sandbox_path_str(raw: &str) -> Result<String, SandboxError> {
    normalize_sandbox_path_str_inner(raw, true)
}

fn normalize_sandbox_path_str_inner(
    raw: &str,
    trim_outer_whitespace: bool,
) -> Result<String, SandboxError> {
    let trimmed = if trim_outer_whitespace {
        raw.trim()
    } else {
        raw
    };
    if trimmed.is_empty() {
        return Err(SandboxError::InvalidPath {
            path: raw.to_string(),
            reason: "path must not be empty".to_string(),
        });
    }
    if trimmed.contains('\0') {
        return Err(SandboxError::InvalidPath {
            path: truncate_path_for_error(trimmed),
            reason: "path contains NUL byte".to_string(),
        });
    }

    let is_win = is_windows_style_path_str(trimmed);
    let replaced = if is_win {
        trimmed.replace('\\', "/")
    } else {
        trimmed.to_string()
    };

    let (is_unc_verbatim, stripped) = strip_windows_verbatim_slashes(&replaced);
    let cleaned = if is_unc_verbatim {
        format!("//{stripped}")
    } else {
        stripped.to_string()
    };

    let bytes = cleaned.as_bytes();
    let (prefix, is_abs, rest) = if let Some(unc_rest) = cleaned.strip_prefix("//") {
        ("//".to_string(), true, unc_rest.trim_start_matches('/'))
    } else if cleaned.starts_with('/') {
        ("/".to_string(), true, cleaned.trim_start_matches('/'))
    } else if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'/')
    {
        let drive_upper = (bytes[0] as char).to_ascii_uppercase();
        let after = cleaned[2..].trim_start_matches('/');
        (format!("{drive_upper}:/"), true, after)
    } else {
        (String::new(), false, cleaned.as_str())
    };

    let mut segments: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if segments.pop().is_none() {
                    if is_abs {
                        return Err(SandboxError::InvalidPath {
                            path: truncate_path_for_error(trimmed),
                            reason: "path traversal ('..') escapes filesystem root".to_string(),
                        });
                    }
                    return Err(SandboxError::InvalidPath {
                        path: truncate_path_for_error(trimmed),
                        reason: "relative path traversal ('..') underflows base directory"
                            .to_string(),
                    });
                }
            }
            normal => segments.push(normal),
        }
    }

    if segments.is_empty() {
        return Ok(prefix);
    }
    if prefix.is_empty() {
        Ok(segments.join("/"))
    } else if prefix.ends_with('/') {
        Ok(format!("{prefix}{}", segments.join("/")))
    } else {
        Ok(format!("{prefix}/{}", segments.join("/")))
    }
}

/// Formats a normalized forward-slash path into a `PathBuf` matching `target_os` conventions.
fn format_path_for_os(norm_forward: &str, target_os: SandboxOs) -> PathBuf {
    if target_os == SandboxOs::Windows || is_windows_style_path_str(norm_forward) {
        PathBuf::from(norm_forward.replace('/', "\\"))
    } else {
        PathBuf::from(norm_forward)
    }
}

/// Joins a relative forward-slash subpath onto `base` according to `target_os` rules.
fn join_rel_for_os(base_norm: &str, rel: &str, target_os: SandboxOs) -> PathBuf {
    let joined = if base_norm.ends_with('/') {
        format!("{base_norm}{rel}")
    } else {
        format!("{base_norm}/{rel}")
    };
    format_path_for_os(&joined, target_os)
}

/// Truncates very long paths (`>= 100` chars) for human-readable errors while preserving both
/// the leading root prefix and the trailing leaf filename/directory name (so macOS
/// `/private/var/folders/...` long-path errors remain actionable).
#[must_use]
pub fn truncate_path_for_error(raw: &str) -> String {
    const MAX_ERR_PATH_CHARS: usize = 96;
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= MAX_ERR_PATH_CHARS {
        return raw.to_string();
    }
    let head_len = 36usize;
    let tail_len = MAX_ERR_PATH_CHARS.saturating_sub(head_len + 3);
    let head: String = chars[..head_len].iter().collect();
    let tail: String = chars[chars.len() - tail_len..].iter().collect();
    format!("{head}...{tail}")
}

/// Cross-platform component-aware prefix check supporting POSIX paths, Windows `C:\...` drive
/// paths, verbatim `\\?\...` / `\??\...` prefixes, UNC paths, and OS-appropriate case folding.
///
/// Always prefer this over raw `Path::starts_with`.
#[must_use]
pub fn path_starts_with(path: &Path, prefix: &Path) -> bool {
    path_starts_with_os(path, prefix, SandboxOs::current())
}

/// Component-aware [`path_starts_with`] parameterized by `target_os` (for cross-OS unit tests).
#[must_use]
pub fn path_starts_with_os(path: &Path, prefix: &Path, target_os: SandboxOs) -> bool {
    let raw_path = path.to_string_lossy();
    let raw_prefix = prefix.to_string_lossy();
    let norm_raw_path = if target_os == SandboxOs::Windows {
        raw_path.replace('\\', "/")
    } else {
        raw_path.to_string()
    };
    let norm_raw_prefix = if target_os == SandboxOs::Windows {
        raw_prefix.replace('\\', "/")
    } else {
        raw_prefix.to_string()
    };
    let Ok(mut norm_path) = normalize_sandbox_path_str(&norm_raw_path) else {
        return false;
    };
    let Ok(mut norm_prefix) = normalize_sandbox_path_str(&norm_raw_prefix) else {
        return false;
    };
    if norm_path.is_empty() || norm_prefix.is_empty() {
        return false;
    }

    let case_insensitive = target_os != SandboxOs::Linux
        || is_windows_style_path_str(&raw_path)
        || is_windows_style_path_str(&raw_prefix);
    if case_insensitive {
        norm_path.make_ascii_lowercase();
        norm_prefix.make_ascii_lowercase();
    }

    if norm_prefix.ends_with('/') {
        norm_path.starts_with(&norm_prefix)
    } else {
        norm_path == norm_prefix
            || norm_path
                .strip_prefix(&norm_prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// Returns `true` when `a` and `b` denote the exact same normalized path under `target_os`.
#[must_use]
pub fn paths_equal_os(a: &Path, b: &Path, target_os: SandboxOs) -> bool {
    path_starts_with_os(a, b, target_os) && path_starts_with_os(b, a, target_os)
}

/// Cross-platform component-aware prefix stripping supporting POSIX paths, Windows `C:\...`
/// drive paths, verbatim `\\?\...` / `\??\...` prefixes, UNC paths, and OS-appropriate case
/// folding while preserving original casing of the returned relative suffix.
///
/// Always prefer this over raw `Path::strip_prefix` on user, vault, or temp paths.
#[must_use]
pub fn path_strip_prefix(path: &Path, prefix: &Path) -> Option<PathBuf> {
    path_strip_prefix_os(path, prefix, SandboxOs::current())
}

/// Component-aware [`path_strip_prefix`] parameterized by `target_os` (for cross-OS unit tests).
#[must_use]
pub fn path_strip_prefix_os(path: &Path, prefix: &Path, target_os: SandboxOs) -> Option<PathBuf> {
    let raw_path = path.to_string_lossy();
    let raw_prefix = prefix.to_string_lossy();
    let norm_path = normalize_sandbox_path_str_inner(&raw_path, false).ok()?;
    let norm_prefix = normalize_sandbox_path_str_inner(&raw_prefix, false).ok()?;
    if norm_path.is_empty() || norm_prefix.is_empty() {
        return None;
    }

    let case_insensitive = target_os != SandboxOs::Linux
        || is_windows_style_path_str(&raw_path)
        || is_windows_style_path_str(&raw_prefix);
    let cmp_path = if case_insensitive {
        norm_path.to_ascii_lowercase()
    } else {
        norm_path.clone()
    };
    let cmp_prefix = if case_insensitive {
        norm_prefix.to_ascii_lowercase()
    } else {
        norm_prefix
    };

    let rel_len = if cmp_prefix.ends_with('/') {
        cmp_path.strip_prefix(&cmp_prefix)?.len()
    } else if cmp_path == cmp_prefix {
        0
    } else {
        let rest = cmp_path.strip_prefix(&cmp_prefix)?;
        rest.strip_prefix('/')?.len()
    };
    // `to_ascii_lowercase()` preserves UTF-8 byte lengths, so slicing from the end of `norm_path`
    // stays on a char boundary and keeps the original relative suffix casing.
    let rel = &norm_path[norm_path.len() - rel_len..];
    Some(PathBuf::from(rel))
}

/// Returns `true` when `path` is a Windows drive root (e.g. `C:\`, `D:/`, `\\?\C:\`).
#[must_use]
fn is_windows_drive_root(norm_forward: &str) -> bool {
    let b = norm_forward.as_bytes();
    b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/'
}

/// Returns `true` when `path` targets a protected OS root directory (never eligible as `cwd` or
/// `--allow-write` in a sandbox).
#[must_use]
pub fn is_protected_os_root(path: &Path, target_os: SandboxOs) -> bool {
    let raw = path.to_string_lossy();
    let Ok(norm) = normalize_sandbox_path_str(&raw) else {
        return true;
    };
    if norm == "/" || is_windows_drive_root(&norm) {
        return true;
    }

    if target_os == SandboxOs::Windows || is_windows_style_path_str(&raw) {
        return WINDOWS_PROTECTED_OS_ROOTS
            .iter()
            .any(|root| path_starts_with_os(path, Path::new(root), SandboxOs::Windows));
    }

    if UNIX_PROTECTED_OS_ROOTS
        .iter()
        .filter(|r| **r != "/")
        .any(|root| path_starts_with_os(path, Path::new(root), target_os))
    {
        return true;
    }
    if target_os == SandboxOs::Macos
        && MACOS_EXTRA_OS_ROOTS
            .iter()
            .any(|root| path_starts_with_os(path, Path::new(root), target_os))
    {
        return true;
    }
    false
}

/// Auto-derives the sorted, deduplicated list of protected sensitive credential and Broomie state
/// paths from `home_dir` and `target_os` (translating Broomie's `SafetyGuard` blocklist).
#[must_use]
pub fn derive_protected_sensitive_paths(home_dir: &Path, target_os: SandboxOs) -> Vec<PathBuf> {
    let home_norm = normalize_sandbox_path_str(&home_dir.to_string_lossy())
        .unwrap_or_else(|_| home_dir.to_string_lossy().into_owned());
    let mut out = BTreeSet::new();

    for rel in PROTECTED_HOME_SENSITIVE_REL_PATHS {
        out.insert(join_rel_for_os(&home_norm, rel, target_os));
    }
    match target_os {
        SandboxOs::Linux => {
            for p in UNIX_SENSITIVE_OS_PATHS {
                out.insert(PathBuf::from(p));
            }
        }
        SandboxOs::Macos => {
            for rel in MACOS_EXTRA_SENSITIVE_REL_PATHS {
                out.insert(join_rel_for_os(&home_norm, rel, target_os));
            }
            for p in UNIX_SENSITIVE_OS_PATHS {
                out.insert(PathBuf::from(p));
            }
            out.insert(PathBuf::from("/private/etc/sudoers"));
        }
        SandboxOs::Windows => {
            for rel in WINDOWS_EXTRA_SENSITIVE_REL_PATHS {
                out.insert(join_rel_for_os(&home_norm, rel, target_os));
            }
        }
    }

    out.into_iter().collect()
}

/// Returns `true` when `path` targets or resides under a protected credential/secret path, or has
/// a protected sensitive filename (`.ssh`, `.aws`, `.gnupg`, `.kube`, `.mcp.json`, etc.).
#[must_use]
pub fn is_protected_sensitive_path(path: &Path, home_dir: &Path, target_os: SandboxOs) -> bool {
    let denied = derive_protected_sensitive_paths(home_dir, target_os);
    if denied
        .iter()
        .any(|d| path_starts_with_os(path, d, target_os))
    {
        return true;
    }
    let Ok(norm) = normalize_sandbox_path_str(&path.to_string_lossy()) else {
        return true;
    };
    for seg in norm.split('/') {
        let lower = seg.trim_end_matches(['.', ' ']).to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            ".ssh" | ".aws" | ".gnupg" | ".kube" | ".mcp.json" | ".netrc" | ".npmrc" | ".pypirc"
        ) {
            return true;
        }
    }
    false
}

/// Discovers the enclosing git repository or worktree root for `cwd` (walking up until a `.git`
/// directory or worktree pointer file is found), stopping strictly before `home_dir` or filesystem
/// root so write scope is never widened to `$HOME` or `/`.
#[must_use]
pub fn discover_git_worktree_root(
    cwd: &Path,
    home_dir: &Path,
    target_os: SandboxOs,
) -> Option<PathBuf> {
    let mut cursor = cwd.to_path_buf();
    loop {
        if paths_equal_os(&cursor, home_dir, target_os) || is_protected_os_root(&cursor, target_os)
        {
            return None;
        }
        let dot_git = cursor.join(".git");
        if dot_git.is_dir() || dot_git.is_file() {
            return Some(cursor);
        }
        if !cursor.pop() {
            return None;
        }
    }
}

/// Resolves a possibly relative user-supplied path against `cwd` and lexically normalizes it.
fn resolve_against_cwd(
    raw: &Path,
    cwd_norm: &str,
    target_os: SandboxOs,
) -> Result<PathBuf, SandboxError> {
    let s = raw.to_string_lossy();
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(SandboxError::InvalidPath {
            path: s.into_owned(),
            reason: "path must not be empty".to_string(),
        });
    }
    let is_abs =
        trimmed.starts_with('/') || trimmed.starts_with('\\') || is_windows_style_path_str(trimmed);
    let combined = if is_abs {
        trimmed.to_string()
    } else if cwd_norm.ends_with('/') {
        format!("{cwd_norm}{trimmed}")
    } else {
        format!("{cwd_norm}/{trimmed}")
    };
    let norm = normalize_sandbox_path_str(&combined)?;
    Ok(format_path_for_os(&norm, target_os))
}

impl SandboxPolicy {
    /// Derives and strictly validates a deny-by-default [`SandboxPolicy`] for `target_os`.
    pub fn from_request(
        req: &SandboxPolicyRequest,
        target_os: SandboxOs,
    ) -> Result<Self, SandboxError> {
        let home_norm_str = normalize_sandbox_path_str(&req.home_dir.to_string_lossy())?;
        let home_dir = format_path_for_os(&home_norm_str, target_os);

        let cwd_norm_str = normalize_sandbox_path_str(&req.cwd.to_string_lossy())?;
        let cwd = format_path_for_os(&cwd_norm_str, target_os);

        let temp_norm_str = normalize_sandbox_path_str(&req.temp_dir.to_string_lossy())?;
        let temp_dir = format_path_for_os(&temp_norm_str, target_os);

        let denied_paths = derive_protected_sensitive_paths(&home_dir, target_os);

        // Validate `cwd`: must never be an OS root, `$HOME` itself, or a protected credential dir.
        if paths_equal_os(&cwd, &home_dir, target_os) {
            return Err(SandboxError::PolicyViolation(format!(
                "refusing to grant sandbox write access to user home directory '{}'",
                truncate_path_for_error(&cwd.to_string_lossy())
            )));
        }
        if is_protected_os_root(&cwd, target_os) {
            return Err(SandboxError::PolicyViolation(format!(
                "refusing to grant sandbox write access to protected OS root '{}'",
                truncate_path_for_error(&cwd.to_string_lossy())
            )));
        }
        if is_protected_sensitive_path(&cwd, &home_dir, target_os)
            || denied_paths
                .iter()
                .any(|d| path_starts_with_os(d, &cwd, target_os))
        {
            return Err(SandboxError::PolicyViolation(format!(
                "refusing to run sandbox with protected or credential-enclosing cwd '{}'",
                truncate_path_for_error(&cwd.to_string_lossy())
            )));
        }

        let worktree_root = if req.include_git_worktree_root {
            discover_git_worktree_root(&cwd, &home_dir, target_os).and_then(|wt| {
                let wt_norm = normalize_sandbox_path_str(&wt.to_string_lossy()).ok()?;
                let wt_path = format_path_for_os(&wt_norm, target_os);
                if paths_equal_os(&wt_path, &cwd, target_os)
                    || paths_equal_os(&wt_path, &home_dir, target_os)
                    || is_protected_os_root(&wt_path, target_os)
                    || is_protected_sensitive_path(&wt_path, &home_dir, target_os)
                    || denied_paths
                        .iter()
                        .any(|d| path_starts_with_os(d, &wt_path, target_os))
                {
                    None
                } else {
                    Some(wt_path)
                }
            })
        } else {
            None
        };

        let mut write_set: BTreeSet<PathBuf> = BTreeSet::new();
        write_set.insert(cwd.clone());
        if let Some(ref wt) = worktree_root {
            write_set.insert(wt.clone());
        }

        let mut read_set: BTreeSet<PathBuf> = BTreeSet::new();

        // Validate explicit `--allow-write` and writable MCP capability paths.
        let mut candidate_writes: Vec<PathBuf> = req.allow_write.clone();
        let mut candidate_reads: Vec<PathBuf> = req.allow_read.clone();
        let mut deny_network = req.deny_network;

        for cap in &req.capability_profiles {
            if cap.is_read_only {
                candidate_reads.extend(cap.allowed_paths.iter().cloned());
            } else {
                candidate_writes.extend(cap.allowed_paths.iter().cloned());
            }
            if !cap.allow_network && req.deny_network {
                deny_network = true;
            }
        }

        for raw_w in &candidate_writes {
            let resolved = resolve_against_cwd(raw_w, &cwd_norm_str, target_os)?;
            validate_write_grant(&resolved, &home_dir, &denied_paths, target_os)?;
            write_set.insert(resolved);
        }

        for raw_r in &candidate_reads {
            let resolved = resolve_against_cwd(raw_r, &cwd_norm_str, target_os)?;
            validate_read_grant(&resolved, &home_dir, &denied_paths, target_os)?;
            read_set.insert(resolved);
        }

        let system_read_paths: Vec<PathBuf> = match target_os {
            SandboxOs::Linux => LINUX_SYSTEM_READ_PATHS.iter().map(PathBuf::from).collect(),
            SandboxOs::Macos => MACOS_SYSTEM_READ_PATHS.iter().map(PathBuf::from).collect(),
            SandboxOs::Windows => WINDOWS_SYSTEM_READ_PATHS
                .iter()
                .map(PathBuf::from)
                .collect(),
        };

        Ok(Self {
            target_os,
            cwd,
            worktree_root,
            home_dir,
            temp_dir,
            system_read_paths,
            read_paths: read_set.into_iter().collect(),
            write_paths: write_set.into_iter().collect(),
            denied_paths,
            deny_network,
        })
    }

    /// Evaluates whether a path is permitted for read access under this policy.
    #[must_use]
    pub fn permits_read(&self, candidate: &Path) -> bool {
        if self
            .denied_paths
            .iter()
            .any(|d| path_starts_with_os(candidate, d, self.target_os))
        {
            return false;
        }
        self.write_paths
            .iter()
            .chain(self.read_paths.iter())
            .chain(self.system_read_paths.iter())
            .any(|allowed| path_starts_with_os(candidate, allowed, self.target_os))
    }

    /// Evaluates whether a path is permitted for write access under this policy.
    #[must_use]
    pub fn permits_write(&self, candidate: &Path) -> bool {
        if self
            .denied_paths
            .iter()
            .any(|d| path_starts_with_os(candidate, d, self.target_os))
        {
            return false;
        }
        self.write_paths
            .iter()
            .any(|allowed| path_starts_with_os(candidate, allowed, self.target_os))
    }
}

fn validate_write_grant(
    candidate: &Path,
    home_dir: &Path,
    denied_paths: &[PathBuf],
    target_os: SandboxOs,
) -> Result<(), SandboxError> {
    if paths_equal_os(candidate, home_dir, target_os) {
        return Err(SandboxError::PolicyViolation(format!(
            "--allow-write cannot target user home directory '{}'",
            truncate_path_for_error(&candidate.to_string_lossy())
        )));
    }
    if is_protected_os_root(candidate, target_os) {
        return Err(SandboxError::PolicyViolation(format!(
            "--allow-write cannot target protected OS root '{}'",
            truncate_path_for_error(&candidate.to_string_lossy())
        )));
    }
    if is_protected_sensitive_path(candidate, home_dir, target_os) {
        return Err(SandboxError::PolicyViolation(format!(
            "--allow-write cannot target protected sensitive path '{}'",
            truncate_path_for_error(&candidate.to_string_lossy())
        )));
    }
    if denied_paths
        .iter()
        .any(|d| path_starts_with_os(d, candidate, target_os))
    {
        return Err(SandboxError::PolicyViolation(format!(
            "--allow-write '{}' encompasses a protected credential path",
            truncate_path_for_error(&candidate.to_string_lossy())
        )));
    }
    Ok(())
}

fn validate_read_grant(
    candidate: &Path,
    home_dir: &Path,
    denied_paths: &[PathBuf],
    target_os: SandboxOs,
) -> Result<(), SandboxError> {
    let raw = candidate.to_string_lossy();
    let norm = normalize_sandbox_path_str(&raw)?;
    if norm == "/" || is_windows_drive_root(&norm) {
        return Err(SandboxError::PolicyViolation(format!(
            "--allow-read cannot grant blanket filesystem root '{}'",
            truncate_path_for_error(&raw)
        )));
    }
    if paths_equal_os(candidate, home_dir, target_os) {
        return Err(SandboxError::PolicyViolation(format!(
            "--allow-read cannot grant blanket user home directory '{}'",
            truncate_path_for_error(&raw)
        )));
    }
    if is_protected_sensitive_path(candidate, home_dir, target_os) {
        return Err(SandboxError::PolicyViolation(format!(
            "--allow-read cannot target protected sensitive path '{}'",
            truncate_path_for_error(&raw)
        )));
    }
    if denied_paths
        .iter()
        .any(|d| path_starts_with_os(d, candidate, target_os))
    {
        return Err(SandboxError::PolicyViolation(format!(
            "--allow-read '{}' encompasses a protected credential path",
            truncate_path_for_error(&raw)
        )));
    }
    Ok(())
}

/// Validates a target command slice (`argv`) before planning or spawning.
pub fn validate_sandbox_command(command: &[String]) -> Result<(), SandboxError> {
    let Some(program) = command.first() else {
        return Err(SandboxError::InvalidCommand(
            "command must not be empty (pass target after `--`)".to_string(),
        ));
    };
    if program.trim().is_empty() {
        return Err(SandboxError::InvalidCommand(
            "command executable name must not be empty".to_string(),
        ));
    }
    for arg in command {
        if arg.contains('\0') {
            return Err(SandboxError::InvalidCommand(
                "command argument contains invalid NUL byte".to_string(),
            ));
        }
    }
    Ok(())
}

/// Escapes a filesystem path for inclusion inside a macOS Seatbelt SBPL string literal.
#[must_use]
pub fn escape_sbpl_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders a deterministic, deny-by-default macOS Seatbelt (SBPL) profile from `policy`.
///
/// Unconditional cross-platform function tested on Linux so Seatbelt syntax regressions fail
/// locally without waiting for a macOS runner.
#[must_use]
pub fn render_macos_seatbelt_profile(policy: &SandboxPolicy) -> String {
    let mut lines = vec![
        "(version 1)".to_string(),
        ";; Broomie OS-Native Sandbox Seatbelt Profile (deny-by-default)".to_string(),
        "(deny default)".to_string(),
        "(allow process-exec*)".to_string(),
        "(allow process-fork)".to_string(),
        "(allow signal (target self))".to_string(),
        "(allow sysctl-read)".to_string(),
        "(allow mach-lookup)".to_string(),
        "(allow file-read-metadata)".to_string(),
    ];

    if policy.deny_network {
        lines.push("(deny network*)".to_string());
    } else {
        lines.push("(allow network*)".to_string());
    }

    // Minimal system runtime read-only roots.
    for path in &policy.system_read_paths {
        let escaped = escape_sbpl_string(&path.to_string_lossy());
        lines.push(format!("(allow file-read* (subpath \"{escaped}\"))"));
    }

    // Explicit read-only paths.
    for path in &policy.read_paths {
        let escaped = escape_sbpl_string(&path.to_string_lossy());
        lines.push(format!("(allow file-read* (subpath \"{escaped}\"))"));
    }

    // Strictly bounded writable paths (cwd + optional worktree + --allow-write).
    for path in &policy.write_paths {
        let escaped = escape_sbpl_string(&path.to_string_lossy());
        lines.push(format!(
            "(allow file-read* file-write* (subpath \"{escaped}\"))"
        ));
    }
    lines.push("(allow file-write* (literal \"/dev/null\"))".to_string());

    // Final explicit deny block (Seatbelt last-match-wins) protecting sensitive credentials.
    for denied in &policy.denied_paths {
        let escaped = escape_sbpl_string(&denied.to_string_lossy());
        lines.push(format!(
            "(deny file-read* file-write* (subpath \"{escaped}\") (literal \"{escaped}\"))"
        ));
    }

    lines.join("\n")
}

/// Builds a deterministic Linux `bubblewrap` (`bwrap`) argument vector for `policy` and `command`.
///
/// Unconditional cross-platform function tested on every OS.
#[must_use]
pub fn build_linux_bwrap_args(policy: &SandboxPolicy, command: &[String]) -> Vec<String> {
    let mut args = vec![
        "--die-with-parent".to_string(),
        "--new-session".to_string(),
        "--proc".to_string(),
        "/proc".to_string(),
        "--dev".to_string(),
        "/dev".to_string(),
        "--tmpfs".to_string(),
        "/tmp".to_string(),
    ];
    if policy.deny_network {
        args.push("--unshare-net".to_string());
    }

    // Bind minimal system runtime read-only paths (`--ro-bind-try` handles distro differences like `/lib64` or `/nix/store`).
    for path in &policy.system_read_paths {
        let s = path.to_string_lossy();
        if s.starts_with("/dev/") || s.starts_with("/proc/") {
            continue;
        }
        args.push("--ro-bind-try".to_string());
        args.push(s.to_string());
        args.push(s.to_string());
    }

    // Explicit user/profile read-only paths.
    for path in &policy.read_paths {
        let s = path.to_string_lossy().to_string();
        args.push("--ro-bind".to_string());
        args.push(s.clone());
        args.push(s);
    }

    // Strictly bounded writable paths (cwd + worktree + --allow-write).
    for path in &policy.write_paths {
        let s = path.to_string_lossy().to_string();
        args.push("--bind".to_string());
        args.push(s.clone());
        args.push(s);
    }

    args.push("--chdir".to_string());
    args.push(policy.cwd.to_string_lossy().to_string());
    args.push("--".to_string());
    args.extend(command.iter().cloned());
    args
}

/// Quotes a single command-line argument using standard Win32 `CommandLineToArgvW` rules.
#[must_use]
pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Deterministic Windows AppContainer profile name used for Broomie's unprivileged sandbox.
pub const WINDOWS_APPCONTAINER_PROFILE_NAME: &str = "Broomie.Sandbox.Unprivileged";

/// Landlock ABI v1-v3 filesystem access mask bits (unconditional so tests run on every OS).
pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
pub const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
pub const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
pub const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
pub const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
pub const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

/// Landlock ABI v4 network access mask bits (`LANDLOCK_ACCESS_NET_*`).
pub const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

/// Minimum Landlock ABI version that supports `handled_access_net` TCP filtering.
pub const LANDLOCK_MIN_NET_ABI: i32 = 4;

const LANDLOCK_V1_ALL: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM;

/// Computes `(handled_access_fs, handled_access_net, attr_byte_size)` for a Landlock kernel ABI.
///
/// Unconditional cross-platform helper so ABI v1-v4 ruleset sizing and network masks are tested
/// on every OS.
#[must_use]
pub const fn landlock_ruleset_config_for_abi(abi: i32, deny_network: bool) -> (u64, u64, usize) {
    let mut handled_fs = LANDLOCK_V1_ALL;
    if abi >= 2 {
        handled_fs |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        handled_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    let handled_net = if abi >= LANDLOCK_MIN_NET_ABI && deny_network {
        LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
    } else {
        0
    };
    let attr_size = if abi >= LANDLOCK_MIN_NET_ABI {
        std::mem::size_of::<u64>() * 2
    } else {
        std::mem::size_of::<u64>()
    };
    (handled_fs, handled_net, attr_size)
}

/// Builds a deterministic [`WindowsSandboxPlan`] for `policy` and `command` (defaulting to
/// [`WindowsConfinementMode::AppContainer`]).
///
/// Unconditional cross-platform function tested on every OS.
#[must_use]
pub fn build_windows_sandbox_plan(
    policy: &SandboxPolicy,
    command: &[String],
) -> WindowsSandboxPlan {
    build_windows_sandbox_plan_for_mode(policy, command, WindowsConfinementMode::AppContainer)
}

/// Builds a deterministic [`WindowsSandboxPlan`] for `policy`, `command`, and explicit `mode`.
#[must_use]
pub fn build_windows_sandbox_plan_for_mode(
    policy: &SandboxPolicy,
    command: &[String],
    mode: WindowsConfinementMode,
) -> WindowsSandboxPlan {
    let command_line = command
        .iter()
        .map(|a| quote_windows_arg(a))
        .collect::<Vec<_>>()
        .join(" ");
    let is_appcontainer = matches!(mode, WindowsConfinementMode::AppContainer);
    let security_capabilities = if is_appcontainer && !policy.deny_network {
        vec![
            "internetClient".to_string(),
            "privateNetworkClientServer".to_string(),
        ]
    } else {
        Vec::new()
    };
    WindowsSandboxPlan {
        confinement_mode: mode,
        appcontainer_profile_name: is_appcontainer
            .then(|| WINDOWS_APPCONTAINER_PROFILE_NAME.to_string()),
        security_capabilities,
        use_extended_startup_info: is_appcontainer,
        low_integrity_label: true,
        fail_closed_without_appcontainer: is_appcontainer,
        stdio_pipes_supported: true,
        disable_max_privilege: true,
        lua_token: true,
        kill_on_job_close: true,
        ui_restrictions: WINDOWS_UI_RESTRICTIONS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        cwd: policy.cwd.clone(),
        command_line,
        write_paths: policy.write_paths.clone(),
        read_paths: policy.read_paths.clone(),
        denied_paths: policy.denied_paths.clone(),
    }
}

/// Builds an honest [`SandboxCapabilityReport`] describing the exact guarantees enforced by
/// `backend` on `target_os` (including any degraded warning for `WindowsRestrictedJob`).
#[must_use]
pub fn build_sandbox_capability_report(
    target_os: SandboxOs,
    backend: SandboxBackend,
    landlock_abi: Option<i32>,
) -> SandboxCapabilityReport {
    match backend {
        SandboxBackend::LinuxLandlock => {
            let net_ok = landlock_abi.is_some_and(|abi| abi >= LANDLOCK_MIN_NET_ABI);
            SandboxCapabilityReport {
                target_os,
                backend,
                filesystem_isolation: true,
                credential_path_isolation: true,
                network_isolation_supported: net_ok,
                network_isolation_scope: if net_ok {
                    NetworkIsolationScope::TcpOnly
                } else {
                    NetworkIsolationScope::None
                },
                stdio_pipe_redaction_supported: true,
                process_tree_kill_on_close: false,
                degraded_warning: None,
            }
        }
        SandboxBackend::LinuxBubblewrap => SandboxCapabilityReport {
            target_os,
            backend,
            filesystem_isolation: true,
            credential_path_isolation: true,
            network_isolation_supported: true,
            network_isolation_scope: NetworkIsolationScope::FullNamespaceOrKernel,
            stdio_pipe_redaction_supported: true,
            process_tree_kill_on_close: true,
            degraded_warning: None,
        },
        SandboxBackend::MacosSeatbelt => SandboxCapabilityReport {
            target_os,
            backend,
            filesystem_isolation: true,
            credential_path_isolation: true,
            network_isolation_supported: true,
            network_isolation_scope: NetworkIsolationScope::FullNamespaceOrKernel,
            stdio_pipe_redaction_supported: true,
            process_tree_kill_on_close: false,
            degraded_warning: None,
        },
        SandboxBackend::WindowsAppContainer => SandboxCapabilityReport {
            target_os,
            backend,
            filesystem_isolation: true,
            credential_path_isolation: true,
            network_isolation_supported: true,
            network_isolation_scope: NetworkIsolationScope::FullNamespaceOrKernel,
            stdio_pipe_redaction_supported: true,
            process_tree_kill_on_close: true,
            degraded_warning: None,
        },
        SandboxBackend::WindowsRestrictedJob => SandboxCapabilityReport {
            target_os,
            backend,
            filesystem_isolation: false,
            credential_path_isolation: false,
            network_isolation_supported: false,
            network_isolation_scope: NetworkIsolationScope::None,
            stdio_pipe_redaction_supported: true,
            process_tree_kill_on_close: true,
            degraded_warning: Some(
                "WindowsRestrictedJob applies LUA/Low-Integrity token and Job Object UI/lifetime limits only; it does NOT isolate user credential directories such as %USERPROFILE%\\.ssh or block network access. Use WindowsAppContainer for filesystem and network confinement."
                    .to_string(),
            ),
        },
    }
}

/// Probes whether Linux Landlock LSM is supported by the running kernel.
#[must_use]
pub fn probe_linux_landlock_abi() -> Option<i32> {
    #[cfg(target_os = "linux")]
    {
        linux_native::probe_landlock_abi()
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Probes whether `bwrap` (`bubblewrap`) is available on `PATH`.
#[must_use]
pub fn find_bwrap_executable() -> Option<PathBuf> {
    crate::cmd::find_executable_in_enriched_path("bwrap")
}

/// Probes whether Windows AppContainer APIs (`userenv.dll`) are available on the host.
#[must_use]
pub fn probe_windows_appcontainer_available() -> bool {
    #[cfg(target_os = "windows")]
    {
        windows_native::probe_appcontainer_available()
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

/// Selects the active [`SandboxBackend`] for `target_os`, `preference`, and policy requirements.
///
/// - On Linux with `deny_network == true` and `Auto`, prefers `LinuxBubblewrap` (`--unshare-net`,
///   which blocks TCP, UDP, and raw sockets); falls back to `LinuxLandlock` only when
///   `landlock_abi >= Some(4)` (TCP bind/connect), and fails closed if neither is available.
/// - On Windows with `Auto`, requires `WindowsAppContainer` and fails closed when AppContainer
///   cannot be initialized rather than silently degrading to `WindowsRestrictedJob`. Callers may
///   explicitly opt into `SandboxBackendPreference::WindowsRestrictedJob` (only when
///   `deny_network == false`).
pub fn select_sandbox_backend_for_os(
    target_os: SandboxOs,
    preference: SandboxBackendPreference,
    landlock_abi: Option<i32>,
    bwrap_available: bool,
    deny_network: bool,
    windows_appcontainer_available: bool,
) -> Result<SandboxBackend, SandboxError> {
    match (target_os, preference) {
        (SandboxOs::Linux, SandboxBackendPreference::Auto) => {
            if deny_network {
                if bwrap_available {
                    Ok(SandboxBackend::LinuxBubblewrap)
                } else if landlock_abi.is_some_and(|abi| abi >= LANDLOCK_MIN_NET_ABI) {
                    Ok(SandboxBackend::LinuxLandlock)
                } else {
                    Err(SandboxError::UnsupportedBackend(
                        "network isolation (--deny-network) on Linux requires `bwrap` (--unshare-net) or Linux kernel Landlock ABI >= 4; neither is available"
                            .to_string(),
                    ))
                }
            } else if landlock_abi.is_some() {
                Ok(SandboxBackend::LinuxLandlock)
            } else if bwrap_available {
                Ok(SandboxBackend::LinuxBubblewrap)
            } else {
                Err(SandboxError::UnsupportedBackend(
                    "Linux kernel Landlock LSM is unavailable and `bwrap` (bubblewrap) was not found in PATH"
                        .to_string(),
                ))
            }
        }
        (SandboxOs::Linux, SandboxBackendPreference::LinuxLandlock) => {
            let Some(abi) = landlock_abi else {
                return Err(SandboxError::UnsupportedBackend(
                    "Linux Landlock LSM is not supported by this kernel".to_string(),
                ));
            };
            if deny_network && abi < LANDLOCK_MIN_NET_ABI {
                return Err(SandboxError::UnsupportedBackend(format!(
                    "Linux Landlock ABI v{abi} does not support network isolation (--deny-network requires ABI >= {LANDLOCK_MIN_NET_ABI} or `bwrap`)"
                )));
            }
            Ok(SandboxBackend::LinuxLandlock)
        }
        (SandboxOs::Linux, SandboxBackendPreference::LinuxBubblewrap) => {
            if bwrap_available {
                Ok(SandboxBackend::LinuxBubblewrap)
            } else {
                Err(SandboxError::UnsupportedBackend(
                    "`bwrap` (bubblewrap) was not found in PATH".to_string(),
                ))
            }
        }
        (
            SandboxOs::Macos,
            SandboxBackendPreference::Auto | SandboxBackendPreference::MacosSeatbelt,
        ) => Ok(SandboxBackend::MacosSeatbelt),
        (
            SandboxOs::Windows,
            SandboxBackendPreference::Auto | SandboxBackendPreference::WindowsAppContainer,
        ) => {
            if windows_appcontainer_available {
                Ok(SandboxBackend::WindowsAppContainer)
            } else {
                Err(SandboxError::UnsupportedBackend(
                    "Windows AppContainer filesystem isolation is unavailable in this environment; refusing to run without credential-path confinement (pass explicit WindowsRestrictedJob opt-in if token/job-only restrictions are acceptable)"
                        .to_string(),
                ))
            }
        }
        (SandboxOs::Windows, SandboxBackendPreference::WindowsRestrictedJob) => {
            if deny_network {
                return Err(SandboxError::UnsupportedBackend(
                    "WindowsRestrictedJob cannot enforce --deny-network; use WindowsAppContainer"
                        .to_string(),
                ));
            }
            Ok(SandboxBackend::WindowsRestrictedJob)
        }
        (os, pref) => Err(SandboxError::UnsupportedBackend(format!(
            "sandbox backend preference {pref:?} is incompatible with target OS {os}"
        ))),
    }
}

/// Builds a complete, inspectable [`SandboxExecutionPlan`] without spawning any child process.
pub fn build_sandbox_execution_plan(
    req: &SandboxPolicyRequest,
    command: &[String],
    target_os: SandboxOs,
    preference: SandboxBackendPreference,
) -> Result<SandboxExecutionPlan, SandboxError> {
    validate_sandbox_command(command)?;
    let policy = SandboxPolicy::from_request(req, target_os)?;

    let (landlock_abi, bwrap_ok, win_ac_ok) = if target_os == SandboxOs::current() {
        (
            probe_linux_landlock_abi(),
            find_bwrap_executable().is_some(),
            probe_windows_appcontainer_available(),
        )
    } else {
        // Synthetic cross-OS planning assumes native primary backend availability.
        (
            (target_os == SandboxOs::Linux).then_some(LANDLOCK_MIN_NET_ABI),
            target_os == SandboxOs::Linux,
            target_os == SandboxOs::Windows,
        )
    };

    let backend = select_sandbox_backend_for_os(
        target_os,
        preference,
        landlock_abi,
        bwrap_ok,
        policy.deny_network,
        win_ac_ok,
    )?;
    let capabilities = build_sandbox_capability_report(target_os, backend, landlock_abi);
    let linux_bwrap_args =
        (target_os == SandboxOs::Linux).then(|| build_linux_bwrap_args(&policy, command));
    let macos_seatbelt_profile =
        (target_os == SandboxOs::Macos).then(|| render_macos_seatbelt_profile(&policy));
    let windows_plan = (target_os == SandboxOs::Windows).then(|| {
        let mode = match backend {
            SandboxBackend::WindowsRestrictedJob => WindowsConfinementMode::RestrictedJobOnly,
            _ => WindowsConfinementMode::AppContainer,
        };
        build_windows_sandbox_plan_for_mode(&policy, command, mode)
    });

    Ok(SandboxExecutionPlan {
        backend,
        target_os,
        capabilities,
        policy,
        command: command.to_vec(),
        linux_bwrap_args,
        macos_seatbelt_profile,
        windows_plan,
    })
}

/// Validates `policy` and `command`, selects the host OS-native unprivileged sandbox backend, and
/// spawns the sandboxed child process.
pub fn spawn_sandboxed_command(
    policy: &SandboxPolicy,
    command: &[String],
    options: SandboxSpawnOptions,
) -> Result<SandboxedChild, SandboxError> {
    validate_sandbox_command(command)?;

    #[cfg(target_os = "linux")]
    {
        let landlock_abi = linux_native::probe_landlock_abi();
        let bwrap_path = find_bwrap_executable();
        let backend = select_sandbox_backend_for_os(
            SandboxOs::Linux,
            options.backend_preference,
            landlock_abi,
            bwrap_path.is_some(),
            policy.deny_network,
            false,
        )?;
        match backend {
            SandboxBackend::LinuxLandlock => {
                let abi = landlock_abi.ok_or_else(|| {
                    SandboxError::UnsupportedBackend("Landlock ABI probe failed".to_string())
                })?;
                let child = linux_native::spawn_with_landlock(policy, command, abi, options)?;
                Ok(SandboxedChild {
                    backend,
                    inner: SandboxedChildInner::Std(child),
                })
            }
            SandboxBackend::LinuxBubblewrap => {
                let bwrap = bwrap_path.ok_or_else(|| {
                    SandboxError::UnsupportedBackend("`bwrap` executable missing".to_string())
                })?;
                let child = linux_native::spawn_with_bwrap(policy, command, &bwrap, options)?;
                Ok(SandboxedChild {
                    backend,
                    inner: SandboxedChildInner::Std(child),
                })
            }
            other => Err(SandboxError::UnsupportedBackend(format!(
                "unsupported Linux backend {other}"
            ))),
        }
    }

    #[cfg(target_os = "macos")]
    {
        let backend = select_sandbox_backend_for_os(
            SandboxOs::Macos,
            options.backend_preference,
            None,
            false,
            policy.deny_network,
            false,
        )?;
        let child = macos_native::spawn_with_seatbelt(policy, command, options)?;
        Ok(SandboxedChild {
            backend,
            inner: SandboxedChildInner::Std(child),
        })
    }

    #[cfg(target_os = "windows")]
    {
        let appcontainer_ok = windows_native::probe_appcontainer_available();
        let backend = select_sandbox_backend_for_os(
            SandboxOs::Windows,
            options.backend_preference,
            None,
            false,
            policy.deny_network,
            appcontainer_ok,
        )?;
        let child = match backend {
            SandboxBackend::WindowsAppContainer => {
                windows_native::spawn_with_appcontainer(policy, command, options)?
            }
            SandboxBackend::WindowsRestrictedJob => {
                windows_native::spawn_with_restricted_job(policy, command, options)?
            }
            other => {
                return Err(SandboxError::UnsupportedBackend(format!(
                    "unsupported Windows backend {other}"
                )));
            }
        };
        Ok(SandboxedChild {
            backend,
            inner: SandboxedChildInner::Windows(child),
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (policy, options);
        Err(SandboxError::UnsupportedBackend(
            "OS-native sandboxing is only supported on Linux, macOS, and Windows".to_string(),
        ))
    }
}

#[cfg(target_os = "linux")]
mod linux_native {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command};

    use super::{
        LANDLOCK_ACCESS_FS_EXECUTE, LANDLOCK_ACCESS_FS_READ_DIR, LANDLOCK_ACCESS_FS_READ_FILE,
        LANDLOCK_ACCESS_FS_TRUNCATE, LANDLOCK_ACCESS_FS_WRITE_FILE, LANDLOCK_MIN_NET_ABI,
        SandboxBackend, SandboxError, SandboxOs, SandboxPolicy, SandboxSpawnOptions,
        build_linux_bwrap_args, is_protected_sensitive_path, landlock_ruleset_config_for_abi,
        path_starts_with_os,
    };

    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    const LANDLOCK_DIR_READ_EXEC: u64 =
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    const LANDLOCK_FILE_READ_EXEC: u64 = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE;
    const LANDLOCK_FILE_READ_WRITE_BASE: u64 =
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE;

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
    }

    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: libc::c_int,
    }

    struct OwnedFd(libc::c_int);

    impl OwnedFd {
        fn raw(&self) -> libc::c_int {
            self.0
        }
    }

    impl Drop for OwnedFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: `self.0` is an open file descriptor owned exclusively by `OwnedFd`.
                unsafe {
                    libc::close(self.0);
                }
                self.0 = -1;
            }
        }
    }

    pub(super) fn probe_landlock_abi() -> Option<i32> {
        // SAFETY: `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` is a
        // read-only kernel ABI probe with no memory writes.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<libc::c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if rc >= 1 {
            i32::try_from(rc).ok()
        } else {
            None
        }
    }

    fn add_landlock_path_rule(
        ruleset_fd: libc::c_int,
        path: &Path,
        writable: bool,
        handled_fs: u64,
        abi: i32,
    ) -> Result<(), SandboxError> {
        let Ok(meta) = std::fs::metadata(path) else {
            return Ok(());
        };
        let is_dir = meta.is_dir();
        let c_path =
            CString::new(path.as_os_str().as_bytes()).map_err(|_| SandboxError::InvalidPath {
                path: path.to_string_lossy().into_owned(),
                reason: "path contains interior NUL byte".to_string(),
            })?;

        // SAFETY: `c_path` is a NUL-terminated path string opened with `O_PATH | O_CLOEXEC`.
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                return Ok(());
            }
            return Err(SandboxError::Io(err));
        }
        let parent = OwnedFd(fd);

        let allowed_access = if is_dir {
            if writable {
                handled_fs
            } else {
                LANDLOCK_DIR_READ_EXEC & handled_fs
            }
        } else if writable {
            let mut file_rw = LANDLOCK_FILE_READ_WRITE_BASE;
            if abi >= 3 {
                file_rw |= LANDLOCK_ACCESS_FS_TRUNCATE;
            }
            file_rw & handled_fs
        } else {
            LANDLOCK_FILE_READ_EXEC & handled_fs
        };

        let attr = LandlockPathBeneathAttr {
            allowed_access,
            parent_fd: parent.raw(),
        };

        // SAFETY: `ruleset_fd` and `parent.raw()` are valid open FDs and `attr` is initialized.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                std::ptr::addr_of!(attr),
                0u32,
            )
        };
        if rc < 0 {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }

    fn resolve_program_for_landlock(program: &str, policy: &SandboxPolicy) -> Option<PathBuf> {
        let candidate = PathBuf::from(program);
        let resolved = if candidate.is_absolute() || program.contains('/') {
            std::fs::canonicalize(&candidate).ok().or(Some(candidate))
        } else {
            crate::cmd::find_executable_in_enriched_path(program)
                .map(|p| std::fs::canonicalize(&p).unwrap_or(p))
        }?;

        if is_protected_sensitive_path(&resolved, &policy.home_dir, SandboxOs::Linux)
            || policy
                .denied_paths
                .iter()
                .any(|d| path_starts_with_os(&resolved, d, SandboxOs::Linux))
        {
            return None;
        }
        Some(resolved)
    }

    pub(super) fn spawn_with_landlock(
        policy: &SandboxPolicy,
        command: &[String],
        abi: i32,
        options: SandboxSpawnOptions,
    ) -> Result<Child, SandboxError> {
        let program = command.first().ok_or_else(|| {
            SandboxError::InvalidCommand("missing command executable".to_string())
        })?;
        if policy.deny_network && abi < LANDLOCK_MIN_NET_ABI {
            return Err(SandboxError::UnsupportedBackend(format!(
                "Linux Landlock ABI v{abi} cannot enforce --deny-network (requires ABI >= {LANDLOCK_MIN_NET_ABI} or `bwrap`)"
            )));
        }
        let (handled_fs, handled_net, attr_size) =
            landlock_ruleset_config_for_abi(abi, policy.deny_network);
        let ruleset_attr = LandlockRulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: handled_net,
        };

        // SAFETY: `ruleset_attr` is an initialized `LandlockRulesetAttr` whose first `attr_size`
        // bytes (8 bytes for ABI v1-v3, 16 bytes for ABI v4+) match the kernel struct layout.
        let raw_ruleset_fd = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::addr_of!(ruleset_attr),
                attr_size,
                0u32,
            )
        };
        if raw_ruleset_fd < 0 {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }
        let ruleset_fd = OwnedFd(raw_ruleset_fd as libc::c_int);

        for sys_path in &policy.system_read_paths {
            let is_dev_null = sys_path == Path::new("/dev/null");
            add_landlock_path_rule(ruleset_fd.raw(), sys_path, is_dev_null, handled_fs, abi)?;
        }
        if let Some(resolved_prog) = resolve_program_for_landlock(program, policy) {
            add_landlock_path_rule(ruleset_fd.raw(), &resolved_prog, false, handled_fs, abi)?;
        }
        for read_path in &policy.read_paths {
            add_landlock_path_rule(ruleset_fd.raw(), read_path, false, handled_fs, abi)?;
        }
        for write_path in &policy.write_paths {
            add_landlock_path_rule(ruleset_fd.raw(), write_path, true, handled_fs, abi)?;
        }

        let mut cmd = Command::new(program);
        cmd.args(&command[1..])
            .current_dir(&policy.cwd)
            .stdin(options.stdin.into_std())
            .stdout(options.stdout.into_std())
            .stderr(options.stderr.into_std());
        for (k, v) in &options.extra_env {
            cmd.env(k, v.as_str());
        }

        let fd_for_child = ruleset_fd.raw();
        // SAFETY: The closure runs in the forked child before `execve` and invokes ONLY
        // async-signal-safe syscalls (`prctl`, `syscall(SYS_landlock_restrict_self)`, `close`).
        // `ruleset_fd` stays open in the parent until `cmd.spawn()` returns.
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::syscall(libc::SYS_landlock_restrict_self, fd_for_child, 0u32) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                libc::close(fd_for_child);
                Ok(())
            });
        }

        let spawn_res = cmd.spawn();
        drop(ruleset_fd);
        drop(cmd);

        spawn_res.map_err(|err| SandboxError::SpawnFailed {
            backend: SandboxBackend::LinuxLandlock.as_str().to_string(),
            program: program.clone(),
            reason: err.to_string(),
        })
    }

    pub(super) fn spawn_with_bwrap(
        policy: &SandboxPolicy,
        command: &[String],
        bwrap_exe: &Path,
        options: SandboxSpawnOptions,
    ) -> Result<Child, SandboxError> {
        let program = command.first().cloned().unwrap_or_default();
        let bwrap_args = build_linux_bwrap_args(policy, command);

        let mut cmd = Command::new(bwrap_exe);
        cmd.args(&bwrap_args)
            .current_dir(&policy.cwd)
            .stdin(options.stdin.into_std())
            .stdout(options.stdout.into_std())
            .stderr(options.stderr.into_std());
        for (k, v) in &options.extra_env {
            cmd.env(k, v.as_str());
        }

        let spawn_res = cmd.spawn();
        drop(cmd);

        spawn_res.map_err(|err| SandboxError::SpawnFailed {
            backend: SandboxBackend::LinuxBubblewrap.as_str().to_string(),
            program,
            reason: err.to_string(),
        })
    }
}

#[cfg(target_os = "macos")]
mod macos_native {
    use std::process::{Child, Command};

    use super::{
        SandboxBackend, SandboxError, SandboxPolicy, SandboxSpawnOptions,
        render_macos_seatbelt_profile,
    };

    const SANDBOX_EXEC_PATH: &str = "/usr/bin/sandbox-exec";

    pub(super) fn spawn_with_seatbelt(
        policy: &SandboxPolicy,
        command: &[String],
        options: SandboxSpawnOptions,
    ) -> Result<Child, SandboxError> {
        let program = command.first().cloned().unwrap_or_default();
        let sbpl = render_macos_seatbelt_profile(policy);

        let mut cmd = Command::new(SANDBOX_EXEC_PATH);
        cmd.arg("-p")
            .arg(&sbpl)
            .arg("--")
            .args(command)
            .current_dir(&policy.cwd)
            .stdin(options.stdin.into_std())
            .stdout(options.stdout.into_std())
            .stderr(options.stderr.into_std());
        for (k, v) in &options.extra_env {
            cmd.env(k, v.as_str());
        }

        let spawn_res = cmd.spawn();
        drop(cmd);

        spawn_res.map_err(|err| SandboxError::SpawnFailed {
            backend: SandboxBackend::MacosSeatbelt.as_str().to_string(),
            program,
            reason: err.to_string(),
        })
    }
}

#[cfg(target_os = "windows")]
mod windows_native {
    use std::collections::BTreeMap;
    use std::ffi::{OsStr, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::ExitStatusExt;
    use std::path::Path;
    use std::process::ExitStatus;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_BROKEN_PIPE, FreeLibrary, GENERIC_READ, GENERIC_WRITE, HANDLE,
        HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LocalFree, SetHandleInformation, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSidToSidW, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW,
        SE_FILE_OBJECT, SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID,
        TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        ACL, AllocateAndInitializeSid, CreateRestrictedToken, DACL_SECURITY_INFORMATION,
        DISABLE_MAX_PRIVILEGE, FreeSid, LUA_TOKEN, PSID, SECURITY_ATTRIBUTES,
        SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES, SID_IDENTIFIER_AUTHORITY,
        SUB_CONTAINERS_AND_OBJECTS_INHERIT, SetTokenInformation, TOKEN_ADJUST_DEFAULT,
        TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
        TokenIntegrityLevel,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, DELETE, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
        FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, ReadFile,
    };
    use windows_sys::Win32::System::Console::{
        GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
        JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
        JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
        JOB_OBJECT_UILIMIT_WRITECLIPBOARD, JOBOBJECT_BASIC_UI_RESTRICTIONS,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicUIRestrictions,
        JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, CreateProcessW,
        DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
        GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList,
        LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcessToken, PROCESS_INFORMATION, ResumeThread,
        STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW, TerminateProcess,
        UpdateProcThreadAttribute, WaitForSingleObject,
    };
    use zeroize::Zeroizing;

    use super::{
        SandboxBackend, SandboxError, SandboxPolicy, SandboxSpawnOptions, SandboxStdio,
        WINDOWS_APPCONTAINER_PROFILE_NAME, WindowsConfinementMode,
        build_windows_sandbox_plan_for_mode,
    };

    const SE_GROUP_ENABLED_FLAG: u32 = 0x0000_0004;
    const SE_GROUP_INTEGRITY_FLAG: u32 = 0x0000_0020;
    const SECURITY_MANDATORY_LOW_RID_VAL: u32 = 0x0000_1000;
    const PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES_VAL: usize = 0x0002_0009;
    const HRESULT_ALREADY_EXISTS: i32 = 0x8007_00B7_u32 as i32;

    type CreateAppContainerProfileFn = unsafe extern "system" fn(
        psz_app_container_name: *const u16,
        psz_display_name: *const u16,
        psz_description: *const u16,
        p_capabilities: *const SID_AND_ATTRIBUTES,
        dw_capability_count: u32,
        pp_sid_app_container_sid: *mut PSID,
    ) -> i32;

    type DeriveAppContainerSidFn = unsafe extern "system" fn(
        psz_app_container_name: *const u16,
        pp_sid_app_container_sid: *mut PSID,
    ) -> i32;

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is an open Win32 handle exclusively owned by `OwnedHandle`.
                unsafe {
                    CloseHandle(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    // SAFETY: Win32 anonymous pipe handles are OS-synchronized kernel objects safe to move across threads.
    unsafe impl Send for OwnedHandle {}

    struct OwnedAllocatedSid(PSID);

    impl Drop for OwnedAllocatedSid {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `AllocateAndInitializeSid` or `CreateAppContainerProfile`/`DeriveAppContainerSidFromAppContainerName`.
                unsafe {
                    FreeSid(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    struct OwnedLocalSid(PSID);

    impl Drop for OwnedLocalSid {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `ConvertStringSidToSidW` (`LocalAlloc`).
                unsafe {
                    LocalFree(self.0.cast());
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    struct WindowsPipeReader(OwnedHandle);

    impl std::io::Read for WindowsPipeReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let to_read = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            let mut bytes_read: u32 = 0;
            // SAFETY: `self.0.0` is a valid pipe read handle and `buf` has at least `to_read` writable bytes.
            let ok = unsafe {
                ReadFile(
                    self.0.0,
                    buf.as_mut_ptr(),
                    to_read,
                    &mut bytes_read,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
                    return Ok(0);
                }
                return Err(err);
            }
            Ok(bytes_read as usize)
        }
    }

    pub(super) struct WindowsRestrictedChild {
        process_handle: HANDLE,
        pid: u32,
        job_handle: HANDLE,
        stdout_reader: Option<WindowsPipeReader>,
        stderr_reader: Option<WindowsPipeReader>,
    }

    // SAFETY: Win32 process, job, and pipe handles are kernel objects synchronized by the OS and
    // safe to move across threads.
    unsafe impl Send for WindowsRestrictedChild {}

    impl WindowsRestrictedChild {
        pub(super) fn id(&self) -> u32 {
            self.pid
        }

        pub(super) fn take_stdout_reader(&mut self) -> Option<Box<dyn std::io::Read + Send>> {
            self.stdout_reader
                .take()
                .map(|r| Box::new(r) as Box<dyn std::io::Read + Send>)
        }

        pub(super) fn take_stderr_reader(&mut self) -> Option<Box<dyn std::io::Read + Send>> {
            self.stderr_reader
                .take()
                .map(|r| Box::new(r) as Box<dyn std::io::Read + Send>)
        }

        pub(super) fn wait(&mut self) -> std::io::Result<ExitStatus> {
            // SAFETY: `self.process_handle` is a valid process handle owned until `Drop`.
            let wait_rc = unsafe { WaitForSingleObject(self.process_handle, INFINITE) };
            if wait_rc != WAIT_OBJECT_0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut exit_code: u32 = 1;
            // SAFETY: `self.process_handle` is valid and `exit_code` points to initialized storage.
            if unsafe { GetExitCodeProcess(self.process_handle, &mut exit_code) } == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(ExitStatus::from_raw(exit_code))
        }
    }

    impl Drop for WindowsRestrictedChild {
        fn drop(&mut self) {
            self.stdout_reader = None;
            self.stderr_reader = None;
            if !self.job_handle.is_null() {
                // SAFETY: Closing `job_handle` triggers `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
                unsafe {
                    CloseHandle(self.job_handle);
                }
                self.job_handle = std::ptr::null_mut();
            }
            if !self.process_handle.is_null() {
                // SAFETY: `self.process_handle` was returned by `CreateProcess*`.
                unsafe {
                    CloseHandle(self.process_handle);
                }
                self.process_handle = std::ptr::null_mut();
            }
        }
    }

    fn to_wide_nul(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn open_nul_inheritable(for_write: bool) -> Result<OwnedHandle, SandboxError> {
        let nul_wide = to_wide_nul(OsStr::new("NUL"));
        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: 1,
        };
        let access = if for_write {
            GENERIC_WRITE
        } else {
            GENERIC_READ
        };
        // SAFETY: `nul_wide` is NUL-terminated and `sa` is initialized for handle inheritance.
        let raw = unsafe {
            CreateFileW(
                nul_wide.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &sa,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }
        Ok(OwnedHandle(raw))
    }

    fn create_inheritable_pipe(
        child_gets_write_end: bool,
    ) -> Result<(OwnedHandle, OwnedHandle), SandboxError> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: 1,
        };
        let mut read_raw: HANDLE = std::ptr::null_mut();
        let mut write_raw: HANDLE = std::ptr::null_mut();
        // SAFETY: `sa` is initialized and `read_raw`/`write_raw` receive newly allocated pipe handles.
        if unsafe { CreatePipe(&mut read_raw, &mut write_raw, &sa, 0) } == 0 {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }
        let read_h = OwnedHandle(read_raw);
        let write_h = OwnedHandle(write_raw);
        let (parent_end, child_end) = if child_gets_write_end {
            (read_h, write_h)
        } else {
            (write_h, read_h)
        };
        // SAFETY: Clear `HANDLE_FLAG_INHERIT` on the parent's end so the child does not keep the
        // opposite pipe end open (preventing EOF deadlock), and ensure child end is inheritable.
        if unsafe { SetHandleInformation(parent_end.0, HANDLE_FLAG_INHERIT, 0) } == 0 {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: Explicitly confirm child handle is inheritable.
        if unsafe { SetHandleInformation(child_end.0, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) }
            == 0
        {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }
        Ok((parent_end, child_end))
    }

    struct PreparedStdio {
        child_stdin: HANDLE,
        child_stdout: HANDLE,
        child_stderr: HANDLE,
        _owned_child_handles: Vec<OwnedHandle>,
        stdout_reader: Option<WindowsPipeReader>,
        stderr_reader: Option<WindowsPipeReader>,
    }

    fn prepare_windows_stdio(
        stdin_mode: SandboxStdio,
        stdout_mode: SandboxStdio,
        stderr_mode: SandboxStdio,
    ) -> Result<PreparedStdio, SandboxError> {
        let mut owned_child_handles: Vec<OwnedHandle> = Vec::new();

        let child_stdin = match stdin_mode {
            SandboxStdio::Inherit => {
                // SAFETY: `GetStdHandle` queries the process's standard input handle.
                let h = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
                if h == INVALID_HANDLE_VALUE || h.is_null() {
                    let nul = open_nul_inheritable(false)?;
                    let raw = nul.0;
                    owned_child_handles.push(nul);
                    raw
                } else {
                    h
                }
            }
            SandboxStdio::Null => {
                let nul = open_nul_inheritable(false)?;
                let raw = nul.0;
                owned_child_handles.push(nul);
                raw
            }
            SandboxStdio::Piped => {
                let (_parent_write, child_read) = create_inheritable_pipe(false)?;
                let raw = child_read.0;
                owned_child_handles.push(child_read);
                raw
            }
        };

        let mut stdout_reader = None;
        let child_stdout = match stdout_mode {
            SandboxStdio::Inherit => {
                // SAFETY: `GetStdHandle` queries the process's standard output handle.
                let h = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
                if h == INVALID_HANDLE_VALUE || h.is_null() {
                    let nul = open_nul_inheritable(true)?;
                    let raw = nul.0;
                    owned_child_handles.push(nul);
                    raw
                } else {
                    h
                }
            }
            SandboxStdio::Null => {
                let nul = open_nul_inheritable(true)?;
                let raw = nul.0;
                owned_child_handles.push(nul);
                raw
            }
            SandboxStdio::Piped => {
                let (parent_read, child_write) = create_inheritable_pipe(true)?;
                let raw = child_write.0;
                owned_child_handles.push(child_write);
                stdout_reader = Some(WindowsPipeReader(parent_read));
                raw
            }
        };

        let mut stderr_reader = None;
        let child_stderr = match stderr_mode {
            SandboxStdio::Inherit => {
                // SAFETY: `GetStdHandle` queries the process's standard error handle.
                let h = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
                if h == INVALID_HANDLE_VALUE || h.is_null() {
                    let nul = open_nul_inheritable(true)?;
                    let raw = nul.0;
                    owned_child_handles.push(nul);
                    raw
                } else {
                    h
                }
            }
            SandboxStdio::Null => {
                let nul = open_nul_inheritable(true)?;
                let raw = nul.0;
                owned_child_handles.push(nul);
                raw
            }
            SandboxStdio::Piped => {
                let (parent_read, child_write) = create_inheritable_pipe(true)?;
                let raw = child_write.0;
                owned_child_handles.push(child_write);
                stderr_reader = Some(WindowsPipeReader(parent_read));
                raw
            }
        };

        Ok(PreparedStdio {
            child_stdin,
            child_stdout,
            child_stderr,
            _owned_child_handles: owned_child_handles,
            stdout_reader,
            stderr_reader,
        })
    }

    pub(super) fn probe_appcontainer_available() -> bool {
        let dll = to_wide_nul(OsStr::new("userenv.dll"));
        // SAFETY: Loading the standard Windows `userenv.dll` system library to inspect exports.
        let module = unsafe { LoadLibraryW(dll.as_ptr()) };
        if module.is_null() {
            return false;
        }
        // SAFETY: `module` is valid and both symbol names are NUL-terminated ASCII strings.
        let has_create =
            unsafe { GetProcAddress(module, c"CreateAppContainerProfile".as_ptr().cast()) }
                .is_some();
        // SAFETY: `module` is valid and symbol name is NUL-terminated ASCII.
        let has_derive = unsafe {
            GetProcAddress(
                module,
                c"DeriveAppContainerSidFromAppContainerName".as_ptr().cast(),
            )
        }
        .is_some();
        // SAFETY: Decrement refcount acquired by `LoadLibraryW`.
        unsafe {
            FreeLibrary(module);
        }
        has_create && has_derive
    }

    fn resolve_or_create_appcontainer_sid(
        profile_name: &str,
    ) -> Result<OwnedAllocatedSid, SandboxError> {
        let dll = to_wide_nul(OsStr::new("userenv.dll"));
        // SAFETY: Loading `userenv.dll` to invoke AppContainer profile APIs.
        let module = unsafe { LoadLibraryW(dll.as_ptr()) };
        if module.is_null() {
            return Err(SandboxError::UnsupportedBackend(
                "userenv.dll could not be loaded for Windows AppContainer".to_string(),
            ));
        }

        // SAFETY: Lookup exported AppContainer entrypoints from valid module handle.
        let create_ptr =
            unsafe { GetProcAddress(module, c"CreateAppContainerProfile".as_ptr().cast()) };
        // SAFETY: Lookup exported AppContainer entrypoint from valid module handle.
        let derive_ptr = unsafe {
            GetProcAddress(
                module,
                c"DeriveAppContainerSidFromAppContainerName".as_ptr().cast(),
            )
        };
        let (Some(create_raw), Some(derive_raw)) = (create_ptr, derive_ptr) else {
            // SAFETY: Release loaded module before returning error.
            unsafe {
                FreeLibrary(module);
            }
            return Err(SandboxError::UnsupportedBackend(
                "Windows AppContainer APIs are unavailable on this OS build".to_string(),
            ));
        };

        // SAFETY: `create_raw` and `derive_raw` match the documented Win32 `userenv.dll` signatures.
        let create_fn: CreateAppContainerProfileFn = unsafe { std::mem::transmute(create_raw) };
        // SAFETY: `derive_raw` matches the documented Win32 `userenv.dll` signature.
        let derive_fn: DeriveAppContainerSidFn = unsafe { std::mem::transmute(derive_raw) };

        let name_w = to_wide_nul(OsStr::new(profile_name));
        let display_w = to_wide_nul(OsStr::new("Broomie Unprivileged Sandbox"));
        let desc_w = to_wide_nul(OsStr::new("Broomie OS-native AppContainer sandbox profile"));
        let mut sid: PSID = std::ptr::null_mut();

        // SAFETY: All wide strings are NUL-terminated and `sid` receives the allocated AppContainer SID.
        let hr = unsafe {
            create_fn(
                name_w.as_ptr(),
                display_w.as_ptr(),
                desc_w.as_ptr(),
                std::ptr::null(),
                0,
                &mut sid,
            )
        };

        let final_hr = if hr == HRESULT_ALREADY_EXISTS {
            // SAFETY: Profile already exists; derive its deterministic SID.
            unsafe { derive_fn(name_w.as_ptr(), &mut sid) }
        } else {
            hr
        };

        // SAFETY: Release `userenv.dll` handle after calls complete.
        unsafe {
            FreeLibrary(module);
        }

        if final_hr < 0 || sid.is_null() {
            return Err(SandboxError::UnsupportedBackend(format!(
                "Windows AppContainer profile initialization failed (HRESULT=0x{:08X})",
                final_hr as u32
            )));
        }

        Ok(OwnedAllocatedSid(sid))
    }

    fn grant_appcontainer_path_acl(
        path: &Path,
        appcontainer_sid: PSID,
        writable: bool,
    ) -> Result<(), SandboxError> {
        if !path.exists() {
            return Ok(());
        }
        let path_w = to_wide_nul(path.as_os_str());
        let mut old_dacl: *mut ACL = std::ptr::null_mut();
        let mut sec_desc: *mut c_void = std::ptr::null_mut();
        // SAFETY: Query existing DACL for `path_w`; `sec_desc` is freed via `LocalFree`.
        let get_rc = unsafe {
            GetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut old_dacl,
                std::ptr::null_mut(),
                &mut sec_desc,
            )
        };
        if get_rc != 0 {
            return Err(SandboxError::SpawnFailed {
                backend: SandboxBackend::WindowsAppContainer.as_str().to_string(),
                program: path.display().to_string(),
                reason: format!("GetNamedSecurityInfoW failed with Win32 error {get_rc}"),
            });
        }

        let permissions = if writable {
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE
        } else {
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
        };

        let ea = EXPLICIT_ACCESS_W {
            grfAccessPermissions: permissions,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: appcontainer_sid.cast(),
            },
        };

        let mut new_dacl: *mut ACL = std::ptr::null_mut();
        // SAFETY: Merge `ea` into `old_dacl`; `new_dacl` is freed via `LocalFree`.
        let merge_rc = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl) };
        if merge_rc != 0 {
            // SAFETY: Free `sec_desc` returned by `GetNamedSecurityInfoW`.
            unsafe {
                LocalFree(sec_desc);
            }
            return Err(SandboxError::SpawnFailed {
                backend: SandboxBackend::WindowsAppContainer.as_str().to_string(),
                program: path.display().to_string(),
                reason: format!("SetEntriesInAclW failed with Win32 error {merge_rc}"),
            });
        }

        // SAFETY: Apply merged DACL onto `path_w` so the AppContainer SID can access only approved paths.
        let set_rc = unsafe {
            SetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                new_dacl,
                std::ptr::null_mut(),
            )
        };
        // SAFETY: Free `new_dacl` and `sec_desc` allocated by Win32 security APIs.
        unsafe {
            LocalFree(new_dacl.cast());
            LocalFree(sec_desc);
        }
        if set_rc != 0 {
            return Err(SandboxError::SpawnFailed {
                backend: SandboxBackend::WindowsAppContainer.as_str().to_string(),
                program: path.display().to_string(),
                reason: format!("SetNamedSecurityInfoW failed with Win32 error {set_rc}"),
            });
        }
        Ok(())
    }

    fn parse_well_known_capability_sid(sddl: &str) -> Result<OwnedLocalSid, SandboxError> {
        let sddl_w = to_wide_nul(OsStr::new(sddl));
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: `sddl_w` is NUL-terminated; `sid` is freed via `LocalFree` in `OwnedLocalSid`.
        if unsafe { ConvertStringSidToSidW(sddl_w.as_ptr(), &mut sid) } == 0 || sid.is_null() {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }
        Ok(OwnedLocalSid(sid))
    }

    fn apply_low_integrity_label(token: HANDLE) -> Result<(), SandboxError> {
        let authority = SID_IDENTIFIER_AUTHORITY {
            Value: [0, 0, 0, 0, 0, 16],
        };
        let mut low_sid: PSID = std::ptr::null_mut();
        // SAFETY: Allocates the standard Low Mandatory Integrity SID (`S-1-16-4096`).
        if unsafe {
            AllocateAndInitializeSid(
                &authority,
                1,
                SECURITY_MANDATORY_LOW_RID_VAL,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                &mut low_sid,
            )
        } == 0
        {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }
        let _owned_sid = OwnedAllocatedSid(low_sid);
        let label = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: low_sid,
                Attributes: SE_GROUP_INTEGRITY_FLAG,
            },
        };
        let len = u32::try_from(std::mem::size_of::<TOKEN_MANDATORY_LABEL>()).unwrap_or(u32::MAX);
        // SAFETY: `token` was opened with `TOKEN_ADJUST_DEFAULT` and `label` is initialized.
        if unsafe {
            SetTokenInformation(
                token,
                TokenIntegrityLevel,
                std::ptr::addr_of!(label).cast(),
                len,
            )
        } == 0
        {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }

    fn build_unicode_env_block(extra_env: &[(String, Zeroizing<String>)]) -> Zeroizing<Vec<u16>> {
        let mut merged: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
        for (k, v) in std::env::vars() {
            merged.insert(k, Zeroizing::new(v));
        }
        for (k, v) in extra_env {
            merged.insert(k.clone(), v.clone());
        }
        let mut block = Vec::new();
        for (k, v) in &merged {
            for unit in OsStr::new(k).encode_wide() {
                block.push(unit);
            }
            block.push(b'=' as u16);
            for unit in OsStr::new(v.as_str()).encode_wide() {
                block.push(unit);
            }
            block.push(0);
        }
        block.push(0);
        Zeroizing::new(block)
    }

    fn create_restricted_job() -> Result<OwnedHandle, SandboxError> {
        // SAFETY: Null security attributes and null name create an unnamed private Job Object.
        let job_raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job_raw.is_null() {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }
        let job = OwnedHandle(job_raw);

        // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is a C POD struct valid when zeroed.
        let mut ext_info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        ext_info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ext_len = u32::try_from(std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
            .unwrap_or(u32::MAX);
        // SAFETY: `job.0` is valid and `ext_info` has size `ext_len`.
        if unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                std::ptr::addr_of!(ext_info).cast(),
                ext_len,
            )
        } == 0
        {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }

        let ui_info = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: JOB_OBJECT_UILIMIT_DESKTOP
                | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                | JOB_OBJECT_UILIMIT_EXITWINDOWS
                | JOB_OBJECT_UILIMIT_GLOBALATOMS
                | JOB_OBJECT_UILIMIT_HANDLES
                | JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
        };
        let ui_len = u32::try_from(std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>())
            .unwrap_or(u32::MAX);
        // SAFETY: `job.0` is valid and `ui_info` has size `ui_len`.
        if unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectBasicUIRestrictions,
                std::ptr::addr_of!(ui_info).cast(),
                ui_len,
            )
        } == 0
        {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }

        Ok(job)
    }

    fn attach_job_and_resume(
        backend: SandboxBackend,
        program: String,
        mut job: OwnedHandle,
        proc_info: PROCESS_INFORMATION,
        stdout_reader: Option<WindowsPipeReader>,
        stderr_reader: Option<WindowsPipeReader>,
    ) -> Result<WindowsRestrictedChild, SandboxError> {
        // SAFETY: `job.0` and `proc_info.hProcess` are valid handles.
        if unsafe { AssignProcessToJobObject(job.0, proc_info.hProcess) } == 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: Terminate suspended child and close its handles on job-assignment failure.
            unsafe {
                TerminateProcess(proc_info.hProcess, 1);
                TerminateJobObject(job.0, 1);
                CloseHandle(proc_info.hThread);
                CloseHandle(proc_info.hProcess);
            }
            return Err(SandboxError::SpawnFailed {
                backend: backend.as_str().to_string(),
                program,
                reason: format!("AssignProcessToJobObject failed: {err}"),
            });
        }

        // SAFETY: `proc_info.hThread` is the suspended primary thread of the newly assigned process.
        let resume_rc = unsafe { ResumeThread(proc_info.hThread) };
        // SAFETY: Thread handle is no longer needed once resumed.
        unsafe {
            CloseHandle(proc_info.hThread);
        }
        if resume_rc == u32::MAX {
            let err = std::io::Error::last_os_error();
            // SAFETY: Terminate and clean up on resume failure.
            unsafe {
                TerminateProcess(proc_info.hProcess, 1);
                CloseHandle(proc_info.hProcess);
            }
            return Err(SandboxError::SpawnFailed {
                backend: backend.as_str().to_string(),
                program,
                reason: format!("ResumeThread failed: {err}"),
            });
        }

        let job_raw = job.0;
        job.0 = std::ptr::null_mut();

        Ok(WindowsRestrictedChild {
            process_handle: proc_info.hProcess,
            pid: proc_info.dwProcessId,
            job_handle: job_raw,
            stdout_reader,
            stderr_reader,
        })
    }

    pub(super) fn spawn_with_appcontainer(
        policy: &SandboxPolicy,
        command: &[String],
        options: SandboxSpawnOptions,
    ) -> Result<WindowsRestrictedChild, SandboxError> {
        let program = command.first().cloned().unwrap_or_default();
        let plan = build_windows_sandbox_plan_for_mode(
            policy,
            command,
            WindowsConfinementMode::AppContainer,
        );
        let appcontainer_sid =
            resolve_or_create_appcontainer_sid(WINDOWS_APPCONTAINER_PROFILE_NAME)?;

        // Grant strictly scoped ACLs ONLY for approved read/write paths; never touch home_dir or denied_paths.
        for read_path in &policy.read_paths {
            grant_appcontainer_path_acl(read_path, appcontainer_sid.0, false)?;
        }
        for write_path in &policy.write_paths {
            grant_appcontainer_path_acl(write_path, appcontainer_sid.0, true)?;
        }

        // Network capability SIDs: empty when `deny_network == true` (kernel blocks all sockets).
        let mut owned_cap_sids: Vec<OwnedLocalSid> = Vec::new();
        if !policy.deny_network {
            owned_cap_sids.push(parse_well_known_capability_sid("S-1-15-3-1")?); // internetClient
            owned_cap_sids.push(parse_well_known_capability_sid("S-1-15-3-3")?); // privateNetworkClientServer
        }
        let mut cap_entries: Vec<SID_AND_ATTRIBUTES> = owned_cap_sids
            .iter()
            .map(|s| SID_AND_ATTRIBUTES {
                Sid: s.0,
                Attributes: SE_GROUP_ENABLED_FLAG,
            })
            .collect();

        let mut sec_caps = SECURITY_CAPABILITIES {
            AppContainerSid: appcontainer_sid.0,
            Capabilities: if cap_entries.is_empty() {
                std::ptr::null_mut()
            } else {
                cap_entries.as_mut_ptr()
            },
            CapabilityCount: u32::try_from(cap_entries.len()).unwrap_or(0),
            Reserved: 0,
        };

        let mut attr_size: usize = 0;
        // SAFETY: First call queries required buffer size for a 1-entry attribute list.
        unsafe {
            InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut attr_size);
        }
        if attr_size == 0 {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }
        let mut attr_buf = vec![0u8; attr_size];
        let attr_list: LPPROC_THREAD_ATTRIBUTE_LIST = attr_buf.as_mut_ptr().cast();
        // SAFETY: `attr_buf` has size `attr_size` as requested by `InitializeProcThreadAttributeList`.
        if unsafe { InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) } == 0 {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }

        // SAFETY: `sec_caps` outlives `CreateProcessW` and `attr_list` was initialized above.
        if unsafe {
            UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES_VAL,
                std::ptr::addr_of_mut!(sec_caps).cast(),
                std::mem::size_of::<SECURITY_CAPABILITIES>(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        } == 0
        {
            let err = std::io::Error::last_os_error();
            // SAFETY: Destroy initialized attribute list before returning.
            unsafe {
                DeleteProcThreadAttributeList(attr_list);
            }
            return Err(SandboxError::Io(err));
        }

        let job = create_restricted_job()?;
        let mut prepared_stdio =
            prepare_windows_stdio(options.stdin, options.stdout, options.stderr)?;
        let mut cmd_wide = to_wide_nul(OsStr::new(&plan.command_line));
        let cwd_wide = to_wide_nul(policy.cwd.as_os_str());
        let env_block = build_unicode_env_block(&options.extra_env);

        // SAFETY: `STARTUPINFOEXW` and `PROCESS_INFORMATION` are C POD structs valid when zeroed.
        let mut startup_ex: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        startup_ex.StartupInfo.cb =
            u32::try_from(std::mem::size_of::<STARTUPINFOEXW>()).unwrap_or(u32::MAX);
        startup_ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup_ex.StartupInfo.hStdInput = prepared_stdio.child_stdin;
        startup_ex.StartupInfo.hStdOutput = prepared_stdio.child_stdout;
        startup_ex.StartupInfo.hStdError = prepared_stdio.child_stderr;
        startup_ex.lpAttributeList = attr_list;

        // SAFETY: `PROCESS_INFORMATION` is a C POD struct valid when zeroed.
        let mut proc_info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

        // SAFETY: All wide buffers, stdio handles, and `attr_list` remain live across `CreateProcessW`.
        let created = unsafe {
            CreateProcessW(
                std::ptr::null(),
                cmd_wide.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                env_block.as_ptr().cast(),
                cwd_wide.as_ptr(),
                &startup_ex.StartupInfo,
                &mut proc_info,
            )
        };
        // SAFETY: Delete attribute list now that `CreateProcessW` has returned.
        unsafe {
            DeleteProcThreadAttributeList(attr_list);
        }
        drop(env_block);
        let stdout_reader = prepared_stdio.stdout_reader.take();
        let stderr_reader = prepared_stdio.stderr_reader.take();
        // Close parent's copies of child pipe write ends immediately so EOF propagates cleanly.
        drop(prepared_stdio);

        if created == 0 {
            return Err(SandboxError::SpawnFailed {
                backend: SandboxBackend::WindowsAppContainer.as_str().to_string(),
                program,
                reason: format!(
                    "CreateProcessW (AppContainer) failed: {}",
                    std::io::Error::last_os_error()
                ),
            });
        }

        attach_job_and_resume(
            SandboxBackend::WindowsAppContainer,
            program,
            job,
            proc_info,
            stdout_reader,
            stderr_reader,
        )
    }

    pub(super) fn spawn_with_restricted_job(
        policy: &SandboxPolicy,
        command: &[String],
        options: SandboxSpawnOptions,
    ) -> Result<WindowsRestrictedChild, SandboxError> {
        let program = command.first().cloned().unwrap_or_default();
        let plan = build_windows_sandbox_plan_for_mode(
            policy,
            command,
            WindowsConfinementMode::RestrictedJobOnly,
        );

        let mut cur_token_raw: HANDLE = std::ptr::null_mut();
        // SAFETY: Opens current process token with minimal rights needed for `CreateRestrictedToken`.
        if unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
                &mut cur_token_raw,
            )
        } == 0
        {
            return Err(SandboxError::SpawnFailed {
                backend: SandboxBackend::WindowsRestrictedJob.as_str().to_string(),
                program,
                reason: format!(
                    "OpenProcessToken failed: {}",
                    std::io::Error::last_os_error()
                ),
            });
        }
        let cur_token = OwnedHandle(cur_token_raw);

        let mut restricted_token_raw: HANDLE = std::ptr::null_mut();
        // SAFETY: `cur_token.0` is a valid token handle; `restricted_token_raw` receives the new token.
        if unsafe {
            CreateRestrictedToken(
                cur_token.0,
                DISABLE_MAX_PRIVILEGE | LUA_TOKEN,
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                &mut restricted_token_raw,
            )
        } == 0
        {
            return Err(SandboxError::SpawnFailed {
                backend: SandboxBackend::WindowsRestrictedJob.as_str().to_string(),
                program,
                reason: format!(
                    "CreateRestrictedToken failed: {}",
                    std::io::Error::last_os_error()
                ),
            });
        }
        let restricted_token = OwnedHandle(restricted_token_raw);
        // Apply Low Mandatory Integrity Level (`S-1-16-4096`) to harden restricted token writes.
        apply_low_integrity_label(restricted_token.0)?;

        let job = create_restricted_job()?;
        let mut prepared_stdio =
            prepare_windows_stdio(options.stdin, options.stdout, options.stderr)?;
        let mut cmd_wide = to_wide_nul(OsStr::new(&plan.command_line));
        let cwd_wide = to_wide_nul(policy.cwd.as_os_str());
        let env_block = build_unicode_env_block(&options.extra_env);

        // SAFETY: `STARTUPINFOW` and `PROCESS_INFORMATION` are C POD structs valid when zeroed.
        let mut startup_info: STARTUPINFOW = unsafe { std::mem::zeroed() };
        startup_info.cb = u32::try_from(std::mem::size_of::<STARTUPINFOW>()).unwrap_or(u32::MAX);
        startup_info.dwFlags = STARTF_USESTDHANDLES;
        startup_info.hStdInput = prepared_stdio.child_stdin;
        startup_info.hStdOutput = prepared_stdio.child_stdout;
        startup_info.hStdError = prepared_stdio.child_stderr;
        // SAFETY: `PROCESS_INFORMATION` is a C POD struct valid when zeroed.
        let mut proc_info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

        // SAFETY: All wide buffers (`cmd_wide`, `cwd_wide`, `env_block`) and stdio handles are live
        // across `CreateProcessAsUserW`; process starts `CREATE_SUSPENDED` so it is assigned to the
        // Job Object before executing a single user instruction.
        let created = unsafe {
            CreateProcessAsUserW(
                restricted_token.0,
                std::ptr::null(),
                cmd_wide.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                env_block.as_ptr().cast(),
                cwd_wide.as_ptr(),
                &startup_info,
                &mut proc_info,
            )
        };
        drop(env_block);
        let stdout_reader = prepared_stdio.stdout_reader.take();
        let stderr_reader = prepared_stdio.stderr_reader.take();
        // Close parent's copies of child pipe write ends immediately so EOF propagates cleanly.
        drop(prepared_stdio);

        if created == 0 {
            return Err(SandboxError::SpawnFailed {
                backend: SandboxBackend::WindowsRestrictedJob.as_str().to_string(),
                program,
                reason: format!(
                    "CreateProcessAsUserW failed: {}",
                    std::io::Error::last_os_error()
                ),
            });
        }

        attach_job_and_resume(
            SandboxBackend::WindowsRestrictedJob,
            program,
            job,
            proc_info,
            stdout_reader,
            stderr_reader,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_starts_with_handles_posix_windows_verbatim_and_traversal() {
        assert!(path_starts_with_os(
            Path::new("/home/alice/.ssh/id_ed25519"),
            Path::new("/home/alice/.ssh"),
            SandboxOs::Linux
        ));
        assert!(!path_starts_with_os(
            Path::new("/home/alice/.ssh2/id_ed25519"),
            Path::new("/home/alice/.ssh"),
            SandboxOs::Linux
        ));

        // Windows drive + verbatim `\\?\` + case-insensitive matching on Linux!
        assert!(path_starts_with_os(
            Path::new(r"\\?\C:\Users\Alice\.ssh\id_rsa"),
            Path::new(r"c:\users\alice\.ssh"),
            SandboxOs::Windows
        ));
        assert!(path_starts_with_os(
            Path::new(r"\??\C:\Users\Alice\Work\..\.aws\credentials"),
            Path::new(r"C:\Users\Alice\.aws"),
            SandboxOs::Windows
        ));
        assert!(!path_starts_with_os(
            Path::new(r"\\?\C:\Users\Alice\Workspace2\file.txt"),
            Path::new(r"C:\Users\Alice\Workspace"),
            SandboxOs::Windows
        ));
        assert!(path_starts_with_os(
            Path::new(r"\\?\UNC\server\share\proj\src\lib.rs"),
            Path::new(r"\\server\share\proj"),
            SandboxOs::Windows
        ));

        // Traversal past root must be rejected.
        assert!(normalize_sandbox_path_str("/../../etc/shadow").is_err());
        assert!(normalize_sandbox_path_str(r"C:\..\..\Windows\System32").is_err());
        assert!(normalize_sandbox_path_str("/tmp/ok\0evil").is_err());
    }

    #[test]
    fn policy_derives_sensitive_denies_and_rejects_bypass_attempts() {
        let req = SandboxPolicyRequest {
            cwd: PathBuf::from("/home/alice/projects/demo"),
            home_dir: PathBuf::from("/home/alice"),
            temp_dir: PathBuf::from("/tmp"),
            allow_read: vec![PathBuf::from("/home/alice/datasets/public")],
            allow_write: vec![PathBuf::from("/home/alice/projects/shared-out")],
            capability_profiles: vec![SandboxCapabilityInput {
                profile_name: "mcp-docs".to_string(),
                allowed_paths: vec![PathBuf::from("/home/alice/docs")],
                is_read_only: true,
                allow_network: false,
            }],
            include_git_worktree_root: false,
            deny_network: true,
        };

        let policy =
            SandboxPolicy::from_request(&req, SandboxOs::Linux).expect("valid policy builds");
        assert!(policy.permits_write(Path::new("/home/alice/projects/demo/main.rs")));
        assert!(policy.permits_write(Path::new("/home/alice/projects/shared-out/out.json")));
        assert!(policy.permits_read(Path::new("/home/alice/datasets/public/a.csv")));
        assert!(policy.permits_read(Path::new("/home/alice/docs/guide.md")));
        assert!(!policy.permits_write(Path::new("/home/alice/docs/guide.md")));

        // Credential paths & outside home paths are denied by default.
        assert!(!policy.permits_read(Path::new("/home/alice/.ssh/id_ed25519")));
        assert!(!policy.permits_read(Path::new("/home/alice/.aws/credentials")));
        assert!(!policy.permits_read(Path::new("/home/alice/.gnupg/secring.gpg")));
        assert!(!policy.permits_read(Path::new("/home/alice/.mcp.json")));
        assert!(!policy.permits_write(Path::new("/tmp/outside.txt")));
        assert!(!policy.permits_write(Path::new("/home/alice/other-repo/foo.txt")));

        // Reject --allow-write targeting $HOME, OS root, or credential path.
        for bad_write in [
            "/home/alice",
            "/",
            "/etc",
            "/home/alice/.ssh",
            "/home/alice/.aws/credentials",
            "/home/alice/projects/demo/../../.ssh",
        ] {
            let mut bad_req = req.clone();
            bad_req.allow_write = vec![PathBuf::from(bad_write)];
            assert!(
                SandboxPolicy::from_request(&bad_req, SandboxOs::Linux).is_err(),
                "expected --allow-write {bad_write} to be rejected"
            );
        }

        // Reject --allow-read targeting sensitive credentials or blanket $HOME.
        for bad_read in [
            "/home/alice",
            "/",
            "/home/alice/.ssh",
            "/home/alice/.gnupg",
            "/home/alice/.mcp.json",
            "/etc/shadow",
        ] {
            let mut bad_req = req.clone();
            bad_req.allow_read = vec![PathBuf::from(bad_read)];
            assert!(
                SandboxPolicy::from_request(&bad_req, SandboxOs::Linux).is_err(),
                "expected --allow-read {bad_read} to be rejected"
            );
        }
    }

    #[test]
    fn windows_policy_and_plan_handle_drive_verbatim_and_long_paths() {
        let long_cwd = PathBuf::from(
            r"\\?\C:\Users\Alice\Workspaces\monorepo\nested\deeply\service\v1\sandbox-target-directory-over-one-hundred-characters-long",
        );
        assert!(long_cwd.to_string_lossy().len() >= 100);

        let req = SandboxPolicyRequest {
            cwd: long_cwd,
            home_dir: PathBuf::from(r"C:\Users\Alice"),
            temp_dir: PathBuf::from(r"C:\Users\Alice\AppData\Local\Temp"),
            allow_read: vec![PathBuf::from(r"C:\Users\Alice\SharedData")],
            allow_write: vec![],
            capability_profiles: vec![],
            include_git_worktree_root: false,
            deny_network: false,
        };

        let cmd = vec![
            "node.exe".to_string(),
            r"script with spaces\run.js".to_string(),
            r#"--arg="quoted""#.to_string(),
        ];
        let plan = build_sandbox_execution_plan(
            &req,
            &cmd,
            SandboxOs::Windows,
            SandboxBackendPreference::Auto,
        )
        .expect("Windows plan builds on Linux");

        assert_eq!(plan.backend, SandboxBackend::WindowsAppContainer);
        assert!(plan.capabilities.filesystem_isolation);
        assert!(plan.capabilities.credential_path_isolation);
        assert!(plan.capabilities.network_isolation_supported);
        assert!(plan.capabilities.stdio_pipe_redaction_supported);
        assert!(plan.capabilities.degraded_warning.is_none());
        let win = plan.windows_plan.expect("windows plan present");
        assert_eq!(win.confinement_mode, WindowsConfinementMode::AppContainer);
        assert_eq!(
            win.appcontainer_profile_name.as_deref(),
            Some(WINDOWS_APPCONTAINER_PROFILE_NAME)
        );
        assert!(win.use_extended_startup_info);
        assert!(win.low_integrity_label);
        assert!(win.fail_closed_without_appcontainer);
        assert!(win.stdio_pipes_supported);
        assert!(
            win.security_capabilities
                .contains(&"internetClient".to_string())
        );
        assert!(win.disable_max_privilege);
        assert!(win.lua_token);
        assert!(win.kill_on_job_close);
        assert!(
            win.ui_restrictions
                .contains(&"JOB_OBJECT_UILIMIT_READCLIPBOARD".to_string())
        );
        assert!(win.command_line.contains(r#""script with spaces\run.js""#));
        assert!(win.command_line.contains(r#""--arg=\"quoted\"""#));
        assert!(plan.policy.denied_paths.iter().any(|p| path_starts_with_os(
            p,
            Path::new(r"C:\Users\Alice\.ssh"),
            SandboxOs::Windows
        )));

        // Windows AppContainer with deny_network clears network capability SIDs.
        let mut deny_net_req = req.clone();
        deny_net_req.deny_network = true;
        let deny_plan = build_sandbox_execution_plan(
            &deny_net_req,
            &cmd,
            SandboxOs::Windows,
            SandboxBackendPreference::Auto,
        )
        .expect("Windows deny-network AppContainer plan builds");
        assert!(
            deny_plan
                .windows_plan
                .expect("windows plan")
                .security_capabilities
                .is_empty()
        );

        // Explicit WindowsRestrictedJob opt-in honestly reports lack of FS/credential isolation.
        let degraded = build_sandbox_execution_plan(
            &req,
            &cmd,
            SandboxOs::Windows,
            SandboxBackendPreference::WindowsRestrictedJob,
        )
        .expect("explicit degraded opt-in builds");
        assert_eq!(degraded.backend, SandboxBackend::WindowsRestrictedJob);
        assert!(!degraded.capabilities.filesystem_isolation);
        assert!(!degraded.capabilities.credential_path_isolation);
        assert!(!degraded.capabilities.network_isolation_supported);
        assert!(degraded.capabilities.stdio_pipe_redaction_supported);
        assert!(degraded.capabilities.degraded_warning.is_some());
        let deg_win = degraded.windows_plan.expect("degraded plan");
        assert_eq!(
            deg_win.confinement_mode,
            WindowsConfinementMode::RestrictedJobOnly
        );
        assert!(!deg_win.fail_closed_without_appcontainer);

        // Windows pipe wiring plan enables STARTF_USESTDHANDLES and clears parent inheritance for piped stdio.
        let pipe_plan = build_windows_pipe_wiring_plan(
            SandboxStdio::Inherit,
            SandboxStdio::Piped,
            SandboxStdio::Piped,
        );
        assert!(pipe_plan.use_std_handles);
        assert!(pipe_plan.inherit_handles_flag);
        assert!(pipe_plan.clear_parent_read_inherit_stdout);
        assert!(pipe_plan.clear_parent_read_inherit_stderr);
        assert!(!pipe_plan.clear_parent_write_inherit_stdin);
        assert!(pipe_plan.stdout_reader_available);
        assert!(pipe_plan.stderr_reader_available);

        // Long macOS-style path truncation preserves head and trailing leaf filename.
        let long_mac = "/private/var/folders/ab/cdefghijklmnop0123456789/T/broomie-sandbox-long-path-regression-test/home/.aws/credentials";
        assert!(long_mac.len() >= 100);
        let truncated = truncate_path_for_error(long_mac);
        assert!(truncated.len() <= 96);
        assert!(truncated.starts_with("/private/var/folders/"));
        assert!(truncated.ends_with("/.aws/credentials"));
    }

    #[test]
    fn macos_seatbelt_sbpl_and_linux_bwrap_plans_are_deterministic() {
        let mac_req = SandboxPolicyRequest {
            cwd: PathBuf::from("/Users/alice/code/app"),
            home_dir: PathBuf::from("/Users/alice"),
            temp_dir: PathBuf::from("/private/var/folders/xx/yy/T"),
            allow_read: vec![PathBuf::from("/Users/alice/fixtures")],
            allow_write: vec![PathBuf::from("/Users/alice/code/out")],
            capability_profiles: vec![],
            include_git_worktree_root: false,
            deny_network: true,
        };
        let cmd = vec!["python3".to_string(), "agent.py".to_string()];
        let mac_plan = build_sandbox_execution_plan(
            &mac_req,
            &cmd,
            SandboxOs::Macos,
            SandboxBackendPreference::Auto,
        )
        .expect("macOS plan builds on Linux");

        assert_eq!(mac_plan.backend, SandboxBackend::MacosSeatbelt);
        let sbpl = mac_plan.macos_seatbelt_profile.expect("sbpl rendered");
        assert!(sbpl.contains("(version 1)"));
        assert!(sbpl.contains("(deny default)"));
        assert!(sbpl.contains("(deny network*)"));
        assert!(
            sbpl.contains("(allow file-read* file-write* (subpath \"/Users/alice/code/app\"))")
        );
        assert!(sbpl.contains("(allow file-read* (subpath \"/Users/alice/fixtures\"))"));
        assert!(sbpl.contains("(deny file-read* file-write* (subpath \"/Users/alice/.ssh\")"));
        assert!(
            sbpl.contains(
                "(deny file-read* file-write* (subpath \"/Users/alice/Library/Keychains\")"
            )
        );
        // Explicit denies must appear AFTER allow rules (Seatbelt last-match-wins).
        let allow_pos = sbpl
            .find("(allow file-read* file-write* (subpath \"/Users/alice/code/app\"))")
            .expect("allow rule present");
        let deny_pos = sbpl
            .find("(deny file-read* file-write* (subpath \"/Users/alice/.ssh\")")
            .expect("deny rule present");
        assert!(deny_pos > allow_pos);

        // Linux bwrap args test.
        let linux_req = SandboxPolicyRequest {
            cwd: PathBuf::from("/home/alice/code/app"),
            home_dir: PathBuf::from("/home/alice"),
            temp_dir: PathBuf::from("/tmp"),
            allow_read: vec![PathBuf::from("/home/alice/fixtures")],
            allow_write: vec![],
            capability_profiles: vec![],
            include_git_worktree_root: false,
            deny_network: true,
        };
        let linux_policy =
            SandboxPolicy::from_request(&linux_req, SandboxOs::Linux).expect("linux policy");
        let bwrap_args = build_linux_bwrap_args(&linux_policy, &cmd);
        assert!(bwrap_args.contains(&"--die-with-parent".to_string()));
        assert!(bwrap_args.contains(&"--unshare-net".to_string()));
        assert!(bwrap_args.contains(&"--tmpfs".to_string()));
        assert!(bwrap_args.windows(3).any(|w| {
            w[0] == "--bind" && w[1] == "/home/alice/code/app" && w[2] == "/home/alice/code/app"
        }));
        assert!(bwrap_args.windows(3).any(|w| {
            w[0] == "--ro-bind" && w[1] == "/home/alice/fixtures" && w[2] == "/home/alice/fixtures"
        }));
        // Must NEVER bind $HOME!
        assert!(!bwrap_args.iter().any(|a| a == "/home/alice"));
    }

    #[test]
    fn backend_selection_enforces_network_isolation_and_windows_fail_closed() {
        // Without --deny-network, Linux Auto prefers Landlock and falls back to bwrap.
        assert_eq!(
            select_sandbox_backend_for_os(
                SandboxOs::Linux,
                SandboxBackendPreference::Auto,
                Some(3),
                true,
                false,
                false,
            )
            .expect("landlock preferred when network allowed"),
            SandboxBackend::LinuxLandlock
        );
        assert_eq!(
            select_sandbox_backend_for_os(
                SandboxOs::Linux,
                SandboxBackendPreference::Auto,
                None,
                true,
                false,
                false,
            )
            .expect("bwrap fallback"),
            SandboxBackend::LinuxBubblewrap
        );
        assert!(
            select_sandbox_backend_for_os(
                SandboxOs::Linux,
                SandboxBackendPreference::Auto,
                None,
                false,
                false,
                false,
            )
            .is_err()
        );

        // F-02: With --deny-network, Linux Auto prefers bwrap (--unshare-net blocks UDP+TCP+raw),
        // falls back to Landlock ABI >= 4 (TCP bind/connect), and fails closed if neither exists.
        assert_eq!(
            select_sandbox_backend_for_os(
                SandboxOs::Linux,
                SandboxBackendPreference::Auto,
                Some(4),
                true,
                true,
                false,
            )
            .expect("bwrap preferred when deny_network is true"),
            SandboxBackend::LinuxBubblewrap
        );
        assert_eq!(
            select_sandbox_backend_for_os(
                SandboxOs::Linux,
                SandboxBackendPreference::Auto,
                Some(4),
                false,
                true,
                false,
            )
            .expect("landlock ABI v4 fallback when bwrap absent"),
            SandboxBackend::LinuxLandlock
        );
        assert!(
            select_sandbox_backend_for_os(
                SandboxOs::Linux,
                SandboxBackendPreference::Auto,
                Some(3),
                false,
                true,
                false,
            )
            .is_err(),
            "Linux Auto with deny_network must fail closed on Landlock ABI v3 without bwrap"
        );
        assert!(
            select_sandbox_backend_for_os(
                SandboxOs::Linux,
                SandboxBackendPreference::LinuxLandlock,
                Some(3),
                true,
                true,
                false,
            )
            .is_err(),
            "Explicit Landlock with deny_network must fail closed on ABI < 4"
        );

        // Landlock ABI ruleset layout sizing & network bitmask checks.
        let (fs_v1, net_v1, sz_v1) = landlock_ruleset_config_for_abi(1, true);
        assert_eq!(net_v1, 0);
        assert_eq!(sz_v1, 8);
        assert_eq!(fs_v1 & LANDLOCK_ACCESS_FS_TRUNCATE, 0);

        let (fs_v4, net_v4, sz_v4) = landlock_ruleset_config_for_abi(4, true);
        assert_ne!(fs_v4 & LANDLOCK_ACCESS_FS_TRUNCATE, 0);
        assert_eq!(
            net_v4,
            LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
        );
        assert_eq!(sz_v4, 16);

        let (_, net_v4_off, sz_v4_off) = landlock_ruleset_config_for_abi(4, false);
        assert_eq!(net_v4_off, 0);
        assert_eq!(sz_v4_off, 16);

        // F-01: Windows Auto selects AppContainer when available and FAILS CLOSED when unavailable.
        assert_eq!(
            select_sandbox_backend_for_os(
                SandboxOs::Windows,
                SandboxBackendPreference::Auto,
                None,
                false,
                true,
                true,
            )
            .expect("Windows AppContainer selected"),
            SandboxBackend::WindowsAppContainer
        );
        assert!(
            select_sandbox_backend_for_os(
                SandboxOs::Windows,
                SandboxBackendPreference::Auto,
                None,
                false,
                false,
                false,
            )
            .is_err(),
            "Windows Auto must fail closed when AppContainer is unavailable"
        );
        assert_eq!(
            select_sandbox_backend_for_os(
                SandboxOs::Windows,
                SandboxBackendPreference::WindowsRestrictedJob,
                None,
                false,
                false,
                false,
            )
            .expect("explicit WindowsRestrictedJob opt-in allowed without deny_network"),
            SandboxBackend::WindowsRestrictedJob
        );
        assert!(
            select_sandbox_backend_for_os(
                SandboxOs::Windows,
                SandboxBackendPreference::WindowsRestrictedJob,
                None,
                false,
                true,
                false,
            )
            .is_err(),
            "WindowsRestrictedJob must fail closed when deny_network is requested"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_sandbox_enforces_credential_denial_and_cwd_write_containment() {
        let landlock_ok = probe_linux_landlock_abi().is_some();
        let bwrap_ok = find_bwrap_executable().is_some();
        if !landlock_ok && !bwrap_ok {
            // Gracefully skip enforcement assertions only when neither Landlock nor bwrap exists.
            return;
        }

        let tmp = tempfile::tempdir().expect("create sandbox tempdir");
        let fake_home = tmp.path().join("fake_home");
        let ssh_dir = fake_home.join(".ssh");
        let workspace = fake_home.join("workspace");
        let outside_dir = tmp.path().join("outside");
        std::fs::create_dir_all(&ssh_dir).expect("mkdir .ssh");
        std::fs::create_dir_all(&workspace).expect("mkdir workspace");
        std::fs::create_dir_all(&outside_dir).expect("mkdir outside");

        let secret_file = ssh_dir.join("id_ed25519");
        std::fs::write(&secret_file, "TOP-SECRET-KEY-MATERIAL").expect("write simulated key");
        let outside_file = outside_dir.join("escaped.txt");
        let inside_file = workspace.join("allowed.txt");

        let req = SandboxPolicyRequest {
            cwd: workspace.clone(),
            home_dir: fake_home.clone(),
            temp_dir: tmp.path().to_path_buf(),
            allow_read: vec![],
            allow_write: vec![],
            capability_profiles: vec![],
            include_git_worktree_root: false,
            deny_network: false,
        };
        let policy = SandboxPolicy::from_request(&req, SandboxOs::Linux).expect("build policy");

        // 1. Reading simulated protected credential path MUST fail under the OS sandbox.
        let read_cred_cmd = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!("cat '{}'", secret_file.display()),
        ];
        let cred_child = spawn_sandboxed_command(
            &policy,
            &read_cred_cmd,
            SandboxSpawnOptions {
                stdin: SandboxStdio::Null,
                stdout: SandboxStdio::Piped,
                stderr: SandboxStdio::Piped,
                ..SandboxSpawnOptions::default()
            },
        )
        .expect("spawn sandboxed cred probe");
        let cred_out = cred_child.wait_with_output().expect("wait cred probe");
        assert!(
            !cred_out.status.success(),
            "sandboxed child must fail reading protected credential path (stdout={})",
            String::from_utf8_lossy(&cred_out.stdout)
        );
        assert!(
            !String::from_utf8_lossy(&cred_out.stdout).contains("TOP-SECRET-KEY-MATERIAL"),
            "protected secret content must never leak"
        );

        // 2. Writing outside `cwd` MUST fail under the OS sandbox.
        let write_out_cmd = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!("printf escape > '{}'", outside_file.display()),
        ];
        let out_child = spawn_sandboxed_command(
            &policy,
            &write_out_cmd,
            SandboxSpawnOptions {
                stdin: SandboxStdio::Null,
                stdout: SandboxStdio::Piped,
                stderr: SandboxStdio::Piped,
                ..SandboxSpawnOptions::default()
            },
        )
        .expect("spawn sandboxed outside-write probe");
        let out_res = out_child.wait_with_output().expect("wait outside-write");
        assert!(
            !out_res.status.success(),
            "sandboxed child must fail writing outside cwd"
        );
        assert!(
            !outside_file.exists(),
            "outside file must not be created by sandboxed child"
        );

        // 3. Writing and reading INSIDE `cwd` MUST succeed under the OS sandbox.
        let write_in_cmd = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!(
                "printf 'sandbox-ok' > '{}' && cat '{}'",
                inside_file.display(),
                inside_file.display()
            ),
        ];
        let in_child = spawn_sandboxed_command(
            &policy,
            &write_in_cmd,
            SandboxSpawnOptions {
                stdin: SandboxStdio::Null,
                stdout: SandboxStdio::Piped,
                stderr: SandboxStdio::Piped,
                ..SandboxSpawnOptions::default()
            },
        )
        .expect("spawn sandboxed inside-write probe");
        let in_res = in_child.wait_with_output().expect("wait inside-write");
        assert!(
            in_res.status.success(),
            "sandboxed child must succeed inside cwd (stderr={})",
            String::from_utf8_lossy(&in_res.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&in_res.stdout), "sandbox-ok");

        // 4. Verify `bwrap` fallback backend too when available and permitted by host namespaces.
        if bwrap_ok {
            let bwrap_inside = workspace.join("bwrap_ok.txt");
            let bwrap_cmd = vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                format!(
                    "printf 'bwrap-ok' > '{}' && cat '{}'",
                    bwrap_inside.display(),
                    bwrap_inside.display()
                ),
            ];
            if let Ok(bwrap_child) = spawn_sandboxed_command(
                &policy,
                &bwrap_cmd,
                SandboxSpawnOptions {
                    stdin: SandboxStdio::Null,
                    stdout: SandboxStdio::Piped,
                    stderr: SandboxStdio::Piped,
                    backend_preference: SandboxBackendPreference::LinuxBubblewrap,
                    ..SandboxSpawnOptions::default()
                },
            ) {
                let bwrap_res = bwrap_child.wait_with_output().expect("wait bwrap");
                if bwrap_res.status.success() {
                    assert_eq!(String::from_utf8_lossy(&bwrap_res.stdout), "bwrap-ok");
                    let bwrap_cred = spawn_sandboxed_command(
                        &policy,
                        &read_cred_cmd,
                        SandboxSpawnOptions {
                            stdin: SandboxStdio::Null,
                            stdout: SandboxStdio::Piped,
                            stderr: SandboxStdio::Piped,
                            backend_preference: SandboxBackendPreference::LinuxBubblewrap,
                            ..SandboxSpawnOptions::default()
                        },
                    )
                    .expect("spawn bwrap cred probe");
                    let bwrap_cred_res = bwrap_cred.wait_with_output().expect("wait bwrap cred");
                    assert!(
                        !bwrap_cred_res.status.success(),
                        "bwrap fallback must block reading protected credential path"
                    );
                }
            }
        }
    }

    #[test]
    fn path_strip_prefix_handles_posix_windows_verbatim_and_preserves_case() {
        assert_eq!(
            path_strip_prefix_os(
                Path::new("/var/data/vault/Item.bin"),
                Path::new("/var/data/vault"),
                SandboxOs::Linux,
            ),
            Some(PathBuf::from("Item.bin"))
        );
        assert_eq!(
            path_strip_prefix_os(
                Path::new("/var/data/vault"),
                Path::new("/var/data/vault"),
                SandboxOs::Linux,
            ),
            Some(PathBuf::from(""))
        );
        assert_eq!(
            path_strip_prefix_os(
                Path::new("/var/data/vault2/item.bin"),
                Path::new("/var/data/vault"),
                SandboxOs::Linux,
            ),
            None
        );
        assert_eq!(
            path_strip_prefix_os(
                Path::new(r"\\?\C:\Users\Alice\Repo\Src\Main.rs"),
                Path::new(r"c:\users\alice\repo"),
                SandboxOs::Windows,
            ),
            Some(PathBuf::from("Src/Main.rs"))
        );
        assert_eq!(
            path_strip_prefix_os(
                Path::new(r"\\?\C:\Users\Alice\Repo\File.txt"),
                Path::new(r"C:\Users\Alice\Repo"),
                SandboxOs::Linux,
            ),
            Some(PathBuf::from("File.txt"))
        );
        assert_eq!(
            path_strip_prefix_os(
                Path::new(r"C:\Users\Alice\Repo2\File.txt"),
                Path::new(r"C:\Users\Alice\Repo"),
                SandboxOs::Windows,
            ),
            None
        );
        // Preserve exact trailing spaces in Unix path components.
        assert_eq!(
            path_strip_prefix_os(
                Path::new("/var/data/file "),
                Path::new("/var/data"),
                SandboxOs::Linux,
            ),
            Some(PathBuf::from("file "))
        );
        assert_eq!(
            path_strip_prefix_os(
                Path::new("/var/data /file"),
                Path::new("/var/data"),
                SandboxOs::Linux,
            ),
            None
        );
        assert_eq!(
            path_strip_prefix_os(
                Path::new("/var/data /file"),
                Path::new("/var/data "),
                SandboxOs::Linux,
            ),
            Some(PathBuf::from("file"))
        );
        // POSIX root `/`, Windows drive root `C:\`, and UNC `\\server\share\...` prefixes.
        assert_eq!(
            path_strip_prefix_os(
                Path::new("/var/data/file.txt"),
                Path::new("/"),
                SandboxOs::Linux,
            ),
            Some(PathBuf::from("var/data/file.txt"))
        );
        assert_eq!(
            path_strip_prefix_os(Path::new("/"), Path::new("/"), SandboxOs::Linux),
            Some(PathBuf::from(""))
        );
        assert_eq!(
            path_strip_prefix_os(
                Path::new(r"C:\Users\Alice\File.txt"),
                Path::new(r"c:\"),
                SandboxOs::Windows,
            ),
            Some(PathBuf::from("Users/Alice/File.txt"))
        );
        assert_eq!(
            path_strip_prefix_os(Path::new(r"C:\"), Path::new(r"c:\"), SandboxOs::Windows),
            Some(PathBuf::from(""))
        );
        assert_eq!(
            path_strip_prefix_os(
                Path::new(r"\\server\share\proj\Src\Lib.rs"),
                Path::new(r"\\SERVER\SHARE"),
                SandboxOs::Windows,
            ),
            Some(PathBuf::from("proj/Src/Lib.rs"))
        );
        assert_eq!(
            path_strip_prefix_os(
                Path::new(r"\\?\UNC\server\share\proj\File.txt"),
                Path::new(r"\\server\share\"),
                SandboxOs::Windows,
            ),
            Some(PathBuf::from("proj/File.txt"))
        );
        assert_eq!(
            path_strip_prefix_os(
                Path::new(r"\\server\share2\proj\File.txt"),
                Path::new(r"\\server\share"),
                SandboxOs::Windows,
            ),
            None
        );
    }
}
