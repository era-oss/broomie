use std::env;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sysinfo::System;

/// Supported Linux distributions detected from `/etc/os-release` and environment markers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinuxDistro {
    /// Arch Linux.
    Arch,
    /// Omarchy (Arch-based opinionated Linux environment).
    Omarchy,
    /// Debian.
    Debian,
    /// Ubuntu.
    Ubuntu,
    /// Fedora.
    Fedora,
    /// NixOS.
    NixOs,
    /// openSUSE / SUSE.
    OpenSuse,
    /// Alpine Linux.
    Alpine,
    /// Any other distribution by ID/name.
    Other(String),
}

/// Operating system kind and version/build metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OsKind {
    /// Linux with detected distribution.
    Linux(LinuxDistro),
    /// macOS with OS version string.
    MacOs {
        /// macOS version string (e.g. `"15.2"`).
        version: String,
    },
    /// Windows with build string.
    Windows {
        /// Windows build/version string.
        build: String,
    },
}

/// Package managers detected in `PATH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PackageManager {
    /// `pacman` (Arch).
    Pacman,
    /// `yay` (AUR helper).
    Yay,
    /// `paru` (AUR helper).
    Paru,
    /// `apt` / `apt-get` (Debian/Ubuntu).
    Apt,
    /// `dnf` (Fedora/RHEL).
    Dnf,
    /// `flatpak`.
    Flatpak,
    /// `snap`.
    Snap,
    /// `nix` / `nix-env`.
    Nix,
    /// `brew` (Homebrew).
    Brew,
    /// `winget` (Windows).
    Winget,
    /// `scoop` (Windows).
    Scoop,
    /// `choco` (Chocolatey on Windows).
    Choco,
}

/// Developer toolchains and container runtimes detected in `PATH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DevToolchain {
    /// Rust (`cargo` / `rustc`).
    Rust,
    /// Go (`go`).
    Go,
    /// Node.js (`node`).
    Node,
    /// npm (`npm`).
    Npm,
    /// pnpm (`pnpm`).
    Pnpm,
    /// Yarn (`yarn`).
    Yarn,
    /// Bun (`bun`).
    Bun,
    /// Python (`python3` / `python`).
    Python,
    /// pip (`pip3` / `pip`).
    Pip,
    /// uv (`uv`).
    Uv,
    /// Poetry (`poetry`).
    Poetry,
    /// Conda (`conda`).
    Conda,
    /// Docker (`docker`).
    Docker,
    /// Podman (`podman`).
    Podman,
    /// Gradle (`gradle`).
    Gradle,
    /// Maven (`mvn`).
    Maven,
    /// Xcode (`xcodebuild`).
    XcodeBuild,
    /// .NET (`dotnet`).
    Dotnet,
    /// PHP Composer (`composer`).
    Composer,
    /// Bazel (`bazel`).
    Bazel,
    /// ccache (`ccache`).
    Ccache,
}

/// Current process privilege level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrivilegeLevel {
    /// Standard unprivileged user.
    User,
    /// Unix root (`euid == 0`).
    Root,
    /// Elevated Windows Administrator.
    Administrator,
}

/// Available privilege-elevation mechanisms on the host platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ElevationTool {
    /// PolicyKit `pkexec` (Linux).
    Pkexec,
    /// `sudo` (Linux / macOS).
    Sudo,
    /// AppleScript `osascript` administrator prompt (macOS).
    Osascript,
    /// Windows UAC (`runas`).
    WindowsUac,
}

/// Snapshot of host OS, environment, privileges, package managers, and dev toolchains.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformProfile {
    /// Host operating system and distro/version.
    pub os: OsKind,
    /// CPU architecture (e.g. `"x86_64"`, `"aarch64"`).
    pub arch: String,
    /// System hostname.
    pub hostname: String,
    /// Whether running inside Windows Subsystem for Linux.
    pub is_wsl: bool,
    /// Whether running inside a container (Docker/Podman/LXC/Kubernetes).
    pub is_container: bool,
    /// Active desktop environment or windowing session, if detectable.
    pub desktop_env: Option<String>,
    /// Current privilege level of the `broomie` process.
    pub privilege: PrivilegeLevel,
    /// Detected package managers.
    pub package_managers: Vec<PackageManager>,
    /// Detected developer toolchains.
    pub toolchains: Vec<DevToolchain>,
    /// Detected elevation tools in priority order.
    pub elevation_tools: Vec<ElevationTool>,
}

impl PlatformProfile {
    /// Detects the host platform profile once at startup.
    pub fn detect() -> Self {
        let os = detect_os();
        let arch = System::cpu_arch();
        let hostname = System::host_name()
            .ok()
            .filter(|h| !h.is_empty())
            .or_else(|| env::var("HOSTNAME").ok().filter(|h| !h.is_empty()))
            .or_else(|| {
                std::fs::read_to_string("/etc/hostname")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "unknown".to_string());

        let is_wsl = detect_wsl();
        let is_container = detect_container();
        let desktop_env = detect_desktop_env(&os);
        let privilege = detect_privilege();
        let package_managers = detect_package_managers();
        let toolchains = detect_toolchains();
        let elevation_tools = detect_elevation_tools(&os);

        tracing::debug!(
            ?os,
            arch = %arch,
            is_wsl,
            is_container,
            ?privilege,
            pkg_managers = package_managers.len(),
            toolchains = toolchains.len(),
            "detected host platform profile"
        );

        Self {
            os,
            arch,
            hostname,
            is_wsl,
            is_container,
            desktop_env,
            privilege,
            package_managers,
            toolchains,
            elevation_tools,
        }
    }

    /// Parses the contents of `/etc/os-release` into a [`LinuxDistro`].
    pub fn parse_os_release(content: &str) -> LinuxDistro {
        let mut id = None::<String>;
        let mut id_like = None::<String>;
        let mut name = None::<String>;
        let mut pretty_name = None::<String>;
        let mut variant_id = None::<String>;

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((key, raw_val)) = trimmed.split_once('=') {
                let val = unquote_os_release(raw_val.trim()).to_string();
                match key.trim() {
                    "ID" => id = Some(val),
                    "ID_LIKE" => id_like = Some(val),
                    "NAME" => name = Some(val),
                    "PRETTY_NAME" => pretty_name = Some(val),
                    "VARIANT_ID" => variant_id = Some(val),
                    _ => {}
                }
            }
        }

        let contains_omarchy = [
            id.as_deref(),
            id_like.as_deref(),
            name.as_deref(),
            pretty_name.as_deref(),
            variant_id.as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(|s| s.to_ascii_lowercase().contains("omarchy"));

        if contains_omarchy {
            return LinuxDistro::Omarchy;
        }

        let id_lower = id.as_deref().unwrap_or("").to_ascii_lowercase();
        match id_lower.as_str() {
            "arch" | "archarm" | "endeavouros" | "cachyos" => LinuxDistro::Arch,
            "omarchy" => LinuxDistro::Omarchy,
            "ubuntu" | "pop" | "linuxmint" | "elementary" => LinuxDistro::Ubuntu,
            "debian" => LinuxDistro::Debian,
            "fedora" => LinuxDistro::Fedora,
            "nixos" => LinuxDistro::NixOs,
            "opensuse" | "opensuse-leap" | "opensuse-tumbleweed" | "sles" => LinuxDistro::OpenSuse,
            "alpine" => LinuxDistro::Alpine,
            "" => {
                if let Some(like) = id_like {
                    let first = like.split_whitespace().next().unwrap_or("").to_string();
                    if !first.is_empty() {
                        return LinuxDistro::Other(first);
                    }
                }
                LinuxDistro::Other(name.unwrap_or_else(|| "linux".to_string()))
            }
            _ => LinuxDistro::Other(id.unwrap_or(id_lower)),
        }
    }

    /// Returns `true` if the given package manager was detected.
    pub fn has_pkg_manager(&self, pm: PackageManager) -> bool {
        self.package_managers.contains(&pm)
    }

    /// Returns `true` if the given developer toolchain was detected.
    pub fn has_toolchain(&self, tc: DevToolchain) -> bool {
        self.toolchains.contains(&tc)
    }

    /// Returns the preferred elevation tool for the host environment, if any.
    pub fn preferred_elevation(&self) -> Option<ElevationTool> {
        self.elevation_tools.first().copied()
    }

    /// Returns `true` if password-authenticated `sudo -S` elevation is available on this host.
    pub fn supports_password_elevation(&self) -> bool {
        self.elevation_tools.contains(&ElevationTool::Sudo)
    }
}

fn unquote_os_release(val: &str) -> &str {
    if val.len() >= 2
        && ((val.starts_with('"') && val.ends_with('"'))
            || (val.starts_with('\'') && val.ends_with('\'')))
    {
        &val[1..val.len() - 1]
    } else {
        val
    }
}

fn detect_os() -> OsKind {
    if cfg!(target_os = "linux") {
        let mut distro = std::fs::read_to_string("/etc/os-release")
            .ok()
            .map(|content| PlatformProfile::parse_os_release(&content))
            .unwrap_or_else(|| LinuxDistro::Other("linux".to_string()));

        if matches!(distro, LinuxDistro::Arch)
            && (Path::new("/etc/omarchy").exists()
                || env::var_os("OMARCHY_PATH").is_some()
                || dirs_home_has(".local/share/omarchy"))
        {
            distro = LinuxDistro::Omarchy;
        }
        OsKind::Linux(distro)
    } else if cfg!(target_os = "macos") {
        let version = System::os_version()
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "unknown".to_string());
        OsKind::MacOs { version }
    } else if cfg!(target_os = "windows") {
        let build = System::os_version()
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "unknown".to_string());
        OsKind::Windows { build }
    } else {
        OsKind::Linux(LinuxDistro::Other(env::consts::OS.to_string()))
    }
}

fn dirs_home_has(rel: &str) -> bool {
    directories::BaseDirs::new()
        .map(|b| b.home_dir().join(rel).exists())
        .unwrap_or(false)
}

fn detect_wsl() -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    if env::var_os("WSL_DISTRO_NAME").is_some() || env::var_os("WSL_INTEROP").is_some() {
        return true;
    }
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| {
            let lower = s.to_ascii_lowercase();
            lower.contains("microsoft") || lower.contains("wsl")
        })
        .unwrap_or(false)
}

fn detect_container() -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    if Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists() {
        return true;
    }
    if env::var_os("container").is_some() {
        return true;
    }
    std::fs::read_to_string("/proc/1/cgroup")
        .ok()
        .map(|s| {
            let lower = s.to_ascii_lowercase();
            lower.contains("docker")
                || lower.contains("kubepods")
                || lower.contains("containerd")
                || lower.contains("lxc")
        })
        .unwrap_or(false)
}

fn detect_desktop_env(os: &OsKind) -> Option<String> {
    match os {
        OsKind::Linux(_) => env::var("XDG_CURRENT_DESKTOP")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| env::var("DESKTOP_SESSION").ok().filter(|s| !s.is_empty())),
        OsKind::MacOs { .. } => Some("Aqua".to_string()),
        OsKind::Windows { .. } => Some("WindowsExplorer".to_string()),
    }
}

fn detect_privilege() -> PrivilegeLevel {
    #[cfg(unix)]
    {
        if nix::unistd::Uid::effective().is_root() {
            PrivilegeLevel::Root
        } else {
            PrivilegeLevel::User
        }
    }
    #[cfg(windows)]
    {
        if is_windows_elevated() {
            PrivilegeLevel::Administrator
        } else {
            PrivilegeLevel::User
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        PrivilegeLevel::User
    }
}

#[cfg(windows)]
fn is_windows_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle that does not need closing;
    // OpenProcessToken initializes `token` on success.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if opened == 0 || token.is_null() {
        return false;
    }

    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut returned_len: u32 = 0;
    // SAFETY: `token` is a valid token handle and `elevation` points to valid memory of size `TOKEN_ELEVATION`.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned_len,
        )
    };
    // SAFETY: `token` was opened by OpenProcessToken and must be closed.
    unsafe {
        CloseHandle(token);
    }
    ok != 0 && elevation.TokenIsElevated != 0
}

fn has_in_path(candidates: &[&str]) -> bool {
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    for dir in env::split_paths(&path_var) {
        for bin in candidates {
            let full = dir.join(bin);
            if is_executable_file(&full) {
                return true;
            }
            #[cfg(windows)]
            {
                for ext in [".exe", ".cmd", ".bat"] {
                    let with_ext = dir.join(format!("{bin}{ext}"));
                    if with_ext.is_file() {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn detect_package_managers() -> Vec<PackageManager> {
    let checks: &[(PackageManager, &[&str])] = &[
        (PackageManager::Pacman, &["pacman"]),
        (PackageManager::Yay, &["yay"]),
        (PackageManager::Paru, &["paru"]),
        (PackageManager::Apt, &["apt", "apt-get"]),
        (PackageManager::Dnf, &["dnf"]),
        (PackageManager::Flatpak, &["flatpak"]),
        (PackageManager::Snap, &["snap"]),
        (PackageManager::Nix, &["nix", "nix-env"]),
        (PackageManager::Brew, &["brew"]),
        (PackageManager::Winget, &["winget"]),
        (PackageManager::Scoop, &["scoop"]),
        (PackageManager::Choco, &["choco"]),
    ];

    checks
        .iter()
        .filter(|(_, bins)| has_in_path(bins))
        .map(|(pm, _)| *pm)
        .collect()
}

fn detect_toolchains() -> Vec<DevToolchain> {
    let checks: &[(DevToolchain, &[&str])] = &[
        (DevToolchain::Rust, &["cargo", "rustc"]),
        (DevToolchain::Go, &["go"]),
        (DevToolchain::Node, &["node"]),
        (DevToolchain::Npm, &["npm"]),
        (DevToolchain::Pnpm, &["pnpm"]),
        (DevToolchain::Yarn, &["yarn"]),
        (DevToolchain::Bun, &["bun"]),
        (DevToolchain::Python, &["python3", "python"]),
        (DevToolchain::Pip, &["pip3", "pip"]),
        (DevToolchain::Uv, &["uv"]),
        (DevToolchain::Poetry, &["poetry"]),
        (DevToolchain::Conda, &["conda"]),
        (DevToolchain::Docker, &["docker"]),
        (DevToolchain::Podman, &["podman"]),
        (DevToolchain::Gradle, &["gradle"]),
        (DevToolchain::Maven, &["mvn"]),
        (DevToolchain::XcodeBuild, &["xcodebuild"]),
        (DevToolchain::Dotnet, &["dotnet"]),
        (DevToolchain::Composer, &["composer"]),
        (DevToolchain::Bazel, &["bazel"]),
        (DevToolchain::Ccache, &["ccache"]),
    ];

    checks
        .iter()
        .filter(|(_, bins)| has_in_path(bins))
        .map(|(tc, _)| *tc)
        .collect()
}

fn detect_elevation_tools(os: &OsKind) -> Vec<ElevationTool> {
    match os {
        OsKind::Linux(_) => {
            let mut tools = Vec::new();
            let has_graphical =
                env::var_os("DISPLAY").is_some() || env::var_os("WAYLAND_DISPLAY").is_some();
            if has_graphical && has_in_path(&["pkexec"]) {
                tools.push(ElevationTool::Pkexec);
            }
            if has_in_path(&["sudo"]) {
                tools.push(ElevationTool::Sudo);
            }
            if !has_graphical && has_in_path(&["pkexec"]) {
                tools.push(ElevationTool::Pkexec);
            }
            tools
        }
        OsKind::MacOs { .. } => {
            let mut tools = Vec::new();
            if has_in_path(&["osascript"]) {
                tools.push(ElevationTool::Osascript);
            }
            if has_in_path(&["sudo"]) {
                tools.push(ElevationTool::Sudo);
            }
            tools
        }
        OsKind::Windows { .. } => vec![ElevationTool::WindowsUac],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_os_release_distros() {
        let arch = "NAME=\"Arch Linux\"\nID=arch\nPRETTY_NAME=\"Arch Linux\"\n";
        assert_eq!(PlatformProfile::parse_os_release(arch), LinuxDistro::Arch);

        let omarchy = "NAME=\"Omarchy\"\nID=omarchy\nID_LIKE=arch\n";
        assert_eq!(
            PlatformProfile::parse_os_release(omarchy),
            LinuxDistro::Omarchy
        );

        let ubuntu = "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\n";
        assert_eq!(
            PlatformProfile::parse_os_release(ubuntu),
            LinuxDistro::Ubuntu
        );

        let debian = "NAME=\"Debian GNU/Linux\"\nID=debian\n";
        assert_eq!(
            PlatformProfile::parse_os_release(debian),
            LinuxDistro::Debian
        );

        let fedora = "NAME=\"Fedora Linux\"\nID=fedora\n";
        assert_eq!(
            PlatformProfile::parse_os_release(fedora),
            LinuxDistro::Fedora
        );

        let nixos = "NAME=NixOS\nID=nixos\n";
        assert_eq!(PlatformProfile::parse_os_release(nixos), LinuxDistro::NixOs);

        let opensuse = "NAME=\"openSUSE Tumbleweed\"\nID=\"opensuse-tumbleweed\"\n";
        assert_eq!(
            PlatformProfile::parse_os_release(opensuse),
            LinuxDistro::OpenSuse
        );

        let alpine = "NAME=\"Alpine Linux\"\nID=alpine\n";
        assert_eq!(
            PlatformProfile::parse_os_release(alpine),
            LinuxDistro::Alpine
        );

        let other = "NAME=\"Void Linux\"\nID=\"void\"\n";
        assert_eq!(
            PlatformProfile::parse_os_release(other),
            LinuxDistro::Other("void".to_string())
        );
    }

    #[test]
    fn profile_detect_and_helpers() {
        let profile = PlatformProfile::detect();
        assert!(!profile.arch.is_empty());
        assert!(!profile.hostname.is_empty());
        // Rust toolchain should be detected when running `cargo test`
        assert!(profile.has_toolchain(DevToolchain::Rust));
        assert_eq!(
            profile.has_pkg_manager(PackageManager::Pacman),
            profile.package_managers.contains(&PackageManager::Pacman)
        );
    }
}
