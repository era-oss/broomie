use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use broomie_platform::{PlatformProfile, StandardPaths, SupportStatus};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, expand_glob_path_with_cancel, make_item_id, run_blocking_scan,
};
use crate::traits::{
    CleanItem, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Category of virtual machine or container runtime disk image discovered on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VmDiskKind {
    Wsl2Vhdx,
    DockerDesktopVhdx,
    DockerDesktopRaw,
    OrbStackDisk,
    LimaDisk,
    AppleContainerDisk,
    DockerSandboxDisk,
    KiriDisk,
    RancherDesktopDisk,
    PodmanMachineDisk,
    FinchDisk,
}

/// Extended VM / container disk runtime classification for [`VmDiskInventory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VmDiskRuntime {
    Wsl2,
    DockerDesktop,
    OrbStack,
    Colima,
    Lima,
    AppleContainer,
    DockerSandbox,
    Kiri,
    RancherDesktop,
    PodmanMachine,
    Finch,
}

/// Guided, non-destructive disk compaction plan for a VM virtual disk image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmCompactionPlan {
    pub tool: String,
    pub commands: Vec<String>,
    pub requires_shutdown: bool,
    pub note: String,
}

/// Structured VM virtual disk entry with apparent/physical sizes and compaction guidance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmDiskEntry {
    pub id: String,
    pub runtime: VmDiskRuntime,
    pub legacy_kind: Option<VmDiskKind>,
    pub label: String,
    pub path: PathBuf,
    pub apparent_bytes: u64,
    pub physical_bytes: u64,
    pub reclaimable_estimate_bytes: u64,
    pub sparse_vhd_enabled: Option<bool>,
    pub compaction_plan: VmCompactionPlan,
}

/// Structured VM virtual disk inventory with guided compaction commands and advisories.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmDiskInventory {
    pub disks: Vec<VmDiskEntry>,
    pub total_apparent_bytes: u64,
    pub total_physical_bytes: u64,
    pub wsl_sparse_vhd_enabled: Option<bool>,
    pub advisories: Vec<String>,
}

/// Discovered virtual machine disk image with apparent vs physical allocation sizes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmDiskImage {
    pub id: String,
    pub kind: VmDiskKind,
    pub label: String,
    pub path: PathBuf,
    pub apparent_bytes: u64,
    pub physical_bytes: u64,
    pub sparse_vhd_enabled: Option<bool>,
}

/// Parses a Windows `~/.wslconfig` file and returns `true` if `sparseVhd=true` is enabled
/// under the `[wsl2]` section (case-insensitive).
pub fn parse_wslconfig_sparse_vhd(content: &str) -> bool {
    let mut in_wsl2_section = false;
    let mut sparse_enabled = false;

    for raw_line in content.lines() {
        let line = strip_ini_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') {
            let section = line[1..line.len() - 1].trim();
            in_wsl2_section = section.eq_ignore_ascii_case("wsl2");
            continue;
        }

        if !in_wsl2_section {
            continue;
        }

        if let Some((key, val)) = line.split_once('=')
            && key.trim().eq_ignore_ascii_case("sparsevhd")
        {
            sparse_enabled = val.trim().eq_ignore_ascii_case("true");
        }
    }

    sparse_enabled
}

fn strip_ini_comment(line: &str) -> &str {
    let mut cut = line.len();
    for marker in ['#', ';'] {
        if let Some(idx) = line.find(marker) {
            cut = cut.min(idx);
        }
    }
    &line[..cut]
}

/// Discovers WSL2, Docker Desktop, OrbStack, Lima, Kiri, Rancher Desktop, Podman Machine,
/// Apple `container`, and Docker Sandboxes (`sbx`) virtual disk images under `paths` without
/// mutating filesystem state, reporting apparent vs physical disk usage.
pub fn discover_vm_disk_images(paths: &StandardPaths) -> Vec<VmDiskImage> {
    let kiri_data_dir = std::env::var_os("KIRI_DATA_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    discover_vm_disk_images_with_extra_kiri_dir(paths, kiri_data_dir.as_deref())
}

fn discover_vm_disk_images_with_extra_kiri_dir(
    paths: &StandardPaths,
    extra_kiri_dir: Option<&Path>,
) -> Vec<VmDiskImage> {
    let wslconfig_path = paths.home.join(".wslconfig");
    let wsl_sparse_state = std::fs::read_to_string(&wslconfig_path)
        .ok()
        .map(|content| parse_wslconfig_sparse_vhd(&content));

    let specs: [(&str, VmDiskKind); 7] = [
        (
            "%LOCALAPPDATA%/Packages/*/LocalState/ext4.vhdx",
            VmDiskKind::Wsl2Vhdx,
        ),
        ("%LOCALAPPDATA%/wsl/*/ext4.vhdx", VmDiskKind::Wsl2Vhdx),
        (
            "%LOCALAPPDATA%/Docker/wsl/data/*.vhdx",
            VmDiskKind::DockerDesktopVhdx,
        ),
        (
            "%LOCALAPPDATA%/Docker/wsl/disk/*.vhdx",
            VmDiskKind::DockerDesktopVhdx,
        ),
        (
            "~/Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw",
            VmDiskKind::DockerDesktopRaw,
        ),
        ("~/.orbstack/data/disk.img", VmDiskKind::OrbStackDisk),
        ("~/.lima/*/diffdisk", VmDiskKind::LimaDisk),
    ];

    let cancel = CancellationToken::new();
    let mut seen = HashSet::new();
    let mut images = Vec::new();

    for (tmpl, kind) in specs {
        let Some(expanded) = paths.expand_template(tmpl) else {
            continue;
        };
        let Ok(matches) = expand_glob_path_with_cancel(&expanded, &cancel) else {
            continue;
        };

        for path in matches {
            if !seen.insert(path.clone()) {
                continue;
            }
            push_vm_disk_image(&path, kind, wsl_sparse_state, &mut images);
        }
    }

    let microvm_roots: &[(&str, VmDiskKind)] = &[
        (
            "~/Library/Application Support/com.apple.container",
            VmDiskKind::AppleContainerDisk,
        ),
        (
            "~/Library/Containers/com.apple.container/Data",
            VmDiskKind::AppleContainerDisk,
        ),
        (
            "~/.local/share/com.apple.container",
            VmDiskKind::AppleContainerDisk,
        ),
        ("~/.docker/sandboxes", VmDiskKind::DockerSandboxDisk),
        ("~/.sbx", VmDiskKind::DockerSandboxDisk),
        ("$XDG_DATA_HOME/sbx", VmDiskKind::DockerSandboxDisk),
        ("~/.local/share/sbx", VmDiskKind::DockerSandboxDisk),
        (
            "$XDG_DATA_HOME/docker-sandboxes",
            VmDiskKind::DockerSandboxDisk,
        ),
        (
            "~/.local/share/docker-sandboxes",
            VmDiskKind::DockerSandboxDisk,
        ),
        (
            "~/Library/Application Support/Docker/sandboxes",
            VmDiskKind::DockerSandboxDisk,
        ),
        (
            "%LOCALAPPDATA%/Docker/sandboxes",
            VmDiskKind::DockerSandboxDisk,
        ),
        ("~/Library/Application Support/Kiri", VmDiskKind::KiriDisk),
        ("~/.kiri", VmDiskKind::KiriDisk),
        (
            "~/Library/Application Support/rancher-desktop/lima",
            VmDiskKind::RancherDesktopDisk,
        ),
        (
            "~/.local/share/rancher-desktop/lima",
            VmDiskKind::RancherDesktopDisk,
        ),
        (
            "$XDG_DATA_HOME/rancher-desktop/lima",
            VmDiskKind::RancherDesktopDisk,
        ),
        (
            "~/.local/share/containers/podman/machine/applehv",
            VmDiskKind::PodmanMachineDisk,
        ),
        (
            "~/.local/share/containers/podman/machine/libkrun",
            VmDiskKind::PodmanMachineDisk,
        ),
        (
            "~/.local/share/containers/podman/machine/qemu",
            VmDiskKind::PodmanMachineDisk,
        ),
        (
            "~/.local/share/containers/podman/machine/wsl",
            VmDiskKind::PodmanMachineDisk,
        ),
        (
            "$XDG_DATA_HOME/containers/podman/machine/applehv",
            VmDiskKind::PodmanMachineDisk,
        ),
        (
            "$XDG_DATA_HOME/containers/podman/machine/libkrun",
            VmDiskKind::PodmanMachineDisk,
        ),
        (
            "$XDG_DATA_HOME/containers/podman/machine/qemu",
            VmDiskKind::PodmanMachineDisk,
        ),
        (
            "$XDG_DATA_HOME/containers/podman/machine/wsl",
            VmDiskKind::PodmanMachineDisk,
        ),
        ("~/.finch/lima", VmDiskKind::FinchDisk),
        ("~/.finch", VmDiskKind::FinchDisk),
    ];

    for &(tmpl, kind) in microvm_roots {
        let Some(root) = paths.expand_template(tmpl) else {
            continue;
        };
        discover_microvm_disks_in_root(&root, kind, wsl_sparse_state, &mut seen, &mut images);
    }

    if let Some(kiri_root) = extra_kiri_dir {
        discover_microvm_disks_in_root(
            kiri_root,
            VmDiskKind::KiriDisk,
            wsl_sparse_state,
            &mut seen,
            &mut images,
        );
    }

    images.sort_by(|a, b| a.path.cmp(&b.path));
    images
}

fn push_vm_disk_image(
    path: &Path,
    kind: VmDiskKind,
    wsl_sparse_state: Option<bool>,
    images: &mut Vec<VmDiskImage>,
) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return;
    }

    let apparent_bytes = meta.len();
    let physical_bytes = physical_file_bytes(path, &meta);
    let sparse_vhd_enabled = match kind {
        VmDiskKind::Wsl2Vhdx | VmDiskKind::DockerDesktopVhdx => wsl_sparse_state,
        VmDiskKind::PodmanMachineDisk
            if path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("vhdx")) =>
        {
            wsl_sparse_state
        }
        VmDiskKind::DockerDesktopRaw
        | VmDiskKind::OrbStackDisk
        | VmDiskKind::LimaDisk
        | VmDiskKind::AppleContainerDisk
        | VmDiskKind::DockerSandboxDisk
        | VmDiskKind::KiriDisk
        | VmDiskKind::RancherDesktopDisk
        | VmDiskKind::PodmanMachineDisk
        | VmDiskKind::FinchDisk => None,
    };

    images.push(VmDiskImage {
        id: make_item_id("dev.vm_compact", &path.to_string_lossy()),
        kind,
        label: build_vm_disk_label(kind, path),
        path: path.to_path_buf(),
        apparent_bytes,
        physical_bytes,
        sparse_vhd_enabled,
    });
}

fn is_microvm_disk_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".img")
        || lower.ends_with(".raw")
        || lower.ends_with(".qcow2")
        || lower.ends_with(".vhdx")
        || lower.ends_with(".vmdk")
        || lower.ends_with(".ext4")
        || lower.ends_with(".sparseimage")
        || lower == "diffdisk"
        || lower == "disk"
}

fn discover_microvm_disks_in_root(
    root: &Path,
    kind: VmDiskKind,
    wsl_sparse_state: Option<bool>,
    seen: &mut HashSet<PathBuf>,
    images: &mut Vec<VmDiskImage>,
) {
    let Ok(root_meta) = std::fs::symlink_metadata(root) else {
        return;
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return;
    }

    for entry_res in crate::fs_util::serial_walk_dir(root).max_depth(5) {
        let Ok(entry) = entry_res else {
            continue;
        };
        if entry.file_type().is_symlink() || !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !is_microvm_disk_filename(&file_name) {
            continue;
        }
        if seen.insert(path.clone()) {
            push_vm_disk_image(&path, kind, wsl_sparse_state, images);
        }
    }
}

fn physical_file_bytes(path: &Path, meta: &std::fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        let _ = path;
        use std::os::unix::fs::MetadataExt;
        meta.blocks().saturating_mul(512)
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{GetLastError, NO_ERROR, SetLastError};
        use windows_sys::Win32::Storage::FileSystem::{GetCompressedFileSizeW, INVALID_FILE_SIZE};

        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut high: u32 = 0;
        // SAFETY: `wide` is a NUL-terminated UTF-16 path string and `&mut high` is a valid,
        // aligned `u32` out-pointer for the duration of `GetCompressedFileSizeW`; clearing the
        // thread-local Win32 error first disambiguates an `INVALID_FILE_SIZE` return value.
        let (low, err) = unsafe {
            SetLastError(NO_ERROR);
            let low = GetCompressedFileSizeW(wide.as_ptr(), &mut high);
            let err = GetLastError();
            (low, err)
        };
        if low == INVALID_FILE_SIZE && err != NO_ERROR {
            return meta.len();
        }
        (u64::from(high) << 32) | u64::from(low)
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = path;
        meta.len()
    }
}

fn build_vm_disk_label(kind: VmDiskKind, path: &Path) -> String {
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "disk".to_string());
    let parent_name = path
        .parent()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned());
    let grandparent_name = path
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned());

    match kind {
        VmDiskKind::Wsl2Vhdx => {
            let distro = match parent_name.as_deref() {
                Some("LocalState") => grandparent_name,
                _ => parent_name,
            }
            .unwrap_or_else(|| "WSL2".to_string());
            format!("WSL2 Virtual Disk ({distro})")
        }
        VmDiskKind::DockerDesktopVhdx => format!("Docker Desktop WSL2 Disk ({file_name})"),
        VmDiskKind::DockerDesktopRaw => "Docker Desktop macOS Disk (Docker.raw)".to_string(),
        VmDiskKind::OrbStackDisk => "OrbStack VM Disk (disk.img)".to_string(),
        VmDiskKind::LimaDisk => {
            let instance = parent_name.unwrap_or_else(|| "default".to_string());
            format!("Lima VM Disk ({instance})")
        }
        VmDiskKind::AppleContainerDisk => {
            let instance = parent_name.unwrap_or(file_name);
            format!("Apple container MicroVM Disk ({instance})")
        }
        VmDiskKind::DockerSandboxDisk => {
            let instance = parent_name.unwrap_or(file_name);
            format!("Docker Sandbox (sbx) MicroVM Disk ({instance})")
        }
        VmDiskKind::KiriDisk => format!("Kiri VM Disk ({file_name})"),
        VmDiskKind::RancherDesktopDisk => {
            let instance = parent_name.unwrap_or_else(|| "0".to_string());
            format!("Rancher Desktop VM Disk ({instance})")
        }
        VmDiskKind::PodmanMachineDisk => {
            if matches!(
                parent_name.as_deref(),
                Some("applehv" | "libkrun" | "qemu" | "wsl")
            ) {
                let backend = parent_name.unwrap_or_else(|| "machine".to_string());
                format!("Podman Machine Disk ({backend}: {file_name})")
            } else {
                let instance = parent_name.unwrap_or(file_name);
                format!("Podman Machine Disk ({instance})")
            }
        }
        VmDiskKind::FinchDisk => {
            let instance = parent_name.unwrap_or_else(|| "finch".to_string());
            format!("Finch VM Disk ({instance})")
        }
    }
}

/// Discovered Colima profile or Lima VM instance on the host filesystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmGuestInstance {
    pub runtime: VmDiskRuntime,
    pub name: String,
    pub disk_path: Option<PathBuf>,
    pub apparent_bytes: Option<u64>,
    pub physical_bytes: Option<u64>,
}

/// Returns `true` when `name` is a safe Colima profile or Lima VM instance identifier
/// (non-empty ASCII alphanumeric / `-` / `_` / `.`, with no leading `-`/`.`/`_`, no `..`,
/// no path separators, and no shell metacharacters).
pub fn is_valid_vm_instance_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 {
        return false;
    }
    if name.starts_with('-')
        || name.starts_with('.')
        || name.starts_with('_')
        || name.contains("..")
    {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn colima_profile_name_from_lima_dir(dir_name: &str) -> Option<&str> {
    if dir_name == "colima" {
        return Some("default");
    }
    let candidate = dir_name.strip_prefix("colima-").unwrap_or(dir_name);
    if is_valid_vm_instance_name(candidate) {
        Some(candidate)
    } else {
        None
    }
}

fn colima_profile_name_from_disk_path(path: &Path) -> String {
    let parent = path.parent();
    let dir_name = parent.and_then(|p| p.file_name()).and_then(|n| n.to_str());
    let is_under_lima = parent
        .and_then(|p| p.parent())
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        == Some("_lima");
    match (dir_name, is_under_lima) {
        (Some(raw), true) => colima_profile_name_from_lima_dir(raw)
            .unwrap_or("default")
            .to_string(),
        (Some(raw), false) if is_valid_vm_instance_name(raw) => raw.to_string(),
        _ => "default".to_string(),
    }
}

fn is_non_symlink_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn find_vm_instance_disk(instance_dir: &Path) -> Option<(PathBuf, u64, u64)> {
    for rel in ["diffdisk", "disk/disk", "disk"] {
        let candidate = instance_dir.join(rel);
        let Ok(meta) = std::fs::symlink_metadata(&candidate) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let apparent = meta.len();
        let physical = physical_file_bytes(&candidate, &meta);
        return Some((candidate, apparent, physical));
    }
    None
}

fn scan_vm_instance_dir(
    root: &Path,
    runtime: VmDiskRuntime,
    config_file: &str,
) -> BTreeMap<String, VmGuestInstance> {
    let mut by_name: BTreeMap<String, VmGuestInstance> = BTreeMap::new();
    let Ok(root_meta) = std::fs::symlink_metadata(root) else {
        return by_name;
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return by_name;
    }

    let Ok(entries) = std::fs::read_dir(root) else {
        return by_name;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if !is_valid_vm_instance_name(&name) {
            continue;
        }
        let disk = find_vm_instance_disk(&path);
        let has_config = is_non_symlink_file(&path.join(config_file));
        if !has_config && disk.is_none() {
            continue;
        }
        let (disk_path, apparent_bytes, physical_bytes) = match disk {
            Some((p, a, ph)) => (Some(p), Some(a), Some(ph)),
            None => (None, None, None),
        };
        by_name.insert(
            name.clone(),
            VmGuestInstance {
                runtime,
                name,
                disk_path,
                apparent_bytes,
                physical_bytes,
            },
        );
    }

    by_name
}

/// Discovers Colima profiles under `~/.colima/` and `~/.colima/_lima/` without executing
/// external commands or following symlinks, validating every profile name.
pub fn discover_colima_instances(paths: &StandardPaths) -> Vec<VmGuestInstance> {
    let colima_root = paths.home.join(".colima");
    let mut by_name = scan_vm_instance_dir(&colima_root, VmDiskRuntime::Colima, "colima.yaml");

    let lima_root = colima_root.join("_lima");
    if let Ok(lima_meta) = std::fs::symlink_metadata(&lima_root)
        && !lima_meta.file_type().is_symlink()
        && lima_meta.is_dir()
        && let Ok(entries) = std::fs::read_dir(&lima_root)
    {
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            let file_name = entry.file_name();
            let Some(raw_dir) = file_name.to_str() else {
                continue;
            };
            if raw_dir.starts_with('_') || raw_dir.starts_with('.') {
                continue;
            }
            let Some(profile) = colima_profile_name_from_lima_dir(raw_dir) else {
                continue;
            };
            let disk = find_vm_instance_disk(&path);
            let has_config = is_non_symlink_file(&path.join("lima.yaml"));
            if !has_config && disk.is_none() {
                continue;
            }
            let entry_mut = by_name
                .entry(profile.to_string())
                .or_insert_with(|| VmGuestInstance {
                    runtime: VmDiskRuntime::Colima,
                    name: profile.to_string(),
                    disk_path: None,
                    apparent_bytes: None,
                    physical_bytes: None,
                });
            if entry_mut.disk_path.is_none()
                && let Some((p, a, ph)) = disk
            {
                entry_mut.disk_path = Some(p);
                entry_mut.apparent_bytes = Some(a);
                entry_mut.physical_bytes = Some(ph);
            }
        }
    }

    by_name.into_values().collect()
}

/// Discovers standalone Lima VM instances under `~/.lima/` without executing external commands
/// or following symlinks, validating every instance name.
pub fn discover_lima_instances(paths: &StandardPaths) -> Vec<VmGuestInstance> {
    let lima_root = paths.home.join(".lima");
    scan_vm_instance_dir(&lima_root, VmDiskRuntime::Lima, "lima.yaml")
        .into_values()
        .collect()
}

/// Discovers WSL2, Docker Desktop, OrbStack, Colima, and Lima virtual disk images under `paths`
/// and produces guided compaction plans (`Optimize-VHD`, `diskpart`, `qemu-img`, `colima`).
pub fn scan_vm_disk_inventory(paths: &StandardPaths) -> VmDiskInventory {
    let wslconfig_path = paths.home.join(".wslconfig");
    let wsl_sparse_vhd_enabled = std::fs::read_to_string(&wslconfig_path)
        .ok()
        .map(|content| parse_wslconfig_sparse_vhd(&content));

    let mut disks = Vec::new();
    let mut seen = HashSet::new();

    for img in discover_vm_disk_images(paths) {
        if !seen.insert(img.path.clone()) {
            continue;
        }
        let runtime = match img.kind {
            VmDiskKind::Wsl2Vhdx => VmDiskRuntime::Wsl2,
            VmDiskKind::DockerDesktopVhdx | VmDiskKind::DockerDesktopRaw => {
                VmDiskRuntime::DockerDesktop
            }
            VmDiskKind::OrbStackDisk => VmDiskRuntime::OrbStack,
            VmDiskKind::LimaDisk => VmDiskRuntime::Lima,
            VmDiskKind::AppleContainerDisk => VmDiskRuntime::AppleContainer,
            VmDiskKind::DockerSandboxDisk => VmDiskRuntime::DockerSandbox,
            VmDiskKind::KiriDisk => VmDiskRuntime::Kiri,
            VmDiskKind::RancherDesktopDisk => VmDiskRuntime::RancherDesktop,
            VmDiskKind::PodmanMachineDisk => VmDiskRuntime::PodmanMachine,
            VmDiskKind::FinchDisk => VmDiskRuntime::Finch,
        };
        let compaction_plan = build_compaction_plan(runtime, Some(img.kind), &img.path);
        let reclaimable_estimate_bytes = 0;
        disks.push(VmDiskEntry {
            id: img.id,
            runtime,
            legacy_kind: Some(img.kind),
            label: img.label,
            path: img.path,
            apparent_bytes: img.apparent_bytes,
            physical_bytes: img.physical_bytes,
            reclaimable_estimate_bytes,
            sparse_vhd_enabled: img.sparse_vhd_enabled,
            compaction_plan,
        });
    }

    // Discover Colima disks (~/.colima/_lima/*/diffdisk and ~/.colima/*/diffdisk)
    let cancel = CancellationToken::new();
    for tmpl in ["~/.colima/_lima/*/diffdisk", "~/.colima/*/diffdisk"] {
        let Some(expanded) = paths.expand_template(tmpl) else {
            continue;
        };
        let Ok(matches) = expand_glob_path_with_cancel(&expanded, &cancel) else {
            continue;
        };
        for path in matches {
            if !seen.insert(path.clone()) {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let apparent_bytes = meta.len();
            let physical_bytes = physical_file_bytes(&path, &meta);
            let instance = colima_profile_name_from_disk_path(&path);
            let compaction_plan = build_compaction_plan(VmDiskRuntime::Colima, None, &path);
            disks.push(VmDiskEntry {
                id: make_item_id("dev.vm_compact", &path.to_string_lossy()),
                runtime: VmDiskRuntime::Colima,
                legacy_kind: None,
                label: format!("Colima VM Disk ({instance})"),
                path,
                apparent_bytes,
                physical_bytes,
                reclaimable_estimate_bytes: 0,
                sparse_vhd_enabled: None,
                compaction_plan,
            });
        }
    }

    disks.sort_by(|a, b| a.path.cmp(&b.path));

    let total_apparent_bytes = disks
        .iter()
        .fold(0u64, |acc, d| acc.saturating_add(d.apparent_bytes));
    let total_physical_bytes = disks
        .iter()
        .fold(0u64, |acc, d| acc.saturating_add(d.physical_bytes));

    let mut advisories = Vec::new();
    if disks.iter().any(|d| {
        matches!(
            d.runtime,
            VmDiskRuntime::Wsl2 | VmDiskRuntime::DockerDesktop | VmDiskRuntime::PodmanMachine
        ) && d
            .path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("vhdx"))
    }) && wsl_sparse_vhd_enabled != Some(true)
    {
        advisories.push(
            "WSL2 `sparseVhd=true` is not enabled in ~/.wslconfig; enabling it lets WSL2 reclaim deleted blocks automatically."
                .to_string(),
        );
    }

    VmDiskInventory {
        disks,
        total_apparent_bytes,
        total_physical_bytes,
        wsl_sparse_vhd_enabled,
        advisories,
    }
}

fn shell_single_quote(raw: &Path) -> String {
    let text = raw.to_string_lossy();
    let escaped = text.replace('\'', "'\\''");
    format!("'{escaped}'")
}

fn powershell_single_quote(raw: &Path) -> String {
    let text = raw.to_string_lossy();
    let escaped = text.replace('\'', "''");
    format!("'{escaped}'")
}

fn detect_qemu_image_format(path: &Path) -> &'static str {
    use std::io::Read;
    let Ok(mut file) = std::fs::File::open(path) else {
        return "raw";
    };
    let mut magic = [0u8; 4];
    if file.read_exact(&mut magic).is_ok() && &magic == b"QFI\xfb" {
        "qcow2"
    } else {
        "raw"
    }
}

fn build_compaction_plan(
    runtime: VmDiskRuntime,
    legacy_kind: Option<VmDiskKind>,
    path: &Path,
) -> VmCompactionPlan {
    let sh_p = shell_single_quote(path);
    let mut compacted_os = path.as_os_str().to_os_string();
    compacted_os.push(".compacted");
    let sh_compacted = shell_single_quote(Path::new(&compacted_os));
    let ps_p = powershell_single_quote(path);
    match (runtime, legacy_kind) {
        (VmDiskRuntime::Wsl2, _)
        | (VmDiskRuntime::DockerDesktop, Some(VmDiskKind::DockerDesktopVhdx)) => VmCompactionPlan {
            tool: "Optimize-VHD / diskpart".to_string(),
            commands: vec![
                "wsl --shutdown".to_string(),
                format!("Optimize-VHD -Path {ps_p} -Mode Full"),
                format!("diskpart (script: select vdisk file={ps_p} / attach vdisk readonly / compact vdisk / detach vdisk)"),
            ],
            requires_shutdown: true,
            note: "Shut down WSL2 before compacting VHDX with Hyper-V Optimize-VHD (or diskpart on Windows Home).".to_string(),
        },
        (VmDiskRuntime::DockerDesktop, _) => VmCompactionPlan {
            tool: "Docker Desktop / qemu-img".to_string(),
            commands: vec![
                "osascript -e 'quit app \"Docker\"'".to_string(),
                format!("qemu-img convert -O raw {sh_p} {sh_compacted} && mv {sh_compacted} {sh_p}"),
            ],
            requires_shutdown: true,
            note: "Quit Docker Desktop before compacting Docker.raw or pruning unused images/volumes first.".to_string(),
        },
        (VmDiskRuntime::OrbStack, _) => VmCompactionPlan {
            tool: "orb / fstrim".to_string(),
            commands: vec![
                "docker system prune -af".to_string(),
                "orb stop".to_string(),
            ],
            requires_shutdown: true,
            note: "OrbStack dynamically shrinks its APFS sparse disk; prune unused container layers while OrbStack runs, then stop OrbStack to settle extents.".to_string(),
        },
        (VmDiskRuntime::Colima, _) => {
            let instance = colima_profile_name_from_disk_path(path);
            let fmt = detect_qemu_image_format(path);
            VmCompactionPlan {
                tool: "colima / qemu-img".to_string(),
                commands: vec![
                    format!("colima ssh --profile {instance} -- sudo fstrim -av"),
                    format!("colima stop --profile {instance}"),
                    format!("qemu-img convert -O {fmt} {sh_p} {sh_compacted} && mv {sh_compacted} {sh_p}"),
                ],
                requires_shutdown: true,
                note: "Run fstrim inside the Colima VM, stop the profile, and compact the disk image with qemu-img using its detected container format.".to_string(),
            }
        }
        (VmDiskRuntime::Lima, _) => {
            let instance = path
                .parent()
                .and_then(|d| d.file_name())
                .and_then(|n| n.to_str())
                .filter(|n| is_valid_vm_instance_name(n))
                .unwrap_or("default")
                .to_string();
            let fmt = detect_qemu_image_format(path);
            VmCompactionPlan {
                tool: "limactl / qemu-img".to_string(),
                commands: vec![
                    format!("limactl shell {instance} -- sudo fstrim -av"),
                    format!("limactl stop {instance}"),
                    format!("qemu-img convert -O {fmt} {sh_p} {sh_compacted} && mv {sh_compacted} {sh_p}"),
                ],
                requires_shutdown: true,
                note: "Trim free blocks inside the Lima instance, stop it, and compact diffdisk with qemu-img using its detected container format.".to_string(),
            }
        }
        (VmDiskRuntime::AppleContainer, _) => {
            let instance = path
                .parent()
                .and_then(|d| d.file_name())
                .and_then(|n| n.to_str())
                .filter(|n| is_valid_vm_instance_name(n))
                .unwrap_or("<container-id>")
                .to_string();
            VmCompactionPlan {
                tool: "container".to_string(),
                commands: vec![
                    "container list --all".to_string(),
                    format!("container stop {instance}"),
                    "container image prune".to_string(),
                ],
                requires_shutdown: true,
                note: "Stop idle Apple container MicroVM instances and prune unused container images so sparse APFS blocks are reclaimed.".to_string(),
            }
        }
        (VmDiskRuntime::DockerSandbox, _) => {
            let instance = path
                .parent()
                .and_then(|d| d.file_name())
                .and_then(|n| n.to_str())
                .filter(|n| is_valid_vm_instance_name(n))
                .unwrap_or("<sandbox-name>")
                .to_string();
            VmCompactionPlan {
                tool: "docker sandbox / sbx".to_string(),
                commands: vec![
                    "docker sandbox ls".to_string(),
                    format!("docker sandbox rm {instance}"),
                    "sbx ls".to_string(),
                ],
                requires_shutdown: true,
                note: "Stop and remove unused Docker Sandboxes (sbx) MicroVMs via `docker sandbox` or `sbx` CLI to reclaim overlay/rootfs disk images.".to_string(),
            }
        }
        (VmDiskRuntime::Kiri, _) => VmCompactionPlan {
            tool: "kiri / docker --context kiri".to_string(),
            commands: vec![
                "docker --context kiri system prune -af".to_string(),
                format!("kiri stop  # compact sparse disk at {sh_p}"),
            ],
            requires_shutdown: true,
            note: "Prune unused layers inside Kiri first, then stop Kiri so sparse VM disk blocks can settle.".to_string(),
        },
        (VmDiskRuntime::RancherDesktop, _) => {
            let fmt = detect_qemu_image_format(path);
            VmCompactionPlan {
                tool: "rdctl / qemu-img".to_string(),
                commands: vec![
                    "docker --context rancher-desktop system prune -af".to_string(),
                    "rdctl shutdown".to_string(),
                    format!("qemu-img convert -O {fmt} {sh_p} {sh_compacted} && mv {sh_compacted} {sh_p}"),
                ],
                requires_shutdown: true,
                note: "Prune unused container artifacts, run `rdctl shutdown`, and compact the Lima disk with qemu-img.".to_string(),
            }
        }
        (VmDiskRuntime::PodmanMachine, _) => {
            let is_vhdx = path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("vhdx"));
            if is_vhdx {
                VmCompactionPlan {
                    tool: "podman machine / Optimize-VHD".to_string(),
                    commands: vec![
                        "podman system prune -af".to_string(),
                        "podman machine stop".to_string(),
                        format!("Optimize-VHD -Path {ps_p} -Mode Full"),
                    ],
                    requires_shutdown: true,
                    note: "Prune unused Podman data, stop Podman Machine, and compact the WSL2 VHDX image as Administrator.".to_string(),
                }
            } else {
                let fmt = detect_qemu_image_format(path);
                VmCompactionPlan {
                    tool: "podman machine / qemu-img".to_string(),
                    commands: vec![
                        "podman system prune -af".to_string(),
                        "podman machine ssh -- sudo fstrim -av".to_string(),
                        "podman machine stop".to_string(),
                        format!("qemu-img convert -O {fmt} {sh_p} {sh_compacted} && mv {sh_compacted} {sh_p}"),
                    ],
                    requires_shutdown: true,
                    note: "Trim free blocks inside Podman Machine, run `podman machine stop`, and compact the disk image with qemu-img.".to_string(),
                }
            }
        }
        (VmDiskRuntime::Finch, _) => {
            let fmt = detect_qemu_image_format(path);
            VmCompactionPlan {
                tool: "finch / qemu-img".to_string(),
                commands: vec![
                    "finch system prune -a -f".to_string(),
                    "finch vm stop".to_string(),
                    format!("qemu-img convert -O {fmt} {sh_p} {sh_compacted} && mv {sh_compacted} {sh_p}"),
                ],
                requires_shutdown: true,
                note: "Prune unused Finch container layers, run `finch vm stop`, and compact the Lima backing disk with qemu-img.".to_string(),
            }
        }
    }
}

/// Built-in cleaner module exposing virtual machine and container disk image inspection in the
/// cleaner registry. Because VM backing images (`vhdx`, `qcow2`, `raw`, `img`) are guarded against
/// `FileDelete` and compaction CLIs (`colima`, `limactl`, `qemu-img`, `wsl`) require interactive
/// shutdown flows, `scan` reports progress for discovered images and emits no destructive items.
pub struct VmCompactCleaner;

#[async_trait]
impl CleanerModule for VmCompactCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.vm_compact".to_string(),
            name: "VM & Container Disk Images".to_string(),
            description: "Inspects WSL2, Docker Desktop, OrbStack, and Lima virtual disk allocation vs sparse size for safe advisory compaction".to_string(),
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Caution,
        }
    }

    fn support_status(&self, _profile: &PlatformProfile) -> SupportStatus {
        SupportStatus::Supported
    }

    async fn scan(
        &self,
        ctx: &ScanContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, CleanerError> {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let paths = ctx.paths.clone();
        let cancel_bg = cancel.clone();
        let (count, total_physical_bytes) = run_blocking_scan(move || {
            if cancel_bg.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let inventory = scan_vm_disk_inventory(&paths);
            if cancel_bg.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            Ok((inventory.disks.len() as u64, inventory.total_physical_bytes))
        })
        .await?;

        if count > 0 || total_physical_bytes > 0 {
            emit_progress(ctx, "dev.vm_compact", count, total_physical_bytes);
        }

        Ok(Vec::new())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn vm_compact_cleaner_scans_without_destructive_items() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let profile = broomie_platform::PlatformProfile {
            os: broomie_platform::OsKind::MacOs {
                version: "15.2".to_string(),
            },
            arch: "x86_64".to_string(),
            hostname: "test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: broomie_platform::PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        let inspector = broomie_platform::MockProcessBackend::default();
        let ctx = ScanContext {
            profile: &profile,
            paths: &paths,
            inspector: &inspector,
            idle_days_threshold: 14,
            excludes: &[],
            whitelist_domains: &[],
            scan_home_projects: false,
            include_recent_projects: false,
            progress_tx: None,
        };
        let cancel = CancellationToken::new();
        assert_eq!(VmCompactCleaner.meta().id, "dev.vm_compact");
        let items = VmCompactCleaner.scan(&ctx, &cancel).await.expect("scan");
        assert!(items.is_empty());
    }

    #[test]
    fn discovers_kiri_rancher_desktop_and_podman_machine_vm_disks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path().to_path_buf();
        let mut paths = StandardPaths::for_home(home.clone());
        paths.data_dir = home.join(".local/share");

        let kiri_home = home.join(".kiri/disk.img");
        let kiri_mac = home.join("Library/Application Support/Kiri/vm/rootfs.raw");
        let kiri_env_dir = tmp.path().join("custom_kiri_data");
        let kiri_env_img = kiri_env_dir.join("storage.img");
        let rd_mac = home.join("Library/Application Support/rancher-desktop/lima/0/diffdisk");
        let rd_linux = home.join(".local/share/rancher-desktop/lima/0/diffdisk");
        let podman_applehv = home.join(
            ".local/share/containers/podman/machine/applehv/podman-machine-default-arm64.raw",
        );
        let podman_libkrun =
            home.join(".local/share/containers/podman/machine/libkrun/podman-machine-default.raw");
        let podman_qemu =
            home.join(".local/share/containers/podman/machine/qemu/fedora-coreos.qcow2");
        let podman_wsl = home
            .join(".local/share/containers/podman/machine/wsl/podman-machine-default/ext4.vhdx");
        let finch_lima = home.join(".finch/lima/data/_disks/finch/diffdisk");

        for p in [
            &kiri_home,
            &kiri_mac,
            &kiri_env_img,
            &rd_mac,
            &rd_linux,
            &podman_applehv,
            &podman_libkrun,
            &podman_qemu,
            &podman_wsl,
            &finch_lima,
        ] {
            std::fs::create_dir_all(p.parent().unwrap()).expect("mkdir");
            std::fs::write(p, b"sparse-vm-disk").expect("write");
        }

        let discovered = discover_vm_disk_images_with_extra_kiri_dir(&paths, Some(&kiri_env_dir));
        for p in [
            &kiri_home,
            &kiri_mac,
            &kiri_env_img,
            &rd_mac,
            &rd_linux,
            &podman_applehv,
            &podman_libkrun,
            &podman_qemu,
            &podman_wsl,
            &finch_lima,
        ] {
            assert!(
                discovered.iter().any(|d| d.path == *p),
                "expected discovered disk at {}",
                p.display()
            );
        }

        assert!(
            discovered
                .iter()
                .filter(|d| d.kind == VmDiskKind::KiriDisk)
                .count()
                >= 3
        );
        assert!(
            discovered
                .iter()
                .filter(|d| d.kind == VmDiskKind::RancherDesktopDisk)
                .count()
                >= 2
        );
        assert!(
            discovered
                .iter()
                .filter(|d| d.kind == VmDiskKind::PodmanMachineDisk)
                .count()
                >= 4
        );
        assert!(
            discovered
                .iter()
                .any(|d| d.kind == VmDiskKind::FinchDisk && d.path == finch_lima)
        );

        let inv = scan_vm_disk_inventory(&paths);
        assert!(inv.disks.iter().any(|d| d.runtime == VmDiskRuntime::Kiri));
        assert!(
            inv.disks
                .iter()
                .any(|d| d.runtime == VmDiskRuntime::RancherDesktop)
        );
        assert!(
            inv.disks
                .iter()
                .any(|d| d.runtime == VmDiskRuntime::PodmanMachine)
        );
        assert!(inv.disks.iter().any(|d| d.runtime == VmDiskRuntime::Finch));

        let finch_plan = build_compaction_plan(
            VmDiskRuntime::Finch,
            Some(VmDiskKind::FinchDisk),
            &finch_lima,
        );
        assert!(
            finch_plan
                .commands
                .iter()
                .any(|c| c.contains("finch vm stop"))
        );

        let kiri_plan =
            build_compaction_plan(VmDiskRuntime::Kiri, Some(VmDiskKind::KiriDisk), &kiri_home);
        assert!(
            kiri_plan
                .commands
                .iter()
                .any(|c| c.contains("--context kiri"))
        );
        let rd_plan = build_compaction_plan(
            VmDiskRuntime::RancherDesktop,
            Some(VmDiskKind::RancherDesktopDisk),
            &rd_linux,
        );
        assert!(
            rd_plan
                .commands
                .iter()
                .any(|c| c.contains("rdctl shutdown"))
        );
        let podman_unix_plan = build_compaction_plan(
            VmDiskRuntime::PodmanMachine,
            Some(VmDiskKind::PodmanMachineDisk),
            &podman_applehv,
        );
        assert!(
            podman_unix_plan
                .commands
                .iter()
                .any(|c| c.contains("podman machine stop"))
        );
        let podman_wsl_plan = build_compaction_plan(
            VmDiskRuntime::PodmanMachine,
            Some(VmDiskKind::PodmanMachineDisk),
            &podman_wsl,
        );
        assert!(
            podman_wsl_plan
                .commands
                .iter()
                .any(|c| c.contains("Optimize-VHD"))
        );
    }
}
