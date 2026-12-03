use std::collections::HashSet;
use std::path::{Path, PathBuf};

use broomie_platform::StandardPaths;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::fs_util::{expand_glob_path_with_cancel, make_item_id};

/// Category of virtual machine or container runtime disk image discovered on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VmDiskKind {
    Wsl2Vhdx,
    DockerDesktopVhdx,
    DockerDesktopRaw,
    OrbStackDisk,
    LimaDisk,
}

/// Extended VM / container disk runtime classification for [`VmDiskInventory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VmDiskRuntime {
    Wsl2,
    DockerDesktop,
    OrbStack,
    Colima,
    Lima,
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

/// Discovers WSL2, Docker Desktop, OrbStack, and Lima virtual disk images under `paths`
/// without mutating filesystem state, reporting apparent vs physical disk usage.
pub fn discover_vm_disk_images(paths: &StandardPaths) -> Vec<VmDiskImage> {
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
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }

            let apparent_bytes = meta.len();
            let physical_bytes = physical_file_bytes(&path, &meta);
            let sparse_vhd_enabled = match kind {
                VmDiskKind::Wsl2Vhdx | VmDiskKind::DockerDesktopVhdx => wsl_sparse_state,
                VmDiskKind::DockerDesktopRaw | VmDiskKind::OrbStackDisk | VmDiskKind::LimaDisk => {
                    None
                }
            };

            images.push(VmDiskImage {
                id: make_item_id("dev.vm_compact", &path.to_string_lossy()),
                kind,
                label: build_vm_disk_label(kind, &path),
                path,
                apparent_bytes,
                physical_bytes,
                sparse_vhd_enabled,
            });
        }
    }

    images.sort_by(|a, b| a.path.cmp(&b.path));
    images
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
    }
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
        };
        let compaction_plan = build_compaction_plan(runtime, Some(img.kind), &img.path);
        let reclaimable_estimate_bytes = img.apparent_bytes.saturating_sub(img.physical_bytes);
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
            let instance = path
                .parent()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "default".to_string());
            let compaction_plan = build_compaction_plan(VmDiskRuntime::Colima, None, &path);
            disks.push(VmDiskEntry {
                id: make_item_id("dev.vm_compact", &path.to_string_lossy()),
                runtime: VmDiskRuntime::Colima,
                legacy_kind: None,
                label: format!("Colima VM Disk ({instance})"),
                path,
                apparent_bytes,
                physical_bytes,
                reclaimable_estimate_bytes: apparent_bytes.saturating_sub(physical_bytes),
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
            VmDiskRuntime::Wsl2 | VmDiskRuntime::DockerDesktop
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

fn build_compaction_plan(
    runtime: VmDiskRuntime,
    legacy_kind: Option<VmDiskKind>,
    path: &Path,
) -> VmCompactionPlan {
    let p = path.display();
    match (runtime, legacy_kind) {
        (VmDiskRuntime::Wsl2, _)
        | (VmDiskRuntime::DockerDesktop, Some(VmDiskKind::DockerDesktopVhdx)) => VmCompactionPlan {
            tool: "Optimize-VHD / diskpart".to_string(),
            commands: vec![
                "wsl --shutdown".to_string(),
                format!("Optimize-VHD -Path \"{p}\" -Mode Full"),
                format!("diskpart (script: select vdisk file=\"{p}\" / attach vdisk readonly / compact vdisk / detach vdisk)"),
            ],
            requires_shutdown: true,
            note: "Shut down WSL2 before compacting VHDX with Hyper-V Optimize-VHD (or diskpart on Windows Home).".to_string(),
        },
        (VmDiskRuntime::DockerDesktop, _) => VmCompactionPlan {
            tool: "Docker Desktop / qemu-img".to_string(),
            commands: vec![
                "osascript -e 'quit app \"Docker\"'".to_string(),
                format!("qemu-img convert -O raw \"{p}\" \"{p}.compacted\" && mv \"{p}.compacted\" \"{p}\""),
            ],
            requires_shutdown: true,
            note: "Quit Docker Desktop before compacting Docker.raw or pruning unused images/volumes first.".to_string(),
        },
        (VmDiskRuntime::OrbStack, _) => VmCompactionPlan {
            tool: "orb / fstrim".to_string(),
            commands: vec![
                "orb stop".to_string(),
                "docker system prune -af".to_string(),
            ],
            requires_shutdown: true,
            note: "OrbStack dynamically shrinks its APFS sparse disk; prune unused container layers and stop OrbStack to settle extents.".to_string(),
        },
        (VmDiskRuntime::Colima, _) => {
            let instance = path
                .parent()
                .and_then(|d| d.file_name())
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "default".to_string());
            VmCompactionPlan {
                tool: "colima / qemu-img".to_string(),
                commands: vec![
                    format!("colima ssh --profile {instance} -- sudo fstrim -av"),
                    format!("colima stop --profile {instance}"),
                    format!("qemu-img convert -O qcow2 \"{p}\" \"{p}.compacted\" && mv \"{p}.compacted\" \"{p}\""),
                ],
                requires_shutdown: true,
                note: "Run fstrim inside the Colima VM, stop the profile, and compact the disk image with qemu-img.".to_string(),
            }
        }
        (VmDiskRuntime::Lima, _) => {
            let instance = path
                .parent()
                .and_then(|d| d.file_name())
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "default".to_string());
            VmCompactionPlan {
                tool: "limactl / qemu-img".to_string(),
                commands: vec![
                    format!("limactl shell {instance} sudo fstrim -av"),
                    format!("limactl stop {instance}"),
                    format!("qemu-img convert -O qcow2 \"{p}\" \"{p}.compacted\" && mv \"{p}.compacted\" \"{p}\""),
                ],
                requires_shutdown: true,
                note: "Trim free blocks inside the Lima instance, stop it, and compact diffdisk with qemu-img.".to_string(),
            }
        }
    }
}
