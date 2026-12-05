use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use broomie_analyzer::{
    BtrfsBalanceStatus, BtrfsMetadataAllocation, BtrfsVolumeAudit, format_btrfs_binary_bytes,
    parse_btrfs_balance_status, probe_btrfs_volume_audit,
};
use broomie_platform::{OsKind, PlatformProfile, PrivilegeLevel};

use super::{
    OptimizationAction, OptimizationCategory, OptimizationRecommendation, OptimizationRisk,
    OptimizationRule, OptimizationSeverity, OptimizationSummary, OptimizeContext, PROBE_TIMEOUT,
    SIXTY_FOUR_GIB, TEN_GIB, TWO_GIB, dir_size_bounded, elevation_if_user, format_gib, format_mib,
    has_in_path, probe_command_output,
};

const JOURNALD_THRESHOLD_BYTES: u64 = 500 * 1024 * 1024;

/// Parsed Btrfs mount entry from `/proc/mounts` lacking `discard=async`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtrfsMountInfo {
    pub device: String,
    pub mount_point: String,
    pub options: String,
}

/// Parsed dm-crypt / LUKS mapping missing discard / allow-discards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LuksDiscardFinding {
    pub mapper_name: String,
    pub source: String,
}

/// Byte-level allocation metrics parsed from `btrfs filesystem usage -b /`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtrfsUsageMetrics {
    pub device_size_bytes: u64,
    pub allocated_bytes: u64,
    pub unallocated_bytes: u64,
    pub used_bytes: u64,
}

/// Writable filesystem mount entry eligible for `fstrim`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscardableMountInfo {
    pub device: String,
    pub mount_point: String,
    pub fstype: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MountEntry {
    device: String,
    mount_point: String,
    fstype: String,
    options: String,
}

/// Block device discard capability read from `/sys/block/<dev>/queue/discard_max_bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockDiscardInfo {
    pub name: String,
    pub discard_max_bytes: u64,
}

fn unescape_proc_mounts(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && (b'0'..=b'3').contains(&bytes[i + 1])
            && (b'0'..=b'7').contains(&bytes[i + 2])
            && (b'0'..=b'7').contains(&bytes[i + 3])
        {
            let val =
                ((bytes[i + 1] - b'0') << 6) | ((bytes[i + 2] - b'0') << 3) | (bytes[i + 3] - b'0');
            decoded.push(val);
            i += 4;
            continue;
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(decoded)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn parse_proc_mounts(proc_mounts: &str) -> Vec<MountEntry> {
    let mut entries = Vec::new();
    for line in proc_mounts.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split_whitespace();
        let (Some(dev), Some(mp), Some(fstype), Some(options)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        entries.push(MountEntry {
            device: unescape_proc_mounts(dev),
            mount_point: unescape_proc_mounts(mp),
            fstype: fstype.to_string(),
            options: options.to_string(),
        });
    }
    entries
}

/// Parses `/proc/mounts` and returns writable `btrfs` mounts lacking `discard=async`.
pub fn parse_btrfs_mounts_missing_discard(proc_mounts: &str) -> Vec<BtrfsMountInfo> {
    parse_proc_mounts(proc_mounts)
        .into_iter()
        .filter(|m| m.fstype == "btrfs")
        .filter(|m| !m.options.split(',').any(|o| o == "ro"))
        .filter(|m| !m.options.split(',').any(|o| o == "discard=async"))
        .map(|m| BtrfsMountInfo {
            device: m.device,
            mount_point: m.mount_point,
            options: m.options,
        })
        .collect()
}

/// Parses `/proc/mounts` and returns writable `btrfs`/`ext4`/`xfs` mounts eligible for `fstrim`.
pub fn parse_discardable_mounts(proc_mounts: &str) -> Vec<DiscardableMountInfo> {
    parse_proc_mounts(proc_mounts)
        .into_iter()
        .filter(|m| matches!(m.fstype.as_str(), "btrfs" | "ext4" | "xfs"))
        .filter(|m| !m.options.split(',').any(|o| o == "ro"))
        .filter(|m| !m.mount_point.starts_with("/snap/"))
        .map(|m| DiscardableMountInfo {
            device: m.device,
            mount_point: m.mount_point,
            fstype: m.fstype,
        })
        .collect()
}

/// Parses `/proc/mounts`, `/proc/cmdline`, and optional `/etc/crypttab` for dm-crypt/LUKS mappings
/// missing `discard` / `allow-discards`.
pub fn parse_luks_missing_discard(
    proc_mounts: &str,
    proc_cmdline: &str,
    crypttab: Option<&str>,
) -> Vec<LuksDiscardFinding> {
    let mounts = parse_proc_mounts(proc_mounts);
    let mut mounted_mappers: HashSet<String> = HashSet::new();
    let mut has_dm_mount = false;
    for m in &mounts {
        if let Some(name) = m.device.strip_prefix("/dev/mapper/")
            && name != "control"
        {
            mounted_mappers.insert(name.to_string());
        }
        if m.device.starts_with("/dev/dm-") {
            has_dm_mount = true;
        }
    }

    let mut findings: Vec<LuksDiscardFinding> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    // 1. Inspect `/etc/crypttab` entries.
    if let Some(tab) = crypttab {
        for line in tab.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let mut cols = trimmed.split_whitespace();
            let Some(name) = cols.next() else {
                continue;
            };
            let _dev = cols.next();
            let _key = cols.next();
            let opts = cols.next().unwrap_or("");
            let opt_list: Vec<&str> = opts.split(',').map(str::trim).collect();
            let has_discard = opt_list
                .iter()
                .any(|&o| o == "discard" || o == "allow-discards");
            let is_relevant =
                mounted_mappers.is_empty() || mounted_mappers.contains(name) || has_dm_mount;
            if !has_discard && is_relevant && seen.insert(name.to_string()) {
                findings.push(LuksDiscardFinding {
                    mapper_name: name.to_string(),
                    source: "/etc/crypttab".to_string(),
                });
            }
        }
    }

    // 2. Inspect kernel command line (`cryptdevice=...` and `rd.luks.*`).
    let tokens: Vec<&str> = proc_cmdline.split_whitespace().collect();
    let rd_luks_opts: Vec<&str> = tokens
        .iter()
        .filter_map(|t| {
            t.strip_prefix("rd.luks.options=")
                .or_else(|| t.strip_prefix("luks.options="))
        })
        .collect();
    let global_rd_discard = rd_luks_opts.iter().any(|opt_val| {
        opt_val
            .split(',')
            .any(|seg| seg == "discard" || seg == "allow-discards" || seg.ends_with("=discard"))
    });

    for tok in &tokens {
        if let Some(val) = tok.strip_prefix("cryptdevice=") {
            // Format: <device>:<mapper>[:<options>]
            let mut parts = val.splitn(3, ':');
            let _dev = parts.next();
            if let Some(mapper) = parts.next().filter(|s| !s.is_empty()) {
                let opts = parts.next().unwrap_or("");
                let has_discard = opts
                    .split(',')
                    .any(|o| o == "allow-discards" || o == "discard");
                let is_relevant =
                    mounted_mappers.is_empty() || mounted_mappers.contains(mapper) || has_dm_mount;
                if !has_discard && is_relevant && seen.insert(mapper.to_string()) {
                    findings.push(LuksDiscardFinding {
                        mapper_name: mapper.to_string(),
                        source: "/proc/cmdline (cryptdevice)".to_string(),
                    });
                }
            }
        } else if let Some(val) = tok
            .strip_prefix("rd.luks.name=")
            .or_else(|| tok.strip_prefix("luks.name="))
        {
            // Format: <uuid>=<mapper>
            if let Some((uuid, mapper)) = val.split_once('=')
                && !mapper.is_empty()
            {
                let per_uuid_discard = rd_luks_opts.iter().any(|o| {
                    o.contains(uuid) && (o.contains("discard") || o.contains("allow-discards"))
                });
                let is_relevant =
                    mounted_mappers.is_empty() || mounted_mappers.contains(mapper) || has_dm_mount;
                if !global_rd_discard
                    && !per_uuid_discard
                    && is_relevant
                    && seen.insert(mapper.to_string())
                {
                    findings.push(LuksDiscardFinding {
                        mapper_name: mapper.to_string(),
                        source: "/proc/cmdline (rd.luks.name)".to_string(),
                    });
                }
            }
        } else if let Some(uuid) = tok
            .strip_prefix("rd.luks.uuid=")
            .or_else(|| tok.strip_prefix("luks.uuid="))
            && !uuid.is_empty()
            && findings.is_empty()
            && !global_rd_discard
            && (!mounted_mappers.is_empty() || has_dm_mount)
        {
            let name = format!("luks-{uuid}");
            if seen.insert(name.clone()) {
                findings.push(LuksDiscardFinding {
                    mapper_name: name,
                    source: "/proc/cmdline (rd.luks.uuid)".to_string(),
                });
            }
        }
    }

    findings
}

/// Detects a VM hypervisor name from DMI `product_name`, `sys_vendor`, and `systemd-detect-virt`
/// output strings. Returns `None` for bare-metal or `"none"`.
pub fn detect_vm_hypervisor_from_strings(
    product_name: Option<&str>,
    sys_vendor: Option<&str>,
    detect_virt_output: Option<&str>,
) -> Option<String> {
    let candidates = [product_name, sys_vendor, detect_virt_output];
    let combined = candidates
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();

    if combined.is_empty() {
        return None;
    }
    if combined.contains("proxmox") {
        return Some("Proxmox / QEMU-KVM".to_string());
    }
    if combined.contains("qemu")
        || combined.contains("kvm")
        || combined.contains("bochs")
        || combined.contains("standard pc (q35")
        || combined.contains("standard pc (i440fx")
    {
        return Some("QEMU/KVM".to_string());
    }
    if combined.contains("vmware") {
        return Some("VMware".to_string());
    }
    if combined.contains("virtualbox") || combined.contains("innotek") || combined.contains("vbox")
    {
        return Some("VirtualBox".to_string());
    }
    if combined.contains("hyper-v")
        || (combined.contains("microsoft") && combined.contains("virtual machine"))
        || combined.contains("microsoft-hv")
    {
        return Some("Hyper-V".to_string());
    }
    if combined.contains("xen") {
        return Some("Xen".to_string());
    }
    if combined.contains("bhyve") {
        return Some("bhyve".to_string());
    }
    None
}

/// Parses byte counts from the `Overall:` section of `btrfs filesystem usage -b <mount>`.
pub fn parse_btrfs_usage_bytes(output: &str) -> Option<BtrfsUsageMetrics> {
    let mut in_overall = false;
    let mut device_size_bytes = None;
    let mut allocated_bytes = None;
    let mut unallocated_bytes = None;
    let mut used_bytes = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if in_overall && device_size_bytes.is_some() {
                break;
            }
            continue;
        }
        if trimmed == "Overall:" {
            in_overall = true;
            continue;
        }
        if !in_overall {
            continue;
        }
        if !line.starts_with(char::is_whitespace) {
            break;
        }
        if let Some((key, val)) = trimmed.split_once(':') {
            let parsed = parse_leading_u64(val);
            match key.trim() {
                "Device size" => device_size_bytes = parsed,
                "Device allocated" => allocated_bytes = parsed,
                "Device unallocated" => unallocated_bytes = parsed,
                "Used" => used_bytes = parsed,
                _ => {}
            }
        }
    }

    let device_size_bytes = device_size_bytes?;
    let allocated_bytes = allocated_bytes?;
    let used_bytes = used_bytes?;
    let unallocated_bytes =
        unallocated_bytes.unwrap_or_else(|| device_size_bytes.saturating_sub(allocated_bytes));

    Some(BtrfsUsageMetrics {
        device_size_bytes,
        allocated_bytes,
        unallocated_bytes,
        used_bytes,
    })
}

fn parse_leading_u64(raw: &str) -> Option<u64> {
    let token = raw.split_whitespace().next()?;
    let digits = token.trim_end_matches(['B', 'b']);
    digits.parse::<u64>().ok()
}

/// Returns `true` when [`BtrfsUsageMetrics`] indicate low unallocated space or severe chunk overhead.
pub fn should_recommend_btrfs_balance(metrics: &BtrfsUsageMetrics) -> bool {
    if metrics.device_size_bytes == 0 {
        return false;
    }
    let unallocated_ratio = metrics.unallocated_bytes as f64 / metrics.device_size_bytes as f64;
    let unused_allocated = metrics.allocated_bytes.saturating_sub(metrics.used_bytes);
    let overhead_ratio = if metrics.allocated_bytes > 0 {
        unused_allocated as f64 / metrics.allocated_bytes as f64
    } else {
        0.0
    };

    unallocated_ratio < 0.15
        || metrics.unallocated_bytes < TEN_GIB
        || (unused_allocated >= SIXTY_FOUR_GIB && overhead_ratio >= 0.20)
}

/// Returns `true` if any systemd journald config content specifies an active `SystemMaxUse=` cap.
pub fn has_journald_size_cap<S: AsRef<str>>(configs: &[S]) -> bool {
    for cfg in configs {
        let mut in_journal_or_root = true;
        for line in cfg.as_ref().lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                in_journal_or_root = trimmed.eq_ignore_ascii_case("[Journal]");
                continue;
            }
            if !in_journal_or_root {
                continue;
            }
            if let Some((key, raw_val)) = trimmed.split_once('=')
                && key.trim().eq_ignore_ascii_case("SystemMaxUse")
            {
                let val = raw_val
                    .split(['#', ';'])
                    .next()
                    .map(str::trim)
                    .unwrap_or("");
                if !val.is_empty() {
                    return true;
                }
            }
        }
    }
    false
}

/// Parses `systemctl is-enabled fstrim.timer` stdout, returning `true` if it should be enabled.
pub fn parse_fstrim_timer_needs_enable(status_output: &str) -> bool {
    matches!(status_output.trim(), "disabled" | "indirect")
}

/// Parses `systemctl --failed --no-legend` (or `--user --failed --no-legend`) output into failed
/// unit names.
pub fn parse_failed_systemd_units(output: &str) -> Vec<String> {
    let mut units = Vec::new();
    let mut seen = HashSet::new();
    for raw_line in output.lines() {
        let trimmed = raw_line
            .trim()
            .trim_start_matches(['●', '*', '×', ' '])
            .trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(first) = trimmed.split_whitespace().next() else {
            continue;
        };
        if first.eq_ignore_ascii_case("UNIT")
            || first == "0"
            || !first.contains('.')
            || first.ends_with('.')
        {
            continue;
        }
        if seen.insert(first.to_string()) {
            units.push(first.to_string());
        }
    }
    units
}

fn split_desktop_exec_first_token(raw: &str) -> Option<String> {
    let s = raw.trim_start();
    if s.is_empty() {
        return None;
    }
    let mut chars = s.chars().peekable();
    let mut tokens: Vec<String> = Vec::new();

    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        let mut tok = String::new();
        if ch == '"' || ch == '\'' {
            let quote = ch;
            chars.next();
            while let Some(c) = chars.next() {
                if c == '\\' && quote == '"' {
                    if let Some(next_c) = chars.next() {
                        tok.push(next_c);
                    }
                } else if c == quote {
                    break;
                } else {
                    tok.push(c);
                }
            }
        } else {
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() {
                    break;
                }
                chars.next();
                if c == '\\' {
                    if let Some(next_c) = chars.next() {
                        tok.push(next_c);
                    }
                } else {
                    tok.push(c);
                }
            }
        }
        if !tok.is_empty() {
            tokens.push(tok);
        }
        if tokens.len() >= 8 {
            break;
        }
    }

    let first = tokens.first()?;
    if first == "env" || first.ends_with("/env") {
        for tok in tokens.iter().skip(1) {
            if tok.starts_with('-') || tok.contains('=') {
                continue;
            }
            return Some(tok.clone());
        }
    }
    Some(first.clone())
}

/// Extracts the target executable from the `[Desktop Entry]` `Exec=` field of a `.desktop` file.
///
/// Handles quoted paths and `env VAR=... /path/to/bin` prefixes; ignores `Hidden=true` /
/// `NoDisplay=true` entries or non-`[Desktop Entry]` sections.
pub fn parse_desktop_exec_binary(desktop_content: &str) -> Option<String> {
    let mut in_desktop_entry = true;
    let mut hidden = false;
    let mut exec_raw: Option<String> = None;

    for raw_line in desktop_content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        if let Some((key, val)) = line.split_once('=') {
            let k = key.trim();
            let v = val.trim();
            if k == "Exec" && exec_raw.is_none() {
                exec_raw = Some(v.to_string());
            } else if (k == "Hidden" || k == "NoDisplay") && v.eq_ignore_ascii_case("true") {
                hidden = true;
            }
        }
    }

    if hidden {
        return None;
    }
    exec_raw.as_deref().and_then(split_desktop_exec_first_token)
}

fn read_block_discard_info() -> Vec<BlockDiscardInfo> {
    let Ok(entries) = std::fs::read_dir("/sys/block") else {
        return Vec::new();
    };
    let mut devices = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("loop") || name.starts_with("ram") || name.starts_with("zram") {
            continue;
        }
        let discard_path = entry.path().join("queue/discard_max_bytes");
        if let Ok(raw) = std::fs::read_to_string(discard_path)
            && let Ok(discard_max_bytes) = raw.trim().parse::<u64>()
        {
            devices.push(BlockDiscardInfo {
                name,
                discard_max_bytes,
            });
        }
    }
    devices.sort_by(|a, b| a.name.cmp(&b.name));
    devices
}

fn detect_vm_hypervisor() -> Option<String> {
    let product_name = std::fs::read_to_string("/sys/class/dmi/id/product_name").ok();
    let sys_vendor = std::fs::read_to_string("/sys/class/dmi/id/sys_vendor").ok();
    let detect_virt = if has_in_path("systemd-detect-virt") {
        probe_command_output("systemd-detect-virt", &[], Duration::from_secs(2))
            .map(|(_, out, _)| out)
    } else {
        None
    };
    detect_vm_hypervisor_from_strings(
        product_name.as_deref(),
        sys_vendor.as_deref(),
        detect_virt.as_deref(),
    )
}

pub(super) struct FstrimTimerRule;

impl OptimizationRule for FstrimTimerRule {
    fn id(&self) -> &'static str {
        "opt.storage.fstrim_timer"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Linux(_))
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("systemctl") {
            return Vec::new();
        }
        let discard_devs: Vec<BlockDiscardInfo> = read_block_discard_info()
            .into_iter()
            .filter(|d| d.discard_max_bytes > 0)
            .collect();
        if discard_devs.is_empty() {
            return Vec::new();
        }
        let Some((enabled_ok, stdout, stderr)) =
            probe_command_output("systemctl", &["is-enabled", "fstrim.timer"], PROBE_TIMEOUT)
        else {
            return Vec::new();
        };
        if enabled_ok || !parse_fstrim_timer_needs_enable(&stdout) {
            return Vec::new();
        }
        if stderr.contains("not been booted with systemd") {
            return Vec::new();
        }

        let mut evidence: Vec<String> = discard_devs
            .iter()
            .take(6)
            .map(|d| {
                format!(
                    "/sys/block/{}/queue/discard_max_bytes = {} bytes",
                    d.name, d.discard_max_bytes
                )
            })
            .collect();
        evidence.push(format!(
            "systemctl is-enabled fstrim.timer -> {}",
            stdout.trim()
        ));

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Enable Periodic Weekly TRIM (fstrim.timer)".to_string(),
            category: OptimizationCategory::Storage,
            severity: OptimizationSeverity::Warning,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: "Discard-capable block devices are present, but systemd's weekly fstrim.timer is disabled.".to_string(),
                evidence,
                why_it_matters: "Without periodic TRIM, SSDs and thin-provisioned VM storage cannot reclaim deleted blocks, leading to write amplification and thin-pool exhaustion.".to_string(),
                expected_outcome: "Enables and starts fstrim.timer so unused blocks are automatically reclaimed once per week.".to_string(),
                rollback_note: Some("Disable anytime with: sudo systemctl disable --now fstrim.timer".to_string()),
            },
            action: OptimizationAction::Command {
                program: "systemctl".to_string(),
                args: vec![
                    "enable".to_string(),
                    "--now".to_string(),
                    "fstrim.timer".to_string(),
                ],
                requires_elevation: elevation_if_user(
                    ctx.profile,
                    "systemctl",
                    &["enable", "--now", "fstrim.timer"],
                    "Enable and start weekly fstrim.timer",
                ),
            },
            reversible: true,
        }]
    }
}

/// Builds the `opt.storage.fstrim_now` recommendation for Linux hosts with discard-capable
/// block devices and eligible mounted filesystems (`btrfs`/`ext4`/`xfs`).
///
/// Always surfaces an on-demand `fstrim -av` action even when `fstrim.timer` is already active,
/// using `Info` severity when the weekly timer is active and `Warning` when it is inactive.
pub fn build_fstrim_now_recommendation(
    profile: &PlatformProfile,
    mounts: &[DiscardableMountInfo],
    discard_devs: &[BlockDiscardInfo],
    timer_active: bool,
    hypervisor: Option<&str>,
) -> Option<OptimizationRecommendation> {
    if !matches!(profile.os, OsKind::Linux(_)) || mounts.is_empty() {
        return None;
    }
    let active_discard_devs: Vec<&BlockDiscardInfo> = discard_devs
        .iter()
        .filter(|d| d.discard_max_bytes > 0)
        .collect();
    if active_discard_devs.is_empty() {
        return None;
    }

    let mut evidence: Vec<String> = mounts
        .iter()
        .take(5)
        .map(|m| format!("Mounted {}: {} ({})", m.fstype, m.mount_point, m.device))
        .collect();
    evidence.extend(active_discard_devs.iter().take(4).map(|d| {
        format!(
            "Discard-capable device /dev/{} ({} B)",
            d.name, d.discard_max_bytes
        )
    }));
    if let Some(hv) = hypervisor {
        evidence.push(format!("VM guest environment detected: {hv}"));
    }
    if timer_active {
        evidence.push("fstrim.timer is active (weekly periodic TRIM enabled)".to_string());
    } else {
        evidence.push("fstrim.timer is currently inactive".to_string());
    }

    let (severity, root_cause, why_it_matters) = if timer_active {
        let root_cause = if let Some(hv) = hypervisor {
            format!(
                "Weekly periodic TRIM (fstrim.timer) is active inside {hv} VM guest; on-demand TRIM is available to immediately reclaim blocks freed by recent cleanups."
            )
        } else {
            "Weekly periodic TRIM (fstrim.timer) is active; on-demand TRIM is available to immediately reclaim storage blocks freed by recent cleanups."
                .to_string()
        };
        (
            OptimizationSeverity::Info,
            root_cause,
            "Even when weekly fstrim.timer is active, running fstrim -av now immediately reclaims blocks freed by recent cache, container, or large-file cleanups without waiting for the next weekly timer."
                .to_string(),
        )
    } else {
        let root_cause = if let Some(hv) = hypervisor {
            format!(
                "Discard-capable mounted filesystems (btrfs/ext4/xfs) inside {hv} VM guest do not have an active periodic TRIM schedule."
            )
        } else {
            "Discard-capable mounted filesystems (btrfs/ext4/xfs) do not have an active periodic TRIM schedule."
                .to_string()
        };
        (
            OptimizationSeverity::Warning,
            root_cause,
            "Deleted files leave stale blocks allocated on SSD flash translation layers and hypervisor thin pools until TRIM/UNMAP notifies the underlying storage."
                .to_string(),
        )
    };

    Some(OptimizationRecommendation {
        id: "opt.storage.fstrim_now".to_string(),
        title: "Reclaim Unused Storage Blocks Now (fstrim -av)".to_string(),
        category: OptimizationCategory::Storage,
        severity,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause,
            evidence,
            why_it_matters,
            expected_outcome: "Runs fstrim -av across all supported filesystems to immediately free unused blocks back to the SSD or hypervisor thin pool.".to_string(),
            rollback_note: Some("Safe and non-destructive to live files; only informs storage controllers which free blocks are no longer in use.".to_string()),
        },
        action: OptimizationAction::Command {
            program: "fstrim".to_string(),
            args: vec!["-av".to_string()],
            requires_elevation: elevation_if_user(
                profile,
                "fstrim",
                &["-av"],
                "Run fstrim -av to reclaim unused blocks",
            ),
        },
        reversible: false,
    })
}

pub(super) struct FstrimNowRule;

impl OptimizationRule for FstrimNowRule {
    fn id(&self) -> &'static str {
        "opt.storage.fstrim_now"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Linux(_))
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("fstrim") {
            return Vec::new();
        }
        let discard_devs: Vec<BlockDiscardInfo> = read_block_discard_info()
            .into_iter()
            .filter(|d| d.discard_max_bytes > 0)
            .collect();
        if discard_devs.is_empty() {
            return Vec::new();
        }
        let Ok(proc_mounts) = std::fs::read_to_string("/proc/mounts") else {
            return Vec::new();
        };
        let mounts = parse_discardable_mounts(&proc_mounts);
        if mounts.is_empty() {
            return Vec::new();
        }

        let timer_active = has_in_path("systemctl")
            && probe_command_output("systemctl", &["is-active", "fstrim.timer"], PROBE_TIMEOUT)
                .is_some_and(|(ok, out, _)| ok && out.trim() == "active");
        let hypervisor = detect_vm_hypervisor();

        build_fstrim_now_recommendation(
            ctx.profile,
            &mounts,
            &discard_devs,
            timer_active,
            hypervisor.as_deref(),
        )
        .into_iter()
        .collect()
    }
}

pub(super) struct BtrfsDiscardRule;

impl OptimizationRule for BtrfsDiscardRule {
    fn id(&self) -> &'static str {
        "opt.storage.btrfs_discard"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Linux(_))
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let Ok(proc_mounts) = std::fs::read_to_string("/proc/mounts") else {
            return Vec::new();
        };
        let missing = parse_btrfs_mounts_missing_discard(&proc_mounts);
        if missing.is_empty() {
            return Vec::new();
        }

        // Group subvolume mounts by underlying device so one Btrfs filesystem yields one action.
        let mut by_device: HashMap<String, Vec<BtrfsMountInfo>> = HashMap::new();
        for entry in missing {
            by_device
                .entry(entry.device.clone())
                .or_default()
                .push(entry);
        }

        let mut devices: Vec<(String, Vec<BtrfsMountInfo>)> = by_device.into_iter().collect();
        devices.sort_by(|a, b| a.0.cmp(&b.0));

        let block_devs = read_block_discard_info();

        let mut recs = Vec::new();
        for (idx, (device, mut entries)) in devices.into_iter().enumerate() {
            if !block_devs.is_empty() && !backing_device_supports_discard(&device, &block_devs) {
                continue;
            }
            entries.sort_by(|a, b| {
                let a_is_root = a.mount_point == "/";
                let b_is_root = b.mount_point == "/";
                b_is_root
                    .cmp(&a_is_root)
                    .then_with(|| a.mount_point.len().cmp(&b.mount_point.len()))
                    .then_with(|| a.mount_point.cmp(&b.mount_point))
            });
            let primary = &entries[0];
            let mp = primary.mount_point.clone();
            let id = if idx == 0 {
                self.id().to_string()
            } else {
                format!("{}:{}", self.id(), mp)
            };
            let evidence: Vec<String> = entries
                .iter()
                .take(5)
                .map(|e| {
                    format!(
                        "{} mounted on {} (options: {})",
                        e.device, e.mount_point, e.options
                    )
                })
                .collect();

            recs.push(OptimizationRecommendation {
                id,
                title: format!("Enable Async Discard on Btrfs ({mp})"),
                category: OptimizationCategory::Filesystem,
                severity: OptimizationSeverity::Warning,
                risk: OptimizationRisk::Moderate,
                summary: OptimizationSummary {
                    root_cause: format!("Btrfs filesystem on {device} ({mp}) is mounted without discard=async."),
                    evidence,
                    why_it_matters: "Without discard=async, freed Btrfs extents wait until a manual or weekly fstrim, allowing SSD/thin-pool usage to remain elevated after large deletions.".to_string(),
                    expected_outcome: format!(
                        "Remounts {mp} with discard=async immediately; add `discard=async` to /etc/fstab mount options to persist across reboots."
                    ),
                    rollback_note: Some(format!(
                        "Revert live mount with: sudo mount -o remount,nodiscard {mp}"
                    )),
                },
                action: OptimizationAction::Command {
                    program: "mount".to_string(),
                    args: vec![
                        "-o".to_string(),
                        "remount,discard=async".to_string(),
                        mp.clone(),
                    ],
                    requires_elevation: elevation_if_user(
                        ctx.profile,
                        "mount",
                        &["-o", "remount,discard=async", &mp],
                        &format!("Remount {mp} with Btrfs discard=async"),
                    ),
                },
                reversible: true,
            });
        }
        recs
    }
}

pub(super) struct LuksDiscardRule;

impl OptimizationRule for LuksDiscardRule {
    fn id(&self) -> &'static str {
        "opt.storage.luks_discard"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Linux(_))
    }

    fn inspect(&self, _ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let Ok(proc_mounts) = std::fs::read_to_string("/proc/mounts") else {
            return Vec::new();
        };
        let proc_cmdline = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
        let crypttab = std::fs::read_to_string("/etc/crypttab").ok();

        let mut findings =
            parse_luks_missing_discard(&proc_mounts, &proc_cmdline, crypttab.as_deref());

        // Also inspect sysfs dm-crypt devices directly when physical storage supports discard.
        let physical_discard = read_block_discard_info()
            .into_iter()
            .any(|d| !d.name.starts_with("dm-") && d.discard_max_bytes > 0);
        if physical_discard && let Ok(entries) = std::fs::read_dir("/sys/block") {
            let mut seen_names: HashSet<String> =
                findings.iter().map(|f| f.mapper_name.clone()).collect();
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !name.starts_with("dm-") {
                    continue;
                }
                let dm_uuid =
                    std::fs::read_to_string(entry.path().join("dm/uuid")).unwrap_or_default();
                if !dm_uuid.trim().starts_with("CRYPT-") {
                    continue;
                }
                let discard_max =
                    std::fs::read_to_string(entry.path().join("queue/discard_max_bytes"))
                        .ok()
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .unwrap_or(0);
                if discard_max == 0 {
                    let mapper_name = std::fs::read_to_string(entry.path().join("dm/name"))
                        .map(|s| s.trim().to_string())
                        .ok()
                        .filter(|s| !s.is_empty())
                        .unwrap_or(name.clone());
                    if seen_names.insert(mapper_name.clone()) {
                        findings.push(LuksDiscardFinding {
                            mapper_name,
                            source: format!("/sys/block/{name}/queue/discard_max_bytes = 0"),
                        });
                    }
                }
            }
        }

        if findings.is_empty() {
            return Vec::new();
        }

        let evidence: Vec<String> = findings
            .iter()
            .map(|f| {
                format!(
                    "LUKS/dm-crypt mapping `{}` lacks discard ({})",
                    f.mapper_name, f.source
                )
            })
            .collect();

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Enable Discard Pass-Through on LUKS / dm-crypt Volumes".to_string(),
            category: OptimizationCategory::Storage,
            severity: OptimizationSeverity::Warning,
            risk: OptimizationRisk::Caution,
            summary: OptimizationSummary {
                root_cause: "Active dm-crypt / LUKS encrypted volume(s) do not have allow-discards / discard enabled.".to_string(),
                evidence,
                why_it_matters: "By default dm-crypt blocks TRIM/discard commands, preventing fstrim and discard=async from freeing blocks on underlying SSDs or VM thin pools. Security trade-off: enabling discards can reveal which encrypted sectors are unallocated.".to_string(),
                expected_outcome: "After updating crypttab or kernel boot parameters and rebuilding initramfs, TRIM commands pass through dm-crypt to the physical/virtual disk.".to_string(),
                rollback_note: Some("Remove `discard` / `:allow-discards`, regenerate initramfs, and reboot to block TRIM pass-through again.".to_string()),
            },
            action: OptimizationAction::Advisory {
                manual_steps: vec![
                    "For root volumes in /etc/default/grub or systemd-boot cmdline: append `:allow-discards` to `cryptdevice=UUID=<id>:<name>:allow-discards` (mkinitcpio) or add `rd.luks.options=discard` (systemd initrd).".to_string(),
                    "For secondary volumes in /etc/crypttab: add `discard` to the 4th (options) column.".to_string(),
                    "Optionally persist on LUKS2 header: `sudo cryptsetup refresh --allow-discards --persistent <mapper_name>`.".to_string(),
                    "Rebuild initramfs (`sudo mkinitcpio -P`, `sudo update-initramfs -u`, or `sudo dracut --regenerate-all --force`) and reboot.".to_string(),
                ],
                docs_hint: Some("Bootloader and crypttab edits are NEVER auto-applied by broomie. Note security trade-off: TRIM leaks block allocation map metadata.".to_string()),
            },
            reversible: true,
        }]
    }
}

pub(super) struct VmDiscardAdvisoryRule;

impl OptimizationRule for VmDiscardAdvisoryRule {
    fn id(&self) -> &'static str {
        "opt.storage.vm_discard_advisory"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Linux(_))
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if ctx.profile.is_container {
            return Vec::new();
        }
        let Some(hypervisor) = detect_vm_hypervisor() else {
            return Vec::new();
        };
        let block_devs = read_block_discard_info();
        evaluate_vm_discard_advisory(&hypervisor, &block_devs)
            .into_iter()
            .collect()
    }
}

fn is_partition_of(dev_name: &str, parent_name: &str) -> bool {
    let Some(suffix) = dev_name.strip_prefix(parent_name) else {
        return false;
    };
    if suffix.is_empty() {
        return true;
    }
    if parent_name
        .chars()
        .last()
        .is_some_and(|c| c.is_ascii_digit())
    {
        let Some(part_num) = suffix.strip_prefix('p') else {
            return false;
        };
        !part_num.is_empty() && part_num.bytes().all(|b| b.is_ascii_digit())
    } else {
        suffix.bytes().all(|b| b.is_ascii_digit())
    }
}

pub(super) fn backing_device_supports_discard(
    device: &str,
    block_devs: &[BlockDiscardInfo],
) -> bool {
    if block_devs.is_empty() {
        return true;
    }
    let resolved = std::fs::canonicalize(device)
        .ok()
        .unwrap_or_else(|| PathBuf::from(device));
    let dev_name = resolved
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(device);

    if let Some(matched) = block_devs
        .iter()
        .find(|d| d.name == dev_name || is_partition_of(dev_name, &d.name))
    {
        return matched.discard_max_bytes > 0;
    }

    // Fallback when `/proc/mounts` device name cannot be mapped directly (e.g. `UUID=...`):
    // allow only if at least one non-optical block device advertises discard capability.
    block_devs
        .iter()
        .any(|d| !d.name.starts_with("sr") && d.discard_max_bytes > 0)
}

pub(super) fn evaluate_vm_discard_advisory(
    hypervisor: &str,
    block_devs: &[BlockDiscardInfo],
) -> Option<OptimizationRecommendation> {
    let non_optical: Vec<&BlockDiscardInfo> = block_devs
        .iter()
        .filter(|d| !d.name.starts_with("sr"))
        .collect();
    if non_optical.is_empty() {
        return None;
    }

    let missing_discard_devs: Vec<&BlockDiscardInfo> = non_optical
        .iter()
        .copied()
        .filter(|d| d.discard_max_bytes == 0)
        .collect();

    let mut evidence: Vec<String> = vec![format!("Hypervisor detected: {hypervisor}")];
    for dev in &non_optical {
        evidence.push(format!(
            "Disk /dev/{}: discard_max_bytes = {} bytes",
            dev.name, dev.discard_max_bytes
        ));
    }

    let severity = if missing_discard_devs.is_empty() {
        OptimizationSeverity::Info
    } else {
        OptimizationSeverity::Critical
    };
    let root_cause = if missing_discard_devs.len() == non_optical.len() {
        format!(
            "Running inside a {hypervisor} VM guest where all virtual disks report `discard_max_bytes = 0` (discard/UNMAP disabled at the virtual controller)."
        )
    } else if !missing_discard_devs.is_empty() {
        format!(
            "Running inside a {hypervisor} VM guest with {} virtual disk(s) lacking discard/UNMAP support (`discard_max_bytes = 0`).",
            missing_discard_devs.len()
        )
    } else {
        format!("Running inside a {hypervisor} VM guest with discard-capable virtual disks.")
    };

    Some(OptimizationRecommendation {
        id: "opt.storage.vm_discard_advisory".to_string(),
        title: format!("Verify Thin-Pool Discard Chain in {hypervisor} Guest"),
        category: OptimizationCategory::Virtualization,
        severity,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause,
            evidence,
            why_it_matters: "Virtual disk space reclamation requires the full chain: guest discard (fstrim/discard=async) -> hypervisor virtual controller (discard=on / unmap) -> host thin pool. Missing discard on ANY virtual disk (e.g. scsi0/scsi1) or resizing virtual disks when the host pool is full can trigger guest `io-error` pauses.".to_string(),
            expected_outcome: "Host hypervisor thin pool accurately reclaims deleted guest blocks across all attached root and secondary virtual disks.".to_string(),
            rollback_note: Some("Read-only advisory; verify settings in your hypervisor management UI before modifying host storage.".to_string()),
        },
        action: OptimizationAction::Advisory {
            manual_steps: vec![
                "Verify the end-to-end chain: guest (`fstrim -av` / `discard=async`) -> hypervisor (`discard=on` / `unmap` on VirtIO SCSI) -> host thin pool (LVM-thin / ZFS / Ceph).".to_string(),
                "Check ALL virtual disks attached to this VM — both the root disk (e.g. `scsi0`) and every secondary data disk (e.g. `scsi1` / `virtio1`).".to_string(),
                "In Proxmox/QEMU, enable `Discard` (`discard=on`) and `SSD emulation` on VirtIO SCSI disks in VM Hardware settings, then run `sudo fstrim -av` inside the guest.".to_string(),
                "CRITICAL: Do NOT resize or grow virtual disks while the host backing thin pool is full or showing `io-error`; reclaim/free host pool space first.".to_string(),
            ],
            docs_hint: Some("Hypervisor settings live on the host and cannot be modified from inside the guest.".to_string()),
        },
        reversible: true,
    })
}

/// Evaluates whether a Btrfs root filesystem with Snapper or `/.snapshots` may be pinning
/// deleted file extents across snapshots (`opt.storage.btrfs_snapshots`, strictly `Advisory`).
pub fn evaluate_btrfs_snapshot_advisory(
    root_is_btrfs: bool,
    has_snapper_or_snapshots: bool,
    snapshot_count: Option<usize>,
) -> Option<OptimizationRecommendation> {
    evaluate_btrfs_snapshot_advisory_with_audit(
        root_is_btrfs,
        has_snapper_or_snapshots,
        snapshot_count,
        None,
    )
}

/// Rich variant of [`evaluate_btrfs_snapshot_advisory`] incorporating parsed `/etc/snapper/configs/*`
/// and non-root permission state without failing or spamming errors.
pub fn evaluate_btrfs_snapshot_advisory_with_audit(
    root_is_btrfs: bool,
    has_snapper_or_snapshots: bool,
    snapshot_count: Option<usize>,
    audit: Option<&BtrfsVolumeAudit>,
) -> Option<OptimizationRecommendation> {
    if !root_is_btrfs || !has_snapper_or_snapshots {
        return None;
    }

    let mut evidence = vec![
        "Root filesystem (/) is mounted as Btrfs".to_string(),
        "Snapper tool, /etc/snapper/configs, or /.snapshots subvolume directory detected"
            .to_string(),
    ];
    if let Some(count) = snapshot_count {
        evidence.push(format!(
            "Detected {count} accessible snapshot entries under /.snapshots"
        ));
    }
    if let Some(audit) = audit {
        for cfg in audit.snapper_configs.iter().take(4) {
            let limit = cfg.number_limit.as_deref().unwrap_or("default");
            let timeline = if cfg.timeline_create { "yes" } else { "no" };
            evidence.push(format!(
                "Snapper config `{}`: subvolume={}, NUMBER_LIMIT={limit}, TIMELINE_CREATE={timeline}",
                cfg.name,
                cfg.subvolume.display()
            ));
        }
        if audit.root_required_for_snapshots && snapshot_count.is_none() {
            evidence.push(
                "Non-root user cannot read /.snapshots or list Btrfs subvolumes directly; inspect manually with sudo."
                    .to_string(),
            );
        }
        if let Some(meta) = &audit.metadata {
            evidence.push(format!(
                "Metadata ({}): {} used / {} allocated ({:.1}%)",
                meta.profile_label,
                format_btrfs_binary_bytes(meta.bytes_used),
                format_btrfs_binary_bytes(meta.total_bytes),
                meta.usage_percent(),
            ));
        }
    }

    let manual_steps = if let Some(audit) = audit
        && !audit.cli_hints.is_empty()
    {
        let mut steps = audit.cli_hints.clone();
        steps.push(
            "If old snapshots are pinning freed space, prune only obsolete numbered snapshots manually with `sudo snapper -c root delete <id1>-<id2>` (never delete current/bootable snapshots)."
                .to_string(),
        );
        steps
    } else {
        vec![
            "List Snapper snapshots read-only: `sudo snapper -c root list`".to_string(),
            "List all Btrfs subvolumes/snapshots read-only: `sudo btrfs subvolume list /`"
                .to_string(),
            "Inspect real Btrfs chunk & unallocated usage read-only: `sudo btrfs filesystem usage -h /`"
                .to_string(),
            "If old snapshots are pinning freed space, prune only obsolete numbered snapshots manually with `sudo snapper -c root delete <id1>-<id2>` (never delete current/bootable snapshots)."
                .to_string(),
        ]
    };

    Some(OptimizationRecommendation {
        id: "opt.storage.btrfs_snapshots".to_string(),
        title: "Inspect Btrfs / Snapper Snapshots Pinning Freed Disk Space".to_string(),
        category: OptimizationCategory::Storage,
        severity: OptimizationSeverity::Warning,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: "Btrfs Copy-on-Write snapshots (Snapper / /.snapshots) retain references to deleted file extents until older snapshots are pruned.".to_string(),
            evidence,
            why_it_matters: "After cleaning caches, containers, or build artifacts, physical Btrfs usage can stay high because existing snapshots still pin the old extents—preventing space reclamation and fstrim/thin-pool shrinkage.".to_string(),
            expected_outcome: "Reviewing and pruning unneeded old snapshots releases pinned extents so Btrfs space and downstream TRIM/discard actually reclaim physical storage.".to_string(),
            rollback_note: Some("Read-only advisory: broomie NEVER deletes Btrfs or Snapper snapshots automatically. Always keep at least one known-good recent snapshot before pruning.".to_string()),
        },
        action: OptimizationAction::Advisory {
            manual_steps,
            docs_hint: Some("Strictly advisory: snapshot pruning is left to the user to protect system rollback points.".to_string()),
        },
        reversible: true,
    })
}

pub(super) struct BtrfsSnapshotsAdvisoryRule;

impl OptimizationRule for BtrfsSnapshotsAdvisoryRule {
    fn id(&self) -> &'static str {
        "opt.storage.btrfs_snapshots"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Linux(_))
    }

    fn inspect(&self, _ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let Ok(proc_mounts) = std::fs::read_to_string("/proc/mounts") else {
            return Vec::new();
        };
        let root_is_btrfs = parse_proc_mounts(&proc_mounts)
            .into_iter()
            .any(|m| m.mount_point == "/" && m.fstype == "btrfs");
        if !root_is_btrfs {
            return Vec::new();
        }

        let audit = probe_btrfs_volume_audit(Some(Path::new("/")));
        let snapshots_dir = Path::new("/.snapshots");
        let has_configs = audit
            .as_ref()
            .is_some_and(|a| !a.snapper_configs.is_empty());
        let has_snapper_or_snapshots =
            has_in_path("snapper") || snapshots_dir.exists() || has_configs;
        if !has_snapper_or_snapshots {
            return Vec::new();
        }

        let snapshot_count = audit
            .as_ref()
            .and_then(|a| a.accessible_snapshot_count)
            .or_else(|| {
                std::fs::read_dir(snapshots_dir).ok().map(|entries| {
                    entries
                        .flatten()
                        .filter(|e| {
                            e.file_name()
                                .to_str()
                                .is_some_and(|n| n.chars().all(|c| c.is_ascii_digit()))
                        })
                        .count()
                })
            });

        evaluate_btrfs_snapshot_advisory_with_audit(
            root_is_btrfs,
            has_snapper_or_snapshots,
            snapshot_count,
            audit.as_ref(),
        )
        .into_iter()
        .collect()
    }
}

pub(super) struct BtrfsHealthRule;

impl OptimizationRule for BtrfsHealthRule {
    fn id(&self) -> &'static str {
        "opt.storage.btrfs_health"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Linux(_))
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("btrfs") {
            return Vec::new();
        }
        let Ok(proc_mounts) = std::fs::read_to_string("/proc/mounts") else {
            return Vec::new();
        };
        let root_is_btrfs = parse_proc_mounts(&proc_mounts)
            .into_iter()
            .any(|m| m.mount_point == "/" && m.fstype == "btrfs");
        if !root_is_btrfs {
            return Vec::new();
        }

        let Some((ok, stdout, _)) =
            probe_command_output("btrfs", &["filesystem", "usage", "-b", "/"], PROBE_TIMEOUT)
        else {
            return Vec::new();
        };
        if !ok {
            return Vec::new();
        }
        let Some(metrics) = parse_btrfs_usage_bytes(&stdout) else {
            return Vec::new();
        };
        if !should_recommend_btrfs_balance(&metrics) {
            return Vec::new();
        }

        let unused_allocated = metrics.allocated_bytes.saturating_sub(metrics.used_bytes);
        let unalloc_pct = if metrics.device_size_bytes > 0 {
            (metrics.unallocated_bytes as f64 / metrics.device_size_bytes as f64) * 100.0
        } else {
            0.0
        };
        let overhead_pct = if metrics.allocated_bytes > 0 {
            (unused_allocated as f64 / metrics.allocated_bytes as f64) * 100.0
        } else {
            0.0
        };
        let severity = if unalloc_pct < 5.0 || metrics.unallocated_bytes < TWO_GIB {
            OptimizationSeverity::Critical
        } else {
            OptimizationSeverity::Warning
        };

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Balance Fragmented Btrfs Chunk Allocations (/)".to_string(),
            category: OptimizationCategory::Filesystem,
            severity,
            risk: OptimizationRisk::Caution,
            summary: OptimizationSummary {
                root_cause: "Btrfs root filesystem has low unallocated device space or high allocated-vs-used chunk overhead.".to_string(),
                evidence: vec![
                    format!("Device size: {}", format_gib(metrics.device_size_bytes)),
                    format!(
                        "Device allocated: {} (Used: {}, unused overhead: {} / {overhead_pct:.1}%)",
                        format_gib(metrics.allocated_bytes),
                        format_gib(metrics.used_bytes),
                        format_gib(unused_allocated)
                    ),
                    format!(
                        "Device unallocated: {} ({unalloc_pct:.1}% of device)",
                        format_gib(metrics.unallocated_bytes)
                    ),
                ],
                why_it_matters: "When Btrfs allocates nearly all raw device space into partially empty chunks, metadata allocations can fail with ENOSPC even when `df` shows free space.".to_string(),
                expected_outcome: "Runs `btrfs balance start -dusage=50 -musage=50 /` to compact under-utilized data/metadata chunks and return unallocated space.".to_string(),
                rollback_note: Some("Verify recent backups before balancing; balance performs significant I/O and can be cancelled mid-run with `sudo btrfs balance cancel /`.".to_string()),
            },
            action: OptimizationAction::Command {
                program: "btrfs".to_string(),
                args: vec![
                    "balance".to_string(),
                    "start".to_string(),
                    "-dusage=50".to_string(),
                    "-musage=50".to_string(),
                    "/".to_string(),
                ],
                requires_elevation: elevation_if_user(
                    ctx.profile,
                    "btrfs",
                    &["balance", "start", "-dusage=50", "-musage=50", "/"],
                    "Run filtered Btrfs balance on /",
                ),
            },
            reversible: false,
        }]
    }
}

pub(super) struct JournaldCapRule;

impl OptimizationRule for JournaldCapRule {
    fn id(&self) -> &'static str {
        "opt.system.journald_cap"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Linux(_))
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let journal_dir = Path::new("/var/log/journal");
        let journal_bytes = dir_size_bounded(journal_dir, 4);
        if journal_bytes <= JOURNALD_THRESHOLD_BYTES {
            return Vec::new();
        }

        let mut config_contents = Vec::new();
        if let Ok(main_conf) = std::fs::read_to_string("/etc/systemd/journald.conf") {
            config_contents.push(main_conf);
        }
        if let Ok(dropins) = std::fs::read_dir("/etc/systemd/journald.conf.d") {
            for entry in dropins.flatten() {
                let p = entry.path();
                if p.extension().is_some_and(|e| e == "conf")
                    && let Ok(content) = std::fs::read_to_string(&p)
                {
                    config_contents.push(content);
                }
            }
        }
        if has_journald_size_cap(&config_contents) {
            return Vec::new();
        }

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Vacuum & Cap Unbounded systemd Journal Logs".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Warning,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: "Persistent systemd journal logs exceed 500 MiB and no `SystemMaxUse=` limit is configured.".to_string(),
                evidence: vec![
                    format!("/var/log/journal size: {}", format_mib(journal_bytes)),
                    "No active `SystemMaxUse=` found in /etc/systemd/journald.conf or /etc/systemd/journald.conf.d/*.conf".to_string(),
                ],
                why_it_matters: "Without `SystemMaxUse=`, journald can grow up to 10% of the filesystem (up to 4 GiB), consuming root disk space unnecessarily.".to_string(),
                expected_outcome: "Vacuums archived journal files down to 500 MiB immediately. To persist the cap, add `/etc/systemd/journald.conf.d/99-broomie.conf` with `[Journal]\\nSystemMaxUse=500M` and restart `systemd-journald`.".to_string(),
                rollback_note: Some("Archived logs older than the 500 MiB cap are removed permanently; active current journal files are preserved.".to_string()),
            },
            action: OptimizationAction::Command {
                program: "journalctl".to_string(),
                args: vec!["--vacuum-size=500M".to_string()],
                requires_elevation: elevation_if_user(
                    ctx.profile,
                    "journalctl",
                    &["--vacuum-size=500M"],
                    "Vacuum systemd journal logs to 500 MiB",
                ),
            },
            reversible: false,
        }]
    }
}

pub(super) struct LinuxFailedSystemdUnitsRule;

impl OptimizationRule for LinuxFailedSystemdUnitsRule {
    fn id(&self) -> &'static str {
        "opt.linux.failed_systemd_units"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Linux(_))
    }

    fn inspect(&self, _ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("systemctl") {
            return Vec::new();
        }

        let mut failed_units = Vec::new();
        if let Some((_, stdout, stderr)) = probe_command_output(
            "systemctl",
            &["--failed", "--no-legend", "--plain"],
            PROBE_TIMEOUT,
        ) && !stderr.contains("not been booted with systemd")
        {
            for unit in parse_failed_systemd_units(&stdout) {
                failed_units.push((false, unit));
            }
        }
        if let Some((_, stdout, stderr)) = probe_command_output(
            "systemctl",
            &["--user", "--failed", "--no-legend", "--plain"],
            PROBE_TIMEOUT,
        ) && !stderr.contains("not been booted with systemd")
            && !stderr.contains("Failed to connect to bus")
        {
            for unit in parse_failed_systemd_units(&stdout) {
                failed_units.push((true, unit));
            }
        }

        if failed_units.is_empty() {
            return Vec::new();
        }

        let evidence: Vec<String> = failed_units
            .iter()
            .take(10)
            .map(|(is_user, unit)| {
                if *is_user {
                    format!("Failed user unit: {unit} (`systemctl --user status {unit}`)")
                } else {
                    format!("Failed system unit: {unit} (`systemctl status {unit}`)")
                }
            })
            .collect();

        let first_inspect = match &failed_units[0] {
            (true, unit) => format!("systemctl --user status {unit}"),
            (false, unit) => format!("systemctl status {unit}"),
        };

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Audit Failed systemd Units".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Warning,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: format!(
                    "Detected {} systemd unit(s) in `failed` state.",
                    failed_units.len()
                ),
                evidence,
                why_it_matters: "Failed systemd services or timers can leave background daemons non-functional, fill journal logs with restart loops, or indicate broken package upgrades.".to_string(),
                expected_outcome: "Inspect unit logs to fix underlying configuration issues or disable obsolete units cleanly.".to_string(),
                rollback_note: Some("Read-only diagnostic advisory; never restarts or disables system services automatically.".to_string()),
            },
            action: OptimizationAction::Advisory {
                manual_steps: vec![
                    format!("Inspect failure details with `{first_inspect}` (or `journalctl -xeu <unit>`)."),
                    "After resolving or removing a broken service, clear the failed marker with `systemctl reset-failed <unit>` (or `--user`).".to_string(),
                ],
                docs_hint: Some("Read-only advisory; broomie never modifies systemd unit state without explicit inspection.".to_string()),
            },
            reversible: true,
        }]
    }
}

pub(super) struct LinuxBrokenDesktopEntriesRule;

impl OptimizationRule for LinuxBrokenDesktopEntriesRule {
    fn id(&self) -> &'static str {
        "opt.linux.broken_desktop_entries"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Linux(_))
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let mut search_dirs = vec![ctx.paths.home.join(".local/share/applications")];
        if let Some(parent) = ctx.paths.data_dir.parent() {
            let xdg_apps = parent.join("applications");
            if !search_dirs.contains(&xdg_apps) {
                search_dirs.push(xdg_apps);
            }
        }

        let mut broken: Vec<(PathBuf, String)> = Vec::new();
        let mut seen = HashSet::new();
        for dir in search_dirs {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("desktop")
                    || !seen.insert(path.clone())
                {
                    continue;
                }
                let Ok(content) = std::fs::read_to_string(&path) else {
                    continue;
                };
                let Some(bin) = parse_desktop_exec_binary(&content) else {
                    continue;
                };
                if bin.starts_with('/') && !Path::new(&bin).exists() {
                    broken.push((path, bin));
                }
            }
        }

        if broken.is_empty() {
            return Vec::new();
        }
        broken.sort_by(|a, b| a.0.cmp(&b.0));

        let evidence: Vec<String> = broken
            .iter()
            .take(10)
            .map(|(desktop, bin)| format!("{} -> missing executable `{bin}`", desktop.display()))
            .collect();

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Audit Stale User .desktop Application Launchers".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Info,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: format!(
                    "Found {} user `.desktop` file(s) in `~/.local/share/applications` whose `Exec=` target binary no longer exists.",
                    broken.len()
                ),
                evidence,
                why_it_matters: "Orphaned `.desktop` files leave broken entries in desktop app launchers after AppImages, tarballs, or uninstalled apps are removed.".to_string(),
                expected_outcome: "Review and remove stale `.desktop` files to keep your application launcher clean.".to_string(),
                rollback_note: Some("Read-only audit; move unwanted `.desktop` files to Trash rather than deleting immediately if unsure.".to_string()),
            },
            action: OptimizationAction::Advisory {
                manual_steps: vec![
                    "Verify each listed `.desktop` file does not belong to an unmounted external drive or uninstalled AppImage.".to_string(),
                    "Remove stale launchers and refresh the desktop database with `update-desktop-database ~/.local/share/applications`.".to_string(),
                ],
                docs_hint: Some("Read-only advisory; broomie never automatically deletes user `.desktop` launchers.".to_string()),
            },
            reversible: true,
        }]
    }
}

/// Summary parsed from read-only `paccache -dk1` / `paccache -duk0` dry-run output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaccacheDryRunSummary {
    pub candidate_count: usize,
    pub reclaimable_bytes: u64,
    pub size_display: String,
}

fn parse_human_size_bytes(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    let mut parts = trimmed.split_whitespace();
    let num_str = parts.next()?.replace(',', "");
    let value = num_str.parse::<f64>().ok()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    let unit = parts.next().unwrap_or("B").to_ascii_lowercase();
    let factor: f64 = match unit.as_str() {
        "b" | "bytes" => 1.0,
        "kib" => 1024.0,
        "mib" => 1024.0 * 1024.0,
        "gib" => 1024.0 * 1024.0 * 1024.0,
        "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        "kb" => 1000.0,
        "mb" => 1000.0 * 1000.0,
        "gb" => 1000.0 * 1000.0 * 1000.0,
        "tb" => 1000.0 * 1000.0 * 1000.0 * 1000.0,
        _ => return None,
    };
    Some((value * factor).round() as u64)
}

/// Parses `paccache -dk1 --nocolor` / `paccache -duk0 --nocolor` dry-run stdout.
pub fn parse_paccache_dry_run_output(output: &str) -> Option<PaccacheDryRunSummary> {
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.contains("no candidate packages found") {
            return Some(PaccacheDryRunSummary {
                candidate_count: 0,
                reclaimable_bytes: 0,
                size_display: "0 B".to_string(),
            });
        }
        if let Some(idx) = lower.find("finished dry run:") {
            let after = line[idx + "finished dry run:".len()..].trim();
            let count = after
                .split_whitespace()
                .next()
                .and_then(|tok| tok.parse::<usize>().ok())?;
            let size_display = if let Some(saved_idx) = lower.find("disk space saved:") {
                let raw_saved = line[saved_idx + "disk space saved:".len()..].trim();
                raw_saved
                    .split(')')
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("0 B")
                    .to_string()
            } else {
                "0 B".to_string()
            };
            let reclaimable_bytes = parse_human_size_bytes(&size_display).unwrap_or(0);
            return Some(PaccacheDryRunSummary {
                candidate_count: count,
                reclaimable_bytes,
                size_display,
            });
        }
    }
    None
}

/// Executes a read-only, sudo-free `paccache -dk1` or `paccache -duk0` dry-run probe.
pub fn probe_paccache_dry_run_preview(uninstalled_only: bool) -> Option<PaccacheDryRunSummary> {
    if !has_in_path("paccache") || !Path::new("/var/cache/pacman/pkg").is_dir() {
        return None;
    }
    let flag = if uninstalled_only { "-duk0" } else { "-dk1" };
    let (ok, stdout, _) = probe_command_output("paccache", &[flag, "--nocolor"], PROBE_TIMEOUT)?;
    if !ok {
        return None;
    }
    parse_paccache_dry_run_output(&stdout)
}

/// Builds actionable Arch / Omarchy `paccache -rk1` and `paccache -ruk0` recommendations from
/// read-only dry-run previews.
pub fn build_paccache_recommendations(
    profile: &PlatformProfile,
    installed_dry: Option<&PaccacheDryRunSummary>,
    uninstalled_dry: Option<&PaccacheDryRunSummary>,
) -> Vec<OptimizationRecommendation> {
    if !matches!(profile.os, OsKind::Linux(_)) {
        return Vec::new();
    }

    let mut recs = Vec::new();

    if let Some(dry) = installed_dry
        && dry.candidate_count > 0
    {
        let severity = if dry.reclaimable_bytes >= 1024 * 1024 * 1024 {
            OptimizationSeverity::Warning
        } else {
            OptimizationSeverity::Info
        };
        recs.push(OptimizationRecommendation {
            id: "opt.system.paccache_keep1".to_string(),
            title: format!(
                "Prune Installed Pacman Cache Keeping Latest 1 ({})",
                dry.size_display
            ),
            category: OptimizationCategory::System,
            severity,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: format!(
                    "/var/cache/pacman/pkg holds {} older package archive(s) ({} reclaimable) beyond the latest kept version.",
                    dry.candidate_count, dry.size_display
                ),
                evidence: vec![
                    "/var/cache/pacman/pkg directory exists and `paccache` is available in PATH"
                        .to_string(),
                    format!(
                        "Read-only preview (`paccache -dk1`): {} candidate(s), {} reclaimable",
                        dry.candidate_count, dry.size_display
                    ),
                ],
                why_it_matters: "Keeping only the latest 1 cached archive per installed package (`-rk1`) reclaims significant storage while preserving emergency local downgrade safety.".to_string(),
                expected_outcome: format!(
                    "Runs `paccache -rk1` to delete {} older package archive(s) and reclaim ~{}.",
                    dry.candidate_count, dry.size_display
                ),
                rollback_note: Some(
                    "Latest installed version of each package remains cached locally; older versions remain fetchable from the Arch Linux Archive if ever needed."
                        .to_string(),
                ),
            },
            action: OptimizationAction::Command {
                program: "paccache".to_string(),
                args: vec!["-rk1".to_string()],
                requires_elevation: elevation_if_user(
                    profile,
                    "paccache",
                    &["-rk1"],
                    "Prune installed pacman cache keeping latest 1 version (paccache -rk1)",
                ),
            },
            reversible: false,
        });
    }

    if let Some(dry) = uninstalled_dry
        && dry.candidate_count > 0
    {
        let severity = if dry.reclaimable_bytes >= 512 * 1024 * 1024 {
            OptimizationSeverity::Warning
        } else {
            OptimizationSeverity::Info
        };
        recs.push(OptimizationRecommendation {
            id: "opt.system.paccache_uninstalled".to_string(),
            title: format!(
                "Remove Uninstalled Pacman Package Archives ({})",
                dry.size_display
            ),
            category: OptimizationCategory::System,
            severity,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: format!(
                    "/var/cache/pacman/pkg retains {} archive(s) ({} reclaimable) for uninstalled packages.",
                    dry.candidate_count, dry.size_display
                ),
                evidence: vec![
                    "/var/cache/pacman/pkg directory exists and `paccache` is available in PATH"
                        .to_string(),
                    format!(
                        "Read-only preview (`paccache -duk0`): {} candidate(s), {} reclaimable",
                        dry.candidate_count, dry.size_display
                    ),
                ],
                why_it_matters: "Archives belonging to uninstalled packages accumulate in /var/cache/pacman/pkg without helping installed package rollbacks.".to_string(),
                expected_outcome: format!(
                    "Runs `paccache -ruk0` to remove {} uninstalled package archive(s) and reclaim ~{}.",
                    dry.candidate_count, dry.size_display
                ),
                rollback_note: Some(
                    "Installed packages' cached archives are preserved; any removed package can be re-downloaded with pacman."
                        .to_string(),
                ),
            },
            action: OptimizationAction::Command {
                program: "paccache".to_string(),
                args: vec!["-ruk0".to_string()],
                requires_elevation: elevation_if_user(
                    profile,
                    "paccache",
                    &["-ruk0"],
                    "Remove uninstalled pacman package archives (paccache -ruk0)",
                ),
            },
            reversible: false,
        });
    }

    recs
}

pub(super) struct PacmanCacheRule;

impl OptimizationRule for PacmanCacheRule {
    fn id(&self) -> &'static str {
        "opt.system.paccache"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Linux(_))
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("paccache") || !Path::new("/var/cache/pacman/pkg").is_dir() {
            return Vec::new();
        }
        let installed_dry = probe_paccache_dry_run_preview(false);
        let uninstalled_dry = probe_paccache_dry_run_preview(true);
        build_paccache_recommendations(
            ctx.profile,
            installed_dry.as_ref(),
            uninstalled_dry.as_ref(),
        )
    }
}

/// Parses the `Metadata,<PROFILE>: Size:<total>, Used:<used>` line from `btrfs filesystem usage -b /`
/// as a fallback when `/sys/fs/btrfs/<uuid>` is unavailable.
pub fn parse_btrfs_usage_metadata(
    output: &str,
    mount_point: &Path,
) -> Option<BtrfsMetadataAllocation> {
    for raw_line in output.lines() {
        let line = raw_line.trim();
        let Some(rest) = line.strip_prefix("Metadata,") else {
            continue;
        };
        let Some((profile_raw, metrics_raw)) = rest.split_once(':') else {
            continue;
        };
        let profile_label = profile_raw.trim().to_string();
        let mut total_bytes = None;
        let mut bytes_used = None;
        for seg in metrics_raw.split(',') {
            let s = seg.trim();
            if let Some(v) = s.strip_prefix("Size:") {
                total_bytes = parse_leading_u64(v);
            } else if let Some(v) = s.strip_prefix("Used:") {
                bytes_used = parse_leading_u64(v);
            }
        }
        let total_bytes = total_bytes?;
        let bytes_used = bytes_used?;
        let dup_multiplier = if profile_label.eq_ignore_ascii_case("DUP")
            || profile_label.eq_ignore_ascii_case("RAID1")
            || profile_label.eq_ignore_ascii_case("RAID10")
        {
            2
        } else if profile_label.eq_ignore_ascii_case("RAID1C3") {
            3
        } else if profile_label.eq_ignore_ascii_case("RAID1C4") {
            4
        } else {
            1
        };
        let is_dup = dup_multiplier > 1;
        let disk_total = total_bytes.saturating_mul(dup_multiplier);
        let disk_used = bytes_used.saturating_mul(dup_multiplier);
        return Some(BtrfsMetadataAllocation {
            uuid: String::new(),
            mount_point: mount_point.to_path_buf(),
            profile_label,
            is_dup,
            dup_multiplier,
            bytes_used,
            total_bytes,
            disk_used,
            disk_total,
            sparse_bytes: total_bytes.saturating_sub(bytes_used),
            physical_sparse_bytes: disk_total.saturating_sub(disk_used),
            data_bytes_used: None,
            data_total_bytes: None,
            exclusive_operation: None,
        });
    }
    None
}

/// Evaluates whether sparse Btrfs metadata chunks warrant a manual-only light metadata balance
/// (`btrfs balance start -musage=50 /`), enforcing collision protection against active balances.
pub fn evaluate_btrfs_metadata_balance(
    profile: &PlatformProfile,
    meta: &BtrfsMetadataAllocation,
    balance_status: Option<&BtrfsBalanceStatus>,
) -> Option<OptimizationRecommendation> {
    if !matches!(profile.os, OsKind::Linux(_)) || meta.mount_point != Path::new("/") {
        return None;
    }

    let balance_active_or_paused = meta.has_active_exclusive_operation()
        || matches!(
            balance_status,
            Some(BtrfsBalanceStatus::Running { .. } | BtrfsBalanceStatus::Paused { .. })
        );

    if balance_active_or_paused {
        if !meta.is_bloated() {
            return None;
        }
        let status_note = match balance_status {
            Some(BtrfsBalanceStatus::Running { detail })
            | Some(BtrfsBalanceStatus::Paused { detail }) => detail.clone(),
            _ => format!(
                "sysfs exclusive_operation = {}",
                meta.exclusive_operation.as_deref().unwrap_or("active")
            ),
        };
        return Some(OptimizationRecommendation {
            id: "opt.storage.btrfs_metadata_balance".to_string(),
            title: "Btrfs Metadata Balance Already Active or Paused on /".to_string(),
            category: OptimizationCategory::Filesystem,
            severity: OptimizationSeverity::Info,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: "Sparse Btrfs metadata chunks detected, but an exclusive Btrfs operation or balance is already active/paused on /.".to_string(),
                evidence: vec![
                    status_note,
                    format!(
                        "Metadata ({}): {} used / {} allocated ({:.1}%)",
                        meta.profile_label,
                        format_btrfs_binary_bytes(meta.bytes_used),
                        format_btrfs_binary_bytes(meta.total_bytes),
                        meta.usage_percent(),
                    ),
                ],
                why_it_matters: "Starting a second balance while one is running or paused would collide; wait for completion or cancel/resume explicitly first.".to_string(),
                expected_outcome: "Monitor the active balance until completion before running `btrfs balance start -musage=50 /`.".to_string(),
                rollback_note: Some("Read-only advisory: pre-flight guard prevented a colliding balance.".to_string()),
            },
            action: OptimizationAction::Advisory {
                manual_steps: vec![
                    "Inspect current status: `sudo btrfs balance status /`".to_string(),
                    "Cancel a paused/stuck balance if desired: `sudo btrfs balance cancel /`"
                        .to_string(),
                ],
                docs_hint: Some("Wait until `btrfs balance status /` reports idle before starting `-musage=50 /`.".to_string()),
            },
            reversible: true,
        });
    }

    if !meta.is_bloated() {
        return None;
    }

    let mut evidence = vec![format!(
        "Metadata logical ({}): {} used / {} allocated ({:.1}% used, {} sparse)",
        meta.profile_label,
        format_btrfs_binary_bytes(meta.bytes_used),
        format_btrfs_binary_bytes(meta.total_bytes),
        meta.usage_percent(),
        format_btrfs_binary_bytes(meta.sparse_bytes),
    )];
    if meta.is_dup {
        evidence.push(format!(
            "{} physical impact ({}x): {} disk_used / {} disk_total ({} physical slack)",
            meta.profile_label,
            meta.dup_multiplier,
            format_btrfs_binary_bytes(meta.disk_used),
            format_btrfs_binary_bytes(meta.disk_total),
            format_btrfs_binary_bytes(meta.physical_sparse_bytes),
        ));
    }
    if let (Some(data_used), Some(data_total)) = (meta.data_bytes_used, meta.data_total_bytes) {
        evidence.push(format!(
            "Data chunks: {} used / {} allocated",
            format_btrfs_binary_bytes(data_used),
            format_btrfs_binary_bytes(data_total),
        ));
    }
    evidence.push(
        "Command (manual-only, strictly filtered): btrfs balance start -musage=50 /".to_string(),
    );

    let severity =
        if meta.usage_percent() < 60.0 || meta.physical_sparse_bytes >= 16 * 1024 * 1024 * 1024 {
            OptimizationSeverity::Warning
        } else {
            OptimizationSeverity::Info
        };

    Some(OptimizationRecommendation {
        id: "opt.storage.btrfs_metadata_balance".to_string(),
        title: format!(
            "Light Btrfs Metadata Balance (-musage=50 /) — Reclaim {} {}",
            format_btrfs_binary_bytes(if meta.is_dup {
                meta.physical_sparse_bytes
            } else {
                meta.sparse_bytes
            }),
            if meta.is_dup { "Physical DUP" } else { "Metadata" }
        ),
        category: OptimizationCategory::Filesystem,
        severity,
        risk: OptimizationRisk::Caution,
        summary: OptimizationSummary {
            root_cause: format!(
                "Btrfs metadata on / ({}) has {} allocated with only {} used ({:.1}%), leaving sparse metadata chunks after large deletions.",
                meta.profile_label,
                format_btrfs_binary_bytes(meta.total_bytes),
                format_btrfs_binary_bytes(meta.bytes_used),
                meta.usage_percent(),
            ),
            evidence,
            why_it_matters: "Sparse Btrfs metadata chunks tie up unallocated device space—doubled under DUP (2x) physical allocation—and can cause false ENOSPC errors when allocating new chunks.".to_string(),
            expected_outcome: "Runs `btrfs balance start -musage=50 /` to compact under-utilized metadata chunks without rewriting data chunks or deleting snapshots, returning sparse metadata space to unallocated storage.".to_string(),
            rollback_note: Some(
                "Manual-only optimization (never scheduled automatically). Strictly filtered to `-musage=50` (never unfiltered `btrfs balance start /`); check or cancel mid-run with `sudo btrfs balance status /` or `sudo btrfs balance cancel /`."
                    .to_string(),
            ),
        },
        action: OptimizationAction::Command {
            program: "btrfs".to_string(),
            args: vec![
                "balance".to_string(),
                "start".to_string(),
                "-musage=50".to_string(),
                "/".to_string(),
            ],
            requires_elevation: elevation_if_user(
                profile,
                "btrfs",
                &["balance", "start", "-musage=50", "/"],
                "Run safe light Btrfs metadata balance (-musage=50) on /",
            ),
        },
        reversible: false,
    })
}

pub(super) struct BtrfsMetadataBalanceRule;

impl OptimizationRule for BtrfsMetadataBalanceRule {
    fn id(&self) -> &'static str {
        "opt.storage.btrfs_metadata_balance"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Linux(_))
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("btrfs") {
            return Vec::new();
        }
        let audit = probe_btrfs_volume_audit(Some(Path::new("/")));
        let is_root_btrfs = audit
            .as_ref()
            .is_some_and(|a| a.mounts.iter().any(|m| m.mount_point == Path::new("/")));
        if !is_root_btrfs {
            return Vec::new();
        }

        let meta = audit
            .and_then(|a| a.metadata)
            .filter(|m| m.mount_point == Path::new("/"))
            .or_else(|| {
                let (ok, stdout, _) = probe_command_output(
                    "btrfs",
                    &["filesystem", "usage", "-b", "/"],
                    PROBE_TIMEOUT,
                )?;
                if !ok {
                    return None;
                }
                parse_btrfs_usage_metadata(&stdout, Path::new("/"))
            });

        let Some(meta) = meta else {
            return Vec::new();
        };

        let balance_status = if ctx.profile.privilege == PrivilegeLevel::Root {
            probe_command_output("btrfs", &["balance", "status", "/"], PROBE_TIMEOUT)
                .map(|(ok, out, err)| parse_btrfs_balance_status(&out, &err, Some(i32::from(!ok))))
        } else {
            None
        };

        evaluate_btrfs_metadata_balance(ctx.profile, &meta, balance_status.as_ref())
            .into_iter()
            .collect()
    }
}
