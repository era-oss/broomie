use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use broomie_cleaners::dev::vm_compact::{VmDiskImage, VmDiskKind, discover_vm_disk_images};
use broomie_monitor::{HardwareHealthSnapshot, sample_hardware_health};
use broomie_platform::{
    ElevationPlan, OsKind, PlatformProfile, PrivilegeLevel, ProcessInspector, StandardPaths,
    SysProcessBackend,
};
use serde::{Deserialize, Serialize};

use crate::safety::SafetyGuard;

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_PROBE_OUTPUT_BYTES: usize = 512 * 1024;
const JOURNALD_THRESHOLD_BYTES: u64 = 500 * 1024 * 1024;
const QUICKLOOK_THRESHOLD_BYTES: u64 = 200 * 1024 * 1024;
const SQLITE_VACUUM_MAX_BYTES: u64 = 100 * 1024 * 1024;
const SQLITE_VACUUM_MIN_FREELIST_RATIO: f64 = 0.05;
const MACOS_QUARANTINE_THRESHOLD_BYTES: u64 = 50 * 1024 * 1024;
const MACOS_NOTIFICATION_THRESHOLD_BYTES: u64 = 50 * 1024 * 1024;
const MACOS_COREDUET_THRESHOLD_BYTES: u64 = 100 * 1024 * 1024;
const WINDOWS_EXPLORER_CACHE_THRESHOLD_BYTES: u64 = 200 * 1024 * 1024;
const TEN_GIB: u64 = 10 * 1024 * 1024 * 1024;
const SIXTY_FOUR_GIB: u64 = 64 * 1024 * 1024 * 1024;
const TWO_GIB: u64 = 2 * 1024 * 1024 * 1024;

/// Functional domain of a system optimization recommendation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OptimizationCategory {
    Storage,
    Filesystem,
    Virtualization,
    System,
    Memory,
    Container,
    Developer,
}

/// Urgency / impact severity of an optimization finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum OptimizationSeverity {
    Info,
    Warning,
    Critical,
}

/// Risk classification for applying an optimization action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum OptimizationRisk {
    Safe,
    Moderate,
    Caution,
}

/// Result status produced when applying an [`OptimizationRecommendation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OptimizationOutcome {
    Applied,
    DryRun,
    Unchanged,
    Skipped,
    Unavailable,
    Attention,
    Failed,
}

/// Mandatory 4-part structured user explanation accompanying every optimization finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptimizationSummary {
    /// What was detected / root cause.
    pub root_cause: String,
    /// Concrete measurements and facts observed on the host.
    pub evidence: Vec<String>,
    /// Why it matters / impact if left unaddressed.
    pub why_it_matters: String,
    /// Concrete result expected after applying the optimization.
    pub expected_outcome: String,
    /// Optional safety or rollback guidance.
    pub rollback_note: Option<String>,
}

/// Execution or advisory action attached to an [`OptimizationRecommendation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OptimizationAction {
    /// Concrete OS command executable ONLY after explicit user consent.
    Command {
        program: String,
        args: Vec<String>,
        requires_elevation: Option<ElevationPlan>,
    },
    /// External hypervisor, bootloader, or manual configuration guidance; NEVER auto-executed.
    Advisory {
        manual_steps: Vec<String>,
        docs_hint: Option<String>,
    },
}

/// Single optimization finding emitted by an [`OptimizationRule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptimizationRecommendation {
    pub id: String,
    pub title: String,
    pub category: OptimizationCategory,
    pub severity: OptimizationSeverity,
    pub risk: OptimizationRisk,
    pub summary: OptimizationSummary,
    pub action: OptimizationAction,
    pub reversible: bool,
}

/// Aggregated result of running [`OptimizationRegistry::scan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptimizationReport {
    pub recommendations: Vec<OptimizationRecommendation>,
    pub scanned_rules: usize,
    pub duration_ms: u64,
}

/// Outcome returned when applying a single [`OptimizationRecommendation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptimizationApplyResult {
    pub id: String,
    pub title: String,
    pub outcome: OptimizationOutcome,
    pub detail: String,
    pub dry_run: bool,
}

/// Shared read-only inspection context passed to every [`OptimizationRule`].
pub struct OptimizeContext<'a> {
    pub profile: &'a PlatformProfile,
    pub paths: &'a StandardPaths,
}

/// Extensible plugin trait for OS-aware system optimization checks.
pub trait OptimizationRule: Send + Sync {
    /// Unique stable identifier (e.g. `"opt.storage.fstrim_timer"`).
    fn id(&self) -> &'static str;

    /// Returns `true` when this rule applies to `profile`.
    fn is_supported(&self, profile: &PlatformProfile) -> bool;

    /// Inspects the host in read-only mode and returns any actionable recommendations.
    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation>;
}

/// Registry of built-in and custom [`OptimizationRule`] plugins.
#[derive(Default)]
pub struct OptimizationRegistry {
    rules: Vec<Box<dyn OptimizationRule>>,
}

impl OptimizationRegistry {
    /// Creates an empty [`OptimizationRegistry`].
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Creates an [`OptimizationRegistry`] populated with all built-in cross-platform rules.
    pub fn with_builtins() -> Self {
        let mut reg = Self::new();
        // Hardware health (cross-platform)
        reg.register(Box::new(HardwareHealthRule));
        // Linux storage, filesystem, VM, journald, DNS, systemd & desktop rules
        reg.register(Box::new(FstrimTimerRule));
        reg.register(Box::new(FstrimNowRule));
        reg.register(Box::new(BtrfsDiscardRule));
        reg.register(Box::new(LuksDiscardRule));
        reg.register(Box::new(VmDiscardAdvisoryRule));
        reg.register(Box::new(BtrfsHealthRule));
        reg.register(Box::new(BtrfsSnapshotsAdvisoryRule));
        reg.register(Box::new(JournaldCapRule));
        reg.register(Box::new(LinuxDnsFlushRule));
        reg.register(Box::new(LinuxFailedSystemdUnitsRule));
        reg.register(Box::new(LinuxBrokenDesktopEntriesRule));
        // macOS safe rules
        reg.register(Box::new(MacosDsStoreNetworkRule));
        reg.register(Box::new(MacosQuickLookCacheRule));
        reg.register(Box::new(MacosLaunchAgentsAuditRule));
        reg.register(Box::new(MacosDnsFlushRule));
        reg.register(Box::new(MacosCorruptPlistsRule));
        reg.register(Box::new(MacosSqliteVacuumRule));
        reg.register(Box::new(MacosSpotlightOrphanRulesRule));
        reg.register(Box::new(MacosSystemDbsPruneRule));
        // Windows / macOS VM disk compaction & Windows safe rules
        reg.register(Box::new(WindowsTrimDisabledRule));
        reg.register(Box::new(WindowsDnsFlushRule));
        reg.register(Box::new(WindowsExplorerIconCacheRule));
        reg.register(Box::new(WslVhdxCompactRule));
        reg
    }

    /// Registers a custom [`OptimizationRule`].
    pub fn register(&mut self, rule: Box<dyn OptimizationRule>) {
        self.rules.push(rule);
    }

    /// Returns all registered rules regardless of host support.
    pub fn rules(&self) -> &[Box<dyn OptimizationRule>] {
        &self.rules
    }

    /// Scans all supported rules against `ctx` and returns an [`OptimizationReport`].
    pub fn scan(&self, ctx: &OptimizeContext<'_>) -> OptimizationReport {
        let started = Instant::now();
        let mut recommendations = Vec::new();
        let mut scanned_rules = 0usize;

        for rule in &self.rules {
            if !rule.is_supported(ctx.profile) {
                continue;
            }
            scanned_rules += 1;
            recommendations.extend(rule.inspect(ctx));
        }

        recommendations.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.id.cmp(&b.id)));

        OptimizationReport {
            recommendations,
            scanned_rules,
            duration_ms: started.elapsed().as_millis() as u64,
        }
    }
}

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

#[derive(Debug, Clone, PartialEq, Eq)]
struct MountEntry {
    device: String,
    mount_point: String,
    fstype: String,
    options: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BlockDiscardInfo {
    name: String,
    discard_max_bytes: u64,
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
fn parse_discardable_mounts(proc_mounts: &str) -> Vec<MountEntry> {
    parse_proc_mounts(proc_mounts)
        .into_iter()
        .filter(|m| matches!(m.fstype.as_str(), "btrfs" | "ext4" | "xfs"))
        .filter(|m| !m.options.split(',').any(|o| o == "ro"))
        .filter(|m| !m.mount_point.starts_with("/snap/"))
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

/// Parses `defaults read ...` boolean output on macOS (`1`/`true`/`yes` vs `0`/`false`/`no`).
pub fn parse_defaults_bool(output: &str) -> Option<bool> {
    match output.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

/// Extracts the target executable path from an XML LaunchAgent plist (`Program` or
/// `ProgramArguments[0]`).
pub fn parse_plist_launch_program(plist_xml: &str) -> Option<String> {
    if let Some(after_prog) = find_plist_key_body(plist_xml, "Program")
        && let Some(val) = extract_first_xml_tag_value(after_prog, "string")
    {
        return Some(val);
    }
    if let Some(after_args) = find_plist_key_body(plist_xml, "ProgramArguments")
        && let Some(array_start) = after_args.find("<array>")
    {
        let array_slice = &after_args[array_start..];
        let array_end = array_slice.find("</array>").unwrap_or(array_slice.len());
        if let Some(val) = extract_first_xml_tag_value(&array_slice[..array_end], "string") {
            return Some(val);
        }
    }
    None
}

fn find_plist_key_body<'a>(xml: &'a str, key_name: &str) -> Option<&'a str> {
    let needle = format!("<key>{key_name}</key>");
    let idx = xml.find(&needle)?;
    Some(&xml[idx + needle.len()..])
}

fn extract_first_xml_tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    let val = rest[..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

/// Parses `fsutil behavior query DisableDeleteNotify` output on Windows.
/// Returns `Some(true)` if TRIM is disabled (`DisableDeleteNotify != 0`), `Some(false)` if enabled (`0`),
/// or `None` if unrecognized.
pub fn parse_windows_trim_disabled(output: &str) -> Option<bool> {
    let mut saw_any = false;
    let mut disabled = false;

    for line in output.lines() {
        if !line.to_ascii_lowercase().contains("disabledeletenotify") {
            continue;
        }
        let Some((_lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let Some(token) = rhs.split_whitespace().next() else {
            continue;
        };
        if let Ok(val) = token.parse::<u32>() {
            saw_any = true;
            if val != 0 {
                disabled = true;
            }
        }
    }

    if saw_any { Some(disabled) } else { None }
}

fn is_vpn_interface_name(token: &str) -> bool {
    let lower = token.trim().trim_end_matches(',').to_ascii_lowercase();
    lower.starts_with("utun")
        || lower.starts_with("tun")
        || lower.starts_with("ppp")
        || lower.starts_with("wg")
        || lower.starts_with("tailscale")
}

/// Returns `true` when routing table output (`route -n get default`, `netstat -rn`, or `ip route`)
/// indicates a default route over a VPN tunnel (`utun*`, `tun*`, `ppp*`, `wg*`, `tailscale*`).
pub fn is_vpn_active_from_routes(routes_output: &str) -> bool {
    for raw_line in routes_output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        // macOS `route -n get default` format: `interface: utun3`
        if let Some((key, val)) = line.split_once(':')
            && key.trim().eq_ignore_ascii_case("interface")
            && val
                .split_whitespace()
                .next()
                .is_some_and(is_vpn_interface_name)
        {
            return true;
        }
        // Tabular `netstat -rn` / `ip route` default route lines
        let mut tokens = line.split_whitespace();
        let Some(first) = tokens.next() else {
            continue;
        };
        if matches!(first, "default" | "0.0.0.0/0" | "::/0") && tokens.any(is_vpn_interface_name) {
            return true;
        }
    }
    false
}

/// Parses `plutil -lint` stdout/stderr output and returns paths of plist/sfl files that failed validation.
pub fn parse_plutil_lint_failures(output: &str) -> Vec<PathBuf> {
    let mut failures = Vec::new();
    let mut seen = HashSet::new();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.ends_with(": OK") {
            continue;
        }
        let Some((path_part, status_part)) = line.split_once(": ") else {
            continue;
        };
        let path_str = path_part.trim();
        let status = status_part.trim();
        if path_str.is_empty() || status.eq_ignore_ascii_case("OK") {
            continue;
        }
        let path = PathBuf::from(path_str);
        if seen.insert(path.clone()) {
            failures.push(path);
        }
    }
    failures
}

/// Returns `true` when a SQLite database is eligible for safe `VACUUM` optimization:
/// `0 < size_bytes <= 100 MiB` and `freelist_ratio >= 0.05`.
pub fn should_vacuum_sqlite(size_bytes: u64, freelist_ratio: f64) -> bool {
    size_bytes > 0
        && size_bytes <= SQLITE_VACUUM_MAX_BYTES
        && freelist_ratio.is_finite()
        && freelist_ratio >= SQLITE_VACUUM_MIN_FREELIST_RATIO
}

fn should_preserve_spotlight_rule(entry: &str) -> bool {
    if entry.starts_with("System.") || entry.to_ascii_lowercase().starts_with("com.apple.") {
        return true;
    }
    // Preserve built-in uppercase rules (e.g. MENU_EXPRESSION, APPLICATIONS, SYSTEM_PREFS)
    // and non-bundle-ID tokens without dots.
    entry.chars().next().is_some_and(|c| c.is_ascii_uppercase()) || !entry.contains('.')
}

/// Parses `defaults read com.apple.Spotlight EnabledPreferenceRules` output and returns
/// third-party bundle IDs not present in `installed_bundle_ids`.
///
/// Always preserves `System.*`, `com.apple.*`, and uppercase-prefixed built-in Spotlight rules.
pub fn parse_spotlight_orphan_bundle_ids(
    defaults_output: &str,
    installed_bundle_ids: &[String],
) -> Vec<String> {
    let installed_lower: HashSet<String> = installed_bundle_ids
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let mut orphans = Vec::new();
    let mut seen = HashSet::new();
    for raw_line in defaults_output.lines() {
        let mut token = raw_line.trim();
        if token.is_empty() || token == "(" || token == ")" || token == ");" {
            continue;
        }
        token = token.trim_end_matches(',').trim();
        if (token.starts_with('"') && token.ends_with('"') && token.len() >= 2)
            || (token.starts_with('\'') && token.ends_with('\'') && token.len() >= 2)
        {
            token = &token[1..token.len() - 1];
        }
        let cleaned = token.trim();
        if cleaned.is_empty() || should_preserve_spotlight_rule(cleaned) {
            continue;
        }
        let lower = cleaned.to_ascii_lowercase();
        if !installed_lower.contains(&lower) && seen.insert(lower) {
            orphans.push(cleaned.to_string());
        }
    }
    orphans
}

/// Finding describing an oversized macOS system database in `~/Library`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OversizedMacosDb {
    pub label: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub threshold_bytes: u64,
}

fn file_plus_wal_bytes(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_dir() {
        return dir_size_bounded(path, 3);
    }
    let mut total = meta.len();
    for suffix in ["-wal", "-shm"] {
        let mut os = path.as_os_str().to_os_string();
        os.push(suffix);
        if let Ok(sidecar_meta) = std::fs::symlink_metadata(Path::new(&os)) {
            total = total.saturating_add(sidecar_meta.len());
        }
    }
    total
}

/// Inspects macOS Quarantine, NotificationCenter, and CoreDuet databases under `home`
/// and returns those exceeding safe size thresholds (`50 MiB` / `100 MiB`).
pub fn find_oversized_macos_system_dbs(home: &Path) -> Vec<OversizedMacosDb> {
    let candidates = [
        (
            "QuarantineEventsV2",
            home.join("Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"),
            MACOS_QUARANTINE_THRESHOLD_BYTES,
        ),
        (
            "NotificationCenter (usernoted)",
            home.join("Library/Group Containers/group.com.apple.usernoted/db2/db"),
            MACOS_NOTIFICATION_THRESHOLD_BYTES,
        ),
        (
            "NotificationCenter (legacy)",
            home.join("Library/Application Support/NotificationCenter"),
            MACOS_NOTIFICATION_THRESHOLD_BYTES,
        ),
        (
            "CoreDuet (knowledgeC.db)",
            home.join("Library/Application Support/Knowledge/knowledgeC.db"),
            MACOS_COREDUET_THRESHOLD_BYTES,
        ),
    ];

    let mut oversized = Vec::new();
    for (label, path, threshold) in candidates {
        let size = file_plus_wal_bytes(&path);
        if size > threshold {
            oversized.push(OversizedMacosDb {
                label: label.to_string(),
                path,
                size_bytes: size,
                threshold_bytes: threshold,
            });
        }
    }
    oversized
}

/// Returns `true` when `systemctl is-active systemd-resolved` or `resolvectl statistics` output
/// indicates `systemd-resolved` is actively managing DNS.
pub fn parse_systemd_resolved_active(output: &str) -> bool {
    let trimmed = output.trim();
    if trimmed.eq_ignore_ascii_case("active") {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.contains("current cache size") || lower.contains("cache hits")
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

/// Sums the sizes of `iconcache_*.db` and `thumbcache_*.db` files in a Windows Explorer cache
/// directory, returning `(total_bytes, file_count)`.
pub fn measure_windows_explorer_caches(explorer_dir: &Path) -> (u64, usize) {
    let Ok(entries) = std::fs::read_dir(explorer_dir) else {
        return (0, 0);
    };
    let mut total_bytes = 0u64;
    let mut file_count = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        let is_explorer_cache = (lower.starts_with("iconcache_")
            || lower.starts_with("thumbcache_"))
            && lower.ends_with(".db");
        if !is_explorer_cache {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && meta.is_file()
        {
            total_bytes = total_bytes.saturating_add(meta.len());
            file_count += 1;
        }
    }
    (total_bytes, file_count)
}

fn elevation_if_user(
    profile: &PlatformProfile,
    program: &str,
    args: &[&str],
    description: &str,
) -> Option<ElevationPlan> {
    if profile.privilege == PrivilegeLevel::User {
        ElevationPlan::for_command(profile, program, args, description)
    } else {
        None
    }
}

fn has_in_path(bin_name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin_name);
        if candidate.is_file() {
            return true;
        }
        #[cfg(windows)]
        for ext in [".exe", ".cmd", ".bat"] {
            if dir.join(format!("{bin_name}{ext}")).is_file() {
                return true;
            }
        }
    }
    false
}

fn probe_command_output(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Option<(bool, String, String)> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().ok()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let started = Instant::now();

    let (out_tx, out_rx) = std::sync::mpsc::channel();
    let (err_tx, err_rx) = std::sync::mpsc::channel();

    std::thread::spawn(move || {
        drop(out_tx.send(read_bounded_pipe(stdout_pipe, MAX_PROBE_OUTPUT_BYTES)));
    });
    std::thread::spawn(move || {
        drop(err_tx.send(read_bounded_pipe(stderr_pipe, MAX_PROBE_OUTPUT_BYTES)));
    });

    let status = loop {
        if started.elapsed() >= timeout {
            terminate_probe_child(&mut child);
            return None;
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => {
                terminate_probe_child(&mut child);
                return None;
            }
        }
    };

    let stdout = out_rx
        .recv_timeout(Duration::from_millis(250))
        .unwrap_or_default();
    let stderr = err_rx
        .recv_timeout(Duration::from_millis(250))
        .unwrap_or_default();
    Some((status.success(), stdout, stderr))
}

fn terminate_probe_child(child: &mut std::process::Child) {
    #[cfg(unix)]
    if let Ok(pgid) = i32::try_from(child.id())
        && let Err(err) = nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(pgid),
            nix::sys::signal::Signal::SIGKILL,
        )
    {
        tracing::debug!(%err, "killpg on timed-out probe process returned error");
    }
    if let Err(err) = child.kill() {
        tracing::debug!(%err, "failed killing timed-out probe process");
    }
    if let Err(err) = child.wait() {
        tracing::debug!(%err, "failed reaping timed-out probe process");
    }
}

fn read_bounded_pipe(pipe: Option<impl Read>, max_bytes: usize) -> String {
    let Some(mut reader) = pipe else {
        return String::new();
    };
    let mut buf = Vec::new();
    if let Err(err) = reader.by_ref().take(max_bytes as u64).read_to_end(&mut buf) {
        tracing::debug!(%err, "failed reading bounded probe pipe");
    }
    drop(std::io::copy(&mut reader, &mut std::io::sink()));
    String::from_utf8_lossy(&buf).into_owned()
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

fn dir_size_bounded(root: &Path, max_depth: usize) -> u64 {
    if !root.is_dir() {
        return 0;
    }
    let mut total = 0u64;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                if depth < max_depth {
                    stack.push((path, depth + 1));
                }
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

fn format_mib(bytes: u64) -> String {
    let mib = bytes as f64 / (1024.0 * 1024.0);
    format!("{mib:.1} MiB")
}

fn format_gib(bytes: u64) -> String {
    let gib = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    format!("{gib:.1} GiB")
}

// ---------------------------------------------------------------------------
// Built-in Optimization Rules (Clean-Room Pure Rust)
// ---------------------------------------------------------------------------

struct FstrimTimerRule;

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

struct FstrimNowRule;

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

        if timer_active && hypervisor.is_none() {
            return Vec::new();
        }

        let mut evidence: Vec<String> = mounts
            .iter()
            .take(5)
            .map(|m| format!("Mounted {}: {} ({})", m.fstype, m.mount_point, m.device))
            .collect();
        evidence.extend(discard_devs.iter().take(4).map(|d| {
            format!(
                "Discard-capable device /dev/{} ({} B)",
                d.name, d.discard_max_bytes
            )
        }));
        if let Some(hv) = &hypervisor {
            evidence.push(format!("VM guest environment detected: {hv}"));
        }
        if !timer_active {
            evidence.push("fstrim.timer is currently inactive".to_string());
        }

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Reclaim Unused Storage Blocks Now (fstrim -av)".to_string(),
            category: OptimizationCategory::Storage,
            severity: OptimizationSeverity::Warning,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: "Discard-capable mounted filesystems (btrfs/ext4/xfs) have not had an active periodic TRIM schedule or are running inside a VM guest.".to_string(),
                evidence,
                why_it_matters: "Deleted files leave stale blocks allocated on SSD flash translation layers and hypervisor thin pools until TRIM/UNMAP notifies the underlying storage.".to_string(),
                expected_outcome: "Runs fstrim -av across all supported filesystems to immediately free unused blocks back to the SSD or hypervisor thin pool.".to_string(),
                rollback_note: Some("Safe and non-destructive to live files; only informs storage controllers which free blocks are no longer in use.".to_string()),
            },
            action: OptimizationAction::Command {
                program: "fstrim".to_string(),
                args: vec!["-av".to_string()],
                requires_elevation: elevation_if_user(
                    ctx.profile,
                    "fstrim",
                    &["-av"],
                    "Run fstrim -av to reclaim unused blocks",
                ),
            },
            reversible: false,
        }]
    }
}

struct BtrfsDiscardRule;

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

struct LuksDiscardRule;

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

struct VmDiscardAdvisoryRule;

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

fn backing_device_supports_discard(device: &str, block_devs: &[BlockDiscardInfo]) -> bool {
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

fn evaluate_vm_discard_advisory(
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

/// Evaluates NVMe/SSD S.M.A.R.T. wear/thermal/health and battery wear/cycle telemetry and returns
/// an [`OptimizationRecommendation`] (`opt.hardware.health`, `Advisory`) if degradation or thermal
/// stress is detected.
pub fn evaluate_hardware_health_recommendation(
    hw: &HardwareHealthSnapshot,
) -> Option<OptimizationRecommendation> {
    let mut findings = Vec::new();
    let mut critical = false;

    for disk in &hw.smart_disks {
        let model_label = disk
            .model
            .as_deref()
            .map(|m| format!(" ({m})"))
            .unwrap_or_default();
        if disk.healthy == Some(false) {
            critical = true;
            findings.push(format!(
                "Disk {}{model_label}: S.M.A.R.T. health check FAILED",
                disk.device
            ));
        }
        if let Some(wear) = disk.wear_percent_used
            && wear >= 80
        {
            if wear >= 90 {
                critical = true;
            }
            findings.push(format!(
                "Disk {}{model_label}: endurance wear at {wear}% used (>= 80%)",
                disk.device
            ));
        }
        if let Some(temp) = disk.temperature_celsius
            && temp.is_finite()
            && temp >= 70.0
        {
            if temp >= 80.0 {
                critical = true;
            }
            findings.push(format!(
                "Disk {}{model_label}: elevated temperature {temp:.1} °C (>= 70 °C)",
                disk.device
            ));
        }
    }

    if let Some(battery) = &hw.battery
        && battery.present
    {
        if let Some(health_pct) = battery.max_capacity_percent
            && health_pct.is_finite()
            && health_pct < 80.0
        {
            findings.push(format!(
                "Battery: full-charge capacity degraded to {health_pct:.1}% (< 80%)"
            ));
        }
        if let Some(cycles) = battery.cycle_count
            && cycles >= 800
        {
            findings.push(format!(
                "Battery: high cycle count ({cycles} cycles >= 800)"
            ));
        }
    }

    if findings.is_empty() {
        return None;
    }

    let severity = if critical {
        OptimizationSeverity::Critical
    } else {
        OptimizationSeverity::Warning
    };

    Some(OptimizationRecommendation {
        id: "opt.hardware.health".to_string(),
        title: "Inspect Hardware Storage S.M.A.R.T. & Battery Health Warnings".to_string(),
        category: OptimizationCategory::System,
        severity,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: "Hardware telemetry reported SSD S.M.A.R.T. wear/thermal/health warnings or battery degradation.".to_string(),
            evidence: findings,
            why_it_matters: "Failing or heavily worn NVMe/SSD drives risk sudden data loss, thermal throttling degrades I/O stability, and degraded batteries can cause unexpected power-offs or swelling.".to_string(),
            expected_outcome: "Back up critical data immediately if S.M.A.R.T. wear or failure is flagged, improve cooling if drive temperature is >= 70 °C, and plan battery service when capacity drops below 80%.".to_string(),
            rollback_note: Some("Read-only hardware health advisory; broomie never modifies firmware or hardware settings.".to_string()),
        },
        action: OptimizationAction::Advisory {
            manual_steps: vec![
                "Verify full backups of important user data before heavy disk writes or OS upgrades.".to_string(),
                "Inspect detailed NVMe/S.M.A.R.T. counters (`sudo smartctl -a /dev/nvme0` or `sudo nvme smart-log /dev/nvme0` on Linux, Disk Utility / `system_profiler SPNVMeDataType` on macOS).".to_string(),
                "If drive temperature is >= 70 °C, check airflow, heatsink contact, and dusty vents.".to_string(),
                "For battery health < 80% or >= 800 cycles, review System Settings / power report (`powercfg /batteryreport` on Windows, `upower -i` on Linux, System Information -> Power on macOS).".to_string(),
            ],
            docs_hint: Some("Hardware health telemetry is read-only; consult vendor diagnostics for warranty replacement.".to_string()),
        },
        reversible: true,
    })
}

struct HardwareHealthRule;

impl OptimizationRule for HardwareHealthRule {
    fn id(&self) -> &'static str {
        "opt.hardware.health"
    }

    fn is_supported(&self, _profile: &PlatformProfile) -> bool {
        true
    }

    fn inspect(&self, _ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let hw = sample_hardware_health();
        evaluate_hardware_health_recommendation(&hw)
            .into_iter()
            .collect()
    }
}

/// Evaluates whether a Btrfs root filesystem with Snapper or `/.snapshots` may be pinning
/// deleted file extents across snapshots (`opt.storage.btrfs_snapshots`, strictly `Advisory`).
pub fn evaluate_btrfs_snapshot_advisory(
    root_is_btrfs: bool,
    has_snapper_or_snapshots: bool,
    snapshot_count: Option<usize>,
) -> Option<OptimizationRecommendation> {
    if !root_is_btrfs || !has_snapper_or_snapshots {
        return None;
    }

    let mut evidence = vec![
        "Root filesystem (/) is mounted as Btrfs".to_string(),
        "Snapper tool or /.snapshots subvolume directory detected".to_string(),
    ];
    if let Some(count) = snapshot_count {
        evidence.push(format!(
            "Detected {count} snapshot entries under /.snapshots"
        ));
    }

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
            manual_steps: vec![
                "List Snapper snapshots read-only: `sudo snapper -c root list`".to_string(),
                "List all Btrfs subvolumes/snapshots read-only: `sudo btrfs subvolume list /`".to_string(),
                "Inspect real Btrfs chunk & unallocated usage read-only: `sudo btrfs filesystem usage -h /`".to_string(),
                "If old snapshots are pinning freed space, prune only obsolete numbered snapshots manually with `sudo snapper -c root delete <id1>-<id2>` (never delete current/bootable snapshots).".to_string(),
            ],
            docs_hint: Some("Strictly advisory: snapshot pruning is left to the user to protect system rollback points.".to_string()),
        },
        reversible: true,
    })
}

struct BtrfsSnapshotsAdvisoryRule;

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

        let snapshots_dir = Path::new("/.snapshots");
        let has_snapper_or_snapshots = has_in_path("snapper") || snapshots_dir.exists();
        if !has_snapper_or_snapshots {
            return Vec::new();
        }

        let snapshot_count = std::fs::read_dir(snapshots_dir).ok().map(|entries| {
            entries
                .flatten()
                .filter(|e| {
                    e.file_name()
                        .to_str()
                        .is_some_and(|n| n.chars().all(|c| c.is_ascii_digit()))
                })
                .count()
        });

        evaluate_btrfs_snapshot_advisory(root_is_btrfs, has_snapper_or_snapshots, snapshot_count)
            .into_iter()
            .collect()
    }
}

struct BtrfsHealthRule;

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

struct JournaldCapRule;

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

struct MacosDsStoreNetworkRule;

impl OptimizationRule for MacosDsStoreNetworkRule {
    fn id(&self) -> &'static str {
        "opt.macos.dsstore_network"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, _ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("defaults") {
            return Vec::new();
        }
        let current = probe_command_output(
            "defaults",
            &[
                "read",
                "com.apple.desktopservices",
                "DSDontWriteNetworkStores",
            ],
            PROBE_TIMEOUT,
        );
        let already_enabled = current
            .as_ref()
            .is_some_and(|(ok, out, _)| *ok && parse_defaults_bool(out) == Some(true));
        if already_enabled {
            return Vec::new();
        }

        let current_val = match current {
            Some((true, out, _)) if !out.trim().is_empty() => out.trim().to_string(),
            _ => "unset".to_string(),
        };

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Disable .DS_Store Creation on Network Shares".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Info,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: "Finder is not configured to suppress .DS_Store files on SMB/NFS network volumes.".to_string(),
                evidence: vec![format!(
                    "defaults read com.apple.desktopservices DSDontWriteNetworkStores -> {current_val}"
                )],
                why_it_matters: "Writing hidden .DS_Store metadata files onto shared NAS/SMB folders clutters cross-platform repositories and triggers unnecessary network writes.".to_string(),
                expected_outcome: "Sets `DSDontWriteNetworkStores = true` for the current user (Finder relaunch or re-login applies it).".to_string(),
                rollback_note: Some("Revert with: defaults delete com.apple.desktopservices DSDontWriteNetworkStores".to_string()),
            },
            action: OptimizationAction::Command {
                program: "defaults".to_string(),
                args: vec![
                    "write".to_string(),
                    "com.apple.desktopservices".to_string(),
                    "DSDontWriteNetworkStores".to_string(),
                    "-bool".to_string(),
                    "true".to_string(),
                ],
                requires_elevation: None,
            },
            reversible: true,
        }]
    }
}

struct MacosQuickLookCacheRule;

impl OptimizationRule for MacosQuickLookCacheRule {
    fn id(&self) -> &'static str {
        "opt.macos.quicklook_cache"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("qlmanage") {
            return Vec::new();
        }
        let ql_dir = ctx
            .paths
            .home
            .join("Library/Caches/com.apple.QuickLook.thumbnailcache");
        let icon_dir = ctx
            .paths
            .home
            .join("Library/Caches/com.apple.iconservices.store");
        let ql_bytes = dir_size_bounded(&ql_dir, 6);
        let icon_bytes = dir_size_bounded(&icon_dir, 6);
        let total = ql_bytes.saturating_add(icon_bytes);
        if total <= QUICKLOOK_THRESHOLD_BYTES {
            return Vec::new();
        }

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Reset Oversized QuickLook Thumbnail Cache".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Info,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: "QuickLook / IconServices caches have grown beyond 200 MiB.".to_string(),
                evidence: vec![
                    format!("QuickLook thumbnail cache: {}", format_mib(ql_bytes)),
                    format!("IconServices cache: {}", format_mib(icon_bytes)),
                ],
                why_it_matters: "Stale QuickLook thumbnail databases accumulate orphaned previews from deleted files and slow down Finder previews.".to_string(),
                expected_outcome: "Runs `qlmanage -r cache` to safely reset QuickLook caches; thumbnails regenerate lazily on demand.".to_string(),
                rollback_note: Some("Safe user-level cache reset; Finder regenerates previews automatically.".to_string()),
            },
            action: OptimizationAction::Command {
                program: "qlmanage".to_string(),
                args: vec!["-r".to_string(), "cache".to_string()],
                requires_elevation: None,
            },
            reversible: true,
        }]
    }
}

struct MacosLaunchAgentsAuditRule;

impl OptimizationRule for MacosLaunchAgentsAuditRule {
    fn id(&self) -> &'static str {
        "opt.macos.launch_agents_audit"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let launch_dir = ctx.paths.home.join("Library/LaunchAgents");
        let Ok(entries) = std::fs::read_dir(&launch_dir) else {
            return Vec::new();
        };

        let mut broken = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_none_or(|e| e != "plist") {
                continue;
            }
            let Ok(content) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Some(program) = parse_plist_launch_program(&content) else {
                continue;
            };
            if program.starts_with("/Volumes/") {
                continue;
            }
            if program.starts_with('/') && !Path::new(&program).exists() {
                broken.push((path, program));
            }
        }

        if broken.is_empty() {
            return Vec::new();
        }
        broken.sort_by(|a, b| a.0.cmp(&b.0));

        let evidence: Vec<String> = broken
            .iter()
            .take(8)
            .map(|(plist, prog)| format!("{} -> missing executable `{prog}`", plist.display()))
            .collect();

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Audit Broken User LaunchAgents".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Warning,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: format!(
                    "Found {} LaunchAgent plist(s) in ~/Library/LaunchAgents pointing to missing executables.",
                    broken.len()
                ),
                evidence,
                why_it_matters: "Dangling LaunchAgents cause launchd to repeatedly attempt spawning nonexistent binaries at login or on intervals.".to_string(),
                expected_outcome: "Review the listed plist files and unload/remove any belonging to uninstalled apps.".to_string(),
                rollback_note: Some("Read-only audit; move unwanted plists to Trash rather than deleting immediately if unsure.".to_string()),
            },
            action: OptimizationAction::Advisory {
                manual_steps: vec![
                    "Inspect each listed plist file in ~/Library/LaunchAgents to confirm the parent app is uninstalled.".to_string(),
                    "Unload via `launchctl bootout gui/$(id -u) <plist_path>` before removing the plist.".to_string(),
                ],
                docs_hint: Some("Read-only audit; broomie never automatically deletes LaunchAgent plists.".to_string()),
            },
            reversible: true,
        }]
    }
}

struct WindowsTrimDisabledRule;

impl OptimizationRule for WindowsTrimDisabledRule {
    fn id(&self) -> &'static str {
        "opt.windows.trim_disabled"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Windows { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("fsutil") {
            return Vec::new();
        }
        let Some((ok, stdout, _)) = probe_command_output(
            "fsutil",
            &["behavior", "query", "DisableDeleteNotify"],
            PROBE_TIMEOUT,
        ) else {
            return Vec::new();
        };
        if !ok || parse_windows_trim_disabled(&stdout) != Some(true) {
            return Vec::new();
        }

        let evidence: Vec<String> = stdout
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .take(4)
            .map(ToString::to_string)
            .collect();

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Enable Windows Storage TRIM (DisableDeleteNotify = 0)".to_string(),
            category: OptimizationCategory::Storage,
            severity: OptimizationSeverity::Warning,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: "Windows `DisableDeleteNotify` is non-zero, meaning TRIM/UNMAP notifications are disabled.".to_string(),
                evidence,
                why_it_matters: "With TRIM disabled, Windows does not notify SSDs or thin-provisioned VM storage when files are deleted, degrading write speeds and wasting pool space.".to_string(),
                expected_outcome: "Sets `DisableDeleteNotify` to `0` so NTFS/ReFS issue TRIM commands on deletion.".to_string(),
                rollback_note: Some("Revert anytime from an elevated prompt with: fsutil behavior set DisableDeleteNotify 1".to_string()),
            },
            action: OptimizationAction::Command {
                program: "fsutil".to_string(),
                args: vec![
                    "behavior".to_string(),
                    "set".to_string(),
                    "DisableDeleteNotify".to_string(),
                    "0".to_string(),
                ],
                requires_elevation: elevation_if_user(
                    ctx.profile,
                    "fsutil",
                    &["behavior", "set", "DisableDeleteNotify", "0"],
                    "Enable Windows TRIM (DisableDeleteNotify = 0)",
                ),
            },
            reversible: true,
        }]
    }
}

struct MacosDnsFlushRule;

impl OptimizationRule for MacosDnsFlushRule {
    fn id(&self) -> &'static str {
        "opt.macos.dns_flush"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("dscacheutil") {
            return Vec::new();
        }
        let mut route_outputs = Vec::new();
        if has_in_path("route")
            && let Some((_, out, _)) =
                probe_command_output("route", &["-n", "get", "default"], PROBE_TIMEOUT)
        {
            route_outputs.push(out);
        }
        if has_in_path("netstat")
            && let Some((_, out, _)) =
                probe_command_output("netstat", &["-rn", "-f", "inet"], PROBE_TIMEOUT)
        {
            route_outputs.push(out);
        }
        let combined_routes = route_outputs.join("\n");
        if is_vpn_active_from_routes(&combined_routes) {
            return Vec::new();
        }

        let cmd_str = "dscacheutil -flushcache && killall -HUP mDNSResponder";
        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Flush macOS DNS Resolver Cache".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Info,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: "No active VPN default route detected; stale DNS entries in mDNSResponder can cause slow or outdated domain resolution.".to_string(),
                evidence: vec![
                    "No active VPN default route (`utun*`/`ppp*`/`tun*`) detected".to_string(),
                    "dscacheutil and mDNSResponder are available on host".to_string(),
                ],
                why_it_matters: "Flushing stale DNS cache entries resolves outdated host records after network/router changes without disrupting VPN tunnels.".to_string(),
                expected_outcome: "Clears Directory Service cache (`dscacheutil -flushcache`) and sends `HUP` to `mDNSResponder`.".to_string(),
                rollback_note: Some("Safe and temporary; macOS repopulates DNS records automatically on the next lookup.".to_string()),
            },
            action: OptimizationAction::Command {
                program: "sh".to_string(),
                args: vec!["-c".to_string(), cmd_str.to_string()],
                requires_elevation: elevation_if_user(
                    ctx.profile,
                    "sh",
                    &["-c", cmd_str],
                    "Flush macOS DNS cache and signal mDNSResponder",
                ),
            },
            reversible: true,
        }]
    }
}

struct MacosCorruptPlistsRule;

impl OptimizationRule for MacosCorruptPlistsRule {
    fn id(&self) -> &'static str {
        "opt.macos.corrupt_plists"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("plutil") {
            return Vec::new();
        }
        let prefs_dir = ctx.paths.home.join("Library/Preferences");
        let sfl_dir = ctx
            .paths
            .home
            .join("Library/Application Support/com.apple.sharedfilelist");

        let mut candidates = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&prefs_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let lower = name.to_ascii_lowercase();
                let is_sfl = lower.contains(".sfl");
                if (lower.ends_with(".plist") && !lower.starts_with("com.apple.")) || is_sfl {
                    candidates.push(p);
                }
            }
        }
        if let Ok(entries) = std::fs::read_dir(&sfl_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.to_ascii_lowercase().contains(".sfl"))
                {
                    candidates.push(p);
                }
            }
        }
        if candidates.is_empty() {
            return Vec::new();
        }
        candidates.sort();

        let mut corrupt_paths = Vec::new();
        for chunk in candidates.chunks(64) {
            let arg_strings: Vec<String> = chunk
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            let mut args: Vec<&str> = Vec::with_capacity(1 + arg_strings.len());
            args.push("-lint");
            args.extend(arg_strings.iter().map(String::as_str));
            if let Some((_, stdout, stderr)) = probe_command_output("plutil", &args, PROBE_TIMEOUT)
            {
                let combined = format!("{stdout}\n{stderr}");
                corrupt_paths.extend(parse_plutil_lint_failures(&combined));
            }
        }

        if corrupt_paths.is_empty() {
            return Vec::new();
        }
        corrupt_paths.sort();
        corrupt_paths.dedup();

        let evidence: Vec<String> = corrupt_paths
            .iter()
            .take(10)
            .map(|p| format!("Corrupt plist/sfl: {}", p.display()))
            .collect();

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Audit Corrupt User Preference Plists".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Warning,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: format!(
                    "Found {} malformed user preference/shared-filelist file(s) failing `plutil -lint`.",
                    corrupt_paths.len()
                ),
                evidence,
                why_it_matters: "Corrupt preference plists prevent apps from saving settings, cause repeated cfprefsd errors, or trigger launch hangs.".to_string(),
                expected_outcome: "Review each listed plist and back up or reset corrupt preferences so apps regenerate clean defaults.".to_string(),
                rollback_note: Some("Read-only audit; move a corrupt plist to Trash instead of deleting directly so you can restore it if needed.".to_string()),
            },
            action: OptimizationAction::Advisory {
                manual_steps: vec![
                    "Verify individual files with `plutil -lint <path>` while the owning application is closed.".to_string(),
                    "Back up any needed settings, then move broken third-party plists to Trash (`defaults delete <domain>` or Finder) so the app recreates valid defaults.".to_string(),
                ],
                docs_hint: Some("Read-only advisory; broomie never automatically deletes user preference files.".to_string()),
            },
            reversible: true,
        }]
    }
}

struct MacosSqliteVacuumRule;

impl MacosSqliteVacuumRule {
    fn candidate_dbs(home: &Path) -> Vec<(&'static str, &'static [&'static str], PathBuf)> {
        let mut dbs = vec![
            (
                "Safari History",
                ["Safari", "com.apple.Safari"].as_slice(),
                home.join("Library/Safari/History.db"),
            ),
            (
                "Messages Database",
                ["Messages", "imagent"].as_slice(),
                home.join("Library/Messages/chat.db"),
            ),
        ];
        let mail_dir = home.join("Library/Mail");
        if let Ok(entries) = std::fs::read_dir(&mail_dir) {
            let mut version_dirs: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_dir()
                        && p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.starts_with('V'))
                })
                .collect();
            version_dirs.sort();
            for vdir in version_dirs {
                dbs.push((
                    "Apple Mail Envelope Index",
                    ["Mail"].as_slice(),
                    vdir.join("MailData/Envelope Index"),
                ));
            }
        }
        dbs
    }

    fn inspect_db_freelist(db_path: &Path) -> Option<(u64, f64)> {
        use rusqlite::{Connection, OpenFlags};

        let meta = std::fs::symlink_metadata(db_path).ok()?;
        if !meta.is_file() {
            return None;
        }
        let size_bytes = meta.len();
        if size_bytes == 0 || size_bytes > SQLITE_VACUUM_MAX_BYTES {
            return None;
        }

        let conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .ok()?;
        let integrity: String = conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .ok()?;
        if !integrity.eq_ignore_ascii_case("ok") {
            return None;
        }
        let page_count: i64 = conn
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .ok()?;
        let freelist_count: i64 = conn
            .query_row("PRAGMA freelist_count", [], |row| row.get(0))
            .ok()?;
        if page_count <= 0 || freelist_count <= 0 {
            return None;
        }
        let ratio = freelist_count as f64 / page_count as f64;
        if should_vacuum_sqlite(size_bytes, ratio) {
            Some((size_bytes, ratio))
        } else {
            None
        }
    }
}

impl OptimizationRule for MacosSqliteVacuumRule {
    fn id(&self) -> &'static str {
        "opt.macos.sqlite_vacuum"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let Ok(procs) = SysProcessBackend::new().list_processes() else {
            // Fail-closed: if process table cannot be read, do not recommend vacuuming app DBs.
            return Vec::new();
        };
        let guard = crate::safety::SafetyGuard::new(ctx.paths, ctx.profile.privilege);
        let mut recs = Vec::new();

        for (idx, (label, proc_names, db_path)) in
            Self::candidate_dbs(&ctx.paths.home).into_iter().enumerate()
        {
            let app_running = procs.iter().any(|p| {
                proc_names
                    .iter()
                    .any(|target| p.name.eq_ignore_ascii_case(target))
            });
            if app_running || guard.check_sqlite_wal_in_use(&db_path, false).is_err() {
                continue;
            }
            let Some((size_bytes, ratio)) = Self::inspect_db_freelist(&db_path) else {
                continue;
            };

            let id = if idx == 0 {
                self.id().to_string()
            } else {
                format!(
                    "{}:{}",
                    self.id(),
                    label.to_ascii_lowercase().replace(' ', "_")
                )
            };
            let db_str = db_path.to_string_lossy().into_owned();
            let pct = ratio * 100.0;

            let action = if has_in_path("sqlite3") {
                OptimizationAction::Command {
                    program: "sqlite3".to_string(),
                    args: vec![db_str.clone(), "VACUUM;".to_string()],
                    requires_elevation: None,
                }
            } else {
                OptimizationAction::Advisory {
                    manual_steps: vec![format!(
                        "Ensure {label}'s owning app is closed, then run `sqlite3 \"{db_str}\" \"VACUUM;\"`."
                    )],
                    docs_hint: Some("`sqlite3` binary was not found in PATH.".to_string()),
                }
            };

            recs.push(OptimizationRecommendation {
                id,
                title: format!("Compact Fragmented {label} SQLite Database"),
                category: OptimizationCategory::Storage,
                severity: OptimizationSeverity::Info,
                risk: OptimizationRisk::Safe,
                summary: OptimizationSummary {
                    root_cause: format!(
                        "{label} database has {pct:.1}% free pages while <= 100 MiB and owning app is idle."
                    ),
                    evidence: vec![
                        format!("Database: {db_str} ({})", format_mib(size_bytes)),
                        format!("Freelist ratio: {pct:.1}% (>= 5.0%)"),
                        "PRAGMA integrity_check == ok; owning app is not running".to_string(),
                    ],
                    why_it_matters: "Deleted messages, emails, and history leave unused freelist pages inside SQLite files, slowing queries and wasting disk space.".to_string(),
                    expected_outcome: "Runs `VACUUM` to rebuild the database compactly without deleting any user records.".to_string(),
                    rollback_note: Some("Safe non-destructive compaction; verifies integrity_check == ok and skips if app or WAL is active.".to_string()),
                },
                action,
                reversible: false,
            });
        }

        recs
    }
}

struct MacosSpotlightOrphanRulesRule;

impl OptimizationRule for MacosSpotlightOrphanRulesRule {
    fn id(&self) -> &'static str {
        "opt.macos.spotlight_orphan_rules"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("defaults") {
            return Vec::new();
        }
        let Some((ok, stdout, _)) = probe_command_output(
            "defaults",
            &["read", "com.apple.Spotlight", "EnabledPreferenceRules"],
            PROBE_TIMEOUT,
        ) else {
            return Vec::new();
        };
        if !ok || stdout.trim().is_empty() {
            return Vec::new();
        }

        let installed_ids: Vec<String> =
            match broomie_analyzer::list_installed_apps(ctx.profile, ctx.paths) {
                Ok(apps) => apps.into_iter().map(|a| a.identifier).collect(),
                Err(_) => return Vec::new(),
            };
        let orphans = parse_spotlight_orphan_bundle_ids(&stdout, &installed_ids);
        if orphans.is_empty() {
            return Vec::new();
        }

        let evidence: Vec<String> = orphans
            .iter()
            .take(10)
            .map(|id| format!("Orphaned Spotlight rule bundle ID: {id}"))
            .collect();

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Audit Orphaned Spotlight Search Preference Rules".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Info,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: format!(
                    "Found {} uninstalled third-party app bundle ID(s) still listed in `com.apple.Spotlight` `EnabledPreferenceRules`.",
                    orphans.len()
                ),
                evidence,
                why_it_matters: "Leftover Spotlight preference rules reference removed apps and clutter Spotlight settings.".to_string(),
                expected_outcome: "Review and prune stale third-party bundle IDs in Spotlight settings while preserving `System.*` and `com.apple.*` rules.".to_string(),
                rollback_note: Some("Read-only audit; back up `defaults read com.apple.Spotlight EnabledPreferenceRules` before editing.".to_string()),
            },
            action: OptimizationAction::Advisory {
                manual_steps: vec![
                    "Inspect `defaults read com.apple.Spotlight EnabledPreferenceRules`.".to_string(),
                    "Toggle or remove entries for uninstalled apps in System Settings -> Siri & Spotlight, or rewrite the array excluding stale third-party bundle IDs.".to_string(),
                ],
                docs_hint: Some("Read-only advisory; preserves all `System.*`, `com.apple.*`, and uppercase Spotlight rules.".to_string()),
            },
            reversible: true,
        }]
    }
}

struct MacosSystemDbsPruneRule;

impl OptimizationRule for MacosSystemDbsPruneRule {
    fn id(&self) -> &'static str {
        "opt.macos.system_dbs_prune"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let oversized = find_oversized_macos_system_dbs(&ctx.paths.home);
        if oversized.is_empty() {
            return Vec::new();
        }

        let evidence: Vec<String> = oversized
            .iter()
            .map(|db| {
                format!(
                    "{}: {} at {} (threshold > {})",
                    db.label,
                    format_mib(db.size_bytes),
                    db.path.display(),
                    format_mib(db.threshold_bytes)
                )
            })
            .collect();

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Inspect Oversized macOS Quarantine / Notification / CoreDuet DBs".to_string(),
            category: OptimizationCategory::Storage,
            severity: OptimizationSeverity::Warning,
            risk: OptimizationRisk::Moderate,
            summary: OptimizationSummary {
                root_cause: format!(
                    "Detected {} macOS system metadata database(s) exceeding safe size thresholds (>50 MiB / >100 MiB).",
                    oversized.len()
                ),
                evidence,
                why_it_matters: "QuarantineEventsV2, NotificationCenter, and CoreDuet knowledge databases grow unboundedly over years of downloads and notifications, consuming disk space and slowing LaunchServices/notification queries.".to_string(),
                expected_outcome: "Safely audit and prune old rows or reset stale NotificationCenter/Quarantine history without breaking SIP-protected system components.".to_string(),
                rollback_note: Some("Back up the database before pruning; deleting QuarantineEventsV2 clears download origin history shown in Finder Get Info.".to_string()),
            },
            action: OptimizationAction::Advisory {
                manual_steps: vec![
                    "For QuarantineEventsV2 (`com.apple.LaunchServices.QuarantineEventsV2`): back up first, then prune old entries via `sqlite3 <db> \"DELETE FROM LSQuarantineEvent WHERE LSQuarantineTimeStamp < ...; VACUUM;\"`.".to_string(),
                    "For NotificationCenter / CoreDuet (`knowledgeC.db`): inspect growth before removing; reboot or `killall usernoted` after resetting NotificationCenter DB.".to_string(),
                ],
                docs_hint: Some("Advisory-only because system metadata databases store user download/notification history.".to_string()),
            },
            reversible: false,
        }]
    }
}

struct LinuxDnsFlushRule;

impl OptimizationRule for LinuxDnsFlushRule {
    fn id(&self) -> &'static str {
        "opt.linux.dns_flush"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Linux(_))
    }

    fn inspect(&self, _ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("resolvectl") {
            return Vec::new();
        }
        let mut route_outputs = Vec::new();
        if has_in_path("ip") {
            if let Some((true, out, _)) =
                probe_command_output("ip", &["route", "show", "default"], PROBE_TIMEOUT)
            {
                route_outputs.push(out);
            }
            if let Some((true, out, _)) =
                probe_command_output("ip", &["-6", "route", "show", "default"], PROBE_TIMEOUT)
            {
                route_outputs.push(out);
            }
        }
        if is_vpn_active_from_routes(&route_outputs.join("\n")) {
            return Vec::new();
        }

        let resolved_active = probe_command_output("resolvectl", &["statistics"], PROBE_TIMEOUT)
            .is_some_and(|(ok, out, _)| ok && parse_systemd_resolved_active(&out));
        if !resolved_active {
            return Vec::new();
        }

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Flush systemd-resolved DNS Cache".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Info,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: "systemd-resolved is active and no VPN default route (`tun*`/`wg*`/`tailscale*`) is active.".to_string(),
                evidence: vec![
                    "systemd-resolved active (`resolvectl statistics` succeeded)".to_string(),
                    "No active VPN default route detected".to_string(),
                ],
                why_it_matters: "Clearing stale cached DNS records resolves outdated endpoints after network or `/etc/hosts` changes without affecting VPN split-DNS.".to_string(),
                expected_outcome: "Runs `resolvectl flush-caches` to clear the local systemd-resolved DNS cache.".to_string(),
                rollback_note: Some("Safe and temporary; cache repopulates automatically on subsequent DNS queries.".to_string()),
            },
            action: OptimizationAction::Command {
                program: "resolvectl".to_string(),
                args: vec!["flush-caches".to_string()],
                requires_elevation: None,
            },
            reversible: true,
        }]
    }
}

struct LinuxFailedSystemdUnitsRule;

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

struct LinuxBrokenDesktopEntriesRule;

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

struct WindowsDnsFlushRule;

impl OptimizationRule for WindowsDnsFlushRule {
    fn id(&self) -> &'static str {
        "opt.windows.dns_flush"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Windows { .. })
    }

    fn inspect(&self, _ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("ipconfig") {
            return Vec::new();
        }

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Flush Windows DNS Resolver Cache".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Info,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: "Windows DNS Client service caches positive and negative name lookups that can become stale across network transitions.".to_string(),
                evidence: vec!["ipconfig.exe is available on Windows host".to_string()],
                why_it_matters: "Flushing the DNS resolver cache clears stale records after router, VPN, or hosts-file updates.".to_string(),
                expected_outcome: "Runs `ipconfig /flushdns` at user level to reset the Windows DNS resolver cache.".to_string(),
                rollback_note: Some("Safe and temporary; Windows repopulates DNS records automatically on subsequent lookups.".to_string()),
            },
            action: OptimizationAction::Command {
                program: "ipconfig".to_string(),
                args: vec!["/flushdns".to_string()],
                requires_elevation: None,
            },
            reversible: true,
        }]
    }
}

struct WindowsExplorerIconCacheRule;

impl OptimizationRule for WindowsExplorerIconCacheRule {
    fn id(&self) -> &'static str {
        "opt.windows.explorer_icon_cache"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Windows { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let explorer_dir = ctx
            .paths
            .expand_template("%LOCALAPPDATA%/Microsoft/Windows/Explorer")
            .unwrap_or_else(|| {
                ctx.paths
                    .home
                    .join("AppData/Local/Microsoft/Windows/Explorer")
            });
        let (total_bytes, file_count) = measure_windows_explorer_caches(&explorer_dir);
        if total_bytes <= WINDOWS_EXPLORER_CACHE_THRESHOLD_BYTES {
            return Vec::new();
        }

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Reset Oversized Windows Explorer Icon & Thumbnail Caches".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Info,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: format!(
                    "Windows Explorer iconcache_*.db / thumbcache_*.db files exceed 200 MiB ({}).",
                    format_mib(total_bytes)
                ),
                evidence: vec![
                    format!("Directory: {}", explorer_dir.display()),
                    format!(
                        "Matched {file_count} iconcache/thumbcache DB file(s) totaling {}",
                        format_mib(total_bytes)
                    ),
                ],
                why_it_matters: "Oversized or corrupted Explorer icon/thumbnail caches waste disk space and can cause blank icons or slow File Explorer folder rendering.".to_string(),
                expected_outcome: "Clears stale `iconcache_*.db` and `thumbcache_*.db` files safely so Windows Explorer rebuilds fresh caches on demand.".to_string(),
                rollback_note: Some("Safe cache reset; Explorer regenerates icon and thumbnail databases automatically as folders are viewed.".to_string()),
            },
            action: OptimizationAction::Advisory {
                manual_steps: vec![
                    "Run Windows Disk Cleanup (`cleanmgr`) and check \"Thumbnails\", or restart `explorer.exe` after clearing caches.".to_string(),
                    "In a command prompt: `taskkill /f /im explorer.exe && del /a /q \"%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer\\iconcache_*.db\" \"%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer\\thumbcache_*.db\" && start explorer.exe`.".to_string(),
                ],
                docs_hint: Some("Advisory-only so File Explorer is never forcefully terminated mid-session without user action.".to_string()),
            },
            reversible: true,
        }]
    }
}

/// Parses `~/.wslconfig` content and returns `true` when `sparseVhd=true` is enabled inside
/// the `[wsl2]` section (case-insensitive).
pub fn parse_wslconfig_sparse_vhd(content: &str) -> bool {
    let mut in_wsl2 = false;
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let section = trimmed[1..trimmed.len() - 1].trim();
            in_wsl2 = section.eq_ignore_ascii_case("wsl2");
            continue;
        }
        if in_wsl2 && let Some((key, val)) = trimmed.split_once('=') {
            let val_clean = val.split(['#', ';']).next().unwrap_or("").trim();
            if key.trim().eq_ignore_ascii_case("sparseVhd")
                && val_clean.eq_ignore_ascii_case("true")
            {
                return true;
            }
        }
    }
    false
}

/// Builds the `opt.vm.wsl_vhdx_compact` advisory recommendation when one or more `.vhdx` files
/// meet or exceed the 10 GiB threshold.
pub fn build_wsl_vhdx_recommendation(
    vhdx_files: &[(PathBuf, u64)],
    sparse_enabled: bool,
) -> Option<OptimizationRecommendation> {
    let mut oversized: Vec<&(PathBuf, u64)> = vhdx_files
        .iter()
        .filter(|(_, size)| *size >= TEN_GIB)
        .collect();
    if oversized.is_empty() {
        return None;
    }

    oversized.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut evidence: Vec<String> = oversized
        .iter()
        .map(|(path, size)| format!("{} ({})", path.display(), format_gib(*size)))
        .collect();
    evidence.push(format!(
        ".wslconfig sparseVhd: {}",
        if sparse_enabled {
            "true (sparse VHD enabled)"
        } else {
            "false / unset (consider enabling sparseVhd=true in ~/.wslconfig)"
        }
    ));

    let mut manual_steps = vec![
        "1. Save all work inside WSL2 and Docker Desktop, then shut down WSL2: `wsl --shutdown`"
            .to_string(),
    ];
    for (path, _) in oversized.iter().take(5) {
        manual_steps.push(format!(
            "PowerShell (Admin, Hyper-V): `Optimize-VHD -Path \"{}\" -Mode Full`",
            path.display()
        ));
        manual_steps.push(format!(
            "Or diskpart (Admin): `select vdisk file=\"{}\"` -> `attach vdisk readonly` -> `compact vdisk` -> `detach vdisk`",
            path.display()
        ));
    }
    if !sparse_enabled {
        manual_steps.push(
            "Enable sparse VHD auto-reclaim (WSL 2.0+): `wsl --manage <distro> --set-sparse true` (or add `sparseVhd=true` under `[wsl2]` in `%USERPROFILE%\\.wslconfig`)"
                .to_string(),
        );
    }

    Some(OptimizationRecommendation {
        id: "opt.vm.wsl_vhdx_compact".to_string(),
        title: "Compact Oversized WSL2 / Docker .vhdx Virtual Disks".to_string(),
        category: OptimizationCategory::Virtualization,
        severity: OptimizationSeverity::Warning,
        risk: OptimizationRisk::Caution,
        summary: OptimizationSummary {
            root_cause: "WSL2/Docker dynamic .vhdx virtual disks grow as files are written but do not auto-shrink when files are deleted inside Linux.".to_string(),
            evidence,
            why_it_matters: "Can trap 50–150+ GiB of reclaimed space on the Windows host drive.".to_string(),
            expected_outcome: "Compacting .vhdx reclaims zeroed/unused blocks back to Windows NTFS.".to_string(),
            rollback_note: Some(
                "IMPORTANT: Running wsl --shutdown terminates ALL active WSL2 distributions and Docker Desktop containers. Save all work first; never run inside automated timers."
                    .to_string(),
            ),
        },
        action: OptimizationAction::Advisory {
            manual_steps,
            docs_hint: Some(
                "Advisory-only so `wsl --shutdown` never terminates active WSL2 or Docker Desktop sessions without explicit user intervention."
                    .to_string(),
            ),
        },
        reversible: true,
    })
}

struct WslVhdxCompactRule;

impl OptimizationRule for WslVhdxCompactRule {
    fn id(&self) -> &'static str {
        "opt.vm.wsl_vhdx_compact"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Windows { .. } | OsKind::MacOs { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let images = discover_vm_disk_images(ctx.paths);
        build_vm_disk_compaction_recommendation(&images)
            .into_iter()
            .collect()
    }
}

/// Builds the `opt.vm.wsl_vhdx_compact` advisory recommendation from discovered [`VmDiskImage`]s,
/// gating on `physical_bytes >= 10 GiB` (comparing physical vs apparent size) and supporting
/// both Windows `.vhdx` and macOS Docker `.raw` / OrbStack / Lima virtual disks.
pub fn build_vm_disk_compaction_recommendation(
    images: &[VmDiskImage],
) -> Option<OptimizationRecommendation> {
    let mut oversized: Vec<&VmDiskImage> = images
        .iter()
        .filter(|img| img.physical_bytes >= TEN_GIB)
        .collect();
    if oversized.is_empty() {
        return None;
    }

    oversized.sort_by(|a, b| {
        b.physical_bytes
            .cmp(&a.physical_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });

    let has_windows_vhdx = oversized.iter().any(|img| {
        matches!(
            img.kind,
            VmDiskKind::Wsl2Vhdx | VmDiskKind::DockerDesktopVhdx
        )
    });
    let has_macos_disk = oversized.iter().any(|img| {
        matches!(
            img.kind,
            VmDiskKind::DockerDesktopRaw | VmDiskKind::OrbStackDisk | VmDiskKind::LimaDisk
        )
    });

    let mut evidence: Vec<String> = oversized
        .iter()
        .map(|img| {
            format!(
                "{}: {} — physical: {}, apparent: {}",
                img.label,
                img.path.display(),
                format_gib(img.physical_bytes),
                format_gib(img.apparent_bytes)
            )
        })
        .collect();

    let sparse_state = oversized.iter().find_map(|img| img.sparse_vhd_enabled);
    if has_windows_vhdx {
        evidence.push(format!(
            ".wslconfig sparseVhd: {}",
            match sparse_state {
                Some(true) => "true (sparse VHD enabled)",
                Some(false) | None =>
                    "false / unset (consider enabling sparseVhd=true in ~/.wslconfig)",
            }
        ));
    }

    let mut manual_steps = Vec::new();
    if has_windows_vhdx {
        manual_steps.push(
            "1. Save all work inside WSL2 and Docker Desktop, then shut down WSL2: `wsl --shutdown`"
                .to_string(),
        );
        for img in oversized
            .iter()
            .filter(|i| matches!(i.kind, VmDiskKind::Wsl2Vhdx | VmDiskKind::DockerDesktopVhdx))
            .take(5)
        {
            manual_steps.push(format!(
                "PowerShell (Admin, Hyper-V): `Optimize-VHD -Path \"{}\" -Mode Full`",
                img.path.display()
            ));
            manual_steps.push(format!(
                "Or diskpart (Admin): `select vdisk file=\"{}\"` -> `attach vdisk readonly` -> `compact vdisk` -> `detach vdisk`",
                img.path.display()
            ));
        }
        if sparse_state != Some(true) {
            manual_steps.push(
                "Enable sparse VHD auto-reclaim (WSL 2.0+): `wsl --manage <distro> --set-sparse true` (or add `sparseVhd=true` under `[wsl2]` in `%USERPROFILE%\\.wslconfig`)"
                    .to_string(),
            );
        }
    }
    if has_macos_disk {
        manual_steps.push(
            "For Docker Desktop macOS (`Docker.raw`): inspect usage with `docker system df`, prune unused data with `docker system prune`, or adjust Virtual disk limit in Docker Desktop -> Settings -> Resources."
                .to_string(),
        );
        manual_steps.push(
            "For OrbStack / Lima: stop unused instances (`orb stop` / `limactl stop <name>`) before reclaiming or pruning guest images inside the VM."
                .to_string(),
        );
    }

    let title = if has_windows_vhdx && !has_macos_disk {
        "Compact Oversized WSL2 / Docker .vhdx Virtual Disks".to_string()
    } else if has_macos_disk && !has_windows_vhdx {
        "Inspect Oversized Docker .raw / VM Virtual Disks".to_string()
    } else {
        "Compact Oversized WSL2 / Docker / VM Virtual Disks".to_string()
    };

    let rollback_note = if has_windows_vhdx {
        "IMPORTANT: Running wsl --shutdown terminates ALL active WSL2 distributions and Docker Desktop containers. Save all work first; never run inside automated timers."
    } else {
        "Advisory-only: inspect running containers and VMs before pruning or compacting virtual disk images."
    };

    Some(OptimizationRecommendation {
        id: "opt.vm.wsl_vhdx_compact".to_string(),
        title,
        category: OptimizationCategory::Virtualization,
        severity: OptimizationSeverity::Warning,
        risk: OptimizationRisk::Caution,
        summary: OptimizationSummary {
            root_cause: "Dynamic VM/container virtual disk images (.vhdx / Docker.raw / diffdisk) grow physically as data is written and rarely shrink automatically after guest deletions.".to_string(),
            evidence,
            why_it_matters: "Can trap 50–150+ GiB of reclaimed space on the host drive even when guest Linux reports free space.".to_string(),
            expected_outcome: "Compacting or pruning virtual disk images reclaims unused physical blocks back to the host filesystem.".to_string(),
            rollback_note: Some(rollback_note.to_string()),
        },
        action: OptimizationAction::Advisory {
            manual_steps,
            docs_hint: Some(
                "Advisory-only so active VM or Docker Desktop sessions are never terminated without explicit user action."
                    .to_string(),
            ),
        },
        reversible: true,
    })
}

/// Re-verifies at `ApplyOptimization` time that a target SQLite database for
/// `opt.macos.sqlite_vacuum` has no active owning process, no active `-wal`/`-shm` activity,
/// and passes [`SafetyGuard::validate_path`].
pub(crate) fn verify_sqlite_vacuum_safe_at_apply(
    db_path: &Path,
    inspector: &dyn ProcessInspector,
    guard: &SafetyGuard,
) -> Result<(), String> {
    guard
        .validate_path(db_path, None)
        .map_err(|err| format!("SQLite VACUUM target rejected by safety guard: {err}"))?;

    let procs = inspector.list_processes().map_err(|err| {
        format!("Process probe inconclusive (fail-closed) before SQLite VACUUM: {err}")
    })?;

    let path_lower = db_path.to_string_lossy().to_ascii_lowercase();
    let mut owning_proc_names: Vec<&str> = Vec::new();
    if path_lower.contains("safari") {
        owning_proc_names.extend(["Safari", "com.apple.Safari"]);
    }
    if path_lower.contains("messages") || path_lower.ends_with("chat.db") {
        owning_proc_names.extend(["Messages", "imagent"]);
    }
    if path_lower.contains("/mail/") || path_lower.ends_with("envelope index") {
        owning_proc_names.push("Mail");
    }

    if let Some(running) = procs.iter().find(|p| {
        owning_proc_names
            .iter()
            .any(|target| p.name.eq_ignore_ascii_case(target))
    }) {
        return Err(format!(
            "Skipped SQLite VACUUM: owning application `{}` (PID {}) is currently running",
            running.name, running.pid
        ));
    }

    guard
        .check_sqlite_wal_in_use(db_path, false)
        .map_err(|err| format!("Skipped SQLite VACUUM: {err}"))?;

    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use broomie_monitor::{BatteryHealth, DiskSmartHealth};
    use broomie_platform::{MockProcessBackend, ProcessInfo, ProcessStatus};
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn hardware_health_rule_fires_on_smart_wear_temp_failure_or_battery_degradation() {
        let healthy = HardwareHealthSnapshot {
            battery: Some(BatteryHealth {
                present: true,
                percent: Some(90.0),
                charging: false,
                cycle_count: Some(120),
                max_capacity_percent: Some(94.0),
                detail: "90%".to_string(),
            }),
            smart_disks: vec![DiskSmartHealth {
                device: "/dev/nvme0".to_string(),
                model: Some("Samsung 990 PRO".to_string()),
                wear_percent_used: Some(5),
                temperature_celsius: Some(42.0),
                power_on_hours: Some(500),
                data_units_written_tb: Some(12.0),
                healthy: Some(true),
                detail: "healthy".to_string(),
            }],
        };
        assert!(evaluate_hardware_health_recommendation(&healthy).is_none());

        let worn_and_hot = HardwareHealthSnapshot {
            battery: Some(BatteryHealth {
                present: true,
                percent: Some(50.0),
                charging: true,
                cycle_count: Some(850),
                max_capacity_percent: Some(74.5),
                detail: "degraded".to_string(),
            }),
            smart_disks: vec![DiskSmartHealth {
                device: "/dev/nvme0".to_string(),
                model: Some("WD Black".to_string()),
                wear_percent_used: Some(85),
                temperature_celsius: Some(74.0),
                power_on_hours: Some(9000),
                data_units_written_tb: Some(400.0),
                healthy: Some(false),
                detail: "failing".to_string(),
            }],
        };
        let rec = evaluate_hardware_health_recommendation(&worn_and_hot)
            .expect("should recommend hardware inspection");
        assert_eq!(rec.id, "opt.hardware.health");
        assert_eq!(rec.severity, OptimizationSeverity::Critical);
        assert!(matches!(rec.action, OptimizationAction::Advisory { .. }));
        let ev = rec.summary.evidence.join("\n");
        assert!(ev.contains("FAILED"));
        assert!(ev.contains("85%"));
        assert!(ev.contains("74.0"));
        assert!(ev.contains("74.5%"));
        assert!(ev.contains("850 cycles"));
    }

    #[test]
    fn btrfs_snapshots_advisory_rule_fires_advisory_only_when_root_btrfs_and_snapshots_exist() {
        assert!(evaluate_btrfs_snapshot_advisory(false, true, Some(10)).is_none());
        assert!(evaluate_btrfs_snapshot_advisory(true, false, None).is_none());

        let rec = evaluate_btrfs_snapshot_advisory(true, true, Some(14))
            .expect("should emit btrfs snapshots advisory");
        assert_eq!(rec.id, "opt.storage.btrfs_snapshots");
        assert_eq!(rec.severity, OptimizationSeverity::Warning);
        match &rec.action {
            OptimizationAction::Advisory { manual_steps, .. } => {
                let joined = manual_steps.join("\n");
                assert!(joined.contains("sudo snapper -c root list"));
                assert!(joined.contains("sudo btrfs subvolume list /"));
                assert!(joined.contains("sudo btrfs filesystem usage -h /"));
            }
            other => panic!("expected Advisory action, got {other:?}"),
        }
    }

    #[test]
    fn vm_discard_advisory_fires_when_all_non_optical_disks_have_zero_discard_and_ignores_sr() {
        let optical_only = vec![BlockDiscardInfo {
            name: "sr0".to_string(),
            discard_max_bytes: 0,
        }];
        assert!(evaluate_vm_discard_advisory("QEMU/KVM", &optical_only).is_none());

        let all_zero = vec![
            BlockDiscardInfo {
                name: "sda".to_string(),
                discard_max_bytes: 0,
            },
            BlockDiscardInfo {
                name: "sr0".to_string(),
                discard_max_bytes: 0,
            },
        ];
        let rec = evaluate_vm_discard_advisory("Proxmox / QEMU-KVM", &all_zero)
            .expect("must warn even when ALL disks have discard_max_bytes == 0");
        assert_eq!(rec.severity, OptimizationSeverity::Critical);
        assert!(rec.summary.root_cause.contains("discard_max_bytes = 0"));
        assert!(!rec.summary.evidence.join("\n").contains("sr0"));
    }

    #[test]
    fn btrfs_discard_backing_device_check_blocks_non_discard_devices() {
        let block_devs = vec![
            BlockDiscardInfo {
                name: "sda".to_string(),
                discard_max_bytes: 0,
            },
            BlockDiscardInfo {
                name: "nvme0n1".to_string(),
                discard_max_bytes: 4_194_304,
            },
        ];
        assert!(!backing_device_supports_discard("/dev/sda1", &block_devs));
        assert!(backing_device_supports_discard(
            "/dev/nvme0n1p2",
            &block_devs
        ));
        assert!(backing_device_supports_discard("/dev/sda1", &[]));
    }

    #[test]
    fn vm_disk_compaction_compares_physical_vs_apparent_and_handles_docker_raw() {
        let sparse_but_small = VmDiskImage {
            id: "dev.vm_compact:1".to_string(),
            kind: VmDiskKind::Wsl2Vhdx,
            label: "WSL2 Virtual Disk (Ubuntu)".to_string(),
            path: PathBuf::from(r"C:\wsl\ext4.vhdx"),
            apparent_bytes: 64 * 1024 * 1024 * 1024,
            physical_bytes: 2 * 1024 * 1024 * 1024,
            sparse_vhd_enabled: Some(true),
        };
        assert!(build_vm_disk_compaction_recommendation(&[sparse_but_small]).is_none());

        let docker_raw = VmDiskImage {
            id: "dev.vm_compact:2".to_string(),
            kind: VmDiskKind::DockerDesktopRaw,
            label: "Docker Desktop macOS Disk (Docker.raw)".to_string(),
            path: PathBuf::from(
                "/Users/alice/Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw",
            ),
            apparent_bytes: 64 * 1024 * 1024 * 1024,
            physical_bytes: 28 * 1024 * 1024 * 1024,
            sparse_vhd_enabled: None,
        };
        let rec = build_vm_disk_compaction_recommendation(&[docker_raw])
            .expect("physical >= 10 GiB Docker.raw should trigger recommendation");
        let ev = rec.summary.evidence.join("\n");
        assert!(ev.contains("physical: 28.0 GiB"));
        assert!(ev.contains("apparent: 64.0 GiB"));
        assert!(ev.contains("Docker.raw"));
    }

    #[test]
    fn sqlite_vacuum_apply_recheck_blocks_running_app_and_active_wal() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let db_path = home.join("Library/Safari/History.db");
        std::fs::create_dir_all(db_path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&db_path, b"SQLite format 3\0").expect("write db");

        let paths = StandardPaths::for_home(home);
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);

        // 1. Running Safari blocks apply
        let safari_running = MockProcessBackend::new(
            vec![ProcessInfo {
                pid: 555,
                ppid: Some(1),
                pgid: Some(555),
                name: "Safari".to_string(),
                cmd: vec!["Safari".to_string()],
                exe: None,
                cwd: None,
                status: ProcessStatus::Running,
                cpu_percent: 1.0,
                memory_bytes: 1024,
                written_bytes: 0,
                start_time_secs: 1,
                run_time_secs: 10,
                listening_ports: Vec::new(),
            }],
            9999,
        );
        let err_proc = verify_sqlite_vacuum_safe_at_apply(&db_path, &safari_running, &guard)
            .expect_err("running Safari must block VACUUM at apply time");
        assert!(err_proc.contains("Safari"));

        // 2. Active recent -wal blocks apply even when app is idle
        let idle = MockProcessBackend::default();
        let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
        std::fs::write(&wal_path, vec![1u8; 64]).expect("write active wal");
        let err_wal = verify_sqlite_vacuum_safe_at_apply(&db_path, &idle, &guard)
            .expect_err("active WAL must block VACUUM at apply time");
        assert!(err_wal.contains("WAL"));

        // 3. Removing active WAL allows apply
        std::fs::remove_file(&wal_path).expect("remove wal");
        verify_sqlite_vacuum_safe_at_apply(&db_path, &idle, &guard)
            .expect("idle app with no active WAL passes apply-time check");
    }
}
