use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use broomie_platform::{ElevationPlan, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths};
use serde::{Deserialize, Serialize};

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_PROBE_OUTPUT_BYTES: usize = 512 * 1024;
const JOURNALD_THRESHOLD_BYTES: u64 = 500 * 1024 * 1024;
const QUICKLOOK_THRESHOLD_BYTES: u64 = 200 * 1024 * 1024;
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
        // Linux storage, filesystem, VM & journald rules
        reg.register(Box::new(FstrimTimerRule));
        reg.register(Box::new(FstrimNowRule));
        reg.register(Box::new(BtrfsDiscardRule));
        reg.register(Box::new(LuksDiscardRule));
        reg.register(Box::new(VmDiscardAdvisoryRule));
        reg.register(Box::new(BtrfsHealthRule));
        reg.register(Box::new(JournaldCapRule));
        // macOS safe rules
        reg.register(Box::new(MacosDsStoreNetworkRule));
        reg.register(Box::new(MacosQuickLookCacheRule));
        reg.register(Box::new(MacosLaunchAgentsAuditRule));
        // Windows safe rules
        reg.register(Box::new(WindowsTrimDisabledRule));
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
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let oct = &raw[i + 1..i + 4];
            if let Ok(val) = u8::from_str_radix(oct, 8) {
                out.push(val as char);
                i += 4;
                continue;
            }
        }
        if let Some(ch) = raw[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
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
    let mut child = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let started = Instant::now();

    std::thread::scope(|scope| {
        let out_h = scope.spawn(move || read_bounded_pipe(stdout_pipe, MAX_PROBE_OUTPUT_BYTES));
        let err_h = scope.spawn(move || read_bounded_pipe(stderr_pipe, MAX_PROBE_OUTPUT_BYTES));

        let status = loop {
            if started.elapsed() >= timeout {
                if let Err(err) = child.kill() {
                    tracing::debug!(%err, "failed killing timed-out probe process");
                }
                if let Err(err) = child.wait() {
                    tracing::debug!(%err, "failed reaping timed-out probe process");
                }
                return None;
            }
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(_) => return None,
            }
        }?;

        let stdout = out_h.join().unwrap_or_default();
        let stderr = err_h.join().unwrap_or_default();
        Some((status.success(), stdout, stderr))
    })
}

fn read_bounded_pipe(pipe: Option<impl Read>, max_bytes: usize) -> String {
    let Some(mut reader) = pipe else {
        return String::new();
    };
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 2048];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() < max_bytes {
                    let keep = (max_bytes - buf.len()).min(n);
                    buf.extend_from_slice(&chunk[..keep]);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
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

        let mut recs = Vec::new();
        for (idx, (device, mut entries)) in devices.into_iter().enumerate() {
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
        let discard_devs: Vec<&BlockDiscardInfo> = block_devs
            .iter()
            .filter(|d| d.discard_max_bytes > 0)
            .collect();
        if discard_devs.is_empty() {
            return Vec::new();
        }

        let missing_discard_devs: Vec<&BlockDiscardInfo> = block_devs
            .iter()
            .filter(|d| d.discard_max_bytes == 0 && !d.name.starts_with("sr"))
            .collect();

        let mut evidence: Vec<String> = vec![format!("Hypervisor detected: {hypervisor}")];
        for dev in &block_devs {
            if dev.name.starts_with("sr") {
                continue;
            }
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

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: format!("Verify Thin-Pool Discard Chain in {hypervisor} Guest"),
            category: OptimizationCategory::Virtualization,
            severity,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: format!(
                    "Running inside a {hypervisor} VM guest with discard-capable virtual disks."
                ),
                evidence,
                why_it_matters: "Virtual disk space reclamation requires the full chain: guest discard (fstrim/discard=async) -> hypervisor virtual controller (discard=on / unmap) -> host thin pool. Missing discard on ANY secondary data disk (e.g. scsi1) or resizing virtual disks when the host pool is full can trigger guest `io-error` pauses.".to_string(),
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
        }]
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
