use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use broomie_platform::{
    ProcessInspector, compute_protected_ancestors, is_critical_session_process,
    is_critical_sleep_target,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sysinfo::{
    Components, CpuRefreshKind, Disks, Gpus, MemoryRefreshKind, Networks, ProcessRefreshKind,
    ProcessesToUpdate, RefreshKind, System, UpdateKind, Users,
};

use crate::error::MonitorError;
use crate::network::{ProcessBandwidthSnapshot, sample_single_process_endpoints};

const TOP_PROCESS_LIMIT: usize = 40;
const TOP_PROCESS_CPU_QUOTA: usize = 15;
const TOP_PROCESS_RAM_QUOTA: usize = 15;
const TOP_PROCESS_DISK_QUOTA: usize = 10;
const REPLAY_RING_TOP_PROCESS_LIMIT: usize = 10;
const MAX_WAKEUP_SAMPLE_PIDS: usize = 64;

/// Configurable per-subsystem refresh cadence (in sample ticks) for [`ResourceMonitor`].
///
/// Live CPU, memory, swap, network throughput, and per-process CPU/RAM/disk-I/O deltas always
/// refresh on every [`ResourceMonitor::sample`] tick, while expensive metadata and hardware
/// probes refresh on independent cadences (every `N` ticks, starting on tick `0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceSampleCadence {
    /// Refresh mounted disk list, capacity, and disk I/O every `N` ticks (`>= 1`). Default: `5`.
    pub disk_refresh_ticks: u64,
    /// Refresh thermal sensor components every `N` ticks (`>= 1`). Default: `3`.
    pub component_refresh_ticks: u64,
    /// Refresh GPU utilization backends every `N` ticks (`>= 1`). Default: `3`.
    pub gpu_refresh_ticks: u64,
    /// Refresh per-process context-switch / wakeup rates every `N` ticks (`>= 1`). Default: `2`.
    pub wakeup_refresh_ticks: u64,
}

impl Default for ResourceSampleCadence {
    fn default() -> Self {
        Self {
            disk_refresh_ticks: 5,
            component_refresh_ticks: 3,
            gpu_refresh_ticks: 3,
            wakeup_refresh_ticks: 2,
        }
    }
}

impl ResourceSampleCadence {
    /// Returns a cadence where every probe refreshes on every single tick (`1`).
    #[must_use]
    pub const fn every_tick() -> Self {
        Self {
            disk_refresh_ticks: 1,
            component_refresh_ticks: 1,
            gpu_refresh_ticks: 1,
            wakeup_refresh_ticks: 1,
        }
    }

    /// Clamps zero intervals to `1` so modulo cadence checks never divide by zero.
    #[must_use]
    pub const fn normalized(self) -> Self {
        Self {
            disk_refresh_ticks: if self.disk_refresh_ticks == 0 {
                1
            } else {
                self.disk_refresh_ticks
            },
            component_refresh_ticks: if self.component_refresh_ticks == 0 {
                1
            } else {
                self.component_refresh_ticks
            },
            gpu_refresh_ticks: if self.gpu_refresh_ticks == 0 {
                1
            } else {
                self.gpu_refresh_ticks
            },
            wakeup_refresh_ticks: if self.wakeup_refresh_ticks == 0 {
                1
            } else {
                self.wakeup_refresh_ticks
            },
        }
    }
}

/// Deterministic probe refresh counters exposed by [`ResourceMonitor::refresh_stats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceRefreshStats {
    /// Total number of [`ResourceMonitor::sample`] calls completed.
    pub sample_count: u64,
    /// Number of times mounted disk metadata & I/O stats were refreshed.
    pub disk_refreshes: u64,
    /// Number of times thermal component sensors were refreshed.
    pub component_refreshes: u64,
    /// Number of times GPU utilization probes were refreshed.
    pub gpu_refreshes: u64,
    /// Number of times per-process wakeup / context-switch probes ran.
    pub wakeup_refreshes: u64,
}

/// Qualitative energy impact tier derived from [`ProcessEnergyImpact::power_score`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnergyImpactTier {
    /// Minimal background power draw (`power_score < 8.0`).
    #[default]
    Low,
    /// Noticeable sustained CPU, I/O, or wakeup activity (`8.0..25.0`).
    Moderate,
    /// Significant battery/thermal impact (`25.0..60.0`).
    High,
    /// Heavy multi-resource power draw (`>= 60.0`).
    VeryHigh,
}

/// Per-process estimated energy impact combining CPU, wakeups, disk I/O, and GPU activity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessEnergyImpact {
    /// Process identifier.
    pub pid: u32,
    /// Executable or process name.
    pub name: String,
    /// Composite deterministic energy impact score (`>= 0.0`).
    pub power_score: f32,
    /// CPU utilization percentage.
    pub cpu_percent: f32,
    /// Context-switch / timer wakeups per second.
    pub wakeups_per_sec: f64,
    /// Combined disk read + write throughput in bytes per second.
    pub disk_io_bytes_per_sec: f64,
    /// Optional GPU busy percentage (`0.0..=100.0`).
    pub gpu_busy_percent: Option<f32>,
    /// Qualitative impact tier derived from `power_score`.
    pub impact_tier: EnergyImpactTier,
}

/// Input telemetry record for [`compute_process_energy_impacts`].
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessEnergyInput {
    /// Process identifier.
    pub pid: u32,
    /// Executable or process name.
    pub name: String,
    /// CPU utilization percentage.
    pub cpu_percent: f32,
    /// Context-switch / timer wakeups per second.
    pub wakeups_per_sec: f64,
    /// Combined disk read + write throughput in bytes per second.
    pub disk_io_bytes_per_sec: f64,
    /// Optional GPU busy percentage (`0.0..=100.0`).
    pub gpu_busy_percent: Option<f32>,
}

fn sanitize_nonneg_f32(v: f32) -> f32 {
    if v.is_finite() && v > 0.0 { v } else { 0.0 }
}

fn sanitize_nonneg_f64(v: f64) -> f64 {
    if v.is_finite() && v > 0.0 { v } else { 0.0 }
}

/// Computes deterministic `(power_score, impact_tier)` from sanitized per-process metrics.
#[must_use]
pub fn compute_process_energy_score(
    cpu_percent: f32,
    wakeups_per_sec: f64,
    disk_io_bytes_per_sec: f64,
    gpu_busy_percent: Option<f32>,
) -> (f32, EnergyImpactTier) {
    let cpu = f64::from(sanitize_nonneg_f32(cpu_percent));
    let wakeups = sanitize_nonneg_f64(wakeups_per_sec);
    let disk_bytes = sanitize_nonneg_f64(disk_io_bytes_per_sec);
    let gpu = gpu_busy_percent
        .map(sanitize_nonneg_f32)
        .map(|g| f64::from(g.min(100.0)))
        .unwrap_or(0.0);

    let wakeup_pts = (wakeups / 25.0).min(100.0);
    let disk_mib_s = disk_bytes / (1024.0 * 1024.0);
    let disk_pts = (disk_mib_s * 0.5).min(50.0);
    let gpu_pts = gpu * 0.6;

    let raw_score = cpu + wakeup_pts + disk_pts + gpu_pts;
    let power_score = ((raw_score * 100.0).round() / 100.0) as f32;
    let tier = if power_score >= 60.0 {
        EnergyImpactTier::VeryHigh
    } else if power_score >= 25.0 {
        EnergyImpactTier::High
    } else if power_score >= 8.0 {
        EnergyImpactTier::Moderate
    } else {
        EnergyImpactTier::Low
    };
    (power_score, tier)
}

/// Deterministically scores and ranks processes by estimated energy impact descending.
#[must_use]
pub fn compute_process_energy_impacts(
    inputs: &[ProcessEnergyInput],
    limit: usize,
) -> Vec<ProcessEnergyImpact> {
    if limit == 0 || inputs.is_empty() {
        return Vec::new();
    }

    #[derive(Clone, Copy)]
    struct ScoredEnergyCandidate {
        idx: usize,
        pid: u32,
        power_score: f32,
        cpu_percent: f32,
        wakeups_per_sec: f64,
        disk_io_bytes_per_sec: f64,
        gpu_busy_percent: Option<f32>,
        impact_tier: EnergyImpactTier,
    }

    let cmp_candidates = |a: &ScoredEnergyCandidate, b: &ScoredEnergyCandidate| {
        b.power_score
            .total_cmp(&a.power_score)
            .then_with(|| b.cpu_percent.total_cmp(&a.cpu_percent))
            .then_with(|| b.disk_io_bytes_per_sec.total_cmp(&a.disk_io_bytes_per_sec))
            .then_with(|| a.pid.cmp(&b.pid))
    };

    let mut candidates: Vec<ScoredEnergyCandidate> = inputs
        .iter()
        .enumerate()
        .map(|(idx, input)| {
            let cpu_percent = sanitize_nonneg_f32(input.cpu_percent);
            let wakeups_per_sec = sanitize_nonneg_f64(input.wakeups_per_sec);
            let disk_io_bytes_per_sec = sanitize_nonneg_f64(input.disk_io_bytes_per_sec);
            let gpu_busy_percent = input
                .gpu_busy_percent
                .filter(|g| g.is_finite())
                .map(|g| g.clamp(0.0, 100.0));
            let (power_score, impact_tier) = compute_process_energy_score(
                cpu_percent,
                wakeups_per_sec,
                disk_io_bytes_per_sec,
                gpu_busy_percent,
            );
            ScoredEnergyCandidate {
                idx,
                pid: input.pid,
                power_score,
                cpu_percent,
                wakeups_per_sec,
                disk_io_bytes_per_sec,
                gpu_busy_percent,
                impact_tier,
            }
        })
        .collect();

    if candidates.len() > limit {
        candidates.select_nth_unstable_by(limit - 1, cmp_candidates);
        candidates.truncate(limit);
    }
    candidates.sort_by(cmp_candidates);

    candidates
        .into_iter()
        .map(|c| ProcessEnergyImpact {
            pid: c.pid,
            name: inputs[c.idx].name.clone(),
            power_score: c.power_score,
            cpu_percent: c.cpu_percent,
            wakeups_per_sec: c.wakeups_per_sec,
            disk_io_bytes_per_sec: c.disk_io_bytes_per_sec,
            gpu_busy_percent: c.gpu_busy_percent,
            impact_tier: c.impact_tier,
        })
        .collect()
}

/// Per-disk capacity and I/O throughput statistics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskStats {
    /// Device or volume name.
    pub name: String,
    /// Filesystem mount point.
    pub mount_point: PathBuf,
    /// Total capacity in bytes.
    pub total_bytes: u64,
    /// Available space for non-root users in bytes.
    pub available_bytes: u64,
    /// Read throughput in bytes per second since previous sample.
    pub read_bytes_per_sec: f64,
    /// Write throughput in bytes per second since previous sample.
    pub write_bytes_per_sec: f64,
}

/// Breakdown of physical and virtual memory usage by kernel/OS role.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct MemoryComposition {
    /// Actively used working-set / anonymous memory in bytes.
    #[serde(default)]
    pub active_bytes: u64,
    /// Kernel non-pageable / wired memory in bytes.
    #[serde(default)]
    pub wired_bytes: u64,
    /// Memory held in OS swap/page compression (macOS VM compressor, Linux zswap/zram).
    #[serde(default)]
    pub compressed_bytes: u64,
    /// Reclaimable page/buffer/slab cache in bytes.
    #[serde(default)]
    pub cached_reclaimable_bytes: u64,
    /// Immediately free memory in bytes.
    #[serde(default)]
    pub free_bytes: u64,
    /// Used swap space in bytes.
    #[serde(default)]
    pub swap_used_bytes: u64,
    /// Total configured swap space in bytes.
    #[serde(default)]
    pub swap_total_bytes: u64,
    /// Virtual memory page-ins per second observed between monitor samples.
    #[serde(default)]
    pub page_ins_per_sec: Option<f64>,
    /// Virtual memory page-outs per second observed between monitor samples.
    #[serde(default)]
    pub page_outs_per_sec: Option<f64>,
    /// Swap-in operations per second observed between monitor samples.
    #[serde(default)]
    pub swap_ins_per_sec: Option<f64>,
    /// Swap-out operations per second observed between monitor samples.
    #[serde(default)]
    pub swap_outs_per_sec: Option<f64>,
}

/// Cumulative kernel VM paging/swap counters used to compute per-second rates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VmPagingCounters {
    pub page_ins: u64,
    pub page_outs: u64,
    pub swap_ins: u64,
    pub swap_outs: u64,
}

/// Heterogeneous CPU core cluster classification (e.g. Apple Silicon P/E cores, Intel hybrid).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CoreClusterKind {
    /// High-performance ("P") core.
    Performance,
    /// Power-efficient ("E") core.
    Efficiency,
    /// Homogeneous or unclassified logical core.
    #[default]
    Standard,
}

/// Top resource-consuming process summary.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TopProcessEntry {
    /// Process identifier.
    pub pid: u32,
    /// Executable or process name.
    pub name: String,
    /// CPU utilization percentage.
    pub cpu_percent: f32,
    /// Resident memory usage in bytes.
    pub mem_bytes: u64,
    /// Disk write rate in bytes per second since previous sample.
    pub disk_write_bytes_per_sec: f64,
    /// Composite energy impact score (`PowerScore`), if computed.
    #[serde(default)]
    pub energy_impact_score: Option<f32>,
    /// Parent process identifier, if known.
    #[serde(default)]
    pub ppid: Option<u32>,
    /// Disk read rate in bytes per second since previous sample.
    #[serde(default)]
    pub disk_read_bytes_per_sec: f64,
    /// Optional per-process network throughput (RX + TX bytes/sec) when available.
    #[serde(default)]
    pub network_bytes_per_sec: Option<f64>,
}

/// Static and cheap live host specification cached once per [`ResourceMonitor`] instance.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SystemHardwareSpec {
    /// CPU model / brand string.
    #[serde(default)]
    pub cpu_brand: String,
    /// Total logical CPU threads reported by the OS.
    #[serde(default)]
    pub logical_cores: usize,
    /// Performance thread count when hybrid topology is detected (`0` otherwise).
    #[serde(default)]
    pub p_cores: usize,
    /// Efficiency thread count when hybrid topology is detected (`0` otherwise).
    #[serde(default)]
    pub e_cores: usize,
    /// Total installed physical memory in bytes.
    #[serde(default)]
    pub total_memory_bytes: u64,
    /// Friendly OS name and version string, if exposed.
    #[serde(default)]
    pub os_version: Option<String>,
    /// Kernel release/version string, if exposed.
    #[serde(default)]
    pub kernel_version: Option<String>,
    /// Host uptime in seconds.
    #[serde(default)]
    pub uptime_secs: u64,
}

/// Point-in-time host resource telemetry snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceSnapshot {
    /// UTC capture timestamp.
    pub captured_at: DateTime<Utc>,
    /// Global CPU utilization percentage (0..100).
    pub cpu_total_percent: f32,
    /// Per-logical-core CPU utilization percentages.
    pub cpu_per_core: Vec<f32>,
    /// System load averages (1m, 5m, 15m).
    pub load_avg: [f64; 3],
    /// Total physical memory in bytes.
    pub mem_total_bytes: u64,
    /// Used physical memory in bytes.
    pub mem_used_bytes: u64,
    /// Available physical memory in bytes.
    pub mem_available_bytes: u64,
    /// Total swap space in bytes.
    pub swap_total_bytes: u64,
    /// Used swap space in bytes.
    pub swap_used_bytes: u64,
    /// Aggregate network receive rate in bytes/sec across non-loopback interfaces.
    pub net_rx_bytes_per_sec: f64,
    /// Aggregate network transmit rate in bytes/sec across non-loopback interfaces.
    pub net_tx_bytes_per_sec: f64,
    /// Cumulative received bytes across non-loopback interfaces.
    pub net_total_rx_bytes: u64,
    /// Cumulative transmitted bytes across non-loopback interfaces.
    pub net_total_tx_bytes: u64,
    /// Mounted disks and I/O throughput.
    pub disks: Vec<DiskStats>,
    /// Top processes ranked by CPU usage (tie-broken by memory).
    pub top_processes: Vec<TopProcessEntry>,
    /// Top processes ranked by estimated energy impact (`PowerScore`).
    #[serde(default)]
    pub process_energy: Vec<ProcessEnergyImpact>,
    /// Best-effort CPU package/core temperature in Celsius.
    pub cpu_temp_celsius: Option<f32>,
    /// Best-effort GPU temperature in Celsius.
    pub gpu_temp_celsius: Option<f32>,
    /// Best-effort GPU utilization percentage.
    pub gpu_usage_percent: Option<f32>,
    /// Detailed breakdown of physical/compressed/cached memory composition, if available.
    #[serde(default)]
    pub memory_composition: Option<MemoryComposition>,
    /// Per-logical-core cluster classification (`Performance`, `Efficiency`, or `Standard`).
    #[serde(default)]
    pub cpu_core_clusters: Vec<CoreClusterKind>,
    /// Cached host hardware spec + live uptime in seconds.
    #[serde(default)]
    pub hardware_spec: Option<SystemHardwareSpec>,
}

/// Sort column for [`build_process_tree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ProcessTreeSortBy {
    #[default]
    Cpu,
    Ram,
    DiskWrite,
    EnergyImpact,
    Network,
    Pid,
    Name,
}

/// Sort direction for [`build_process_tree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ProcessTreeSortDir {
    #[default]
    Desc,
    Asc,
}

/// Combined sort key and direction passed to [`build_process_tree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct ProcessTreeSort {
    pub by: ProcessTreeSortBy,
    pub dir: ProcessTreeSortDir,
}

impl ProcessTreeSort {
    /// Creates a new [`ProcessTreeSort`].
    #[must_use]
    pub const fn new(by: ProcessTreeSortBy, dir: ProcessTreeSortDir) -> Self {
        Self { by, dir }
    }
}

/// Flattened, indented row emitted by [`build_process_tree`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessTreeRow {
    /// Process identifier.
    pub pid: u32,
    /// Parent process identifier (if known).
    pub ppid: Option<u32>,
    /// Underlying [`TopProcessEntry`] telemetry for this process.
    pub entry: TopProcessEntry,
    /// Indentation depth (`0` for root rows).
    pub depth: usize,
    /// `true` when this node has one or more direct children present in the input slice.
    pub has_children: bool,
    /// Number of direct children under this node.
    pub child_count: usize,
    /// `true` when `pid` was in `collapsed_pids` (children are omitted from output).
    pub is_collapsed: bool,
    /// Sum of `cpu_percent` across this node and its entire descendant subtree.
    pub subtree_cpu_percent: f32,
    /// Sum of `mem_bytes` across this node and its entire descendant subtree.
    pub subtree_mem_bytes: u64,
}

/// Deep on-demand single-process telemetry inspected via `InspectProcessDetail`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessDetailSnapshot {
    /// Process identifier.
    pub pid: u32,
    /// Parent process identifier, if known.
    #[serde(default)]
    pub ppid: Option<u32>,
    /// Short executable/process name.
    pub name: String,
    /// Command-line `argv` tokens.
    #[serde(default)]
    pub cmdline: Vec<String>,
    /// Executable binary path, if readable.
    #[serde(default)]
    pub exe_path: Option<PathBuf>,
    /// Current working directory, if readable.
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    /// Owning username, if resolvable.
    #[serde(default)]
    pub user: Option<String>,
    /// Process uptime in seconds.
    #[serde(default)]
    pub uptime_secs: u64,
    /// Instantaneous CPU utilization percentage.
    #[serde(default)]
    pub cpu_percent: f32,
    /// Resident memory usage in bytes.
    #[serde(default)]
    pub mem_bytes: u64,
    /// OS thread count, if exposed.
    #[serde(default)]
    pub thread_count: Option<u32>,
    /// Open file descriptor / handle count, if exposed.
    #[serde(default)]
    pub open_fd_count: Option<u32>,
    /// Disk read throughput in bytes/sec.
    #[serde(default)]
    pub disk_read_bytes_per_sec: f64,
    /// Disk write throughput in bytes/sec.
    #[serde(default)]
    pub disk_write_bytes_per_sec: f64,
    /// TCP ports currently bound in `LISTEN` state by this process.
    #[serde(default)]
    pub listening_ports: Vec<u16>,
    /// Remote `ip:port` endpoints currently associated with this process.
    #[serde(default)]
    pub remote_endpoints: Vec<String>,
    /// Service-port and offline GeoIP/ASN enrichments for `remote_endpoints`.
    #[serde(default)]
    pub enriched_remotes: Vec<crate::network::EnrichedRemoteEndpoint>,
    /// `true` when terminating this PID is blocked (PID 0/1, self, ancestor, kernel/compositor/system).
    #[serde(default)]
    pub is_protected_system_pid: bool,
}

/// Stateful host resource telemetry collector backed by `sysinfo`.
pub struct ResourceMonitor {
    system: System,
    disks: Disks,
    networks: Networks,
    components: Option<Components>,
    gpus: Option<Gpus>,
    cadence: ResourceSampleCadence,
    stats: ResourceRefreshStats,
    last_sample_at: Instant,
    last_disk_refresh_at: Instant,
    cached_disks: Vec<DiskStats>,
    cached_temps: (Option<f32>, Option<f32>),
    cached_gpu_usage: Option<f32>,
    cached_core_clusters: Vec<CoreClusterKind>,
    cached_static_spec: SystemHardwareSpec,
    prev_vm_paging: Option<(Instant, VmPagingCounters)>,
    prev_ctxt_switches: HashMap<u32, u64>,
    cached_wakeup_rates: HashMap<u32, f64>,
    last_wakeup_refresh_at: Instant,
    #[cfg(target_os = "linux")]
    proc_status_scratch: String,
}

impl std::fmt::Debug for ResourceMonitor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResourceMonitor")
            .field("cpus", &self.system.cpus().len())
            .field("disks", &self.disks.len())
            .field("networks", &self.networks.len())
            .field("has_components", &self.components.is_some())
            .field("has_gpus", &self.gpus.is_some())
            .field("cadence", &self.cadence)
            .field("stats", &self.stats)
            .finish()
    }
}

impl ResourceMonitor {
    /// Initializes `sysinfo` trackers with default [`ResourceSampleCadence`] and sleeps for
    /// `sysinfo::MINIMUM_CPU_UPDATE_INTERVAL` after capturing the baseline so the very first
    /// [`ResourceMonitor::sample`] call (including single-shot `broomie mcp`) produces real CPU,
    /// network, and disk-rate readings.
    pub fn new() -> Result<Self, MonitorError> {
        Self::new_with_options(ResourceSampleCadence::default(), true)
    }

    /// Initializes `sysinfo` trackers with a custom [`ResourceSampleCadence`], waiting for the
    /// initial CPU baseline window so the first `sample()` call reports live CPU usage.
    pub fn new_with_cadence(cadence: ResourceSampleCadence) -> Result<Self, MonitorError> {
        Self::new_with_options(cadence, true)
    }

    /// Initializes `sysinfo` trackers with explicit cadence and optional baseline sleep.
    ///
    /// Includes the full process baseline (`with_processes(...)`) so the first [`Self::sample`]
    /// call produces real per-process CPU% and disk I/O rates. Callers that only invoke
    /// [`Self::sample_lite`] can use [`Self::new_lite_with_options`] to avoid allocating the
    /// initial process map.
    ///
    /// Hardware component/GPU discovery runs after the CPU baseline timestamp so its setup cost
    /// overlaps with `sysinfo::MINIMUM_CPU_UPDATE_INTERVAL` instead of adding extra startup delay.
    pub fn new_with_options(
        cadence: ResourceSampleCadence,
        sleep_for_baseline: bool,
    ) -> Result<Self, MonitorError> {
        Self::new_inner(cadence, sleep_for_baseline, true)
    }

    /// Initializes `sysinfo` trackers without enumerating OS processes at startup.
    ///
    /// Intended for callers that only invoke [`Self::sample_lite`] and never need a baseline
    /// process map until an explicit full [`Self::sample`] call.
    pub fn new_lite_with_options(
        cadence: ResourceSampleCadence,
        sleep_for_baseline: bool,
    ) -> Result<Self, MonitorError> {
        Self::new_inner(cadence, sleep_for_baseline, false)
    }

    fn new_inner(
        cadence: ResourceSampleCadence,
        sleep_for_baseline: bool,
        with_process_baseline: bool,
    ) -> Result<Self, MonitorError> {
        let cadence = cadence.normalized();
        let refresh = if with_process_baseline {
            Self::system_refresh_kind()
        } else {
            Self::system_lite_refresh_kind()
        };
        let mut system = System::new_with_specifics(refresh)
            .map_err(|e| MonitorError::Sysinfo(e.to_string()))?;
        let cpu_brand = {
            let existing = system
                .cpus()
                .first()
                .map(|c| c.brand().trim().to_string())
                .filter(|b| !b.is_empty());
            if let Some(brand) = existing {
                brand
            } else {
                // Populate brand metadata once before capturing `baseline_at` so the initial
                // `sample()` retains its full CPU delta window.
                system.refresh_cpu_specifics(CpuRefreshKind::everything());
                system
                    .cpus()
                    .first()
                    .map(|c| c.brand().trim().to_string())
                    .unwrap_or_default()
            }
        };
        let disks =
            Disks::new_with_refreshed_list().map_err(|e| MonitorError::Sysinfo(e.to_string()))?;
        let networks = Networks::new_with_refreshed_list()
            .map_err(|e| MonitorError::Sysinfo(e.to_string()))?;
        let baseline_at = Instant::now();

        let components = Components::new_with_refreshed_list().ok();
        #[cfg(target_os = "linux")]
        let gpus = if linux_has_nvidia_drm() {
            let _ = linux_nvml_max_usage();
            None
        } else {
            Gpus::new_with_refreshed_list().ok()
        };
        #[cfg(not(target_os = "linux"))]
        let gpus = Gpus::new_with_refreshed_list().ok();

        if sleep_for_baseline {
            let remaining =
                sysinfo::MINIMUM_CPU_UPDATE_INTERVAL.saturating_sub(baseline_at.elapsed());
            if !remaining.is_zero() {
                std::thread::sleep(remaining);
            }
        }

        let cached_disks = collect_disks_from_sysinfo(&disks, None);
        let logical_cores = system.cpus().len();
        let cached_core_clusters = detect_cpu_core_clusters(logical_cores);
        let p_cores = cached_core_clusters
            .iter()
            .filter(|c| **c == CoreClusterKind::Performance)
            .count();
        let e_cores = cached_core_clusters
            .iter()
            .filter(|c| **c == CoreClusterKind::Efficiency)
            .count();
        let cached_static_spec = SystemHardwareSpec {
            cpu_brand,
            logical_cores,
            p_cores,
            e_cores,
            total_memory_bytes: system.total_memory(),
            os_version: System::long_os_version().ok(),
            kernel_version: System::kernel_version().ok(),
            uptime_secs: System::uptime().unwrap_or(0),
        };
        let mut monitor = Self {
            system,
            disks,
            networks,
            components,
            gpus,
            cadence,
            stats: ResourceRefreshStats::default(),
            last_sample_at: baseline_at,
            last_disk_refresh_at: baseline_at,
            cached_disks,
            cached_temps: (None, None),
            cached_gpu_usage: None,
            cached_core_clusters,
            cached_static_spec,
            prev_vm_paging: None,
            prev_ctxt_switches: HashMap::new(),
            cached_wakeup_rates: HashMap::new(),
            last_wakeup_refresh_at: baseline_at,
            #[cfg(target_os = "linux")]
            proc_status_scratch: String::with_capacity(2048),
        };
        monitor.cached_temps = monitor.collect_temperatures();
        monitor.cached_gpu_usage = monitor.collect_gpu_usage();
        Ok(monitor)
    }

    /// Returns the active [`ResourceSampleCadence`].
    #[must_use]
    pub const fn cadence(&self) -> ResourceSampleCadence {
        self.cadence
    }

    /// Updates the active [`ResourceSampleCadence`].
    pub fn set_cadence(&mut self, cadence: ResourceSampleCadence) {
        self.cadence = cadence.normalized();
    }

    /// Returns deterministic refresh counters for all throttled telemetry probes.
    #[must_use]
    pub const fn refresh_stats(&self) -> ResourceRefreshStats {
        self.stats
    }

    const fn should_refresh(tick: u64, interval: u64, force_refresh: bool) -> bool {
        force_refresh || tick == 0 || tick.is_multiple_of(interval)
    }

    fn system_refresh_kind() -> RefreshKind {
        RefreshKind::nothing()
            .with_cpu(CpuRefreshKind::nothing().with_usage())
            .with_memory(MemoryRefreshKind::everything())
            .with_processes(
                ProcessRefreshKind::nothing()
                    .with_cpu()
                    .with_memory()
                    .with_disk_usage(),
            )
    }

    fn system_lite_refresh_kind() -> RefreshKind {
        RefreshKind::nothing()
            .with_cpu(CpuRefreshKind::nothing().with_usage())
            .with_memory(MemoryRefreshKind::everything())
    }

    /// Refreshes live telemetry and cadence-throttled heavy probes, returning a [`ResourceSnapshot`].
    pub fn sample(&mut self) -> ResourceSnapshot {
        self.sample_with_force(false)
    }

    /// Refreshes live telemetry and feeds `tracker` directly from this monitor's already-refreshed
    /// `sysinfo::System` process map without triggering a second OS process scan.
    pub fn sample_with_io_tracker(
        &mut self,
        tracker: &mut crate::junk_radar::IoTracker,
    ) -> (ResourceSnapshot, Vec<broomie_storage::ProcessWriteSample>) {
        let snapshot = self.sample();
        let samples = self.feed_io_tracker(tracker);
        (snapshot, samples)
    }

    /// Feeds `tracker` from this monitor's currently cached `sysinfo::System` process map without
    /// refreshing OS processes again.
    pub fn feed_io_tracker(
        &self,
        tracker: &mut crate::junk_radar::IoTracker,
    ) -> Vec<broomie_storage::ProcessWriteSample> {
        let procs = self.system.processes();
        tracker.tick_with_entries(
            procs.len(),
            procs.iter().map(|(&sys_pid, proc)| {
                (
                    sys_pid.as_u32(),
                    proc.name().to_string_lossy(),
                    proc.start_time(),
                    proc.disk_usage().total_written_bytes,
                )
            }),
        )
    }

    /// Refreshes CPU usage, memory/swap, and throttled disks/networks/sensors WITHOUT scanning
    /// OS processes (`with_processes(...)`), keeping idle Dashboard and Tray polling lightweight.
    pub fn sample_lite(&mut self) -> ResourceSnapshot {
        self.sample_inner(false, false)
    }

    /// Forces an immediate refresh of all probes (disks, sensors, GPUs, and wakeups) regardless
    /// of tick cadence.
    pub fn force_refresh(&mut self) -> ResourceSnapshot {
        self.sample_with_force(true)
    }

    /// Refreshes telemetry trackers with optional `force_refresh` override for deterministic tests
    /// and on-demand manual refreshes.
    pub fn sample_with_force(&mut self, force_refresh: bool) -> ResourceSnapshot {
        self.sample_inner(force_refresh, true)
    }

    fn sample_inner(&mut self, force_refresh: bool, include_processes: bool) -> ResourceSnapshot {
        let tick = self.stats.sample_count;
        let refresh_disks =
            Self::should_refresh(tick, self.cadence.disk_refresh_ticks, force_refresh);
        let refresh_components =
            Self::should_refresh(tick, self.cadence.component_refresh_ticks, force_refresh);
        let refresh_gpus =
            Self::should_refresh(tick, self.cadence.gpu_refresh_ticks, force_refresh);
        let refresh_wakeups = include_processes
            && Self::should_refresh(tick, self.cadence.wakeup_refresh_ticks, force_refresh);

        let refresh_kind = if include_processes {
            Self::system_refresh_kind()
        } else {
            Self::system_lite_refresh_kind()
        };
        self.system.refresh_specifics(refresh_kind);
        self.networks.refresh(refresh_disks);

        let now_instant = Instant::now();
        let dt_secs = now_instant
            .duration_since(self.last_sample_at)
            .as_secs_f64()
            .max(0.001);
        self.last_sample_at = now_instant;

        if refresh_disks {
            self.disks.refresh(true);
            let disk_dt_secs = now_instant
                .duration_since(self.last_disk_refresh_at)
                .as_secs_f64()
                .max(0.001);
            self.last_disk_refresh_at = now_instant;
            self.cached_disks = self.collect_disks(disk_dt_secs);
            self.stats.disk_refreshes = self.stats.disk_refreshes.saturating_add(1);
        }

        if refresh_components {
            if let Some(ref mut comps) = self.components {
                comps.refresh(force_refresh || tick == 0);
            }
            self.cached_temps = self.collect_temperatures();
            self.stats.component_refreshes = self.stats.component_refreshes.saturating_add(1);
        }

        if refresh_gpus {
            if let Some(ref mut gpu_list) = self.gpus {
                gpu_list.refresh(force_refresh || tick == 0);
            }
            self.cached_gpu_usage = self.collect_gpu_usage();
            self.stats.gpu_refreshes = self.stats.gpu_refreshes.saturating_add(1);
        }

        let cpu_total_percent = self.system.global_cpu_usage();
        let cpu_per_core: Vec<f32> = self.system.cpus().iter().map(|c| c.usage()).collect();
        let load_avg = System::load_average()
            .map(|la| [la.one, la.five, la.fifteen])
            .unwrap_or([0.0; 3]);

        let mem_total_bytes = self.system.total_memory();
        let mem_used_bytes = self.system.used_memory();
        let mem_available_bytes = self.system.available_memory();
        let swap_total_bytes = self.system.total_swap();
        let swap_used_bytes = self.system.used_swap();
        let (mut memory_composition, cur_vm_paging) = collect_memory_composition_with_paging(
            mem_total_bytes,
            mem_used_bytes,
            mem_available_bytes,
            swap_used_bytes,
            swap_total_bytes,
            include_processes,
        );
        if include_processes && let Some(cur) = cur_vm_paging {
            if let Some((prev_at, prev)) = self.prev_vm_paging {
                let elapsed = now_instant.duration_since(prev_at).as_secs_f64();
                let (pi, po, si, so) = compute_vm_paging_rates(prev, cur, elapsed);
                if let Some(ref mut mc) = memory_composition {
                    mc.page_ins_per_sec = pi;
                    mc.page_outs_per_sec = po;
                    mc.swap_ins_per_sec = si;
                    mc.swap_outs_per_sec = so;
                }
            }
            self.prev_vm_paging = Some((now_instant, cur));
        }
        let cpu_core_clusters =
            normalize_core_clusters(&self.cached_core_clusters, cpu_per_core.len());

        let (net_rx_bytes, net_tx_bytes, net_total_rx_bytes, net_total_tx_bytes) =
            self.collect_network_totals();
        let net_rx_bytes_per_sec = net_rx_bytes as f64 / dt_secs;
        let net_tx_bytes_per_sec = net_tx_bytes as f64 / dt_secs;

        let disks = self.cached_disks.clone();
        let (top_processes, process_energy) = if include_processes {
            self.collect_top_processes_and_energy(dt_secs, now_instant, refresh_wakeups)
        } else {
            (Vec::new(), Vec::new())
        };
        let (cpu_temp_celsius, gpu_temp_celsius) = self.cached_temps;
        let gpu_usage_percent = self.cached_gpu_usage;
        let mut hardware_spec = self.cached_static_spec.clone();
        hardware_spec.uptime_secs = System::uptime().unwrap_or(0);

        self.stats.sample_count = self.stats.sample_count.saturating_add(1);

        ResourceSnapshot {
            captured_at: Utc::now(),
            cpu_total_percent,
            cpu_per_core,
            load_avg,
            mem_total_bytes,
            mem_used_bytes,
            mem_available_bytes,
            swap_total_bytes,
            swap_used_bytes,
            net_rx_bytes_per_sec,
            net_tx_bytes_per_sec,
            net_total_rx_bytes,
            net_total_tx_bytes,
            disks,
            top_processes,
            process_energy,
            cpu_temp_celsius,
            gpu_temp_celsius,
            gpu_usage_percent,
            memory_composition,
            cpu_core_clusters,
            hardware_spec: Some(hardware_spec),
        }
    }

    fn collect_network_totals(&self) -> (u64, u64, u64, u64) {
        let mut phys_rx_delta = 0_u64;
        let mut phys_tx_delta = 0_u64;
        let mut phys_rx_total = 0_u64;
        let mut phys_tx_total = 0_u64;
        let mut saw_physical = false;

        let mut virt_rx_delta = 0_u64;
        let mut virt_tx_delta = 0_u64;
        let mut virt_rx_total = 0_u64;
        let mut virt_tx_total = 0_u64;
        let mut saw_non_loopback = false;

        for (iface, data) in &self.networks {
            let name = iface.to_string_lossy();
            if is_loopback_iface(&name) {
                continue;
            }
            saw_non_loopback = true;
            if is_virtual_or_tunnel_iface(&name) {
                virt_rx_delta = virt_rx_delta.saturating_add(data.received());
                virt_tx_delta = virt_tx_delta.saturating_add(data.transmitted());
                virt_rx_total = virt_rx_total.saturating_add(data.total_received());
                virt_tx_total = virt_tx_total.saturating_add(data.total_transmitted());
            } else {
                saw_physical = true;
                phys_rx_delta = phys_rx_delta.saturating_add(data.received());
                phys_tx_delta = phys_tx_delta.saturating_add(data.transmitted());
                phys_rx_total = phys_rx_total.saturating_add(data.total_received());
                phys_tx_total = phys_tx_total.saturating_add(data.total_transmitted());
            }
        }

        if saw_physical {
            return (phys_rx_delta, phys_tx_delta, phys_rx_total, phys_tx_total);
        }
        if saw_non_loopback {
            return (virt_rx_delta, virt_tx_delta, virt_rx_total, virt_tx_total);
        }

        let mut rx_delta = 0_u64;
        let mut tx_delta = 0_u64;
        let mut rx_total = 0_u64;
        let mut tx_total = 0_u64;
        for (_, data) in &self.networks {
            rx_delta = rx_delta.saturating_add(data.received());
            tx_delta = tx_delta.saturating_add(data.transmitted());
            rx_total = rx_total.saturating_add(data.total_received());
            tx_total = tx_total.saturating_add(data.total_transmitted());
        }

        (rx_delta, tx_delta, rx_total, tx_total)
    }

    fn collect_disks(&self, dt_secs: f64) -> Vec<DiskStats> {
        collect_disks_from_sysinfo(&self.disks, Some(dt_secs))
    }

    fn collect_top_processes_and_energy(
        &mut self,
        dt_secs: f64,
        now_instant: Instant,
        refresh_wakeups: bool,
    ) -> (Vec<TopProcessEntry>, Vec<ProcessEnergyImpact>) {
        #[derive(Clone, Copy)]
        struct LightProc {
            sys_pid: sysinfo::Pid,
            pid: u32,
            ppid: Option<u32>,
            cpu_percent: f32,
            mem_bytes: u64,
            disk_read_bytes_per_sec: f64,
            disk_write_bytes_per_sec: f64,
            disk_io_bytes_per_sec: f64,
        }

        let cmp_light_proc = |a: &LightProc, b: &LightProc| {
            let a_cpu = if a.cpu_percent.is_finite() {
                a.cpu_percent
            } else {
                0.0
            };
            let b_cpu = if b.cpu_percent.is_finite() {
                b.cpu_percent
            } else {
                0.0
            };
            b_cpu
                .total_cmp(&a_cpu)
                .then_with(|| b.mem_bytes.cmp(&a.mem_bytes))
                .then_with(|| a.pid.cmp(&b.pid))
        };

        let cmp_by_mem = |a: &LightProc, b: &LightProc| {
            b.mem_bytes
                .cmp(&a.mem_bytes)
                .then_with(|| a.pid.cmp(&b.pid))
        };
        let cmp_by_disk = |a: &LightProc, b: &LightProc| {
            b.disk_io_bytes_per_sec
                .total_cmp(&a.disk_io_bytes_per_sec)
                .then_with(|| b.mem_bytes.cmp(&a.mem_bytes))
                .then_with(|| a.pid.cmp(&b.pid))
        };

        let mut light_procs: Vec<LightProc> = self
            .system
            .processes()
            .iter()
            .map(|(&sys_pid, proc)| {
                let io = proc.disk_usage();
                let read_rate = io.read_bytes as f64 / dt_secs;
                let write_rate = io.written_bytes as f64 / dt_secs;
                let total_io_rate = io.read_bytes.saturating_add(io.written_bytes) as f64 / dt_secs;
                LightProc {
                    sys_pid,
                    pid: sys_pid.as_u32(),
                    ppid: proc.parent().map(|p| p.as_u32()),
                    cpu_percent: proc.cpu_usage(),
                    mem_bytes: proc.memory(),
                    disk_read_bytes_per_sec: read_rate,
                    disk_write_bytes_per_sec: write_rate,
                    disk_io_bytes_per_sec: total_io_rate,
                }
            })
            .collect();

        // Build a bounded union of top-CPU, top-RAM, and top-Disk I/O processes so low-CPU
        // memory/disk hogs remain visible when users sort by RAM or Disk I/O.
        let mut selected_procs: Vec<LightProc> = select_bounded_top_processes(
            &mut light_procs,
            |p| p.pid,
            cmp_light_proc,
            cmp_by_mem,
            cmp_by_disk,
        );

        if refresh_wakeups {
            let mut top_pids: Vec<u32> =
                Vec::with_capacity(MAX_WAKEUP_SAMPLE_PIDS.min(light_procs.len()));
            let mut seen_pids: HashSet<u32> =
                HashSet::with_capacity(MAX_WAKEUP_SAMPLE_PIDS.min(light_procs.len()));
            for p in &selected_procs {
                if top_pids.len() >= MAX_WAKEUP_SAMPLE_PIDS {
                    break;
                }
                if seen_pids.insert(p.pid) {
                    top_pids.push(p.pid);
                }
            }
            if top_pids.len() < MAX_WAKEUP_SAMPLE_PIDS {
                let mut active_tail: Vec<LightProc> = light_procs
                    .iter()
                    .copied()
                    .filter(|p| {
                        !seen_pids.contains(&p.pid)
                            && ((p.cpu_percent.is_finite() && p.cpu_percent > 0.0)
                                || p.disk_io_bytes_per_sec > 0.0)
                    })
                    .collect();
                let remaining = MAX_WAKEUP_SAMPLE_PIDS - top_pids.len();
                if active_tail.len() > remaining {
                    active_tail.select_nth_unstable_by(remaining - 1, cmp_light_proc);
                    active_tail.truncate(remaining);
                }
                active_tail.sort_by(cmp_light_proc);
                top_pids.extend(active_tail.into_iter().map(|p| p.pid));
            }
            let wakeup_dt_secs = now_instant
                .duration_since(self.last_wakeup_refresh_at)
                .as_secs_f64()
                .max(0.001);
            self.last_wakeup_refresh_at = now_instant;
            self.cached_wakeup_rates =
                self.sample_process_wakeups_per_sec(&top_pids, wakeup_dt_secs);
            self.stats.wakeup_refreshes = self.stats.wakeup_refreshes.saturating_add(1);
        }

        #[derive(Clone, Copy)]
        struct ScoredEnergy {
            sys_pid: sysinfo::Pid,
            pid: u32,
            power_score: f32,
            cpu_percent: f32,
            wakeups_per_sec: f64,
            disk_io_bytes_per_sec: f64,
            impact_tier: EnergyImpactTier,
        }

        let cmp_energy = |a: &ScoredEnergy, b: &ScoredEnergy| {
            b.power_score
                .total_cmp(&a.power_score)
                .then_with(|| b.cpu_percent.total_cmp(&a.cpu_percent))
                .then_with(|| b.disk_io_bytes_per_sec.total_cmp(&a.disk_io_bytes_per_sec))
                .then_with(|| a.pid.cmp(&b.pid))
        };

        let mut energy_candidates: Vec<ScoredEnergy> = light_procs
            .iter()
            .map(|p| {
                let wakeups_per_sec = sanitize_nonneg_f64(
                    self.cached_wakeup_rates.get(&p.pid).copied().unwrap_or(0.0),
                );
                let cpu_percent = sanitize_nonneg_f32(p.cpu_percent);
                let disk_io_bytes_per_sec = sanitize_nonneg_f64(p.disk_io_bytes_per_sec);
                let (power_score, impact_tier) = compute_process_energy_score(
                    cpu_percent,
                    wakeups_per_sec,
                    disk_io_bytes_per_sec,
                    None,
                );
                ScoredEnergy {
                    sys_pid: p.sys_pid,
                    pid: p.pid,
                    power_score,
                    cpu_percent,
                    wakeups_per_sec,
                    disk_io_bytes_per_sec,
                    impact_tier,
                }
            })
            .collect();

        if energy_candidates.len() > REPLAY_RING_TOP_PROCESS_LIMIT {
            energy_candidates.select_nth_unstable_by(REPLAY_RING_TOP_PROCESS_LIMIT - 1, cmp_energy);
            energy_candidates.truncate(REPLAY_RING_TOP_PROCESS_LIMIT);
        }
        energy_candidates.sort_by(cmp_energy);

        let process_energy: Vec<ProcessEnergyImpact> = energy_candidates
            .into_iter()
            .map(|e| ProcessEnergyImpact {
                pid: e.pid,
                name: self
                    .system
                    .process(e.sys_pid)
                    .map(|proc| proc.name().to_string_lossy().into_owned())
                    .unwrap_or_default(),
                power_score: e.power_score,
                cpu_percent: e.cpu_percent,
                wakeups_per_sec: e.wakeups_per_sec,
                disk_io_bytes_per_sec: e.disk_io_bytes_per_sec,
                gpu_busy_percent: None,
                impact_tier: e.impact_tier,
            })
            .collect();

        selected_procs.sort_by(cmp_light_proc);
        let top_processes: Vec<TopProcessEntry> = selected_procs
            .into_iter()
            .take(TOP_PROCESS_LIMIT)
            .map(|p| {
                let wakeups = self.cached_wakeup_rates.get(&p.pid).copied().unwrap_or(0.0);
                let (score, _) = compute_process_energy_score(
                    p.cpu_percent,
                    wakeups,
                    p.disk_io_bytes_per_sec,
                    None,
                );
                TopProcessEntry {
                    pid: p.pid,
                    name: self
                        .system
                        .process(p.sys_pid)
                        .map(|proc| proc.name().to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    cpu_percent: p.cpu_percent,
                    mem_bytes: p.mem_bytes,
                    disk_write_bytes_per_sec: p.disk_write_bytes_per_sec,
                    energy_impact_score: Some(score),
                    ppid: p.ppid,
                    disk_read_bytes_per_sec: p.disk_read_bytes_per_sec,
                    network_bytes_per_sec: None,
                }
            })
            .collect();

        (top_processes, process_energy)
    }

    fn sample_process_wakeups_per_sec(&mut self, pids: &[u32], dt_secs: f64) -> HashMap<u32, f64> {
        let current = self.collect_os_wakeup_counters(pids);
        let (rates, next) =
            compute_process_wakeup_rates(&self.prev_ctxt_switches, current, dt_secs);
        // Replace rather than accumulate so exited PIDs never leak memory.
        self.prev_ctxt_switches = next;
        rates
    }

    #[cfg(target_os = "linux")]
    fn collect_os_wakeup_counters(&mut self, pids: &[u32]) -> HashMap<u32, u64> {
        use std::fmt::Write as _;
        use std::io::Read as _;

        let mut counters = HashMap::with_capacity(pids.len());
        let mut path_buf = String::with_capacity(32);

        for &pid in pids.iter().take(MAX_WAKEUP_SAMPLE_PIDS) {
            path_buf.clear();
            if write!(&mut path_buf, "/proc/{pid}/status").is_err() {
                continue;
            }
            let Ok(mut file) = std::fs::File::open(&path_buf) else {
                continue;
            };
            self.proc_status_scratch.clear();
            if file.read_to_string(&mut self.proc_status_scratch).is_ok()
                && let Some(total) =
                    crate::sensors::parse_linux_proc_status_ctxt_switches(&self.proc_status_scratch)
            {
                counters.insert(pid, total);
            }
        }
        counters
    }

    #[cfg(target_os = "macos")]
    fn collect_os_wakeup_counters(&mut self, pids: &[u32]) -> HashMap<u32, u64> {
        let mut counters = HashMap::with_capacity(pids.len());
        for &pid in pids.iter().take(MAX_WAKEUP_SAMPLE_PIDS) {
            let Ok(raw_pid) = libc::c_int::try_from(pid) else {
                continue;
            };
            if raw_pid <= 0 {
                continue;
            }
            // SAFETY: `rusage_info_v2` is a C POD struct valid when zero-initialized.
            let mut info: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
            // SAFETY: `proc_pid_rusage` writes the `rusage_info_v2` struct at the given buffer
            // address for `RUSAGE_INFO_V2`; pass the address of `info` itself (not a pointer to
            // a local pointer, which would smash the stack with the full struct).
            let rc = unsafe {
                libc::proc_pid_rusage(
                    raw_pid,
                    libc::RUSAGE_INFO_V2,
                    (&raw mut info).cast::<libc::rusage_info_t>(),
                )
            };
            if rc == 0 {
                let total =
                    combine_macos_rusage_wakeups(info.ri_pkg_idle_wkups, info.ri_interrupt_wkups);
                counters.insert(pid, total);
            }
        }
        counters
    }

    #[cfg(target_os = "windows")]
    fn collect_os_wakeup_counters(&mut self, pids: &[u32]) -> HashMap<u32, u64> {
        collect_windows_wakeup_counters(pids)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    fn collect_os_wakeup_counters(&mut self, _pids: &[u32]) -> HashMap<u32, u64> {
        HashMap::new()
    }

    fn collect_temperatures(&self) -> (Option<f32>, Option<f32>) {
        let mut cpu_temp: Option<f32> = None;
        let mut gpu_temp: Option<f32> = None;
        let mut fallback_temp: Option<f32> = None;

        if let Some(ref comps) = self.components {
            for comp in comps {
                let Some(temp) = comp.temperature() else {
                    continue;
                };
                if !temp.is_finite() || temp <= -50.0 || temp >= 200.0 {
                    continue;
                }
                let label_lower = comp.label().to_ascii_lowercase();
                if is_gpu_sensor(&label_lower) {
                    gpu_temp = Some(gpu_temp.map_or(temp, |prev| prev.max(temp)));
                } else if is_cpu_sensor(&label_lower) {
                    cpu_temp = Some(cpu_temp.map_or(temp, |prev| prev.max(temp)));
                } else if fallback_temp.is_none() {
                    fallback_temp = Some(temp);
                }
            }
        }

        if cpu_temp.is_none() {
            cpu_temp = linux_sysfs_thermal_fallback().or(fallback_temp);
        }

        (cpu_temp, gpu_temp)
    }

    fn collect_gpu_usage(&self) -> Option<f32> {
        let mut max_usage: Option<f32> = None;
        if let Some(gpus) = self.gpus.as_ref() {
            for gpu in gpus {
                if let Some(usage) = gpu.usage()
                    && usage.is_finite()
                {
                    max_usage = Some(max_usage.map_or(usage, |prev| prev.max(usage)));
                }
            }
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(nvml_usage) = linux_nvml_max_usage()
                && nvml_usage.is_finite()
            {
                max_usage = Some(max_usage.map_or(nvml_usage, |prev| prev.max(nvml_usage)));
            }
            if self.gpus.is_none()
                && let Some(drm_usage) = linux_drm_sysfs_max_usage()
                && drm_usage.is_finite()
            {
                max_usage = Some(max_usage.map_or(drm_usage, |prev| prev.max(drm_usage)));
            }
        }
        max_usage
    }
}

fn select_bounded_top_processes<T, FKey, FCpu, FMem, FDisk>(
    procs: &mut [T],
    pid_of: FKey,
    cmp_cpu: FCpu,
    cmp_mem: FMem,
    cmp_disk: FDisk,
) -> Vec<T>
where
    T: Copy,
    FKey: Fn(&T) -> u32,
    FCpu: Fn(&T, &T) -> std::cmp::Ordering,
    FMem: Fn(&T, &T) -> std::cmp::Ordering,
    FDisk: Fn(&T, &T) -> std::cmp::Ordering,
{
    let mut selected: Vec<T> = Vec::with_capacity(TOP_PROCESS_LIMIT.min(procs.len()));
    let mut seen: HashSet<u32> = HashSet::with_capacity(TOP_PROCESS_LIMIT.min(procs.len()));

    let mut take_axis =
        |items: &mut [T], quota: usize, cmp: &dyn Fn(&T, &T) -> std::cmp::Ordering| {
            if items.is_empty() || quota == 0 || selected.len() >= TOP_PROCESS_LIMIT {
                return;
            }
            let k = quota.min(items.len());
            if items.len() > k {
                items.select_nth_unstable_by(k - 1, cmp);
            }
            items[..k].sort_by(cmp);
            for item in &items[..k] {
                if selected.len() >= TOP_PROCESS_LIMIT {
                    break;
                }
                if seen.insert(pid_of(item)) {
                    selected.push(*item);
                }
            }
        };

    take_axis(procs, TOP_PROCESS_CPU_QUOTA, &cmp_cpu);
    take_axis(procs, TOP_PROCESS_RAM_QUOTA, &cmp_mem);
    take_axis(procs, TOP_PROCESS_DISK_QUOTA, &cmp_disk);
    selected
}

#[cfg(target_os = "linux")]
fn linux_has_nvidia_drm() -> bool {
    let Ok(entries) = std::fs::read_dir("/sys/class/drm") else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let bytes = name.as_encoded_bytes();
        if !bytes.starts_with(b"card") || bytes.contains(&b'-') {
            continue;
        }
        if let Ok(vendor) = std::fs::read_to_string(entry.path().join("device/vendor"))
            && vendor.trim().eq_ignore_ascii_case("0x10de")
        {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn linux_drm_sysfs_max_usage() -> Option<f32> {
    let entries = std::fs::read_dir("/sys/class/drm").ok()?;
    let mut max_usage: Option<f32> = None;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let bytes = name.as_encoded_bytes();
        if !bytes.starts_with(b"card") || bytes.contains(&b'-') {
            continue;
        }
        let busy_path = entry.path().join("device/gpu_busy_percent");
        if let Ok(raw) = std::fs::read_to_string(busy_path)
            && let Ok(pct) = raw.trim().parse::<f32>()
            && pct.is_finite()
        {
            max_usage = Some(max_usage.map_or(pct, |prev| prev.max(pct)));
        }
    }
    max_usage
}

#[cfg(target_os = "linux")]
mod linux_nvml {
    use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
    use std::ptr::null_mut;

    use super::{Mutex, OnceLock};

    const RTLD_NOW: c_int = 2;
    const NVML_SUCCESS: c_int = 0;

    type NvmlDeviceHandle = *mut c_void;
    type NvmlInitFn = unsafe extern "C" fn() -> c_int;
    type NvmlShutdownFn = unsafe extern "C" fn() -> c_int;
    type NvmlDeviceGetCountFn = unsafe extern "C" fn(*mut c_uint) -> c_int;
    type NvmlDeviceGetHandleByIndexFn =
        unsafe extern "C" fn(c_uint, *mut NvmlDeviceHandle) -> c_int;
    type NvmlDeviceGetUtilizationRatesFn =
        unsafe extern "C" fn(NvmlDeviceHandle, *mut NvmlUtilization) -> c_int;

    #[repr(C)]
    struct NvmlUtilization {
        gpu: c_uint,
        memory: c_uint,
    }

    unsafe extern "C" {
        fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> c_int;
    }

    pub(super) struct CachedNvml {
        _lib_handle: *mut c_void,
        get_utilization: NvmlDeviceGetUtilizationRatesFn,
        devices: Vec<NvmlDeviceHandle>,
    }

    // SAFETY: Access to `CachedNvml` is serialized through `Mutex<CachedNvml>`, and NVML library
    // and device handles remain valid for the process lifetime inside the `OnceLock`.
    unsafe impl Send for CachedNvml {}
    // SAFETY: Access to `CachedNvml` is serialized through `Mutex<CachedNvml>`.
    unsafe impl Sync for CachedNvml {}

    unsafe fn load_sym<T: Copy>(handle: *mut c_void, name: &CStr) -> Option<T> {
        // SAFETY: `handle` is a valid `dlopen` handle and `name` is NUL-terminated.
        let sym = unsafe { dlsym(handle, name.as_ptr()) };
        if sym.is_null() {
            return None;
        }
        // SAFETY: Caller guarantees `T` matches the exact C function pointer ABI of `name`.
        Some(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&sym) })
    }

    impl CachedNvml {
        fn init_once() -> Option<Mutex<Self>> {
            // SAFETY: Passing a static NUL-terminated library name to `dlopen`.
            let lib_handle = unsafe { dlopen(c"libnvidia-ml.so.1".as_ptr(), RTLD_NOW) };
            if lib_handle.is_null() {
                return None;
            }
            // SAFETY: `lib_handle` is a valid open shared object handle from `dlopen`.
            let loaded = unsafe { Self::load_from_handle(lib_handle) };
            match loaded {
                Some(nvml) => Some(Mutex::new(nvml)),
                None => {
                    // SAFETY: `lib_handle` was opened above and initialization failed.
                    unsafe {
                        dlclose(lib_handle);
                    }
                    None
                }
            }
        }

        unsafe fn load_from_handle(lib_handle: *mut c_void) -> Option<Self> {
            // SAFETY: Matches `nvmlInit_v2` C ABI.
            let init: NvmlInitFn = unsafe { load_sym(lib_handle, c"nvmlInit_v2") }?;
            // SAFETY: Matches `nvmlShutdown` C ABI.
            let shutdown: Option<NvmlShutdownFn> = unsafe { load_sym(lib_handle, c"nvmlShutdown") };
            // SAFETY: Matches `nvmlDeviceGetCount_v2` C ABI.
            let get_count: NvmlDeviceGetCountFn =
                unsafe { load_sym(lib_handle, c"nvmlDeviceGetCount_v2") }?;
            // SAFETY: Matches `nvmlDeviceGetHandleByIndex_v2` C ABI.
            let get_handle: NvmlDeviceGetHandleByIndexFn =
                unsafe { load_sym(lib_handle, c"nvmlDeviceGetHandleByIndex_v2") }?;
            // SAFETY: Matches `nvmlDeviceGetUtilizationRates` C ABI.
            let get_utilization: NvmlDeviceGetUtilizationRatesFn =
                unsafe { load_sym(lib_handle, c"nvmlDeviceGetUtilizationRates") }?;

            // SAFETY: `init` takes no arguments and initializes the process NVML context once.
            if unsafe { init() } != NVML_SUCCESS {
                return None;
            }
            let shutdown_nvml = || {
                if let Some(sd) = shutdown {
                    // SAFETY: `init` succeeded above, so `nvmlShutdown` pairs before `dlclose`.
                    unsafe {
                        let _ = sd();
                    }
                }
            };
            let mut count: c_uint = 0;
            // SAFETY: `count` points to valid stack storage.
            if unsafe { get_count(&mut count) } != NVML_SUCCESS || count == 0 {
                shutdown_nvml();
                return None;
            }
            let mut devices = Vec::with_capacity(count as usize);
            for idx in 0..count {
                let mut dev: NvmlDeviceHandle = null_mut();
                // SAFETY: `dev` points to valid stack storage for device handle output.
                if unsafe { get_handle(idx, &mut dev) } == NVML_SUCCESS && !dev.is_null() {
                    devices.push(dev);
                }
            }
            if devices.is_empty() {
                shutdown_nvml();
                return None;
            }
            Some(Self {
                _lib_handle: lib_handle,
                get_utilization,
                devices,
            })
        }

        fn query_max_usage(&self) -> Option<f32> {
            let mut max_usage: Option<f32> = None;
            for &dev in &self.devices {
                let mut util = NvmlUtilization { gpu: 0, memory: 0 };
                // SAFETY: `dev` is a cached NVML device handle and `util` is valid stack storage.
                if unsafe { (self.get_utilization)(dev, &mut util) } == NVML_SUCCESS {
                    let pct = util.gpu as f32;
                    max_usage = Some(max_usage.map_or(pct, |prev| prev.max(pct)));
                }
            }
            max_usage
        }
    }

    pub(super) static LINUX_NVML: OnceLock<Option<Mutex<CachedNvml>>> = OnceLock::new();

    pub(super) fn query_max_usage() -> Option<f32> {
        let cell = LINUX_NVML.get_or_init(CachedNvml::init_once).as_ref()?;
        let guard = cell.lock().ok()?;
        guard.query_max_usage()
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_nvml_max_usage() -> Option<f32> {
    linux_nvml::query_max_usage()
}

fn is_loopback_iface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "lo" || lower == "lo0" || lower.starts_with("loopback")
}

fn is_virtual_or_tunnel_iface(name: &str) -> bool {
    crate::network_anomalies::is_virtual_interface_name(name)
}

fn is_cpu_sensor(label: &str) -> bool {
    const CPU_KEYS: &[&str] = &[
        "cpu", "core", "package", "tctl", "tdie", "k10temp", "coretemp", "zenpower", "acpitz",
        "x86_pkg", "soc",
    ];
    CPU_KEYS.iter().any(|k| label.contains(k))
}

fn is_gpu_sensor(label: &str) -> bool {
    const GPU_KEYS: &[&str] = &["gpu", "amdgpu", "nvidia", "radeon", "nouveau", "tg0p"];
    GPU_KEYS.iter().any(|k| label.contains(k))
}

fn linux_sysfs_thermal_fallback() -> Option<f32> {
    #[cfg(target_os = "linux")]
    {
        let Ok(entries) = std::fs::read_dir("/sys/class/thermal") else {
            return None;
        };
        let mut cpu_best: Option<f32> = None;
        let mut any_best: Option<f32> = None;
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !name.to_string_lossy().starts_with("thermal_zone") {
                continue;
            }
            let zone_type = std::fs::read_to_string(entry.path().join("type"))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            let temp_path = entry.path().join("temp");
            let Ok(raw) = std::fs::read_to_string(&temp_path) else {
                continue;
            };
            if let Ok(millideg) = raw.trim().parse::<i64>() {
                let celsius = millideg as f32 / 1000.0;
                if celsius.is_finite() && celsius > -50.0 && celsius < 200.0 {
                    if is_cpu_sensor(&zone_type) {
                        cpu_best = Some(cpu_best.map_or(celsius, |prev| prev.max(celsius)));
                    } else {
                        any_best = Some(any_best.map_or(celsius, |prev| prev.max(celsius)));
                    }
                }
            }
        }
        cpu_best.or(any_best)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

pub(crate) fn collect_disks_from_sysinfo(disks: &Disks, dt_secs: Option<f64>) -> Vec<DiskStats> {
    let candidates = disks
        .iter()
        .map(|disk| {
            let (read_bytes_per_sec, write_bytes_per_sec) = match dt_secs {
                Some(dt) => {
                    let usage = disk.usage();
                    (
                        usage.read_bytes as f64 / dt,
                        usage.written_bytes as f64 / dt,
                    )
                }
                None => (0.0, 0.0),
            };
            DiskCandidate {
                stats: DiskStats {
                    name: disk.name().to_string_lossy().into_owned(),
                    mount_point: disk.mount_point().to_path_buf(),
                    total_bytes: disk.total_space(),
                    available_bytes: disk.available_space(),
                    read_bytes_per_sec,
                    write_bytes_per_sec,
                },
                file_system: disk.file_system().to_string_lossy().into_owned(),
                is_read_only: disk.is_read_only(),
            }
        })
        .collect();
    filter_and_dedup_disks(candidates)
}

struct DiskCandidate {
    stats: DiskStats,
    file_system: String,
    is_read_only: bool,
}

fn is_ignored_read_only_mount(cand: &DiskCandidate) -> bool {
    if !cand.is_read_only {
        return false;
    }
    let fs_lower = cand.file_system.to_ascii_lowercase();
    let name_lower = cand.stats.name.to_ascii_lowercase();
    let mount_lower = cand
        .stats
        .mount_point
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();

    matches!(
        fs_lower.as_str(),
        "squashfs" | "erofs" | "cramfs" | "romfs" | "iso9660" | "udf" | "cdfs" | "squashfuse"
    ) || fs_lower.starts_with("fuse.")
        || name_lower.starts_with("/dev/loop")
        || name_lower.ends_with(".appimage")
        || mount_lower.split('/').any(|seg| seg.starts_with(".mount_"))
}

fn filter_and_dedup_disks(candidates: Vec<DiskCandidate>) -> Vec<DiskStats> {
    let mut by_device: Vec<DiskStats> = Vec::new();
    let mut device_idx: std::collections::HashMap<String, usize> = std::collections::HashMap::new();

    for cand in candidates {
        if is_ignored_read_only_mount(&cand) {
            continue;
        }
        let disk = cand.stats;
        let name = &disk.name;
        let mount_point = &disk.mount_point;

        // Only deduplicate by device node path (`/dev/...` on Unix, e.g. btrfs subvolumes).
        // Never deduplicate by volume label (Windows/macOS report volume labels in `name`,
        // which frequently collide across distinct drives like `"Data"` or `"Untitled"`),
        // and never collapse entries with empty `name` or empty `mount_point`.
        let is_unix_block_device = name.starts_with("/dev/");
        if is_unix_block_device && let Some(&existing_i) = device_idx.get(name) {
            let existing = &by_device[existing_i];
            let cand_non_empty = !mount_point.as_os_str().is_empty();
            let existing_empty = existing.mount_point.as_os_str().is_empty();
            let replace = (cand_non_empty && existing_empty)
                || mount_point == std::path::Path::new("/")
                || (cand_non_empty
                    && existing.mount_point != std::path::Path::new("/")
                    && mount_point.as_os_str().len() < existing.mount_point.as_os_str().len());
            if replace {
                by_device[existing_i] = disk;
            }
            continue;
        }

        let idx = by_device.len();
        if is_unix_block_device {
            device_idx.insert(name.clone(), idx);
        }
        by_device.push(disk);
    }

    by_device
}

/// Parses Linux `/proc/meminfo` text into [`MemoryComposition`].
///
/// Maps `Active` -> `active_bytes`, `SUnreclaim + KernelStack + PageTables` -> `wired_bytes`,
/// `Zswapped` (or `Zswap`) -> `compressed_bytes`, `(Buffers + Cached - Shmem) + SReclaimable` ->
/// `cached_reclaimable_bytes`, `MemFree` -> `free_bytes`, and `SwapTotal - SwapFree` -> `swap_used_bytes`.
#[must_use]
pub fn parse_linux_meminfo_composition(raw: &str) -> Option<MemoryComposition> {
    let mut mem_total = 0u64;
    let mut mem_free = 0u64;
    let mut buffers = 0u64;
    let mut cached = 0u64;
    let mut active = None;
    let mut swap_total = 0u64;
    let mut swap_free = 0u64;
    let mut slab = 0u64;
    let mut sreclaimable = 0u64;
    let mut sunreclaim = None;
    let mut kernel_stack = 0u64;
    let mut page_tables = 0u64;
    let mut shmem = 0u64;
    let mut zswap = 0u64;
    let mut zswapped = None;

    for line in raw.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let Some(num_str) = parts.next() else {
            continue;
        };
        let Ok(val) = num_str.parse::<u64>() else {
            continue;
        };
        let unit = parts.next().unwrap_or("");
        let bytes = if unit.eq_ignore_ascii_case("kb") || unit.eq_ignore_ascii_case("kib") {
            val.saturating_mul(1024)
        } else if unit.eq_ignore_ascii_case("mb") || unit.eq_ignore_ascii_case("mib") {
            val.saturating_mul(1024 * 1024)
        } else {
            val
        };

        match key.trim() {
            "MemTotal" => mem_total = bytes,
            "MemFree" => mem_free = bytes,
            "Buffers" => buffers = bytes,
            "Cached" => cached = bytes,
            "Active" => active = Some(bytes),
            "SwapTotal" => swap_total = bytes,
            "SwapFree" => swap_free = bytes,
            "Slab" => slab = bytes,
            "SReclaimable" => sreclaimable = bytes,
            "SUnreclaim" => sunreclaim = Some(bytes),
            "KernelStack" => kernel_stack = bytes,
            "PageTables" => page_tables = bytes,
            "Shmem" => shmem = bytes,
            "Zswap" => zswap = bytes,
            "Zswapped" => zswapped = Some(bytes),
            _ => {}
        }
    }

    if mem_total == 0 {
        return None;
    }

    let unreclaimable_slab = sunreclaim.unwrap_or_else(|| slab.saturating_sub(sreclaimable));
    let wired_bytes = unreclaimable_slab
        .saturating_add(kernel_stack)
        .saturating_add(page_tables);
    let cached_reclaimable_bytes = buffers
        .saturating_add(cached.saturating_sub(shmem))
        .saturating_add(sreclaimable);
    let compressed_bytes = zswapped.unwrap_or(zswap);
    let active_bytes = active.unwrap_or_else(|| {
        mem_total
            .saturating_sub(mem_free)
            .saturating_sub(cached_reclaimable_bytes)
            .saturating_sub(wired_bytes)
    });

    Some(MemoryComposition {
        active_bytes,
        wired_bytes,
        compressed_bytes,
        cached_reclaimable_bytes,
        free_bytes: mem_free,
        swap_used_bytes: swap_total.saturating_sub(swap_free),
        swap_total_bytes: swap_total,
        ..Default::default()
    })
}

/// Parses Linux `/proc/vmstat` cumulative paging & swap counters (`pgpgin`, `pgpgout`, `pswpin`, `pswpout`).
#[must_use]
pub fn parse_linux_vmstat_paging(raw: &str) -> Option<VmPagingCounters> {
    let mut page_ins = None;
    let mut page_outs = None;
    let mut swap_ins = None;
    let mut swap_outs = None;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(k) = parts.next() else {
            continue;
        };
        let Some(v) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        match k {
            "pgpgin" => page_ins = Some(v),
            "pgpgout" => page_outs = Some(v),
            "pswpin" => swap_ins = Some(v),
            "pswpout" => swap_outs = Some(v),
            _ => {}
        }
    }
    if page_ins.is_none() && swap_ins.is_none() {
        return None;
    }
    Some(VmPagingCounters {
        page_ins: page_ins.unwrap_or(0),
        page_outs: page_outs.unwrap_or(0),
        swap_ins: swap_ins.unwrap_or(0),
        swap_outs: swap_outs.unwrap_or(0),
    })
}

/// Computes per-second `(page_in, page_out, swap_in, swap_out)` deltas across two snapshots.
#[must_use]
pub fn compute_vm_paging_rates(
    prev: VmPagingCounters,
    curr: VmPagingCounters,
    elapsed_secs: f64,
) -> (Option<f64>, Option<f64>, Option<f64>, Option<f64>) {
    if !elapsed_secs.is_finite() || elapsed_secs <= 0.001 {
        return (None, None, None, None);
    }
    let rate = |c: u64, p: u64| -> Option<f64> {
        let delta = c.checked_sub(p)? as f64;
        Some(delta / elapsed_secs)
    };
    (
        rate(curr.page_ins, prev.page_ins),
        rate(curr.page_outs, prev.page_outs),
        rate(curr.swap_ins, prev.swap_ins),
        rate(curr.swap_outs, prev.swap_outs),
    )
}

/// Parses macOS `vm_stat` text output into [`MemoryComposition`].
#[must_use]
pub fn parse_macos_vm_stat_composition(
    raw: &str,
    swap_used_bytes: u64,
    swap_total_bytes: u64,
) -> Option<MemoryComposition> {
    let mut page_size: u64 = 4096;
    let mut pages_free = None;
    let mut pages_active = None;
    let mut pages_inactive = 0u64;
    let mut pages_wired = None;
    let mut pages_purgeable = 0u64;
    let mut pages_file_backed = None;
    let mut pages_compressor = 0u64;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains("page size of")
            && let Some(start) = trimmed.find("page size of")
        {
            let rest = &trimmed[start + "page size of".len()..];
            if let Some(ps) = rest
                .split_whitespace()
                .next()
                .and_then(|tok| tok.parse::<u64>().ok())
                && ps > 0
            {
                page_size = ps;
            }
            continue;
        }

        let Some((key, val_raw)) = trimmed.split_once(':') else {
            continue;
        };
        let num_str: String = val_raw
            .trim()
            .trim_end_matches('.')
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        let Ok(pages) = num_str.parse::<u64>() else {
            continue;
        };

        let key_lower = key.trim().trim_matches('"').to_ascii_lowercase();
        match key_lower.as_str() {
            "pages free" => pages_free = Some(pages),
            "pages active" => pages_active = Some(pages),
            "pages inactive" => pages_inactive = pages,
            "pages wired down" => pages_wired = Some(pages),
            "pages purgeable" => pages_purgeable = pages,
            "file-backed pages" => pages_file_backed = Some(pages),
            "pages occupied by compressor" => pages_compressor = pages,
            _ => {}
        }
    }

    if pages_free.is_none() && pages_active.is_none() && pages_wired.is_none() {
        return None;
    }

    let cached_pages = match pages_file_backed {
        Some(fb) => fb.saturating_add(pages_purgeable),
        None => pages_inactive.saturating_add(pages_purgeable),
    };

    Some(MemoryComposition {
        active_bytes: pages_active.unwrap_or(0).saturating_mul(page_size),
        wired_bytes: pages_wired.unwrap_or(0).saturating_mul(page_size),
        compressed_bytes: pages_compressor.saturating_mul(page_size),
        cached_reclaimable_bytes: cached_pages.saturating_mul(page_size),
        free_bytes: pages_free.unwrap_or(0).saturating_mul(page_size),
        swap_used_bytes,
        swap_total_bytes,
        ..Default::default()
    })
}

/// Derives [`MemoryComposition`] from Windows `PERFORMANCE_INFORMATION` / `sysinfo` counters.
#[must_use]
pub fn parse_windows_memory_composition(
    total_bytes: u64,
    available_bytes: u64,
    kernel_nonpaged_bytes: Option<u64>,
    system_cache_bytes: Option<u64>,
    swap_used_bytes: u64,
    swap_total_bytes: u64,
) -> Option<MemoryComposition> {
    if total_bytes == 0 {
        return None;
    }
    let wired_bytes = kernel_nonpaged_bytes.unwrap_or(0).min(total_bytes);
    let cached_reclaimable_bytes = system_cache_bytes.unwrap_or(0).min(total_bytes);
    let used_bytes = total_bytes.saturating_sub(available_bytes);
    let active_bytes = used_bytes.saturating_sub(wired_bytes);

    Some(MemoryComposition {
        active_bytes,
        wired_bytes,
        compressed_bytes: 0,
        cached_reclaimable_bytes,
        free_bytes: available_bytes,
        swap_used_bytes,
        swap_total_bytes,
        ..Default::default()
    })
}

fn collect_memory_composition_with_paging(
    mem_total_bytes: u64,
    _mem_used_bytes: u64,
    mem_available_bytes: u64,
    swap_used_bytes: u64,
    swap_total_bytes: u64,
    include_processes: bool,
) -> (Option<MemoryComposition>, Option<VmPagingCounters>) {
    #[cfg(target_os = "linux")]
    {
        let _ = (
            mem_total_bytes,
            mem_available_bytes,
            swap_used_bytes,
            swap_total_bytes,
        );
        let comp = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|raw| parse_linux_meminfo_composition(&raw))
            .map(|mut c| {
                if c.compressed_bytes == 0 {
                    c.compressed_bytes = read_linux_zram_compressed_bytes();
                }
                c
            });
        let paging = if include_processes {
            std::fs::read_to_string("/proc/vmstat")
                .ok()
                .and_then(|raw| parse_linux_vmstat_paging(&raw))
        } else {
            None
        };
        (comp, paging)
    }

    #[cfg(target_os = "macos")]
    {
        let _ = (mem_total_bytes, mem_available_bytes, include_processes);
        if let Some((comp, paging)) =
            collect_macos_host_statistics64_with_paging(swap_used_bytes, swap_total_bytes)
        {
            return (Some(comp), Some(paging));
        }
        let comp =
            crate::cmd::run_command_bounded("vm_stat", &[], Duration::from_millis(250), 16 * 1024)
                .and_then(|raw| {
                    parse_macos_vm_stat_composition(&raw, swap_used_bytes, swap_total_bytes)
                });
        (comp, None)
    }

    #[cfg(target_os = "windows")]
    {
        let _ = include_processes;
        let comp =
            if let Some((tot, avail, nonpaged, sys_cache)) = query_windows_performance_memory() {
                parse_windows_memory_composition(
                    tot.max(mem_total_bytes),
                    avail,
                    Some(nonpaged),
                    Some(sys_cache),
                    swap_used_bytes,
                    swap_total_bytes,
                )
            } else {
                parse_windows_memory_composition(
                    mem_total_bytes,
                    mem_available_bytes,
                    None,
                    None,
                    swap_used_bytes,
                    swap_total_bytes,
                )
            };
        (comp, None)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (
            mem_total_bytes,
            mem_available_bytes,
            swap_used_bytes,
            swap_total_bytes,
            include_processes,
        );
        (None, None)
    }
}

#[cfg(target_os = "linux")]
fn read_linux_zram_compressed_bytes() -> u64 {
    static ZRAM_PRESENT: OnceLock<bool> = OnceLock::new();
    let has_zram = *ZRAM_PRESENT.get_or_init(|| {
        std::fs::read_dir("/sys/block").is_ok_and(|entries| {
            entries
                .flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with("zram"))
        })
    });
    if !has_zram {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir("/sys/block") else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with("zram") {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(entry.path().join("mm_stat"))
            && let Some(compr_col) = raw.split_whitespace().nth(1)
            && let Ok(compr_bytes) = compr_col.parse::<u64>()
        {
            total = total.saturating_add(compr_bytes);
        }
    }
    total
}

#[cfg(target_os = "macos")]
fn collect_macos_host_statistics64_with_paging(
    swap_used_bytes: u64,
    swap_total_bytes: u64,
) -> Option<(MemoryComposition, VmPagingCounters)> {
    static HOST_PORT: std::sync::OnceLock<libc::mach_port_t> = std::sync::OnceLock::new();
    let host = *HOST_PORT.get_or_init(|| {
        // SAFETY: `mach_host_self()` returns the Mach host name port; cached once per process
        // so repeated polling never leaks send rights. `libc` deprecates Mach wrappers in favor
        // of `mach2`, which we avoid adding to preserve the minimal workspace dependency graph.
        #[allow(deprecated)]
        unsafe {
            libc::mach_host_self()
        }
    });
    if host == 0 {
        return None;
    }

    // SAFETY: `vm_statistics64` is a plain C struct zero-initialized before passing to Mach `host_statistics64`.
    let mut vm_stat: libc::vm_statistics64 = unsafe { std::mem::zeroed() };
    let mut count = libc::HOST_VM_INFO64_COUNT;
    // SAFETY: `host` is a valid host name port; `vm_stat` is `HOST_VM_INFO64_COUNT` ints.
    let rc = unsafe {
        libc::host_statistics64(
            host,
            libc::HOST_VM_INFO64,
            std::ptr::addr_of_mut!(vm_stat).cast::<libc::integer_t>(),
            &mut count,
        )
    };
    if rc != libc::KERN_SUCCESS {
        return None;
    }
    // SAFETY: `_SC_PAGESIZE` is a standard POSIX sysconf query.
    let raw_page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_size = u64::try_from(raw_page)
        .ok()
        .filter(|&p| p > 0)
        .unwrap_or(4096);

    let active_pages = u64::from(vm_stat.active_count);
    let wired_pages = u64::from(vm_stat.wire_count);
    let compressed_pages = u64::from(vm_stat.compressor_page_count);
    let cached_pages =
        u64::from(vm_stat.external_page_count).saturating_add(u64::from(vm_stat.purgeable_count));
    let free_pages = u64::from(vm_stat.free_count);

    let comp = MemoryComposition {
        active_bytes: active_pages.saturating_mul(page_size),
        wired_bytes: wired_pages.saturating_mul(page_size),
        compressed_bytes: compressed_pages.saturating_mul(page_size),
        cached_reclaimable_bytes: cached_pages.saturating_mul(page_size),
        free_bytes: free_pages.saturating_mul(page_size),
        swap_used_bytes,
        swap_total_bytes,
        ..Default::default()
    };
    let paging = VmPagingCounters {
        page_ins: vm_stat.pageins,
        page_outs: vm_stat.pageouts,
        swap_ins: vm_stat.swapins,
        swap_outs: vm_stat.swapouts,
    };
    Some((comp, paging))
}

#[cfg(target_os = "windows")]
fn query_windows_performance_memory() -> Option<(u64, u64, u64, u64)> {
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetPerformanceInfo, PERFORMANCE_INFORMATION,
    };

    let mut info = PERFORMANCE_INFORMATION {
        cb: u32::try_from(std::mem::size_of::<PERFORMANCE_INFORMATION>()).unwrap_or(0),
        ..Default::default()
    };
    // SAFETY: `info` is stack-allocated with `cb` set to its exact byte size.
    if unsafe { K32GetPerformanceInfo(&mut info, info.cb) } == 0 {
        return None;
    }
    let page_size = u64::try_from(info.PageSize).ok().filter(|&p| p > 0)?;
    let total = (info.PhysicalTotal as u64).saturating_mul(page_size);
    let avail = (info.PhysicalAvailable as u64).saturating_mul(page_size);
    let nonpaged = (info.KernelNonpaged as u64).saturating_mul(page_size);
    let sys_cache = (info.SystemCache as u64).saturating_mul(page_size);
    Some((total, avail, nonpaged, sys_cache))
}

/// Parses macOS `hw.perflevel*` metadata `(name, logical_cpu_count)` into per-core clusters.
#[must_use]
pub fn parse_macos_perflevel_clusters(
    perflevels: &[(&str, usize)],
    total_logical_cpus: usize,
) -> Vec<CoreClusterKind> {
    if total_logical_cpus == 0 {
        return Vec::new();
    }
    if perflevels.len() <= 1 {
        return vec![CoreClusterKind::Standard; total_logical_cpus];
    }

    let mut has_perf = false;
    let mut has_eff = false;
    let mut out = Vec::with_capacity(total_logical_cpus);
    for &(name, count) in perflevels {
        let lower = name.trim().to_ascii_lowercase();
        let kind = if lower.contains("perf") || lower.starts_with('p') {
            has_perf = true;
            CoreClusterKind::Performance
        } else if lower.contains("eff") || lower.starts_with('e') {
            has_eff = true;
            CoreClusterKind::Efficiency
        } else {
            CoreClusterKind::Standard
        };
        for _ in 0..count {
            if out.len() >= total_logical_cpus {
                break;
            }
            out.push(kind);
        }
    }

    if !(has_perf && has_eff) {
        return vec![CoreClusterKind::Standard; total_logical_cpus];
    }

    while out.len() < total_logical_cpus {
        out.push(CoreClusterKind::Standard);
    }
    out
}

/// Parses Linux per-core topology (`cpu_capacity`, `topology/core_type`, `cpuinfo_max_freq`)
/// into per-logical-core [`CoreClusterKind`] labels.
#[must_use]
pub fn parse_linux_cpu_clusters(
    core_capacities: &[Option<u32>],
    core_types: &[Option<&str>],
    max_freqs_khz: &[Option<u64>],
) -> Vec<CoreClusterKind> {
    let n = core_capacities
        .len()
        .max(core_types.len())
        .max(max_freqs_khz.len());
    if n == 0 {
        return Vec::new();
    }

    if !core_types.is_empty() {
        let has_core = core_types
            .iter()
            .flatten()
            .any(|t| t.to_ascii_lowercase().contains("core"));
        let has_atom = core_types
            .iter()
            .flatten()
            .any(|t| t.to_ascii_lowercase().contains("atom"));
        if has_core && has_atom {
            return (0..n)
                .map(|i| match core_types.get(i).and_then(|v| *v) {
                    Some(t) if t.to_ascii_lowercase().contains("atom") => {
                        CoreClusterKind::Efficiency
                    }
                    Some(t) if t.to_ascii_lowercase().contains("core") => {
                        CoreClusterKind::Performance
                    }
                    _ => CoreClusterKind::Standard,
                })
                .collect();
        }
    }

    if core_capacities.len() == n && core_capacities.iter().all(Option::is_some) {
        let mut min_cap = u32::MAX;
        let mut max_cap = 0u32;
        for cap in core_capacities.iter().flatten() {
            min_cap = min_cap.min(*cap);
            max_cap = max_cap.max(*cap);
        }
        if max_cap > min_cap && min_cap > 0 {
            let threshold = min_cap + (max_cap - min_cap) / 2;
            return core_capacities
                .iter()
                .map(|c| match c {
                    Some(v) if *v > threshold => CoreClusterKind::Performance,
                    Some(_) => CoreClusterKind::Efficiency,
                    None => CoreClusterKind::Standard,
                })
                .collect();
        }
    }

    if max_freqs_khz.len() == n && max_freqs_khz.iter().all(Option::is_some) {
        let mut min_f = u64::MAX;
        let mut max_f = 0u64;
        for f in max_freqs_khz.iter().flatten() {
            min_f = min_f.min(*f);
            max_f = max_f.max(*f);
        }
        if max_f > 0 && min_f.saturating_mul(10) < max_f.saturating_mul(9) {
            let threshold = min_f + (max_f - min_f) / 2;
            return max_freqs_khz
                .iter()
                .map(|f| match f {
                    Some(v) if *v > threshold => CoreClusterKind::Performance,
                    Some(_) => CoreClusterKind::Efficiency,
                    None => CoreClusterKind::Standard,
                })
                .collect();
        }
    }

    vec![CoreClusterKind::Standard; n]
}

fn normalize_core_clusters(
    cached: &[CoreClusterKind],
    logical_cpu_count: usize,
) -> Vec<CoreClusterKind> {
    if logical_cpu_count == 0 {
        return Vec::new();
    }
    if cached.len() == logical_cpu_count {
        return cached.to_vec();
    }
    let mut out = cached.to_vec();
    out.resize(logical_cpu_count, CoreClusterKind::Standard);
    out
}

fn detect_cpu_core_clusters(logical_cpu_count: usize) -> Vec<CoreClusterKind> {
    if logical_cpu_count == 0 {
        return Vec::new();
    }

    #[cfg(target_os = "macos")]
    {
        detect_macos_perflevel_clusters(logical_cpu_count)
            .unwrap_or_else(|| vec![CoreClusterKind::Standard; logical_cpu_count])
    }

    #[cfg(target_os = "linux")]
    {
        let mut capacities = Vec::with_capacity(logical_cpu_count);
        let mut types = Vec::with_capacity(logical_cpu_count);
        let mut freqs = Vec::with_capacity(logical_cpu_count);
        for cpu_idx in 0..logical_cpu_count {
            let base = format!("/sys/devices/system/cpu/cpu{cpu_idx}");
            let cap = std::fs::read_to_string(format!("{base}/cpu_capacity"))
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok());
            let core_type = std::fs::read_to_string(format!("{base}/topology/core_type"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let freq = std::fs::read_to_string(format!("{base}/cpufreq/cpuinfo_max_freq"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok());
            capacities.push(cap);
            types.push(core_type);
            freqs.push(freq);
        }
        let type_refs: Vec<Option<&str>> = types.iter().map(|s| s.as_deref()).collect();
        parse_linux_cpu_clusters(&capacities, &type_refs, &freqs)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        vec![CoreClusterKind::Standard; logical_cpu_count]
    }
}

#[cfg(target_os = "macos")]
fn detect_macos_perflevel_clusters(total_logical_cpus: usize) -> Option<Vec<CoreClusterKind>> {
    use std::ffi::CString;

    let mut nperflevels: u32 = 0;
    let mut len = std::mem::size_of::<u32>();
    // SAFETY: `hw.nperflevels` is a static NUL-terminated sysctl name writing at most `len` bytes.
    let rc = unsafe {
        libc::sysctlbyname(
            c"hw.nperflevels".as_ptr(),
            std::ptr::addr_of_mut!(nperflevels).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || nperflevels <= 1 {
        return None;
    }

    let mut owned: Vec<(String, usize)> = Vec::new();
    for idx in 0..nperflevels.min(8) {
        let name_key = CString::new(format!("hw.perflevel{idx}.name")).ok()?;
        let mut name_buf = [0u8; 64];
        let mut name_len = name_buf.len();
        // SAFETY: `name_key` is NUL-terminated and `name_buf` is valid for `name_len` bytes.
        let name_rc = unsafe {
            libc::sysctlbyname(
                name_key.as_ptr(),
                name_buf.as_mut_ptr().cast(),
                &mut name_len,
                std::ptr::null_mut(),
                0,
            )
        };
        let level_name = if name_rc == 0 && name_len > 0 {
            let end = name_buf[..name_len.min(name_buf.len())]
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_len.min(name_buf.len()));
            String::from_utf8_lossy(&name_buf[..end]).trim().to_string()
        } else {
            format!("level{idx}")
        };

        let cpu_key = CString::new(format!("hw.perflevel{idx}.logicalcpu")).ok()?;
        let mut cpu_count: u32 = 0;
        let mut cpu_len = std::mem::size_of::<u32>();
        // SAFETY: `cpu_key` is NUL-terminated and `cpu_count` is `u32`.
        let cpu_rc = unsafe {
            libc::sysctlbyname(
                cpu_key.as_ptr(),
                std::ptr::addr_of_mut!(cpu_count).cast(),
                &mut cpu_len,
                std::ptr::null_mut(),
                0,
            )
        };
        if cpu_rc == 0 && cpu_count > 0 {
            owned.push((level_name, cpu_count as usize));
        }
    }

    if owned.is_empty() {
        return None;
    }
    let refs: Vec<(&str, usize)> = owned.iter().map(|(n, c)| (n.as_str(), *c)).collect();
    Some(parse_macos_perflevel_clusters(&refs, total_logical_cpus))
}

/// Enriches [`TopProcessEntry::network_bytes_per_sec`] from a [`ProcessBandwidthSnapshot`].
pub fn enrich_top_processes_with_bandwidth(
    procs: &mut [TopProcessEntry],
    bandwidth: &ProcessBandwidthSnapshot,
) {
    if procs.is_empty() || bandwidth.processes.is_empty() {
        return;
    }
    let rates_by_pid: HashMap<u32, f64> = bandwidth
        .processes
        .iter()
        .map(|p| {
            (
                p.pid,
                p.rx_bytes_per_sec.saturating_add(p.tx_bytes_per_sec) as f64,
            )
        })
        .collect();
    for entry in procs {
        if let Some(&rate) = rates_by_pid.get(&entry.pid) {
            entry.network_bytes_per_sec = Some(rate);
        }
    }
}

fn compare_top_process_entries(
    a: &TopProcessEntry,
    b: &TopProcessEntry,
    sort: ProcessTreeSort,
) -> std::cmp::Ordering {
    let f32_clean = |v: f32| if v.is_finite() { v } else { 0.0 };
    let f64_clean = |v: f64| if v.is_finite() { v } else { 0.0 };

    let ord = match sort.by {
        ProcessTreeSortBy::Cpu => f32_clean(a.cpu_percent)
            .total_cmp(&f32_clean(b.cpu_percent))
            .then_with(|| a.mem_bytes.cmp(&b.mem_bytes)),
        ProcessTreeSortBy::Ram => a.mem_bytes.cmp(&b.mem_bytes),
        ProcessTreeSortBy::DiskWrite => {
            f64_clean(a.disk_write_bytes_per_sec).total_cmp(&f64_clean(b.disk_write_bytes_per_sec))
        }
        ProcessTreeSortBy::EnergyImpact => f32_clean(a.energy_impact_score.unwrap_or(0.0))
            .total_cmp(&f32_clean(b.energy_impact_score.unwrap_or(0.0))),
        ProcessTreeSortBy::Network => f64_clean(a.network_bytes_per_sec.unwrap_or(0.0))
            .total_cmp(&f64_clean(b.network_bytes_per_sec.unwrap_or(0.0))),
        ProcessTreeSortBy::Pid => a.pid.cmp(&b.pid),
        ProcessTreeSortBy::Name => a
            .name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.name.cmp(&b.name)),
    };

    let directed = match sort.dir {
        ProcessTreeSortDir::Asc => ord,
        ProcessTreeSortDir::Desc => ord.reverse(),
    };
    directed.then_with(|| a.pid.cmp(&b.pid))
}

/// Builds a deterministic, cycle-safe flattened process tree from `procs`.
///
/// Orphans (missing or external `ppid`) become roots at `depth == 0`. Cycles in `ppid` links are
/// broken deterministically at the smallest PID in each cycle so every process appears once without
/// infinite recursion. Collapsed nodes omit descendants while still exposing `has_children`,
/// `child_count`, `subtree_cpu_percent`, and `subtree_mem_bytes`.
#[must_use]
pub fn build_process_tree(
    procs: &[TopProcessEntry],
    collapsed_pids: &HashSet<u32>,
    sort: ProcessTreeSort,
) -> Vec<ProcessTreeRow> {
    if procs.is_empty() {
        return Vec::new();
    }

    let mut entry_by_pid: BTreeMap<u32, TopProcessEntry> = BTreeMap::new();
    for p in procs {
        entry_by_pid.entry(p.pid).or_insert_with(|| p.clone());
    }

    let mut effective_parent: BTreeMap<u32, Option<u32>> = BTreeMap::new();
    for (&pid, entry) in &entry_by_pid {
        let parent = entry
            .ppid
            .filter(|&ppid| ppid != pid && entry_by_pid.contains_key(&ppid));
        effective_parent.insert(pid, parent);
    }

    // Break any cycle deterministically by promoting the minimum PID in the cycle to a root.
    let mut verified_acyclic: HashSet<u32> = HashSet::with_capacity(entry_by_pid.len());
    let all_pids: Vec<u32> = entry_by_pid.keys().copied().collect();
    for start_pid in all_pids {
        if verified_acyclic.contains(&start_pid) {
            continue;
        }
        let mut path = Vec::new();
        let mut path_idx: HashMap<u32, usize> = HashMap::new();
        let mut cur = Some(start_pid);
        while let Some(pid) = cur {
            if verified_acyclic.contains(&pid) {
                for &node in &path {
                    verified_acyclic.insert(node);
                }
                break;
            }
            if let Some(&cycle_start) = path_idx.get(&pid) {
                let min_cycle_pid = path[cycle_start..].iter().copied().min().unwrap_or(pid);
                effective_parent.insert(min_cycle_pid, None);
                // Re-walk cleanly on next iteration or mark tail verified.
                for &node in &path[..cycle_start] {
                    let _ = node;
                }
                path.clear();
                path_idx.clear();
                cur = Some(start_pid);
                continue;
            }
            path_idx.insert(pid, path.len());
            path.push(pid);
            cur = effective_parent.get(&pid).copied().flatten();
        }
        for node in path {
            verified_acyclic.insert(node);
        }
    }

    let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut roots: Vec<u32> = Vec::new();
    for (&pid, &parent) in &effective_parent {
        match parent {
            Some(ppid) => children_map.entry(ppid).or_default().push(pid),
            None => roots.push(pid),
        }
    }

    roots.sort_by(|&a, &b| compare_top_process_entries(&entry_by_pid[&a], &entry_by_pid[&b], sort));
    for children in children_map.values_mut() {
        children.sort_by(|&a, &b| {
            compare_top_process_entries(&entry_by_pid[&a], &entry_by_pid[&b], sort)
        });
    }

    // Compute subtree CPU/RAM totals iteratively in post-order (safe against arbitrary depth).
    let mut post_order: Vec<u32> = Vec::with_capacity(entry_by_pid.len());
    let mut post_stack: Vec<(u32, bool)> = roots.iter().rev().map(|&p| (p, false)).collect();
    let mut seen_post = HashSet::with_capacity(entry_by_pid.len());
    while let Some((pid, expanded)) = post_stack.pop() {
        if expanded {
            post_order.push(pid);
            continue;
        }
        if !seen_post.insert(pid) {
            continue;
        }
        post_stack.push((pid, true));
        if let Some(children) = children_map.get(&pid) {
            for &child in children.iter().rev() {
                if !seen_post.contains(&child) {
                    post_stack.push((child, false));
                }
            }
        }
    }

    let mut subtree_cpu: HashMap<u32, f32> = HashMap::with_capacity(entry_by_pid.len());
    let mut subtree_mem: HashMap<u32, u64> = HashMap::with_capacity(entry_by_pid.len());
    for pid in post_order {
        let entry = &entry_by_pid[&pid];
        let mut cpu_sum = if entry.cpu_percent.is_finite() && entry.cpu_percent > 0.0 {
            entry.cpu_percent
        } else {
            0.0
        };
        let mut mem_sum = entry.mem_bytes;
        if let Some(children) = children_map.get(&pid) {
            for &child in children {
                cpu_sum += subtree_cpu.get(&child).copied().unwrap_or(0.0);
                mem_sum = mem_sum.saturating_add(subtree_mem.get(&child).copied().unwrap_or(0));
            }
        }
        subtree_cpu.insert(pid, cpu_sum);
        subtree_mem.insert(pid, mem_sum);
    }

    // Emit flattened visible rows in iterative DFS order.
    let mut rows = Vec::with_capacity(entry_by_pid.len());
    let mut dfs_stack: Vec<(u32, usize)> = roots.into_iter().rev().map(|p| (p, 0usize)).collect();
    let mut emitted = HashSet::with_capacity(entry_by_pid.len());

    while let Some((pid, depth)) = dfs_stack.pop() {
        if !emitted.insert(pid) {
            continue;
        }
        let entry = entry_by_pid[&pid].clone();
        let children = children_map.get(&pid);
        let child_count = children.map_or(0, Vec::len);
        let has_children = child_count > 0;
        let is_collapsed = collapsed_pids.contains(&pid);

        rows.push(ProcessTreeRow {
            pid,
            ppid: entry.ppid,
            entry,
            depth,
            has_children,
            child_count,
            is_collapsed,
            subtree_cpu_percent: subtree_cpu.get(&pid).copied().unwrap_or(0.0),
            subtree_mem_bytes: subtree_mem.get(&pid).copied().unwrap_or(0),
        });

        if !is_collapsed && let Some(kids) = children {
            for &child in kids.iter().rev() {
                if !emitted.contains(&child) {
                    dfs_stack.push((child, depth.saturating_add(1)));
                }
            }
        }
    }

    rows
}

/// Parses Linux `/proc/<pid>/status` `Threads:` count.
#[must_use]
pub fn parse_linux_proc_status_threads(raw: &str) -> Option<u32> {
    for line in raw.lines() {
        if let Some((key, val)) = line.split_once(':')
            && key.trim() == "Threads"
        {
            return val.trim().parse::<u32>().ok();
        }
    }
    None
}

/// On-demand deep inspection of a single process (`pid`), returning `Ok(None)` when not running.
///
/// Zero idle overhead: runs ONLY when invoked by `CoreCommand::InspectProcessDetail`.
pub fn inspect_process_detail(
    pid: u32,
    inspector: &dyn ProcessInspector,
) -> Result<Option<ProcessDetailSnapshot>, MonitorError> {
    if pid == 0 {
        return Ok(None);
    }

    let proc_info = inspector
        .inspect_process_light(pid)
        .map_err(|e| MonitorError::Sysinfo(e.to_string()))?;
    let Some(proc_info) = proc_info else {
        return Ok(None);
    };

    let procs = inspector.list_processes_light().unwrap_or_default();
    let protected_ancestors = compute_protected_ancestors(inspector.current_pid(), &procs);
    let is_protected_system_pid = pid <= 1
        || protected_ancestors.contains(&pid)
        || is_critical_session_process(&proc_info)
        || is_critical_sleep_target(&proc_info);

    let mut cpu_percent = proc_info.cpu_percent;
    let mut mem_bytes = proc_info.memory_bytes;
    let mut uptime_secs = proc_info.run_time_secs;
    let mut cmdline = proc_info.cmd.clone();
    let mut exe_path = proc_info.exe.clone();
    let mut cwd = proc_info.cwd.clone();
    let mut user: Option<String> = None;
    let mut disk_read_bytes_per_sec = 0.0f64;
    let mut disk_write_bytes_per_sec = 0.0f64;

    // Best-effort live OS enrichment for user, thread count, open FDs, and short-window I/O + CPU.
    if let Ok(mut sys) = System::new() {
        let sys_pid = sysinfo::Pid::from_u32(pid);
        let refresh = ProcessRefreshKind::nothing()
            .with_cpu()
            .with_memory()
            .with_disk_usage()
            .with_user(UpdateKind::Always)
            .with_cmd(UpdateKind::Always)
            .with_exe(UpdateKind::Always)
            .with_cwd(UpdateKind::Always);
        if sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[sys_pid]), false, refresh) > 0
        {
            let t0 = Instant::now();
            std::thread::sleep(Duration::from_millis(60));
            let dt = t0.elapsed().as_secs_f64().max(0.001);
            let _ = sys.refresh_processes_specifics(
                ProcessesToUpdate::Some(&[sys_pid]),
                false,
                ProcessRefreshKind::nothing()
                    .with_cpu()
                    .with_memory()
                    .with_disk_usage(),
            );
            if let Some(live) = sys.process(sys_pid) {
                if live.cpu_usage().is_finite() && live.cpu_usage() > 0.0 {
                    cpu_percent = live.cpu_usage();
                }
                if live.memory() > 0 {
                    mem_bytes = live.memory();
                }
                if live.run_time() > 0 {
                    uptime_secs = live.run_time();
                }
                if cmdline.is_empty() && !live.cmd().is_empty() {
                    cmdline = live
                        .cmd()
                        .iter()
                        .map(|s| s.to_string_lossy().into_owned())
                        .collect();
                }
                if exe_path.is_none() {
                    exe_path = live.exe().map(PathBuf::from);
                }
                if cwd.is_none() {
                    cwd = live.cwd().map(PathBuf::from);
                }
                let io = live.disk_usage();
                disk_read_bytes_per_sec = io.read_bytes as f64 / dt;
                disk_write_bytes_per_sec = io.written_bytes as f64 / dt;

                if let Some(uid) = live.user_id() {
                    static CACHED_USERS: OnceLock<Mutex<Option<Users>>> = OnceLock::new();
                    let cell = CACHED_USERS.get_or_init(|| Mutex::new(None));
                    if let Ok(mut guard) = cell.lock() {
                        let cached_name = guard
                            .as_ref()
                            .and_then(|u| u.iter().find(|usr| usr.id() == uid))
                            .map(|usr| usr.name().to_string());
                        if let Some(name) = cached_name {
                            user = Some(name);
                        } else if let Ok(refreshed) = Users::new_with_refreshed_list() {
                            user = refreshed
                                .iter()
                                .find(|usr| usr.id() == uid)
                                .map(|usr| usr.name().to_string());
                            *guard = Some(refreshed);
                        }
                    }
                }
            }
        }
    }

    let (thread_count, open_fd_count) = collect_os_thread_and_fd_counts(pid);
    let (mut listening_ports, remote_endpoints) =
        sample_single_process_endpoints(pid, &proc_info.name);
    if listening_ports.is_empty() && !proc_info.listening_ports.is_empty() {
        listening_ports = proc_info.listening_ports.clone();
        listening_ports.sort_unstable();
        listening_ports.dedup();
    }

    Ok(Some(ProcessDetailSnapshot {
        pid,
        ppid: proc_info.ppid,
        name: proc_info.name,
        cmdline,
        exe_path,
        cwd,
        user,
        uptime_secs,
        cpu_percent,
        mem_bytes,
        thread_count,
        open_fd_count,
        disk_read_bytes_per_sec,
        disk_write_bytes_per_sec,
        listening_ports,
        remote_endpoints,
        enriched_remotes: Vec::new(),
        is_protected_system_pid,
    }))
}

fn collect_os_thread_and_fd_counts(pid: u32) -> (Option<u32>, Option<u32>) {
    #[cfg(target_os = "linux")]
    {
        let threads = std::fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|s| parse_linux_proc_status_threads(&s))
            .or_else(|| {
                std::fs::read_dir(format!("/proc/{pid}/task"))
                    .ok()
                    .and_then(|d| u32::try_from(d.count()).ok())
            });
        let fds = std::fs::read_dir(format!("/proc/{pid}/fd"))
            .ok()
            .and_then(|d| u32::try_from(d.count()).ok());
        (threads, fds)
    }

    #[cfg(target_os = "macos")]
    {
        let Ok(raw_pid) = libc::c_int::try_from(pid) else {
            return (None, None);
        };
        if raw_pid <= 0 {
            return (None, None);
        }
        // SAFETY: `proc_taskinfo` is a C POD struct valid when zero-initialized.
        let mut task_info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
        let task_size = i32::try_from(std::mem::size_of::<libc::proc_taskinfo>()).unwrap_or(0);
        // SAFETY: `task_info` is writable for `task_size` bytes.
        let task_rc = unsafe {
            libc::proc_pidinfo(
                raw_pid,
                libc::PROC_PIDTASKINFO,
                0,
                std::ptr::addr_of_mut!(task_info).cast::<libc::c_void>(),
                task_size,
            )
        };
        let threads = (task_rc == task_size && task_info.pti_threadnum >= 0)
            .then_some(task_info.pti_threadnum as u32);

        // SAFETY: Null buffer queries total byte size of `PROC_PIDLISTFDS` entries.
        let fd_bytes = unsafe {
            libc::proc_pidinfo(raw_pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0)
        };
        let fd_entry_size = i32::try_from(std::mem::size_of::<libc::proc_fdinfo>()).unwrap_or(8);
        let fds = (fd_bytes >= 0 && fd_entry_size > 0).then_some((fd_bytes / fd_entry_size) as u32);
        (threads, fds)
    }

    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        };
        use windows_sys::Win32::System::Threading::{
            GetProcessHandleCount, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };

        let mut threads: Option<u32> = None;
        // SAFETY: `CreateToolhelp32Snapshot` returns a snapshot handle or `INVALID_HANDLE_VALUE`.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap != INVALID_HANDLE_VALUE && !snap.is_null() {
            let mut pe = PROCESSENTRY32W {
                dwSize: u32::try_from(std::mem::size_of::<PROCESSENTRY32W>()).unwrap_or(0),
                ..Default::default()
            };
            // SAFETY: `snap` is valid and `pe.dwSize` is initialized.
            if unsafe { Process32FirstW(snap, &mut pe) } != 0 {
                loop {
                    if pe.th32ProcessID == pid {
                        threads = Some(pe.cntThreads);
                        break;
                    }
                    // SAFETY: `snap` and `pe` remain valid across iteration.
                    if unsafe { Process32NextW(snap, &mut pe) } == 0 {
                        break;
                    }
                }
            }
            // SAFETY: `snap` was returned by `CreateToolhelp32Snapshot`.
            unsafe {
                let _ = CloseHandle(snap);
            }
        }

        let mut fds: Option<u32> = None;
        // SAFETY: Opens `pid` read-only with `PROCESS_QUERY_LIMITED_INFORMATION`.
        let proc_h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if !proc_h.is_null() {
            let mut count: u32 = 0;
            // SAFETY: `proc_h` is valid and `count` is stack storage.
            if unsafe { GetProcessHandleCount(proc_h, &mut count) } != 0 {
                fds = Some(count);
            }
            // SAFETY: `proc_h` was opened by `OpenProcess`.
            unsafe {
                let _ = CloseHandle(proc_h);
            }
        }
        (threads, fds)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = pid;
        (None, None)
    }
}

/// Computes per-PID wakeup / context-switch rates (`events/sec`) from monotonic cumulative
/// counters and elapsed `dt_secs`, returning `(rates, next_counters)`.
///
/// Counter regressions (e.g. PID reuse) and non-positive or non-finite `dt_secs` fail safe by
/// omitting a rate rather than emitting negative or NaN values. Exited PIDs absent from
/// `current_counters` are naturally dropped from `next_counters`.
#[must_use]
pub fn compute_process_wakeup_rates(
    prev_counters: &HashMap<u32, u64>,
    current_counters: HashMap<u32, u64>,
    dt_secs: f64,
) -> (HashMap<u32, f64>, HashMap<u32, u64>) {
    if !dt_secs.is_finite() || dt_secs <= 0.0 {
        return (HashMap::new(), current_counters);
    }
    let mut rates = HashMap::with_capacity(current_counters.len());
    for (&pid, &total) in &current_counters {
        if let Some(&prev) = prev_counters.get(&pid)
            && total >= prev
        {
            rates.insert(pid, sanitize_nonneg_f64((total - prev) as f64 / dt_secs));
        }
    }
    (rates, current_counters)
}

/// Combines macOS `rusage_info_v2` package idle wakeups and interrupt wakeups into a monotonic
/// wakeup counter for [`compute_process_wakeup_rates`].
#[must_use]
pub const fn combine_macos_rusage_wakeups(pkg_idle_wkups: u64, interrupt_wkups: u64) -> u64 {
    pkg_idle_wkups.saturating_add(interrupt_wkups)
}

/// Converts Windows `GetProcessTimes` 100-nanosecond kernel + user CPU intervals into 1ms
/// scheduler quanta as a fallback monotonic counter when `NtQuerySystemInformation` is unavailable.
#[must_use]
pub const fn combine_windows_process_times_quanta(kernel_100ns: u64, user_100ns: u64) -> u64 {
    kernel_100ns.saturating_add(user_100ns) / 10_000
}

/// Parses a 64-bit Windows `SYSTEM_PROCESS_INFORMATION` buffer (from `NtQuerySystemInformation`
/// class `SystemProcessInformation = 5`), summing per-thread `ContextSwitches` for every PID in
/// `target_pids`.
#[must_use]
pub fn parse_windows_system_process_context_switches_64(
    buf: &[u8],
    target_pids: &HashSet<u32>,
) -> HashMap<u32, u64> {
    const PROC_INFO_SIZE_64: usize = 0x100; // 256 bytes on 64-bit Windows
    const THREAD_INFO_SIZE_64: usize = 0x50; // 80 bytes on 64-bit Windows
    const MAX_PROCESS_ENTRIES: usize = 65_536;

    let mut out = HashMap::new();
    if target_pids.is_empty() || buf.len() < PROC_INFO_SIZE_64 {
        return out;
    }

    let read_u32 = |off: usize| -> Option<u32> {
        let slice = buf.get(off..off + 4)?;
        Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    };
    let read_u64 = |off: usize| -> Option<u64> {
        let slice = buf.get(off..off + 8)?;
        Some(u64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    };

    let mut offset = 0usize;
    for _ in 0..MAX_PROCESS_ENTRIES {
        if offset.saturating_add(PROC_INFO_SIZE_64) > buf.len() {
            break;
        }
        let Some(next_delta) = read_u32(offset) else {
            break;
        };
        let Some(num_threads) = read_u32(offset + 0x04) else {
            break;
        };
        let Some(unique_pid_u64) = read_u64(offset + 0x50) else {
            break;
        };
        let entry_end = if next_delta == 0 {
            buf.len()
        } else {
            let Some(end) = offset.checked_add(next_delta as usize) else {
                break;
            };
            end.min(buf.len())
        };

        if let Ok(pid) = u32::try_from(unique_pid_u64)
            && target_pids.contains(&pid)
        {
            let threads_start = offset + PROC_INFO_SIZE_64;
            let available_threads = entry_end.saturating_sub(threads_start) / THREAD_INFO_SIZE_64;
            let count = (num_threads as usize).min(available_threads);
            let mut total_switches = 0u64;
            for t_idx in 0..count {
                let t_off = threads_start + t_idx * THREAD_INFO_SIZE_64;
                let Some(client_pid) = read_u64(t_off + 0x28) else {
                    break;
                };
                if client_pid != unique_pid_u64 {
                    continue;
                }
                if let Some(switches) = read_u32(t_off + 0x40) {
                    total_switches = total_switches.saturating_add(u64::from(switches));
                }
            }
            out.insert(pid, total_switches);
        }

        if next_delta == 0 {
            break;
        }
        let Some(next_off) = offset.checked_add(next_delta as usize) else {
            break;
        };
        if next_off <= offset || next_off >= buf.len() {
            break;
        }
        offset = next_off;
    }

    out
}

#[cfg(target_os = "windows")]
fn collect_windows_wakeup_counters(pids: &[u32]) -> HashMap<u32, u64> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, FreeLibrary};
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = -1073741820; // 0xC0000004
    const MAX_PROC_BUF_BYTES: usize = 16 * 1024 * 1024;

    type FnNtQuerySystemInformation =
        unsafe extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32;
    static NT_QUERY_FN: OnceLock<Option<FnNtQuerySystemInformation>> = OnceLock::new();
    static PROC_SCRATCH_BUF: OnceLock<Mutex<Vec<u8>>> = OnceLock::new();

    let target_pids: HashSet<u32> = pids.iter().copied().take(MAX_WAKEUP_SAMPLE_PIDS).collect();
    if target_pids.is_empty() {
        return HashMap::new();
    }

    // Primary path on 64-bit Windows: single `NtQuerySystemInformation(SystemProcessInformation)`
    // call reading real kernel per-thread `ContextSwitches` without needing `OpenProcess`.
    if std::mem::size_of::<usize>() == 8 {
        let nt_query = *NT_QUERY_FN.get_or_init(|| {
            let ntdll_w: Vec<u16> = std::ffi::OsStr::new("ntdll.dll")
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            // SAFETY: System32-only DLL lookup prevents DLL planting.
            // On success, `ntdll.dll` stays loaded for the process lifetime so the cached
            // function pointer remains valid across calls.
            let ntdll = unsafe {
                LoadLibraryExW(
                    ntdll_w.as_ptr(),
                    std::ptr::null_mut(),
                    LOAD_LIBRARY_SEARCH_SYSTEM32,
                )
            };
            if ntdll.is_null() {
                return None;
            }
            // SAFETY: `NtQuerySystemInformation` is exported by `ntdll.dll`.
            let proc = unsafe {
                GetProcAddress(ntdll, c"NtQuerySystemInformation".as_ptr().cast())
                    .map(|p| std::mem::transmute::<_, FnNtQuerySystemInformation>(p))
            };
            if proc.is_none() {
                // SAFETY: `ntdll` was loaded above and lookup failed.
                unsafe {
                    let _ = FreeLibrary(ntdll);
                }
            }
            proc
        });
        if let Some(nt_query) = nt_query {
            let mut buf = PROC_SCRATCH_BUF
                .get_or_init(|| Mutex::new(Vec::with_capacity(512 * 1024)))
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut buf_size = buf.len().max(512 * 1024);
            for _ in 0..6 {
                buf.resize(buf_size, 0);
                let mut needed: u32 = 0;
                // SAFETY: `buf` provides `buf_size` writable bytes for `SystemProcessInformation`.
                let status = unsafe {
                    nt_query(
                        SYSTEM_PROCESS_INFORMATION_CLASS,
                        buf.as_mut_ptr().cast(),
                        u32::try_from(buf.len()).unwrap_or(u32::MAX),
                        &mut needed,
                    )
                };
                if status >= 0 {
                    let parsed =
                        parse_windows_system_process_context_switches_64(&buf, &target_pids);
                    if !parsed.is_empty() {
                        return parsed;
                    }
                    break;
                }
                if status == STATUS_INFO_LENGTH_MISMATCH {
                    let next_size = (needed as usize).max(buf_size.saturating_mul(2));
                    if next_size > MAX_PROC_BUF_BYTES {
                        break;
                    }
                    buf_size = next_size;
                } else {
                    break;
                }
            }
        }
    }

    // Fallback: per-process `GetProcessTimes` kernel+user CPU quanta.
    let mut out = HashMap::with_capacity(target_pids.len());
    let filetime_to_u64 = |ft: FILETIME| -> u64 {
        (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
    };
    for &pid in &target_pids {
        // SAFETY: `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` opens `pid` read-only.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            continue;
        }
        let mut create = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exit = create;
        let mut kernel = create;
        let mut user = create;
        // SAFETY: `handle` is valid and all four `FILETIME` out-pointers are stack-allocated.
        let ok = unsafe { GetProcessTimes(handle, &mut create, &mut exit, &mut kernel, &mut user) };
        // SAFETY: Close the handle opened above.
        unsafe {
            let _ = CloseHandle(handle);
        }
        if ok != 0 {
            out.insert(
                pid,
                combine_windows_process_times_quanta(
                    filetime_to_u64(kernel),
                    filetime_to_u64(user),
                ),
            );
        }
    }
    out
}

/// Default 15-minute @ 1 Hz ring buffer capacity for Click-a-Spike process replay.
pub const TELEMETRY_RING_CAPACITY: usize = 900;
/// Fixed cap on unique interned process names so memory stays strictly bounded (`< 4 MiB`).
pub const MAX_INTERNED_PROCESS_NAMES: usize = 2048;
/// Maximum byte length retained for each interned process name.
pub const MAX_INTERNED_PROCESS_NAME_BYTES: usize = 64;
/// Strict hard memory ceiling (`4 MiB`) for a full 900-sample [`ProcessReplayRingBuffer`].
pub const MAX_PROCESS_REPLAY_RING_BYTES: usize = 4 * 1024 * 1024;

/// Compact per-process snapshot tuple stored inside [`ProcessReplayRingBuffer`] (`24` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CompactProcessSample {
    /// Process identifier.
    pub pid: u32,
    /// Interned process-name index inside [`ProcessNameInterner`].
    pub name_id: u32,
    /// CPU utilization percentage at capture time.
    pub cpu_pct: f32,
    /// Resident memory footprint in bytes at capture time.
    pub mem_bytes: u64,
}

/// Fixed-cap process-name interning table with bounded memory and deterministic slot recycling.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessNameInterner {
    max_entries: usize,
    names: Vec<String>,
    lookup: HashMap<String, u32>,
    next_evict_slot: usize,
}

impl Default for ProcessNameInterner {
    fn default() -> Self {
        Self::with_max_entries(MAX_INTERNED_PROCESS_NAMES)
    }
}

impl ProcessNameInterner {
    /// Creates an interner bounded to at most `max_entries` (`>= 1`) distinct strings.
    #[must_use]
    pub fn with_max_entries(max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        Self {
            max_entries: cap,
            names: Vec::new(),
            lookup: HashMap::new(),
            next_evict_slot: 0,
        }
    }

    /// Interns `name` (clamped to [`MAX_INTERNED_PROCESS_NAME_BYTES`] UTF-8 bytes) and returns
    /// its compact `u32` identifier.
    pub fn intern(&mut self, name: &str) -> u32 {
        let trimmed = name.trim();
        let bounded = truncate_utf8_bytes(
            if trimmed.is_empty() {
                "<unknown>"
            } else {
                trimmed
            },
            MAX_INTERNED_PROCESS_NAME_BYTES,
        );
        if let Some(&id) = self.lookup.get(bounded) {
            return id;
        }
        if self.names.len() < self.max_entries {
            let id = self.names.len() as u32;
            let owned = bounded.to_string();
            self.names.push(owned.clone());
            self.lookup.insert(owned, id);
            return id;
        }
        let slot = self.next_evict_slot % self.max_entries;
        self.next_evict_slot = self.next_evict_slot.wrapping_add(1);
        if let Some(old) = self.names.get(slot) {
            self.lookup.remove(old);
        }
        let owned = bounded.to_string();
        self.names[slot] = owned.clone();
        self.lookup.insert(owned, slot as u32);
        slot as u32
    }

    /// Resolves `name_id` back to its interned process name string.
    #[must_use]
    pub fn resolve(&self, name_id: u32) -> &str {
        self.names
            .get(name_id as usize)
            .map(String::as_str)
            .unwrap_or("<evicted>")
    }

    /// Number of currently interned distinct process names.
    #[must_use]
    pub fn len(&self) -> usize {
        self.names.len()
    }

    /// Returns `true` when no names have been interned yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// Deterministic upper-bound heap footprint estimate in bytes.
    #[must_use]
    pub fn estimated_heap_bytes(&self) -> usize {
        let vec_buf = self.names.capacity() * std::mem::size_of::<String>();
        let str_bytes: usize = self.names.iter().map(String::capacity).sum();
        let map_buf = self.lookup.capacity()
            * (std::mem::size_of::<String>() + std::mem::size_of::<u32>() + 16);
        let map_str_bytes: usize = self.lookup.keys().map(String::capacity).sum();
        std::mem::size_of::<Self>() + vec_buf + str_bytes + map_buf + map_str_bytes
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Compact point-in-time telemetry + top-N process snapshot stored in [`ProcessReplayRingBuffer`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryRingSample {
    /// Capture timestamp in Unix epoch milliseconds.
    pub captured_at_ms: i64,
    /// Aggregate CPU utilization percentage (`0..=100`).
    pub cpu_total_percent: f32,
    /// Aggregate RAM utilization percentage (`0..=100`).
    pub mem_used_percent: f32,
    /// Aggregate disk read throughput in MiB/s.
    pub disk_read_mbs: f32,
    /// Aggregate disk write throughput in MiB/s.
    pub disk_write_mbs: f32,
    /// Aggregate network receive throughput in KiB/s.
    pub net_rx_kib_s: f32,
    /// Aggregate network transmit throughput in KiB/s.
    pub net_tx_kib_s: f32,
    /// Compact top-N process tuples captured at this exact timestamp.
    pub top_processes: Vec<CompactProcessSample>,
}

/// Resolved historical process entry returned for Click-a-Spike replay inspection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolvedReplayProcess {
    /// Process identifier (even if the short-lived process has since exited).
    pub pid: u32,
    /// Resolved executable / process name.
    pub name: String,
    /// CPU utilization percentage at the selected spike timestamp.
    pub cpu_pct: f32,
    /// Resident memory footprint in bytes at the selected spike timestamp.
    pub mem_bytes: u64,
}

/// Resolved historical telemetry frame + top processes for Click-a-Spike replay inspection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolvedProcessReplaySnapshot {
    /// Capture timestamp in Unix epoch milliseconds.
    pub captured_at_ms: i64,
    /// Aggregate CPU percentage at this spike.
    pub cpu_total_percent: f32,
    /// Aggregate RAM percentage at this spike.
    pub mem_used_percent: f32,
    /// Aggregate disk read throughput (MiB/s).
    pub disk_read_mbs: f32,
    /// Aggregate disk write throughput (MiB/s).
    pub disk_write_mbs: f32,
    /// Aggregate network RX throughput (KiB/s).
    pub net_rx_kib_s: f32,
    /// Aggregate network TX throughput (KiB/s).
    pub net_tx_kib_s: f32,
    /// Resolved top processes running at this exact timestamp.
    pub processes: Vec<ResolvedReplayProcess>,
}

/// Bounded 900-sample telemetry ring buffer storing interned compact top-N process tuples
/// in strictly `< 4 MiB` of RAM for Click-a-Spike historical replay.
#[derive(Debug, Clone)]
pub struct ProcessReplayRingBuffer {
    capacity: usize,
    top_n: usize,
    interner: ProcessNameInterner,
    samples: VecDeque<TelemetryRingSample>,
}

impl Default for ProcessReplayRingBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessReplayRingBuffer {
    /// Creates a ring buffer with default limits (`900` samples, `2048` interned names, top `10`
    /// processes per sample).
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(
            TELEMETRY_RING_CAPACITY,
            MAX_INTERNED_PROCESS_NAMES,
            REPLAY_RING_TOP_PROCESS_LIMIT,
        )
    }

    /// Creates a ring buffer with custom `(capacity, max_names, top_n)` bounds.
    #[must_use]
    pub fn with_limits(capacity: usize, max_names: usize, top_n: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            top_n: top_n.clamp(1, 32),
            interner: ProcessNameInterner::with_max_entries(max_names),
            samples: VecDeque::with_capacity(cap),
        }
    }

    /// Pushes a sampled [`ResourceSnapshot`] into the ring buffer, evicting the oldest frame
    /// when `capacity` is reached.
    pub fn push_snapshot(&mut self, snapshot: &ResourceSnapshot) {
        if self.samples.len() >= self.capacity {
            self.samples.pop_front();
        }
        let mem_pct = if snapshot.mem_total_bytes == 0 {
            0.0
        } else {
            ((snapshot.mem_used_bytes as f64 / snapshot.mem_total_bytes as f64) * 100.0)
                .clamp(0.0, 100.0) as f32
        };
        let disk_read_mbs = snapshot
            .disks
            .iter()
            .map(|d| d.read_bytes_per_sec / (1024.0 * 1024.0))
            .sum::<f64>()
            .max(0.0) as f32;
        let disk_write_mbs = snapshot
            .disks
            .iter()
            .map(|d| d.write_bytes_per_sec / (1024.0 * 1024.0))
            .sum::<f64>()
            .max(0.0) as f32;
        let net_rx_kib_s = (snapshot.net_rx_bytes_per_sec / 1024.0).max(0.0) as f32;
        let net_tx_kib_s = (snapshot.net_tx_bytes_per_sec / 1024.0).max(0.0) as f32;

        let mut compact = Vec::with_capacity(snapshot.top_processes.len().min(self.top_n));
        for proc_entry in snapshot.top_processes.iter().take(self.top_n) {
            let name_id = self.interner.intern(&proc_entry.name);
            compact.push(CompactProcessSample {
                pid: proc_entry.pid,
                name_id,
                cpu_pct: sanitize_nonneg_f32(proc_entry.cpu_percent),
                mem_bytes: proc_entry.mem_bytes,
            });
        }

        self.samples.push_back(TelemetryRingSample {
            captured_at_ms: snapshot.captured_at.timestamp_millis(),
            cpu_total_percent: sanitize_nonneg_f32(snapshot.cpu_total_percent),
            mem_used_percent: mem_pct,
            disk_read_mbs,
            disk_write_mbs,
            net_rx_kib_s,
            net_tx_kib_s,
            top_processes: compact,
        });
    }

    /// Number of retained telemetry samples (`<= capacity`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    /// Returns `true` when no samples have been pushed yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// Returns a reference to the `idx`-th retained sample (oldest = `0`).
    #[must_use]
    pub fn sample_at(&self, idx: usize) -> Option<&TelemetryRingSample> {
        self.samples.get(idx)
    }

    /// Resolves a windowed chart index (`window_idx` inside the tail of length `window_len`)
    /// into a full [`ResolvedProcessReplaySnapshot`].
    #[must_use]
    pub fn resolve_windowed_sample(
        &self,
        window_len: usize,
        window_idx: usize,
    ) -> Option<ResolvedProcessReplaySnapshot> {
        let take = window_len.min(self.samples.len());
        if window_idx >= take {
            return None;
        }
        let abs_idx = self.samples.len().saturating_sub(take) + window_idx;
        self.resolve_sample_at(abs_idx)
    }

    /// Resolves the `abs_idx`-th ring sample into a [`ResolvedProcessReplaySnapshot`].
    #[must_use]
    pub fn resolve_sample_at(&self, abs_idx: usize) -> Option<ResolvedProcessReplaySnapshot> {
        let sample = self.samples.get(abs_idx)?;
        Some(self.resolve_sample(sample))
    }

    /// Resolves the ring sample matching `captured_at_ms` (if still retained in the ring).
    #[must_use]
    pub fn resolve_by_timestamp_ms(
        &self,
        captured_at_ms: i64,
    ) -> Option<ResolvedProcessReplaySnapshot> {
        let sample = self
            .samples
            .iter()
            .rev()
            .find(|s| s.captured_at_ms == captured_at_ms)?;
        Some(self.resolve_sample(sample))
    }

    fn resolve_sample(&self, sample: &TelemetryRingSample) -> ResolvedProcessReplaySnapshot {
        let processes = sample
            .top_processes
            .iter()
            .map(|p| ResolvedReplayProcess {
                pid: p.pid,
                name: self.interner.resolve(p.name_id).to_string(),
                cpu_pct: p.cpu_pct,
                mem_bytes: p.mem_bytes,
            })
            .collect();
        ResolvedProcessReplaySnapshot {
            captured_at_ms: sample.captured_at_ms,
            cpu_total_percent: sample.cpu_total_percent,
            mem_used_percent: sample.mem_used_percent,
            disk_read_mbs: sample.disk_read_mbs,
            disk_write_mbs: sample.disk_write_mbs,
            net_rx_kib_s: sample.net_rx_kib_s,
            net_tx_kib_s: sample.net_tx_kib_s,
            processes,
        }
    }

    /// Number of distinct interned process names currently cached.
    #[must_use]
    pub fn interned_name_count(&self) -> usize {
        self.interner.len()
    }

    /// Deterministic total memory footprint estimate in bytes (struct + deque + compact tuples +
    /// interned name table).
    #[must_use]
    pub fn estimated_memory_bytes(&self) -> usize {
        let deque_buf = self.samples.capacity() * std::mem::size_of::<TelemetryRingSample>();
        let tuple_buf: usize = self
            .samples
            .iter()
            .map(|s| s.top_processes.capacity() * std::mem::size_of::<CompactProcessSample>())
            .sum();
        std::mem::size_of::<Self>() + deque_buf + tuple_buf + self.interner.estimated_heap_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_cand(
        name: &str,
        mount: &str,
        fs: &str,
        ro: bool,
        total: u64,
        avail: u64,
    ) -> DiskCandidate {
        DiskCandidate {
            stats: DiskStats {
                name: name.to_string(),
                mount_point: PathBuf::from(mount),
                total_bytes: total,
                available_bytes: avail,
                read_bytes_per_sec: 0.0,
                write_bytes_per_sec: 0.0,
            },
            file_system: fs.to_string(),
            is_read_only: ro,
        }
    }

    #[test]
    fn windows_and_macos_disks_with_matching_labels_or_empty_fields_are_not_dropped() {
        let disks = filter_and_dedup_disks(vec![
            mk_cand("Data", r"D:\", "NTFS", false, 1_000, 500),
            mk_cand("Data", r"E:\", "NTFS", false, 2_000, 1_000),
            mk_cand("", r"F:\", "exFAT", false, 3_000, 2_000),
            mk_cand("", r"G:\", "exFAT", false, 4_000, 3_000),
            mk_cand("Untitled", "/Volumes/Untitled", "apfs", false, 5_000, 4_000),
            mk_cand(
                "Untitled",
                "/Volumes/Untitled 1",
                "apfs",
                false,
                6_000,
                5_000,
            ),
            // Linux btrfs subvolumes share `/dev/nvme0n1p2` -> should still deduplicate to `/`
            mk_cand("/dev/nvme0n1p2", "/home", "btrfs", false, 500, 200),
            mk_cand("/dev/nvme0n1p2", "", "btrfs", false, 500, 200),
            mk_cand("/dev/nvme0n1p2", "/", "btrfs", false, 500, 200),
            // Read-only AppImage / squashfs / ISO virtual mounts are filtered out
            mk_cand(
                "Cursor.AppImage",
                "/tmp/.mount_CursorXYZ",
                "fuse.Cursor.AppImage",
                true,
                200,
                0,
            ),
            mk_cand("/dev/loop4", "/snap/core/1", "squashfs", true, 100, 0),
        ]);

        assert_eq!(disks.len(), 7);
        assert!(
            disks
                .iter()
                .any(|d| d.mount_point == std::path::Path::new(r"D:\"))
        );
        assert!(
            disks
                .iter()
                .any(|d| d.mount_point == std::path::Path::new(r"E:\"))
        );
        assert!(
            disks
                .iter()
                .any(|d| d.mount_point == std::path::Path::new(r"F:\"))
        );
        assert!(
            disks
                .iter()
                .any(|d| d.mount_point == std::path::Path::new(r"G:\"))
        );
        assert!(
            disks
                .iter()
                .any(|d| d.mount_point == std::path::Path::new("/Volumes/Untitled"))
        );
        assert!(
            disks
                .iter()
                .any(|d| d.mount_point == std::path::Path::new("/Volumes/Untitled 1"))
        );
        let root = disks
            .iter()
            .find(|d| d.name == "/dev/nvme0n1p2")
            .expect("deduped root block device");
        assert_eq!(root.mount_point, std::path::Path::new("/"));
    }

    #[test]
    fn process_energy_impact_ranks_deterministically_and_handles_non_finite_inputs() {
        let inputs = vec![
            ProcessEnergyInput {
                pid: 10,
                name: "idle".to_string(),
                cpu_percent: 0.5,
                wakeups_per_sec: 10.0,
                disk_io_bytes_per_sec: 0.0,
                gpu_busy_percent: None,
            },
            ProcessEnergyInput {
                pid: 20,
                name: "compiler".to_string(),
                cpu_percent: 45.0,
                wakeups_per_sec: 500.0,
                disk_io_bytes_per_sec: 20.0 * 1024.0 * 1024.0,
                gpu_busy_percent: Some(15.0),
            },
            ProcessEnergyInput {
                pid: 30,
                name: "browser".to_string(),
                cpu_percent: 12.0,
                wakeups_per_sec: 150.0,
                disk_io_bytes_per_sec: 2.0 * 1024.0 * 1024.0,
                gpu_busy_percent: Some(10.0),
            },
            ProcessEnergyInput {
                pid: 40,
                name: "nan_proc".to_string(),
                cpu_percent: f32::NAN,
                wakeups_per_sec: f64::INFINITY,
                disk_io_bytes_per_sec: -100.0,
                gpu_busy_percent: Some(f32::NEG_INFINITY),
            },
        ];

        let ranked = compute_process_energy_impacts(&inputs, 10);
        assert_eq!(ranked.len(), 4);
        assert_eq!(ranked[0].pid, 20);
        assert_eq!(ranked[0].impact_tier, EnergyImpactTier::VeryHigh);
        assert!(ranked[0].power_score >= 60.0);

        assert_eq!(ranked[1].pid, 30);
        assert_eq!(ranked[1].impact_tier, EnergyImpactTier::High);

        assert_eq!(ranked[2].pid, 10);
        assert_eq!(ranked[2].impact_tier, EnergyImpactTier::Low);

        assert_eq!(ranked[3].pid, 40);
        assert_eq!(ranked[3].power_score, 0.0);
        assert_eq!(ranked[3].impact_tier, EnergyImpactTier::Low);

        let status_raw =
            "Name:\trustc\nvoluntary_ctxt_switches:\t1200\nnonvoluntary_ctxt_switches:\t345\n";
        assert_eq!(
            crate::sensors::parse_linux_proc_status_ctxt_switches(status_raw),
            Some(1545)
        );

        // Backward-compatible serde deserialization of TopProcessEntry without energy_impact_score.
        let legacy_top: TopProcessEntry = serde_json::from_str(
            r#"{"pid":1,"name":"init","cpu_percent":0.1,"mem_bytes":1024,"disk_write_bytes_per_sec":0.0}"#,
        )
        .expect("legacy TopProcessEntry");
        assert_eq!(legacy_top.energy_impact_score, None);
    }

    #[test]
    fn mon16_nan_cpu_percent_sorts_without_panicking() {
        let mut procs = [
            (1u32, 10.0f32),
            (2u32, f32::NAN),
            (3u32, 95.0f32),
            (4u32, f32::INFINITY),
            (5u32, 20.0f32),
        ];
        let sanitize = |v: f32| if v.is_finite() { v } else { 0.0 };
        procs.sort_by(|a, b| {
            sanitize(b.1)
                .total_cmp(&sanitize(a.1))
                .then_with(|| a.0.cmp(&b.0))
        });
        assert_eq!(procs[0].0, 3);
        assert_eq!(procs[1].0, 5);
        assert_eq!(procs[2].0, 1);
    }

    #[test]
    fn sample_lite_skips_process_and_wakeup_scans_while_preserving_cpu_mem_and_cadence() {
        let mut monitor =
            ResourceMonitor::new_lite_with_options(ResourceSampleCadence::default(), false)
                .expect("resource monitor lite init");
        assert_eq!(monitor.system.processes().len(), 0);

        let lite = monitor.sample_lite();
        assert!(lite.top_processes.is_empty());
        assert!(lite.process_energy.is_empty());
        assert!(lite.cpu_total_percent.is_finite());
        assert!(lite.mem_total_bytes > 0);
        assert_eq!(monitor.system.processes().len(), 0);
        assert_eq!(monitor.refresh_stats().sample_count, 1);
        assert_eq!(monitor.refresh_stats().wakeup_refreshes, 0);
        assert_eq!(monitor.refresh_stats().disk_refreshes, 1);

        let full = monitor.sample_with_force(true);
        assert!(!full.top_processes.is_empty());
        assert!(!monitor.system.processes().is_empty());
        assert_eq!(monitor.refresh_stats().sample_count, 2);
        assert_eq!(monitor.refresh_stats().wakeup_refreshes, 1);
    }

    #[test]
    fn new_and_new_with_options_populate_process_baseline_before_first_sample() {
        let mut monitor = ResourceMonitor::new().expect("ResourceMonitor::new");
        assert!(
            !monitor.system.processes().is_empty(),
            "ResourceMonitor::new() must populate process table for initial CPU/I/O baseline"
        );
        let snap = monitor.sample();
        assert!(!snap.top_processes.is_empty());

        let no_sleep = ResourceMonitor::new_with_options(ResourceSampleCadence::default(), false)
            .expect("ResourceMonitor::new_with_options");
        assert!(
            !no_sleep.system.processes().is_empty(),
            "ResourceMonitor::new_with_options() must populate process baseline"
        );
    }

    #[test]
    fn compute_process_energy_impacts_partial_selection_matches_full_sort() {
        let inputs: Vec<ProcessEnergyInput> = (0..120u32)
            .map(|i| ProcessEnergyInput {
                pid: 1000 + (i * 17) % 120,
                name: format!("proc-{i}"),
                cpu_percent: ((i * 13) % 97) as f32 * 0.5,
                wakeups_per_sec: ((i * 7) % 40) as f64 * 10.0,
                disk_io_bytes_per_sec: ((i * 19) % 30) as f64 * 1024.0 * 1024.0,
                gpu_busy_percent: None,
            })
            .collect();
        let top10 = compute_process_energy_impacts(&inputs, 10);
        let all = compute_process_energy_impacts(&inputs, inputs.len());
        assert_eq!(top10.len(), 10);
        for (a, b) in top10.iter().zip(all.iter().take(10)) {
            assert_eq!(a.pid, b.pid);
            assert_eq!(a.name, b.name);
            assert_eq!(a.power_score, b.power_score);
        }
    }

    #[test]
    fn meminfo_vm_stat_and_windows_memory_composition_parsers() {
        let meminfo = "\
MemTotal:       32768000 kB
MemFree:         2048000 kB
MemAvailable:   16384000 kB
Buffers:          512000 kB
Cached:          8192000 kB
Active:         12000000 kB
SReclaimable:    1024000 kB
KernelStack:       32000 kB
PageTables:       128000 kB
Slab:            1536000 kB
SUnreclaim:       512000 kB
SwapTotal:       4194304 kB
SwapFree:        3145728 kB
Zswap:             65536 kB
";
        let linux_comp = parse_linux_meminfo_composition(meminfo).expect("linux meminfo");
        assert_eq!(linux_comp.active_bytes, 12_000_000 * 1024);
        assert_eq!(linux_comp.free_bytes, 2_048_000 * 1024);
        assert_eq!(
            linux_comp.cached_reclaimable_bytes,
            (512_000 + 8_192_000 + 1_024_000) * 1024
        );
        assert_eq!(linux_comp.compressed_bytes, 65_536 * 1024);
        assert_eq!(linux_comp.swap_total_bytes, 4_194_304 * 1024);
        assert_eq!(linux_comp.swap_used_bytes, (4_194_304 - 3_145_728) * 1024);
        assert_eq!(linux_comp.wired_bytes, (512_000 + 128_000 + 32_000) * 1024);

        let vm_stat = "\
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               10000.
Pages active:                             50000.
Pages inactive:                           12000.
Pages speculative:                         2000.
Pages wired down:                         20000.
Pages purgeable:                           1000.
File-backed pages:                        15000.
Pages occupied by compressor:              5000.
";
        let mac_comp =
            parse_macos_vm_stat_composition(vm_stat, 256 * 1024 * 1024, 2 * 1024 * 1024 * 1024)
                .expect("mac vm_stat");
        assert_eq!(mac_comp.active_bytes, 50_000 * 16_384);
        assert_eq!(mac_comp.wired_bytes, 20_000 * 16_384);
        assert_eq!(mac_comp.compressed_bytes, 5_000 * 16_384);
        assert_eq!(mac_comp.cached_reclaimable_bytes, (15_000 + 1_000) * 16_384);
        assert_eq!(mac_comp.free_bytes, 10_000 * 16_384);
        assert_eq!(mac_comp.swap_used_bytes, 256 * 1024 * 1024);

        let win_comp = parse_windows_memory_composition(
            16 * 1024 * 1024 * 1024,
            6 * 1024 * 1024 * 1024,
            Some(512 * 1024 * 1024),
            Some(2 * 1024 * 1024 * 1024),
            1024 * 1024 * 1024,
            4 * 1024 * 1024 * 1024,
        )
        .expect("win comp");
        assert_eq!(win_comp.wired_bytes, 512 * 1024 * 1024);
        assert_eq!(win_comp.cached_reclaimable_bytes, 2 * 1024 * 1024 * 1024);
        assert_eq!(win_comp.free_bytes, 6 * 1024 * 1024 * 1024);
        assert_eq!(
            win_comp.active_bytes,
            (10 * 1024 * 1024 * 1024) - (512 * 1024 * 1024)
        );
    }

    #[test]
    fn core_cluster_parsers_handle_apple_silicon_intel_hybrid_and_homogeneous() {
        let apple = parse_macos_perflevel_clusters(&[("Performance", 8), ("Efficiency", 4)], 12);
        assert_eq!(apple.len(), 12);
        assert_eq!(
            apple
                .iter()
                .filter(|c| **c == CoreClusterKind::Performance)
                .count(),
            8
        );
        assert_eq!(
            apple
                .iter()
                .filter(|c| **c == CoreClusterKind::Efficiency)
                .count(),
            4
        );

        let single = parse_macos_perflevel_clusters(&[("Performance", 8)], 8);
        assert!(single.iter().all(|c| *c == CoreClusterKind::Standard));

        let intel_linux = parse_linux_cpu_clusters(
            &[Some(1024), Some(1024), Some(512), Some(512)],
            &[Some("Core"), Some("Core"), Some("Atom"), Some("Atom")],
            &[
                Some(5_000_000),
                Some(5_000_000),
                Some(3_800_000),
                Some(3_800_000),
            ],
        );
        assert_eq!(
            intel_linux,
            vec![
                CoreClusterKind::Performance,
                CoreClusterKind::Performance,
                CoreClusterKind::Efficiency,
                CoreClusterKind::Efficiency,
            ]
        );

        let uniform = parse_linux_cpu_clusters(
            &[None, None],
            &[None, None],
            &[Some(4_200_000), Some(4_200_000)],
        );
        assert_eq!(uniform, vec![CoreClusterKind::Standard; 2]);
    }

    #[test]
    fn build_process_tree_builds_hierarchy_subtrees_collapses_and_breaks_cycles() {
        let procs = vec![
            TopProcessEntry {
                pid: 10,
                ppid: Some(1), // orphan relative to slice -> root depth 0
                name: "supervisor".to_string(),
                cpu_percent: 5.0,
                mem_bytes: 100,
                disk_write_bytes_per_sec: 10.0,
                ..Default::default()
            },
            TopProcessEntry {
                pid: 11,
                ppid: Some(10),
                name: "worker-a".to_string(),
                cpu_percent: 25.0,
                mem_bytes: 300,
                disk_write_bytes_per_sec: 50.0,
                ..Default::default()
            },
            TopProcessEntry {
                pid: 12,
                ppid: Some(11),
                name: "leaf-a1".to_string(),
                cpu_percent: 10.0,
                mem_bytes: 200,
                disk_write_bytes_per_sec: 5.0,
                ..Default::default()
            },
            // Cycle: 20 <-> 21
            TopProcessEntry {
                pid: 20,
                ppid: Some(21),
                name: "cycle-a".to_string(),
                cpu_percent: 2.0,
                mem_bytes: 50,
                ..Default::default()
            },
            TopProcessEntry {
                pid: 21,
                ppid: Some(20),
                name: "cycle-b".to_string(),
                cpu_percent: 3.0,
                mem_bytes: 70,
                ..Default::default()
            },
        ];

        let collapsed = HashSet::new();
        let rows = build_process_tree(
            &procs,
            &collapsed,
            ProcessTreeSort::new(ProcessTreeSortBy::Cpu, ProcessTreeSortDir::Desc),
        );
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[0].pid, 10);
        assert_eq!(rows[0].depth, 0);
        assert!(rows[0].has_children);
        assert_eq!(rows[0].child_count, 1);
        assert!((rows[0].subtree_cpu_percent - 40.0).abs() < 0.01);
        assert_eq!(rows[0].subtree_mem_bytes, 600);

        assert_eq!(rows[1].pid, 11);
        assert_eq!(rows[1].depth, 1);
        assert_eq!(rows[2].pid, 12);
        assert_eq!(rows[2].depth, 2);

        // Cycle root promoted to smallest PID in cycle (20), child 21 under it.
        assert_eq!(rows[3].pid, 20);
        assert_eq!(rows[3].depth, 0);
        assert_eq!(rows[4].pid, 21);
        assert_eq!(rows[4].depth, 1);

        // Collapsing PID 11 hides leaf 12 while keeping subtree metrics on 11 and 10.
        let mut collapsed_only_11 = HashSet::new();
        collapsed_only_11.insert(11);
        let collapsed_rows = build_process_tree(
            &procs,
            &collapsed_only_11,
            ProcessTreeSort::new(ProcessTreeSortBy::Pid, ProcessTreeSortDir::Asc),
        );
        let pids: Vec<u32> = collapsed_rows.iter().map(|r| r.pid).collect();
        assert_eq!(pids, vec![10, 11, 20, 21]);
        assert!(collapsed_rows[1].is_collapsed);
        assert_eq!(collapsed_rows[1].subtree_mem_bytes, 500);
    }

    #[test]
    fn inspect_process_detail_handles_self_and_zero_pid_and_serde_defaults() {
        let inspector = broomie_platform::SysProcessBackend::new();
        assert!(
            inspect_process_detail(0, &inspector)
                .expect("pid 0 ok")
                .is_none()
        );

        let self_pid = std::process::id();
        let detail = inspect_process_detail(self_pid, &inspector)
            .expect("self inspect")
            .expect("self process must exist");
        assert_eq!(detail.pid, self_pid);
        assert!(detail.is_protected_system_pid);
        assert!(!detail.name.is_empty());

        // Ensure ResourceSnapshot JSON without Wave 5A fields deserializes cleanly.
        let legacy_snap_json = r#"{
            "captured_at": "2026-01-01T00:00:00Z",
            "cpu_total_percent": 10.0,
            "cpu_per_core": [10.0],
            "load_avg": [0.5, 0.4, 0.3],
            "mem_total_bytes": 1024,
            "mem_used_bytes": 512,
            "mem_available_bytes": 512,
            "swap_total_bytes": 0,
            "swap_used_bytes": 0,
            "net_rx_bytes_per_sec": 0.0,
            "net_tx_bytes_per_sec": 0.0,
            "net_total_rx_bytes": 0,
            "net_total_tx_bytes": 0,
            "disks": [],
            "top_processes": [],
            "cpu_temp_celsius": null,
            "gpu_temp_celsius": null,
            "gpu_usage_percent": null
        }"#;
        let decoded: ResourceSnapshot =
            serde_json::from_str(legacy_snap_json).expect("legacy ResourceSnapshot");
        assert!(decoded.memory_composition.is_none());
        assert!(decoded.cpu_core_clusters.is_empty());
        assert!(decoded.hardware_spec.is_none());

        let mut monitor = ResourceMonitor::new().expect("resource monitor");
        let lite = monitor.sample_lite();
        let spec = lite
            .hardware_spec
            .as_ref()
            .expect("hardware_spec cached in sample_lite");
        assert!(spec.logical_cores >= 1);
        assert!(spec.total_memory_bytes > 0);
        assert!(!spec.cpu_brand.is_empty());

        let prev_p = parse_linux_vmstat_paging("pgpgin 1000\npgpgout 2000\npswpin 10\npswpout 4\n")
            .expect("prev vmstat");
        let curr_p = parse_linux_vmstat_paging("pgpgin 1250\npgpgout 2100\npswpin 22\npswpout 4\n")
            .expect("curr vmstat");
        let (pi, po, si, so) = compute_vm_paging_rates(prev_p, curr_p, 2.0);
        assert_eq!(pi, Some(125.0));
        assert_eq!(po, Some(50.0));
        assert_eq!(si, Some(6.0));
        assert_eq!(so, Some(0.0));
    }

    #[test]
    fn resource_monitor_feeds_io_tracker_directly_from_refreshed_processes() {
        let mut monitor = ResourceMonitor::new().expect("resource monitor");
        let mut tracker = crate::junk_radar::IoTracker::new();

        let (snap1, samples1) = monitor.sample_with_io_tracker(&mut tracker);
        assert!(!snap1.top_processes.is_empty());
        assert!(samples1.is_empty(), "first tick establishes baseline only");
        assert!(tracker.tracked_pid_count() > 0);

        let (snap2, _samples2) = monitor.sample_with_io_tracker(&mut tracker);
        assert!(!snap2.top_processes.is_empty());
        assert!(tracker.tracked_pid_count() > 0);
    }

    #[test]
    fn process_wakeup_delta_math_and_macos_windows_parsers_work_cross_platform() {
        // 1. Monotonic deltas, PID reuse regression guard, exited PID eviction, bad dt guard.
        let mut prev = HashMap::new();
        prev.insert(101, 1_000);
        prev.insert(202, 5_000);
        prev.insert(303, 9_000); // exits before next sample

        let mut curr = HashMap::new();
        curr.insert(101, 1_500); // +500 over 2.0s => 250.0/s
        curr.insert(202, 4_200); // regressed (PID reuse) => omitted
        curr.insert(404, 800); // new PID => baseline only

        let (rates, next) = compute_process_wakeup_rates(&prev, curr.clone(), 2.0);
        assert_eq!(rates.get(&101), Some(&250.0));
        assert!(!rates.contains_key(&202));
        assert!(!rates.contains_key(&303));
        assert!(!rates.contains_key(&404));
        assert!(!next.contains_key(&303));
        assert_eq!(next.get(&404), Some(&800));

        let (bad_dt_rates, _) = compute_process_wakeup_rates(&prev, curr.clone(), 0.0);
        assert!(bad_dt_rates.is_empty());
        let (nan_dt_rates, _) = compute_process_wakeup_rates(&prev, curr, f64::NAN);
        assert!(nan_dt_rates.is_empty());

        // 2. macOS rusage wakeup combiner & Windows process times fallback helper.
        assert_eq!(combine_macos_rusage_wakeups(120, 45), 165);
        assert_eq!(combine_macos_rusage_wakeups(u64::MAX, 10), u64::MAX);
        assert_eq!(combine_windows_process_times_quanta(250_000, 150_000), 40);

        // 3. Synthetic 64-bit Windows SYSTEM_PROCESS_INFORMATION buffer with 2 processes.
        let entry1_size = 0x100 + 2 * 0x50; // PID 101 with 2 threads (300 + 450 = 750)
        let entry2_size = 0x100 + 0x50; // PID 202 with 1 thread (90)
        let mut buf = vec![0u8; entry1_size + entry2_size];

        // Entry 1
        buf[0x00..0x04].copy_from_slice(&(entry1_size as u32).to_le_bytes());
        buf[0x04..0x08].copy_from_slice(&2u32.to_le_bytes());
        buf[0x50..0x58].copy_from_slice(&101u64.to_le_bytes());
        // Thread 0 of PID 101
        let t0 = 0x100;
        buf[t0 + 0x28..t0 + 0x30].copy_from_slice(&101u64.to_le_bytes());
        buf[t0 + 0x40..t0 + 0x44].copy_from_slice(&300u32.to_le_bytes());
        // Thread 1 of PID 101
        let t1 = 0x100 + 0x50;
        buf[t1 + 0x28..t1 + 0x30].copy_from_slice(&101u64.to_le_bytes());
        buf[t1 + 0x40..t1 + 0x44].copy_from_slice(&450u32.to_le_bytes());

        // Entry 2 (NextEntryOffset = 0 -> end of list)
        let e2 = entry1_size;
        buf[e2 + 0x04..e2 + 0x08].copy_from_slice(&1u32.to_le_bytes());
        buf[e2 + 0x50..e2 + 0x58].copy_from_slice(&202u64.to_le_bytes());
        let e2_t0 = e2 + 0x100;
        buf[e2_t0 + 0x28..e2_t0 + 0x30].copy_from_slice(&202u64.to_le_bytes());
        buf[e2_t0 + 0x40..e2_t0 + 0x44].copy_from_slice(&90u32.to_le_bytes());

        let targets: HashSet<u32> = [101, 202, 999].into_iter().collect();
        let parsed = parse_windows_system_process_context_switches_64(&buf, &targets);
        assert_eq!(parsed.get(&101), Some(&750));
        assert_eq!(parsed.get(&202), Some(&90));
        assert!(!parsed.contains_key(&999));

        // Truncated buffer fails safely without panic.
        assert!(parse_windows_system_process_context_switches_64(&buf[..32], &targets).is_empty());
    }

    #[test]
    fn select_bounded_top_processes_preserves_low_cpu_ram_and_disk_hogs() {
        #[derive(Clone, Copy)]
        struct FakeProc {
            pid: u32,
            cpu: f32,
            mem: u64,
            disk: f64,
        }

        let mut procs: Vec<FakeProc> = (1..=30)
            .map(|pid| FakeProc {
                pid,
                cpu: 100.0 - pid as f32,
                mem: 10_000,
                disk: 0.0,
            })
            .collect();
        // Low-CPU RAM hog and low-CPU Disk I/O hog must both survive selection.
        procs.push(FakeProc {
            pid: 9001,
            cpu: 0.2,
            mem: 99_000_000_000,
            disk: 0.0,
        });
        procs.push(FakeProc {
            pid: 9002,
            cpu: 0.1,
            mem: 1_000,
            disk: 500_000_000.0,
        });

        let selected = select_bounded_top_processes(
            &mut procs,
            |p| p.pid,
            |a, b| b.cpu.total_cmp(&a.cpu).then_with(|| a.pid.cmp(&b.pid)),
            |a, b| b.mem.cmp(&a.mem).then_with(|| a.pid.cmp(&b.pid)),
            |a, b| b.disk.total_cmp(&a.disk).then_with(|| a.pid.cmp(&b.pid)),
        );

        assert!(selected.len() <= TOP_PROCESS_LIMIT);
        let pids: HashSet<u32> = selected.iter().map(|p| p.pid).collect();
        assert_eq!(pids.len(), selected.len(), "selected PIDs must be unique");
        assert!(pids.contains(&1), "top CPU process must be kept");
        assert!(pids.contains(&9001), "low-CPU RAM hog must be kept");
        assert!(pids.contains(&9002), "low-CPU Disk I/O hog must be kept");
    }

    #[test]
    fn process_replay_ring_buffer_stays_strictly_under_4mib_and_replays_exited_spikes() {
        let mut ring = ProcessReplayRingBuffer::new();
        let base_ts = chrono::DateTime::<Utc>::from_timestamp(1_700_000_000, 0).expect("ts");

        // Push 1,200 samples (> 900 cap) with thousands of unique short-lived process names to
        // stress-test interner eviction and memory cap.
        for tick in 0..1_200u32 {
            let mut top_processes = Vec::with_capacity(10);
            for slot in 0..10u32 {
                let is_spike = tick == 750 && slot == 0;
                top_processes.push(TopProcessEntry {
                    pid: 10_000 + tick * 10 + slot,
                    name: if is_spike {
                        "rustc-short-lived-spike".to_string()
                    } else {
                        format!("ephemeral-agent-worker-{tick:04}-{slot}")
                    },
                    cpu_percent: if is_spike { 98.5 } else { 4.2 + slot as f32 },
                    mem_bytes: if is_spike {
                        2 * 1024 * 1024 * 1024
                    } else {
                        64 * 1024 * 1024
                    },
                    ..Default::default()
                });
            }
            ring.push_snapshot(&ResourceSnapshot {
                captured_at: base_ts + chrono::Duration::seconds(i64::from(tick)),
                cpu_total_percent: if tick == 750 { 99.0 } else { 18.0 },
                cpu_per_core: vec![18.0],
                load_avg: [1.0, 1.0, 1.0],
                mem_total_bytes: 16 * 1024 * 1024 * 1024,
                mem_used_bytes: 6 * 1024 * 1024 * 1024,
                mem_available_bytes: 10 * 1024 * 1024 * 1024,
                swap_total_bytes: 0,
                swap_used_bytes: 0,
                net_rx_bytes_per_sec: 1024.0,
                net_tx_bytes_per_sec: 512.0,
                net_total_rx_bytes: 0,
                net_total_tx_bytes: 0,
                disks: Vec::new(),
                top_processes,
                process_energy: Vec::new(),
                gpu_usage_percent: None,
                cpu_temp_celsius: None,
                gpu_temp_celsius: None,
                memory_composition: None,
                cpu_core_clusters: Vec::new(),
                hardware_spec: None,
            });
        }

        assert_eq!(ring.len(), TELEMETRY_RING_CAPACITY);
        assert!(ring.interned_name_count() <= MAX_INTERNED_PROCESS_NAMES);
        let mem_bytes = ring.estimated_memory_bytes();
        assert!(
            mem_bytes < MAX_PROCESS_REPLAY_RING_BYTES,
            "ring buffer footprint {mem_bytes} bytes must stay strictly < 4 MiB ({MAX_PROCESS_REPLAY_RING_BYTES})"
        );
        assert!(
            std::mem::size_of::<CompactProcessSample>() <= 24,
            "CompactProcessSample must remain compact (<= 24 bytes)"
        );

        // Tick 750 is still inside the 900-sample tail (ticks 300..1200 -> index 450).
        let replay = ring
            .resolve_sample_at(450)
            .expect("spike sample at index 450 must exist");
        assert!((replay.cpu_total_percent - 99.0).abs() < 0.01);
        assert_eq!(replay.processes[0].pid, 10_000 + 750 * 10);
        assert_eq!(replay.processes[0].mem_bytes, 2 * 1024 * 1024 * 1024);
        assert!(
            ring.resolve_by_timestamp_ms(replay.captured_at_ms)
                .is_some()
        );
    }

    #[test]
    fn resource_monitor_populates_cpu_brand_and_preserves_baseline_window() {
        let mut monitor =
            ResourceMonitor::new_lite_with_options(ResourceSampleCadence::default(), true)
                .expect("new_lite_with_options");
        assert!(monitor.cached_static_spec.logical_cores > 0);
        assert!(
            monitor.last_sample_at.elapsed() >= sysinfo::MINIMUM_CPU_UPDATE_INTERVAL,
            "baseline window must remain at least MINIMUM_CPU_UPDATE_INTERVAL"
        );
        let snap = monitor.sample();
        assert!(snap.cpu_total_percent.is_finite());
    }
}
