#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sysinfo::{
    Components, CpuRefreshKind, Disks, Gpus, MemoryRefreshKind, Networks, ProcessRefreshKind,
    RefreshKind, System,
};

use crate::error::MonitorError;

const TOP_PROCESS_LIMIT: usize = 10;
#[cfg(target_os = "linux")]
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
    /// Refresh Linux `/proc/<pid>/status` context-switch wakeups every `N` ticks (`>= 1`). Default: `2`.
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
    /// Number of times per-process `/proc/<pid>/status` wakeup probes ran.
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

    let mut impacts: Vec<ProcessEnergyImpact> = inputs
        .iter()
        .map(|input| {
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
            ProcessEnergyImpact {
                pid: input.pid,
                name: input.name.clone(),
                power_score,
                cpu_percent,
                wakeups_per_sec,
                disk_io_bytes_per_sec,
                gpu_busy_percent,
                impact_tier,
            }
        })
        .collect();

    impacts.sort_by(|a, b| {
        b.power_score
            .total_cmp(&a.power_score)
            .then_with(|| b.cpu_percent.total_cmp(&a.cpu_percent))
            .then_with(|| b.disk_io_bytes_per_sec.total_cmp(&a.disk_io_bytes_per_sec))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    impacts.truncate(limit);
    impacts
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

/// Top resource-consuming process summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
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
    #[cfg(target_os = "linux")]
    prev_ctxt_switches: HashMap<u32, u64>,
    #[cfg(target_os = "linux")]
    cached_wakeup_rates: HashMap<u32, f64>,
    #[cfg(target_os = "linux")]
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
    /// Hardware component/GPU discovery runs after the CPU baseline timestamp so its setup cost
    /// overlaps with `sysinfo::MINIMUM_CPU_UPDATE_INTERVAL` instead of adding extra startup delay.
    pub fn new_with_options(
        cadence: ResourceSampleCadence,
        sleep_for_baseline: bool,
    ) -> Result<Self, MonitorError> {
        let cadence = cadence.normalized();
        let refresh = Self::system_refresh_kind();
        let system = System::new_with_specifics(refresh)
            .map_err(|e| MonitorError::Sysinfo(e.to_string()))?;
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
            #[cfg(target_os = "linux")]
            prev_ctxt_switches: HashMap::new(),
            #[cfg(target_os = "linux")]
            cached_wakeup_rates: HashMap::new(),
            #[cfg(target_os = "linux")]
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
        let cpu_per_core = self.system.cpus().iter().map(|c| c.usage()).collect();
        let load_avg = System::load_average()
            .map(|la| [la.one, la.five, la.fifteen])
            .unwrap_or([0.0; 3]);

        let mem_total_bytes = self.system.total_memory();
        let mem_used_bytes = self.system.used_memory();
        let mem_available_bytes = self.system.available_memory();
        let swap_total_bytes = self.system.total_swap();
        let swap_used_bytes = self.system.used_swap();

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
        struct RawProc {
            pid: u32,
            name: String,
            cpu_percent: f32,
            mem_bytes: u64,
            disk_write_bytes_per_sec: f64,
            disk_io_bytes_per_sec: f64,
        }

        let mut raw_procs: Vec<RawProc> = self
            .system
            .processes()
            .values()
            .map(|proc| {
                let io = proc.disk_usage();
                let write_rate = io.written_bytes as f64 / dt_secs;
                let total_io_rate = io.read_bytes.saturating_add(io.written_bytes) as f64 / dt_secs;
                RawProc {
                    pid: proc.pid().as_u32(),
                    name: proc.name().to_string_lossy().into_owned(),
                    cpu_percent: proc.cpu_usage(),
                    mem_bytes: proc.memory(),
                    disk_write_bytes_per_sec: write_rate,
                    disk_io_bytes_per_sec: total_io_rate,
                }
            })
            .collect();

        raw_procs.sort_by(|a, b| {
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
        });

        #[cfg(target_os = "linux")]
        if refresh_wakeups {
            let top_pids: Vec<u32> = raw_procs
                .iter()
                .enumerate()
                .filter(|(idx, p)| {
                    *idx < TOP_PROCESS_LIMIT
                        || (p.cpu_percent.is_finite() && p.cpu_percent > 0.0)
                        || p.disk_io_bytes_per_sec > 0.0
                })
                .take(MAX_WAKEUP_SAMPLE_PIDS)
                .map(|(_, p)| p.pid)
                .collect();
            let wakeup_dt_secs = now_instant
                .duration_since(self.last_wakeup_refresh_at)
                .as_secs_f64()
                .max(0.001);
            self.last_wakeup_refresh_at = now_instant;
            self.cached_wakeup_rates = self.sample_linux_wakeups_per_sec(&top_pids, wakeup_dt_secs);
            self.stats.wakeup_refreshes = self.stats.wakeup_refreshes.saturating_add(1);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = now_instant;
            if refresh_wakeups {
                self.stats.wakeup_refreshes = self.stats.wakeup_refreshes.saturating_add(1);
            }
        }

        let energy_inputs: Vec<ProcessEnergyInput> = raw_procs
            .iter()
            .map(|p| {
                #[cfg(target_os = "linux")]
                let wakeups_per_sec = self.cached_wakeup_rates.get(&p.pid).copied().unwrap_or(0.0);
                #[cfg(not(target_os = "linux"))]
                let wakeups_per_sec = 0.0;
                ProcessEnergyInput {
                    pid: p.pid,
                    name: p.name.clone(),
                    cpu_percent: p.cpu_percent,
                    wakeups_per_sec,
                    disk_io_bytes_per_sec: p.disk_io_bytes_per_sec,
                    gpu_busy_percent: None,
                }
            })
            .collect();

        let process_energy = compute_process_energy_impacts(&energy_inputs, TOP_PROCESS_LIMIT);

        let top_processes = raw_procs
            .into_iter()
            .take(TOP_PROCESS_LIMIT)
            .map(|p| {
                #[cfg(target_os = "linux")]
                let wakeups = self.cached_wakeup_rates.get(&p.pid).copied().unwrap_or(0.0);
                #[cfg(not(target_os = "linux"))]
                let wakeups = 0.0;
                let (score, _) = compute_process_energy_score(
                    p.cpu_percent,
                    wakeups,
                    p.disk_io_bytes_per_sec,
                    None,
                );
                TopProcessEntry {
                    pid: p.pid,
                    name: p.name,
                    cpu_percent: p.cpu_percent,
                    mem_bytes: p.mem_bytes,
                    disk_write_bytes_per_sec: p.disk_write_bytes_per_sec,
                    energy_impact_score: Some(score),
                }
            })
            .collect();

        (top_processes, process_energy)
    }

    #[cfg(target_os = "linux")]
    fn sample_linux_wakeups_per_sec(&mut self, pids: &[u32], dt_secs: f64) -> HashMap<u32, f64> {
        use std::fmt::Write as _;
        use std::io::Read as _;

        let mut next_switches = HashMap::with_capacity(pids.len());
        let mut rates = HashMap::with_capacity(pids.len());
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
                if let Some(&prev) = self.prev_ctxt_switches.get(&pid)
                    && total >= prev
                {
                    rates.insert(pid, (total - prev) as f64 / dt_secs);
                }
                next_switches.insert(pid, total);
            }
        }
        // Replace rather than accumulate so exited PIDs never leak memory.
        self.prev_ctxt_switches = next_switches;
        rates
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
fn linux_nvml_max_usage() -> Option<f32> {
    linux_nvml::query_max_usage()
}

fn is_loopback_iface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "lo" || lower == "lo0" || lower.starts_with("loopback")
}

fn is_virtual_or_tunnel_iface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const VIRTUAL_PREFIXES: &[&str] = &[
        "veth",
        "docker",
        "br-",
        "virbr",
        "cni",
        "flannel",
        "podman",
        "tun",
        "tap",
        "wg",
        "tailscale",
        "utun",
        "vethernet",
        "vboxnet",
        "vmnet",
        "kube-",
        "cali",
        "cilium_",
    ];
    VIRTUAL_PREFIXES.iter().any(|p| lower.starts_with(p))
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
            ResourceMonitor::new_with_options(ResourceSampleCadence::default(), false)
                .expect("resource monitor init");

        let lite = monitor.sample_lite();
        assert!(lite.top_processes.is_empty());
        assert!(lite.process_energy.is_empty());
        assert!(lite.cpu_total_percent.is_finite());
        assert!(lite.mem_total_bytes > 0);
        assert_eq!(monitor.refresh_stats().sample_count, 1);
        assert_eq!(monitor.refresh_stats().wakeup_refreshes, 0);
        assert_eq!(monitor.refresh_stats().disk_refreshes, 1);

        let full = monitor.sample_with_force(true);
        assert!(!full.top_processes.is_empty());
        assert_eq!(monitor.refresh_stats().sample_count, 2);
        assert_eq!(monitor.refresh_stats().wakeup_refreshes, 1);
    }
}
