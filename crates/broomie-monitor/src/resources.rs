use std::cmp::Ordering;
use std::path::PathBuf;
use std::time::Instant;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sysinfo::{
    Components, CpuRefreshKind, Disks, Gpus, MemoryRefreshKind, Networks, ProcessRefreshKind,
    RefreshKind, System,
};

use crate::error::MonitorError;

const TOP_PROCESS_LIMIT: usize = 10;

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
    last_sample_at: Instant,
}

impl std::fmt::Debug for ResourceMonitor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResourceMonitor")
            .field("cpus", &self.system.cpus().len())
            .field("disks", &self.disks.len())
            .field("networks", &self.networks.len())
            .field("has_components", &self.components.is_some())
            .field("has_gpus", &self.gpus.is_some())
            .finish()
    }
}

impl ResourceMonitor {
    /// Initializes `sysinfo` trackers and sleeps for `sysinfo::MINIMUM_CPU_UPDATE_INTERVAL`
    /// after capturing the baseline so the very first [`ResourceMonitor::sample`] call
    /// (including single-shot `broomie mcp`) produces real CPU, network, and disk-rate readings.
    pub fn new() -> Result<Self, MonitorError> {
        let refresh = Self::system_refresh_kind();
        let system = System::new_with_specifics(refresh)
            .map_err(|e| MonitorError::Sysinfo(e.to_string()))?;
        let disks =
            Disks::new_with_refreshed_list().map_err(|e| MonitorError::Sysinfo(e.to_string()))?;
        let networks = Networks::new_with_refreshed_list()
            .map_err(|e| MonitorError::Sysinfo(e.to_string()))?;
        let components = Components::new_with_refreshed_list().ok();
        let gpus = Gpus::new_with_refreshed_list().ok();

        let baseline_at = Instant::now();
        std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);

        Ok(Self {
            system,
            disks,
            networks,
            components,
            gpus,
            last_sample_at: baseline_at,
        })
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

    /// Refreshes all telemetry trackers and returns a [`ResourceSnapshot`].
    pub fn sample(&mut self) -> ResourceSnapshot {
        self.system.refresh_specifics(Self::system_refresh_kind());
        self.disks.refresh(true);
        self.networks.refresh(true);
        if let Some(ref mut comps) = self.components {
            comps.refresh(true);
        }
        if let Some(ref mut gpu_list) = self.gpus {
            gpu_list.refresh(true);
        }

        let now_instant = Instant::now();
        let dt_secs = now_instant
            .duration_since(self.last_sample_at)
            .as_secs_f64()
            .max(0.001);
        self.last_sample_at = now_instant;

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

        let disks = self.collect_disks(dt_secs);
        let top_processes = self.collect_top_processes(dt_secs);
        let (cpu_temp_celsius, gpu_temp_celsius) = self.collect_temperatures();
        let gpu_usage_percent = self.collect_gpu_usage();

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
        let mut by_device: Vec<DiskStats> = Vec::new();
        let mut device_idx: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();

        for disk in &self.disks {
            let name = disk.name().to_string_lossy().into_owned();
            let fs = disk.file_system().to_string_lossy();
            if disk.is_read_only()
                && (fs.eq_ignore_ascii_case("squashfs") || name.starts_with("/dev/loop"))
            {
                continue;
            }

            let mount_point = disk.mount_point().to_path_buf();
            let usage = disk.usage();
            let candidate = DiskStats {
                name: name.clone(),
                mount_point: mount_point.clone(),
                total_bytes: disk.total_space(),
                available_bytes: disk.available_space(),
                read_bytes_per_sec: usage.read_bytes as f64 / dt_secs,
                write_bytes_per_sec: usage.written_bytes as f64 / dt_secs,
            };

            if !name.is_empty()
                && let Some(&existing_i) = device_idx.get(&name)
            {
                let existing = &by_device[existing_i];
                let replace = mount_point == std::path::Path::new("/")
                    || (existing.mount_point != std::path::Path::new("/")
                        && mount_point.as_os_str().len() < existing.mount_point.as_os_str().len());
                if replace {
                    by_device[existing_i] = candidate;
                }
                continue;
            }

            let idx = by_device.len();
            if !name.is_empty() {
                device_idx.insert(name, idx);
            }
            by_device.push(candidate);
        }

        by_device
    }

    fn collect_top_processes(&self, dt_secs: f64) -> Vec<TopProcessEntry> {
        let mut entries: Vec<TopProcessEntry> = self
            .system
            .processes()
            .values()
            .map(|proc| {
                let io = proc.disk_usage();
                TopProcessEntry {
                    pid: proc.pid().as_u32(),
                    name: proc.name().to_string_lossy().into_owned(),
                    cpu_percent: proc.cpu_usage(),
                    mem_bytes: proc.memory(),
                    disk_write_bytes_per_sec: io.written_bytes as f64 / dt_secs,
                }
            })
            .collect();

        entries.sort_by(|a, b| {
            b.cpu_percent
                .partial_cmp(&a.cpu_percent)
                .unwrap_or(Ordering::Equal)
                .then_with(|| b.mem_bytes.cmp(&a.mem_bytes))
                .then_with(|| a.pid.cmp(&b.pid))
        });
        entries.truncate(TOP_PROCESS_LIMIT);
        entries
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
        let gpus = self.gpus.as_ref()?;
        let mut max_usage: Option<f32> = None;
        for gpu in gpus {
            if let Some(usage) = gpu.usage()
                && usage.is_finite()
            {
                max_usage = Some(max_usage.map_or(usage, |prev| prev.max(usage)));
            }
        }
        max_usage
    }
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
