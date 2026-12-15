//! Application & background-service process aggregation (`v0.13.0`).
//!
//! Rolls up individual OS processes into logical [`AggregatedAppGroup`] entries using
//! [`broomie_platform::ProcessGroupKey`] (Linux cgroup v2 / Flatpak / Snap, macOS `.app`
//! bundles, Windows AUMID / executables), joining CPU, RAM, VRAM, and network throughput.

use std::cmp::Ordering;
use std::collections::HashMap;

use broomie_platform::{AppGroupSource, ProcessGroupKey, ProcessInfo, resolve_process_app_group};
use serde::{Deserialize, Serialize};

use crate::network::ProcessBandwidthSnapshot;
use crate::sensors::DeepSensorsSnapshot;

/// Aggregated resource footprint for a logical application or background service group.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AggregatedAppGroup {
    /// Stable normalized group identifier (e.g. `"flatpak:org.mozilla.firefox"`).
    pub group_id: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Classification mechanism that produced this group.
    pub source: AppGroupSource,
    /// `true` when this group represents a background/system service rather than a user app.
    pub is_background_service: bool,
    /// Sorted list of member process IDs.
    pub pids: Vec<u32>,
    /// Number of member processes in this group.
    pub process_count: usize,
    /// Sum of `cpu_percent` across member processes.
    pub total_cpu_percent: f32,
    /// Sum of RSS `memory_bytes` across member processes.
    pub total_memory_bytes: u64,
    /// Sum of attributed VRAM bytes across member processes.
    pub total_vram_bytes: u64,
    /// Sum of receive throughput (bytes/sec) across member processes.
    pub total_net_rx_bytes_per_sec: u64,
    /// Sum of transmit throughput (bytes/sec) across member processes.
    pub total_net_tx_bytes_per_sec: u64,
}

/// Rolls up `procs` into [`AggregatedAppGroup`] entries using live OS process group resolution.
pub fn aggregate_processes_by_app(
    procs: &[ProcessInfo],
    bw: Option<&ProcessBandwidthSnapshot>,
    gpu: Option<&DeepSensorsSnapshot>,
    include_background_services: bool,
) -> Vec<AggregatedAppGroup> {
    aggregate_processes_with_classifier(
        procs,
        bw,
        gpu,
        include_background_services,
        resolve_process_app_group,
    )
}

/// Deterministic variant of [`aggregate_processes_by_app`] accepting a custom [`ProcessGroupKey`]
/// classifier (useful for cross-OS parser tests and synthetic fixtures).
pub fn aggregate_processes_with_classifier<F>(
    procs: &[ProcessInfo],
    bw: Option<&ProcessBandwidthSnapshot>,
    gpu: Option<&DeepSensorsSnapshot>,
    include_background_services: bool,
    classifier: F,
) -> Vec<AggregatedAppGroup>
where
    F: Fn(&ProcessInfo) -> ProcessGroupKey,
{
    let bw_by_pid: HashMap<u32, (u64, u64)> = bw
        .map(|snap| {
            snap.processes
                .iter()
                .map(|p| (p.pid, (p.rx_bytes_per_sec, p.tx_bytes_per_sec)))
                .collect()
        })
        .unwrap_or_default();

    let mut vram_by_pid: HashMap<u32, u64> = HashMap::new();
    if let Some(gpu_snap) = gpu {
        for entry in &gpu_snap.process_gpu_usage {
            let slot = vram_by_pid.entry(entry.pid).or_insert(0);
            *slot = slot.saturating_add(entry.vram_bytes);
        }
    }

    let mut groups: HashMap<String, AggregatedAppGroup> = HashMap::new();
    for proc_info in procs {
        let key = classifier(proc_info);
        if !include_background_services && key.is_background_service {
            continue;
        }
        let (rx_bps, tx_bps) = bw_by_pid.get(&proc_info.pid).copied().unwrap_or((0, 0));
        let vram_bytes = vram_by_pid.get(&proc_info.pid).copied().unwrap_or(0);
        let cpu = if proc_info.cpu_percent.is_finite() && proc_info.cpu_percent > 0.0 {
            proc_info.cpu_percent
        } else {
            0.0
        };

        let entry = groups
            .entry(key.group_id.clone())
            .or_insert_with(|| AggregatedAppGroup {
                group_id: key.group_id,
                display_name: key.display_name,
                source: key.source,
                is_background_service: key.is_background_service,
                pids: Vec::new(),
                process_count: 0,
                total_cpu_percent: 0.0,
                total_memory_bytes: 0,
                total_vram_bytes: 0,
                total_net_rx_bytes_per_sec: 0,
                total_net_tx_bytes_per_sec: 0,
            });
        entry.pids.push(proc_info.pid);
        entry.process_count += 1;
        entry.total_cpu_percent += cpu;
        entry.total_memory_bytes = entry
            .total_memory_bytes
            .saturating_add(proc_info.memory_bytes);
        entry.total_vram_bytes = entry.total_vram_bytes.saturating_add(vram_bytes);
        entry.total_net_rx_bytes_per_sec = entry.total_net_rx_bytes_per_sec.saturating_add(rx_bps);
        entry.total_net_tx_bytes_per_sec = entry.total_net_tx_bytes_per_sec.saturating_add(tx_bps);
    }

    let mut out: Vec<AggregatedAppGroup> = groups
        .into_values()
        .map(|mut g| {
            g.pids.sort_unstable();
            g.pids.dedup();
            g.process_count = g.pids.len();
            g
        })
        .collect();

    out.sort_by(|a, b| {
        b.total_cpu_percent
            .partial_cmp(&a.total_cpu_percent)
            .unwrap_or(Ordering::Equal)
            .then_with(|| b.total_memory_bytes.cmp(&a.total_memory_bytes))
            .then_with(|| a.group_id.cmp(&b.group_id))
    });
    out
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use broomie_platform::{
        ProcessStatus, classify_windows_app_group, parse_linux_cgroup_v2, parse_macos_bundle_group,
    };
    use chrono::Utc;

    use super::*;
    use crate::network::{BandwidthCaptureMode, ProcessBandwidthEntry};
    use crate::sensors::ProcessGpuUsage;

    fn mk_proc(pid: u32, name: &str, exe: Option<&str>, cpu: f32, mem: u64) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid: Some(1),
            pgid: Some(pid),
            name: name.to_string(),
            cmd: vec![name.to_string()],
            exe: exe.map(PathBuf::from),
            cwd: None,
            status: ProcessStatus::Running,
            cpu_percent: cpu,
            memory_bytes: mem,
            written_bytes: 0,
            start_time_secs: 100,
            run_time_secs: 50,
            listening_ports: Vec::new(),
        }
    }

    #[test]
    fn aggregates_processes_with_bandwidth_and_vram_and_filters_background() {
        let procs = vec![
            mk_proc(
                101,
                "firefox",
                Some("/usr/lib/firefox/firefox"),
                12.5,
                500_000,
            ),
            mk_proc(
                102,
                "Web Content",
                Some("/usr/lib/firefox/firefox"),
                7.5,
                300_000,
            ),
            mk_proc(
                201,
                "systemd-journald",
                Some("/usr/lib/systemd/systemd-journald"),
                1.0,
                50_000,
            ),
        ];

        let bw = ProcessBandwidthSnapshot {
            captured_at: Utc::now(),
            capture_mode: BandwidthCaptureMode::KernelZeroDriver,
            fallback_note: None,
            total_rx_bytes_per_sec: 1500,
            total_tx_bytes_per_sec: 300,
            processes: vec![
                ProcessBandwidthEntry {
                    pid: 101,
                    process_name: "firefox".to_string(),
                    rx_bytes_total: 10_000,
                    tx_bytes_total: 2_000,
                    rx_bytes_per_sec: 1_000,
                    tx_bytes_per_sec: 200,
                    active_sockets: 2,
                    top_hosts: Vec::new(),
                },
                ProcessBandwidthEntry {
                    pid: 102,
                    process_name: "Web Content".to_string(),
                    rx_bytes_total: 5_000,
                    tx_bytes_total: 1_000,
                    rx_bytes_per_sec: 500,
                    tx_bytes_per_sec: 100,
                    active_sockets: 1,
                    top_hosts: Vec::new(),
                },
            ],
            top_remote_hosts: Vec::new(),
        };

        let gpu = DeepSensorsSnapshot {
            captured_at: Utc::now(),
            platform: "linux".to_string(),
            apple_silicon: None,
            linux_psi: None,
            gpus: Vec::new(),
            process_gpu_usage: vec![ProcessGpuUsage {
                pid: 102,
                process_name: "Web Content".to_string(),
                driver: "amdgpu".to_string(),
                engine: "gfx".to_string(),
                busy_ns: 1_000_000,
                vram_bytes: 128 * 1024 * 1024,
                gtt_bytes: 0,
            }],
            npu: None,
            notes: Vec::new(),
            fans: Vec::new(),
            thermal_throttle: crate::sensors::ThermalThrottleState::Unknown,
            fanless_hint: false,
        };

        let classifier = |p: &ProcessInfo| -> ProcessGroupKey {
            if p.pid == 201 {
                parse_linux_cgroup_v2(
                    "0::/system.slice/systemd-journald.service",
                    &p.name,
                    p.exe.as_deref(),
                )
            } else {
                parse_linux_cgroup_v2(
                    "0::/user.slice/user-1000.slice/app-flatpak-org.mozilla.firefox-101.scope",
                    &p.name,
                    p.exe.as_deref(),
                )
            }
        };

        let user_only =
            aggregate_processes_with_classifier(&procs, Some(&bw), Some(&gpu), false, classifier);
        assert_eq!(user_only.len(), 1);
        assert_eq!(user_only[0].group_id, "flatpak:org.mozilla.firefox");
        assert_eq!(user_only[0].pids, vec![101, 102]);
        assert_eq!(user_only[0].process_count, 2);
        assert!((user_only[0].total_cpu_percent - 20.0).abs() < 0.01);
        assert_eq!(user_only[0].total_memory_bytes, 800_000);
        assert_eq!(user_only[0].total_vram_bytes, 128 * 1024 * 1024);
        assert_eq!(user_only[0].total_net_rx_bytes_per_sec, 1500);
        assert_eq!(user_only[0].total_net_tx_bytes_per_sec, 300);

        let with_bg =
            aggregate_processes_with_classifier(&procs, Some(&bw), Some(&gpu), true, classifier);
        assert_eq!(with_bg.len(), 2);
        assert!(with_bg.iter().any(|g| g.is_background_service));

        // Ensure macOS bundle & Windows AUMID helpers also roll up cleanly.
        let mac_procs = vec![
            mk_proc(
                301,
                "Code",
                Some("/Applications/Visual Studio Code.app/Contents/MacOS/Electron"),
                10.0,
                1000,
            ),
            mk_proc(
                302,
                "Code Helper",
                Some(
                    "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper",
                ),
                5.0,
                500,
            ),
        ];
        let mac_groups = aggregate_processes_with_classifier(&mac_procs, None, None, true, |p| {
            parse_macos_bundle_group(p.exe.as_deref(), None, None)
                .unwrap_or_else(|| classify_windows_app_group(None, p.exe.as_deref(), &p.name))
        });
        assert_eq!(mac_groups.len(), 1);
        assert_eq!(mac_groups[0].process_count, 2);
    }
}
