use std::cmp::Ordering;

use broomie_core::monitor::{
    ResourceSnapshot, SystemHealthScore, TopProcessEntry, compute_health_score_with_hardware,
};

use super::GuiState;

/// Maximum number of samples retained for live Monitor sparkline histories.
pub const MONITOR_HISTORY_CAP: usize = 60;

/// Sort criterion for the Top Processes table in Monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProcessSort {
    #[default]
    Cpu,
    Ram,
    DiskWrite,
    Pid,
}

impl ProcessSort {
    pub const ALL: [Self; 4] = [Self::Cpu, Self::Ram, Self::DiskWrite, Self::Pid];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Cpu => "gui.monitor.sort_cpu",
            Self::Ram => "gui.monitor.sort_ram",
            Self::DiskWrite => "gui.monitor.sort_disk",
            Self::Pid => "gui.monitor.sort_pid",
        }
    }
}

impl GuiState {
    /// Appends a sampled [`ResourceSnapshot`] into bounded sparkline histories.
    pub(crate) fn push_resource_history(&mut self, snapshot: &ResourceSnapshot) {
        if self.cpu_history.len() >= MONITOR_HISTORY_CAP {
            self.cpu_history.pop_front();
        }
        self.cpu_history.push_back(snapshot.cpu_total_percent);

        let mem_pct = if snapshot.mem_total_bytes == 0 {
            0.0
        } else {
            ((snapshot.mem_used_bytes as f64 / snapshot.mem_total_bytes as f64) * 100.0)
                .clamp(0.0, 100.0) as f32
        };
        if self.mem_history.len() >= MONITOR_HISTORY_CAP {
            self.mem_history.pop_front();
        }
        self.mem_history.push_back(mem_pct);

        let rx_kib = (snapshot.net_rx_bytes_per_sec / 1024.0) as f32;
        if self.net_rx_history.len() >= MONITOR_HISTORY_CAP {
            self.net_rx_history.pop_front();
        }
        self.net_rx_history.push_back(rx_kib.max(0.0));

        let tx_kib = (snapshot.net_tx_bytes_per_sec / 1024.0) as f32;
        if self.net_tx_history.len() >= MONITOR_HISTORY_CAP {
            self.net_tx_history.pop_front();
        }
        self.net_tx_history.push_back(tx_kib.max(0.0));
    }

    /// Returns top processes sorted by [`Self::process_sort`] and filtered by [`Self::search_query`].
    pub fn sorted_processes(&self) -> Vec<&TopProcessEntry> {
        let Some(res) = &self.resources else {
            return Vec::new();
        };
        let query = self.search_query.trim().to_ascii_lowercase();
        let mut procs: Vec<&TopProcessEntry> = res
            .top_processes
            .iter()
            .filter(|p| {
                query.is_empty()
                    || p.name.to_ascii_lowercase().contains(&query)
                    || p.pid.to_string().contains(&query)
            })
            .collect();
        procs.sort_by(|a, b| match self.process_sort {
            ProcessSort::Cpu => b
                .cpu_percent
                .partial_cmp(&a.cpu_percent)
                .unwrap_or(Ordering::Equal)
                .then_with(|| b.mem_bytes.cmp(&a.mem_bytes)),
            ProcessSort::Ram => b
                .mem_bytes
                .cmp(&a.mem_bytes)
                .then_with(|| a.pid.cmp(&b.pid)),
            ProcessSort::DiskWrite => b
                .disk_write_bytes_per_sec
                .partial_cmp(&a.disk_write_bytes_per_sec)
                .unwrap_or(Ordering::Equal)
                .then_with(|| a.pid.cmp(&b.pid)),
            ProcessSort::Pid => a.pid.cmp(&b.pid),
        });
        procs
    }

    /// Computes a deterministic 0–100 [`SystemHealthScore`] from [`Self::resources`],
    /// coding-agent anomalies (`zombie + orphan + runaway`), and optional
    /// [`Self::hardware_health`] telemetry.
    pub fn health_score(&self) -> Option<SystemHealthScore> {
        let res = self.resources.as_ref()?;
        let anomalies = self
            .agents
            .as_ref()
            .map(|ag| ag.zombie_count + ag.orphan_count + ag.runaway_count)
            .unwrap_or(0);
        Some(compute_health_score_with_hardware(
            res,
            anomalies,
            self.hardware_health.as_ref(),
        ))
    }
}
