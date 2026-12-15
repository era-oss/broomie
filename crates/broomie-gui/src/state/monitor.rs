use std::cmp::Ordering;

use broomie_core::monitor::{
    ResourceSnapshot, SystemHealthScore, TopProcessEntry, compute_health_score_with_hardware,
};

use super::GuiState;

/// Maximum number of samples retained for live Monitor sparkline histories.
pub const MONITOR_HISTORY_CAP: usize = 60;

/// Sort criterion for the Top Processes table in Monitor.
pub use broomie_core::ui_model::ProcessSort;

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

    /// Rebuilds cached sorted & filtered process indices on [`GuiState`].
    pub fn rebuild_process_cache(&mut self) {
        self.cached_sorted_process_indices = self.compute_sorted_process_indices();
        let src_len = self.resources.as_ref().map_or(0, |r| r.top_processes.len());
        self.cached_process_filter_key = (
            src_len,
            self.search_query.clone(),
            self.monitor_port_filter.clone(),
            self.process_sort,
        );
    }

    fn is_process_cache_valid(&self) -> bool {
        let src_len = self.resources.as_ref().map_or(0, |r| r.top_processes.len());
        self.cached_process_filter_key.0 == src_len
            && self.cached_process_filter_key.1 == self.search_query
            && self.cached_process_filter_key.2 == self.monitor_port_filter
            && self.cached_process_filter_key.3 == self.process_sort
    }

    fn compute_sorted_process_indices(&self) -> Vec<usize> {
        let Some(res) = &self.resources else {
            return Vec::new();
        };
        let raw_query = if !self.monitor_port_filter.trim().is_empty() {
            self.monitor_port_filter.trim()
        } else {
            self.search_query.trim()
        };
        let query = raw_query.to_ascii_lowercase();
        let port_filter: Option<u16> = query
            .strip_prefix(':')
            .or_else(|| query.strip_prefix("port:"))
            .and_then(|s| s.trim().parse::<u16>().ok());

        let mut procs: Vec<usize> = res
            .top_processes
            .iter()
            .enumerate()
            .filter_map(|(idx, p)| {
                if let Some(port) = port_filter {
                    let matches_bw = self.process_bandwidth.as_ref().is_some_and(|bw| {
                        bw.processes.iter().any(|bp| {
                            bp.pid == p.pid
                                && bp.top_hosts.iter().any(|h| h.remote_port == Some(port))
                        })
                    });
                    let matches_net = self.process_network.iter().any(|np| {
                        np.pid == p.pid
                            && (np.local_ports.contains(&port)
                                || np.remote_endpoints.iter().any(|ep| {
                                    ep.rsplit(':').next().and_then(|s| s.parse::<u16>().ok())
                                        == Some(port)
                                }))
                    });
                    return (matches_bw || matches_net).then_some(idx);
                }
                (query.is_empty()
                    || p.name.to_ascii_lowercase().contains(&query)
                    || p.pid.to_string().contains(&query))
                .then_some(idx)
            })
            .collect();
        procs.sort_by(|&ia, &ib| {
            let a = &res.top_processes[ia];
            let b = &res.top_processes[ib];
            match self.process_sort {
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
                ProcessSort::EnergyImpact => {
                    let ea = a
                        .energy_impact_score
                        .or_else(|| {
                            res.process_energy
                                .iter()
                                .find(|e| e.pid == a.pid)
                                .map(|e| e.power_score)
                        })
                        .unwrap_or(0.0);
                    let eb = b
                        .energy_impact_score
                        .or_else(|| {
                            res.process_energy
                                .iter()
                                .find(|e| e.pid == b.pid)
                                .map(|e| e.power_score)
                        })
                        .unwrap_or(0.0);
                    eb.total_cmp(&ea).then_with(|| a.pid.cmp(&b.pid))
                }
                ProcessSort::Network => {
                    let na = a.network_bytes_per_sec.unwrap_or(0.0);
                    let nb = b.network_bytes_per_sec.unwrap_or(0.0);
                    let na_clean = if na.is_finite() { na } else { 0.0 };
                    let nb_clean = if nb.is_finite() { nb } else { 0.0 };
                    nb_clean
                        .total_cmp(&na_clean)
                        .then_with(|| a.pid.cmp(&b.pid))
                }
                ProcessSort::Pid => a.pid.cmp(&b.pid),
                ProcessSort::Name => a
                    .name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
                    .then_with(|| a.pid.cmp(&b.pid)),
            }
        });
        procs
    }

    /// Returns count of sorted & filtered processes in `O(1)` when cache is warm.
    pub fn sorted_processes_len(&self) -> usize {
        if self.is_process_cache_valid() {
            self.cached_sorted_process_indices.len()
        } else {
            self.compute_sorted_process_indices().len()
        }
    }

    /// Returns sorted & filtered process at `idx` in `O(1)` when cache is warm.
    pub fn sorted_process_at(&self, idx: usize) -> Option<&TopProcessEntry> {
        let res = self.resources.as_ref()?;
        if self.is_process_cache_valid() {
            self.cached_sorted_process_indices
                .get(idx)
                .and_then(|&src| res.top_processes.get(src))
        } else {
            let indices = self.compute_sorted_process_indices();
            indices.get(idx).and_then(|&src| res.top_processes.get(src))
        }
    }

    /// Returns top processes sorted by [`Self::process_sort`] and filtered by [`Self::search_query`].
    pub fn sorted_processes(&self) -> Vec<&TopProcessEntry> {
        let Some(res) = &self.resources else {
            return Vec::new();
        };
        if self.is_process_cache_valid() {
            return self
                .cached_sorted_process_indices
                .iter()
                .filter_map(|&idx| res.top_processes.get(idx))
                .collect();
        }
        self.compute_sorted_process_indices()
            .into_iter()
            .filter_map(|idx| res.top_processes.get(idx))
            .collect()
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
