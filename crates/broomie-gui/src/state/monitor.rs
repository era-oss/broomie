use std::cell::RefCell;
use std::collections::VecDeque;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use broomie_core::monitor::{
    ProcessTreeRow, ResourceSnapshot, SystemHealthScore, TopProcessEntry,
    compute_health_score_with_hardware,
};

use super::GuiState;

/// Maximum number of samples retained for live Monitor sparkline histories (15 minutes @ 1 Hz).
pub const MONITOR_HISTORY_CAP: usize = 900;

/// Maximum number of samples retained for the selected process inspector mini-sparklines.
pub const PROCESS_DETAIL_HISTORY_CAP: usize = 120;

/// Shared Monitor telemetry sort, cadence, window, view, filter, and preset models.
pub use broomie_core::ui_model::{
    MonitorPreset, MonitorRefreshCadence, MonitorTimeWindow, ProcessQuickFilter, ProcessSort,
    ProcessViewMode, SortDirection, build_process_tree_sorted,
};

fn push_bounded(buf: &mut VecDeque<f32>, val: f32, cap: usize) {
    if buf.len() >= cap {
        buf.pop_front();
    }
    buf.push_back(if val.is_finite() { val } else { 0.0 });
}

/// Returns the tail slice of `hist` covering the selected [`MonitorTimeWindow`].
#[must_use]
pub fn windowed_monitor_series(hist: &VecDeque<f32>, window: MonitorTimeWindow) -> VecDeque<f32> {
    let take = window.sample_count().min(hist.len());
    let skip = hist.len().saturating_sub(take);
    hist.iter().skip(skip).copied().collect()
}

type ProcessTreeCacheKey = (
    u64,
    String,
    String,
    ProcessSort,
    SortDirection,
    ProcessQuickFilter,
    bool,
    u64,
    u64,
);

/// Interior-mutable memoization cache for flattened process tree rows.
#[derive(Debug, Default)]
pub struct ProcessTreeCache {
    inner: RefCell<Option<(ProcessTreeCacheKey, Arc<[ProcessTreeRow]>)>>,
}

impl Clone for ProcessTreeCache {
    fn clone(&self) -> Self {
        Self::default()
    }
}

fn process_tree_cache_key(state: &GuiState, procs: &[TopProcessEntry]) -> ProcessTreeCacheKey {
    let mut proc_h = DefaultHasher::new();
    procs.len().hash(&mut proc_h);
    for p in procs {
        p.pid.hash(&mut proc_h);
        p.ppid.hash(&mut proc_h);
        p.cpu_percent.to_bits().hash(&mut proc_h);
        p.mem_bytes.hash(&mut proc_h);
        p.name.hash(&mut proc_h);
    }
    let mut collapsed_sum = 0u64;
    let mut collapsed_xor = 0u64;
    for &pid in &state.collapsed_process_pids {
        let v = u64::from(pid).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        collapsed_sum = collapsed_sum.wrapping_add(v);
        collapsed_xor ^= v;
    }
    let collapsed_sig =
        (state.collapsed_process_pids.len() as u64) ^ collapsed_sum.rotate_left(13) ^ collapsed_xor;
    let mut pinned_h = DefaultHasher::new();
    state.pinned_pids.len().hash(&mut pinned_h);
    state.pinned_process_names.len().hash(&mut pinned_h);
    for &pid in &state.pinned_pids {
        pid.hash(&mut pinned_h);
    }
    for name in &state.pinned_process_names {
        name.hash(&mut pinned_h);
    }
    (
        proc_h.finish(),
        state.search_query.clone(),
        state.monitor_port_filter.clone(),
        state.process_sort,
        state.process_sort_dir,
        state.process_quick_filter,
        state.process_pinned_only,
        collapsed_sig,
        pinned_h.finish(),
    )
}

impl GuiState {
    /// Appends a sampled [`ResourceSnapshot`] into bounded 900-sample sparkline histories.
    pub(crate) fn push_resource_history(&mut self, snapshot: &ResourceSnapshot) {
        push_bounded(
            &mut self.cpu_history,
            snapshot.cpu_total_percent,
            MONITOR_HISTORY_CAP,
        );

        let mem_pct = if snapshot.mem_total_bytes == 0 {
            0.0
        } else {
            ((snapshot.mem_used_bytes as f64 / snapshot.mem_total_bytes as f64) * 100.0)
                .clamp(0.0, 100.0) as f32
        };
        push_bounded(&mut self.mem_history, mem_pct, MONITOR_HISTORY_CAP);

        let disk_read_mbs = snapshot
            .disks
            .iter()
            .map(|d| d.read_bytes_per_sec / (1024.0 * 1024.0))
            .sum::<f64>() as f32;
        let disk_write_mbs = snapshot
            .disks
            .iter()
            .map(|d| d.write_bytes_per_sec / (1024.0 * 1024.0))
            .sum::<f64>() as f32;
        push_bounded(
            &mut self.disk_read_history,
            disk_read_mbs.max(0.0),
            MONITOR_HISTORY_CAP,
        );
        push_bounded(
            &mut self.disk_write_history,
            disk_write_mbs.max(0.0),
            MONITOR_HISTORY_CAP,
        );

        let rx_kib = (snapshot.net_rx_bytes_per_sec / 1024.0) as f32;
        push_bounded(
            &mut self.net_rx_history,
            rx_kib.max(0.0),
            MONITOR_HISTORY_CAP,
        );

        let tx_kib = (snapshot.net_tx_bytes_per_sec / 1024.0) as f32;
        push_bounded(
            &mut self.net_tx_history,
            tx_kib.max(0.0),
            MONITOR_HISTORY_CAP,
        );

        push_bounded(
            &mut self.gpu_history,
            snapshot.gpu_usage_percent.unwrap_or(0.0).clamp(0.0, 100.0),
            MONITOR_HISTORY_CAP,
        );
        push_bounded(
            &mut self.cpu_temp_history,
            snapshot.cpu_temp_celsius.unwrap_or(0.0).max(0.0),
            MONITOR_HISTORY_CAP,
        );
        push_bounded(
            &mut self.gpu_temp_history,
            snapshot.gpu_temp_celsius.unwrap_or(0.0).max(0.0),
            MONITOR_HISTORY_CAP,
        );

        self.process_replay_ring.push_snapshot(snapshot);
        self.mad_anomalies = broomie_core::monitor::detect_ring_anomalies(
            &self.process_replay_ring,
            &broomie_core::monitor::MadAnomalyConfig::default(),
        );

        if let Some(sel_pid) = self.selected_process_pid
            && let Some(proc_entry) = snapshot.top_processes.iter().find(|p| p.pid == sel_pid)
        {
            push_bounded(
                &mut self.selected_process_cpu_history,
                proc_entry.cpu_percent,
                PROCESS_DETAIL_HISTORY_CAP,
            );
            push_bounded(
                &mut self.selected_process_ram_history,
                (proc_entry.mem_bytes as f64 / (1024.0 * 1024.0)) as f32,
                PROCESS_DETAIL_HISTORY_CAP,
            );
        }
    }

    /// Returns `true` when `pid` or non-empty `name` is pinned by the user.
    #[must_use]
    pub fn is_process_pinned(&self, pid: u32, name: &str) -> bool {
        self.pinned_pids.contains(&pid)
            || (!name.trim().is_empty() && self.pinned_process_names.contains(name.trim()))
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
            self.process_sort_dir,
            self.process_quick_filter,
            self.process_pinned_only,
            self.pinned_pids.len(),
            self.pinned_process_names.len(),
        );
    }

    fn is_process_cache_valid(&self) -> bool {
        let src_len = self.resources.as_ref().map_or(0, |r| r.top_processes.len());
        self.cached_process_filter_key.0 == src_len
            && self.cached_process_filter_key.1 == self.search_query
            && self.cached_process_filter_key.2 == self.monitor_port_filter
            && self.cached_process_filter_key.3 == self.process_sort
            && self.cached_process_filter_key.4 == self.process_sort_dir
            && self.cached_process_filter_key.5 == self.process_quick_filter
            && self.cached_process_filter_key.6 == self.process_pinned_only
            && self.cached_process_filter_key.7 == self.pinned_pids.len()
            && self.cached_process_filter_key.8 == self.pinned_process_names.len()
    }

    fn process_matches_active_filters(
        &self,
        p: &TopProcessEntry,
        query: &str,
        port_filter: Option<u16>,
    ) -> bool {
        if self.process_pinned_only && !self.is_process_pinned(p.pid, &p.name) {
            return false;
        }
        if let Some(port) = port_filter {
            let matches_bw = self.process_bandwidth.as_ref().is_some_and(|bw| {
                bw.processes.iter().any(|bp| {
                    bp.pid == p.pid && bp.top_hosts.iter().any(|h| h.remote_port == Some(port))
                })
            });
            let matches_net = self.process_network.iter().any(|np| {
                np.pid == p.pid
                    && (np.local_ports.contains(&port)
                        || np.remote_endpoints.iter().any(|ep| {
                            ep.rsplit(':').next().and_then(|s| s.parse::<u16>().ok()) == Some(port)
                        }))
            });
            let matches_sock = self.socket_inspection.as_ref().is_some_and(|sock| {
                sock.listening_ports
                    .iter()
                    .any(|lp| lp.pid == p.pid && lp.port == port)
                    || sock.connections.iter().any(|c| {
                        c.pid == p.pid && (c.local_port == port || c.remote_port == Some(port))
                    })
            });
            if !(matches_bw || matches_net || matches_sock) {
                return false;
            }
        } else if !(query.is_empty()
            || p.name.to_ascii_lowercase().contains(query)
            || p.pid.to_string().contains(query))
        {
            return false;
        }

        let net_bps = p.network_bytes_per_sec.or_else(|| {
            self.process_bandwidth
                .as_ref()
                .and_then(|bw| bw.processes.iter().find(|bp| bp.pid == p.pid))
                .map(|bp| (bp.rx_bytes_per_sec + bp.tx_bytes_per_sec) as f64)
        });
        let energy = p.energy_impact_score.or_else(|| {
            self.resources.as_ref().and_then(|r| {
                r.process_energy
                    .iter()
                    .find(|e| e.pid == p.pid)
                    .map(|e| e.power_score)
            })
        });
        self.process_quick_filter
            .matches_process(p.cpu_percent, p.mem_bytes, energy, net_bps)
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
                self.process_matches_active_filters(p, &query, port_filter)
                    .then_some(idx)
            })
            .collect();
        let asc = self.process_sort_dir == SortDirection::Asc;
        procs.sort_by(|&ia, &ib| {
            let a = &res.top_processes[ia];
            let b = &res.top_processes[ib];
            let primary = match self.process_sort {
                ProcessSort::Cpu => {
                    let ord = a.cpu_percent.total_cmp(&b.cpu_percent);
                    if asc { ord } else { ord.reverse() }
                }
                ProcessSort::Ram => {
                    let ord = a.mem_bytes.cmp(&b.mem_bytes);
                    if asc { ord } else { ord.reverse() }
                }
                ProcessSort::DiskWrite => {
                    let da = if a.disk_write_bytes_per_sec.is_finite() {
                        a.disk_write_bytes_per_sec
                    } else {
                        0.0
                    };
                    let db = if b.disk_write_bytes_per_sec.is_finite() {
                        b.disk_write_bytes_per_sec
                    } else {
                        0.0
                    };
                    let ord = da.total_cmp(&db);
                    if asc { ord } else { ord.reverse() }
                }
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
                    let ord = ea.total_cmp(&eb);
                    if asc { ord } else { ord.reverse() }
                }
                ProcessSort::Network => {
                    let na = a.network_bytes_per_sec.unwrap_or(0.0);
                    let nb = b.network_bytes_per_sec.unwrap_or(0.0);
                    let na_clean = if na.is_finite() { na } else { 0.0 };
                    let nb_clean = if nb.is_finite() { nb } else { 0.0 };
                    let ord = na_clean.total_cmp(&nb_clean);
                    if asc { ord } else { ord.reverse() }
                }
                ProcessSort::Pid => {
                    let ord = a.pid.cmp(&b.pid);
                    if asc { ord } else { ord.reverse() }
                }
                ProcessSort::Name => {
                    let ord = a
                        .name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase());
                    if asc { ord } else { ord.reverse() }
                }
            };
            let a_pinned = self.is_process_pinned(a.pid, &a.name);
            let b_pinned = self.is_process_pinned(b.pid, &b.name);
            b_pinned
                .cmp(&a_pinned)
                .then(primary)
                .then_with(|| a.pid.cmp(&b.pid))
        });
        procs
    }

    /// Returns memoized flattened collapsible process tree rows matching active filters & sort.
    #[must_use]
    pub fn process_tree_rows_cached(&self) -> Arc<[ProcessTreeRow]> {
        let Some(res) = &self.resources else {
            return Arc::from([]);
        };
        let key = process_tree_cache_key(self, &res.top_processes);
        if let Some((cached_key, rows)) = self.process_tree_cache.inner.borrow().as_ref()
            && *cached_key == key
        {
            return Arc::clone(rows);
        }
        let built: Arc<[ProcessTreeRow]> = Arc::from(self.compute_process_tree_rows(res));
        *self.process_tree_cache.inner.borrow_mut() = Some((key, Arc::clone(&built)));
        built
    }

    /// Returns flattened collapsible process tree rows matching active filters and sort order.
    #[must_use]
    pub fn process_tree_rows(&self) -> Vec<ProcessTreeRow> {
        self.process_tree_rows_cached().to_vec()
    }

    fn compute_process_tree_rows(&self, res: &ResourceSnapshot) -> Vec<ProcessTreeRow> {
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

        let has_filter = port_filter.is_some()
            || !query.is_empty()
            || self.process_quick_filter != ProcessQuickFilter::All
            || self.process_pinned_only;
        if !has_filter {
            return build_process_tree_sorted(
                &res.top_processes,
                &self.collapsed_process_pids,
                self.process_sort,
                self.process_sort_dir,
            );
        }

        let filtered: Vec<TopProcessEntry> = res
            .top_processes
            .iter()
            .filter(|p| self.process_matches_active_filters(p, &query, port_filter))
            .cloned()
            .collect();
        build_process_tree_sorted(
            &filtered,
            &self.collapsed_process_pids,
            self.process_sort,
            self.process_sort_dir,
        )
    }

    /// Returns top N hottest processes sorted by CPU descending for Overview hot-list card.
    #[must_use]
    pub fn top_hot_processes(&self, limit: usize) -> Vec<&TopProcessEntry> {
        let Some(res) = &self.resources else {
            return Vec::new();
        };
        let mut refs: Vec<&TopProcessEntry> = res.top_processes.iter().collect();
        refs.sort_by(|a, b| {
            b.cpu_percent
                .total_cmp(&a.cpu_percent)
                .then_with(|| b.mem_bytes.cmp(&a.mem_bytes))
                .then_with(|| a.pid.cmp(&b.pid))
        });
        refs.truncate(limit);
        refs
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

    /// Returns a protection reason when `pid`/`name` must never be terminated from UI controls.
    #[must_use]
    pub fn monitor_process_protected_reason(&self, pid: u32, name: &str) -> Option<String> {
        if let Some(reason) = broomie_core::process_quit::is_protected_system_pid(pid, &[]) {
            return Some(reason);
        }
        if self
            .selected_process_detail
            .as_ref()
            .is_some_and(|d| d.pid == pid && d.is_protected_system_pid)
        {
            return Some(format!("PID {pid} ({name}) is protected"));
        }
        let trimmed = name.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            return Some(format!(
                "kernel thread '{trimmed}' (PID {pid}) is protected"
            ));
        }
        let lower = trimmed.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "systemd"
                | "init"
                | "launchd"
                | "kernel_task"
                | "kthreadd"
                | "wininit.exe"
                | "csrss.exe"
                | "lsass.exe"
                | "smss.exe"
                | "services.exe"
        ) {
            return Some(format!(
                "critical system process '{trimmed}' (PID {pid}) is protected"
            ));
        }
        None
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
