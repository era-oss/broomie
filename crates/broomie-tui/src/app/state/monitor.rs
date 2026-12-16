use std::collections::VecDeque;
use std::path::Path;

use broomie_core::UiMode;
use broomie_core::monitor::{
    AggregatedAppGroup, ListeningPortEntry, ProcessBandwidthEntry, ProcessTreeRow,
    SocketConnectionRow, TopProcessEntry,
};
use broomie_i18n::{Language, tr};

use super::AppState;

/// Maximum number of samples retained in TUI live Monitor histories (15m @ 1 Hz).
pub const MONITOR_HISTORY_CAP: usize = 900;

/// Maximum number of samples retained for the TUI selected process mini-sparkline.
pub const PROCESS_DETAIL_HISTORY_CAP: usize = 120;

/// Shared Monitor sort, cadence, window, view mode, quick filter, and preset models.
pub use broomie_core::ui_model::{
    MonitorPreset, MonitorRefreshCadence, MonitorTimeWindow, ProcessQuickFilter, ProcessSort,
    ProcessViewMode, SortDirection, build_process_tree_sorted,
};

/// Slices the tail of a [`VecDeque<u64>`] history buffer for the active [`MonitorTimeWindow`].
#[must_use]
pub fn windowed_history_u64(hist: &VecDeque<u64>, window: MonitorTimeWindow) -> (&[u64], &[u64]) {
    let take = window.sample_count().min(hist.len());
    let skip = hist.len().saturating_sub(take);
    let (front, back) = hist.as_slices();
    if skip >= front.len() {
        (&[], &back[skip - front.len()..])
    } else {
        (&front[skip..], back)
    }
}

/// Active subview within the unified 5-sub-tab TUI System Monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MonitorSubView {
    #[default]
    Overview,
    Processes,
    Hardware,
    Network,
    Automation,
}

impl MonitorSubView {
    pub const ALL: [Self; 5] = [
        Self::Overview,
        Self::Processes,
        Self::Hardware,
        Self::Network,
        Self::Automation,
    ];

    pub fn visible_list(mode: UiMode) -> Vec<Self> {
        Self::ALL
            .iter()
            .copied()
            .filter(|v| v.visible_in(mode))
            .collect()
    }

    pub const fn is_power_only(self) -> bool {
        matches!(self, Self::Automation)
    }

    pub const fn visible_in(self, mode: UiMode) -> bool {
        !self.is_power_only() || mode.is_power()
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Overview => tr(lang, "nav.section.overview"),
            Self::Processes => tr(lang, "monitor.tab.processes"),
            Self::Hardware => tr(lang, "gui.state.hardware_sensors"),
            Self::Network => tr(lang, "monitor.tab.network"),
            Self::Automation => tr(lang, "monitor.tab.automation_boot"),
        }
    }
}

pub(in crate::app) fn push_bounded(buf: &mut VecDeque<u64>, val: u64, cap: usize) {
    if cap == 0 {
        buf.clear();
        return;
    }
    while buf.len() >= cap {
        buf.pop_front();
    }
    buf.push_back(val);
}

impl AppState {
    /// Computes the composite 0–100 [`broomie_monitor::SystemHealthScore`] when resource telemetry is available.
    pub fn system_health_score(&self) -> Option<broomie_core::monitor::SystemHealthScore> {
        let res = self.resources.as_ref()?;
        let anomalies = self
            .agents
            .as_ref()
            .map(|a| a.zombie_count + a.orphan_count + a.runaway_count)
            .unwrap_or(0);
        Some(broomie_core::monitor::compute_health_score_with_hardware(
            res,
            anomalies,
            self.hardware_health.as_ref(),
        ))
    }

    /// Returns total unfiltered top-process sample count.
    pub fn top_processes_total_count(&self) -> usize {
        self.resources.as_ref().map_or(0, |r| r.top_processes.len())
    }

    /// Returns per-process network bandwidth rows filtered by the live search bar or `:port` query.
    pub fn filtered_bandwidth_processes(&self) -> Vec<&ProcessBandwidthEntry> {
        let Some(bw) = &self.process_bandwidth else {
            return Vec::new();
        };
        let q = self.search_input.value().trim().to_ascii_lowercase();
        let port_filter: Option<u16> = q
            .strip_prefix(':')
            .or_else(|| q.strip_prefix("port:"))
            .and_then(|s| s.trim().parse::<u16>().ok());

        bw.processes
            .iter()
            .filter(|p| {
                if let Some(port) = port_filter {
                    return p.top_hosts.iter().any(|h| h.remote_port == Some(port));
                }
                q.is_empty()
                    || p.process_name.to_ascii_lowercase().contains(&q)
                    || p.pid.to_string().contains(&q)
                    || p.top_hosts
                        .iter()
                        .any(|h| h.remote_host.to_ascii_lowercase().contains(&q))
            })
            .collect()
    }

    /// Returns `true` when `pid` or non-empty `name` is pinned (`★`).
    #[must_use]
    pub fn is_process_pinned(&self, pid: u32, name: &str) -> bool {
        self.pinned_pids.contains(&pid)
            || (!name.trim().is_empty() && self.pinned_process_names.contains(name.trim()))
    }

    /// Returns dev listening ports matching any active text/port filter.
    pub fn filtered_listening_ports(&self) -> Vec<&ListeningPortEntry> {
        let Some(snap) = self.socket_inspection.as_deref() else {
            return Vec::new();
        };
        let q = self.search_input.value().trim().to_ascii_lowercase();
        let port_q = q.strip_prefix(':').unwrap_or(&q);
        snap.listening_ports
            .iter()
            .filter(|lp| {
                q.is_empty()
                    || lp.port.to_string().contains(port_q)
                    || lp.process_name.to_ascii_lowercase().contains(&q)
                    || lp.bind_addr.to_ascii_lowercase().contains(&q)
                    || lp
                        .service
                        .as_ref()
                        .is_some_and(|svc| svc.to_ascii_lowercase().contains(&q))
            })
            .collect()
    }

    /// Returns socket connections filtered by `monitor_socket_state_filter` (`All | Listen | Established`) and search query.
    pub fn filtered_socket_connections(&self) -> Vec<&SocketConnectionRow> {
        let Some(snap) = self.socket_inspection.as_deref() else {
            return Vec::new();
        };
        let q = self.search_input.value().trim().to_ascii_lowercase();
        snap.connections
            .iter()
            .filter(|c| match self.monitor_socket_state_filter {
                1 => c.state.eq_ignore_ascii_case("LISTEN"),
                2 => c.state.eq_ignore_ascii_case("ESTABLISHED"),
                _ => true,
            })
            .filter(|c| {
                q.is_empty()
                    || c.process_name.to_ascii_lowercase().contains(&q)
                    || c.local_port.to_string().contains(&q)
                    || c.remote_port.is_some_and(|p| p.to_string().contains(&q))
                    || c.remote_addr
                        .as_ref()
                        .is_some_and(|r| r.to_ascii_lowercase().contains(&q))
            })
            .collect()
    }

    /// Returns whether a [`TopProcessEntry`] matches active `:port` / text search & quick filters.
    fn process_matches_active_filters(
        &self,
        p: &TopProcessEntry,
        query: &str,
        port_filter: Option<u16>,
    ) -> bool {
        if self.monitor_process_pinned_only && !self.is_process_pinned(p.pid, &p.name) {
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

    /// Returns grouped applications sorted by active [`ProcessSort`] & [`SortDirection`].
    pub fn filtered_aggregated_apps(&self) -> Vec<&AggregatedAppGroup> {
        let q = self.search_input.value().trim().to_ascii_lowercase();
        let port_filter: Option<u16> = q
            .strip_prefix(':')
            .or_else(|| q.strip_prefix("port:"))
            .and_then(|s| s.trim().parse::<u16>().ok());

        let mut groups: Vec<&AggregatedAppGroup> = self
            .aggregated_apps
            .iter()
            .filter(|g| self.monitor_include_bg_services || !g.is_background_service)
            .filter(|g| {
                if let Some(port) = port_filter {
                    return self.process_network.iter().any(|np| {
                        g.pids.contains(&np.pid)
                            && (np.local_ports.contains(&port)
                                || np.remote_endpoints.iter().any(|ep| {
                                    ep.rsplit(':').next().and_then(|s| s.parse::<u16>().ok())
                                        == Some(port)
                                }))
                    });
                }
                q.is_empty()
                    || g.display_name.to_ascii_lowercase().contains(&q)
                    || g.group_id.to_ascii_lowercase().contains(&q)
            })
            .collect();

        let asc = self.process_sort_dir == SortDirection::Asc;
        groups.sort_by(|a, b| {
            let ord = match self.process_sort {
                ProcessSort::Ram => a.total_memory_bytes.cmp(&b.total_memory_bytes),
                ProcessSort::Network => {
                    let na = a.total_net_rx_bytes_per_sec + a.total_net_tx_bytes_per_sec;
                    let nb = b.total_net_rx_bytes_per_sec + b.total_net_tx_bytes_per_sec;
                    na.cmp(&nb)
                }
                ProcessSort::Pid => a.pids.first().copied().cmp(&b.pids.first().copied()),
                ProcessSort::Name => a
                    .display_name
                    .to_ascii_lowercase()
                    .cmp(&b.display_name.to_ascii_lowercase()),
                ProcessSort::Cpu | ProcessSort::DiskWrite | ProcessSort::EnergyImpact => {
                    a.total_cpu_percent.total_cmp(&b.total_cpu_percent)
                }
            };
            let directed = if asc { ord } else { ord.reverse() };
            directed.then_with(|| a.group_id.cmp(&b.group_id))
        });
        groups
    }

    /// Returns top processes sorted by [`ProcessSort`] & [`SortDirection`] and filtered.
    pub fn filtered_top_processes(&self) -> Vec<&TopProcessEntry> {
        let Some(res) = &self.resources else {
            return Vec::new();
        };
        let q = self.search_input.value().trim().to_ascii_lowercase();
        let port_filter: Option<u16> = q
            .strip_prefix(':')
            .or_else(|| q.strip_prefix("port:"))
            .and_then(|s| s.trim().parse::<u16>().ok());

        let mut procs: Vec<&TopProcessEntry> = res
            .top_processes
            .iter()
            .filter(|p| self.process_matches_active_filters(p, &q, port_filter))
            .collect();
        let asc = self.process_sort_dir == SortDirection::Asc;
        procs.sort_by(|a, b| {
            let ord = match self.process_sort {
                ProcessSort::Cpu => a.cpu_percent.total_cmp(&b.cpu_percent),
                ProcessSort::Ram => a.mem_bytes.cmp(&b.mem_bytes),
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
                    da.total_cmp(&db)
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
                    ea.total_cmp(&eb)
                }
                ProcessSort::Network => {
                    let na = a.network_bytes_per_sec.unwrap_or(0.0);
                    let nb = b.network_bytes_per_sec.unwrap_or(0.0);
                    let na_c = if na.is_finite() { na } else { 0.0 };
                    let nb_c = if nb.is_finite() { nb } else { 0.0 };
                    na_c.total_cmp(&nb_c)
                }
                ProcessSort::Pid => a.pid.cmp(&b.pid),
                ProcessSort::Name => a
                    .name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase()),
            };
            let a_pinned = self.is_process_pinned(a.pid, &a.name);
            let b_pinned = self.is_process_pinned(b.pid, &b.name);
            let directed = if asc { ord } else { ord.reverse() };
            b_pinned
                .cmp(&a_pinned)
                .then(directed)
                .then_with(|| a.pid.cmp(&b.pid))
        });
        procs
    }

    /// Returns flattened collapsible process tree rows matching active filters & sort order.
    #[must_use]
    pub fn process_tree_rows(&self) -> Vec<ProcessTreeRow> {
        let Some(res) = &self.resources else {
            return Vec::new();
        };
        let q = self.search_input.value().trim().to_ascii_lowercase();
        let port_filter: Option<u16> = q
            .strip_prefix(':')
            .or_else(|| q.strip_prefix("port:"))
            .and_then(|s| s.trim().parse::<u16>().ok());

        let has_filter = port_filter.is_some()
            || !q.is_empty()
            || self.process_quick_filter != ProcessQuickFilter::All
            || self.monitor_process_pinned_only;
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
            .filter(|p| self.process_matches_active_filters(p, &q, port_filter))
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

    /// Returns a protection reason when `pid`/`name` must never be terminated from Monitor actions.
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

    /// Returns the currently highlighted process `(pid, name, exe_or_cwd)` across active view modes.
    #[must_use]
    pub fn selected_monitor_process_identity(&self) -> Option<(u32, String, Option<String>)> {
        if self.monitor_subview == super::MonitorSubView::Network && self.monitor_network_ports_view
        {
            let ports = self.filtered_listening_ports();
            let lp = ports.get(
                self.listening_ports_selected
                    .min(ports.len().saturating_sub(1)),
            )?;
            return Some((lp.pid, lp.process_name.clone(), None));
        }
        if self.monitor_app_groups_mode || self.process_view_mode == ProcessViewMode::GroupedApps {
            let apps = self.filtered_aggregated_apps();
            let grp = apps.get(
                self.aggregated_apps_selected
                    .min(apps.len().saturating_sub(1)),
            )?;
            let pid = grp.pids.first().copied()?;
            return Some((pid, grp.display_name.clone(), None));
        }
        if self.process_view_mode == ProcessViewMode::Tree {
            let rows = self.process_tree_rows();
            let row = rows.get(self.monitor_selected.min(rows.len().saturating_sub(1)))?;
            let path = self
                .selected_process_detail
                .as_ref()
                .filter(|d| d.pid == row.pid)
                .and_then(|d| {
                    d.exe_path
                        .as_ref()
                        .or(d.cwd.as_ref())
                        .map(|p| p.display().to_string())
                });
            return Some((row.pid, row.entry.name.clone(), path));
        }
        let procs = self.filtered_top_processes();
        let p = procs.get(self.monitor_selected.min(procs.len().saturating_sub(1)))?;
        let path = self
            .selected_process_detail
            .as_ref()
            .filter(|d| d.pid == p.pid)
            .and_then(|d| {
                d.exe_path
                    .as_ref()
                    .or(d.cwd.as_ref())
                    .map(|ep| ep.display().to_string())
            });
        Some((p.pid, p.name.clone(), path))
    }

    /// Derives a descriptive filename stem for a snapshot export file.
    pub fn monitor_export_path(
        &self,
        format: broomie_core::MonitorExportFormat,
    ) -> std::path::PathBuf {
        let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
        let ext = match format {
            broomie_core::MonitorExportFormat::Json => "json",
            broomie_core::MonitorExportFormat::Markdown => "md",
        };
        Path::new(&self.paths.data_dir)
            .join("exports")
            .join(format!("broomie-monitor-{ts}.{ext}"))
    }
}
