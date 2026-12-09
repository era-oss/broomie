use broomie_core::monitor::{
    AggregatedAppGroup, ProcessBandwidthEntry, SystemHealthScore, TopProcessEntry,
    compute_health_score_with_hardware,
};
use broomie_core::{Language, UiMode};

use crate::i18n::tr;

use super::*;

/// Sort column for Monitor -> Top Processes (`o` cycles).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProcessSort {
    #[default]
    Cpu,
    Memory,
    Pid,
}

/// Active subview within Tab `[7] Monitor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MonitorSubView {
    #[default]
    Overview,
    Bandwidth,
    Sensors,
    Boot,
    NetworkIntel,
    TriggersLocks,
    JunkRadar,
}

impl MonitorSubView {
    pub const ALL: [Self; 7] = [
        Self::Overview,
        Self::Bandwidth,
        Self::Sensors,
        Self::Boot,
        Self::NetworkIntel,
        Self::TriggersLocks,
        Self::JunkRadar,
    ];

    pub const fn visible_in(self, mode: UiMode) -> bool {
        match mode {
            UiMode::Power => true,
            UiMode::Standard => matches!(self, Self::Overview | Self::Bandwidth | Self::Sensors),
        }
    }

    pub fn visible_list(mode: UiMode) -> Vec<Self> {
        Self::ALL
            .iter()
            .copied()
            .filter(|v| v.visible_in(mode))
            .collect()
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Overview => tr(lang, "tui_m.subview_overview"),
            Self::Bandwidth => tr(lang, "tui_m.subview_bandwidth"),
            Self::Sensors => tr(lang, "tui_m.subview_sensors"),
            Self::Boot => tr(lang, "tui_m.subview_boot"),
            Self::NetworkIntel => tr(lang, "tui_m.subview_net_intel"),
            Self::TriggersLocks => tr(lang, "tui_m.subview_triggers_locks"),
            Self::JunkRadar => tr(lang, "tui_m.subview_junk_radar"),
        }
    }
}

pub(in crate::app) fn push_bounded(buf: &mut Vec<u64>, val: u64, cap: usize) {
    if buf.len() >= cap {
        buf.remove(0);
    }
    buf.push(val);
}

/// Parses `:443` or `port:443` filter queries into a TCP/UDP port number.
pub fn parse_port_filter_query(raw: &str) -> Option<u16> {
    let trimmed = raw.trim();
    let num_str = trimmed
        .strip_prefix(':')
        .or_else(|| trimmed.strip_prefix("port:"))?;
    let port = num_str.trim().parse::<u16>().ok()?;
    (port > 0).then_some(port)
}

impl AppState {
    /// Returns live process bandwidth rows matching the active inline search query.
    pub fn filtered_bandwidth_processes(&self) -> Vec<&ProcessBandwidthEntry> {
        let Some(snap) = &self.process_bandwidth else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let port_filter = parse_port_filter_query(&needle);
        snap.processes
            .iter()
            .filter(|p| {
                if let Some(port) = port_filter {
                    return p.top_hosts.iter().any(|h| h.remote_port == Some(port))
                        || self.pid_matches_port_filter(p.pid, port);
                }
                needle.is_empty()
                    || p.process_name.to_ascii_lowercase().contains(&needle)
                    || p.pid.to_string().contains(&needle)
                    || p.top_hosts
                        .iter()
                        .any(|h| h.remote_host.to_ascii_lowercase().contains(&needle))
            })
            .collect()
    }

    /// Computes the composite 0–100 [`SystemHealthScore`] whenever resource telemetry is available.
    pub fn system_health_score(&self) -> Option<SystemHealthScore> {
        let res = self.resources.as_ref()?;
        let anomalies = self
            .agents
            .as_ref()
            .map(|a| a.zombie_count + a.orphan_count + a.runaway_count)
            .unwrap_or(0);
        Some(compute_health_score_with_hardware(
            res,
            anomalies,
            self.hardware_health.as_ref(),
        ))
    }

    pub fn pid_matches_port_filter(&self, pid: u32, port: u16) -> bool {
        let suffix = format!(":{port}");
        if self.process_network.iter().any(|s| {
            s.pid == pid
                && (s.local_ports.contains(&port)
                    || s.remote_endpoints.iter().any(|e| e.ends_with(&suffix)))
        }) {
            return true;
        }
        if let Some(bw) = &self.process_bandwidth {
            return bw
                .processes
                .iter()
                .any(|p| p.pid == pid && p.top_hosts.iter().any(|h| h.remote_port == Some(port)));
        }
        false
    }

    pub fn filtered_aggregated_apps(&self) -> Vec<&AggregatedAppGroup> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let port_filter = parse_port_filter_query(&needle);
        let mut groups: Vec<&AggregatedAppGroup> = self
            .aggregated_apps
            .iter()
            .filter(|g| self.monitor_include_bg_services || !g.is_background_service)
            .filter(|g| {
                if let Some(port) = port_filter {
                    return g
                        .pids
                        .iter()
                        .any(|&pid| self.pid_matches_port_filter(pid, port));
                }
                needle.is_empty()
                    || g.display_name.to_ascii_lowercase().contains(&needle)
                    || g.group_id.to_ascii_lowercase().contains(&needle)
                    || g.pids.iter().any(|p| p.to_string().contains(&needle))
            })
            .collect();
        match self.process_sort {
            ProcessSort::Cpu => groups.sort_by(|a, b| {
                b.total_cpu_percent
                    .total_cmp(&a.total_cpu_percent)
                    .then_with(|| a.group_id.cmp(&b.group_id))
            }),
            ProcessSort::Memory => groups.sort_by(|a, b| {
                b.total_memory_bytes
                    .cmp(&a.total_memory_bytes)
                    .then_with(|| a.group_id.cmp(&b.group_id))
            }),
            ProcessSort::Pid => {
                groups.sort_by_key(|g| g.pids.first().copied().unwrap_or(u32::MAX));
            }
        }
        groups
    }

    pub fn filtered_top_processes(&self) -> Vec<&TopProcessEntry> {
        let Some(res) = &self.resources else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let port_filter = parse_port_filter_query(&needle);
        let mut procs: Vec<&TopProcessEntry> = res
            .top_processes
            .iter()
            .filter(|p| {
                if let Some(port) = port_filter {
                    return self.pid_matches_port_filter(p.pid, port);
                }
                needle.is_empty()
                    || p.name.to_ascii_lowercase().contains(&needle)
                    || p.pid.to_string().contains(&needle)
            })
            .collect();
        match self.process_sort {
            ProcessSort::Cpu => procs.sort_by(|a, b| {
                b.cpu_percent
                    .total_cmp(&a.cpu_percent)
                    .then_with(|| a.pid.cmp(&b.pid))
            }),
            ProcessSort::Memory => procs.sort_by(|a, b| {
                b.mem_bytes
                    .cmp(&a.mem_bytes)
                    .then_with(|| a.pid.cmp(&b.pid))
            }),
            ProcessSort::Pid => procs.sort_by_key(|p| p.pid),
        }
        procs
    }

    pub fn top_processes_total_count(&self) -> usize {
        self.resources.as_ref().map_or(0, |r| r.top_processes.len())
    }
}
