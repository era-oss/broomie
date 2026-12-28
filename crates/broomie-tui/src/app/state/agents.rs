use std::collections::HashSet;
use std::sync::Arc;

use broomie_core::monitor::AgentNode;
use broomie_core::storage::{
    AuditRecord, DirGrowthRecord, ProcessWriteSummary, SentinelEventRecord,
};
use broomie_core::{
    Language, ResolvedSupportedAgent, SupportedAgentsDirectory, UiMode,
    resolve_supported_coding_agents,
};
use tui_tree_widget::{TreeItem, TreeState};

use crate::i18n::tr;

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SupportedAgentsCacheKey {
    agents_stamp: (usize, usize, i64, usize),
    storage_stamp: (usize, usize, u64),
    scan_stamp: (usize, usize, u64),
    secret_stamp: (usize, usize, usize),
}

#[derive(Debug, Clone)]
pub(crate) struct SupportedAgentsCache {
    pub(crate) key: SupportedAgentsCacheKey,
    pub(crate) dir: Arc<SupportedAgentsDirectory>,
    #[cfg(test)]
    pub(crate) rebuilds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgentTreeItemsCacheKey {
    pub(crate) roots_ptr: usize,
    pub(crate) roots_len: usize,
    pub(crate) captured_nanos: i64,
    pub(crate) total_agents: usize,
    pub(crate) active_count: usize,
    pub(crate) zombie_count: usize,
    pub(crate) orphan_count: usize,
    pub(crate) runaway_count: usize,
    pub(crate) search_needle: String,
    pub(crate) language: Language,
    pub(crate) theme_kind: broomie_core::ThemeKind,
    pub(crate) no_color: bool,
}

#[derive(Debug)]
pub(crate) struct AgentTreeItemsCache {
    pub(crate) key: AgentTreeItemsCacheKey,
    pub(crate) items: Vec<TreeItem<'static, u32>>,
    #[cfg(test)]
    pub(crate) rebuilds: u64,
}

/// Active subview within Tab `[9] Agents`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AgentsSubView {
    #[default]
    Agents,
    UsageCost,
    McpSecurity,
    FlightRecorder,
    Proposals,
}

impl AgentsSubView {
    pub const ALL: [Self; 5] = [
        Self::Agents,
        Self::UsageCost,
        Self::McpSecurity,
        Self::FlightRecorder,
        Self::Proposals,
    ];

    pub const fn visible_in(self, mode: UiMode) -> bool {
        match mode {
            UiMode::Power => true,
            UiMode::Standard => matches!(self, Self::Agents | Self::UsageCost),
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
            Self::Agents => tr(lang, "tui_m.subview_agents"),
            Self::UsageCost => tr(lang, "tui_m.subview_usage_cost"),
            Self::McpSecurity => tr(lang, "tui_m.subview_mcp_security"),
            Self::FlightRecorder => tr(lang, "tui_m.subview_flight_recorder"),
            Self::Proposals => tr(lang, "tui_m.subview_proposals"),
        }
    }
}

/// Execution-mode filter on `Junk Radar -> Audit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuditModeFilter {
    #[default]
    All,
    DryRun,
    Live,
}

impl AuditModeFilter {
    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::DryRun,
            Self::DryRun => Self::Live,
            Self::Live => Self::All,
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::All => tr(lang, "tui.state.mode_all"),
            Self::DryRun => tr(lang, "tui.state.mode_dry_run"),
            Self::Live => tr(lang, "tui.state.mode_live"),
        }
    }
}

/// Outcome filter on `[7] Junk Radar -> Audit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuditOutcomeFilter {
    #[default]
    All,
    Succeeded,
    Skipped,
    Failed,
}

impl AuditOutcomeFilter {
    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::Succeeded,
            Self::Succeeded => Self::Skipped,
            Self::Skipped => Self::Failed,
            Self::Failed => Self::All,
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::All => tr(lang, "tui.state.outcome_all"),
            Self::Succeeded => tr(lang, "uninstaller.batch_status_succeeded"),
            Self::Skipped => tr(lang, "impact.skipped"),
            Self::Failed => tr(lang, "tui_m.status_failed"),
        }
    }
}

/// Active subview within Tab `[7] Junk Radar`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadarSubView {
    Writers,
    Growth,
    Audit,
    Sentinel,
}

/// Returns `true` if `node` or any of its descendants matches the lowercased filter `needle`.
pub(crate) fn agent_node_or_descendant_matches(node: &AgentNode, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let self_matches = node.name.to_ascii_lowercase().contains(needle)
        || node.harness_id.to_ascii_lowercase().contains(needle);
    self_matches
        || node
            .children
            .iter()
            .any(|child| agent_node_or_descendant_matches(child, needle))
}

pub(in crate::app) fn sync_agent_tree_open_state(
    tree_state: &mut TreeState<u32>,
    seen_paths: &mut HashSet<Vec<u32>>,
    roots: &[AgentNode],
) {
    fn collect_parent_paths(
        nodes: &[AgentNode],
        prefix: &[u32],
        live: &mut HashSet<Vec<u32>>,
        ordered: &mut Vec<Vec<u32>>,
    ) {
        for node in nodes {
            if !node.children.is_empty() {
                let mut path = prefix.to_vec();
                path.push(node.pid);
                if live.insert(path.clone()) {
                    ordered.push(path.clone());
                }
                collect_parent_paths(&node.children, &path, live, ordered);
            }
        }
    }

    let mut live_paths = HashSet::new();
    let mut ordered_paths = Vec::new();
    collect_parent_paths(roots, &[], &mut live_paths, &mut ordered_paths);
    seen_paths.retain(|p| live_paths.contains(p));
    for path in ordered_paths {
        if seen_paths.insert(path.clone()) {
            tree_state.open(path);
        }
    }
}

impl AppState {
    /// Returns the tree identifier path (`Vec<pid>`) and whether the currently highlighted
    /// agent node has visible children under the active filter.
    pub fn selected_agent_tree_path(&self) -> Option<(Vec<u32>, bool)> {
        fn collect<'a>(
            nodes: &'a [AgentNode],
            prefix: &[u32],
            needle: &str,
            opened: &HashSet<Vec<u32>>,
            seen: &HashSet<Vec<u32>>,
            out: &mut Vec<(Vec<u32>, &'a AgentNode)>,
        ) {
            for node in nodes {
                if !agent_node_or_descendant_matches(node, needle) {
                    continue;
                }
                let mut path = prefix.to_vec();
                path.push(node.pid);
                out.push((path.clone(), node));
                let is_expanded =
                    !needle.is_empty() || opened.contains(&path) || !seen.contains(&path);
                if is_expanded {
                    collect(&node.children, &path, needle, opened, seen, out);
                }
            }
        }
        let snap = self.agents.as_ref()?;
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let opened = self.agent_tree_state.opened();
        let mut all = Vec::new();
        collect(
            &snap.roots,
            &[],
            &needle,
            opened,
            &self.seen_agent_paths,
            &mut all,
        );
        all.get(self.agent_selected.min(all.len().saturating_sub(1)))
            .map(|(path, node)| {
                let has_visible_children = node
                    .children
                    .iter()
                    .any(|child| agent_node_or_descendant_matches(child, &needle));
                (path.clone(), has_visible_children)
            })
    }

    pub fn flattened_agents(&self) -> Vec<(usize, &AgentNode)> {
        fn push_node<'a>(
            out: &mut Vec<(usize, &'a AgentNode)>,
            depth: usize,
            prefix: &[u32],
            node: &'a AgentNode,
            needle: &str,
            opened: &HashSet<Vec<u32>>,
            seen: &HashSet<Vec<u32>>,
        ) {
            if !agent_node_or_descendant_matches(node, needle) {
                return;
            }
            let mut path = prefix.to_vec();
            path.push(node.pid);
            out.push((depth, node));
            let is_expanded = !needle.is_empty() || opened.contains(&path) || !seen.contains(&path);
            if is_expanded {
                for child in &node.children {
                    push_node(out, depth + 1, &path, child, needle, opened, seen);
                }
            }
        }
        let Some(snap) = &self.agents else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let opened = self.agent_tree_state.opened();
        let mut out = Vec::new();
        for root in &snap.roots {
            push_node(
                &mut out,
                0,
                &[],
                root,
                &needle,
                opened,
                &self.seen_agent_paths,
            );
        }
        out
    }

    pub fn agent_total_count(&self) -> usize {
        fn count_nodes(nodes: &[AgentNode]) -> usize {
            nodes.iter().map(|n| 1 + count_nodes(&n.children)).sum()
        }
        self.agents.as_ref().map_or(0, |s| count_nodes(&s.roots))
    }

    pub fn filtered_writers(&self) -> Vec<&ProcessWriteSummary> {
        let Some(report) = &self.junk_report else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .top_writers
            .iter()
            .filter(|w| {
                needle.is_empty()
                    || w.app_group.to_ascii_lowercase().contains(&needle)
                    || w.process_name.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    pub fn filtered_growth(&self) -> Vec<&DirGrowthRecord> {
        let Some(report) = &self.junk_report else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .dir_growth
            .iter()
            .filter(|g| {
                needle.is_empty()
                    || g.category.to_ascii_lowercase().contains(&needle)
                    || g.dir_path.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    pub fn filtered_audit_logs(&self) -> Vec<&AuditRecord> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.audit_logs
            .iter()
            .filter(|log| match self.audit_mode_filter {
                AuditModeFilter::All => true,
                AuditModeFilter::DryRun => log.deletion_mode.eq_ignore_ascii_case("DryRun"),
                AuditModeFilter::Live => !log.deletion_mode.eq_ignore_ascii_case("DryRun"),
            })
            .filter(|log| match self.audit_outcome_filter {
                AuditOutcomeFilter::All => true,
                AuditOutcomeFilter::Succeeded => !matches!(
                    log.outcome.to_ascii_lowercase().as_str(),
                    "skipped" | "failed" | "error"
                ),
                AuditOutcomeFilter::Skipped => log.outcome.eq_ignore_ascii_case("skipped"),
                AuditOutcomeFilter::Failed => matches!(
                    log.outcome.to_ascii_lowercase().as_str(),
                    "failed" | "error"
                ),
            })
            .filter(|log| {
                needle.is_empty()
                    || log.cleaner_id.to_ascii_lowercase().contains(&needle)
                    || log.outcome.to_ascii_lowercase().contains(&needle)
                    || log.path.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    pub fn filtered_sentinel_events(&self) -> Vec<&SentinelEventRecord> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.sentinel_events
            .iter()
            .filter(|ev| {
                needle.is_empty()
                    || ev.app_name.to_ascii_lowercase().contains(&needle)
                    || ev.trigger_path.to_ascii_lowercase().contains(&needle)
                    || ev.event_kind.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    fn supported_agents_cache_key(&self) -> SupportedAgentsCacheKey {
        let agents_stamp = self.agents.as_ref().map_or((0, 0, 0, 0), |a| {
            (
                a.roots.as_ptr() as usize,
                a.roots.len(),
                a.captured_at.timestamp_nanos_opt().unwrap_or(0),
                a.total_agents,
            )
        });
        let storage_stamp = self.agent_storage.as_ref().map_or((0, 0, 0), |s| {
            (s.entries.as_ptr() as usize, s.entries.len(), s.total_bytes)
        });
        let scan_stamp = self.scan_summary.as_ref().map_or((0, 0, 0), |s| {
            (s.items.as_ptr() as usize, s.items.len(), s.total_bytes)
        });
        let secret_stamp = self.secret_hygiene.as_ref().map_or((0, 0, 0), |s| {
            (
                s.findings.as_ptr() as usize,
                s.findings.len(),
                s.scanned_files,
            )
        });
        SupportedAgentsCacheKey {
            agents_stamp,
            storage_stamp,
            scan_stamp,
            secret_stamp,
        }
    }

    /// Returns cached [`SupportedAgentsDirectory`] resolved against live agent, storage, cleaner,
    /// and secret hygiene snapshots.
    pub fn resolved_supported_agents(&self) -> Arc<SupportedAgentsDirectory> {
        let key = self.supported_agents_cache_key();
        let mut cache = self.cached_supported_agents.borrow_mut();
        if let Some(existing) = cache.as_ref()
            && existing.key == key
        {
            return Arc::clone(&existing.dir);
        }
        let scan_items = self
            .scan_summary
            .as_ref()
            .map_or(&[][..], |s| s.items.as_slice());
        let dir = Arc::new(resolve_supported_coding_agents(
            self.agents.as_ref(),
            self.agent_storage.as_ref(),
            scan_items,
            self.secret_hygiene.as_ref(),
        ));
        #[cfg(test)]
        let rebuilds = cache.as_ref().map_or(0, |c| c.rebuilds).saturating_add(1);
        *cache = Some(SupportedAgentsCache {
            key,
            dir: Arc::clone(&dir),
            #[cfg(test)]
            rebuilds,
        });
        dir
    }

    /// Total number of supported coding agent definitions in the live catalog.
    pub fn supported_agent_catalog_total(&self) -> usize {
        self.resolved_supported_agents().total_supported
    }

    /// Number of supported coding agent catalog entries matching the active `/` search query.
    pub fn filtered_agent_catalog_len(&self) -> usize {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.resolved_supported_agents()
            .agents
            .iter()
            .filter(|a| {
                needle.is_empty()
                    || a.agent.display_name.to_ascii_lowercase().contains(&needle)
                    || a.agent.id.to_ascii_lowercase().contains(&needle)
            })
            .count()
    }

    /// Returns resolved supported coding agent catalog entries filtered by `/` search query.
    pub fn filtered_agent_catalog(&self) -> Vec<ResolvedSupportedAgent> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.resolved_supported_agents()
            .agents
            .iter()
            .filter(|a| {
                needle.is_empty()
                    || a.agent.display_name.to_ascii_lowercase().contains(&needle)
                    || a.agent.id.to_ascii_lowercase().contains(&needle)
            })
            .cloned()
            .collect()
    }
}
