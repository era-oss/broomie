use std::collections::HashSet;

use broomie_core::monitor::AgentNode;
use broomie_core::storage::{
    AuditRecord, DirGrowthRecord, ProcessWriteSummary, SentinelEventRecord,
};
use broomie_core::{Language, ResolvedSupportedAgent, UiMode, resolve_supported_coding_agents};
use tui_tree_widget::TreeState;

use crate::i18n::tr;

use super::*;

/// Active subview within Tab `[8] Agents`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AgentsSubView {
    #[default]
    Agents,
    UsageCost,
    McpSecurity,
    FlightRecorder,
    Proposals,
    JunkRadar,
}

impl AgentsSubView {
    pub const ALL: [Self; 6] = [
        Self::Agents,
        Self::UsageCost,
        Self::McpSecurity,
        Self::FlightRecorder,
        Self::Proposals,
        Self::JunkRadar,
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
            Self::JunkRadar => tr(lang, "tui_m.subview_junk_radar"),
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

    /// Total number of supported coding agent definitions in the live catalog.
    pub fn supported_agent_catalog_total(&self) -> usize {
        let scan_items = self
            .scan_summary
            .as_ref()
            .map_or(&[][..], |s| s.items.as_slice());
        resolve_supported_coding_agents(
            self.agents.as_ref(),
            self.agent_storage.as_ref(),
            scan_items,
            self.secret_hygiene.as_ref(),
        )
        .total_supported
    }

    /// Returns resolved supported coding agent catalog entries filtered by `/` search query.
    pub fn filtered_agent_catalog(&self) -> Vec<ResolvedSupportedAgent> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let scan_items = self
            .scan_summary
            .as_ref()
            .map_or(&[][..], |s| s.items.as_slice());
        resolve_supported_coding_agents(
            self.agents.as_ref(),
            self.agent_storage.as_ref(),
            scan_items,
            self.secret_hygiene.as_ref(),
        )
        .agents
        .into_iter()
        .filter(|a| {
            needle.is_empty()
                || a.agent.display_name.to_ascii_lowercase().contains(&needle)
                || a.agent.id.to_ascii_lowercase().contains(&needle)
        })
        .collect()
    }
}
