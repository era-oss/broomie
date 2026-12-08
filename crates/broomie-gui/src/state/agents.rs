use broomie_core::monitor::{AgentNode, AgentRole, AgentState};

use super::{GuiState, format_agent_role};

/// Sub-tabs within the Coding Agents workspace (AI Command Center 2.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AgentsSubView {
    #[default]
    LiveTree,
    UsageCost,
    McpSecurity,
    FlightRecorder,
    Proposals,
}

impl AgentsSubView {
    pub const ALL: [Self; 5] = [
        Self::LiveTree,
        Self::UsageCost,
        Self::McpSecurity,
        Self::FlightRecorder,
        Self::Proposals,
    ];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::LiveTree => "agents.tab_live_tree",
            Self::UsageCost => "agents.tab_usage_cost",
            Self::McpSecurity => "agents.tab_mcp_security",
            Self::FlightRecorder => "agents.tab_flight_recorder",
            Self::Proposals => "agents.tab_proposals",
        }
    }

    #[must_use]
    pub const fn is_power_only(self) -> bool {
        matches!(
            self,
            Self::McpSecurity | Self::FlightRecorder | Self::Proposals
        )
    }

    #[must_use]
    pub const fn visible_in(self, mode: super::GuiUiMode) -> bool {
        !self.is_power_only() || mode.is_power()
    }
}

/// Flattened coding-agent row used for rendering the agent tree in a table or inspector list.
#[derive(Debug, Clone)]
pub struct FlatAgentRow {
    pub depth: usize,
    pub pid: u32,
    pub name: String,
    pub harness_id: String,
    pub role: AgentRole,
    pub role_label: String,
    pub state: AgentState,
    pub cpu_percent: f32,
    pub memory_bytes: u64,
    pub git_branch: Option<String>,
    pub listening_ports: Vec<u16>,
    pub reason: String,
}

impl GuiState {
    /// Rebuilds cached flattened and filtered agent rows from [`Self::agents`].
    pub fn rebuild_agent_cache(&mut self) {
        self.cached_flattened_agents.clear();
        if let Some(snapshot) = &self.agents {
            for root in &snapshot.roots {
                push_agent_rows(root, 0, &mut self.cached_flattened_agents);
            }
        }
        self.rebuild_filtered_agent_cache();
    }

    /// Rebuilds [`Self::cached_filtered_agent_indices`] from [`Self::cached_flattened_agents`]
    /// using [`Self::agents_anomalies_only`] and [`Self::search_query`].
    pub fn rebuild_filtered_agent_cache(&mut self) {
        self.cached_filtered_agent_indices.clear();
        let query = self.search_query.trim().to_ascii_lowercase();
        for (idx, row) in self.cached_flattened_agents.iter().enumerate() {
            if matches_agent_filter(row, self.agents_anomalies_only, &query) {
                self.cached_filtered_agent_indices.push(idx);
            }
        }
    }

    /// Flattens the current [`broomie_core::monitor::AgentTreeSnapshot`] into display rows
    /// preserving tree depth.
    pub fn flattened_agents(&self) -> Vec<FlatAgentRow> {
        if !self.cached_flattened_agents.is_empty() || self.agents.is_none() {
            return self.cached_flattened_agents.clone();
        }
        let mut rows = Vec::new();
        if let Some(snapshot) = &self.agents {
            for root in &snapshot.roots {
                push_agent_rows(root, 0, &mut rows);
            }
        }
        rows
    }

    /// Returns cached references to flattened agent rows filtered by
    /// [`Self::agents_anomalies_only`] and [`Self::search_query`] without cloning rows.
    pub fn filtered_agent_rows(&self) -> Vec<&FlatAgentRow> {
        self.cached_filtered_agent_indices
            .iter()
            .filter_map(|&idx| self.cached_flattened_agents.get(idx))
            .collect()
    }

    /// Returns flattened agent rows filtered by [`Self::agents_anomalies_only`] and
    /// [`Self::search_query`].
    pub fn filtered_flattened_agents(&self) -> Vec<FlatAgentRow> {
        if !self.cached_flattened_agents.is_empty() || self.agents.is_none() {
            return self.filtered_agent_rows().into_iter().cloned().collect();
        }
        let query = self.search_query.trim().to_ascii_lowercase();
        self.flattened_agents()
            .into_iter()
            .filter(|row| matches_agent_filter(row, self.agents_anomalies_only, &query))
            .collect()
    }

    /// Returns the full [`AgentNode`] matching [`Self::selected_agent_pid`] (or the first root).
    pub fn selected_agent_node(&self) -> Option<&AgentNode> {
        let snapshot = self.agents.as_ref()?;
        if let Some(pid) = self.selected_agent_pid
            && let Some(found) = find_agent_node(&snapshot.roots, pid)
        {
            return Some(found);
        }
        snapshot.roots.first()
    }
}

fn matches_agent_filter(row: &FlatAgentRow, anomalies_only: bool, query: &str) -> bool {
    if anomalies_only && row.state == AgentState::Active {
        return false;
    }
    if !query.is_empty() {
        let hay = format!("{} {} {} {}", row.name, row.harness_id, row.pid, row.reason)
            .to_ascii_lowercase();
        if !hay.contains(query) {
            return false;
        }
    }
    true
}

fn push_agent_rows(node: &AgentNode, depth: usize, out: &mut Vec<FlatAgentRow>) {
    out.push(FlatAgentRow {
        depth,
        pid: node.pid,
        name: node.name.clone(),
        harness_id: node.harness_id.clone(),
        role: node.role,
        role_label: format_agent_role(node.role).to_string(),
        state: node.state,
        cpu_percent: node.cpu_percent,
        memory_bytes: node.memory_bytes,
        git_branch: node.git_branch.clone(),
        listening_ports: node.listening_ports.clone(),
        reason: node.reason.clone(),
    });
    for child in &node.children {
        push_agent_rows(child, depth + 1, out);
    }
}

fn find_agent_node(nodes: &[AgentNode], pid: u32) -> Option<&AgentNode> {
    for node in nodes {
        if node.pid == pid {
            return Some(node);
        }
        if let Some(found) = find_agent_node(&node.children, pid) {
            return Some(found);
        }
    }
    None
}
