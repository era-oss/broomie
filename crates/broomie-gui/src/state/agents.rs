use broomie_core::monitor::{AgentNode, AgentState};

use super::{GuiState, format_agent_role};

/// Flattened coding-agent row used for rendering the agent tree in a table or inspector list.
#[derive(Debug, Clone)]
pub struct FlatAgentRow {
    pub depth: usize,
    pub pid: u32,
    pub name: String,
    pub harness_id: String,
    pub role_label: String,
    pub state: AgentState,
    pub cpu_percent: f32,
    pub memory_bytes: u64,
    pub git_branch: Option<String>,
    pub listening_ports: Vec<u16>,
    pub reason: String,
}

impl GuiState {
    /// Flattens the current [`broomie_core::monitor::AgentTreeSnapshot`] into display rows
    /// preserving tree depth.
    pub fn flattened_agents(&self) -> Vec<FlatAgentRow> {
        let mut rows = Vec::new();
        if let Some(snapshot) = &self.agents {
            for root in &snapshot.roots {
                push_agent_rows(root, 0, &mut rows);
            }
        }
        rows
    }

    /// Returns flattened agent rows filtered by [`Self::agents_anomalies_only`] and
    /// [`Self::search_query`].
    pub fn filtered_flattened_agents(&self) -> Vec<FlatAgentRow> {
        let query = self.search_query.trim().to_ascii_lowercase();
        self.flattened_agents()
            .into_iter()
            .filter(|row| {
                if self.agents_anomalies_only && row.state == AgentState::Active {
                    return false;
                }
                if !query.is_empty() {
                    let hay = format!("{} {} {} {}", row.name, row.harness_id, row.pid, row.reason)
                        .to_ascii_lowercase();
                    if !hay.contains(&query) {
                        return false;
                    }
                }
                true
            })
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

fn push_agent_rows(node: &AgentNode, depth: usize, out: &mut Vec<FlatAgentRow>) {
    out.push(FlatAgentRow {
        depth,
        pid: node.pid,
        name: node.name.clone(),
        harness_id: node.harness_id.clone(),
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
