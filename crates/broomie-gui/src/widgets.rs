//! Stateful `rune` and `rune-kit` widget models hosted inside [`crate::GuiState`]
//! when the `rune-ui` feature is enabled.

use std::path::PathBuf;

use broomie_core::analyzer::DiskTreeNode;
use broomie_core::monitor::{AgentNode, AgentTreeSnapshot};
use broomie_core::recovery::{PreviewKind, PreviewPayload, VirtualTreeNode};
use rune::{Pixels, TextEdit, Tx};
use rune_kit::shell::PaneState;
use rune_kit::{TableState, TreeModel};
use zeroize::Zeroize;

use crate::state::{FlatAgentRow, GuiAction, GuiState, format_agent_role, format_bytes};

/// Node payload stored inside [`GuiWidgets::disk_tree_model`].
#[derive(Debug, Clone)]
pub struct DiskTreeNodeData {
    pub label: String,
    pub size_label: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub is_dir: bool,
}

/// Node payload stored inside [`GuiWidgets::recovery_tree_model`].
#[derive(Debug, Clone)]
pub struct RecoveryTreeNodeData {
    pub label: String,
    pub virtual_path: String,
    pub size_label: String,
    pub is_dir: bool,
    pub candidate_id: Option<u64>,
}

/// Shared trait implemented by both [`GuiState`] (headless tests) and live `RuneAppState`.
pub trait GuiHost: Sized + 'static {
    fn gui(&self) -> &GuiState;
    fn gui_mut(&mut self) -> &mut GuiState;
    fn dispatch_action(&mut self, tx: &mut Tx, action: GuiAction);
}

impl GuiHost for GuiState {
    fn gui(&self) -> &GuiState {
        self
    }

    fn gui_mut(&mut self) -> &mut GuiState {
        self
    }

    fn dispatch_action(&mut self, tx: &mut Tx, action: GuiAction) {
        crate::app::dispatch_headless(self, tx, action);
    }
}

/// Persistent `rune` / `rune-kit` UI widget states (`TableState`, `TreeModel`, `TextEdit`,
/// `PaneState`) kept cleanly separated from UI-framework-agnostic core state.
pub struct GuiWidgets {
    pub sidebar_pane: PaneState,
    pub search_edit: TextEdit,
    pub palette_edit: TextEdit,
    pub password_edit: TextEdit,
    pub exclude_edit: TextEdit,
    pub whitelist_edit: TextEdit,
    pub recovery_trash_search_edit: TextEdit,
    pub recovery_cand_search_edit: TextEdit,
    pub recovery_hex_offset_edit: TextEdit,
    pub recovery_export_dest_edit: TextEdit,
    pub recovery_image_dest_edit: TextEdit,

    // Master-detail split ratios per view
    pub split_cleaner_ratio: f32,
    pub split_dev_ratio: f32,
    pub split_agents_ratio: f32,
    pub split_radar_ratio: f32,
    pub split_apps_ratio: f32,
    pub split_optimize_ratio: f32,
    pub split_logs_ratio: f32,
    pub split_recovery_ratio: f32,

    // Virtualized tables & tree models
    pub proc_table: TableState,
    pub net_table: TableState,
    pub apps_table: TableState,
    pub startup_table: TableState,
    pub audit_table: TableState,
    pub agents_tree_model: TreeModel<FlatAgentRow>,
    pub disk_tree_model: TreeModel<DiskTreeNodeData>,
    pub recovery_tree_model: TreeModel<RecoveryTreeNodeData>,
    pub recovery_preview_pixels: Option<(u64, Pixels)>,
}

impl Default for GuiWidgets {
    fn default() -> Self {
        Self {
            sidebar_pane: PaneState::new(236.0).range(190.0, 320.0),
            search_edit: TextEdit::default(),
            palette_edit: TextEdit::default(),
            password_edit: TextEdit::default(),
            exclude_edit: TextEdit::default(),
            whitelist_edit: TextEdit::default(),
            recovery_trash_search_edit: TextEdit::default(),
            recovery_cand_search_edit: TextEdit::default(),
            recovery_hex_offset_edit: TextEdit::default(),
            recovery_export_dest_edit: TextEdit::default(),
            recovery_image_dest_edit: TextEdit::default(),
            split_cleaner_ratio: 0.58,
            split_dev_ratio: 0.58,
            split_agents_ratio: 0.54,
            split_radar_ratio: 0.58,
            split_apps_ratio: 0.56,
            split_optimize_ratio: 0.52,
            split_logs_ratio: 0.54,
            split_recovery_ratio: 0.52,
            proc_table: TableState::new().key("monitor-proc-table"),
            net_table: TableState::new().key("monitor-net-table"),
            apps_table: TableState::new().key("apps-installed-table"),
            startup_table: TableState::new().key("apps-startup-table"),
            audit_table: TableState::new().key("radar-audit-table"),
            agents_tree_model: TreeModel::new().key("agents-tree-model"),
            disk_tree_model: TreeModel::new().key("disk-tree-model"),
            recovery_tree_model: TreeModel::new().key("recovery-tree-model"),
            recovery_preview_pixels: None,
        }
    }
}

impl Clone for GuiWidgets {
    fn clone(&self) -> Self {
        Self {
            sidebar_pane: self.sidebar_pane,
            search_edit: self.search_edit.clone(),
            palette_edit: self.palette_edit.clone(),
            password_edit: self.password_edit.clone(),
            exclude_edit: self.exclude_edit.clone(),
            whitelist_edit: self.whitelist_edit.clone(),
            recovery_trash_search_edit: self.recovery_trash_search_edit.clone(),
            recovery_cand_search_edit: self.recovery_cand_search_edit.clone(),
            recovery_hex_offset_edit: self.recovery_hex_offset_edit.clone(),
            recovery_export_dest_edit: self.recovery_export_dest_edit.clone(),
            recovery_image_dest_edit: self.recovery_image_dest_edit.clone(),
            split_cleaner_ratio: self.split_cleaner_ratio,
            split_dev_ratio: self.split_dev_ratio,
            split_agents_ratio: self.split_agents_ratio,
            split_radar_ratio: self.split_radar_ratio,
            split_apps_ratio: self.split_apps_ratio,
            split_optimize_ratio: self.split_optimize_ratio,
            split_logs_ratio: self.split_logs_ratio,
            split_recovery_ratio: self.split_recovery_ratio,
            proc_table: TableState::new().key("monitor-proc-table"),
            net_table: TableState::new().key("monitor-net-table"),
            apps_table: TableState::new().key("apps-installed-table"),
            startup_table: TableState::new().key("apps-startup-table"),
            audit_table: TableState::new().key("radar-audit-table"),
            agents_tree_model: TreeModel::new().key("agents-tree-model"),
            disk_tree_model: TreeModel::new().key("disk-tree-model"),
            recovery_tree_model: TreeModel::new().key("recovery-tree-model"),
            recovery_preview_pixels: self.recovery_preview_pixels.clone(),
        }
    }
}

impl std::fmt::Debug for GuiWidgets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuiWidgets")
            .field("sidebar_width", &self.sidebar_pane.width())
            .finish()
    }
}

impl Drop for GuiWidgets {
    fn drop(&mut self) {
        self.password_edit.text.zeroize();
    }
}

impl GuiWidgets {
    /// Zeroizes and clears the elevation password editor buffer.
    pub fn clear_password(&mut self) {
        self.password_edit.text.zeroize();
        self.password_edit.clear();
    }

    /// Rebuilds [`Self::agents_tree_model`] from an [`AgentTreeSnapshot`].
    pub fn sync_agents_tree(&mut self, snapshot: &AgentTreeSnapshot) {
        self.agents_tree_model.clear();
        for root in &snapshot.roots {
            insert_agent_tree_node(&mut self.agents_tree_model, None, root, 0);
        }
        self.agents_tree_model.expand_all();
    }

    /// Rebuilds [`Self::disk_tree_model`] from a [`DiskTreeNode`].
    pub fn sync_disk_tree(&mut self, root: &DiskTreeNode) {
        self.disk_tree_model.clear();
        insert_disk_tree_node(&mut self.disk_tree_model, None, root, 0);
        let root_id = root.path.to_string_lossy().into_owned();
        self.disk_tree_model.set_expanded(&root_id, true);
    }

    /// Rebuilds [`Self::recovery_tree_model`] from a list of [`VirtualTreeNode`] roots.
    pub fn sync_recovery_tree(&mut self, roots: &[VirtualTreeNode]) {
        self.recovery_tree_model.clear();
        for (idx, root) in roots.iter().enumerate() {
            let prefix = format!("r{idx}");
            insert_recovery_tree_node(&mut self.recovery_tree_model, None, &prefix, root, 0);
            self.recovery_tree_model.set_expanded(&prefix, true);
        }
    }

    /// Decodes a PNG thumbnail preview payload into cached [`rune::Pixels`].
    pub fn sync_recovery_preview_pixels(&mut self, preview: &PreviewPayload) {
        if preview.kind != PreviewKind::ImageThumbnailPng || preview.data.is_empty() {
            self.recovery_preview_pixels = None;
            return;
        }
        let decoded = image::load_from_memory(&preview.data).ok().map(|img| {
            let rgba = img.to_rgba8();
            let (w, h) = rgba.dimensions();
            Pixels::from_rgba(w, h, rgba.into_raw())
        });
        self.recovery_preview_pixels = decoded.map(|px| (preview.candidate_id, px));
    }
}

fn insert_agent_tree_node(
    model: &mut TreeModel<FlatAgentRow>,
    parent: Option<&str>,
    node: &AgentNode,
    depth: usize,
) {
    let id = node.pid.to_string();
    let row = FlatAgentRow {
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
    };
    if node.children.is_empty() {
        model.insert(parent, &id, row);
    } else {
        model.insert_branch(parent, &id, row);
        for child in &node.children {
            insert_agent_tree_node(model, Some(&id), child, depth + 1);
        }
    }
}

fn insert_disk_tree_node(
    model: &mut TreeModel<DiskTreeNodeData>,
    parent: Option<&str>,
    node: &DiskTreeNode,
    depth: usize,
) {
    let id = node.path.to_string_lossy().into_owned();
    let data = DiskTreeNodeData {
        label: node.name.clone(),
        size_label: format_bytes(node.size_bytes),
        path: node.path.clone(),
        size_bytes: node.size_bytes,
        is_dir: !node.children.is_empty(),
    };
    if node.children.is_empty() || depth >= 3 {
        model.insert(parent, &id, data);
    } else {
        model.insert_branch(parent, &id, data);
        for child in &node.children {
            insert_disk_tree_node(model, Some(&id), child, depth + 1);
        }
    }
}

fn insert_recovery_tree_node(
    model: &mut TreeModel<RecoveryTreeNodeData>,
    parent: Option<&str>,
    node_id: &str,
    node: &VirtualTreeNode,
    depth: usize,
) {
    let data = RecoveryTreeNodeData {
        label: node.name.clone(),
        virtual_path: node.virtual_path.clone(),
        size_label: format_bytes(node.size_bytes),
        is_dir: node.is_dir,
        candidate_id: node.candidate_id,
    };
    if node.children.is_empty() || depth >= 5 {
        model.insert(parent, node_id, data);
    } else {
        model.insert_branch(parent, node_id, data);
        for (idx, child) in node.children.iter().enumerate() {
            let child_id = format!("{node_id}.{idx}");
            insert_recovery_tree_node(model, Some(node_id), &child_id, child, depth + 1);
        }
    }
}
