//! Stateful `rune` and `rune-kit` widget models hosted inside [`crate::GuiState`]
//! when the `rune-ui` feature is enabled.

use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use broomie_core::Language;
use broomie_core::analyzer::DiskTreeNode;
use broomie_core::recovery::{PreviewKind, PreviewPayload, VirtualTreeNode};
use rune::{Pixels, TextEdit, Tx};
use rune_kit::shell::PaneState;
use rune_kit::{TableState, ToastStack, TreeModel};
use zeroize::Zeroize;

use crate::app_icons::AppIconCache;
use crate::state::{GuiAction, GuiState, format_bytes_localized};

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
    fn cancel_task_slot(&mut self, _slot: crate::state::TaskSlot) {}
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

type GpuProcsCache = Mutex<Option<(u64, Arc<Vec<broomie_core::monitor::ProcessGpuUsage>>)>>;

/// Persistent `rune` / `rune-kit` UI widget states (`TreeModel`, `TextEdit`,
/// `PaneState`) kept cleanly separated from UI-framework-agnostic core state.
pub struct GuiWidgets {
    pub sidebar_pane: PaneState,
    pub inspector_pane: PaneState,
    pub apps_table: TableState,
    pub cleaner_table: TableState,
    pub processes_table: TableState,
    pub process_tree_table: TableState,
    pub gpu_procs_table: TableState,
    pub network_procs_table: TableState,
    pub dev_ports_table: TableState,
    pub socket_connections_table: TableState,
    pub pcap_packets_table: TableState,
    pub file_locksmith_table: TableState,
    pub large_files_table: TableState,
    pub recovery_trash_table: TableState,
    pub audit_table: TableState,
    pub disk_children_table: TableState,
    pub disk_hook_label_edit: TextEdit,
    pub disk_hook_template_edit: TextEdit,
    pub space_lens_query_edit: TextEdit,
    pub rclone_target_edit: TextEdit,
    pub large_search_edit: TextEdit,
    pub search_edit: TextEdit,
    pub apps_search_edit: TextEdit,
    pub orphan_search_edit: TextEdit,
    pub domain_search_edit: TextEdit,
    pub cloud_search_edit: TextEdit,
    pub palette_edit: TextEdit,
    pub password_edit: TextEdit,
    pub vt_api_key_edit: TextEdit,
    pub exclude_edit: TextEdit,
    pub whitelist_edit: TextEdit,
    pub recovery_trash_search_edit: TextEdit,
    pub recovery_cand_search_edit: TextEdit,
    pub recovery_hex_offset_edit: TextEdit,
    pub recovery_hex_search_edit: TextEdit,
    pub recovery_export_dest_edit: TextEdit,
    pub recovery_image_dest_edit: TextEdit,
    pub install_trace_app_edit: TextEdit,
    pub vault_protect_path_edit: TextEdit,
    pub mp4_broken_path_edit: TextEdit,
    pub mp4_reference_path_edit: TextEdit,
    pub mp4_output_path_edit: TextEdit,
    pub cleanerml_xml_edit: TextEdit,
    pub community_rule_filename_edit: TextEdit,
    pub community_rule_toml_edit: TextEdit,

    // Master-detail split ratios per view
    pub split_cleaner_ratio: f32,
    pub split_dev_ratio: f32,
    pub split_agents_ratio: f32,
    pub split_radar_ratio: f32,
    pub split_apps_ratio: f32,
    pub split_optimize_ratio: f32,
    pub split_logs_ratio: f32,
    pub split_recovery_ratio: f32,

    // Virtualized tree models, decoded thumbnail preview, & bounded app icon cache
    pub disk_tree_model: TreeModel<DiskTreeNodeData>,
    pub recovery_tree_model: TreeModel<RecoveryTreeNodeData>,
    pub recovery_tree_truncated: bool,
    pub recovery_tree_shown_nodes: usize,
    pub recovery_tree_shown_candidates: usize,
    pub recovery_preview_pixels: Option<(u64, Pixels)>,
    pub quick_look_pixels: Option<(PathBuf, Pixels)>,
    pub media_thumbnail_pixels: HashMap<PathBuf, Pixels>,
    pub media_thumbnail_pixels_lru: VecDeque<PathBuf>,
    pub app_icons: AppIconCache,
    pub gpu_procs_cache: GpuProcsCache,

    // Sonner-style collapsible toast stack machine & measured toast heights
    pub toast_stack: ToastStack<u64>,
    pub toast_heights: HashMap<u64, f32>,
}

impl Default for GuiWidgets {
    fn default() -> Self {
        Self {
            sidebar_pane: PaneState::new(228.0).range(188.0, 300.0),
            inspector_pane: PaneState::new(330.0).range(260.0, 460.0).collapsed(),
            apps_table: TableState::new(),
            cleaner_table: TableState::new(),
            processes_table: TableState::new(),
            process_tree_table: TableState::new(),
            gpu_procs_table: TableState::new(),
            network_procs_table: TableState::new(),
            dev_ports_table: TableState::new(),
            socket_connections_table: TableState::new(),
            pcap_packets_table: TableState::new(),
            file_locksmith_table: TableState::new(),
            large_files_table: TableState::new(),
            recovery_trash_table: TableState::new(),
            audit_table: TableState::new(),
            disk_children_table: TableState::new(),
            disk_hook_label_edit: TextEdit::default(),
            disk_hook_template_edit: TextEdit::default(),
            space_lens_query_edit: TextEdit::default(),
            rclone_target_edit: TextEdit::default(),
            large_search_edit: TextEdit::default(),
            search_edit: TextEdit::default(),
            apps_search_edit: TextEdit::default(),
            orphan_search_edit: TextEdit::default(),
            domain_search_edit: TextEdit::default(),
            cloud_search_edit: TextEdit::default(),
            palette_edit: TextEdit::default(),
            password_edit: TextEdit::default(),
            vt_api_key_edit: TextEdit::default(),
            exclude_edit: TextEdit::default(),
            whitelist_edit: TextEdit::default(),
            recovery_trash_search_edit: TextEdit::default(),
            recovery_cand_search_edit: TextEdit::default(),
            recovery_hex_offset_edit: TextEdit::default(),
            recovery_hex_search_edit: TextEdit::default(),
            recovery_export_dest_edit: TextEdit::default(),
            recovery_image_dest_edit: TextEdit::default(),
            install_trace_app_edit: TextEdit::default(),
            vault_protect_path_edit: TextEdit::default(),
            mp4_broken_path_edit: TextEdit::default(),
            mp4_reference_path_edit: TextEdit::default(),
            mp4_output_path_edit: TextEdit::default(),
            cleanerml_xml_edit: TextEdit::default(),
            community_rule_filename_edit: TextEdit::default(),
            community_rule_toml_edit: TextEdit::default(),
            split_cleaner_ratio: 0.58,
            split_dev_ratio: 0.58,
            split_agents_ratio: 0.54,
            split_radar_ratio: 0.58,
            split_apps_ratio: 0.56,
            split_optimize_ratio: 0.52,
            split_logs_ratio: 0.54,
            split_recovery_ratio: 0.52,
            disk_tree_model: TreeModel::new().key("disk-tree-model"),
            recovery_tree_model: TreeModel::new().key("recovery-tree-model"),
            recovery_tree_truncated: false,
            recovery_tree_shown_nodes: 0,
            recovery_tree_shown_candidates: 0,
            recovery_preview_pixels: None,
            quick_look_pixels: None,
            media_thumbnail_pixels: HashMap::new(),
            media_thumbnail_pixels_lru: VecDeque::new(),
            app_icons: AppIconCache::default(),
            gpu_procs_cache: Mutex::new(None),
            toast_stack: ToastStack::default(),
            toast_heights: HashMap::new(),
        }
    }
}

impl Clone for GuiWidgets {
    fn clone(&self) -> Self {
        Self {
            sidebar_pane: self.sidebar_pane,
            inspector_pane: self.inspector_pane,
            apps_table: TableState::new(),
            cleaner_table: TableState::new(),
            processes_table: TableState::new(),
            process_tree_table: TableState::new(),
            gpu_procs_table: TableState::new(),
            network_procs_table: TableState::new(),
            dev_ports_table: TableState::new(),
            socket_connections_table: TableState::new(),
            pcap_packets_table: TableState::new(),
            file_locksmith_table: TableState::new(),
            large_files_table: TableState::new(),
            recovery_trash_table: TableState::new(),
            audit_table: TableState::new(),
            disk_children_table: TableState::new(),
            disk_hook_label_edit: TextEdit::default(),
            disk_hook_template_edit: TextEdit::default(),
            space_lens_query_edit: self.space_lens_query_edit.clone(),
            rclone_target_edit: self.rclone_target_edit.clone(),
            large_search_edit: self.large_search_edit.clone(),
            search_edit: self.search_edit.clone(),
            apps_search_edit: self.apps_search_edit.clone(),
            orphan_search_edit: self.orphan_search_edit.clone(),
            domain_search_edit: self.domain_search_edit.clone(),
            cloud_search_edit: self.cloud_search_edit.clone(),
            palette_edit: self.palette_edit.clone(),
            password_edit: self.password_edit.clone(),
            vt_api_key_edit: self.vt_api_key_edit.clone(),
            exclude_edit: self.exclude_edit.clone(),
            whitelist_edit: self.whitelist_edit.clone(),
            recovery_trash_search_edit: self.recovery_trash_search_edit.clone(),
            recovery_cand_search_edit: self.recovery_cand_search_edit.clone(),
            recovery_hex_offset_edit: self.recovery_hex_offset_edit.clone(),
            recovery_hex_search_edit: self.recovery_hex_search_edit.clone(),
            recovery_export_dest_edit: self.recovery_export_dest_edit.clone(),
            recovery_image_dest_edit: self.recovery_image_dest_edit.clone(),
            install_trace_app_edit: self.install_trace_app_edit.clone(),
            vault_protect_path_edit: self.vault_protect_path_edit.clone(),
            mp4_broken_path_edit: self.mp4_broken_path_edit.clone(),
            mp4_reference_path_edit: self.mp4_reference_path_edit.clone(),
            mp4_output_path_edit: self.mp4_output_path_edit.clone(),
            cleanerml_xml_edit: self.cleanerml_xml_edit.clone(),
            community_rule_filename_edit: self.community_rule_filename_edit.clone(),
            community_rule_toml_edit: self.community_rule_toml_edit.clone(),
            split_cleaner_ratio: self.split_cleaner_ratio,
            split_dev_ratio: self.split_dev_ratio,
            split_agents_ratio: self.split_agents_ratio,
            split_radar_ratio: self.split_radar_ratio,
            split_apps_ratio: self.split_apps_ratio,
            split_optimize_ratio: self.split_optimize_ratio,
            split_logs_ratio: self.split_logs_ratio,
            split_recovery_ratio: self.split_recovery_ratio,
            disk_tree_model: TreeModel::new().key("disk-tree-model"),
            recovery_tree_model: TreeModel::new().key("recovery-tree-model"),
            recovery_tree_truncated: false,
            recovery_tree_shown_nodes: 0,
            recovery_tree_shown_candidates: 0,
            recovery_preview_pixels: self.recovery_preview_pixels.clone(),
            quick_look_pixels: self.quick_look_pixels.clone(),
            media_thumbnail_pixels: self.media_thumbnail_pixels.clone(),
            media_thumbnail_pixels_lru: self.media_thumbnail_pixels_lru.clone(),
            app_icons: self.app_icons.clone(),
            gpu_procs_cache: Mutex::new(self.gpu_procs_cache.lock().ok().and_then(|g| g.clone())),
            toast_stack: self.toast_stack.clone(),
            toast_heights: self.toast_heights.clone(),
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
        self.vt_api_key_edit.text.zeroize();
    }
}

impl GuiWidgets {
    /// Zeroizes and clears the elevation password editor buffer.
    pub fn clear_password(&mut self) {
        self.password_edit.text.zeroize();
        self.password_edit.clear();
    }

    /// Zeroizes and clears the VirusTotal API key editor buffer.
    pub fn clear_vt_api_key(&mut self) {
        self.vt_api_key_edit.text.zeroize();
        self.vt_api_key_edit.clear();
    }

    /// Rebuilds [`Self::disk_tree_model`] from a [`DiskTreeNode`] (capped for 60fps on 100k+ trees).
    pub fn sync_disk_tree(&mut self, lang: Language, root: &DiskTreeNode) {
        self.disk_tree_model.clear();
        let mut remaining = 1_500usize;
        insert_disk_tree_node(
            &mut self.disk_tree_model,
            lang,
            None,
            root,
            0,
            &mut remaining,
        );
        let root_id = root.path.to_string_lossy().into_owned();
        self.disk_tree_model.set_expanded(&root_id, true);
    }

    /// Promotes `path` to the most-recently-used position in the thumbnail pixel LRU queue.
    pub fn touch_media_thumbnail(&mut self, path: &std::path::Path) {
        if self.media_thumbnail_pixels.contains_key(path) {
            self.media_thumbnail_pixels_lru.retain(|p| p != path);
            self.media_thumbnail_pixels_lru
                .push_back(path.to_path_buf());
        }
    }

    /// Removes `path` from both [`Self::media_thumbnail_pixels`] and its LRU queue.
    pub fn remove_media_thumbnail(&mut self, path: &std::path::Path) {
        self.media_thumbnail_pixels.remove(path);
        self.media_thumbnail_pixels_lru.retain(|p| p != path);
    }

    /// Stores pre-decoded RGBA8 thumbnail pixels into [`Self::media_thumbnail_pixels`]
    /// using bounded 256-entry LRU eviction.
    pub fn insert_media_thumbnail_rgba(
        &mut self,
        path: &std::path::Path,
        width: u32,
        height: u32,
        rgba: Vec<u8>,
    ) {
        const MAX_THUMBNAILS: usize = 256;
        if width == 0 || height == 0 || rgba.is_empty() {
            return;
        }
        self.media_thumbnail_pixels_lru.retain(|p| p != path);
        self.media_thumbnail_pixels_lru
            .push_back(path.to_path_buf());
        self.media_thumbnail_pixels
            .insert(path.to_path_buf(), Pixels::from_rgba(width, height, rgba));
        while self.media_thumbnail_pixels.len() > MAX_THUMBNAILS {
            if let Some(evict_key) = self.media_thumbnail_pixels_lru.pop_front() {
                self.media_thumbnail_pixels.remove(&evict_key);
            } else {
                break;
            }
        }
    }

    /// Decodes a PNG media thumbnail payload into cached [`rune::Pixels`] (bounded cap 256).
    pub fn sync_media_thumbnail_pixels(&mut self, path: &std::path::Path, png_bytes: &[u8]) {
        if png_bytes.is_empty() {
            return;
        }
        if let Ok(img) = image::load_from_memory(png_bytes) {
            let rgba = img.to_rgba8();
            let (w, h) = rgba.dimensions();
            self.insert_media_thumbnail_rgba(path, w, h, rgba.into_raw());
        }
    }

    /// Clears any cached Quick Look image texture.
    pub fn clear_quick_look_pixels(&mut self) {
        self.quick_look_pixels = None;
    }

    /// Decodes a bounded (`<= 16 MiB`) local image file into [`Self::quick_look_pixels`] strictly read-only.
    pub fn sync_quick_look_image_from_path(&mut self, path: &std::path::Path) {
        const MAX_PREVIEW_BYTES: usize = 16 * 1024 * 1024;
        if self
            .quick_look_pixels
            .as_ref()
            .is_some_and(|(cached, _)| cached == path)
        {
            return;
        }
        self.quick_look_pixels = None;
        if let Some(cached_thumb) = self.media_thumbnail_pixels.get(path) {
            self.quick_look_pixels = Some((path.to_path_buf(), cached_thumb.clone()));
            return;
        }
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return;
        };
        if !meta.file_type().is_file()
            || broomie_core::platform::is_cloud_placeholder_metadata(&meta)
        {
            return;
        }
        let Ok(file) = std::fs::File::open(path) else {
            return;
        };
        let mut buf = Vec::new();
        if file
            .take((MAX_PREVIEW_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .is_err()
            || buf.len() > MAX_PREVIEW_BYTES
            || buf.is_empty()
        {
            return;
        }
        if let Ok(img) = image::load_from_memory(&buf) {
            let thumb = img.thumbnail(480, 360);
            let rgba = thumb.to_rgba8();
            let (w, h) = rgba.dimensions();
            if w > 0 && h > 0 {
                self.quick_look_pixels =
                    Some((path.to_path_buf(), Pixels::from_rgba(w, h, rgba.into_raw())));
            }
        }
    }

    /// Rebuilds [`Self::recovery_tree_model`] from a list of [`VirtualTreeNode`] roots
    /// (capped for 60fps on large deep-scan trees).
    pub fn sync_recovery_tree(&mut self, lang: Language, roots: &[VirtualTreeNode]) {
        self.recovery_tree_model.clear();
        let mut remaining = RECOVERY_TREE_MAX_NODES;
        let mut shown_candidates = 0usize;
        let mut truncated = roots.len() > RECOVERY_TREE_MAX_CHILDREN;
        for (idx, root) in roots.iter().take(RECOVERY_TREE_MAX_CHILDREN).enumerate() {
            if remaining == 0 {
                truncated = true;
                break;
            }
            let prefix = format!("r{idx}");
            insert_recovery_tree_node(
                &mut self.recovery_tree_model,
                lang,
                None,
                &prefix,
                root,
                0,
                &mut remaining,
                &mut shown_candidates,
                &mut truncated,
            );
            self.recovery_tree_model.set_expanded(&prefix, true);
        }
        self.recovery_tree_truncated = truncated;
        self.recovery_tree_shown_nodes = RECOVERY_TREE_MAX_NODES.saturating_sub(remaining);
        self.recovery_tree_shown_candidates = shown_candidates;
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

fn insert_disk_tree_node(
    model: &mut TreeModel<DiskTreeNodeData>,
    lang: Language,
    parent: Option<&str>,
    node: &DiskTreeNode,
    depth: usize,
    remaining: &mut usize,
) {
    if *remaining == 0 {
        return;
    }
    *remaining -= 1;
    let id = node.path.to_string_lossy().into_owned();
    let data = DiskTreeNodeData {
        label: node.name.clone(),
        size_label: format_bytes_localized(lang, node.size_bytes),
        path: node.path.clone(),
        size_bytes: node.size_bytes,
        is_dir: !node.children.is_empty(),
    };
    if node.children.is_empty() || depth >= 6 || *remaining == 0 {
        model.insert(parent, &id, data);
    } else {
        model.insert_branch(parent, &id, data);
        for child in node.children.iter().take(64) {
            if *remaining == 0 {
                break;
            }
            insert_disk_tree_node(model, lang, Some(&id), child, depth + 1, remaining);
        }
    }
}

const RECOVERY_TREE_MAX_NODES: usize = 1_500;
const RECOVERY_TREE_MAX_CHILDREN: usize = 64;

#[allow(clippy::too_many_arguments)]
fn insert_recovery_tree_node(
    model: &mut TreeModel<RecoveryTreeNodeData>,
    lang: Language,
    parent: Option<&str>,
    node_id: &str,
    node: &VirtualTreeNode,
    depth: usize,
    remaining: &mut usize,
    shown_candidates: &mut usize,
    truncated: &mut bool,
) {
    if *remaining == 0 {
        *truncated = true;
        return;
    }
    *remaining -= 1;
    if node.candidate_id.is_some() {
        *shown_candidates += 1;
    }
    let data = RecoveryTreeNodeData {
        label: node.name.clone(),
        virtual_path: node.virtual_path.clone(),
        size_label: format_bytes_localized(lang, node.size_bytes),
        is_dir: node.is_dir,
        candidate_id: node.candidate_id,
    };
    if node.children.is_empty() || depth >= 5 || *remaining == 0 {
        if !node.children.is_empty() {
            *truncated = true;
        }
        model.insert(parent, node_id, data);
    } else {
        if node.children.len() > RECOVERY_TREE_MAX_CHILDREN {
            *truncated = true;
        }
        model.insert_branch(parent, node_id, data);
        for (idx, child) in node
            .children
            .iter()
            .take(RECOVERY_TREE_MAX_CHILDREN)
            .enumerate()
        {
            if *remaining == 0 {
                *truncated = true;
                break;
            }
            let child_id = format!("{node_id}.{idx}");
            insert_recovery_tree_node(
                model,
                lang,
                Some(node_id),
                &child_id,
                child,
                depth + 1,
                remaining,
                shown_candidates,
                truncated,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_thumbnail_pixels_evicts_true_lru_entry() {
        let mut widgets = GuiWidgets::default();
        for i in 0..256u32 {
            widgets.insert_media_thumbnail_rgba(
                &PathBuf::from(format!("/tmp/thumb_{i}.png")),
                2,
                2,
                vec![255; 16],
            );
        }
        // Touch /tmp/thumb_0.png so /tmp/thumb_1.png becomes the least recently used entry.
        widgets.touch_media_thumbnail(std::path::Path::new("/tmp/thumb_0.png"));
        widgets.insert_media_thumbnail_rgba(
            std::path::Path::new("/tmp/thumb_256.png"),
            2,
            2,
            vec![255; 16],
        );
        assert_eq!(widgets.media_thumbnail_pixels.len(), 256);
        assert_eq!(widgets.media_thumbnail_pixels_lru.len(), 256);
        assert!(
            widgets
                .media_thumbnail_pixels
                .contains_key(std::path::Path::new("/tmp/thumb_0.png")),
            "recently touched entry must stay cached"
        );
        assert!(
            !widgets
                .media_thumbnail_pixels
                .contains_key(std::path::Path::new("/tmp/thumb_1.png")),
            "least recently used entry must be evicted"
        );
    }

    #[test]
    fn sync_recovery_tree_enforces_per_branch_cap_and_total_node_budget() {
        let mk_leaf = |name: String| VirtualTreeNode {
            name: name.clone(),
            virtual_path: format!("/{name}"),
            is_dir: false,
            size_bytes: 128,
            candidate_id: Some(1),
            children: Vec::new(),
        };

        // 1. Per-branch cap: a root with 100 direct children inserts at most 1 + 64 = 65 nodes.
        let wide_root = VirtualTreeNode {
            name: "wide".to_string(),
            virtual_path: "/wide".to_string(),
            is_dir: true,
            size_bytes: 12_800,
            candidate_id: None,
            children: (0..100).map(|i| mk_leaf(format!("f_{i}"))).collect(),
        };
        let mut model: TreeModel<RecoveryTreeNodeData> = TreeModel::new().key("test-wide");
        let mut remaining = RECOVERY_TREE_MAX_NODES;
        let mut wide_candidates = 0usize;
        let mut wide_truncated = false;
        insert_recovery_tree_node(
            &mut model,
            Language::En,
            None,
            "r0",
            &wide_root,
            0,
            &mut remaining,
            &mut wide_candidates,
            &mut wide_truncated,
        );
        assert_eq!(
            RECOVERY_TREE_MAX_NODES - remaining,
            1 + RECOVERY_TREE_MAX_CHILDREN,
            "single branch must cap children at RECOVERY_TREE_MAX_CHILDREN"
        );
        assert_eq!(
            wide_candidates, RECOVERY_TREE_MAX_CHILDREN,
            "candidate count must exclude directory nodes"
        );
        assert!(
            wide_truncated,
            "exceeding per-branch cap must mark recovery tree truncated"
        );

        // 2. Total node budget: 40 branches x 60 children (= 2,441 nodes) must stop at 1,500 total.
        let deep_root = VirtualTreeNode {
            name: "huge".to_string(),
            virtual_path: "/huge".to_string(),
            is_dir: true,
            size_bytes: 0,
            candidate_id: None,
            children: (0..40)
                .map(|b| VirtualTreeNode {
                    name: format!("dir_{b}"),
                    virtual_path: format!("/huge/dir_{b}"),
                    is_dir: true,
                    size_bytes: 0,
                    candidate_id: None,
                    children: (0..60).map(|i| mk_leaf(format!("d{b}_f{i}"))).collect(),
                })
                .collect(),
        };
        let mut budget_model: TreeModel<RecoveryTreeNodeData> = TreeModel::new().key("test-budget");
        let mut budget_remaining = RECOVERY_TREE_MAX_NODES;
        let mut budget_candidates = 0usize;
        let mut budget_truncated = false;
        insert_recovery_tree_node(
            &mut budget_model,
            Language::En,
            None,
            "r0",
            &deep_root,
            0,
            &mut budget_remaining,
            &mut budget_candidates,
            &mut budget_truncated,
        );
        assert_eq!(
            budget_remaining, 0,
            "total inserted nodes must exhaust and respect RECOVERY_TREE_MAX_NODES budget"
        );
        assert_eq!(budget_candidates, 1_474);
        assert!(
            budget_truncated,
            "exhausting total node budget must mark recovery tree truncated"
        );

        // 3. Small tree sets recovery_tree_truncated = false; 1-dir + 65-file and huge trees track candidates excluding dirs.
        let small_root = VirtualTreeNode {
            name: "small".to_string(),
            virtual_path: "/small".to_string(),
            is_dir: true,
            size_bytes: 256,
            candidate_id: None,
            children: vec![mk_leaf("a.jpg".to_string()), mk_leaf("b.jpg".to_string())],
        };
        let mut widgets = GuiWidgets::default();
        widgets.sync_recovery_tree(Language::En, &[small_root]);
        assert!(!widgets.recovery_tree_model.is_empty());
        assert!(!widgets.recovery_tree_truncated);
        assert_eq!(widgets.recovery_tree_shown_nodes, 3);
        assert_eq!(widgets.recovery_tree_shown_candidates, 2);

        let dir_65_files = VirtualTreeNode {
            name: "dir65".to_string(),
            virtual_path: "/dir65".to_string(),
            is_dir: true,
            size_bytes: 8_320,
            candidate_id: None,
            children: (0..65).map(|i| mk_leaf(format!("c_{i}"))).collect(),
        };
        widgets.sync_recovery_tree(Language::En, &[dir_65_files]);
        assert!(widgets.recovery_tree_truncated);
        assert_eq!(widgets.recovery_tree_shown_nodes, 65);
        assert_eq!(widgets.recovery_tree_shown_candidates, 64);

        widgets.sync_recovery_tree(Language::En, &[deep_root]);
        assert!(!widgets.recovery_tree_model.is_empty());
        assert!(widgets.recovery_tree_truncated);
        assert_eq!(widgets.recovery_tree_shown_nodes, RECOVERY_TREE_MAX_NODES);
        assert_eq!(widgets.recovery_tree_shown_candidates, 1_474);
    }
}
