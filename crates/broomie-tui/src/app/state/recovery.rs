use std::collections::HashSet;
use std::time::Instant;

use broomie_core::recovery::{
    DestinationCheck, LostPartitionCandidate, MediaCategory, Recoverability, RecoveryCandidate,
    ScanCategories, TrashItem, VirtualTreeNode,
};
use broomie_core::storage::{QuarantineEntryRecord, VaultEntryRecord};
use broomie_core::{CoreCommand, DeletionMode, Language, UiMode};

use crate::components::widgets::format_bytes_for;
use crate::i18n::{tr, tr_fmt, tr_plural_fmt};

use super::*;

/// Interactive confirmation state for `[E]` / `[X]` `RecoveryEmptyTrash` modals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EmptyTrashConfirmState {
    pub acknowledged: bool,
    pub scanning: bool,
    pub dry_run: bool,
}

/// Recoverability filter on `[R] Recovery -> DeepScan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecoverabilityFilter {
    #[default]
    All,
    HighOnly,
    PartialOrHigher,
}

impl RecoverabilityFilter {
    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::HighOnly,
            Self::HighOnly => Self::PartialOrHigher,
            Self::PartialOrHigher => Self::All,
        }
    }

    pub fn matches(self, r: Recoverability) -> bool {
        match self {
            Self::All => true,
            Self::HighOnly => matches!(r, Recoverability::High),
            Self::PartialOrHigher => {
                matches!(r, Recoverability::High | Recoverability::Partial { .. })
            }
        }
    }

    pub fn as_core_str(self) -> Option<String> {
        match self {
            Self::All => None,
            Self::HighOnly => Some("high".to_string()),
            Self::PartialOrHigher => Some("partial".to_string()),
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::All => tr(lang, "tui.state.recov_all"),
            Self::HighOnly => tr(lang, "tui.state.high_only"),
            Self::PartialOrHigher => tr(lang, "tui.state.high_partial"),
        }
    }
}

/// Live 5-second Trash Undo banner shown in the footer after moving items to Trash.
#[derive(Debug, Clone)]
pub struct TrashUndoBanner {
    pub session_id: String,
    pub item_ids: Vec<String>,
    pub count: usize,
    pub freed_bytes: u64,
    pub expires_at: Instant,
}

/// Flattened row inside `Recovery -> DeepScan` Virtual Tree mode.
#[derive(Debug, Clone)]
pub struct RecoveryVirtualTreeRow {
    pub virtual_path: String,
    pub name: String,
    pub depth: usize,
    pub is_dir: bool,
    pub expanded: bool,
    pub child_count: usize,
    pub size_bytes: u64,
    pub candidate_id: Option<u64>,
}

/// Active subview within Tab `[7] / [R] Recovery`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoverySubView {
    TrashUndo,
    Vault,
    Snapshots,
    Quarantine,
    DeepScan,
    SessionsImaging,
    Partitions,
}

impl RecoverySubView {
    pub const ALL: [Self; 7] = [
        Self::TrashUndo,
        Self::Vault,
        Self::Snapshots,
        Self::Quarantine,
        Self::DeepScan,
        Self::SessionsImaging,
        Self::Partitions,
    ];

    pub const fn visible_in(self, mode: UiMode) -> bool {
        match mode {
            UiMode::Power => true,
            UiMode::Standard => matches!(self, Self::TrashUndo | Self::Vault | Self::Snapshots),
        }
    }

    pub fn visible_list(mode: UiMode) -> Vec<Self> {
        Self::ALL
            .iter()
            .copied()
            .filter(|v| v.visible_in(mode))
            .collect()
    }
}

/// Sanitizes a drive ID into a cross-platform filename stem for `.img` outputs.
pub fn sanitize_drive_image_stem(drive_id: &str) -> String {
    let mut out = String::with_capacity(drive_id.len());
    let mut prev_underscore = false;
    for ch in drive_id.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            if ch == '_' {
                if !prev_underscore && !out.is_empty() {
                    out.push('_');
                    prev_underscore = true;
                }
            } else {
                out.push(ch);
                prev_underscore = false;
            }
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "drive".to_string()
    } else {
        out
    }
}

/// Maps a recovery candidate `kind` string into its [`MediaCategory`].
pub fn media_category_from_label(kind: &str) -> MediaCategory {
    let lower = kind.to_ascii_lowercase();
    if lower.contains("image") || lower.contains("photo") || lower.contains("raw") {
        MediaCategory::Image
    } else if lower.contains("video") || lower.contains("movie") {
        MediaCategory::Video
    } else if lower.contains("audio") || lower.contains("sound") || lower.contains("music") {
        MediaCategory::Audio
    } else if lower.contains("archive") || lower.contains("zip") || lower.contains("compressed") {
        MediaCategory::Archive
    } else if lower.contains("database") || lower.contains("sqlite") {
        MediaCategory::Database
    } else if lower.contains("doc") || lower.contains("pdf") || lower.contains("text") {
        MediaCategory::Document
    } else {
        MediaCategory::Other
    }
}

impl AppState {
    /// Flattened rows for `Recovery -> DeepScan` Virtual Tree mode (`recovery_view_tree_mode == true`).
    pub fn recovery_virtual_tree_rows(&self) -> Vec<RecoveryVirtualTreeRow> {
        fn walk(
            nodes: &[VirtualTreeNode],
            depth: usize,
            expanded_set: &HashSet<String>,
            needle: &str,
            out: &mut Vec<RecoveryVirtualTreeRow>,
        ) {
            for node in nodes {
                let matches_needle = needle.is_empty()
                    || node.name.to_ascii_lowercase().contains(needle)
                    || node.virtual_path.to_ascii_lowercase().contains(needle)
                    || node_descendant_matches(&node.children, needle);
                if !matches_needle {
                    continue;
                }
                let expanded = !needle.is_empty() || expanded_set.contains(&node.virtual_path);
                out.push(RecoveryVirtualTreeRow {
                    virtual_path: node.virtual_path.clone(),
                    name: node.name.clone(),
                    depth,
                    is_dir: node.is_dir,
                    expanded,
                    child_count: node.children.len(),
                    size_bytes: node.size_bytes,
                    candidate_id: node.candidate_id,
                });
                if node.is_dir && expanded {
                    walk(&node.children, depth + 1, expanded_set, needle, out);
                }
            }
        }
        fn node_descendant_matches(children: &[VirtualTreeNode], needle: &str) -> bool {
            children.iter().any(|c| {
                c.name.to_ascii_lowercase().contains(needle)
                    || c.virtual_path.to_ascii_lowercase().contains(needle)
                    || node_descendant_matches(&c.children, needle)
            })
        }

        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut rows = Vec::new();
        walk(
            &self.recovery_virtual_tree,
            0,
            &self.recovery_virtual_tree_expanded,
            &needle,
            &mut rows,
        );
        rows
    }

    /// Returns discovered lost partition candidates matching the active inline search query.
    pub fn filtered_lost_partitions(&self) -> Vec<&LostPartitionCandidate> {
        let Some(report) = &self.lost_partitions else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .partitions
            .iter()
            .filter(|p| {
                needle.is_empty()
                    || p.filesystem.to_ascii_lowercase().contains(&needle)
                    || p.label
                        .as_deref()
                        .is_some_and(|l| l.to_ascii_lowercase().contains(&needle))
                    || p.index.to_string().contains(&needle)
            })
            .collect()
    }

    pub fn filtered_quarantine_entries(&self) -> Vec<&QuarantineEntryRecord> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.quarantine_entries
            .iter()
            .filter(|e| {
                needle.is_empty()
                    || e.original_path.to_ascii_lowercase().contains(&needle)
                    || e.reason.to_ascii_lowercase().contains(&needle)
                    || e.rule_id.to_ascii_lowercase().contains(&needle)
                    || e.status.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    /// Returns the currently focused [`RecoveryCandidate`] in `Recovery -> DeepScan`,
    /// resolving `row.candidate_id` via `recovery_candidate_index` when Virtual Tree mode
    /// is active (returning `None` on folder rows).
    pub fn selected_deep_scan_candidate(&self) -> Option<&RecoveryCandidate> {
        if self.recovery_view_tree_mode && !self.recovery_virtual_tree.is_empty() {
            let rows = self.recovery_virtual_tree_rows();
            let row = rows.get(clamp_index(self.recovery_candidate_selected, rows.len()))?;
            let candidate_id = row.candidate_id?;
            return self
                .recovery_candidate_index
                .get(&candidate_id)
                .and_then(|&idx| self.recovery_candidates.get(idx))
                .filter(|c| c.id == candidate_id)
                .or_else(|| {
                    self.recovery_candidates
                        .iter()
                        .find(|c| c.id == candidate_id)
                });
        }
        let filtered = self.filtered_recovery_candidates();
        filtered
            .get(clamp_index(
                self.recovery_candidate_selected,
                filtered.len(),
            ))
            .copied()
    }

    /// Clears all TUI recovery candidates and their `O(1)` lookup index.
    pub fn clear_recovery_candidates(&mut self) {
        self.recovery_candidates.clear();
        self.recovery_candidate_index.clear();
    }

    /// Replaces TUI recovery candidates and rebuilds the `O(1)` index in `O(N)`.
    pub fn set_recovery_candidates(&mut self, candidates: Vec<RecoveryCandidate>) {
        self.recovery_candidates = candidates;
        self.recovery_candidate_index.clear();
        self.recovery_candidate_index
            .reserve(self.recovery_candidates.len());
        for (idx, candidate) in self.recovery_candidates.iter().enumerate() {
            self.recovery_candidate_index.insert(candidate.id, idx);
        }
    }

    /// Inserts or updates a single recovery candidate in `O(1)` amortized time.
    pub fn upsert_recovery_candidate(&mut self, candidate: RecoveryCandidate) {
        if let Some(&idx) = self.recovery_candidate_index.get(&candidate.id)
            && let Some(slot) = self.recovery_candidates.get_mut(idx)
        {
            *slot = candidate;
            return;
        }
        let idx = self.recovery_candidates.len();
        self.recovery_candidate_index.insert(candidate.id, idx);
        self.recovery_candidates.push(candidate);
    }

    pub fn filtered_recovery_trash_items(&self) -> Vec<&TrashItem> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.recovery_trash_items
            .iter()
            .filter(|item| {
                needle.is_empty()
                    || item.name.to_ascii_lowercase().contains(&needle)
                    || item
                        .original_path
                        .as_ref()
                        .is_some_and(|p| p.to_string_lossy().to_ascii_lowercase().contains(&needle))
                    || item
                        .trash_path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect()
    }

    pub fn filtered_recovery_candidates(&self) -> Vec<&RecoveryCandidate> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let all_categories = self.recovery_categories == ScanCategories::all();
        self.recovery_candidates
            .iter()
            .filter(|cand| {
                all_categories
                    || self
                        .recovery_categories
                        .contains(media_category_from_label(&cand.kind))
            })
            .filter(|cand| {
                self.recovery_recoverability_filter
                    .matches(cand.recoverability)
            })
            .filter(|cand| {
                needle.is_empty()
                    || cand.kind.to_ascii_lowercase().contains(&needle)
                    || cand.extension.to_ascii_lowercase().contains(&needle)
                    || cand
                        .original_name
                        .as_ref()
                        .is_some_and(|n| n.to_ascii_lowercase().contains(&needle))
                    || cand
                        .virtual_path
                        .as_ref()
                        .is_some_and(|p| p.to_ascii_lowercase().contains(&needle))
            })
            .collect()
    }

    /// Evaluates a [`DestinationCheck`] for Recovery candidate export:
    /// - `SameDrive` is hard-blocked (banner + error toast, no modal).
    /// - `Unknown` opens an explicit confirmation modal warning the user.
    /// - `Separate` opens the standard export confirmation modal.
    pub fn open_recovery_export_confirm(&mut self, check: DestinationCheck) {
        let Some(session_id) = self.recovery_scan_session_id.clone() else {
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "recovery.scan.empty"),
            );
            return;
        };
        let candidate_ids: Vec<u64> = if !self.recovery_selected_candidate_ids.is_empty() {
            self.recovery_selected_candidate_ids
                .iter()
                .copied()
                .collect()
        } else {
            self.selected_deep_scan_candidate()
                .map(|c| vec![c.id])
                .unwrap_or_default()
        };
        if candidate_ids.is_empty() {
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "status.nothing_selected"),
            );
            return;
        }
        let dest_dir = self.recovery_export_dest.clone();
        match check {
            DestinationCheck::SameDrive { reason } => {
                let msg = format!(
                    "{}\n{reason}",
                    tr(self.language, "recovery.warn.same_drive_blocked")
                );
                self.confirm_modal = None;
                self.set_banner(StatusLevel::Error, msg);
            }
            DestinationCheck::Unknown { reason } => {
                let title = tr(self.language, "recovery.warn.unknown_drive_title").to_string();
                let warn = tr(self.language, "recovery.warn.unknown_drive_confirm");
                let dest_display = dest_dir.display().to_string();
                let items =
                    tr_plural_fmt(self.language, "tui_p.count_items", candidate_ids.len(), &[]);
                let message = tr_fmt(
                    self.language,
                    "tui_m.recovery_export_unknown_drive_msg",
                    &[
                        ("warn", warn),
                        ("reason", &reason),
                        ("dest", &dest_display),
                        ("items", &items),
                    ],
                );
                self.confirm_modal = Some(ConfirmModal {
                    title,
                    message,
                    action: ConfirmAction::RecoveryExport {
                        session_id,
                        candidate_ids,
                        dest_dir,
                        allow_unknown_destination: true,
                    },
                });
            }
            DestinationCheck::Separate => {
                let title = tr(self.language, "recovery.confirm.export_title").to_string();
                let count = candidate_ids.len();
                let dest_display = dest_dir.display().to_string();
                let message = tr_plural_fmt(
                    self.language,
                    "tui_p.export_recovered_files_to",
                    count,
                    &[("dest", &dest_display)],
                );
                self.confirm_modal = Some(ConfirmModal {
                    title,
                    message,
                    action: ConfirmAction::RecoveryExport {
                        session_id,
                        candidate_ids,
                        dest_dir,
                        allow_unknown_destination: false,
                    },
                });
            }
        }
    }

    /// Triggers destination safety check (or opens export modal if already checked for the same source/dest).
    pub fn request_recovery_export(&mut self) -> Vec<TuiEffect> {
        let Some(source_path) = self.recovery_scan_source_path.clone().or_else(|| {
            let drives = &self.recovery_drives;
            drives
                .get(clamp_index(self.recovery_drive_selected, drives.len()))
                .map(|d| d.device_path.clone())
        }) else {
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "recovery.scan.empty"),
            );
            return Vec::new();
        };

        let dest_dir = self.recovery_export_dest.clone();
        if let Some((cached_src, cached_dst, cached_check)) = &self.recovery_dest_check
            && *cached_src == source_path
            && *cached_dst == dest_dir
        {
            let check = cached_check.clone();
            self.open_recovery_export_confirm(check);
            return Vec::new();
        }

        self.recovery_pending_export = true;
        vec![TuiEffect::DispatchCore(
            CoreCommand::CheckRecoveryDestination {
                source_path,
                dest_dir,
            },
        )]
    }

    /// Returns recovery vault entries matching the active `/` search filter.
    pub fn filtered_vault_entries(&self) -> Vec<&VaultEntryRecord> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.vault_entries
            .iter()
            .filter(|entry| {
                needle.is_empty()
                    || entry.id.to_ascii_lowercase().contains(&needle)
                    || entry.original_path.to_ascii_lowercase().contains(&needle)
                    || entry.watched_root.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    /// Returns `(item_count, total_bytes)` currently scanned in OS Trash.
    pub fn os_trash_totals(&self) -> (usize, u64) {
        let count = self.recovery_trash_items.len();
        let bytes = self
            .recovery_trash_items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
        (count, bytes)
    }

    /// Returns known OS Trash bytes (falling back to post-clean pending bytes before rescan).
    pub fn visible_trash_pending_bytes(&self) -> u64 {
        let (_, trash_bytes) = self.os_trash_totals();
        trash_bytes.max(self.post_clean_trash_pending_bytes)
    }

    /// Non-conflicting Empty Trash shortcut keycap label for the active tab/subview, if Trash-capable.
    pub(crate) fn trash_empty_shortcut_for_view(&self) -> Option<&'static str> {
        match self.active_tab {
            TabId::Cleaner => Some("E"),
            TabId::Recovery if self.recovery_subview == RecoverySubView::TrashUndo => Some("E"),
            TabId::Disk => match self.disk_subview {
                DiskSubView::LargeOld | DiskSubView::Duplicates => Some("X"),
                DiskSubView::Tree | DiskSubView::Basket => Some("Alt+E"),
                DiskSubView::Insights => None,
            },
            TabId::Apps => match self.tools_subview {
                ToolsSubView::Orphans => Some("X"),
                ToolsSubView::Apps => {
                    if self.install_traces.is_empty() {
                        Some("X")
                    } else {
                        Some("Alt+E")
                    }
                }
                _ => None,
            },
            TabId::DevCaches if self.dev_subview == DevSubView::GitHygiene => Some("X"),
            TabId::JunkRadar => match self.radar_subview {
                RadarSubView::Audit => Some("Alt+E"),
                RadarSubView::Writers | RadarSubView::Growth | RadarSubView::Sentinel => Some("X"),
            },
            TabId::Agents if self.agents_subview == AgentsSubView::Proposals => Some("X"),
            _ => None,
        }
    }

    /// Returns `true` when Empty Trash should execute as a non-destructive `DryRun` preview.
    pub fn active_empty_trash_dry_run(&self) -> bool {
        if self.active_tab == TabId::Recovery {
            self.recovery_dry_run
        } else {
            self.active_deletion_mode() == DeletionMode::DryRun
        }
    }

    /// Builds localized title + body text for `ConfirmAction::RecoveryEmptyTrash`.
    pub(crate) fn build_empty_trash_modal_text(
        &self,
        scanning: bool,
        dry_run: bool,
    ) -> (String, String) {
        let title = tr(
            self.language,
            if dry_run {
                "recovery.trash.empty_dry_run_title"
            } else {
                "tui_m.empty_os_trash_title"
            },
        )
        .to_string();
        if scanning {
            let mut msg = tr(self.language, "recovery.trash.scanning_preflight").to_string();
            if self.post_clean_trash_pending_bytes > 0 {
                let pending_str =
                    format_bytes_for(self.language, self.post_clean_trash_pending_bytes);
                msg.push_str("\n\n");
                msg.push_str(&tr_fmt(
                    self.language,
                    "recovery.trash.broomie_pending_line",
                    &[("size", &pending_str)],
                ));
            }
            return (title, msg);
        }
        let (item_count, total_bytes) = self.os_trash_totals();
        let display_bytes = if item_count > 0 {
            total_bytes
        } else {
            total_bytes.max(self.post_clean_trash_pending_bytes)
        };
        let size_str = format_bytes_for(self.language, display_bytes);
        let mut msg = if item_count > 0 {
            tr_plural_fmt(
                self.language,
                "tui_p.empty_trash_confirm_count",
                item_count,
                &[("size", &size_str)],
            )
        } else if self.post_clean_trash_pending_bytes > 0 {
            tr_fmt(
                self.language,
                "tui_m.empty_trash_confirm_pending",
                &[("size", &size_str)],
            )
        } else {
            tr(self.language, "tui_m.empty_trash_confirm_generic").to_string()
        };
        if self.post_clean_trash_pending_bytes > 0 {
            let pending_str = format_bytes_for(self.language, self.post_clean_trash_pending_bytes);
            msg.push_str("\n\n");
            msg.push_str(&tr_fmt(
                self.language,
                "recovery.trash.broomie_pending_line",
                &[("size", &pending_str)],
            ));
        }
        msg.push_str("\n\n");
        msg.push_str(tr(
            self.language,
            if dry_run {
                "recovery.trash.empty_dry_run_note"
            } else {
                "recovery.trash.empty_danger_warning"
            },
        ));
        if !self.recovery_trash_permission_notices.is_empty() {
            msg.push_str("\n\n");
            msg.push_str(
                &self
                    .recovery_trash_permission_notices
                    .iter()
                    .map(|n| n.hint.as_str())
                    .collect::<Vec<_>>()
                    .join("\n"),
            );
        }
        (title, msg)
    }
}
