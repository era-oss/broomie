use std::path::PathBuf;

use broomie_core::analyzer::{
    BasketAddOutcome, DedupeAction, DiskColorMode, DiskSizeBasis, LargeOldFilter,
    NodeProvenanceFlags, SmartSelectStrategy, select_media_similars,
};
use broomie_core::cleaners::{CleanItem, VmDiskRuntime};
use broomie_core::platform::list_mounted_volumes;
use broomie_core::{
    CoreCommand, HiddenSpaceInsightGuidance, classify_hidden_space_insight,
    clean_item_from_duplicate_path, clean_item_from_hygiene_path,
};
use chrono::Utc;

use crate::action::Action;
use crate::components::widgets::format_bytes;
use crate::i18n::{tr, tr_fmt, tr_pick};

use crate::app::state::{
    AppState, BasketRiskReviewState, BusyOp, ConfirmAction, ConfirmModal, DevInfraRow, DiskSubView,
    DupeListRow, LARGE_FILE_THRESHOLDS_MB, LargeFileCategory, PromptAction, PromptModal,
    SpaceLensViewMode, StatusLevel, TabId, ToolsSubView, TuiEffect, clamp_index,
};

use super::ActionDispatch;

impl AppState {
    pub(super) fn apply_disk_action(&mut self, action: Action) -> ActionDispatch {
        let mut effects = Vec::new();
        match action {
            Action::InspectVolumeSpaceBreakdown => {
                self.switch_to_tab(TabId::Disk);
                if self.guard_scan_not_active(
                    BusyOp::VolumeSpaceBreakdown,
                    Some("scan.volume_breakdown"),
                ) {
                    let root = self
                        .disk_tree
                        .as_ref()
                        .map(|n| n.path.clone())
                        .unwrap_or_else(|| self.paths.home.clone());
                    let scanned_bytes = self.disk_tree.as_ref().map_or(0, |n| n.size_bytes);
                    let cloud_apparent_bytes = self
                        .cloud_storage
                        .as_ref()
                        .map_or(0, |c| c.total_hydrated_bytes);
                    self.start_busy(
                        BusyOp::VolumeSpaceBreakdown,
                        Some(tr(self.language, "space_lens.breakdown_title").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::InspectVolumeSpaceBreakdown {
                            root,
                            scanned_bytes,
                            cloud_apparent_bytes,
                        },
                    ));
                }
            }
            Action::CycleDiskColorMode => {
                self.disk_color_mode = match self.disk_color_mode {
                    DiskColorMode::ByType => DiskColorMode::ByAge,
                    DiskColorMode::ByAge => DiskColorMode::BySize,
                    DiskColorMode::BySize => DiskColorMode::ByType,
                };
                let label = match self.disk_color_mode {
                    DiskColorMode::ByType => tr(self.language, "space_lens.color_by_type"),
                    DiskColorMode::ByAge => tr(self.language, "space_lens.color_by_age"),
                    DiskColorMode::BySize => tr(self.language, "space_lens.color_by_size"),
                };
                self.set_banner(StatusLevel::Info, label);
            }
            Action::BasketAddFocused => {
                self.add_focused_disk_node_to_basket();
            }
            Action::BasketConfirmClean => {
                effects.extend(self.request_clean_collector_basket());
            }
            Action::BasketClear => {
                self.collector_basket.clear();
                self.set_banner(
                    StatusLevel::Info,
                    tr(self.language, "space_lens.basket_clear"),
                );
            }
            Action::CycleLargeThreshold => {
                self.large_threshold_idx =
                    (self.large_threshold_idx + 1) % LARGE_FILE_THRESHOLDS_MB.len();
                self.disk_selected = 0;
                if self.is_scan_active(BusyOp::DiskLargeOld, Some("scan.large_old")) {
                    let lbl = BusyOp::DiskLargeOld.display_title(self.language);
                    self.set_banner_only(
                        StatusLevel::Info,
                        tr_fmt(self.language, "tasks.already_running", &[("label", &lbl)]),
                    );
                } else {
                    let root = self.disk_root.clone();
                    self.pending_large_files_root = Some(root.clone());
                    let scan_label = tr(self.language, "status.scanning").to_string();
                    self.start_busy(BusyOp::DiskLargeOld, Some(scan_label));
                    effects.push(TuiEffect::DispatchCore(CoreCommand::FindLargeOld {
                        root,
                        filter: LargeOldFilter {
                            min_size_bytes: self.large_threshold_bytes(),
                            min_age_days: self.large_age_filter.min_days(),
                            top: 500,
                            include_cloud_placeholders: self.large_include_cloud_placeholders,
                        },
                    }));
                }
            }
            Action::ToggleLargeIncludeCloud => {
                self.large_include_cloud_placeholders = !self.large_include_cloud_placeholders;
                self.disk_selected = 0;
                if self.is_scan_active(BusyOp::DiskLargeOld, Some("scan.large_old")) {
                    let lbl = BusyOp::DiskLargeOld.display_title(self.language);
                    self.set_banner_only(
                        StatusLevel::Info,
                        tr_fmt(self.language, "tasks.already_running", &[("label", &lbl)]),
                    );
                } else {
                    let root = self.disk_root.clone();
                    self.pending_large_files_root = Some(root.clone());
                    let scan_label = tr(self.language, "status.scanning").to_string();
                    self.start_busy(BusyOp::DiskLargeOld, Some(scan_label));
                    effects.push(TuiEffect::DispatchCore(CoreCommand::FindLargeOld {
                        root,
                        filter: LargeOldFilter {
                            min_size_bytes: self.large_threshold_bytes(),
                            min_age_days: self.large_age_filter.min_days(),
                            top: 500,
                            include_cloud_placeholders: self.large_include_cloud_placeholders,
                        },
                    }));
                }
            }
            Action::CycleLargeCategoryFilter => {
                self.large_category_filter =
                    LargeFileCategory::next_opt(self.large_category_filter);
                self.disk_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            Action::CycleLargeSort => {
                self.large_sort_by = self.large_sort_by.next();
                self.disk_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            Action::ToggleDiskBarMode => {
                if self.active_tab == TabId::Disk && self.disk_subview == DiskSubView::Tree {
                    self.disk_bar_mode = !self.disk_bar_mode;
                    if self.disk_bar_mode {
                        self.disk_view_mode = SpaceLensViewMode::Tree;
                    }
                    self.disk_selected = 0;
                    self.mark_dirty_and_clamp_selections();
                }
            }
            Action::ToggleDiskSizeBasis => {
                if self.active_tab == TabId::Disk && self.disk_subview == DiskSubView::Tree {
                    if !self.is_power_mode() {
                        self.set_banner(StatusLevel::Info, tr(self.language, "ui_mode.power_desc"));
                    } else {
                        self.disk_size_basis = match self.disk_size_basis {
                            DiskSizeBasis::Allocated => DiskSizeBasis::Apparent,
                            DiskSizeBasis::Apparent => DiskSizeBasis::Allocated,
                        };
                        let key = match self.disk_size_basis {
                            DiskSizeBasis::Allocated => "space_lens.basis_allocated",
                            DiskSizeBasis::Apparent => "space_lens.basis_apparent",
                        };
                        self.set_banner(StatusLevel::Info, tr(self.language, key));
                        self.disk_selected = 0;
                        self.mark_dirty_and_clamp_selections();
                    }
                }
            }
            Action::CycleSpaceLensViewMode => {
                if self.active_tab == TabId::Disk && self.disk_subview == DiskSubView::Tree {
                    if !self.is_power_mode() {
                        self.disk_view_mode = SpaceLensViewMode::Tree;
                        self.set_banner(StatusLevel::Info, tr(self.language, "ui_mode.power_desc"));
                    } else {
                        self.disk_view_mode = match self.disk_view_mode {
                            SpaceLensViewMode::Tree => SpaceLensViewMode::MillerColumns,
                            SpaceLensViewMode::MillerColumns => SpaceLensViewMode::FlatFiles,
                            SpaceLensViewMode::FlatFiles => SpaceLensViewMode::Tree,
                        };
                        if self.disk_view_mode != SpaceLensViewMode::Tree {
                            self.disk_bar_mode = false;
                        }
                        let key = match self.disk_view_mode {
                            SpaceLensViewMode::Tree => "space_lens.view_tree",
                            SpaceLensViewMode::MillerColumns => "space_lens.view_miller",
                            SpaceLensViewMode::FlatFiles => "space_lens.view_flat",
                        };
                        self.set_banner(StatusLevel::Info, tr(self.language, key));
                        self.disk_selected = 0;
                        self.mark_dirty_and_clamp_selections();
                    }
                }
            }
            Action::ToggleMediaDupeMode => {
                if matches!(self.active_tab, TabId::Disk | TabId::Dupes)
                    && self.disk_subview == DiskSubView::Duplicates
                {
                    self.media_dupe_mode = !self.media_dupe_mode;
                    self.media_cursor = 0;
                    self.media_page = 0;
                    if self.media_dupe_mode
                        && self.media_duplicates.is_none()
                        && !self.is_scan_active(
                            BusyOp::DiskMediaDuplicates,
                            Some("scan.media_duplicates"),
                        )
                    {
                        let scan_label = tr(self.language, "status.scanning").to_string();
                        self.start_busy(BusyOp::DiskMediaDuplicates, Some(scan_label));
                        effects.push(TuiEffect::DispatchCore(CoreCommand::FindMediaDuplicates {
                            root: self.paths.home.clone(),
                            max_hamming_distance: 6,
                            include_video: false,
                        }));
                    }
                    self.mark_dirty_and_clamp_selections();
                }
            }
            Action::SelectMediaSimilars => {
                if matches!(self.active_tab, TabId::Disk | TabId::Dupes)
                    && self.disk_subview == DiskSubView::Duplicates
                    && self.media_dupe_mode
                {
                    self.select_media_similars_with_strategy();
                }
            }
            Action::CycleMediaSelectStrategy => {
                if matches!(self.active_tab, TabId::Disk | TabId::Dupes)
                    && self.disk_subview == DiskSubView::Duplicates
                    && self.media_dupe_mode
                {
                    self.media_select_strategy = match self.media_select_strategy {
                        SmartSelectStrategy::LowestResolution => SmartSelectStrategy::SmallestSize,
                        SmartSelectStrategy::SmallestSize => SmartSelectStrategy::OldestModified,
                        SmartSelectStrategy::OldestModified => SmartSelectStrategy::NewestModified,
                        SmartSelectStrategy::NewestModified => SmartSelectStrategy::PathPriority,
                        SmartSelectStrategy::PathPriority => SmartSelectStrategy::LowestResolution,
                    };
                    let lbl = tr(
                        self.language,
                        media_strategy_i18n_key(self.media_select_strategy),
                    );
                    self.set_banner(StatusLevel::Info, lbl);
                }
            }
            Action::MediaPrevPage => {
                if matches!(self.active_tab, TabId::Disk | TabId::Dupes)
                    && self.disk_subview == DiskSubView::Duplicates
                    && self.media_dupe_mode
                {
                    self.media_page = self.media_page.saturating_sub(1);
                    self.media_cursor = 0;
                    self.mark_dirty_and_clamp_selections();
                }
            }
            Action::MediaNextPage => {
                if matches!(self.active_tab, TabId::Disk | TabId::Dupes)
                    && self.disk_subview == DiskSubView::Duplicates
                    && self.media_dupe_mode
                {
                    let pages = self.media_total_pages();
                    if self.media_page + 1 < pages {
                        self.media_page += 1;
                        self.media_cursor = 0;
                        self.mark_dirty_and_clamp_selections();
                    }
                }
            }
            Action::DedupeZeroLossReflink => {
                effects.extend(self.request_zero_loss_dedupe(DedupeAction::Reflink));
            }
            Action::DedupeZeroLossHardlink => {
                effects.extend(self.request_zero_loss_dedupe(DedupeAction::Hardlink));
            }
            Action::DedupeZeroLossExtent => {
                effects.extend(self.request_zero_loss_dedupe(DedupeAction::ExtentDedupe));
            }
            Action::SaveDiskSnapshot => {
                let root = self.current_disk_snapshot_root();
                self.start_busy(
                    BusyOp::DiskSnapshotSave,
                    Some(tr(self.language, "status.scanning").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(CoreCommand::SaveDiskSnapshot {
                    root,
                    label: None,
                    max_depth: Some(4),
                }));
            }
            Action::ListDiskSnapshots => {
                effects.push(TuiEffect::DispatchCore(CoreCommand::ListDiskSnapshots {
                    root: None,
                    limit: 20,
                }));
            }
            Action::DiffDiskSnapshots => {
                if self.disk_snapshots.is_empty() {
                    self.set_banner(StatusLevel::Info, tr(self.language, "snapshot.empty"));
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ListDiskSnapshots {
                        root: None,
                        limit: 20,
                    }));
                } else {
                    let sel = clamp_index(self.disk_snapshot_selected, self.disk_snapshots.len());
                    let (before_id, after_id, root) = if self.disk_snapshots.len() == 1 {
                        (
                            self.disk_snapshots[0].id.clone(),
                            None,
                            Some(PathBuf::from(&self.disk_snapshots[0].root_path)),
                        )
                    } else if sel == 0 {
                        (
                            self.disk_snapshots[1].id.clone(),
                            Some(self.disk_snapshots[0].id.clone()),
                            None,
                        )
                    } else {
                        (
                            self.disk_snapshots[sel].id.clone(),
                            Some(self.disk_snapshots[0].id.clone()),
                            None,
                        )
                    };
                    self.start_busy(
                        BusyOp::DiskSnapshotDiff,
                        Some(tr(self.language, "status.scanning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::DiffDiskSnapshots {
                        before_id,
                        after_id,
                        root,
                        max_entries: 10,
                    }));
                }
            }
            Action::ExportDiskSnapshotNcdu => {
                let snapshot_id = self
                    .disk_snapshots
                    .get(clamp_index(
                        self.disk_snapshot_selected,
                        self.disk_snapshots.len(),
                    ))
                    .map(|s| s.id.clone());
                let root = if snapshot_id.is_none() {
                    Some(self.current_disk_snapshot_root())
                } else {
                    None
                };
                let base_dir = if self.paths.data_dir.is_absolute() {
                    self.paths.data_dir.join("exports")
                } else if self.paths.home.is_absolute() {
                    self.paths.home.join(".broomie-exports")
                } else {
                    std::env::temp_dir().join("broomie-exports")
                };
                let out_path = base_dir.join(format!(
                    "disk-snapshot-{}.ncdu.json",
                    Utc::now().format("%Y%m%d-%H%M%S")
                ));
                self.start_busy(
                    BusyOp::DiskSnapshotExport,
                    Some(tr(self.language, "status.scanning").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(
                    CoreCommand::ExportDiskSnapshotNcdu {
                        snapshot_id,
                        root,
                        out_path,
                    },
                ));
            }
            Action::PromptDiskRoot => {
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Custom Disk Analysis Root",
                        "Chọn Thư mục Gốc Phân tích Đĩa",
                    ),
                    tr_pick(
                        self.language,
                        "Enter root directory path for Space Lens / Large Files / Duplicates:",
                        "Nhập đường dẫn thư mục gốc cho Space Lens / Tệp lớn / Trùng lặp:",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    self.disk_root.display().to_string(),
                    false,
                    PromptAction::CustomDiskRoot,
                ));
            }
            Action::CycleLargeAgeFilter => {
                self.large_age_filter = self.large_age_filter.next();
                self.disk_selected = 0;
                self.mark_dirty_and_clamp_selections();
                let lbl = self.large_age_filter.label(self.language);
                let msg = tr_pick(
                    self.language,
                    &format!("Large & Old Age Filter: {lbl}"),
                    &format!("Lọc theo tuổi tệp: {lbl}"),
                )
                .to_string();
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::CycleMediaHammingDistance => {
                self.media_hamming_distance = match self.media_hamming_distance {
                    0 => 4,
                    4 => 6,
                    6 => 10,
                    10 => 16,
                    _ => 0,
                };
                let msg = tr_pick(
                    self.language,
                    &format!(
                        "Perceptual Similarity Threshold: dHash <= {} (press [r] to scan)",
                        self.media_hamming_distance
                    ),
                    &format!(
                        "Ngưỡng tương đồng dHash <= {} (nhấn [r] để quét)",
                        self.media_hamming_distance
                    ),
                )
                .to_string();
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::ToggleMediaIncludeVideo => {
                self.media_include_video = !self.media_include_video;
                let state_s = if self.media_include_video {
                    "ON"
                } else {
                    "OFF"
                };
                let msg = tr_pick(
                    self.language,
                    &format!("Media Dedupe Include Video: {state_s}"),
                    &format!("Quét Video trùng lặp: {state_s}"),
                )
                .to_string();
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::PromptSaveDiskSnapshotLabel => {
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Save Disk Snapshot with Label",
                        "Lưu Ảnh chụp Ổ đĩa kèm Nhãn",
                    ),
                    tr_pick(
                        self.language,
                        "Enter optional label for snapshot of current Space Lens root:",
                        "Nhập nhãn tùy chọn cho ảnh chụp thư mục gốc hiện tại:",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    format!("snap-{}", Utc::now().format("%Y%m%d-%H%M")),
                    false,
                    PromptAction::SaveDiskSnapshotLabel,
                ));
            }
            Action::PromptDiffDiskSnapshots => {
                if self.disk_snapshots.len() < 2 {
                    let msg = tr_pick(
                        self.language,
                        "Save at least 2 disk snapshots first (press [n] or [N]).",
                        "Hãy lưu ít nhất 2 ảnh chụp ổ đĩa trước (nhấn [n] hoặc [N]).",
                    );
                    self.set_banner(StatusLevel::Info, msg);
                } else {
                    let before_id = self.disk_snapshots[1].id.clone();
                    let after_id = self.disk_snapshots[0].id.clone();
                    let (title, hint) = (
                        tr_pick(
                            self.language,
                            "Diff Any Two Disk Snapshots",
                            "So sánh 2 Ảnh chụp Ổ đĩa",
                        ),
                        tr_pick(
                            self.language,
                            "Enter `before_id after_id` (space-separated, or just `before_id`):",
                            "Nhập `before_id after_id` (cách nhau bằng dấu cách):",
                        ),
                    );
                    self.prompt_modal = Some(PromptModal::new(
                        title,
                        hint,
                        format!("{before_id} {after_id}"),
                        false,
                        PromptAction::DiffDiskSnapshotIds,
                    ));
                }
            }
            Action::DeleteSelectedDiskSnapshot => {
                if let Some(snap) = self.disk_snapshots.get(clamp_index(
                    self.disk_snapshot_selected,
                    self.disk_snapshots.len(),
                )) {
                    let id = snap.id.clone();
                    let label = snap.label.clone().unwrap_or_else(|| id.clone());
                    let msg = tr_pick(
                        self.language,
                        &format!("Delete disk snapshot '{label}' ({id})?"),
                        &format!("Xóa ảnh chụp ổ đĩa '{label}' ({id})?"),
                    )
                    .to_string();
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "modal.confirm_title").to_string(),
                        message: msg,
                        action: ConfirmAction::DeleteDiskSnapshot { id },
                    });
                } else {
                    self.set_banner(
                        StatusLevel::Info,
                        tr_pick(
                            self.language,
                            "No disk snapshots available to delete.",
                            "Không có bản chụp ổ đĩa nào để xóa.",
                        ),
                    );
                }
            }
            Action::ScanFilenameSanitize => {
                if self
                    .guard_scan_not_active(BusyOp::FilenameSanitize, Some("scan.filename_sanitize"))
                {
                    self.start_busy(BusyOp::FilenameSanitize, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanFilenameSanitize {
                        root: self.disk_root.clone(),
                    }));
                }
            }
            Action::PromptRemoteDiskSsh => {
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "homelab.ssh_analyze_title"),
                    tr(self.language, "homelab.ssh_uri_placeholder"),
                    "",
                    false,
                    PromptAction::DiskRemoteSshUri,
                ));
            }
            Action::CycleMountedVolume => {
                if self.is_scan_active(BusyOp::DiskTree, Some("scan.disk_tree")) {
                    let lbl = BusyOp::DiskTree.display_title(self.language);
                    self.set_banner_only(
                        StatusLevel::Info,
                        tr_fmt(self.language, "tasks.already_running", &[("label", &lbl)]),
                    );
                    return ActionDispatch::HandledSkipUpdateFlush(effects);
                }
                if self.mounted_volumes.is_empty() {
                    self.mounted_volumes = list_mounted_volumes();
                }
                let vols = self.filtered_mounted_volumes();
                if !vols.is_empty() {
                    let next_idx = (self.disk_volume_idx + 1) % vols.len();
                    let new_root = vols[next_idx].mount_point.clone();
                    self.disk_volume_idx = next_idx;
                    self.disk_root = new_root.clone();
                    self.disk_breadcrumb.clear();
                    self.disk_selected = 0;
                    self.disk_rescan_needed = true;
                    let label = tr(self.language, "status.scanning").to_string();
                    self.start_busy(BusyOp::DiskTree, Some(label));
                    let scanned_bytes = self.disk_tree.as_ref().map_or(0, |n| n.size_bytes);
                    let cloud_apparent_bytes = self
                        .cloud_storage
                        .as_ref()
                        .map_or(0, |c| c.total_hydrated_bytes);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanDisk {
                        root: new_root.clone(),
                        max_depth: Some(3),
                    }));
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::InspectVolumeSpaceBreakdown {
                            root: new_root,
                            scanned_bytes,
                            cloud_apparent_bytes,
                        },
                    ));
                }
            }
            Action::ToggleDiskReadonlyMounts => {
                if self.is_power_mode() {
                    self.disk_include_readonly_mounts = !self.disk_include_readonly_mounts;
                    if self.mounted_volumes.is_empty() {
                        self.mounted_volumes = list_mounted_volumes();
                    }
                    let vols = self.filtered_mounted_volumes();
                    self.disk_volume_idx = clamp_index(self.disk_volume_idx, vols.len());
                    self.mark_dirty_and_clamp_selections();
                }
            }
            Action::OpenPermissionsFromDisk => {
                effects.extend(
                    self.apply_action(Action::SelectToolsSubView(ToolsSubView::Permissions)),
                );
            }
            Action::RunCustomDiskHook => {
                if self.is_power_mode() {
                    if let Some(hook) = self.config.custom_disk_hooks.first().cloned() {
                        let target_path = self
                            .current_disk_node()
                            .map(|n| n.path.clone())
                            .unwrap_or_else(|| self.disk_root.clone());
                        effects.push(TuiEffect::DispatchCore(CoreCommand::RunCustomDiskHook {
                            hook_id: hook.id,
                            command_template: hook.command_template,
                            target_path,
                        }));
                    } else {
                        self.set_banner(
                            StatusLevel::Info,
                            tr(self.language, "tui.disk.hooks_empty_hint"),
                        );
                    }
                }
            }
            Action::InspectBtrfsCompsize => {
                if self.is_power_mode() {
                    let path = self
                        .current_disk_node()
                        .map(|n| n.path.clone())
                        .unwrap_or_else(|| self.disk_root.clone());
                    effects.push(TuiEffect::DispatchCore(CoreCommand::InspectBtrfsCompsize {
                        path,
                    }));
                }
            }
            Action::ExportDiskSnapshotNcdu2 => {
                if self.is_power_mode() {
                    let root = self.disk_root.clone();
                    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
                    let out_path = self
                        .paths
                        .data_dir
                        .join(format!("broomie-disk-{stamp}.ncdu2.zst"));
                    self.start_busy(
                        BusyOp::DiskSnapshotSave,
                        Some(tr(self.language, "snapshot.export_ncdu").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ExportDiskSnapshotNcdu2 { root, out_path },
                    ));
                }
            }
            Action::SelectAllMediaNonKeep => {
                if let Some(report) = &self.media_duplicates {
                    let mut added = 0usize;
                    for group in &report.groups {
                        let has_recommended_keep =
                            group.items.iter().any(|it| it.is_recommended_keep);
                        for (idx, item) in group.items.iter().enumerate() {
                            let is_keep = if has_recommended_keep {
                                item.is_recommended_keep
                            } else {
                                idx == 0
                            };
                            if !is_keep && self.media_selected.insert(item.path.clone()) {
                                added += 1;
                            }
                        }
                    }
                    let msg = format!(
                        "{}: {added}",
                        tr(self.language, "tui.media.select_non_keep")
                    );
                    self.set_banner(StatusLevel::Success, msg);
                } else {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "disk.media_dupes_empty"),
                    );
                }
            }
            Action::CompactWslVhdx => {
                let rows = self.dev_infra_rows();
                let distros: Vec<String> = match (
                    &self.dev_infra,
                    rows.get(clamp_index(self.dev_infra_selected, rows.len()))
                        .copied(),
                ) {
                    (Some(inv), Some(DevInfraRow::VmDisk(idx))) => inv
                        .vm_disks
                        .disks
                        .get(idx)
                        .filter(|d| d.runtime == VmDiskRuntime::Wsl2)
                        .map(|d| vec![d.label.clone()])
                        .unwrap_or_default(),
                    _ => Vec::new(),
                };
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "wsl_compact.confirm_title").to_string(),
                    message: tr(self.language, "wsl_compact.confirm_msg").to_string(),
                    action: ConfirmAction::CompactWslVhdx { distros },
                });
            }
            Action::ApplyFilenameSanitize => {
                if let Some(report) = self.filename_sanitize_report.clone() {
                    if report.candidates.is_empty() {
                        self.set_banner(
                            StatusLevel::Info,
                            tr(self.language, "hygiene.sanitizer_empty"),
                        );
                    } else {
                        let msg = format!(
                            "{}: {}",
                            tr(self.language, "hygiene.sanitizer_apply_btn"),
                            tr_fmt(
                                self.language,
                                "hygiene.sanitizer_candidates",
                                &[("count", &report.candidates.len().to_string())],
                            )
                        );
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "tui.privacy.sanitize_confirm_title")
                                .to_string(),
                            message: msg,
                            action: ConfirmAction::ApplyFilenameSanitize {
                                report: Box::new(report),
                            },
                        });
                    }
                } else {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "hygiene.sanitizer_empty"),
                    );
                }
            }
            other => return ActionDispatch::Unhandled(other),
        }
        ActionDispatch::Handled(effects)
    }

    pub(super) fn selected_large_file_basket_items(
        &self,
    ) -> Vec<broomie_core::analyzer::BasketItem> {
        self.large_files
            .iter()
            .filter(|e| self.selected_large_paths.contains(&e.path))
            .map(|e| broomie_core::analyzer::BasketItem {
                path: e.path.clone(),
                size_bytes: e.local_bytes(),
                is_dir: false,
                category: broomie_core::analyzer::classify_file_visual_category(&e.path),
            })
            .collect()
    }

    pub(super) fn confirm_risk_reviewed_basket_clean(
        &mut self,
        title: String,
        message: String,
        items: Vec<broomie_core::analyzer::BasketItem>,
        is_large_files: bool,
    ) -> Vec<TuiEffect> {
        let make_action = |items: Vec<broomie_core::analyzer::BasketItem>| {
            if is_large_files {
                ConfirmAction::CleanLargeFiles { items }
            } else {
                ConfirmAction::CleanCollectorBasket { items }
            }
        };
        let risk_state = self.basket_risk_review.as_ref();
        if risk_state.is_some_and(|r| r.scanning) {
            self.confirm_modal = Some(ConfirmModal {
                title,
                message,
                action: make_action(items),
            });
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "space_lens.basket_risk_error_wait"),
            );
            return Vec::new();
        }
        if let Some(review) = risk_state
            && !review.is_ready_for(&items)
        {
            let err_banner = review.error.clone().unwrap_or_else(|| {
                tr(self.language, "space_lens.basket_risk_error_wait").to_string()
            });
            self.confirm_modal = Some(ConfirmModal {
                title,
                message,
                action: make_action(items),
            });
            self.set_banner(StatusLevel::Error, err_banner);
            return Vec::new();
        }
        if risk_state.is_some_and(|r| r.all_hard_blocked(&items)) {
            self.confirm_modal = Some(ConfirmModal {
                title,
                message,
                action: make_action(items),
            });
            self.set_banner(
                StatusLevel::Error,
                tr(self.language, "space_lens.basket_risk_error_all_blocked"),
            );
            return Vec::new();
        }
        if risk_state.is_some_and(|r| r.requires_acknowledgment() && !r.acknowledged) {
            self.confirm_modal = Some(ConfirmModal {
                title,
                message,
                action: make_action(items),
            });
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "space_lens.basket_risk_error_ack"),
            );
            return Vec::new();
        }
        let allow_nested_project_markers = self
            .basket_risk_review
            .take()
            .is_some_and(|r| r.requires_acknowledgment() && r.acknowledged);
        let label = tr(self.language, "status.cleaning").to_string();
        if is_large_files {
            self.pending_large_files_clean = true;
        } else {
            self.pending_basket_clean_refresh = true;
        }
        self.start_busy(BusyOp::Clean, Some(label));
        let cmd = CoreCommand::CleanCollectorBasket {
            items,
            mode: self.cleaner_deletion_mode,
            allow_nested_project_markers,
        };
        self.pending_locksmith_command = Some(cmd.clone());
        vec![TuiEffect::DispatchCore(cmd)]
    }

    pub(super) fn selected_dupes_and_hygiene_clean_items(&self) -> Vec<CleanItem> {
        let mut items = Vec::new();
        if self.media_dupe_mode {
            if let Some(report) = &self.media_duplicates {
                for g in &report.groups {
                    for item in &g.items {
                        if !item.is_recommended_keep && self.media_selected.contains(&item.path) {
                            items.push(clean_item_from_duplicate_path(
                                &item.path,
                                item.size_bytes,
                                &g.group_key,
                            ));
                        }
                    }
                }
            }
        } else if let Some(report) = &self.duplicates {
            for g in &report.groups {
                for p in &g.paths {
                    if self.selected_dupe_paths.contains(p) {
                        items.push(clean_item_from_duplicate_path(p, g.file_size, &g.hash_hex));
                    }
                }
            }
        }
        if let Some(hyg) = &self.hygiene {
            for p in &hyg.empty_dirs {
                if self.selected_hygiene_paths.contains(p) {
                    items.push(clean_item_from_hygiene_path(p, false));
                }
            }
            for p in &hyg.broken_symlinks {
                if self.selected_hygiene_paths.contains(p) {
                    items.push(clean_item_from_hygiene_path(p, true));
                }
            }
        }
        items
    }

    pub(super) fn current_disk_snapshot_root(&self) -> PathBuf {
        self.disk_tree
            .as_ref()
            .map(|t| t.path.clone())
            .unwrap_or_else(|| self.paths.home.clone())
    }

    pub(super) fn request_zero_loss_dedupe(&mut self, action: DedupeAction) -> Vec<TuiEffect> {
        if self.media_dupe_mode {
            let msg = tr_pick(
                self.language,
                "Zero-loss reflink/hardlink only supports byte-identical exact duplicates.",
                "Reflink/Hardlink không mất dữ liệu chỉ hỗ trợ bản trùng khớp từng byte.",
            );
            self.set_banner(StatusLevel::Info, msg);
            return Vec::new();
        }
        let Some(report) = &self.duplicates else {
            self.set_banner(StatusLevel::Info, tr(self.language, "disk.dupes_empty"));
            return Vec::new();
        };

        let rows = self.flattened_dupe_rows();
        let focused_hash = rows
            .get(clamp_index(self.disk_selected, rows.len()))
            .map(|r| match r {
                DupeListRow::GroupHeader { hash_hex, .. }
                | DupeListRow::FileCopy { hash_hex, .. } => hash_hex.clone(),
            });

        let target_group = focused_hash
            .as_deref()
            .and_then(|h| report.groups.iter().find(|g| g.hash_hex == h))
            .or_else(|| {
                report
                    .groups
                    .iter()
                    .find(|g| g.paths.iter().any(|p| self.selected_dupe_paths.contains(p)))
            });

        let Some(group) = target_group else {
            self.set_banner(StatusLevel::Info, tr(self.language, "disk.dupes_empty"));
            return Vec::new();
        };

        if group.paths.len() < 2 {
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "disk.dupe_keep_one_warn"),
            );
            return Vec::new();
        }

        let selected_in_group: Vec<PathBuf> = group
            .paths
            .iter()
            .filter(|p| self.selected_dupe_paths.contains(*p))
            .cloned()
            .collect();
        let unselected_in_group: Vec<PathBuf> = group
            .paths
            .iter()
            .filter(|p| !self.selected_dupe_paths.contains(*p))
            .cloned()
            .collect();

        let (keep, targets) = if !selected_in_group.is_empty() && !unselected_in_group.is_empty() {
            (unselected_in_group[0].clone(), selected_in_group)
        } else {
            (group.paths[0].clone(), group.paths[1..].to_vec())
        };

        let reclaim_str = format_bytes(group.file_size.saturating_mul(targets.len() as u64));
        let (title, message) = match action {
            DedupeAction::Reflink => (
                tr(self.language, "dedupe.action_reflink").to_string(),
                tr_pick(
                    self.language,
                    &format!(
                        "{}\n\nKeep: {}\nTargets: {} file(s) ({reclaim_str})",
                        tr(self.language, "dedupe.reflink_desc"),
                        keep.display(),
                        targets.len(),
                    ),
                    &format!(
                        "{}\n\nGiữ gốc: {}\nMục tiêu: {} tệp ({reclaim_str})",
                        tr(self.language, "dedupe.reflink_desc"),
                        keep.display(),
                        targets.len(),
                    ),
                )
                .to_string(),
            ),
            DedupeAction::Hardlink => (
                tr(self.language, "dedupe.action_hardlink").to_string(),
                tr_pick(
                    self.language,
                    &format!(
                        "WARNING: {}\n\nKeep: {}\nTargets: {} file(s) ({reclaim_str})",
                        tr(self.language, "dedupe.hardlink_warn"),
                        keep.display(),
                        targets.len(),
                    ),
                    &format!(
                        "CẢNH BÁO: {}\n\nGiữ gốc: {}\nMục tiêu: {} tệp ({reclaim_str})",
                        tr(self.language, "dedupe.hardlink_warn"),
                        keep.display(),
                        targets.len(),
                    ),
                )
                .to_string(),
            ),
            DedupeAction::Trash => (
                tr(self.language, "dedupe.action_trash").to_string(),
                format!("Move {} file(s) ({reclaim_str}) to Trash?", targets.len()),
            ),
            DedupeAction::ExtentDedupe => (
                tr(self.language, "dedupe.action_extent").to_string(),
                tr_pick(
                    self.language,
                    &format!(
                        "{}\n\nKeep: {}\nTargets: {} file(s) ({reclaim_str})",
                        tr(self.language, "dedupe.extent_desc"),
                        keep.display(),
                        targets.len(),
                    ),
                    &format!(
                        "{}\n\nGiữ gốc: {}\nMục tiêu: {} tệp ({reclaim_str})",
                        tr(self.language, "dedupe.extent_desc"),
                        keep.display(),
                        targets.len(),
                    ),
                )
                .to_string(),
            ),
        };

        self.confirm_modal = Some(ConfirmModal {
            title,
            message,
            action: ConfirmAction::DeduplicateZeroLoss {
                keep,
                targets,
                action,
            },
        });
        Vec::new()
    }

    pub(super) fn add_focused_disk_node_to_basket(&mut self) {
        let target: Option<(PathBuf, u64, bool)> = match self.disk_subview {
            DiskSubView::Tree => {
                if self.disk_view_mode == SpaceLensViewMode::FlatFiles {
                    let files = self.filtered_flat_files();
                    let idx = clamp_index(self.disk_selected, files.len());
                    files.get(idx).map(|f| {
                        (
                            f.path.clone(),
                            self.disk_size_basis_bytes(f.size_bytes, f.apparent_bytes),
                            false,
                        )
                    })
                } else if self.disk_bar_mode {
                    let has_parent = !self.disk_breadcrumb.is_empty();
                    let parent_offset = usize::from(has_parent);
                    let rows = self.disk_nested_bar_rows(12);
                    let total_len = rows.len() + parent_offset;
                    let idx = clamp_index(self.disk_selected, total_len);
                    if has_parent && idx == 0 {
                        None
                    } else {
                        rows.get(idx.saturating_sub(parent_offset))
                            .filter(|r| r.depth > 0)
                            .map(|r| (r.path.clone(), r.size_bytes, r.is_dir))
                    }
                } else {
                    let has_parent = !self.disk_breadcrumb.is_empty();
                    let children = self.filtered_disk_children();
                    let total_len = children.len() + usize::from(has_parent);
                    let idx = clamp_index(self.disk_selected, total_len);
                    if has_parent && idx == 0 {
                        None
                    } else {
                        let child_idx = if has_parent { idx - 1 } else { idx };
                        children
                            .get(child_idx)
                            .map(|c| (c.path.clone(), self.disk_size_basis.node_bytes(c), c.is_dir))
                    }
                }
            }
            DiskSubView::LargeOld
            | DiskSubView::Duplicates
            | DiskSubView::Basket
            | DiskSubView::Insights => None,
        };
        let Some((path, size_bytes, is_dir)) = target else {
            self.set_banner(StatusLevel::Info, tr(self.language, "cleaner.no_selection"));
            return;
        };
        let is_cloud_placeholder = self
            .disk_scan_extras
            .as_ref()
            .and_then(|e| e.provenance_by_path.get(&path))
            .is_some_and(|f| f.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER));
        let effective_size_bytes = if is_cloud_placeholder { 0 } else { size_bytes };
        let outcome = self
            .collector_basket
            .add(&path, effective_size_bytes, is_dir);
        let msg = match outcome {
            BasketAddOutcome::Added => format!(
                "{}: {} ({} · {})",
                tr(self.language, "space_lens.basket_add"),
                path.display(),
                self.collector_basket.len(),
                format_bytes(self.collector_basket.total_bytes())
            ),
            BasketAddOutcome::AlreadyPresent => tr_pick(
                self.language,
                &format!("Already in Collector Basket: {}", path.display()),
                &format!("Đã có trong Giỏ thu gom: {}", path.display()),
            )
            .to_string(),
            BasketAddOutcome::AlreadyCoveredByAncestor => tr_pick(
                self.language,
                &format!("Parent directory already in basket: {}", path.display()),
                &format!("Thư mục cha đã có trong giỏ: {}", path.display()),
            )
            .to_string(),
            BasketAddOutcome::ReplacedChildren(n) => format!(
                "{}: {} (replaced {n} child entry/entries)",
                tr(self.language, "space_lens.basket_add"),
                path.display()
            ),
        };
        self.set_banner(StatusLevel::Info, msg);
    }

    pub(super) fn request_clean_collector_basket(&mut self) -> Vec<TuiEffect> {
        if self.collector_basket.is_empty() {
            self.set_banner(
                StatusLevel::Info,
                tr(self.language, "space_lens.basket_empty"),
            );
            return Vec::new();
        }
        let items = self.collector_basket.items().to_vec();
        let total_bytes = self.collector_basket.total_bytes();
        let preview: Vec<String> = items
            .iter()
            .take(5)
            .map(|i| format!("  • {} ({})", i.path.display(), format_bytes(i.size_bytes)))
            .collect();
        let extra = if items.len() > 5 {
            format!("\n  ... +{}", items.len() - 5)
        } else {
            String::new()
        };
        let preview_block = format!("{}{extra}", preview.join("\n"));
        let message = self.format_deletion_confirm_message(
            "staged Collector Basket item(s)",
            "mục trong Giỏ thu gom",
            items.len(),
            total_bytes,
            0,
            Some(&preview_block),
        );
        self.basket_risk_review = Some(BasketRiskReviewState {
            scanning: true,
            reports: Vec::new(),
            acknowledged: false,
            error: None,
        });
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "space_lens.basket_confirm_title").to_string(),
            message,
            action: ConfirmAction::CleanCollectorBasket {
                items: items.clone(),
            },
        });
        vec![TuiEffect::DispatchCore(
            CoreCommand::InspectCollectorBasketRisks { items },
        )]
    }

    pub(super) fn effects_for_disk_subview(&mut self) -> Vec<TuiEffect> {
        let mut effects = Vec::new();
        let root = self.disk_root.clone();
        match self.disk_subview {
            DiskSubView::Tree | DiskSubView::Basket => {}
            DiskSubView::LargeOld => {
                let large_is_fresh = !self.disk_rescan_needed
                    && self.large_files_scanned_root.as_deref() == Some(root.as_path());
                if !large_is_fresh
                    && !self.is_scan_active(BusyOp::DiskLargeOld, Some("scan.large_old"))
                {
                    self.pending_large_files_root = Some(root.clone());
                    let scan_label = tr(self.language, "status.scanning").to_string();
                    self.start_busy(BusyOp::DiskLargeOld, Some(scan_label));
                    effects.push(TuiEffect::DispatchCore(CoreCommand::FindLargeOld {
                        root,
                        filter: LargeOldFilter {
                            min_size_bytes: self.large_threshold_bytes(),
                            min_age_days: self.large_age_filter.min_days(),
                            top: 500,
                            include_cloud_placeholders: self.large_include_cloud_placeholders,
                        },
                    }));
                }
            }
            DiskSubView::Duplicates => {
                if self.broken_files.is_none()
                    && !self.is_scan_active(BusyOp::DiskBrokenFiles, Some("scan.broken_files"))
                {
                    self.start_busy(BusyOp::DiskBrokenFiles, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanBrokenFiles {
                        root,
                        check_bad_extensions: true,
                    }));
                }
            }
            DiskSubView::Insights => {
                if self.hidden_space_insights.is_empty() {
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ListHiddenSpaceInsights,
                    ));
                }
                if self.disk_snapshots.is_empty() {
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ListDiskSnapshots {
                        root: None,
                        limit: 20,
                    }));
                }
                if self.volume_space_breakdown.is_none() {
                    let bd_root = self
                        .disk_tree
                        .as_ref()
                        .map(|n| n.path.clone())
                        .unwrap_or(root);
                    let scanned_bytes = self.disk_tree.as_ref().map_or(0, |n| n.size_bytes);
                    let cloud_apparent_bytes = self
                        .cloud_storage
                        .as_ref()
                        .map_or(0, |c| c.total_hydrated_bytes);
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::InspectVolumeSpaceBreakdown {
                            root: bd_root,
                            scanned_bytes,
                            cloud_apparent_bytes,
                        },
                    ));
                }
            }
        }
        effects
    }

    pub(super) fn activate_focused_hidden_insight(&mut self) -> Vec<TuiEffect> {
        let idx = clamp_index(
            self.disk_insights_selected,
            self.hidden_space_insights.len(),
        );
        let Some(ins) = self.hidden_space_insights.get(idx).cloned() else {
            self.set_banner(StatusLevel::Info, tr(self.language, "cleaner.no_selection"));
            return Vec::new();
        };
        match classify_hidden_space_insight(&ins) {
            HiddenSpaceInsightGuidance::Actionable(plan) => {
                let size_str = format_bytes(plan.size_bytes);
                let impact = plan.impact_summary(self.language);
                let message = tr_pick(
                    self.language,
                    &format!(
                        "{} ({size_str})\nCommand: {}\n\n{impact}",
                        plan.label, plan.command_display
                    ),
                    &format!(
                        "{} ({size_str})\nLệnh: {}\n\n{impact}",
                        plan.label, plan.command_display
                    ),
                )
                .to_string();
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "disk.hidden_insights_title").to_string(),
                    message,
                    action: ConfirmAction::CleanHiddenSpaceInsight {
                        insight_id: ins.id,
                        action: plan.action,
                    },
                });
                Vec::new()
            }
            HiddenSpaceInsightGuidance::ReviewInLargeOld { path, min_age_days } => {
                self.disk_subview = DiskSubView::LargeOld;
                self.disk_selected = 0;
                if !self.guard_scan_not_active(BusyOp::DiskLargeOld, Some("scan.large_old")) {
                    return Vec::new();
                }
                self.pending_large_files_root = Some(path.clone());
                let scan_label = tr(self.language, "status.scanning").to_string();
                self.start_busy(BusyOp::DiskLargeOld, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::FindLargeOld {
                    root: path,
                    filter: LargeOldFilter {
                        min_size_bytes: self.large_threshold_bytes(),
                        min_age_days: Some(min_age_days),
                        top: 500,
                        include_cloud_placeholders: self.large_include_cloud_placeholders,
                    },
                })]
            }
            HiddenSpaceInsightGuidance::ManualOnly { note_en, note_vi } => {
                let note = tr_pick(self.language, note_en, note_vi);
                self.set_banner_only(StatusLevel::Info, note);
                self.push_toast(StatusLevel::Info, "disk", note);
                Vec::new()
            }
        }
    }

    pub(super) fn disk_size_basis_bytes(&self, allocated: u64, apparent: u64) -> u64 {
        match self.disk_size_basis {
            DiskSizeBasis::Allocated => allocated,
            DiskSizeBasis::Apparent => apparent,
        }
    }

    pub(super) fn pop_disk_breadcrumb_rehighlighting_child(&mut self) {
        let Some(exited_name) = self.disk_breadcrumb.pop() else {
            self.disk_selected = 0;
            return;
        };
        self.select_disk_child_by_name(&exited_name);
    }

    pub(super) fn select_disk_child_by_name(&mut self, child_name: &str) {
        let has_parent = !self.disk_breadcrumb.is_empty();
        let parent_offset = usize::from(has_parent);
        if self.disk_view_mode == SpaceLensViewMode::Tree && self.disk_bar_mode {
            let rows = self.disk_nested_bar_rows(12);
            if let Some(pos) = rows
                .iter()
                .position(|r| r.depth == 1 && r.name == child_name)
            {
                self.disk_selected = pos + parent_offset;
                return;
            }
        } else {
            let children = self.filtered_disk_children();
            if let Some(pos) = children.iter().position(|c| c.name == child_name) {
                self.disk_selected = pos + parent_offset;
                return;
            }
        }
        self.disk_selected = 0;
    }

    pub(super) fn select_media_similars_with_strategy(&mut self) {
        let Some(report) = &self.media_duplicates else {
            self.set_banner(
                StatusLevel::Info,
                tr(self.language, "disk.media_dupes_empty"),
            );
            return;
        };
        let priority = (!self
            .config
            .media_selection_learning
            .path_priority
            .is_empty())
        .then_some(
            self.config
                .media_selection_learning
                .path_priority
                .as_slice(),
        );
        let candidates =
            select_media_similars(&report.groups, self.media_select_strategy, priority);
        let mut added = 0usize;
        for path in candidates {
            if self.media_selected.insert(path) {
                added += 1;
            }
        }
        let strategy_lbl = tr(
            self.language,
            media_strategy_i18n_key(self.media_select_strategy),
        );
        let msg = tr_fmt(
            self.language,
            "disk.media_similars_selected_notice",
            &[("count", &added.to_string()), ("strategy", strategy_lbl)],
        );
        self.set_banner(StatusLevel::Success, msg);
    }
}

pub(crate) fn media_strategy_i18n_key(strategy: SmartSelectStrategy) -> &'static str {
    match strategy {
        SmartSelectStrategy::LowestResolution => "disk.media_strategy_lowest_res",
        SmartSelectStrategy::SmallestSize => "disk.media_strategy_smallest",
        SmartSelectStrategy::OldestModified => "disk.media_strategy_oldest",
        SmartSelectStrategy::NewestModified => "disk.media_strategy_newest",
        SmartSelectStrategy::PathPriority => "disk.media_strategy_path_prio",
    }
}
