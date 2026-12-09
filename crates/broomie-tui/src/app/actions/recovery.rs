use std::path::PathBuf;

use broomie_core::CoreCommand;
use broomie_core::monitor::SmartHealthGrade;
use broomie_core::recovery::{
    ConflictPolicy, DdrescueOptions, MdatStrategy, MediaCategory, RecoveryScanConfig,
    RecoverySourceKind, ScanCategories, ScanMode,
};
use chrono::Utc;

use crate::action::Action;
use crate::components::widgets::format_bytes;
use crate::i18n::{tr, tr_fmt, tr_pick};

use crate::app::state::{
    AppState, BusyOp, ConfirmAction, ConfirmModal, FocusPane, PromptAction, PromptModal,
    RecoverySubView, StatusLevel, TabId, TuiEffect, clamp_index, sanitize_drive_image_stem,
};

use super::ActionDispatch;

impl AppState {
    pub(super) fn apply_recovery_action(&mut self, action: Action) -> ActionDispatch {
        let mut effects = Vec::new();
        match action {
            Action::RecoveryCreateDdrescueImage => {
                effects.extend(self.request_create_ddrescue_image());
            }
            Action::RecoverySearchLostPartitions => {
                self.active_tab = TabId::Recovery;
                self.recovery_subview = RecoverySubView::Partitions;
                self.focus_pane = FocusPane::Master;
                effects.extend(self.request_search_lost_partitions());
            }
            Action::RecoveryScanSelectedPartition => {
                effects.extend(self.request_scan_selected_lost_partition());
            }
            Action::RecoveryUndo => {
                if let Some(session) = self.recovery_undo_sessions.first() {
                    let item_ids: Vec<String> =
                        session.matched_items.iter().map(|i| i.id.clone()).collect();
                    if item_ids.is_empty() {
                        self.set_banner(
                            StatusLevel::Warning,
                            tr(self.language, "recovery.undo.empty"),
                        );
                    } else {
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "recovery.confirm.restore_title").to_string(),
                            message: tr_pick(
                                self.language,
                                &format!(
                                    "1-Click Undo clean session `{}` ({} item(s), {})?",
                                    session.session_id,
                                    item_ids.len(),
                                    format_bytes(session.total_bytes),
                                ),
                                &format!(
                                    "Hoàn tác phiên dọn `{}` ({} mục, {})?",
                                    session.session_id,
                                    item_ids.len(),
                                    format_bytes(session.total_bytes),
                                ),
                            )
                            .to_string(),
                            action: ConfirmAction::RecoveryUndoSession {
                                session_id: session.session_id.clone(),
                                item_ids,
                            },
                        });
                    }
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "recovery.undo.empty"));
                }
            }
            Action::RecoveryEmptyTrash => {
                if self.backend_read_only {
                    let msg = tr(self.language, "gui.cleaner.read_only_blocked").to_string();
                    self.set_banner_only(StatusLevel::Warning, msg.clone());
                    self.push_toast(StatusLevel::Warning, "recovery", msg);
                    return ActionDispatch::HandledSkipUpdateFlush(effects);
                }
                if self.recovery_trash_scanned
                    && self.recovery_trash_items.is_empty()
                    && self.recovery_trash_permission_notices.is_empty()
                    && self.post_clean_trash_pending_bytes == 0
                {
                    let msg = tr_pick(
                        self.language,
                        "OS Trash is already empty.",
                        "Thùng rác HĐH hiện đang trống.",
                    )
                    .to_string();
                    self.set_banner_only(StatusLevel::Info, msg.clone());
                    self.push_toast(StatusLevel::Info, "recovery", msg);
                    return ActionDispatch::HandledSkipUpdateFlush(effects);
                }
                let item_count = self.recovery_trash_items.len();
                let total_bytes: u64 = self
                    .recovery_trash_items
                    .iter()
                    .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                let size_str = format_bytes(total_bytes.max(self.post_clean_trash_pending_bytes));
                let title =
                    tr_pick(self.language, "Empty OS Trash", "Dọn sạch Thùng rác HĐH").to_string();
                let message = tr_pick(
                    self.language,
                    &if item_count > 0 {
                        format!(
                            "PERMANENTLY EMPTY OS Trash ({item_count} item(s), {size_str})?\n\nAll trashed files and folders will be permanently deleted and cannot be undone."
                        )
                    } else if self.post_clean_trash_pending_bytes > 0 {
                        format!(
                            "PERMANENTLY EMPTY OS Trash (at least {size_str} moved to Trash)?\n\nAll trashed files and folders will be permanently deleted and cannot be undone."
                        )
                    } else {
                        "PERMANENTLY EMPTY OS Trash?\n\nAll accessible items currently in OS Trash / Recycle Bin will be permanently deleted and cannot be undone.".to_string()
                    },
                    &if item_count > 0 {
                        format!(
                            "DỌN SẠCH VĨNH VIỄN Thùng rác HĐH ({item_count} mục, {size_str})?\n\nToàn bộ tệp và thư mục trong Thùng rác sẽ bị xóa vĩnh viễn và không thể hoàn tác."
                        )
                    } else if self.post_clean_trash_pending_bytes > 0 {
                        format!(
                            "DỌN SẠCH VĨNH VIỄN Thùng rác HĐH (ít nhất {size_str} vừa chuyển vào Thùng rác)?\n\nToàn bộ tệp và thư mục trong Thùng rác sẽ bị xóa vĩnh viễn và không thể hoàn tác."
                        )
                    } else {
                        "DỌN SẠCH VĨNH VIỄN Thùng rác HĐH?\n\nTất cả mục có thể truy cập trong Thùng rác HĐH sẽ bị xóa vĩnh viễn và không thể hoàn tác.".to_string()
                    },
                )
                .to_string();
                self.confirm_modal = Some(ConfirmModal {
                    title,
                    message,
                    action: ConfirmAction::RecoveryEmptyTrash,
                });
            }
            Action::RecoveryToggleScanMode => {
                self.recovery_scan_mode = match self.recovery_scan_mode {
                    ScanMode::UnusedOnly => ScanMode::FullRaw,
                    ScanMode::FullRaw => ScanMode::UnusedOnly,
                };
            }
            Action::RecoveryToggleTreeView => {
                self.recovery_view_tree_mode = !self.recovery_view_tree_mode;
                self.mark_dirty_and_clamp_selections();
            }
            Action::RecoveryPreview => {
                if let Some(session_id) = self.recovery_scan_session_id.clone()
                    && let Some(cand) = self.selected_deep_scan_candidate()
                {
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::PreviewRecoveryCandidate {
                            session_id,
                            candidate_id: cand.id,
                            unlocked_session_id: self.unlocked_volume_session_id.clone(),
                        },
                    ));
                }
            }
            Action::RecoveryCreateImage => {
                if let Some(drive) = self
                    .recovery_drives
                    .get(clamp_index(
                        self.recovery_drive_selected,
                        self.recovery_drives.len(),
                    ))
                    .cloned()
                {
                    let stem = sanitize_drive_image_stem(&drive.id);
                    let dest_img_path = self.recovery_export_dest.join(format!("{stem}.img"));
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "recovery.imaging.create").to_string(),
                        message: tr_pick(
                            self.language,
                            &format!(
                                "Create disk image of `{}` at `{}`?",
                                drive.device_path.display(),
                                dest_img_path.display()
                            ),
                            &format!(
                                "Tạo ảnh đĩa của `{}` tại `{}`?",
                                drive.device_path.display(),
                                dest_img_path.display()
                            ),
                        )
                        .to_string(),
                        action: ConfirmAction::RecoveryCreateImage {
                            source_path: drive.device_path,
                            dest_img_path,
                        },
                    });
                } else if self
                    .guard_scan_not_active(BusyOp::RecoveryDrives, Some("scan.recovery_drives"))
                {
                    self.start_busy(BusyOp::RecoveryDrives, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives));
                }
            }
            Action::RecoveryDeleteSession => {
                if let Some(session) = self.recovery_sessions.get(clamp_index(
                    self.recovery_session_selected,
                    self.recovery_sessions.len(),
                )) {
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "recovery.sessions.delete").to_string(),
                        message: tr_pick(
                            self.language,
                            &format!("Delete saved recovery session `{}`?", session.id),
                            &format!("Xóa phiên khôi phục đã lưu `{}`?", session.id),
                        )
                        .to_string(),
                        action: ConfirmAction::RecoveryDeleteSession {
                            session_id: session.id.clone(),
                        },
                    });
                }
            }
            Action::RecoveryToggleAllowFailingDrive => {
                if self.recovery_allow_failing_drive {
                    self.recovery_allow_failing_drive = false;
                    let msg = tr(
                        self.language,
                        "tui.action.failing_drive_safety_override_disable",
                    );
                    self.set_banner(StatusLevel::Info, msg);
                } else {
                    let source_path = self
                        .recovery_blocked_drive_reason
                        .as_ref()
                        .map(|(p, _)| p.clone())
                        .filter(|p| !p.as_os_str().is_empty())
                        .or_else(|| {
                            self.recovery_drives
                                .get(clamp_index(
                                    self.recovery_drive_selected,
                                    self.recovery_drives.len(),
                                ))
                                .map(|d| d.device_path.clone())
                        });
                    if let Some(source_path) = source_path {
                        let reason_part = self
                            .recovery_blocked_drive_reason
                            .as_ref()
                            .map(|(_, r)| format!("\n\n{r}"))
                            .unwrap_or_default();
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "smart.failing").to_string(),
                            message: format!(
                                "{}{reason_part}\n\n{}\n{}",
                                tr(self.language, "smart.gate_blocked"),
                                tr(self.language, "smart.image_first_cta"),
                                tr(self.language, "smart.override_failing"),
                            ),
                            action: ConfirmAction::RecoveryOverrideFailingDrive { source_path },
                        });
                    } else if self
                        .guard_scan_not_active(BusyOp::RecoveryDrives, Some("scan.recovery_drives"))
                    {
                        self.start_busy(BusyOp::RecoveryDrives, None);
                        effects.push(TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives));
                    }
                }
            }
            Action::OpenRecoveryVault => {
                self.active_tab = TabId::Recovery;
                self.recovery_subview = RecoverySubView::Vault;
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                effects.extend(self.effects_for_recovery_subview());
            }
            Action::RecoveryVaultRestore => {
                self.request_restore_vault_entry();
            }
            Action::RecoveryVaultPrune => {
                self.request_prune_vault_expired();
            }
            Action::RecoveryRepairMp4 => {
                self.active_tab = TabId::Recovery;
                self.request_repair_mp4();
            }
            Action::JumpToRecoveryImageFirst => {
                let failing = self
                    .predictive_smart_reports
                    .iter()
                    .find(|r| r.grade == SmartHealthGrade::Failing || r.recommend_image_first);
                self.active_tab = TabId::Recovery;
                self.recovery_subview = RecoverySubView::SessionsImaging;
                if let Some(rep) = failing {
                    self.recovery_scan_source_path = Some(PathBuf::from(&rep.device_id));
                    let msg = tr_pick(
                        self.language,
                        &format!(
                            "SMART Alert on {} — switched to Recovery Image-First view. Press [i] or [D] to image drive!",
                            rep.device_id
                        ),
                        &format!(
                            "Cảnh báo SMART trên {} — đã chuyển sang Tạo ảnh đĩa Khôi phục!",
                            rep.device_id
                        ),
                    )
                    .to_string();
                    self.set_banner(StatusLevel::Warning, msg);
                }
                effects.extend(self.effects_for_recovery_subview());
            }
            Action::PromptVaultProtectFile => {
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Protect File in Recovery Vault",
                        "Bảo vệ Tệp trong Kho Khôi phục",
                    ),
                    tr_pick(
                        self.language,
                        "Enter full path of file to snapshot into CoW Vault:",
                        "Nhập đường dẫn tệp cần lưu bản sao bảo vệ:",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    self.paths.home.display().to_string(),
                    false,
                    PromptAction::ProtectVaultFilePath,
                ));
            }
            Action::PromptVaultRestoreDest => {
                let entries = self.filtered_vault_entries();
                if let Some(entry) = entries
                    .get(clamp_index(self.vault_selected, entries.len()))
                    .copied()
                {
                    let (title, hint) = (
                        tr_pick(
                            self.language,
                            "Restore Vault Entry to Custom Destination",
                            "Khôi phục Từ Kho tới Đích Tùy chọn",
                        ),
                        tr_pick(
                            self.language,
                            "Enter custom restore path (empty restores to original location):",
                            "Nhập đường dẫn đích (để trống = khôi phục về vị trí gốc):",
                        ),
                    );
                    self.prompt_modal = Some(PromptModal::new(
                        title,
                        hint,
                        entry.original_path.clone(),
                        false,
                        PromptAction::VaultRestoreDestPath {
                            entry_id: entry.id.clone(),
                            original_path: PathBuf::from(&entry.original_path),
                        },
                    ));
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "vault.empty"));
                }
            }
            Action::RecoveryPromptCustomSourceOrDest => {
                if self.recovery_subview == RecoverySubView::DeepScan
                    && !self.recovery_candidates.is_empty()
                {
                    let (title, hint) = (
                        tr_pick(
                            self.language,
                            "Recovery Export Destination",
                            "Thư mục Đích Xuất Khôi phục",
                        ),
                        tr_pick(
                            self.language,
                            "Enter directory on a separate drive for exported files:",
                            "Nhập thư mục trên ổ đĩa khác để xuất tệp:",
                        ),
                    );
                    self.prompt_modal = Some(PromptModal::new(
                        title,
                        hint,
                        self.recovery_export_dest.display().to_string(),
                        false,
                        PromptAction::RecoveryExportDestPath,
                    ));
                } else {
                    let default_src = self
                        .recovery_scan_source_path
                        .clone()
                        .unwrap_or_else(|| self.recovery_export_dest.join("disk.img"));
                    let (title, hint) = (
                        tr_pick(
                            self.language,
                            "Inspect Custom Disk / Image Source",
                            "Kiểm tra Nguồn Đĩa / Ảnh .img Tùy chọn",
                        ),
                        tr_pick(
                            self.language,
                            "Enter device path or raw .img file path:",
                            "Nhập đường dẫn thiết bị hoặc tệp .img:",
                        ),
                    );
                    self.prompt_modal = Some(PromptModal::new(
                        title,
                        hint,
                        default_src.display().to_string(),
                        false,
                        PromptAction::RecoveryCustomSourcePath,
                    ));
                }
            }
            Action::RecoveryToggleConflictPolicy => {
                self.recovery_conflict_policy = match self.recovery_conflict_policy {
                    ConflictPolicy::Rename => ConflictPolicy::Skip,
                    ConflictPolicy::Skip => ConflictPolicy::Rename,
                };
                let lbl = match self.recovery_conflict_policy {
                    ConflictPolicy::Rename => tr_pick(
                        self.language,
                        "Conflict Policy: Auto-Rename",
                        "Xung đột tên tệp: Tự đổi tên",
                    ),
                    _ => tr_pick(
                        self.language,
                        "Conflict Policy: Skip Existing",
                        "Xung đột tên tệp: Bỏ qua nếu đã tồn tại",
                    ),
                };
                self.set_banner(StatusLevel::Info, lbl);
            }
            Action::RecoveryToggleDryRun => {
                self.recovery_dry_run = !self.recovery_dry_run;
                self.mp4_repair_dry_run = self.recovery_dry_run;
                let lbl = if self.recovery_dry_run {
                    tr_pick(
                        self.language,
                        "Recovery Restore/Export Dry-Run: ON",
                        "Chạy thử Khôi phục/Xuất: BẬT",
                    )
                } else {
                    tr_pick(
                        self.language,
                        "Recovery Restore/Export Dry-Run: OFF (Live)",
                        "Chạy thử Khôi phục/Xuất: TẮT (Thật)",
                    )
                };
                self.set_banner(StatusLevel::Info, lbl);
            }
            Action::RecoveryCycleRecoverabilityFilter => {
                self.recovery_recoverability_filter = self.recovery_recoverability_filter.next();
                self.recovery_candidate_selected = 0;
                self.mark_dirty_and_clamp_selections();
                if let Some(session_id) = self.recovery_scan_session_id.clone()
                    && self.guard_scan_not_active(BusyOp::RecoverySessionLoad, None)
                {
                    self.start_busy(BusyOp::RecoverySessionLoad, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::LoadRecoverySession {
                        session_id,
                        category: None,
                        recoverability: self.recovery_recoverability_filter.as_core_str(),
                        search: (!self.search_input.value().trim().is_empty())
                            .then(|| self.search_input.value().to_string()),
                        limit: usize::MAX,
                        offset: 0,
                    }));
                }
            }
            Action::RecoveryCycleMediaCategoryFilter => {
                let all = ScanCategories::all();
                self.recovery_categories = if self.recovery_categories == all {
                    ScanCategories::from_slice(&[MediaCategory::Image])
                } else if self.recovery_categories.contains(MediaCategory::Image) {
                    ScanCategories::from_slice(&[MediaCategory::Video])
                } else if self.recovery_categories.contains(MediaCategory::Video) {
                    ScanCategories::from_slice(&[MediaCategory::Audio])
                } else if self.recovery_categories.contains(MediaCategory::Audio) {
                    ScanCategories::from_slice(&[MediaCategory::Document])
                } else if self.recovery_categories.contains(MediaCategory::Document) {
                    ScanCategories::from_slice(&[MediaCategory::Archive])
                } else {
                    all
                };
                self.recovery_candidate_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            Action::RecoveryHexStep(dir) => {
                if let Some(src) = self
                    .recovery_source_hex
                    .as_ref()
                    .map(|(p, _, _)| p.clone())
                    .or_else(|| self.recovery_scan_source_path.clone())
                    .or_else(|| {
                        self.recovery_drives
                            .get(clamp_index(
                                self.recovery_drive_selected,
                                self.recovery_drives.len(),
                            ))
                            .map(|d| d.device_path.clone())
                    })
                {
                    if dir < 0 {
                        self.recovery_hex_offset = self.recovery_hex_offset.saturating_sub(512);
                    } else {
                        self.recovery_hex_offset = self.recovery_hex_offset.saturating_add(512);
                    }
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ReadRecoverySourceHex {
                            source_path: src,
                            offset: self.recovery_hex_offset,
                            length: 512,
                        },
                    ));
                } else {
                    let msg = tr_pick(
                        self.language,
                        "Select a drive or inspect an .img first.",
                        "Hãy chọn ổ đĩa hoặc kiểm tra tệp .img trước.",
                    );
                    self.set_banner(StatusLevel::Info, msg);
                }
            }
            Action::RecoveryPromptHexOffset => {
                if let Some(src) = self
                    .recovery_source_hex
                    .as_ref()
                    .map(|(p, _, _)| p.clone())
                    .or_else(|| self.recovery_scan_source_path.clone())
                    .or_else(|| {
                        self.recovery_drives
                            .get(clamp_index(
                                self.recovery_drive_selected,
                                self.recovery_drives.len(),
                            ))
                            .map(|d| d.device_path.clone())
                    })
                {
                    let (title, hint) = (
                        tr_pick(
                            self.language,
                            "Inspect Hex Sector Offset",
                            "Kiểm tra Offset Sector Hex",
                        ),
                        tr_pick(
                            self.language,
                            "Enter hex (`0x1000`) or decimal byte offset:",
                            "Nhập offset byte hex (`0x1000`) hoặc thập phân:",
                        ),
                    );
                    self.prompt_modal = Some(PromptModal::new(
                        title,
                        hint,
                        format!("0x{:x}", self.recovery_hex_offset),
                        false,
                        PromptAction::RecoveryHexOffset { source_path: src },
                    ));
                } else {
                    let msg = tr_pick(
                        self.language,
                        "Select a drive or inspect an .img first.",
                        "Hãy chọn ổ đĩa hoặc kiểm tra tệp .img trước.",
                    );
                    self.set_banner(StatusLevel::Info, msg);
                }
            }
            Action::RecoveryCycleDdrescueRetries => {
                self.ddrescue_max_retries = match self.ddrescue_max_retries {
                    0 => 2,
                    2 => 5,
                    _ => 0,
                };
                let msg = tr_pick(
                    self.language,
                    &format!("ddrescue Max Retries: {}x", self.ddrescue_max_retries),
                    &format!(
                        "Số lần thử lại tối đa ddrescue: {}x",
                        self.ddrescue_max_retries
                    ),
                )
                .to_string();
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::RecoveryPromptDdrescueMapfile => {
                let source_path = self
                    .recovery_drives
                    .get(clamp_index(
                        self.recovery_drive_selected,
                        self.recovery_drives.len(),
                    ))
                    .map(|d| (d.id.clone(), d.device_path.clone()))
                    .or_else(|| {
                        self.recovery_scan_source_path
                            .clone()
                            .map(|p| ("source".to_string(), p))
                    });
                if let Some((id, src)) = source_path {
                    let stem = sanitize_drive_image_stem(&id);
                    let image_path = self
                        .recovery_export_dest
                        .join(format!("{stem}.ddrescue.img"));
                    let mapfile_path = self
                        .recovery_export_dest
                        .join(format!("{stem}.ddrescue.mapfile"));
                    let (title, hint) = (
                        tr_pick(
                            self.language,
                            "ddrescue Mapfile Path",
                            "Đường dẫn Mapfile ddrescue",
                        ),
                        tr_pick(
                            self.language,
                            "Enter .mapfile path for resumable 4-phase imaging:",
                            "Nhập đường dẫn .mapfile cho sao lưu ảnh 4 pha có thể tiếp tục:",
                        ),
                    );
                    self.prompt_modal = Some(PromptModal::new(
                        title,
                        hint,
                        mapfile_path.display().to_string(),
                        false,
                        PromptAction::DdrescueMapfilePath {
                            source_path: src,
                            image_path,
                        },
                    ));
                }
            }
            Action::RecoveryPromptMp4Repair => {
                let default_broken = self.recovery_export_dest.join("broken.mp4");
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "MP4 / MOV Header Repair — Broken File",
                        "Sửa header MP4 / MOV — Tệp hỏng",
                    ),
                    tr_pick(
                        self.language,
                        "Step 1/3: Enter path to broken MP4/MOV file:",
                        "Bước 1/3: Nhập đường dẫn tới tệp MP4/MOV bị hỏng:",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    default_broken.display().to_string(),
                    false,
                    PromptAction::RepairMp4BrokenPath,
                ));
            }
            Action::OpenQuarantineVault => {
                self.active_tab = TabId::Recovery;
                self.recovery_subview = RecoverySubView::Quarantine;
                effects.extend(self.effects_for_recovery_subview());
            }
            Action::PromptQuarantineFile => {
                let seed = self
                    .focused_clean_item()
                    .map(|i| i.path.display().to_string())
                    .unwrap_or_default();
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "quarantine.quarantine_btn"),
                    tr(self.language, "quarantine.subtitle"),
                    seed,
                    false,
                    PromptAction::QuarantineFilePath,
                ));
            }
            Action::QuarantinePurgeSelected => {
                self.request_purge_quarantined_file();
            }
            Action::ScanCorruptedVideosAndElf => {
                if self
                    .guard_scan_not_active(BusyOp::MediaElfHygiene, Some("scan.media_elf_hygiene"))
                {
                    self.start_busy(BusyOp::MediaElfHygiene, None);
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ScanCorruptedVideosAndElf {
                            root: self.disk_root.clone(),
                            min_elf_bytes: 5 * 1024 * 1024,
                        },
                    ));
                }
            }
            Action::RecoveryPromptUnlockVolume => {
                let source_path = self.active_recovery_source_path().unwrap_or_default();
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "unlock.title"),
                    tr(self.language, "unlock.passphrase_label"),
                    "",
                    true,
                    PromptAction::RecoveryUnlockPassphrase {
                        source_path,
                        partition_offset: 0,
                        partition_length: None,
                    },
                ));
            }
            Action::RecoveryCloseUnlockedVolume => {
                if let Some(session_id) = self.unlocked_volume_session_id.take() {
                    self.unlocked_volume_info = None;
                    effects.push(TuiEffect::DispatchCore(CoreCommand::CloseUnlockedVolume {
                        session_id,
                    }));
                }
            }
            Action::RecoveryToggleDdrescueDomainMap => {
                self.ddrescue_use_domain_map = !self.ddrescue_use_domain_map;
                if self.ddrescue_use_domain_map
                    && let Some(source_path) = self.active_recovery_source_path()
                {
                    let output_mapfile_path = self
                        .ddrescue_domain_mapfile_path
                        .clone()
                        .unwrap_or_else(|| self.recovery_export_dest.join("domain.mapfile"));
                    self.start_busy(
                        BusyOp::RecoveryDdrescueDomainMap,
                        Some(tr(self.language, "ddrescue.domain_map_toggle").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::GenerateDdrescueDomainMapfile {
                            source_path,
                            output_mapfile_path,
                            rescue_allocated_only: self.ddrescue_allocated_only,
                            unlocked_session_id: self.unlocked_volume_session_id.clone(),
                        },
                    ));
                } else {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "ddrescue.domain_map_toggle"),
                    );
                }
            }
            Action::RecoveryPromptDdrescueFillMode => {
                let image_path = self
                    .ddrescue_summary
                    .as_ref()
                    .map(|s| s.image_path.clone())
                    .unwrap_or_else(|| self.recovery_export_dest.join("rescue.img"));
                let mapfile_path = self
                    .ddrescue_summary
                    .as_ref()
                    .map(|s| s.mapfile_path.clone())
                    .unwrap_or_else(|| self.recovery_export_dest.join("rescue.mapfile"));
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "ddrescue.fill_mode_btn"),
                    tr(self.language, "ddrescue.fill_mode_label"),
                    self.ddrescue_fill_marker.clone(),
                    false,
                    PromptAction::RecoveryDdrescueFillMarker {
                        image_path,
                        mapfile_path,
                    },
                ));
            }
            Action::RecoveryAnalyzeBadSectorImpact => {
                let mapfile_path = self
                    .ddrescue_summary
                    .as_ref()
                    .map(|s| s.mapfile_path.clone())
                    .or_else(|| self.ddrescue_domain_mapfile_path.clone());
                if let (Some(mapfile_path), Some(session_id)) =
                    (mapfile_path, self.recovery_scan_session_id.clone())
                {
                    self.start_busy(
                        BusyOp::RecoveryBadSectorImpact,
                        Some(tr(self.language, "ddrescue.corruption_impact_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::AnalyzeDdrescueBadSectorImpact {
                            mapfile_path,
                            session_id,
                        },
                    ));
                } else {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "ddrescue.corruption_impact_btn"),
                    );
                }
            }
            Action::RecoveryCycleMp4Strategy => {
                self.mp4_mdat_strategy = match self.mp4_mdat_strategy {
                    MdatStrategy::StrictSequential => MdatStrategy::InterleavedAvScan,
                    MdatStrategy::InterleavedAvScan => MdatStrategy::MdatHeaderlessRecovery,
                    MdatStrategy::MdatHeaderlessRecovery => MdatStrategy::StrictSequential,
                };
                let label = match self.mp4_mdat_strategy {
                    MdatStrategy::StrictSequential => tr(self.language, "untrunc.strategy_strict"),
                    MdatStrategy::InterleavedAvScan => {
                        tr(self.language, "untrunc.strategy_interleaved")
                    }
                    MdatStrategy::MdatHeaderlessRecovery => {
                        tr(self.language, "untrunc.strategy_headerless")
                    }
                };
                self.set_banner(
                    StatusLevel::Info,
                    format!("{}: {label}", tr(self.language, "untrunc.strategy_label")),
                );
            }
            Action::RecoveryRepairMp4Streaming => {
                let broken_path = self
                    .recovery_candidates
                    .iter()
                    .find(|c| {
                        c.extension.eq_ignore_ascii_case("mp4")
                            || c.extension.eq_ignore_ascii_case("mov")
                    })
                    .and_then(|c| c.original_name.as_deref())
                    .map(|name| self.recovery_export_dest.join(name))
                    .unwrap_or_else(|| self.recovery_export_dest.join("broken.mp4"));
                let reference_path = broken_path.with_file_name("reference.mp4");
                let output_path = broken_path.with_file_name("repaired_streaming.mp4");
                if self.mp4_repair_dry_run {
                    self.start_busy(
                        BusyOp::Mp4Repair,
                        Some(tr(self.language, "untrunc.repair_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::RepairMp4Streaming {
                        broken_path,
                        reference_path,
                        output_path,
                        strategy: self.mp4_mdat_strategy,
                        dry_run: true,
                    }));
                } else {
                    let message = format!(
                        "{}: {}\n{}: {}\n-> {}",
                        tr(self.language, "recovery.mp4_repair.broken"),
                        broken_path.display(),
                        tr(self.language, "recovery.mp4_repair.reference"),
                        reference_path.display(),
                        output_path.display()
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "untrunc.repair_btn").to_string(),
                        message,
                        action: ConfirmAction::RepairMp4Streaming {
                            broken_path,
                            reference_path,
                            output_path,
                            strategy: self.mp4_mdat_strategy,
                            dry_run: false,
                        },
                    });
                }
            }
            Action::RecoveryBuildMacbTimeline => {
                if let Some(session_id) = self.recovery_scan_session_id.clone() {
                    self.start_busy(
                        BusyOp::RecoveryMacbTimeline,
                        Some(tr(self.language, "forensics.macb_title").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::BuildRecoveryMacbTimeline {
                            session_id,
                            cluster_window_secs: 60,
                        },
                    ));
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "forensics.macb_empty"));
                }
            }
            Action::RecoveryPromptKeywordSearch => {
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "forensics.keyword_title"),
                    tr(self.language, "forensics.keyword_input"),
                    "",
                    false,
                    PromptAction::RecoveryKeywordSearchSpec,
                ));
            }
            Action::RecoveryToggleNsrlFilter => {
                self.nsrl_skip_known_good = !self.nsrl_skip_known_good;
                self.set_banner(StatusLevel::Info, tr(self.language, "nsrl.skip_toggle"));
            }
            Action::RecoveryDiffSnapper => {
                let seed = format!(
                    "{}|{}|{}",
                    self.snapper_config_name, self.snapper_pre_id, self.snapper_post_id
                );
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "snapper.title"),
                    tr(self.language, "snapper.diff_btn"),
                    seed,
                    false,
                    PromptAction::RecoverySnapperDiffSpec,
                ));
            }
            Action::RecoveryRollbackSnapper => {
                let config_name = self.snapper_config_name.clone();
                let snapshot_id = self.snapper_pre_id;
                let msg = tr_fmt(
                    self.language,
                    "snapper.rollback_confirm",
                    &[("config", &config_name), ("id", &snapshot_id.to_string())],
                );
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "snapper.rollback_btn").to_string(),
                    message: msg,
                    action: ConfirmAction::RollbackSnapperSnapshot {
                        config_name,
                        snapshot_id,
                        dry_run: self.recovery_dry_run,
                    },
                });
            }
            Action::RecoveryReloadCarvingRules => {
                self.start_busy(
                    BusyOp::RecoveryCarvingRules,
                    Some(tr(self.language, "carver_rules.reload_btn").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(
                    CoreCommand::ReloadExternalCarvingRules { user_path: None },
                ));
            }
            Action::RecoveryPromptAcrStitch => {
                let seed = self
                    .active_recovery_source_path()
                    .unwrap_or_else(|| self.recovery_export_dest.clone())
                    .display()
                    .to_string();
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "acr.title"),
                    tr(self.language, "acr.stitch_btn"),
                    seed,
                    false,
                    PromptAction::RecoveryAcrStitchDir,
                ));
            }
            Action::RecoveryPromptVirtualRaid => {
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "raid.title"),
                    tr(self.language, "raid.members"),
                    "",
                    false,
                    PromptAction::RecoveryVirtualRaidSpec,
                ));
            }
            Action::RecoveryPromptEvacuationPlan => {
                let seed = self
                    .active_recovery_source_path()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| self.disk_root.display().to_string());
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "evac.wizard_title"),
                    tr(self.language, "evac.dest_label"),
                    seed,
                    false,
                    PromptAction::RecoveryEvacuateMount,
                ));
            }
            Action::RecoveryExecuteEvacuation => {
                if let Some(plan) = self.evacuation_plan.clone() {
                    let dest_dir = plan
                        .dest_dir
                        .clone()
                        .unwrap_or_else(|| self.recovery_export_dest.join("evacuation"));
                    let bytes_lbl = format_bytes(plan.total_bytes);
                    let dest_lbl = dest_dir.display().to_string();
                    let msg = tr_fmt(
                        self.language,
                        "evac.confirm",
                        &[
                            ("count", &plan.items.len().to_string()),
                            ("bytes", &bytes_lbl),
                            ("dest", &dest_lbl),
                        ],
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "evac.run_btn").to_string(),
                        message: msg,
                        action: ConfirmAction::ExecuteEmergencyEvacuation {
                            plan: Box::new(plan),
                            dest_dir,
                            allow_unknown_destination: false,
                            include_disk_image_fallback: false,
                            dry_run: self.recovery_dry_run,
                        },
                    });
                } else {
                    effects.extend(self.apply_action(Action::RecoveryPromptEvacuationPlan));
                }
            }
            other => return ActionDispatch::Unhandled(other),
        }
        ActionDispatch::Handled(effects)
    }

    pub(super) fn effects_for_recovery_subview(&mut self) -> Vec<TuiEffect> {
        let label = tr(self.language, "status.scanning").to_string();
        match self.recovery_subview {
            RecoverySubView::TrashUndo => {
                if self.recovery_trash_items.is_empty()
                    && self.recovery_undo_sessions.is_empty()
                    && !self.is_scan_active(BusyOp::RecoveryTrash, Some("scan.recovery_trash"))
                {
                    self.start_busy(BusyOp::RecoveryTrash, Some(label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanTrashAndAuditUndo)]
                } else {
                    Vec::new()
                }
            }
            RecoverySubView::Snapshots => {
                if self.recovery_snapshots.is_empty()
                    && !self
                        .is_scan_active(BusyOp::RecoverySnapshots, Some("scan.recovery_snapshots"))
                {
                    self.start_busy(BusyOp::RecoverySnapshots, Some(label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ListSnapshots)]
                } else {
                    Vec::new()
                }
            }
            RecoverySubView::DeepScan => {
                if self.recovery_drives.is_empty()
                    && !self.is_scan_active(BusyOp::RecoveryDrives, Some("scan.recovery_drives"))
                {
                    self.start_busy(BusyOp::RecoveryDrives, Some(label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives)]
                } else {
                    Vec::new()
                }
            }
            RecoverySubView::SessionsImaging => {
                if self.is_scan_active(BusyOp::RecoverySessions, None) {
                    return Vec::new();
                }
                self.start_busy(BusyOp::RecoverySessions, Some(label));
                let mut eff = vec![TuiEffect::DispatchCore(CoreCommand::ListRecoverySessions {
                    limit: 50,
                })];
                if self.recovery_drives.is_empty()
                    && !self.is_scan_active(BusyOp::RecoveryDrives, Some("scan.recovery_drives"))
                {
                    eff.push(TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives));
                }
                eff
            }
            RecoverySubView::Partitions => {
                if self.recovery_drives.is_empty()
                    && !self.is_scan_active(BusyOp::RecoveryDrives, Some("scan.recovery_drives"))
                {
                    self.start_busy(BusyOp::RecoveryDrives, Some(label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives)]
                } else {
                    Vec::new()
                }
            }
            RecoverySubView::Vault => {
                if self.is_scan_active(BusyOp::VaultList, None) {
                    return Vec::new();
                }
                self.start_busy(BusyOp::VaultList, Some(label));
                vec![TuiEffect::DispatchCore(CoreCommand::ListVaultEntries {
                    limit: 100,
                })]
            }
            RecoverySubView::Quarantine => {
                if self.is_scan_active(BusyOp::Quarantine, None) {
                    return Vec::new();
                }
                self.start_busy(BusyOp::Quarantine, Some(label));
                vec![TuiEffect::DispatchCore(
                    CoreCommand::ListQuarantineEntries {
                        status_filter: None,
                        limit: 200,
                    },
                )]
            }
        }
    }

    pub(super) fn request_create_ddrescue_image(&mut self) -> Vec<TuiEffect> {
        let source_path = self
            .recovery_drives
            .get(clamp_index(
                self.recovery_drive_selected,
                self.recovery_drives.len(),
            ))
            .map(|d| (d.id.clone(), d.device_path.clone()))
            .or_else(|| {
                self.recovery_scan_source_path
                    .clone()
                    .map(|p| ("source".to_string(), p))
            });
        let Some((id, source_path)) = source_path else {
            self.start_busy(BusyOp::RecoveryDrives, None);
            return vec![TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives)];
        };
        let stem = sanitize_drive_image_stem(&id);
        let image_path = self
            .recovery_export_dest
            .join(format!("{stem}.ddrescue.img"));
        let mapfile_path = self
            .recovery_export_dest
            .join(format!("{stem}.ddrescue.mapfile"));
        let message = tr_pick(
            self.language,
            &format!(
                "Run 4-phase ddrescue imager (Copy -> Trim -> Scrape -> Retry)?\nSource: {}\nImage: {}\nMapfile: {}",
                source_path.display(),
                image_path.display(),
                mapfile_path.display()
            ),
            &format!(
                "Chạy tạo ảnh đĩa 4 pha ddrescue (Sao chép -> Cắt tỉa -> Quét -> Thử lại)?\nNguồn: {}\nẢnh đĩa: {}\nMapfile: {}",
                source_path.display(),
                image_path.display(),
                mapfile_path.display()
            ),
        )
        .to_string();
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "recovery.ddrescue.title").to_string(),
            message,
            action: ConfirmAction::CreateDdrescueImage {
                source_path,
                image_path,
                mapfile_path,
                options: DdrescueOptions {
                    max_retries: self.ddrescue_max_retries,
                    allow_unknown_destination: false,
                    domain_mapfile_path: self.ddrescue_domain_mapfile_path.clone(),
                    use_allocated_domain_from_fs: self.ddrescue_use_domain_map,
                    fill_mode_marker: if self.ddrescue_fill_marker.is_empty() {
                        None
                    } else {
                        Some(self.ddrescue_fill_marker.clone())
                    },
                    ..DdrescueOptions::default()
                },
            },
        });
        Vec::new()
    }

    pub(super) fn request_search_lost_partitions(&mut self) -> Vec<TuiEffect> {
        self.request_search_lost_partitions_inner(true)
    }

    pub(super) fn request_search_lost_partitions_inner(
        &mut self,
        notify_if_busy: bool,
    ) -> Vec<TuiEffect> {
        if self.is_scan_active(
            BusyOp::RecoveryLostPartitions,
            Some("scan.recovery_partitions"),
        ) {
            if notify_if_busy {
                self.notify_scan_already_running();
            }
            return Vec::new();
        }
        let source_path = self
            .recovery_drives
            .get(clamp_index(
                self.recovery_drive_selected,
                self.recovery_drives.len(),
            ))
            .map(|d| d.device_path.clone())
            .or_else(|| self.recovery_scan_source_path.clone())
            .or_else(|| self.ddrescue_summary.as_ref().map(|s| s.image_path.clone()));
        let Some(source_path) = source_path else {
            if self.is_scan_active(BusyOp::RecoveryDrives, Some("scan.recovery_drives")) {
                if notify_if_busy {
                    self.notify_scan_already_running();
                }
                return Vec::new();
            }
            self.start_busy(BusyOp::RecoveryDrives, None);
            return vec![TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives)];
        };
        self.start_busy(
            BusyOp::RecoveryLostPartitions,
            Some(tr(self.language, "recovery.partitions.search").to_string()),
        );
        vec![TuiEffect::DispatchCore(CoreCommand::SearchLostPartitions {
            source_path,
        })]
    }

    pub(super) fn request_scan_selected_lost_partition(&mut self) -> Vec<TuiEffect> {
        if self.active_tab != TabId::Recovery
            || self.recovery_subview != RecoverySubView::Partitions
        {
            return Vec::new();
        }
        if self.is_scan_active(BusyOp::RecoveryScan, Some("scan.recovery_deep")) {
            self.notify_scan_already_running();
            return Vec::new();
        }
        let Some(report) = &self.lost_partitions else {
            return self.request_search_lost_partitions();
        };
        let filtered = self.filtered_lost_partitions();
        let Some(part) = filtered
            .get(clamp_index(self.lost_partition_selected, filtered.len()))
            .copied()
            .cloned()
        else {
            self.set_banner(
                StatusLevel::Info,
                tr(self.language, "recovery.partitions.empty"),
            );
            return Vec::new();
        };
        let source_path = report.source_path.clone();
        let source_kind = if source_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("img"))
        {
            RecoverySourceKind::Image
        } else {
            RecoverySourceKind::Volume
        };
        let config = RecoveryScanConfig {
            source_path: source_path.clone(),
            source_kind,
            mode: self.recovery_scan_mode,
            categories: ScanCategories::all(),
            max_candidates: Some(5_000),
            max_file_size: None,
            include_resident_data: true,
        };
        self.recovery_scan_source_path = Some(source_path.clone());
        self.clear_recovery_candidates();
        self.recovery_virtual_tree.clear();
        self.recovery_preview = None;
        self.start_busy(
            BusyOp::RecoveryScan,
            Some(tr(self.language, "recovery.partitions.virtual_scan").to_string()),
        );
        vec![TuiEffect::DispatchCore(CoreCommand::ScanLostPartition {
            source_path,
            partition_offset: part.start_offset,
            partition_length: part.size_bytes,
            config: Box::new(config),
            unlocked_session_id: self.unlocked_volume_session_id.clone(),
        })]
    }

    pub(super) fn active_recovery_source_path(&self) -> Option<PathBuf> {
        self.recovery_scan_source_path.clone().or_else(|| {
            self.recovery_drives
                .get(clamp_index(
                    self.recovery_drive_selected,
                    self.recovery_drives.len(),
                ))
                .map(|d| d.device_path.clone())
        })
    }

    pub(super) fn request_restore_vault_entry(&mut self) {
        let entries = self.filtered_vault_entries();
        let Some(entry) = entries
            .get(clamp_index(self.vault_selected, entries.len()))
            .copied()
        else {
            self.set_banner(StatusLevel::Info, tr(self.language, "vault.empty"));
            return;
        };
        let entry_id = entry.id.clone();
        let original_path = PathBuf::from(&entry.original_path);
        let badge = if entry.used_cow_clone {
            tr(self.language, "vault.cow_badge")
        } else {
            tr(self.language, "vault.copy_badge")
        };
        let message = tr_pick(
            self.language,
            &format!(
                "Restore vault snapshot [{badge}] ({}) to:\n{}",
                format_bytes(entry.size_bytes),
                original_path.display()
            ),
            &format!(
                "Khôi phục bản sao Kho [{badge}] ({}) về:\n{}",
                format_bytes(entry.size_bytes),
                original_path.display()
            ),
        )
        .to_string();
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "vault.restore").to_string(),
            message,
            action: ConfirmAction::RestoreVaultEntry {
                entry_id,
                original_path,
            },
        });
    }

    pub(super) fn request_prune_vault_expired(&mut self) {
        let now = Utc::now();
        let expired_count = self
            .vault_entries
            .iter()
            .filter(|e| e.expires_at <= now)
            .count();
        let message = tr_pick(
            self.language,
            &format!(
                "Prune expired Recovery Vault entries ({expired_count} expired of {} total)?",
                self.vault_entries.len()
            ),
            &format!(
                "Dọn các mục Kho khôi phục đã hết hạn ({expired_count} hết hạn / {} tổng)?",
                self.vault_entries.len()
            ),
        )
        .to_string();
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "vault.prune_expired").to_string(),
            message,
            action: ConfirmAction::PruneVaultExpired,
        });
    }

    pub(super) fn request_repair_mp4(&mut self) {
        let broken_path = self
            .recovery_candidates
            .iter()
            .find(|c| {
                c.extension.eq_ignore_ascii_case("mp4") || c.extension.eq_ignore_ascii_case("mov")
            })
            .and_then(|c| c.original_name.as_deref())
            .map(|name| self.recovery_export_dest.join(name))
            .unwrap_or_else(|| self.recovery_export_dest.join("broken.mp4"));
        let reference_path = broken_path.with_file_name("reference.mp4");
        let output_path = broken_path.with_file_name("repaired.mp4");
        let message = format!(
            "{}: {}\n{}: {}\n-> {}",
            tr(self.language, "recovery.mp4_repair.broken"),
            broken_path.display(),
            tr(self.language, "recovery.mp4_repair.reference"),
            reference_path.display(),
            output_path.display()
        );
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "recovery.mp4_repair.title").to_string(),
            message,
            action: ConfirmAction::RepairMp4WithReference {
                broken_path,
                reference_path,
                output_path,
            },
        });
    }

    pub(crate) fn request_restore_quarantined_file(&mut self) {
        let entries = self.filtered_quarantine_entries();
        let Some(entry) = entries
            .get(clamp_index(self.quarantine_selected, entries.len()))
            .copied()
            .cloned()
        else {
            self.set_banner(StatusLevel::Info, tr(self.language, "quarantine.empty"));
            return;
        };
        let msg = tr_fmt(
            self.language,
            "quarantine.restore_confirm",
            &[("path", &entry.original_path)],
        );
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "quarantine.restore_btn").to_string(),
            message: msg,
            action: ConfirmAction::RestoreQuarantinedFile {
                entry_id: entry.id,
                original_path: PathBuf::from(entry.original_path),
            },
        });
    }

    pub(crate) fn request_purge_quarantined_file(&mut self) {
        let entries = self.filtered_quarantine_entries();
        let Some(entry) = entries
            .get(clamp_index(self.quarantine_selected, entries.len()))
            .copied()
            .cloned()
        else {
            self.set_banner(StatusLevel::Info, tr(self.language, "quarantine.empty"));
            return;
        };
        let msg = tr_fmt(
            self.language,
            "quarantine.purge_confirm",
            &[("id", &entry.id)],
        );
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "quarantine.purge_btn").to_string(),
            message: msg,
            action: ConfirmAction::PurgeQuarantinedFile { entry_id: entry.id },
        });
    }
}

pub(super) fn collect_virtual_tree_dir_candidate_ids(
    nodes: &[broomie_core::recovery::VirtualTreeNode],
    target_path: &str,
) -> Vec<u64> {
    pub(super) fn gather_all(node: &broomie_core::recovery::VirtualTreeNode, out: &mut Vec<u64>) {
        if let Some(id) = node.candidate_id {
            out.push(id);
        }
        for child in &node.children {
            gather_all(child, out);
        }
    }
    pub(super) fn find_and_gather(
        nodes: &[broomie_core::recovery::VirtualTreeNode],
        target_path: &str,
        out: &mut Vec<u64>,
    ) -> bool {
        for node in nodes {
            if node.virtual_path == target_path {
                gather_all(node, out);
                return true;
            }
            if find_and_gather(&node.children, target_path, out) {
                return true;
            }
        }
        false
    }
    let mut out = Vec::new();
    find_and_gather(nodes, target_path, &mut out);
    out
}
