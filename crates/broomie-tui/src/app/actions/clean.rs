use std::collections::HashSet;
use std::path::PathBuf;

use broomie_core::cleaners::privacy::os_traces_to_clean_items;
use broomie_core::cleaners::{
    CleanItem, CleanMethod, CleanerCategory, RiskLevel, agent_storage_to_clean_items,
    git_worktrees_to_selected_clean_items,
};
use broomie_core::platform::OsKind;
use broomie_core::recovery::ConflictPolicy;
use broomie_core::{CoreCommand, DeletionMode, ScanProfile, clean_item_from_hygiene_path};

use crate::action::Action;
use crate::components::widgets::format_bytes_for;
use crate::i18n::{tr, tr_args, tr_fmt, tr_plural_fmt};

use crate::app::state::{
    AgentStorageAgeFilter, AgentStorageSortBy, AiModelListRow, AppState, BasketRiskReviewState,
    BusyOp, CleanerCategoryFilter, CleanerSubView, CleanupSortBy, CleanupSortOsTracesLabelExt,
    CloudSortBy, ConfirmAction, ConfirmModal, DevEcosystem, DevSortBy, DevSubView, DiskSubView,
    DomainFilterMode, DomainSortBy, GitHygieneRow, PromptAction, PromptModal, RadarSubView,
    RecoverySubView, StatusLevel, TabId, ToolsSubView, TuiEffect, UiModelLabelExt, clamp_index,
};

use super::ActionDispatch;
use super::{capture_focus_key, restore_focus_index, update_sort_field};

impl AppState {
    pub(super) fn apply_clean_action(&mut self, action: Action) -> ActionDispatch {
        let mut effects = Vec::new();
        match action {
            Action::CycleCleanupSort => {
                self.cycle_active_cleaner_sort();
            }
            Action::ToggleCleanupSortDir => {
                self.toggle_active_cleaner_sort_dir();
            }
            Action::SortCleanupBySize => {
                self.sort_active_cleaner_by_size();
            }
            Action::SetCleanerItemsSort(sort) => {
                self.apply_cleaner_items_sort(Some(sort), false);
            }
            Action::SetOsTracesSort(sort) => {
                self.apply_os_traces_sort(Some(sort), false);
            }
            Action::SetExternalSort(sort) => {
                self.apply_external_sort(Some(sort), false);
            }
            Action::SetDomainSort(sort) => {
                self.apply_domain_sort(Some(sort), false);
            }
            Action::SetCloudSort(sort) => {
                self.apply_cloud_sort(Some(sort), false);
            }
            Action::CycleDevSort => {
                if self.active_tab == TabId::DevCaches
                    && self.dev_subview == DevSubView::AgentStorage
                {
                    let next = self.agent_storage_sort_by.next();
                    self.apply_agent_storage_sort(Some(next), false);
                } else {
                    let next = self.dev_sort_by.next();
                    self.apply_dev_sort(Some(next), false);
                }
            }
            Action::ToggleDevSortDir => {
                if self.active_tab == TabId::DevCaches
                    && self.dev_subview == DevSubView::AgentStorage
                {
                    self.apply_agent_storage_sort(None, true);
                } else {
                    self.apply_dev_sort(None, true);
                }
            }
            Action::SetDevSort(sort) => {
                self.apply_dev_sort(Some(sort), false);
            }
            Action::SetAgentStorageSort(sort) => {
                self.apply_agent_storage_sort(Some(sort), false);
            }
            Action::CycleAgentStorageAgeFilter => {
                let next = self.agent_storage_age_filter.next();
                self.set_agent_storage_age_filter(next);
            }
            Action::SetAgentStorageAgeFilter(filter) => {
                self.set_agent_storage_age_filter(filter);
            }
            Action::PromptAgentStorageCustomAgeDays => {
                let initial = self
                    .agent_storage_age_filter
                    .min_days()
                    .map(|d| d.to_string())
                    .unwrap_or_default();
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "agent_storage.custom_days_title"),
                    tr(self.language, "agent_storage.custom_days_hint"),
                    initial,
                    false,
                    PromptAction::AgentStorageCustomAgeDays,
                ));
            }
            Action::SetCleanerCategoryFilter(filter) => {
                self.set_cleaner_category_filter(filter);
            }
            Action::SetDomainFilterMode(mode) => {
                self.set_domain_filter_mode(mode);
            }
            Action::SetDevEcosystemFilter(eco) => {
                self.set_dev_ecosystem_filter(eco);
            }
            Action::TriggerClean => {
                if self.active_tab == TabId::Disk && self.disk_subview == DiskSubView::LargeOld {
                    let items = self.selected_large_file_basket_items();
                    if items.is_empty() {
                        self.set_banner(
                            StatusLevel::Warning,
                            tr(self.language, "status.nothing_selected"),
                        );
                    } else {
                        let total_bytes: u64 = items
                            .iter()
                            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                        let cloud_count = self
                            .large_files
                            .iter()
                            .filter(|e| {
                                self.selected_large_paths.contains(&e.path)
                                    && e.is_cloud_placeholder
                            })
                            .count();
                        let mut preview: Vec<String> = items
                            .iter()
                            .take(5)
                            .map(|i| {
                                format!(
                                    "  • {} ({})",
                                    i.path.display(),
                                    format_bytes_for(self.language, i.size_bytes)
                                )
                            })
                            .collect();
                        if items.len() > 5 {
                            preview.push(format!("  ... +{}", items.len() - 5));
                        }
                        if cloud_count > 0 {
                            preview.push(format!(
                                "  ☁ {}",
                                tr_fmt(
                                    self.language,
                                    "gui.disk.cloud_selected_pill",
                                    &[("count", &cloud_count.to_string())],
                                )
                            ));
                        }
                        let preview_block = preview.join("\n");
                        let subject = tr_plural_fmt(
                            self.language,
                            "tui_p.subj_large_files",
                            items.len(),
                            &[],
                        );
                        let message = self.format_deletion_confirm_message(
                            &subject,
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
                            title: tr(self.language, "gui.disk.large_confirm_title").to_string(),
                            message,
                            action: ConfirmAction::CleanLargeFiles {
                                items: items.clone(),
                            },
                        });
                        effects.push(TuiEffect::DispatchCore(
                            CoreCommand::InspectCollectorBasketRisks { items },
                        ));
                    }
                } else if self.active_tab == TabId::Disk
                    && self.disk_subview == DiskSubView::Duplicates
                {
                    let items = self.selected_dupes_and_hygiene_clean_items();
                    if items.is_empty() {
                        self.set_banner(
                            StatusLevel::Warning,
                            tr(self.language, "status.nothing_selected"),
                        );
                    } else {
                        let total_bytes: u64 = items
                            .iter()
                            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                        let subject = tr_plural_fmt(
                            self.language,
                            "tui_p.subj_dupes_hygiene",
                            items.len(),
                            &[],
                        );
                        let message =
                            self.format_deletion_confirm_message(&subject, total_bytes, 0, None);
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "modal.confirm_title").to_string(),
                            message,
                            action: ConfirmAction::CleanDuplicatesAndHygiene,
                        });
                    }
                } else if self.active_tab == TabId::Disk && self.disk_subview == DiskSubView::Basket
                {
                    effects.extend(self.request_clean_collector_basket());
                } else if self.active_tab == TabId::Disk
                    && self.disk_subview == DiskSubView::Insights
                {
                    effects.extend(self.activate_focused_hidden_insight());
                } else if self.active_tab == TabId::Recovery {
                    match self.recovery_subview {
                        RecoverySubView::TrashUndo => {
                            let item_ids: Vec<String> = if !self
                                .recovery_selected_trash_ids
                                .is_empty()
                            {
                                self.recovery_selected_trash_ids.iter().cloned().collect()
                            } else {
                                let filtered = self.filtered_recovery_trash_items();
                                filtered
                                    .get(clamp_index(self.recovery_trash_selected, filtered.len()))
                                    .map(|i| vec![i.id.clone()])
                                    .unwrap_or_default()
                            };
                            if item_ids.is_empty() {
                                self.set_banner(
                                    StatusLevel::Warning,
                                    tr(self.language, "status.nothing_selected"),
                                );
                            } else {
                                self.confirm_modal = Some(ConfirmModal {
                                    title: tr(self.language, "recovery.confirm.restore_title")
                                        .to_string(),
                                    message: tr_plural_fmt(
                                        self.language,
                                        "tui_p.restore_selected_trash_items",
                                        item_ids.len(),
                                        &[],
                                    ),
                                    action: ConfirmAction::RecoveryRestoreTrash {
                                        item_ids,
                                        dest_dir: None,
                                    },
                                });
                            }
                        }
                        RecoverySubView::Snapshots => {
                            if let Some(snapshot_id) = self.recovery_snapshot_browsing.clone() {
                                let rel_paths: Vec<PathBuf> =
                                    if !self.recovery_selected_snapshot_paths.is_empty() {
                                        self.recovery_selected_snapshot_paths
                                            .iter()
                                            .cloned()
                                            .collect()
                                    } else {
                                        let has_parent =
                                            !self.recovery_snapshot_rel_path.as_os_str().is_empty();
                                        let idx = clamp_index(
                                            self.recovery_snapshot_entry_selected,
                                            self.recovery_snapshot_entries.len()
                                                + usize::from(has_parent),
                                        );
                                        if has_parent && idx == 0 {
                                            Vec::new()
                                        } else {
                                            let entry_idx = if has_parent { idx - 1 } else { idx };
                                            self.recovery_snapshot_entries
                                                .get(entry_idx)
                                                .map(|e| vec![e.rel_path.clone()])
                                                .unwrap_or_default()
                                        }
                                    };
                                if rel_paths.is_empty() {
                                    self.set_banner(
                                        StatusLevel::Warning,
                                        tr(self.language, "status.nothing_selected"),
                                    );
                                } else {
                                    let dest_dir = self.recovery_restore_dest.clone();
                                    let dest_str = dest_dir.display().to_string();
                                    self.confirm_modal = Some(ConfirmModal {
                                        title: tr(self.language, "recovery.confirm.restore_title")
                                            .to_string(),
                                        message: tr_plural_fmt(
                                            self.language,
                                            "tui_p.restore_snapshot_items_to",
                                            rel_paths.len(),
                                            &[("dest", &dest_str)],
                                        ),
                                        action: ConfirmAction::RecoveryRestoreSnapshot {
                                            snapshot_id,
                                            rel_paths,
                                            dest_dir,
                                        },
                                    });
                                }
                            } else {
                                self.set_banner(
                                    StatusLevel::Info,
                                    tr(self.language, "recovery.snapshots.browse"),
                                );
                            }
                        }
                        RecoverySubView::DeepScan => {
                            effects.extend(self.request_recovery_export());
                        }
                        RecoverySubView::Vault => {
                            self.request_restore_vault_entry();
                        }
                        RecoverySubView::Quarantine => {
                            self.request_restore_quarantined_file();
                        }
                        RecoverySubView::SessionsImaging | RecoverySubView::Partitions => {}
                    }
                } else if self.showing_junk_radar() && self.radar_subview == RadarSubView::Sentinel
                {
                    effects.extend(self.request_clean_sentinel_leftovers());
                } else if self.active_tab == TabId::Cleaner
                    && self.cleaner_subview == CleanerSubView::OsTraces
                {
                    effects.extend(self.request_clean_os_traces());
                } else if self.active_tab == TabId::Cleaner
                    && self.cleaner_subview == CleanerSubView::DomainPrivacy
                {
                    effects.extend(self.request_clean_browser_domains());
                } else if self.active_tab == TabId::Cleaner
                    && self.cleaner_subview == CleanerSubView::CloudStorage
                {
                    effects.extend(self.request_clean_cloud_items());
                } else if self.active_tab == TabId::Cleaner
                    && self.cleaner_subview == CleanerSubView::External
                {
                    effects.extend(self.request_clean_external_volume());
                } else if matches!(self.active_tab, TabId::Apps | TabId::Optimize)
                    && self.tools_subview == ToolsSubView::Orphans
                {
                    effects.extend(self.request_clean_orphaned_app_data());
                } else if self.active_tab == TabId::DevCaches
                    && !matches!(self.dev_subview, DevSubView::Caches | DevSubView::Docker)
                {
                    effects.extend(self.request_clean_dev_subview());
                } else if !matches!(
                    self.active_tab,
                    TabId::Dashboard | TabId::Cleaner | TabId::DevCaches
                ) {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "status.clean_tab_only"),
                    );
                } else {
                    let items = self.selected_items_for_active_clean_tab();
                    if items.is_empty() {
                        self.set_banner(
                            StatusLevel::Warning,
                            tr(self.language, "status.nothing_selected"),
                        );
                    } else {
                        let breakdown = broomie_core::classify_clean_batch_modes(
                            &items,
                            self.profile.privilege,
                        );
                        let elevated_count = breakdown.elevated_permanent_count;
                        let dehydrate_count = breakdown.cloud_dehydrate_count;
                        let trash_user_count = breakdown.trash_user_count;
                        let mode = self.active_deletion_mode();
                        let total_bytes: u64 = items
                            .iter()
                            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                        let size_str = format_bytes_for(self.language, total_bytes);
                        let all_dehydrate = dehydrate_count == items.len();
                        let has_docker_items = items.iter().any(|i| {
                            i.cleaner_id == "dev.docker" || i.id.starts_with("dev.docker:")
                        });
                        let docker_has_volume = has_docker_items
                            && items.iter().any(|i| {
                                broomie_core::cleaners::dev::docker::clean_item_is_volume_prune(i)
                            });
                        let elev_trash_warn = if mode == DeletionMode::Trash && elevated_count > 0 {
                            if trash_user_count > 0 {
                                let elev_clause = tr_plural_fmt(
                                    self.language,
                                    "tui_p.elev_trash_mixed_elev_clause",
                                    elevated_count,
                                    &[],
                                );
                                let user_clause = tr_plural_fmt(
                                    self.language,
                                    "tui_p.elev_trash_mixed_user_clause",
                                    trash_user_count,
                                    &[],
                                );
                                Some(tr_fmt(
                                    self.language,
                                    "tui_m.elev_trash_mixed_warning_join",
                                    &[("elev_clause", &elev_clause), ("user_clause", &user_clause)],
                                ))
                            } else {
                                Some(tr_plural_fmt(
                                    self.language,
                                    "tui_p.elev_trash_only_warning",
                                    elevated_count,
                                    &[],
                                ))
                            }
                        } else {
                            None
                        };
                        let title = if all_dehydrate {
                            tr(self.language, "cloud.dehydrate").to_string()
                        } else if has_docker_items
                            && docker_has_volume
                            && mode != DeletionMode::DryRun
                        {
                            tr(self.language, "docker.modal_volume_danger_title").to_string()
                        } else if has_docker_items {
                            tr(self.language, "docker.title").to_string()
                        } else {
                            tr(self.language, "modal.confirm_title").to_string()
                        };
                        let message = if has_docker_items {
                            self.format_docker_confirm_message(&items, mode, total_bytes)
                        } else if all_dehydrate {
                            match mode {
                                DeletionMode::DryRun => tr_plural_fmt(
                                    self.language,
                                    "tui_p.dryrun_dehydrate_cloud_files",
                                    dehydrate_count,
                                    &[("size", &size_str)],
                                ),
                                _ => tr_plural_fmt(
                                    self.language,
                                    "tui_p.confirm_dehydrate_cloud_files",
                                    dehydrate_count,
                                    &[("size", &size_str)],
                                ),
                            }
                        } else if dehydrate_count > 0 {
                            let non_cloud_count = items.len() - dehydrate_count;
                            let elev_note = if elevated_count > 0 {
                                format!(
                                    "\n{}",
                                    tr_plural_fmt(
                                        self.language,
                                        "tui_p.elev_require_admin_note",
                                        elevated_count,
                                        &[],
                                    )
                                )
                            } else {
                                String::new()
                            };
                            let warn_suffix = elev_trash_warn
                                .as_deref()
                                .map(|w| format!("\n\n{w}"))
                                .unwrap_or_default();
                            let danger_warn = tr(self.language, "delete_mode.danger_warning");
                            let shred_warn = self.format_shred_warning_block();
                            let count = items.len();
                            let selected = tr_plural_fmt(
                                self.language,
                                "tui_p.subj_selected_items",
                                count,
                                &[],
                            );
                            let clean_items = tr_plural_fmt(
                                self.language,
                                "tui_p.count_items",
                                non_cloud_count,
                                &[],
                            );
                            let cloud_items = tr_plural_fmt(
                                self.language,
                                "tui_p.count_items",
                                dehydrate_count,
                                &[],
                            );
                            match mode {
                                DeletionMode::Trash => {
                                    let base = tr_fmt(
                                        self.language,
                                        "tui_m.clean_mixed_trash_prompt",
                                        &[
                                            ("selected", &selected),
                                            ("size", &size_str),
                                            ("trash_count", &trash_user_count.to_string()),
                                            ("dehydrate_count", &dehydrate_count.to_string()),
                                            ("elev_note", &elev_note),
                                        ],
                                    );
                                    format!("{base}{warn_suffix}")
                                }
                                DeletionMode::Permanent => tr_fmt(
                                    self.language,
                                    "tui_m.clean_mixed_perm_prompt",
                                    &[
                                        ("clean_items", &clean_items),
                                        ("cloud_items", &cloud_items),
                                        ("size", &size_str),
                                        ("elev_note", &elev_note),
                                        ("warn", danger_warn),
                                    ],
                                ),
                                DeletionMode::Shred => tr_fmt(
                                    self.language,
                                    "tui_m.clean_mixed_shred_prompt",
                                    &[
                                        ("clean_items", &clean_items),
                                        ("cloud_items", &cloud_items),
                                        ("size", &size_str),
                                        ("elev_note", &elev_note),
                                        ("warn", &shred_warn),
                                    ],
                                ),
                                DeletionMode::DryRun => tr_fmt(
                                    self.language,
                                    "tui_m.clean_mixed_dryrun_prompt",
                                    &[
                                        ("selected", &selected),
                                        ("size", &size_str),
                                        ("non_cloud", &non_cloud_count.to_string()),
                                        ("dehydrate_count", &dehydrate_count.to_string()),
                                        ("elev_note", &elev_note),
                                    ],
                                ),
                            }
                        } else if let Some(warn) = elev_trash_warn {
                            let admin = tr_plural_fmt(
                                self.language,
                                "tui_p.elev_prompt_admin_system",
                                elevated_count,
                                &[],
                            );
                            let prompt = if trash_user_count > 0 {
                                let selected = tr_plural_fmt(
                                    self.language,
                                    "tui_p.subj_selected_items",
                                    items.len(),
                                    &[],
                                );
                                let user = tr_plural_fmt(
                                    self.language,
                                    "tui_p.elev_prompt_user_trash",
                                    trash_user_count,
                                    &[],
                                );
                                tr_fmt(
                                    self.language,
                                    "tui_m.elev_trash_mixed_prompt",
                                    &[
                                        ("selected", &selected),
                                        ("size", &size_str),
                                        ("user", &user),
                                        ("admin", &admin),
                                    ],
                                )
                            } else {
                                tr_fmt(
                                    self.language,
                                    "tui_m.elev_trash_only_prompt",
                                    &[("admin", &admin), ("size", &size_str)],
                                )
                            };
                            let elev_note = tr_plural_fmt(
                                self.language,
                                "tui_p.elev_require_admin_note",
                                elevated_count,
                                &[],
                            );
                            tr_fmt(
                                self.language,
                                "tui_m.elev_confirm_body_join",
                                &[
                                    ("prompt", &prompt),
                                    ("elev_note", &elev_note),
                                    ("warn", &warn),
                                ],
                            )
                        } else {
                            let subject = tr_plural_fmt(
                                self.language,
                                "tui_p.subj_selected_items",
                                items.len(),
                                &[],
                            );
                            self.format_deletion_confirm_message(
                                &subject,
                                total_bytes,
                                elevated_count,
                                None,
                            )
                        };
                        effects.extend(self.open_confirm_modal(
                            title,
                            message,
                            ConfirmAction::CleanSelected,
                        ));
                    }
                }
            }
            Action::CycleCleanerCategoryFilter => {
                let next = match self.cleaner_category_filter {
                    CleanerCategoryFilter::All => CleanerCategoryFilter::System,
                    CleanerCategoryFilter::System => CleanerCategoryFilter::UserCache,
                    CleanerCategoryFilter::UserCache => CleanerCategoryFilter::Browser,
                    CleanerCategoryFilter::Browser => CleanerCategoryFilter::App,
                    CleanerCategoryFilter::App => CleanerCategoryFilter::Privacy,
                    CleanerCategoryFilter::Privacy => CleanerCategoryFilter::Installers,
                    CleanerCategoryFilter::Installers => CleanerCategoryFilter::All,
                };
                self.set_cleaner_category_filter(next);
            }
            Action::CycleDomainFilterMode => {
                let next = match self.domain_filter_mode {
                    DomainFilterMode::All => DomainFilterMode::Protected,
                    DomainFilterMode::Protected => DomainFilterMode::Unprotected,
                    DomainFilterMode::Unprotected => DomainFilterMode::SuggestedLogins,
                    DomainFilterMode::SuggestedLogins => DomainFilterMode::All,
                };
                self.set_domain_filter_mode(next);
            }
            Action::ToggleDomainAllowlist => {
                effects.extend(self.toggle_selected_domain_allowlist());
            }
            Action::CleanSafeItems => {
                if self.active_tab == TabId::Dashboard {
                    effects.extend(self.request_smart_care_run_safe_fixes());
                } else if self.active_tab == TabId::Cleaner {
                    effects.extend(self.request_clean_safe_items());
                }
            }
            Action::CycleDevEcosystemFilter => {
                let saved = {
                    let items = self.dev_items();
                    capture_focus_key(&items, self.dev_selected, |i| i.id.clone())
                };
                self.cycle_dev_ecosystem_filter();
                let items = self.dev_items();
                self.dev_selected = restore_focus_index(&items, saved, 0, |i| i.id.clone());
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
            }
            Action::CycleDockerRuntimeFilter => {
                let saved = {
                    let items = self.docker_items();
                    capture_focus_key(&items, self.docker_selected, |i| i.id.clone())
                };
                self.cycle_docker_runtime_filter();
                let items = self.docker_items();
                self.docker_selected = restore_focus_index(&items, saved, 0, |i| i.id.clone());
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
            }
            Action::ToggleShredMode => {
                if !self.is_power_mode() {
                    self.set_banner(StatusLevel::Info, tr(self.language, "ui_mode.power_desc"));
                } else if self.active_tab == TabId::DevCaches
                    && self.dev_subview == DevSubView::Docker
                {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "docker.modal_cli_bypass_trash"),
                    );
                } else {
                    let fallback = if self.active_tab == TabId::DevCaches
                        && self.dev_subview != DevSubView::GitHygiene
                    {
                        DeletionMode::Permanent
                    } else {
                        DeletionMode::Trash
                    };
                    let target_mode = self.active_deletion_mode_mut();
                    *target_mode = match *target_mode {
                        DeletionMode::Shred => fallback,
                        _ => DeletionMode::Shred,
                    };
                    let active_mode = self.active_deletion_mode();
                    if active_mode == DeletionMode::Shred {
                        self.set_banner(
                            StatusLevel::Warning,
                            tr(self.language, "privacy.nist_ssd_note"),
                        );
                        effects.push(TuiEffect::DispatchCore(
                            CoreCommand::ProbeVolumeSanitization {
                                path: self.paths.home.clone(),
                            },
                        ));
                    } else {
                        let lbl = self.deletion_mode_label(active_mode);
                        let msg =
                            tr_fmt(self.language, "tui.action.deletion_mode", &[("lbl", lbl)]);
                        self.set_banner(StatusLevel::Info, msg);
                    }
                }
            }
            Action::ScanOsTraces => {
                self.active_tab = TabId::Cleaner;
                self.cleaner_subview = CleanerSubView::OsTraces;
                self.mark_active_tab_dirty_and_clamp();
                if self.guard_scan_not_active(BusyOp::OsTraces, Some("scan.os_traces")) {
                    self.start_busy(
                        BusyOp::OsTraces,
                        Some(tr(self.language, "status.scanning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanOsTraces));
                }
            }
            Action::LookupVirusTotalHash => {
                effects.extend(self.request_virustotal_lookup());
            }
            Action::AuditPrivacyPermissions => {
                self.active_tab = TabId::Optimize;
                self.switch_tools_subview(ToolsSubView::Privacy);
                self.last_optimize_subview = ToolsSubView::Privacy;
                self.mark_active_tab_dirty_and_clamp();
                if self.guard_scan_not_active(
                    BusyOp::PrivacyPermissions,
                    Some("scan.privacy_permissions"),
                ) {
                    self.start_busy(
                        BusyOp::PrivacyPermissions,
                        Some(tr(self.language, "status.scanning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::AuditPrivacyPermissions,
                    ));
                }
            }
            Action::InspectFileMetadata => {
                let target_path = if self.active_tab == TabId::Disk
                    && self.disk_subview == DiskSubView::LargeOld
                {
                    let files = self.filtered_large_files();
                    files
                        .get(clamp_index(self.disk_selected, files.len()))
                        .map(|e| e.path.clone())
                } else {
                    self.last_metadata_report.as_ref().map(|r| r.path.clone())
                };
                if let Some(path) = target_path {
                    if self.guard_scan_not_active(BusyOp::FileMetadataInspect, None) {
                        self.start_busy(
                            BusyOp::FileMetadataInspect,
                            Some(tr(self.language, "status.scanning").to_string()),
                        );
                        effects.push(TuiEffect::DispatchCore(CoreCommand::InspectFileMetadata {
                            path,
                        }));
                    }
                } else {
                    let msg = tr(self.language, "tui.action.select_a_file_in_disk");
                    self.set_banner(StatusLevel::Info, msg);
                }
            }
            Action::ScrubFileMetadata => {
                self.request_scrub_file_metadata();
            }
            Action::PromptExternalVolumeScan => {
                let default_root = self.external_volume_root.clone().unwrap_or_else(|| {
                    if matches!(self.profile.os, OsKind::MacOs { .. }) {
                        PathBuf::from("/Volumes")
                    } else if matches!(self.profile.os, OsKind::Windows { .. }) {
                        PathBuf::from("D:\\")
                    } else {
                        PathBuf::from("/mnt")
                    }
                });
                let (title, hint) = (
                    tr(self.language, "tui_m.scan_external_volume_title"),
                    tr(self.language, "tui.action.enter_mount_point_or_external"),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    default_root.display().to_string(),
                    false,
                    PromptAction::ExternalVolumeScanPath,
                ));
            }
            Action::CycleIdleDaysPreset => {
                let cur = self
                    .cleaner_idle_days_override
                    .unwrap_or(self.config.idle_days);
                let next = match cur {
                    7 => 14,
                    14 => 30,
                    30 => 60,
                    60 => 90,
                    _ => 7,
                };
                self.cleaner_idle_days_override = Some(next);
                let msg = tr_fmt(
                    self.language,
                    "tui.action.dev_cache_idle_threshold_days",
                    &[("next", &next.to_string())],
                );
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::ToggleIncludeRecentProjects => {
                self.include_recent_projects = !self.include_recent_projects;
                let msg = if self.include_recent_projects {
                    tr(self.language, "tui.action.include_recent_projects_on_press")
                } else {
                    tr(
                        self.language,
                        "tui.action.include_recent_projects_off_active",
                    )
                };
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::CycleCargoSweepOption => {
                self.cargo_sweep_option = self.cargo_sweep_option.next();
                let lbl = self.cargo_sweep_option.label(self.language);
                let msg = tr_fmt(
                    self.language,
                    "tui.action.cargo_sweep_preset_press_r",
                    &[("lbl", lbl)],
                );
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::CleanSelectedBrokenOrBadExt => {
                let items = self.selected_broken_clean_items();
                if items.is_empty() {
                    let all_entries = self.broken_and_bad_ext_paths();
                    if all_entries.is_empty() {
                        self.set_banner(
                            StatusLevel::Info,
                            tr(self.language, "tui.action.no_broken_or_bad_extension"),
                        );
                    } else {
                        let clean_items: Vec<CleanItem> = all_entries
                            .into_iter()
                            .map(|(path, size_bytes, desc)| {
                                let mut it = clean_item_from_hygiene_path(&path, false);
                                it.size_bytes = size_bytes;
                                it.notes = Some(desc);
                                it
                            })
                            .collect();
                        let total_bytes: u64 = clean_items
                            .iter()
                            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                        let subject = tr_plural_fmt(
                            self.language,
                            "tui_p.subj_broken_bad_ext",
                            clean_items.len(),
                            &[],
                        );
                        let msg =
                            self.format_deletion_confirm_message(&subject, total_bytes, 0, None);
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "modal.confirm_title").to_string(),
                            message: msg,
                            action: ConfirmAction::CleanBrokenAndBadExtensions {
                                items: clean_items,
                            },
                        });
                    }
                } else {
                    let total_bytes: u64 = items
                        .iter()
                        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                    let subject = tr_plural_fmt(
                        self.language,
                        "tui_p.subj_selected_broken_bad_ext",
                        items.len(),
                        &[],
                    );
                    let msg = self.format_deletion_confirm_message(&subject, total_bytes, 0, None);
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "modal.confirm_title").to_string(),
                        message: msg,
                        action: ConfirmAction::CleanBrokenAndBadExtensions { items },
                    });
                }
            }
            Action::PromptScrubMetadata { dry_run } => {
                let default_paths = self
                    .last_metadata_report
                    .as_ref()
                    .map(|r| r.path.display().to_string())
                    .unwrap_or_default();
                let (title, hint) = (
                    tr(self.language, "tui.action.scrub_exif_gps_metadata"),
                    tr(self.language, "tui.action.enter_one_or_more_comma"),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    default_paths,
                    false,
                    PromptAction::ScrubMetadataPaths { dry_run },
                ));
            }
            Action::OpenCleanerUndo => {
                self.active_tab = TabId::Recovery;
                self.recovery_subview = RecoverySubView::TrashUndo;
                self.mark_active_tab_dirty_and_clamp();
                if self.guard_scan_not_active(BusyOp::RecoveryTrash, Some("scan.recovery_trash")) {
                    self.start_busy(BusyOp::RecoveryTrash, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanTrashAndAuditUndo));
                }
            }
            Action::PromptEmitCleanupScript => {
                let default_path = self
                    .disk_root
                    .join("broomie-cleanup.sh")
                    .display()
                    .to_string();
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "cleaner.emit_script_btn"),
                    tr(self.language, "cleaner.emit_script_btn"),
                    default_path,
                    false,
                    PromptAction::EmitCleanupScriptPath,
                ));
            }
            Action::PromptImportWinapp2Ini => {
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "winapp2.title"),
                    tr(self.language, "winapp2.import_btn"),
                    "",
                    false,
                    PromptAction::ImportWinapp2Path,
                ));
            }
            Action::PromptWipeFreeSpace => {
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "cleaner.wipe_free_title"),
                    tr(self.language, "cleaner.wipe_free_ssd_warning"),
                    self.disk_root.display().to_string(),
                    false,
                    PromptAction::WipeFreeSpaceDirPath,
                ));
            }
            Action::QuickUndoLastTrash => {
                if let Some(banner) = self.active_undo_banner.take() {
                    if !banner.item_ids.is_empty() {
                        self.pending_quick_undo = false;
                        self.pending_quick_undo_restore_ids = None;
                        let label = tr(self.language, "recovery.status.restored").to_string();
                        self.start_busy(BusyOp::RecoveryExport, Some(label));
                        effects.push(TuiEffect::DispatchCore(CoreCommand::RestoreTrashItems {
                            item_ids: banner.item_ids,
                            dest_dir: None,
                            conflict_policy: ConflictPolicy::Rename,
                            dry_run: false,
                        }));
                    } else {
                        self.active_undo_banner = Some(banner);
                        self.pending_quick_undo = true;
                        let label = tr(self.language, "recovery.status.restored").to_string();
                        self.set_banner(StatusLevel::Info, label);
                        if !self.is_scan_active(BusyOp::RecoveryTrash, Some("scan.recovery_trash"))
                        {
                            self.trash_reload_needed = false;
                            let scan_label = tr(self.language, "status.scanning").to_string();
                            self.start_busy(BusyOp::RecoveryTrash, Some(scan_label));
                            effects
                                .push(TuiEffect::DispatchCore(CoreCommand::ScanTrashAndAuditUndo));
                        }
                    }
                }
            }
            other => return ActionDispatch::Unhandled(other),
        }
        ActionDispatch::Handled(effects)
    }

    pub(super) fn focused_clean_item(&self) -> Option<&CleanItem> {
        match self.active_tab {
            TabId::Cleaner => {
                let items = self.cleaner_items();
                items
                    .get(clamp_index(self.cleaner_selected, items.len()))
                    .copied()
            }
            TabId::DevCaches => match self.dev_subview {
                DevSubView::Docker => {
                    let items = self.docker_items();
                    items
                        .get(clamp_index(self.docker_selected, items.len()))
                        .copied()
                }
                _ => {
                    let items = self.dev_items();
                    items
                        .get(clamp_index(self.dev_selected, items.len()))
                        .copied()
                }
            },
            _ => None,
        }
    }

    pub(super) fn can_password_elevate_items(&self, items: &[CleanItem]) -> bool {
        self.profile.supports_password_elevation()
            && items
                .iter()
                .filter_map(|i| i.requires_elevation.as_ref())
                .all(|p| p.sudo_stdin_command().is_some())
    }

    pub(crate) fn selected_items_for_active_clean_tab(&self) -> Vec<CleanItem> {
        match self.active_tab {
            TabId::Dashboard => self
                .scan_summary
                .as_ref()
                .map(|s| {
                    s.items
                        .iter()
                        .filter(|i| self.selected_item_ids.contains(&i.id))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default(),
            TabId::DevCaches => {
                if self.dev_subview == DevSubView::Docker {
                    let mut items: Vec<CleanItem> = self
                        .docker_items()
                        .into_iter()
                        .filter(|i| self.selected_item_ids.contains(&i.id))
                        .cloned()
                        .collect();
                    broomie_core::cleaners::dev::docker::deduplicate_overlapping_prune_items(
                        &mut items,
                    );
                    items
                } else {
                    self.dev_items()
                        .into_iter()
                        .filter(|i| self.selected_item_ids.contains(&i.id))
                        .cloned()
                        .collect()
                }
            }
            TabId::Cleaner => self
                .cleaner_items()
                .into_iter()
                .filter(|i| self.selected_item_ids.contains(&i.id))
                .cloned()
                .collect(),
            _ => Vec::new(),
        }
    }

    pub(super) fn effects_for_dev_subview(&mut self) -> Vec<TuiEffect> {
        let scan_label = tr(self.language, "status.scanning").to_string();
        let mut effects = match self.dev_subview {
            DevSubView::Caches => {
                if !self.dev_scanned {
                    self.trigger_tab_scan_inner(false)
                } else {
                    Vec::new()
                }
            }
            DevSubView::Docker => {
                let mut eff = if !self.dev_scanned {
                    self.trigger_tab_scan_inner(false)
                } else {
                    Vec::new()
                };
                if self.dev_infra.is_none()
                    && self.guard_scan_not_active(BusyOp::DevInfra, Some("scan.dev_infra"))
                {
                    self.start_busy(BusyOp::DevInfra, Some(scan_label));
                    eff.push(TuiEffect::DispatchCore(CoreCommand::ScanDevInfra));
                }
                eff
            }
            DevSubView::AiModels
                if self.ai_models.is_none()
                    && !self.is_scan_active(BusyOp::AiModels, Some("scan.ai_models")) =>
            {
                self.start_busy(BusyOp::AiModels, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::ScanAiModels)]
            }
            DevSubView::AgentStorage
                if self.agent_storage.is_none()
                    && !self.is_scan_active(BusyOp::AgentStorage, Some("scan.agent_storage")) =>
            {
                self.start_busy(BusyOp::AgentStorage, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::ScanAgentStorage)]
            }
            DevSubView::GitHygiene
                if self.git_hygiene.is_none()
                    && !self.is_scan_active(BusyOp::GitHygiene, Some("scan.git_hygiene")) =>
            {
                self.start_busy(BusyOp::GitHygiene, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::ScanGitHygiene {
                    roots: vec![self.paths.home.clone()],
                })]
            }
            DevSubView::DevInfra
                if self.dev_infra.is_none()
                    && !self.is_scan_active(BusyOp::DevInfra, Some("scan.dev_infra")) =>
            {
                self.start_busy(BusyOp::DevInfra, Some(scan_label));
                let mut eff = vec![TuiEffect::DispatchCore(CoreCommand::ScanDevInfra)];
                if self.nix_gc_roots.is_none()
                    && !self.is_scan_active(BusyOp::NixGcRoots, Some("scan.nix_gcroots"))
                {
                    self.start_busy(
                        BusyOp::NixGcRoots,
                        Some(tr(self.language, "tui_m.nix.title").to_string()),
                    );
                    eff.push(TuiEffect::DispatchCore(CoreCommand::InspectNixGcRoots));
                }
                eff
            }
            _ => Vec::new(),
        };
        self.maybe_append_lazy_trash_scan(&mut effects);
        effects
    }

    pub(super) fn request_clean_dev_subview(&mut self) -> Vec<TuiEffect> {
        match self.dev_subview {
            DevSubView::Caches | DevSubView::Docker => Vec::new(),
            DevSubView::AiModels => {
                let Some(inv) = &self.ai_models else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "ai_models.empty"));
                    return Vec::new();
                };
                let rows = self.ai_model_rows();
                let orphan_opt = rows
                    .get(clamp_index(self.ai_model_selected, rows.len()))
                    .and_then(|r| match r {
                        AiModelListRow::Orphan(idx) => inv.orphan_blobs.get(*idx),
                        _ => None,
                    });
                let targets: Vec<_> = if let Some(orphan) = orphan_opt {
                    vec![orphan]
                } else {
                    inv.orphan_blobs.iter().collect()
                };
                if targets.is_empty() {
                    self.set_banner(StatusLevel::Info, tr(self.language, "ai_models.empty"));
                    return Vec::new();
                }
                let items: Vec<CleanItem> = targets
                    .iter()
                    .map(|o| CleanItem {
                        id: o.id.clone(),
                        cleaner_id: "dev.ai_models.orphan".to_string(),
                        label: o.model_name.clone(),
                        path: o.path.clone(),
                        allowed_root: o.path.parent().map(std::path::Path::to_path_buf),
                        size_bytes: o.size_bytes,
                        file_count: 1,
                        category: CleanerCategory::AiAgent,
                        risk: RiskLevel::Moderate,
                        method: CleanMethod::FileDelete,
                        selected_by_default: false,
                        requires_elevation: None,
                        active_pids: Vec::new(),
                        activity: None,
                        guard_process_names: Vec::new(),
                        guard_app_label: None,
                        notes: Some(o.runtime.display_name().to_string()),
                    })
                    .collect();
                let total_bytes: u64 = items
                    .iter()
                    .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                let subject =
                    tr_plural_fmt(self.language, "tui_p.subj_ai_orphans", items.len(), &[]);
                let message = self.format_deletion_confirm_message(&subject, total_bytes, 0, None);
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "ai_models.orphans").to_string(),
                    message,
                    action: ConfirmAction::CleanAiOrphans { items },
                });
                Vec::new()
            }
            DevSubView::AgentStorage => {
                let Some(report) = &self.agent_storage else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "agent_storage.empty"));
                    return Vec::new();
                };
                let (visible_selected_ids, focused_id): (HashSet<String>, Option<String>) = {
                    let filtered = self.filtered_agent_storage_entries();
                    let visible_ids: HashSet<&str> =
                        filtered.iter().map(|e| e.id.as_str()).collect();
                    let selected: HashSet<String> = self
                        .selected_agent_storage_ids
                        .iter()
                        .filter(|id| visible_ids.contains(id.as_str()))
                        .cloned()
                        .collect();
                    let focused = filtered
                        .get(clamp_index(self.agent_storage_selected, filtered.len()))
                        .map(|e| e.id.clone());
                    (selected, focused)
                };
                let all_items = agent_storage_to_clean_items(report);
                let items: Vec<CleanItem> = if !visible_selected_ids.is_empty() {
                    all_items
                        .into_iter()
                        .filter(|i| visible_selected_ids.contains(&i.id))
                        .collect()
                } else {
                    all_items
                        .into_iter()
                        .filter(|i| focused_id.as_deref() == Some(i.id.as_str()))
                        .collect()
                };
                if items.is_empty() {
                    self.set_banner(
                        StatusLevel::Warning,
                        tr(self.language, "status.nothing_selected"),
                    );
                    return Vec::new();
                }
                let total_bytes: u64 = items
                    .iter()
                    .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                let vacuum_note = tr(self.language, "tui.action.sqlite_stores_use_vacuum_file");
                let subject =
                    tr_plural_fmt(self.language, "tui_p.subj_agent_storage", items.len(), &[]);
                let message = self.format_deletion_confirm_message(
                    &subject,
                    total_bytes,
                    0,
                    Some(vacuum_note),
                );
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "agent_storage.clean_stale").to_string(),
                    message,
                    action: ConfirmAction::CleanAgentStorage { items },
                });
                Vec::new()
            }
            DevSubView::GitHygiene => {
                let Some(report) = &self.git_hygiene else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "git_hygiene.empty"));
                    return Vec::new();
                };
                let rows = self.git_hygiene_rows();
                let focused = rows
                    .get(clamp_index(self.git_hygiene_selected, rows.len()))
                    .copied();
                if let Some(GitHygieneRow::Repo(idx)) = focused
                    && let Some(repo) = report.repos.get(idx)
                {
                    if repo.is_dirty {
                        self.set_banner(
                            StatusLevel::Warning,
                            tr(self.language, "git_hygiene.dirty_guard"),
                        );
                    } else {
                        self.set_banner(
                            StatusLevel::Info,
                            tr(self.language, "git_hygiene.repo_bloat"),
                        );
                    }
                    return Vec::new();
                }
                if self.selected_worktree_ids.is_empty() {
                    if let Some(GitHygieneRow::Worktree(idx)) = focused
                        && let Some(wt) = report.worktrees.get(idx)
                    {
                        if wt.is_primary_worktree() {
                            self.set_banner(
                                StatusLevel::Warning,
                                tr(self.language, "git_hygiene.badge_primary"),
                            );
                            return Vec::new();
                        }
                        if !wt.is_removable() {
                            self.set_banner(
                                StatusLevel::Warning,
                                tr(self.language, "git_hygiene.dirty_guard"),
                            );
                            return Vec::new();
                        }
                    }
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "git_hygiene.none_selected"),
                    );
                    return Vec::new();
                }
                let items =
                    git_worktrees_to_selected_clean_items(report, &self.selected_worktree_ids);
                if items.is_empty() {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "git_hygiene.none_selected"),
                    );
                    return Vec::new();
                }
                let dirty_names: Vec<String> = report
                    .worktrees
                    .iter()
                    .filter(|w| {
                        self.selected_worktree_ids.contains(&w.clean_item_id()) && w.is_dirty
                    })
                    .map(|w| w.worktree_name.clone())
                    .collect();
                let unmerged_names: Vec<String> = report
                    .worktrees
                    .iter()
                    .filter(|w| {
                        self.selected_worktree_ids.contains(&w.clean_item_id()) && w.is_unmerged
                    })
                    .map(|w| w.worktree_name.clone())
                    .collect();
                let total_bytes: u64 = items
                    .iter()
                    .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                let mut warnings = Vec::new();
                if !dirty_names.is_empty() {
                    warnings.push(format!(
                        "{} {}",
                        tr_plural_fmt(
                            self.language,
                            "tui_p.git_confirm_dirty_warn",
                            dirty_names.len(),
                            &[],
                        ),
                        dirty_names.join(", ")
                    ));
                }
                if !unmerged_names.is_empty() {
                    warnings.push(format!(
                        "{} {}",
                        tr_plural_fmt(
                            self.language,
                            "tui_p.git_confirm_unmerged_warn",
                            unmerged_names.len(),
                            &[],
                        ),
                        unmerged_names.join(", ")
                    ));
                }
                let warn_extra = if warnings.is_empty() {
                    None
                } else {
                    Some(warnings.join("\n"))
                };
                let subject =
                    tr_plural_fmt(self.language, "tui_p.subj_git_worktrees", items.len(), &[]);
                let message = self.format_deletion_confirm_message(
                    &subject,
                    total_bytes,
                    0,
                    warn_extra.as_deref(),
                );
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "git_hygiene.confirm_title").to_string(),
                    message,
                    action: ConfirmAction::CleanGitWorktrees { items },
                });
                Vec::new()
            }
            DevSubView::DevInfra => {
                self.set_banner(
                    StatusLevel::Info,
                    tr(self.language, "dev_infra.compact_guide"),
                );
                Vec::new()
            }
        }
    }

    pub(super) fn effects_for_cleaner_subview(&mut self) -> Vec<TuiEffect> {
        let mut effects = Vec::new();
        match self.cleaner_subview {
            CleanerSubView::Items => {}
            CleanerSubView::OsTraces => {
                if self.os_traces.is_empty()
                    && !self.is_scan_active(BusyOp::OsTraces, Some("scan.os_traces"))
                {
                    self.start_busy(
                        BusyOp::OsTraces,
                        Some(tr(self.language, "status.scanning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanOsTraces));
                }
            }
            CleanerSubView::DomainPrivacy => {
                if self.browser_domains.is_empty()
                    && !self.is_scan_active(BusyOp::CleanerScan, Some("scan.browser_domains"))
                {
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::InspectBrowserDomainStorage,
                    ));
                }
            }
            CleanerSubView::CloudStorage => {
                if self.cloud_storage.is_none()
                    && !self.is_scan_active(BusyOp::CleanerScan, Some("scan.cloud_storage"))
                {
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanCloudStorage));
                }
            }
            CleanerSubView::External => {}
        }
        self.maybe_append_lazy_trash_scan(&mut effects);
        effects
    }

    pub(super) fn request_clean_external_volume(&mut self) -> Vec<TuiEffect> {
        let items: Vec<CleanItem> = if !self.external_volume_selected_ids.is_empty() {
            self.filtered_external_volume_items()
                .into_iter()
                .filter(|i| self.external_volume_selected_ids.contains(&i.id))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        if items.is_empty() {
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "status.nothing_selected"),
            );
            return Vec::new();
        }
        let total_bytes: u64 = items
            .iter()
            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
        let mode = self.cleaner_deletion_mode;
        let subject = tr_plural_fmt(
            self.language,
            "tui_p.subj_external_volume",
            items.len(),
            &[],
        );
        let message = self.format_deletion_confirm_message(&subject, total_bytes, 0, None);
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "modal.confirm_title").to_string(),
            message,
            action: ConfirmAction::CleanExternalVolume { items, mode },
        });
        Vec::new()
    }

    pub(super) fn toggle_selected_domain_allowlist(&mut self) -> Vec<TuiEffect> {
        let domains = self.filtered_browser_domains();
        let idx = clamp_index(self.domain_selected, domains.len());
        let Some(domain) = domains.get(idx).map(|d| d.domain.clone()) else {
            self.set_banner(
                StatusLevel::Info,
                tr(self.language, "privacy_domains.empty_hint"),
            );
            return Vec::new();
        };
        let Some(protected) = self.toggle_domain_allowlist(&domain) else {
            return Vec::new();
        };
        let msg = if protected {
            tr_fmt(
                self.language,
                "tui.action.added_to_login_cookie_allowlist",
                &[("domain", &domain)],
            )
        } else {
            tr_fmt(
                self.language,
                "tui.action.removed_from_login_cookie_allowlist",
                &[("domain", &domain)],
            )
        };
        self.set_banner_only(StatusLevel::Success, msg.clone());
        self.push_toast(StatusLevel::Success, "privacy", msg);
        if self.backend_read_only {
            Vec::new()
        } else {
            let mut eff = vec![TuiEffect::DispatchCore(CoreCommand::SaveConfig(Box::new(
                self.config.clone(),
            )))];
            if !self.is_scan_active(BusyOp::CleanerScan, Some("scan.browser_domains")) {
                eff.push(TuiEffect::DispatchCore(
                    CoreCommand::InspectBrowserDomainStorage,
                ));
            }
            eff
        }
    }

    pub(super) fn request_clean_browser_domains(&mut self) -> Vec<TuiEffect> {
        if self.backend_read_only {
            let msg = tr(self.language, "gui.cleaner.read_only_blocked").to_string();
            self.set_banner_only(StatusLevel::Warning, msg.clone());
            self.push_toast(StatusLevel::Warning, "privacy", msg);
            return Vec::new();
        }
        let items = self.browser_privacy_clean_items();
        if items.is_empty() {
            let msg = tr(self.language, "tui.action.run_scan_s_in_cleaner");
            self.set_banner_only(StatusLevel::Info, msg.to_string());
            self.push_toast(StatusLevel::Info, "privacy", msg.to_string());
            return Vec::new();
        }
        let total_bytes: u64 = items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
        let mode = self.cleaner_deletion_mode;
        let protected_count = self.config.whitelist_domains.len();
        let allowlist_note = tr_plural_fmt(
            self.language,
            "tui_p.allowlisted_domains_preserved",
            protected_count,
            &[],
        );
        let subject = tr_plural_fmt(
            self.language,
            "tui_p.subj_browser_privacy_db",
            items.len(),
            &[],
        );
        let message =
            self.format_deletion_confirm_message(&subject, total_bytes, 0, Some(&allowlist_note));
        self.open_confirm_modal(
            tr(self.language, "privacy.domains").to_string(),
            message,
            ConfirmAction::CleanExplicitItems { items, mode },
        )
    }

    pub(super) fn request_clean_cloud_items(&mut self) -> Vec<TuiEffect> {
        if self.backend_read_only {
            let msg = tr(self.language, "gui.cleaner.read_only_blocked").to_string();
            self.set_banner_only(StatusLevel::Warning, msg.clone());
            self.push_toast(StatusLevel::Warning, "cloud", msg);
            return Vec::new();
        }
        let selected: Vec<CleanItem> = self
            .cloud_clean_items()
            .into_iter()
            .filter(|i| self.selected_item_ids.contains(&i.id))
            .cloned()
            .collect();
        if selected.is_empty() {
            let msg = if self.cloud_clean_items().is_empty() {
                tr(self.language, "cloud.scan_items_hint")
            } else {
                tr(self.language, "status.nothing_selected")
            };
            self.set_banner_only(StatusLevel::Info, msg.to_string());
            self.push_toast(StatusLevel::Info, "cloud", msg.to_string());
            return Vec::new();
        }
        let total_bytes: u64 = selected
            .iter()
            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
        let dehydrate_count = selected
            .iter()
            .filter(|i| matches!(i.method, CleanMethod::CloudDehydrate))
            .count();
        let message = if dehydrate_count > 0 {
            let cloud_note = tr_plural_fmt(
                self.language,
                "tui_p.local_hydrated_files_intact",
                dehydrate_count,
                &[],
            );
            let size_str = format_bytes_for(self.language, total_bytes);
            if self.cleaner_deletion_mode == DeletionMode::DryRun {
                tr_plural_fmt(
                    self.language,
                    "tui_p.dryrun_dehydrate_cloud_cache",
                    selected.len(),
                    &[("size", &size_str), ("note", &cloud_note)],
                )
            } else {
                tr_plural_fmt(
                    self.language,
                    "tui_p.confirm_dehydrate_cloud_cache",
                    selected.len(),
                    &[("size", &size_str), ("note", &cloud_note)],
                )
            }
        } else {
            let subject =
                tr_plural_fmt(self.language, "tui_p.subj_cloud_cache", selected.len(), &[]);
            self.format_deletion_confirm_message(&subject, total_bytes, 0, None)
        };
        self.open_confirm_modal(
            tr(self.language, "cloud.clean_selected").to_string(),
            message,
            ConfirmAction::CleanExplicitItems {
                items: selected,
                mode: self.cleaner_deletion_mode,
            },
        )
    }

    pub(super) fn request_smart_care_run_safe_fixes(&mut self) -> Vec<TuiEffect> {
        let lang = self.language;
        if self.backend_read_only {
            let msg = tr(lang, "gui.dash.smart_care_readonly").to_string();
            self.set_banner_only(StatusLevel::Warning, msg.clone());
            self.push_toast(StatusLevel::Warning, "smart_care", msg);
            return Vec::new();
        }
        if self.smart_care_report.is_some() {
            let _ = self.open_smart_care_confirm_modal_or_feedback();
            return Vec::new();
        }
        if self.busy_ops.contains(&BusyOp::SmartCareScan) {
            self.pending_smart_care_after_scan = true;
            let msg = tr(lang, "gui.dash.smart_care_scan_queued").to_string();
            self.set_banner_only(StatusLevel::Info, msg.clone());
            self.push_toast(StatusLevel::Info, "smart_care", msg);
            return Vec::new();
        }
        if self.has_running_daemon_job_for_key("scan.smart_care") {
            self.notify_scan_already_running();
            return Vec::new();
        }
        self.pending_smart_care_after_scan = true;
        let msg = tr(lang, "gui.dash.smart_care_scanning_to_fix").to_string();
        self.start_busy(BusyOp::SmartCareScan, Some(msg.clone()));
        self.set_banner_only(StatusLevel::Info, msg.clone());
        self.push_toast(StatusLevel::Info, "smart_care", msg);
        vec![TuiEffect::DispatchCore(CoreCommand::RunSmartCareScan)]
    }

    pub(super) fn request_clean_safe_items(&mut self) -> Vec<TuiEffect> {
        let lang = self.language;
        if self.backend_read_only {
            let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
            self.set_banner_only(StatusLevel::Warning, msg.clone());
            self.push_toast(StatusLevel::Warning, "cleaner", msg);
            return Vec::new();
        }
        if self.scan_summary.is_some() {
            let _ = self.open_clean_safe_confirm_modal_or_feedback();
            return Vec::new();
        }
        if self.busy_ops.contains(&BusyOp::CleanerScan) {
            self.pending_clean_safe_after_scan = true;
            let msg = tr(lang, "gui.cleaner.clean_safe_scan_queued").to_string();
            self.set_banner_only(StatusLevel::Info, msg.clone());
            self.push_toast(StatusLevel::Info, "cleaner", msg);
            return Vec::new();
        }
        if self.has_running_daemon_job_for_key("scan.cleaners") {
            self.notify_scan_already_running();
            return Vec::new();
        }
        self.pending_clean_safe_after_scan = true;
        let msg = tr(lang, "gui.cleaner.clean_safe_scanning").to_string();
        self.start_busy(BusyOp::CleanerScan, Some(msg.clone()));
        self.set_banner_only(StatusLevel::Info, msg.clone());
        self.push_toast(StatusLevel::Info, "cleaner", msg);
        vec![TuiEffect::DispatchCore(CoreCommand::ScanCleaners {
            profile: ScanProfile::Quick,
            filter: None,
            idle_days_override: None,
            include_recent_projects: true,
            sweep_days: None,
        })]
    }

    pub(super) fn request_clean_os_traces(&mut self) -> Vec<TuiEffect> {
        let selected_entries: Vec<_> = if !self.selected_os_trace_ids.is_empty() {
            self.os_traces
                .iter()
                .filter(|t| self.selected_os_trace_ids.contains(&t.id))
                .cloned()
                .collect()
        } else {
            let filtered = self.filtered_os_traces();
            filtered
                .get(clamp_index(self.os_trace_selected, filtered.len()))
                .map(|t| vec![(*t).clone()])
                .unwrap_or_default()
        };
        let items = os_traces_to_clean_items(&selected_entries);
        if items.is_empty() {
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "status.nothing_selected"),
            );
            return Vec::new();
        }
        let total_bytes: u64 = items
            .iter()
            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
        let subject = tr_plural_fmt(self.language, "tui_p.subj_os_trace_files", items.len(), &[]);
        let message = self.format_deletion_confirm_message(&subject, total_bytes, 0, None);
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "privacy.os_traces").to_string(),
            message,
            action: ConfirmAction::CleanOsTraces { items },
        });
        Vec::new()
    }

    pub(super) fn request_virustotal_lookup(&mut self) -> Vec<TuiEffect> {
        let has_key = self
            .config
            .virustotal_api_key
            .as_deref()
            .is_some_and(|k| !k.trim().is_empty());
        if !has_key {
            let msg = tr(self.language, "tui.action.virustotal_lookup_is_opt_in");
            self.set_banner(StatusLevel::Warning, msg);
            return Vec::new();
        }
        let entries = self.filtered_persistence_entries();
        let sha256 = entries
            .get(clamp_index(self.persistence_selected, entries.len()))
            .and_then(|e| e.trust.sha256.clone());
        let Some(sha256) = sha256 else {
            let msg = tr(self.language, "tui.action.selected_persistence_item_has_no");
            self.set_banner(StatusLevel::Info, msg);
            return Vec::new();
        };
        self.start_busy(
            BusyOp::VirusTotalLookup,
            Some(tr(self.language, "persistence.vt_lookup").to_string()),
        );
        vec![TuiEffect::DispatchCore(CoreCommand::LookupVirusTotalHash {
            sha256,
        })]
    }

    pub(super) fn request_scrub_file_metadata(&mut self) {
        let Some(report) = &self.last_metadata_report else {
            let msg = tr(self.language, "tui.action.inspect_a_jpeg_png_webp");
            self.set_banner(StatusLevel::Info, msg);
            return;
        };
        if !report.supported_for_scrub {
            let msg = tr(self.language, "tui.action.selected_file_format_is_not");
            self.set_banner(StatusLevel::Warning, msg);
            return;
        }
        let path = report.path.clone();
        let bytes_str = format_bytes_for(self.language, report.removable_bytes);
        let path_str = path.display().to_string();
        let message = tr_args(
            self.language,
            "tui.action.losslessly_scrub_of_embedded_metadata",
            &[&bytes_str, &path_str],
        );
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "privacy.scrub_metadata").to_string(),
            message,
            action: ConfirmAction::ScrubFileMetadata { paths: vec![path] },
        });
    }

    pub(super) fn format_shred_warning_block(&self) -> String {
        let nist = tr(self.language, "privacy.nist_ssd_note");
        let vol_note = self
            .last_volume_sanitization
            .as_ref()
            .map(|v| format!("\n{}", v.nist_guidance))
            .unwrap_or_default();
        format!(
            "\n\n{}\n{nist}{vol_note}",
            tr(self.language, "delete_mode.shred_warning")
        )
    }

    pub(super) fn format_deletion_confirm_message(
        &self,
        subject: &str,
        total_bytes: u64,
        elevated_count: usize,
        extra_suffix: Option<&str>,
    ) -> String {
        let size_str = format_bytes_for(self.language, total_bytes);
        let elev_note = if elevated_count > 0 {
            format!(
                "\n{}",
                tr_plural_fmt(
                    self.language,
                    "tui_p.elev_require_admin_note",
                    elevated_count,
                    &[],
                )
            )
        } else {
            String::new()
        };
        let suffix = extra_suffix
            .filter(|s| !s.is_empty())
            .map(|s| format!("\n\n{s}"))
            .unwrap_or_default();
        let mode = self.active_deletion_mode();
        let is_dev_cache_op =
            self.active_tab == TabId::DevCaches && self.dev_subview != DevSubView::GitHygiene;
        let danger_warn = tr(self.language, "delete_mode.danger_warning");
        let shred_warn = self.format_shred_warning_block();
        match mode {
            DeletionMode::Trash => tr_fmt(
                self.language,
                "tui_m.del_confirm_trash",
                &[
                    ("subject", subject),
                    ("size", &size_str),
                    ("elev_note", &elev_note),
                    ("suffix", &suffix),
                ],
            ),
            DeletionMode::Permanent if is_dev_cache_op => tr_fmt(
                self.language,
                "tui_m.del_confirm_perm_dev",
                &[
                    ("subject", subject),
                    ("size", &size_str),
                    ("elev_note", &elev_note),
                    ("suffix", &suffix),
                ],
            ),
            DeletionMode::Permanent => tr_fmt(
                self.language,
                "tui_m.del_confirm_perm",
                &[
                    ("subject", subject),
                    ("size", &size_str),
                    ("elev_note", &elev_note),
                    ("warn", danger_warn),
                    ("suffix", &suffix),
                ],
            ),
            DeletionMode::Shred => tr_fmt(
                self.language,
                "tui_m.del_confirm_shred",
                &[
                    ("subject", subject),
                    ("size", &size_str),
                    ("elev_note", &elev_note),
                    ("warn", &shred_warn),
                    ("suffix", &suffix),
                ],
            ),
            DeletionMode::DryRun => tr_fmt(
                self.language,
                "tui_m.del_confirm_dryrun",
                &[
                    ("subject", subject),
                    ("size", &size_str),
                    ("elev_note", &elev_note),
                    ("suffix", &suffix),
                ],
            ),
        }
    }

    pub(super) fn emit_sort_banner(&mut self, sort_label: &str, desc: bool) {
        let arrow = if desc { "↓" } else { "↑" };
        let msg = tr_fmt(
            self.language,
            "tui.action.sort",
            &[("sort_label", sort_label), ("arrow", arrow)],
        );
        self.set_banner(StatusLevel::Info, msg);
    }

    pub(super) fn cycle_active_cleaner_sort(&mut self) {
        match self.cleaner_subview {
            CleanerSubView::Items => {
                let next = self.cleaner_sort_by.next();
                self.apply_cleaner_items_sort(Some(next), false);
            }
            CleanerSubView::OsTraces => {
                let next = self.os_trace_sort_by.next();
                self.apply_os_traces_sort(Some(next), false);
            }
            CleanerSubView::DomainPrivacy => {
                let next = self.domain_sort_by.next();
                self.apply_domain_sort(Some(next), false);
            }
            CleanerSubView::CloudStorage => {
                let next = self.cloud_sort_by.next();
                self.apply_cloud_sort(Some(next), false);
            }
            CleanerSubView::External => {
                let next = self.external_sort_by.next();
                self.apply_external_sort(Some(next), false);
            }
        }
    }

    pub(super) fn toggle_active_cleaner_sort_dir(&mut self) {
        match self.cleaner_subview {
            CleanerSubView::Items => self.apply_cleaner_items_sort(None, true),
            CleanerSubView::OsTraces => self.apply_os_traces_sort(None, true),
            CleanerSubView::DomainPrivacy => self.apply_domain_sort(None, true),
            CleanerSubView::CloudStorage => self.apply_cloud_sort(None, true),
            CleanerSubView::External => self.apply_external_sort(None, true),
        }
    }

    pub(super) fn sort_active_cleaner_by_size(&mut self) {
        match self.cleaner_subview {
            CleanerSubView::Items => {
                self.cleaner_sort_by = CleanupSortBy::Size;
                self.cleaner_sort_desc = false;
                self.apply_cleaner_items_sort(Some(CleanupSortBy::Size), true);
            }
            CleanerSubView::OsTraces => {
                self.os_trace_sort_by = CleanupSortBy::Size;
                self.os_trace_sort_desc = false;
                self.apply_os_traces_sort(Some(CleanupSortBy::Size), true);
            }
            CleanerSubView::DomainPrivacy => {
                self.domain_sort_by = DomainSortBy::Size;
                self.domain_sort_desc = false;
                self.apply_domain_sort(Some(DomainSortBy::Size), true);
            }
            CleanerSubView::CloudStorage => {
                self.cloud_sort_by = CloudSortBy::Size;
                self.cloud_sort_desc = false;
                self.apply_cloud_sort(Some(CloudSortBy::Size), true);
            }
            CleanerSubView::External => {
                self.external_sort_by = CleanupSortBy::Size;
                self.external_sort_desc = false;
                self.apply_external_sort(Some(CleanupSortBy::Size), true);
            }
        }
    }

    pub(super) fn apply_cleaner_items_sort(
        &mut self,
        target: Option<CleanupSortBy>,
        toggle_dir: bool,
    ) {
        let saved = {
            let items = self.cleaner_items();
            capture_focus_key(&items, self.cleaner_selected, |i| i.id.clone())
        };
        if let Some(next) = target {
            update_sort_field(
                &mut self.cleaner_sort_by,
                &mut self.cleaner_sort_desc,
                next,
                next.default_desc(),
            );
        } else if toggle_dir {
            self.cleaner_sort_desc = !self.cleaner_sort_desc;
        }
        let items = self.cleaner_items();
        self.cleaner_selected =
            restore_focus_index(&items, saved, self.cleaner_selected, |i| i.id.clone());
        let lbl = self.cleaner_sort_by.label(self.language);
        let desc = self.cleaner_sort_desc;
        self.emit_sort_banner(lbl, desc);
    }

    pub(super) fn apply_os_traces_sort(&mut self, target: Option<CleanupSortBy>, toggle_dir: bool) {
        let saved = {
            let traces = self.filtered_os_traces();
            capture_focus_key(&traces, self.os_trace_selected, |t| t.id.clone())
        };
        if let Some(next) = target {
            update_sort_field(
                &mut self.os_trace_sort_by,
                &mut self.os_trace_sort_desc,
                next,
                next.default_desc(),
            );
        } else if toggle_dir {
            self.os_trace_sort_desc = !self.os_trace_sort_desc;
        }
        let traces = self.filtered_os_traces();
        self.os_trace_selected =
            restore_focus_index(&traces, saved, self.os_trace_selected, |t| t.id.clone());
        let lbl = self.os_trace_sort_by.label_for_os_traces(self.language);
        let desc = self.os_trace_sort_desc;
        self.emit_sort_banner(lbl, desc);
    }

    pub(super) fn apply_external_sort(&mut self, target: Option<CleanupSortBy>, toggle_dir: bool) {
        let saved = {
            let items = self.filtered_external_volume_items();
            capture_focus_key(&items, self.external_volume_selected, |i| i.id.clone())
        };
        if let Some(next) = target {
            update_sort_field(
                &mut self.external_sort_by,
                &mut self.external_sort_desc,
                next,
                next.default_desc(),
            );
        } else if toggle_dir {
            self.external_sort_desc = !self.external_sort_desc;
        }
        let items = self.filtered_external_volume_items();
        self.external_volume_selected =
            restore_focus_index(&items, saved, self.external_volume_selected, |i| {
                i.id.clone()
            });
        let lbl = self.external_sort_by.label(self.language);
        let desc = self.external_sort_desc;
        self.emit_sort_banner(lbl, desc);
    }

    pub(super) fn apply_domain_sort(&mut self, target: Option<DomainSortBy>, toggle_dir: bool) {
        let saved = {
            let domains = self.filtered_browser_domains();
            capture_focus_key(&domains, self.domain_selected, |d| d.domain.clone())
        };
        if let Some(next) = target {
            update_sort_field(
                &mut self.domain_sort_by,
                &mut self.domain_sort_desc,
                next,
                next.default_desc(),
            );
        } else if toggle_dir {
            self.domain_sort_desc = !self.domain_sort_desc;
        }
        let domains = self.filtered_browser_domains();
        self.domain_selected =
            restore_focus_index(&domains, saved, self.domain_selected, |d| d.domain.clone());
        let lbl = self.domain_sort_by.label(self.language);
        let desc = self.domain_sort_desc;
        self.emit_sort_banner(lbl, desc);
    }

    pub(super) fn apply_cloud_sort(&mut self, target: Option<CloudSortBy>, toggle_dir: bool) {
        let saved = {
            let items = self.cloud_clean_items();
            capture_focus_key(&items, self.cloud_selected, |i| i.id.clone())
        };
        if let Some(next) = target {
            update_sort_field(
                &mut self.cloud_sort_by,
                &mut self.cloud_sort_desc,
                next,
                next.default_desc(),
            );
        } else if toggle_dir {
            self.cloud_sort_desc = !self.cloud_sort_desc;
        }
        let items = self.cloud_clean_items();
        self.cloud_selected =
            restore_focus_index(&items, saved, self.cloud_selected, |i| i.id.clone());
        let lbl = self.cloud_sort_by.label(self.language);
        let desc = self.cloud_sort_desc;
        self.emit_sort_banner(lbl, desc);
    }

    pub(super) fn apply_agent_storage_sort(
        &mut self,
        target: Option<AgentStorageSortBy>,
        toggle_dir: bool,
    ) {
        let saved_agent = {
            let entries = self.filtered_agent_storage_entries();
            capture_focus_key(&entries, self.agent_storage_selected, |e| e.id.clone())
        };
        if let Some(next) = target {
            update_sort_field(
                &mut self.agent_storage_sort_by,
                &mut self.agent_storage_sort_desc,
                next,
                next.default_desc(),
            );
        } else if toggle_dir {
            self.agent_storage_sort_desc = !self.agent_storage_sort_desc;
        }
        let agent_entries = self.filtered_agent_storage_entries();
        self.agent_storage_selected = restore_focus_index(
            &agent_entries,
            saved_agent,
            self.agent_storage_selected,
            |e| e.id.clone(),
        );
        let lbl = self.agent_storage_sort_by.label(self.language);
        let desc = self.agent_storage_sort_desc;
        self.emit_sort_banner(lbl, desc);
    }

    pub(super) fn set_agent_storage_age_filter(&mut self, filter: AgentStorageAgeFilter) {
        let saved = {
            let entries = self.filtered_agent_storage_entries();
            capture_focus_key(&entries, self.agent_storage_selected, |e| e.id.clone())
        };
        self.agent_storage_age_filter = filter;
        self.mark_active_tab_dirty_and_clamp();
        let entries = self.filtered_agent_storage_entries();
        self.agent_storage_selected = restore_focus_index(&entries, saved, 0, |e| e.id.clone());
        self.inspector_scroll = 0;
        self.inspector_max_scroll = None;
        let lbl = self.agent_storage_age_filter.label(self.language);
        let msg = tr_fmt(
            self.language,
            "agent_storage.age_filter_banner",
            &[("lbl", &lbl)],
        );
        self.set_banner(StatusLevel::Info, msg);
    }

    pub(super) fn apply_dev_sort(&mut self, target: Option<DevSortBy>, toggle_dir: bool) {
        let saved_cache = {
            let items = self.dev_items();
            capture_focus_key(&items, self.dev_selected, |i| i.id.clone())
        };
        let saved_ai = {
            let rows = self.ai_model_rows();
            capture_focus_key(&rows, self.ai_model_selected, |r| *r)
        };
        let saved_agent = {
            let entries = self.filtered_agent_storage_entries();
            capture_focus_key(&entries, self.agent_storage_selected, |e| e.id.clone())
        };
        let saved_git = {
            let rows = self.git_hygiene_rows();
            capture_focus_key(&rows, self.git_hygiene_selected, |r| *r)
        };
        let saved_infra = {
            let rows = self.dev_infra_rows();
            capture_focus_key(&rows, self.dev_infra_selected, |r| *r)
        };

        if let Some(next) = target {
            update_sort_field(
                &mut self.dev_sort_by,
                &mut self.dev_sort_desc,
                next,
                next.default_desc(),
            );
        } else if toggle_dir {
            self.dev_sort_desc = !self.dev_sort_desc;
        }

        let items = self.dev_items();
        self.dev_selected =
            restore_focus_index(&items, saved_cache, self.dev_selected, |i| i.id.clone());
        let ai_rows = self.ai_model_rows();
        self.ai_model_selected =
            restore_focus_index(&ai_rows, saved_ai, self.ai_model_selected, |r| *r);
        let agent_entries = self.filtered_agent_storage_entries();
        self.agent_storage_selected = restore_focus_index(
            &agent_entries,
            saved_agent,
            self.agent_storage_selected,
            |e| e.id.clone(),
        );
        let git_rows = self.git_hygiene_rows();
        self.git_hygiene_selected =
            restore_focus_index(&git_rows, saved_git, self.git_hygiene_selected, |r| *r);
        let infra_rows = self.dev_infra_rows();
        self.dev_infra_selected =
            restore_focus_index(&infra_rows, saved_infra, self.dev_infra_selected, |r| *r);

        let lbl = self.dev_sort_by.label(self.language);
        let desc = self.dev_sort_desc;
        self.emit_sort_banner(lbl, desc);
    }

    pub(super) fn set_cleaner_category_filter(&mut self, filter: CleanerCategoryFilter) {
        let saved = {
            let items = self.cleaner_items();
            capture_focus_key(&items, self.cleaner_selected, |i| i.id.clone())
        };
        self.cleaner_category_filter = filter;
        let items = self.cleaner_items();
        self.cleaner_selected = restore_focus_index(&items, saved, 0, |i| i.id.clone());
        self.inspector_scroll = 0;
        self.inspector_max_scroll = None;
    }

    pub(super) fn set_domain_filter_mode(&mut self, mode: DomainFilterMode) {
        let saved = {
            let domains = self.filtered_browser_domains();
            capture_focus_key(&domains, self.domain_selected, |d| d.domain.clone())
        };
        self.domain_filter_mode = mode;
        let domains = self.filtered_browser_domains();
        self.domain_selected = restore_focus_index(&domains, saved, 0, |d| d.domain.clone());
        self.inspector_scroll = 0;
        self.inspector_max_scroll = None;
    }

    pub(super) fn set_dev_ecosystem_filter(&mut self, eco: Option<DevEcosystem>) {
        let saved = {
            let items = self.dev_items();
            capture_focus_key(&items, self.dev_selected, |i| i.id.clone())
        };
        self.dev_ecosystem_filter = eco;
        let items = self.dev_items();
        self.dev_selected = restore_focus_index(&items, saved, 0, |i| i.id.clone());
        self.inspector_scroll = 0;
        self.inspector_max_scroll = None;
    }

    pub(super) fn cycle_docker_runtime_filter(&mut self) {
        let runtimes = self.docker_runtime_labels();
        if runtimes.is_empty() {
            self.docker_runtime_filter = None;
            return;
        }
        self.docker_runtime_filter = match &self.docker_runtime_filter {
            None => Some(runtimes[0].clone()),
            Some(current) => runtimes
                .iter()
                .position(|r| r == current)
                .and_then(|idx| runtimes.get(idx + 1).cloned()),
        };
    }

    fn format_docker_confirm_message(
        &self,
        items: &[CleanItem],
        mode: DeletionMode,
        total_bytes: u64,
    ) -> String {
        let mut runtimes: Vec<String> = Vec::new();
        let mut cmds: Vec<String> = Vec::new();
        for item in items {
            let rt = broomie_core::cleaners::dev::docker::extract_docker_runtime_label(item);
            if !runtimes.contains(&rt) {
                runtimes.push(rt);
            }
            if let CleanMethod::CliCommand { program, args } = &item.method {
                cmds.push(format!("  $ {program} {}", args.join(" ")));
            }
        }
        let mut lines = vec![
            format!(
                "{}: {}",
                tr(self.language, "docker.runtime_filter"),
                runtimes.join(", ")
            ),
            format!(
                "{}: {} · {}",
                tr(self.language, "dev.inspector.reclaimable"),
                format_bytes_for(self.language, total_bytes),
                if mode == DeletionMode::DryRun {
                    tr(self.language, "docker.tui_mode_dry_run")
                } else {
                    tr(self.language, "docker.tui_mode_cli_prune")
                }
            ),
        ];
        if !cmds.is_empty() {
            lines.push(tr(self.language, "docker.modal_commands_hdr").to_string());
            let shown = cmds.len().min(3);
            lines.extend(cmds.iter().take(shown).cloned());
            if cmds.len() > shown {
                lines.push(format!("  ... (+{})", cmds.len() - shown));
            }
        }
        if mode != DeletionMode::DryRun {
            lines.push(tr(self.language, "docker.modal_cli_bypass_trash").to_string());
        }
        lines.join("\n")
    }
}
