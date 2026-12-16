use std::path::PathBuf;

use broomie_core::monitor::EcmpProbeConfig;
use broomie_core::recovery::{
    AcrStitchOptions, DdrescueOptions, KeywordSearchRequest, SecretRecoveryKey, UnlockCredential,
    VirtualRaidConfig, VirtualRaidLayout, VirtualRaidLevel, VirtualRaidMemberSpec,
};
use broomie_core::{CoreCommand, CustomDiskActionHook};
use chrono::Utc;
use zeroize::Zeroizing;

use crate::i18n::{tr, tr_args, tr_fmt};

use crate::app::state::{
    AgentStorageAgeFilter, AppState, BusyOp, CleanerSubView, ConfirmAction, ConfirmModal,
    MonitorSubView, PromptAction, PromptModal, StatusLevel, TabId, TuiEffect,
};

impl AppState {
    pub(super) fn submit_prompt_modal(&mut self, mut prompt: PromptModal) -> Vec<TuiEffect> {
        let action = std::mem::replace(&mut prompt.action, PromptAction::AddExcludePath);
        let (raw, mut raw_secret) = if prompt.masked {
            (String::new(), prompt.take_masked_secret())
        } else if matches!(action, PromptAction::RecoveryUnlockPassphrase { .. }) {
            let secret = Zeroizing::new(prompt.input.value().to_string());
            prompt.input.reset();
            (String::new(), secret)
        } else {
            (
                prompt.input.value().trim().to_string(),
                Zeroizing::new(String::new()),
            )
        };
        prompt.zeroize_masked_input();
        drop(prompt);
        let mut effects = Vec::new();
        match action {
            PromptAction::ExternalVolumeScanPath => {
                if !raw.is_empty() {
                    self.active_tab = TabId::Cleaner;
                    self.cleaner_subview = CleanerSubView::External;
                    self.mark_active_tab_dirty_and_clamp();
                    if self.guard_scan_not_active(
                        BusyOp::ExternalVolumeScan,
                        Some("scan.external_volume"),
                    ) {
                        let root = PathBuf::from(&raw);
                        self.external_volume_root = Some(root.clone());
                        self.start_busy(
                            BusyOp::ExternalVolumeScan,
                            Some(tr(self.language, "status.scanning").to_string()),
                        );
                        effects.push(TuiEffect::DispatchCore(CoreCommand::ScanExternalVolume {
                            root,
                        }));
                    }
                }
            }
            PromptAction::CustomDiskRoot => {
                if !raw.is_empty() {
                    self.disk_root = PathBuf::from(&raw);
                    self.disk_rescan_needed = true;
                    self.large_files_scanned_root = None;
                    effects.extend(self.trigger_tab_scan());
                }
            }
            PromptAction::SaveDiskSnapshotLabel => {
                let root = self.current_disk_snapshot_root();
                self.start_busy(BusyOp::DiskSnapshotSave, None);
                effects.push(TuiEffect::DispatchCore(CoreCommand::SaveDiskSnapshot {
                    root,
                    label: (!raw.is_empty()).then_some(raw),
                    max_depth: Some(4),
                }));
            }
            PromptAction::DiffDiskSnapshotIds => {
                let mut parts = raw.split_whitespace();
                if let Some(before_id) = parts.next() {
                    let after_id = parts.next().map(str::to_string);
                    self.start_busy(BusyOp::DiskSnapshotDiff, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::DiffDiskSnapshots {
                        before_id: before_id.to_string(),
                        after_id,
                        root: None,
                        max_entries: 40,
                    }));
                }
            }
            PromptAction::ProtectVaultFilePath => {
                if !raw.is_empty() {
                    self.start_busy(BusyOp::VaultProtect, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ProtectFileInVault {
                        path: PathBuf::from(&raw),
                        watched_root: None,
                    }));
                }
            }
            PromptAction::VaultRestoreDestPath {
                entry_id,
                original_path,
            } => {
                let dest_override = (!raw.is_empty()
                    && std::path::Path::new(&raw) != original_path.as_path())
                .then(|| PathBuf::from(&raw));
                self.start_busy(BusyOp::VaultRestore, None);
                effects.push(TuiEffect::DispatchCore(CoreCommand::RestoreVaultEntry {
                    entry_id,
                    dest_override,
                    conflict_policy: self.recovery_conflict_policy,
                    dry_run: self.recovery_dry_run,
                }));
            }
            PromptAction::RecoveryCustomSourcePath => {
                if !raw.is_empty() {
                    let source_path = PathBuf::from(&raw);
                    self.recovery_scan_source_path = Some(source_path.clone());
                    self.recovery_hex_offset = 0;
                    self.start_busy(BusyOp::RecoverySourceInspect, None);
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::InspectRecoverySource {
                            source_path: source_path.clone(),
                            unlocked_session_id: self.unlocked_volume_session_id.clone(),
                        },
                    ));
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ReadRecoverySourceHex {
                            source_path,
                            offset: 0,
                            length: 512,
                        },
                    ));
                }
            }
            PromptAction::RecoveryHexOffset { source_path } => {
                let trimmed = raw.trim();
                let parsed = if let Some(hex) = trimmed
                    .strip_prefix("0x")
                    .or_else(|| trimmed.strip_prefix("0X"))
                {
                    u64::from_str_radix(hex, 16)
                } else {
                    trimmed.parse::<u64>()
                };
                match parsed {
                    Ok(offset) => {
                        self.recovery_hex_offset = offset;
                        effects.push(TuiEffect::DispatchCore(
                            CoreCommand::ReadRecoverySourceHex {
                                source_path,
                                offset,
                                length: 512,
                            },
                        ));
                    }
                    Err(_) => self.set_banner(
                        StatusLevel::Warning,
                        tr(self.language, "tui_m.invalid_hex_decimal_offset"),
                    ),
                }
            }
            PromptAction::RecoveryExportDestPath => {
                if !raw.is_empty() {
                    self.recovery_export_dest = PathBuf::from(&raw);
                    self.recovery_restore_dest = PathBuf::from(&raw);
                    let msg = tr_args(
                        self.language,
                        "tui.action.recovery_destination",
                        &[&self.recovery_export_dest.display().to_string()],
                    );
                    self.set_banner(StatusLevel::Info, msg);
                }
            }
            PromptAction::DdrescueMapfilePath {
                source_path,
                image_path,
            } => {
                if !raw.is_empty() {
                    let mapfile_path = PathBuf::from(&raw);
                    let message = tr_args(
                        self.language,
                        "tui.action.start_ddrescue_x_retries_nsource",
                        &[
                            &self.ddrescue_max_retries.to_string(),
                            &source_path.display().to_string(),
                            &image_path.display().to_string(),
                            &mapfile_path.display().to_string(),
                        ],
                    );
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
                }
            }
            PromptAction::RepairMp4BrokenPath => {
                if !raw.is_empty() {
                    let broken = PathBuf::from(&raw);
                    let default_ref = broken.with_file_name("reference.mp4");
                    let (title, hint) = (
                        tr(self.language, "tui.action.mp4_mov_header_repair_reference"),
                        tr(self.language, "tui.action.step_2_3_enter_path"),
                    );
                    self.prompt_modal = Some(PromptModal::new(
                        title,
                        hint,
                        default_ref.display().to_string(),
                        false,
                        PromptAction::RepairMp4ReferencePath {
                            broken_path: broken,
                        },
                    ));
                }
            }
            PromptAction::RepairMp4ReferencePath { broken_path } => {
                if !raw.is_empty() {
                    let reference_path = PathBuf::from(&raw);
                    let default_out = broken_path.with_file_name("repaired.mp4");
                    let (title, hint) = (
                        tr(self.language, "tui.action.mp4_mov_header_repair_output"),
                        tr(self.language, "tui.action.step_3_3_enter_output"),
                    );
                    self.prompt_modal = Some(PromptModal::new(
                        title,
                        hint,
                        default_out.display().to_string(),
                        false,
                        PromptAction::RepairMp4OutputPath {
                            broken_path,
                            reference_path,
                        },
                    ));
                }
            }
            PromptAction::RepairMp4OutputPath {
                broken_path,
                reference_path,
            } => {
                if !raw.is_empty() {
                    let output_path = PathBuf::from(&raw);
                    let message = tr_args(
                        self.language,
                        "tui.action.repair_mp4_mov_header_dry",
                        &[
                            &self.mp4_repair_dry_run.to_string(),
                            &broken_path.display().to_string(),
                            &reference_path.display().to_string(),
                            &output_path.display().to_string(),
                        ],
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
            }
            PromptAction::ImportCleanerMlPath => {
                if !raw.is_empty() {
                    effects.push(TuiEffect::ImportCleanerMlFile(PathBuf::from(&raw)));
                }
            }
            PromptAction::InstallCommunityRulePackPath { dry_run } => {
                if !raw.is_empty() {
                    effects.push(TuiEffect::InstallRulePackFile {
                        path: PathBuf::from(&raw),
                        dry_run,
                    });
                }
            }
            PromptAction::DiffMachineBundleBaselinePath => {
                if !raw.is_empty() {
                    self.start_busy(BusyOp::MachineBundleDiff, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::DiffMachineBundles {
                        baseline_path: PathBuf::from(&raw),
                    }));
                }
            }
            PromptAction::ScrubMetadataPaths { dry_run } => {
                let paths: Vec<PathBuf> = raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .collect();
                if !paths.is_empty() {
                    self.start_busy(BusyOp::FileMetadataScrub, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScrubFileMetadata {
                        paths,
                        dry_run,
                    }));
                }
            }
            PromptAction::SlimUniversalAppsRoot => {
                if self.guard_scan_not_active(BusyOp::UniversalApps, Some("scan.universal_apps")) {
                    let root = (!raw.is_empty()).then(|| PathBuf::from(&raw));
                    self.slim_root = root.clone();
                    self.start_busy(BusyOp::UniversalApps, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanUniversalApps {
                        root,
                    }));
                }
            }
            PromptAction::InstallBaselineLabel => {
                if !raw.is_empty() {
                    self.start_busy(BusyOp::InstallBaseline, None);
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::CaptureInstallBaseline {
                            label: raw,
                            roots: None,
                        },
                    ));
                }
            }
            PromptAction::InstallDiffAppName => {
                if !raw.is_empty()
                    && let Some(before) = self.install_baseline.clone()
                {
                    self.start_busy(BusyOp::InstallDiff, None);
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::DiffAndSaveInstallTrace {
                            app_name: raw,
                            before: Box::new(before),
                        },
                    ));
                }
            }
            PromptAction::AddExcludePath => {
                if raw.eq_ignore_ascii_case("CLEAR") {
                    self.config.excludes.clear();
                    self.config_dirty = true;
                } else if !raw.is_empty() && !self.config.excludes.contains(&raw) {
                    self.config.excludes.push(raw);
                    self.config_dirty = true;
                }
            }
            PromptAction::AddWhitelistDomain => {
                if raw.eq_ignore_ascii_case("CLEAR") {
                    self.config.whitelist_domains.clear();
                    self.config_dirty = true;
                } else if !raw.is_empty() && !self.config.whitelist_domains.contains(&raw) {
                    self.config.whitelist_domains.push(raw);
                    self.config_dirty = true;
                }
            }
            PromptAction::SetVaultQuotaMb => {
                if let Ok(mib) = raw.parse::<u64>()
                    && mib > 0
                {
                    self.config.vault_config.max_total_bytes = mib.saturating_mul(1024 * 1024);
                    self.config_dirty = true;
                }
            }
            PromptAction::SetVaultRetentionDays => {
                if let Ok(days) = raw.parse::<u32>()
                    && days > 0
                {
                    self.config.vault_config.retention_days = days;
                    self.config_dirty = true;
                }
            }
            PromptAction::SetSmartCareQuietHours => {
                if raw.is_empty() {
                    self.config.smart_care_schedule.quiet_hours_start = None;
                    self.config.smart_care_schedule.quiet_hours_end = None;
                    self.config_dirty = true;
                } else if let Some((s, e)) = raw.split_once('-')
                    && let (Ok(sh), Ok(eh)) = (s.trim().parse::<u8>(), e.trim().parse::<u8>())
                    && sh < 24
                    && eh < 24
                {
                    self.config.smart_care_schedule.quiet_hours_start = Some(sh);
                    self.config.smart_care_schedule.quiet_hours_end = Some(eh);
                    self.config_dirty = true;
                }
            }
            PromptAction::SetVirusTotalApiKey => {
                let source = if !raw_secret.is_empty() {
                    raw_secret.trim()
                } else {
                    raw.trim()
                };
                self.config.virustotal_api_key = (!source.is_empty()).then(|| source.to_string());
                self.config_dirty = true;
            }
            PromptAction::ExportCleanReportPath => {
                if !raw.is_empty() {
                    effects.push(TuiEffect::ExportCleanReportMarkdown(PathBuf::from(&raw)));
                }
            }
            PromptAction::ExportCleanupPlanPath => {
                if !raw.is_empty() {
                    effects.push(TuiEffect::ExportCleanupPlanJson(PathBuf::from(&raw)));
                }
            }
            PromptAction::VerifyCleanupPlanPath => {
                if !raw.is_empty() {
                    effects.push(TuiEffect::VerifyCleanupPlanJson(PathBuf::from(&raw)));
                }
            }
            PromptAction::EmitCleanupScriptPath => {
                if !raw.is_empty() {
                    let items = self.selected_items_for_active_clean_tab();
                    if items.is_empty() {
                        self.set_banner(
                            StatusLevel::Warning,
                            tr(self.language, "cleaner.no_selection"),
                        );
                    } else {
                        effects.push(TuiEffect::EmitCleanupScript {
                            path: PathBuf::from(&raw),
                            items,
                            mode: self.cleaner_deletion_mode,
                        });
                    }
                }
            }
            PromptAction::ImportWinapp2Path => {
                if !raw.is_empty() {
                    let path = PathBuf::from(&raw);
                    self.pending_winapp2_import_path = Some(path.clone());
                    effects.push(TuiEffect::ImportWinapp2File {
                        path,
                        expected_sha256: None,
                        dry_run: true,
                    });
                }
            }
            PromptAction::WipeFreeSpaceDirPath => {
                if !raw.is_empty() {
                    let target_dir = PathBuf::from(&raw);
                    let max_bytes = Some(64 * 1024 * 1024);
                    let bytes_label = crate::components::widgets::format_bytes_for(
                        self.language,
                        64 * 1024 * 1024,
                    );
                    let warn = tr(self.language, "cleaner.wipe_free_ssd_warning");
                    let confirm = tr_fmt(
                        self.language,
                        "cleaner.wipe_free_confirm",
                        &[("bytes", &bytes_label), ("path", &raw)],
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "cleaner.wipe_free_title").to_string(),
                        message: format!("{warn}\n\n{confirm}"),
                        action: ConfirmAction::WipeFreeSpace {
                            target_dir,
                            max_bytes,
                            zero_fill: true,
                        },
                    });
                }
            }
            PromptAction::InspectFileLocksPath => {
                if !raw.is_empty() {
                    self.monitor_subview = MonitorSubView::Automation;
                    self.mark_tab_selection_dirty(TabId::Monitor);
                    self.clamp_selections();
                    self.start_busy(BusyOp::FileLocks, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::InspectFileLocks {
                        target_paths: vec![PathBuf::from(&raw)],
                    }));
                }
            }
            PromptAction::ExportNetworkPcapPath => {
                if !raw.is_empty() {
                    self.start_busy(BusyOp::NetworkPcap, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ExportNetworkPcap {
                        out_path: PathBuf::from(&raw),
                        max_packets: 1000,
                    }));
                }
            }
            PromptAction::InspectNetworkPcapPath => {
                if !raw.is_empty() {
                    self.start_busy(BusyOp::NetworkPcap, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::InspectNetworkPcap {
                        path: PathBuf::from(&raw),
                        limit: 100,
                    }));
                }
            }
            PromptAction::QuarantineFilePath => {
                if !raw.is_empty() {
                    let msg = tr_fmt(
                        self.language,
                        "quarantine.quarantine_confirm",
                        &[("path", &raw)],
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "quarantine.quarantine_btn").to_string(),
                        message: msg,
                        action: ConfirmAction::QuarantineFile {
                            path: PathBuf::from(&raw),
                            reason: "Manual quarantine from TUI".to_string(),
                            rule_id: "manual".to_string(),
                            severity: "medium".to_string(),
                        },
                    });
                }
            }
            PromptAction::AddTriggerRuleSpec => {
                if !raw.is_empty() {
                    let parts: Vec<&str> = raw.split('|').map(str::trim).collect();
                    let name = parts
                        .first()
                        .copied()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("Custom Rule");
                    let metric = parts
                        .get(1)
                        .copied()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("cpu_percent");
                    let comparator = parts
                        .get(2)
                        .copied()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("gt");
                    let threshold_value = parts
                        .get(3)
                        .and_then(|s| s.parse::<f64>().ok())
                        .unwrap_or(90.0);
                    let action_kind = parts
                        .get(4)
                        .copied()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("os_notification");
                    let now_ms = Utc::now().timestamp_millis();
                    let rule = broomie_core::storage::TriggerRuleRecord {
                        id: format!("rule-{now_ms}"),
                        name: name.to_string(),
                        enabled: true,
                        metric: metric.to_string(),
                        comparator: comparator.to_string(),
                        threshold_value,
                        sustained_secs: 15,
                        action_kind: action_kind.to_string(),
                        action_target: None,
                        cooldown_secs: 300,
                        last_triggered_ms: None,
                        created_at_ms: now_ms,
                        updated_at_ms: now_ms,
                    };
                    self.start_busy(BusyOp::TriggerRules, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::UpsertTriggerRule {
                        rule,
                    }));
                }
            }
            PromptAction::RecoveryUnlockPassphrase {
                source_path,
                partition_offset,
                partition_length,
            } => {
                if !raw_secret.is_empty() {
                    let src = if source_path.as_os_str().is_empty() {
                        self.active_recovery_source_path().unwrap_or_default()
                    } else {
                        source_path
                    };
                    let credential = UnlockCredential::Passphrase(SecretRecoveryKey::new(
                        std::mem::take(&mut *raw_secret),
                    ));
                    self.start_busy(
                        BusyOp::RecoveryUnlockVolume,
                        Some(tr(self.language, "unlock.unlock_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::UnlockEncryptedVolume {
                            source_path: src,
                            partition_offset: Some(partition_offset),
                            partition_length,
                            credential,
                        },
                    ));
                }
            }
            PromptAction::RecoveryDdrescueFillMarker {
                image_path,
                mapfile_path,
            } => {
                if !raw.is_empty() {
                    self.ddrescue_fill_marker = raw.clone();
                    if self.recovery_dry_run {
                        self.start_busy(
                            BusyOp::RecoveryDdrescueFill,
                            Some(tr(self.language, "ddrescue.fill_mode_btn").to_string()),
                        );
                        effects.push(TuiEffect::DispatchCore(
                            CoreCommand::ApplyDdrescueFillMode {
                                image_path,
                                mapfile_path,
                                marker: raw,
                                dry_run: true,
                            },
                        ));
                    } else {
                        let message = format!(
                            "{}: {}\n{}: {}\n{}: {raw}",
                            tr(self.language, "ddrescue.fill_mode_btn"),
                            image_path.display(),
                            tr(self.language, "recovery.ddrescue.mapfile"),
                            mapfile_path.display(),
                            tr(self.language, "ddrescue.fill_mode_label"),
                        );
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "ddrescue.fill_mode_btn").to_string(),
                            message,
                            action: ConfirmAction::ApplyDdrescueFillMode {
                                image_path,
                                mapfile_path,
                                marker: raw,
                                dry_run: false,
                            },
                        });
                    }
                }
            }
            PromptAction::RecoveryKeywordSearchSpec => {
                if !raw.is_empty()
                    && self.guard_scan_not_active(
                        BusyOp::RecoveryKeywordSearch,
                        Some("scan.recovery_keywords"),
                    )
                {
                    let source_path = self
                        .active_recovery_source_path()
                        .unwrap_or_else(|| self.disk_root.clone());
                    let request = KeywordSearchRequest {
                        patterns: vec![raw],
                        is_regex: self.keyword_search_regex,
                        case_insensitive: self.keyword_search_case_insensitive,
                        context_bytes: 32,
                        max_hits: 500,
                    };
                    self.start_busy(
                        BusyOp::RecoveryKeywordSearch,
                        Some(tr(self.language, "forensics.keyword_search_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::SearchUnallocatedKeywords {
                            source_path,
                            request,
                            use_free_map: true,
                            unlocked_session_id: self.unlocked_volume_session_id.clone(),
                        },
                    ));
                }
            }
            PromptAction::RecoverySnapperDiffSpec => {
                if self.guard_scan_not_active(BusyOp::RecoverySnapperDiff, None) {
                    let parts: Vec<&str> = raw.split('|').map(str::trim).collect();
                    let config_name = parts
                        .first()
                        .copied()
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&self.snapper_config_name)
                        .to_string();
                    let pre_id = parts
                        .get(1)
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(self.snapper_pre_id);
                    let post_id = parts
                        .get(2)
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(self.snapper_post_id);
                    self.snapper_config_name = config_name.clone();
                    self.snapper_pre_id = pre_id;
                    self.snapper_post_id = post_id;
                    self.start_busy(
                        BusyOp::RecoverySnapperDiff,
                        Some(tr(self.language, "snapper.diff_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::DiffSnapperSnapshots {
                        config_name,
                        pre_id,
                        post_id,
                    }));
                }
            }
            PromptAction::RecoveryAcrStitchDir => {
                if !raw.is_empty() {
                    let source_path = PathBuf::from(&raw);
                    let output_dir = self.recovery_export_dest.join("acr_stitched");
                    let options = AcrStitchOptions {
                        dry_run: self.recovery_dry_run,
                        include_lrv_proxy: self.acr_include_lrv,
                        ..AcrStitchOptions::default()
                    };
                    let unlocked_session_id = self.unlocked_volume_session_id.clone();
                    if self.recovery_dry_run {
                        self.start_busy(
                            BusyOp::AcrVideoStitch,
                            Some(tr(self.language, "acr.stitch_btn").to_string()),
                        );
                        effects.push(TuiEffect::DispatchCore(CoreCommand::StitchCameraVideoAcr {
                            source_path,
                            output_dir,
                            options,
                            unlocked_session_id,
                        }));
                    } else {
                        let message = format!(
                            "{}\n{} -> {}",
                            tr(self.language, "acr.title"),
                            source_path.display(),
                            output_dir.display()
                        );
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "acr.stitch_btn").to_string(),
                            message,
                            action: ConfirmAction::StitchCameraVideoAcr {
                                source_path,
                                output_dir,
                                options,
                                unlocked_session_id,
                            },
                        });
                    }
                }
            }
            PromptAction::RecoveryVirtualRaidSpec => {
                let members: Vec<VirtualRaidMemberSpec> = raw
                    .split(',')
                    .enumerate()
                    .map(|(slot_index, token)| {
                        let t = token.trim();
                        let path = if t.is_empty() || t.eq_ignore_ascii_case("missing") || t == "-"
                        {
                            None
                        } else {
                            Some(PathBuf::from(t))
                        };
                        VirtualRaidMemberSpec {
                            slot_index,
                            path,
                            data_offset_bytes: 0,
                            member_size_bytes: None,
                        }
                    })
                    .collect();
                if !members.is_empty()
                    && self
                        .guard_scan_not_active(BusyOp::VirtualRaidScan, Some("scan.recovery_raid"))
                {
                    let level = if members.len() >= 4 {
                        VirtualRaidLevel::Raid6
                    } else if members.len() == 3 {
                        VirtualRaidLevel::Raid5
                    } else if members.len() == 2 {
                        VirtualRaidLevel::Raid1
                    } else {
                        VirtualRaidLevel::Raid0
                    };
                    let config = VirtualRaidConfig {
                        level,
                        layout: VirtualRaidLayout::LeftSymmetric,
                        chunk_size_bytes: 64 * 1024,
                        sector_size: 512,
                        members,
                        raid10_copies: 2,
                        array_size_bytes: None,
                    };
                    self.start_busy(
                        BusyOp::VirtualRaidScan,
                        Some(tr(self.language, "raid.scan_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanVirtualRaid {
                        config,
                        mode: Some(self.recovery_scan_mode),
                        categories: Vec::new(),
                        unlocked_session_id: self.unlocked_volume_session_id.clone(),
                        run_scan: true,
                    }));
                }
            }
            PromptAction::RecoveryEvacuateMount => {
                if !raw.is_empty()
                    && self.guard_scan_not_active(BusyOp::EmergencyEvacuationPlan, None)
                {
                    let source_mount = PathBuf::from(&raw);
                    let device_id = self
                        .smart_transition_alerts
                        .last()
                        .map(|(d, _, _, _)| d.clone())
                        .or_else(|| {
                            self.predictive_smart_reports
                                .first()
                                .map(|r| r.device_id.clone())
                        })
                        .unwrap_or_else(|| raw.clone());
                    let dest_dir = Some(self.recovery_export_dest.join("evacuation"));
                    self.start_busy(
                        BusyOp::EmergencyEvacuationPlan,
                        Some(tr(self.language, "evac.scan_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::PlanEmergencyEvacuation {
                            device_id,
                            source_mount,
                            dest_dir,
                        },
                    ));
                }
            }
            PromptAction::MonitorEcmpTarget => {
                if !raw.is_empty()
                    && self
                        .guard_scan_not_active(BusyOp::EcmpTraceroute, Some("scan.ecmp_traceroute"))
                {
                    self.start_busy(
                        BusyOp::EcmpTraceroute,
                        Some(tr(self.language, "ecmp.run_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::RunEcmpTraceroute {
                        config: EcmpProbeConfig {
                            target: raw.trim().to_string(),
                            ..EcmpProbeConfig::default()
                        },
                    }));
                }
            }
            PromptAction::MonitorRmaBundlePath => {
                if !raw.is_empty() {
                    let out_path = PathBuf::from(&raw);
                    let device_id = self
                        .predictive_smart_reports
                        .first()
                        .map(|r| r.device_id.clone());
                    self.start_busy(
                        BusyOp::RmaDiagnosticExport,
                        Some(tr(self.language, "rma.export_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ExportRmaDiagnosticBundle {
                            out_path,
                            device_id,
                        },
                    ));
                }
            }
            PromptAction::MonitorRemoteUpgradeHosts => {
                let hosts: Vec<String> = raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect();
                if !hosts.is_empty()
                    && self.guard_scan_not_active(
                        BusyOp::RemoteUpgradePlan,
                        Some("scan.remote_upgrade_plan"),
                    )
                {
                    self.start_busy(
                        BusyOp::RemoteUpgradePlan,
                        Some(tr(self.language, "homelab.remote_upgrade_dry").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::PlanRemoteUpgrade {
                        hosts,
                        pre_hook: None,
                        post_hook: None,
                    }));
                }
            }
            PromptAction::DiskRemoteSshUri => {
                if !raw.is_empty()
                    && self
                        .guard_scan_not_active(BusyOp::RemoteDiskSsh, Some("scan.remote_disk_ssh"))
                {
                    self.start_busy(
                        BusyOp::RemoteDiskSsh,
                        Some(tr(self.language, "homelab.ssh_scan_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanRemoteDiskSsh {
                        target_uri: raw.trim().to_string(),
                    }));
                }
            }
            PromptAction::VerifyMachineBundlePath => {
                let trimmed = raw.trim();
                if !trimmed.is_empty() && self.guard_scan_not_active(BusyOp::BundleVerify, None) {
                    let baseline_path = PathBuf::from(trimmed);
                    self.pending_verify_bundle_path = Some(baseline_path.clone());
                    self.start_busy(
                        BusyOp::BundleVerify,
                        Some(tr(self.language, "upgrade.bundle_diff").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::VerifyMachineBundle {
                        baseline_path,
                    }));
                }
            }
            PromptAction::InstallDatasetPackSource { kind } => {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    let (src, sha) = if let Some((s, h)) = trimmed.split_once('|') {
                        let s = s.trim();
                        let h = h.trim();
                        (s, (!h.is_empty()).then(|| h.to_string()))
                    } else {
                        (trimmed, None)
                    };
                    let (local_path, url) =
                        if src.starts_with("https://") || src.starts_with("http://") {
                            (None, Some(src.to_string()))
                        } else {
                            (Some(PathBuf::from(src)), None)
                        };
                    self.start_busy(
                        BusyOp::DatasetStatus,
                        Some(tr(self.language, "datasets.install_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::InstallDatasetPack {
                        kind,
                        local_path,
                        url,
                        expected_sha256: sha,
                    }));
                }
            }
            PromptAction::AddCustomDiskHookSpec => {
                let trimmed = raw.trim();
                if trimmed.eq_ignore_ascii_case("CLEAR") {
                    self.config.custom_disk_hooks.clear();
                    self.config_dirty = true;
                } else if let Some((label, cmd)) = trimmed.split_once('=') {
                    let label = label.trim();
                    let cmd = cmd.trim();
                    if !label.is_empty() && !cmd.is_empty() {
                        let id = format!(
                            "hook_{}",
                            label
                                .chars()
                                .map(|c| {
                                    if c.is_ascii_alphanumeric() {
                                        c.to_ascii_lowercase()
                                    } else {
                                        '_'
                                    }
                                })
                                .collect::<String>()
                        );
                        self.config.custom_disk_hooks.push(CustomDiskActionHook {
                            id,
                            label: label.to_string(),
                            command_template: cmd.to_string(),
                            dry_run_supported: false,
                        });
                        self.config_dirty = true;
                    }
                }
            }
            PromptAction::AgentStorageCustomAgeDays => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    self.set_agent_storage_age_filter(AgentStorageAgeFilter::All);
                } else if let Ok(days) = trimmed.parse::<u64>() {
                    self.set_agent_storage_age_filter(AgentStorageAgeFilter::from_days(days));
                } else {
                    self.set_banner(
                        StatusLevel::Warning,
                        tr(self.language, "agent_storage.custom_days_invalid"),
                    );
                }
            }
            PromptAction::SetPrometheusBindAddr => {
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("OFF") {
                    self.config.prometheus_bind = None;
                } else {
                    self.config.prometheus_bind = Some(trimmed.to_string());
                }
                self.config_dirty = true;
            }
            PromptAction::SetLlmProfileApiKey { profile_id } => {
                use broomie_core::platform::OsKeychainBackend;
                use broomie_core::{delete_profile_api_key, store_profile_api_key};
                use zeroize::Zeroize;

                let mut secret_val = if !raw_secret.is_empty() {
                    raw_secret.to_string()
                } else {
                    raw.clone()
                };
                let mut trimmed = secret_val.trim().to_string();
                secret_val.zeroize();
                let keychain = OsKeychainBackend::new();
                if trimmed.is_empty() {
                    match delete_profile_api_key(&keychain, &profile_id) {
                        Ok(()) => {
                            self.llm_keychain_presence.insert(profile_id.clone(), false);
                            self.set_banner(
                                StatusLevel::Info,
                                tr_fmt(
                                    self.language,
                                    "tui_m.llm.key_cleared",
                                    &[("id", &profile_id)],
                                ),
                            );
                        }
                        Err(err) => self.set_banner(StatusLevel::Error, err.to_string()),
                    }
                } else {
                    match store_profile_api_key(&keychain, &profile_id, &trimmed) {
                        Ok(()) => {
                            self.llm_keychain_presence.insert(profile_id.clone(), true);
                            self.set_banner(
                                StatusLevel::Success,
                                tr_fmt(
                                    self.language,
                                    "tui_m.llm.key_saved",
                                    &[("id", &profile_id)],
                                ),
                            );
                        }
                        Err(err) => self.set_banner(StatusLevel::Error, err.to_string()),
                    }
                }
                trimmed.zeroize();
            }
        }
        effects
    }
}
