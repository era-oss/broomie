use broomie_core::{
    AutoStartMode, CoreCommand, DatasetPackKind, ScanProfile, default_hygiene_profiles,
};

use crate::components::widgets::next_icon_set;
use crate::i18n::{next_language, tr, tr_pick};
use crate::theme::next_theme;

use crate::app::state::{
    AppState, BusyOp, ConfirmAction, ConfirmModal, PromptAction, PromptModal, SettingsRow,
    StatusLevel, TuiEffect,
};

impl AppState {
    pub(super) fn activate_selected_setting(&mut self) -> Vec<TuiEffect> {
        match self.selected_setting_row() {
            Some(SettingsRow::GroupHeader(group)) => {
                self.toggle_settings_group(group);
                Vec::new()
            }
            Some(SettingsRow::Item(id)) => self.activate_setting_by_id(id),
            None => Vec::new(),
        }
    }

    pub(crate) fn activate_setting_by_id(&mut self, id: usize) -> Vec<TuiEffect> {
        match id {
            0 => {
                self.theme_kind = next_theme(self.theme_kind);
                self.config.theme = self.theme_kind;
                self.config_dirty = true;
            }
            1 => {
                self.language = next_language(self.language);
                self.config.lang = self.language;
                self.config_dirty = true;
            }
            2 => {
                self.config.idle_days = match self.config.idle_days {
                    7 => 14,
                    14 => 30,
                    30 => 60,
                    _ => 7,
                };
                self.config_dirty = true;
            }
            3 => {
                self.icon_set = next_icon_set(self.icon_set);
                self.config.icon_set = self.icon_set;
                self.config_dirty = true;
            }
            4 => {
                self.config.default_profile = match self.config.default_profile {
                    ScanProfile::Quick => ScanProfile::Dev,
                    ScanProfile::Dev => ScanProfile::Deep,
                    ScanProfile::Deep => ScanProfile::Quick,
                };
                self.config_dirty = true;
            }
            5 => {
                let cpu = self.config.runaway_cpu_percent.round() as u32;
                self.config.runaway_cpu_percent = match cpu {
                    70 => 80.0,
                    80 => 90.0,
                    90 => 95.0,
                    _ => 70.0,
                };
                self.config_dirty = true;
            }
            6 => {
                self.config.runaway_rss_mb = match self.config.runaway_rss_mb {
                    1024 => 2048,
                    2048 => 4096,
                    4096 => 8192,
                    _ => 1024,
                };
                self.config_dirty = true;
            }
            7 => {
                self.config.radar_interval_minutes = match self.config.radar_interval_minutes {
                    15 => 30,
                    30 => 60,
                    60 => 120,
                    _ => 15,
                };
                self.config_dirty = true;
            }
            8 => return self.toggle_auto_start(),
            9 => {
                self.config.daemon_auto_start = !self.config.daemon_auto_start;
                self.config_dirty = true;
            }
            10 => {
                self.config.daemon_idle_timeout_secs = match self.config.daemon_idle_timeout_secs {
                    60 => 300,
                    300 => 900,
                    900 => 0,
                    _ => 60,
                };
                self.config_dirty = true;
            }
            11 | 12 => {
                self.set_banner(
                    StatusLevel::Info,
                    tr(self.language, "status.settings_readonly"),
                );
            }
            13 => {
                let currently_enabled = self
                    .auto_start_status
                    .as_ref()
                    .map_or(self.config.start_with_system, |s| s.enabled);
                let cur_mode = self
                    .auto_start_status
                    .as_ref()
                    .map_or(AutoStartMode::Daemon, |s| s.mode);
                let next_mode = match cur_mode {
                    AutoStartMode::Daemon => AutoStartMode::Gui,
                    AutoStartMode::Gui => AutoStartMode::Sentinel,
                    AutoStartMode::Sentinel => AutoStartMode::Daemon,
                };
                self.auto_start_toggle_pending = true;
                self.start_busy(BusyOp::AutoStartSet, None);
                return vec![TuiEffect::DispatchCore(CoreCommand::SetAutoStart {
                    enabled: currently_enabled,
                    mode: next_mode,
                })];
            }
            14 => {
                self.config.vault_config.enabled = !self.config.vault_config.enabled;
                self.config_dirty = true;
            }
            15 => {
                let mib = self.config.vault_config.max_total_bytes / (1024 * 1024);
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Vault Max Capacity (MiB)",
                        "Dung lượng tối đa Vault (MiB)",
                    ),
                    tr_pick(
                        self.language,
                        "Enter positive MiB limit (e.g. 5120 for 5 GiB):",
                        "Nhập giới hạn MiB dương (vd. 5120 cho 5 GiB):",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    mib.to_string(),
                    false,
                    PromptAction::SetVaultQuotaMb,
                ));
            }
            16 => {
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Vault Retention (Days)",
                        "Thời gian lưu giữ Vault (Ngày)",
                    ),
                    tr_pick(
                        self.language,
                        "Enter retention period in days (e.g. 14):",
                        "Nhập số ngày lưu giữ (vd. 14):",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    self.config.vault_config.retention_days.to_string(),
                    false,
                    PromptAction::SetVaultRetentionDays,
                ));
            }
            17 => {
                self.config.smart_care_schedule.enabled = !self.config.smart_care_schedule.enabled;
                self.config_dirty = true;
            }
            18 => {
                let cur = match (
                    self.config.smart_care_schedule.quiet_hours_start,
                    self.config.smart_care_schedule.quiet_hours_end,
                ) {
                    (Some(s), Some(e)) => format!("{s:02}-{e:02}"),
                    _ => "22-07".to_string(),
                };
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Smart Care Quiet Hours",
                        "Giờ yên tĩnh Smart Care",
                    ),
                    tr_pick(
                        self.language,
                        "Enter `START-END` hours 0..23 (e.g. `22-07`, empty to clear):",
                        "Nhập khoảng giờ `BẮT ĐẦU-KẾT THÚC` 0..23 (vd. `22-07`, để trống để xóa):",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    cur,
                    false,
                    PromptAction::SetSmartCareQuietHours,
                ));
            }
            19 => {
                self.config.smart_care_schedule.low_disk_alert_free_percent =
                    match self.config.smart_care_schedule.low_disk_alert_free_percent {
                        0 => 5,
                        5 => 10,
                        10 => 15,
                        15 => 20,
                        _ => 0,
                    };
                self.config_dirty = true;
            }
            20 => {
                self.config.smart_care_schedule.defer_on_battery =
                    !self.config.smart_care_schedule.defer_on_battery;
                self.config_dirty = true;
            }
            21 => {
                self.config.smart_care_schedule.defer_when_agents_active =
                    !self.config.smart_care_schedule.defer_when_agents_active;
                self.config_dirty = true;
            }
            22 => {
                self.config.min_release_age_days = match self.config.min_release_age_days {
                    0 => 3,
                    3 => 7,
                    7 => 14,
                    14 => 30,
                    _ => 0,
                };
                self.config_dirty = true;
            }
            23 => {
                self.config.pre_upgrade_snapshot = !self.config.pre_upgrade_snapshot;
                self.config_dirty = true;
            }
            24 => {
                self.config.enable_packet_bandwidth_probe =
                    !self.config.enable_packet_bandwidth_probe;
                self.config_dirty = true;
            }
            25 => {
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "VirusTotal v3 API Key",
                        "Khóa API VirusTotal v3",
                    ),
                    tr_pick(
                        self.language,
                        "Enter API key (empty clears configured key; never logged):",
                        "Nhập khóa API (để trống để xóa khóa đã lưu; không bao giờ ghi log):",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    self.config
                        .virustotal_api_key
                        .as_deref()
                        .unwrap_or_default(),
                    true,
                    PromptAction::SetVirusTotalApiKey,
                ));
            }
            26 => {
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Scan Exclusion Path / Glob",
                        "Đường dẫn / Glob loại trừ quét",
                    ),
                    tr_pick(
                        self.language,
                        "Enter exclusion pattern to add (or `CLEAR` to reset):",
                        "Nhập mẫu loại trừ để thêm (hoặc `CLEAR` để đặt lại):",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    "",
                    false,
                    PromptAction::AddExcludePath,
                ));
            }
            27 => {
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Browser Domain Allowlist",
                        "Danh sách tên miền trình duyệt được bảo vệ",
                    ),
                    tr_pick(
                        self.language,
                        "Enter domain to protect (e.g. github.com, or `CLEAR` to reset):",
                        "Nhập tên miền cần bảo vệ (vd. github.com, hoặc `CLEAR` để đặt lại):",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    "",
                    false,
                    PromptAction::AddWhitelistDomain,
                ));
            }
            28 => {
                self.config.daemon_embed_sentinel = !self.config.daemon_embed_sentinel;
                self.config_dirty = true;
            }
            29 => {
                self.config.minimize_to_tray = !self.config.minimize_to_tray;
                self.config_dirty = true;
            }
            30 => {
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Import CleanerML XML Rule File",
                        "Nhập tệp quy tắc CleanerML XML",
                    ),
                    tr_pick(
                        self.language,
                        "Enter path to BleachBit-compatible .xml CleanerML file:",
                        "Nhập đường dẫn tới tệp .xml CleanerML tương thích BleachBit:",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    self.paths
                        .config_dir
                        .join("custom.xml")
                        .display()
                        .to_string(),
                    false,
                    PromptAction::ImportCleanerMlPath,
                ));
            }
            31 => {
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Install Community Rule Pack (.toml)",
                        "Cài gói quy tắc cộng đồng (.toml)",
                    ),
                    tr_pick(
                        self.language,
                        "Enter path to signed/reviewed .toml rule pack:",
                        "Nhập đường dẫn tới gói quy tắc .toml đã ký/duyệt:",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    self.paths
                        .config_dir
                        .join("pack.toml")
                        .display()
                        .to_string(),
                    false,
                    PromptAction::InstallCommunityRulePackPath { dry_run: false },
                ));
            }
            32 => {
                return vec![TuiEffect::RefreshDaemonJobs];
            }
            33 => {
                self.config.elevation_preference = self.config.elevation_preference.next();
                self.config_dirty = true;
                if self.config.elevation_preference.allows_passwordless_sudo()
                    && let Some(probe) = self.start_passwordless_probe_if_needed()
                {
                    return vec![probe];
                }
            }
            34 => {
                self.trigger_clear_session_elevation_password();
            }
            35 => {
                self.config.auto_check_updates = !self.config.auto_check_updates;
                self.config_dirty = true;
            }
            36 if self.config.skipped_update_version.is_some() => {
                self.config.skipped_update_version = None;
                self.config_dirty = true;
            }
            37 => {
                self.config.helper_opt_in_enabled = !self.config.helper_opt_in_enabled;
                self.config_dirty = true;
                if self.is_scan_active(BusyOp::HelperStatus, None) {
                    return Vec::new();
                }
                self.start_busy(
                    BusyOp::HelperStatus,
                    Some(tr(self.language, "helper.refresh_btn").to_string()),
                );
                return vec![TuiEffect::DispatchCore(CoreCommand::GetHelperStatus)];
            }
            38 => {
                let next = self.ui_mode().toggle();
                return self.apply_ui_mode_change(next, None);
            }
            39 => {
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "tui.settings.custom_hooks"),
                    tr(self.language, "tui.disk.hooks_empty_hint"),
                    "",
                    false,
                    PromptAction::AddCustomDiskHookSpec,
                ));
            }
            40 => {
                self.config.ddrescue_thermal_pause_celsius =
                    match self.config.ddrescue_thermal_pause_celsius {
                        None => Some(50),
                        Some(50) => Some(55),
                        Some(55) => Some(60),
                        Some(60) => Some(65),
                        Some(65) => Some(70),
                        _ => None,
                    };
                self.config_dirty = true;
            }
            41 => {
                self.config.agent_flight_recorder_enabled =
                    !self.config.agent_flight_recorder_enabled;
                self.config_dirty = true;
            }
            42 => {
                self.config.mcp_firewall_enabled = !self.config.mcp_firewall_enabled;
                self.config_dirty = true;
            }
            43 => {
                self.config.explainer_ai_opt_in = !self.config.explainer_ai_opt_in;
                self.config_dirty = true;
            }
            44 => {
                let cur = self
                    .config
                    .prometheus_bind
                    .as_deref()
                    .unwrap_or("127.0.0.1:9464");
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "prometheus.title"),
                    tr(self.language, "prometheus.opt_in_note"),
                    cur,
                    false,
                    PromptAction::SetPrometheusBindAddr,
                ));
            }
            45 => {
                let kinds = [
                    DatasetPackKind::GeoIpCountryMmdb,
                    DatasetPackKind::GeoIpAsnMmdb,
                    DatasetPackKind::Winapp2Ini,
                    DatasetPackKind::NsrlBloomFilter,
                ];
                let idx = self.dataset_selected_idx % kinds.len();
                let kind = kinds[idx];
                self.dataset_selected_idx = (idx + 1) % kinds.len();
                let seed = self
                    .dataset_statuses
                    .iter()
                    .find(|d| d.kind == kind)
                    .and_then(|d| d.path.as_ref())
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "datasets.title"),
                    tr(self.language, "datasets.download_url_label"),
                    seed,
                    false,
                    PromptAction::InstallDatasetPackSource { kind },
                ));
            }
            _ => {}
        }
        Vec::new()
    }

    pub(super) fn toggle_auto_start(&mut self) -> Vec<TuiEffect> {
        let currently_enabled = self
            .auto_start_status
            .as_ref()
            .map_or(self.config.start_with_system, |s| s.enabled);
        let mode = if !currently_enabled {
            AutoStartMode::Daemon
        } else {
            self.auto_start_status
                .as_ref()
                .map_or(AutoStartMode::Daemon, |s| s.mode)
        };
        self.auto_start_toggle_pending = true;
        let label = tr(self.language, "status.autostart_updating").to_string();
        self.start_busy(BusyOp::AutoStartSet, Some(label));
        vec![TuiEffect::DispatchCore(CoreCommand::SetAutoStart {
            enabled: !currently_enabled,
            mode,
        })]
    }

    pub(crate) fn hygiene_profiles_list(&self) -> Vec<broomie_core::config::HygieneProfile> {
        if self.config.hygiene_profiles.is_empty() {
            default_hygiene_profiles()
        } else {
            let mut profiles = self.config.hygiene_profiles.clone();
            for builtin in default_hygiene_profiles() {
                if !profiles.iter().any(|p| p.name == builtin.name) {
                    profiles.push(builtin);
                }
            }
            profiles
        }
    }

    pub(super) fn select_dev_cache_sweep_profile(
        &mut self,
        effects: &mut Vec<TuiEffect>,
    ) -> Option<broomie_core::config::HygieneProfile> {
        effects.push(self.refresh_dev_sweep_steps_effect());
        let profiles = self.hygiene_profiles_list();
        let idx = profiles.iter().position(|p| p.is_dev_cache_sweep())?;
        self.hygiene_profile_selected = idx;
        profiles.into_iter().nth(idx)
    }

    pub(super) fn prompt_run_hygiene_profile(
        &mut self,
        prof: &broomie_core::config::HygieneProfile,
        dry_run: bool,
    ) -> Vec<TuiEffect> {
        let name = prof.name.clone();
        if dry_run {
            self.start_busy(BusyOp::HygieneProfile, None);
            return vec![TuiEffect::DispatchCore(CoreCommand::RunHygieneProfile {
                profile_name: name,
                dry_run: true,
            })];
        }
        let template = if prof.uses_permanent_delete() {
            tr(self.language, "hygiene.confirm_live_permanent")
        } else {
            tr(self.language, "hygiene.confirm_live_trash")
        };
        let title = if prof.uses_permanent_delete() {
            format!(
                "{} · {}",
                tr(self.language, "tools.sub_optimize"),
                tr(self.language, "hygiene.permanent_delete_badge")
            )
        } else {
            tr(self.language, "tools.sub_optimize").to_string()
        };
        self.confirm_modal = Some(ConfirmModal {
            title,
            message: template.replace("{profile}", &name),
            action: ConfirmAction::RunHygieneProfile {
                profile_name: name,
                dry_run: false,
            },
        });
        Vec::new()
    }

    pub(super) fn toggle_hygiene_profile_timer(
        &mut self,
        prof: &broomie_core::config::HygieneProfile,
    ) -> Vec<TuiEffect> {
        let installed = self
            .hygiene_timer_statuses
            .get(&prof.name)
            .is_some_and(|t| t.installed);
        let next_enabled = !installed;
        self.start_busy(BusyOp::HygieneTimer, None);
        vec![TuiEffect::DispatchCore(CoreCommand::SetHygieneSchedule {
            profile_name: prof.name.clone(),
            enabled: next_enabled,
            interval_hours: prof.interval_hours.max(1),
            stale_days: prof.stale_days,
        })]
    }
}
