use broomie_core::{
    AutoStartMode, CoreCommand, DatasetPackKind, ScanProfile, default_hygiene_profiles,
};

use crate::components::widgets::next_icon_set;
use crate::i18n::{next_language, tr};
use crate::theme::next_theme;

use crate::app::state::{
    AppState, BusyOp, ConfirmAction, ConfirmModal, PromptAction, PromptModal, SettingsRow,
    StatusLevel, TuiEffect, clamp_index,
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
            46 => {
                self.toggle_reduced_motion();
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
                    tr(self.language, "tui.action.vault_max_capacity_mib"),
                    tr(self.language, "tui.action.enter_positive_mib_limit_e"),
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
                    tr(self.language, "tui.action.vault_retention_days"),
                    tr(self.language, "tui.action.enter_retention_period_in_days"),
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
                    tr(self.language, "tui.tools.smart_care_quiet_hours"),
                    tr(self.language, "tui.action.enter_start_end_hours_0"),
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
                    tr(self.language, "tui.tools.virustotal_v3_api_key"),
                    tr(self.language, "tui.action.enter_api_key_empty_clears"),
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
                    tr(self.language, "tui.action.scan_exclusion_path_glob"),
                    tr(self.language, "tui.action.enter_exclusion_pattern_to_add"),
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
                    tr(self.language, "tui.action.browser_domain_allowlist"),
                    tr(self.language, "tui.action.enter_domain_to_protect_e"),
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
                    tr(self.language, "tui.action.import_cleanerml_xml_rule_file"),
                    tr(
                        self.language,
                        "tui.action.enter_path_to_bleachbit_compatible",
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
                    tr(self.language, "tui.action.install_community_rule_pack_toml"),
                    tr(self.language, "tui.action.enter_path_to_signed_reviewed"),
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
                crate::app::actions::m3::refresh_tui_llm_keychain_presence(self);
                self.show_llm_overlay = true;
                self.llm_overlay_preset_picker = false;
                self.llm_overlay_models_picker = false;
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
            47 => {
                self.show_policy_envelope_overlay = true;
                self.policy_envelope_selected = 0;
                return vec![TuiEffect::DispatchCore(CoreCommand::InspectPolicyEnvelopes)];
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
        self.schedules_left_row = idx;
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
                scheduled: false,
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
                tr(self.language, "nav.section.schedules"),
                tr(self.language, "hygiene.permanent_delete_badge")
            )
        } else {
            tr(self.language, "nav.section.schedules").to_string()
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

    pub(super) fn toggle_hygiene_profile_category(
        &mut self,
        prof: &broomie_core::config::HygieneProfile,
    ) -> Vec<TuiEffect> {
        let cats = &broomie_core::HYGIENE_SCHEDULE_CATEGORIES;
        let cat = cats[clamp_index(self.hygiene_category_selected, cats.len())];
        if !broomie_core::is_hygiene_schedule_category(cat) {
            return Vec::new();
        }
        let mut categories = prof.categories.clone();
        if let Some(pos) = categories.iter().position(|c| c == &cat) {
            if categories.len() <= 1 {
                self.set_banner(
                    StatusLevel::Info,
                    tr(self.language, "hygiene.category_min_one"),
                );
                return Vec::new();
            }
            categories.remove(pos);
        } else {
            categories.push(cat);
        }
        let Ok(normalized) = broomie_core::normalize_hygiene_categories(&categories) else {
            return Vec::new();
        };
        self.config_dirty = true;
        self.start_busy(BusyOp::HygieneTimer, None);
        vec![TuiEffect::DispatchCore(
            CoreCommand::SetHygieneProfileCategories {
                profile_name: prof.name.clone(),
                categories: normalized,
            },
        )]
    }

    pub(super) fn toggle_hygiene_profile_timer(
        &mut self,
        prof: &broomie_core::config::HygieneProfile,
    ) -> Vec<TuiEffect> {
        let installed = self
            .hygiene_timer_statuses
            .get(&prof.name)
            .is_some_and(|t| t.installed);
        // If the timer status query has not returned yet, an enabled profile with a missing
        // timer is drift ("re-enable"), so a single Space press repairs it instead of no-oping.
        let next_enabled = !installed || !prof.enabled;
        self.start_busy(BusyOp::HygieneTimer, None);
        vec![TuiEffect::DispatchCore(CoreCommand::SetHygieneSchedule {
            profile_name: prof.name.clone(),
            enabled: next_enabled,
            interval_hours: prof.interval_hours.max(1),
            stale_days: prof.stale_days,
            run_hour: prof.run_hour,
            run_weekday: prof.run_weekday,
        })]
    }

    pub(super) fn activate_schedules_row(&mut self) -> Vec<TuiEffect> {
        let profiles = self.hygiene_profiles_list();
        let prof_count = profiles.len();
        if !self.schedules_focus_right {
            let left_len = prof_count + crate::views::schedules::SCHEDULES_SMART_CARE_ROWS;
            let row = clamp_index(self.schedules_left_row, left_len);
            if row < prof_count {
                self.hygiene_profile_selected = row;
                if let Some(prof) = profiles.get(row).cloned() {
                    return self.toggle_hygiene_profile_timer(&prof);
                }
                return Vec::new();
            }
            return self.toggle_schedules_smart_care_row(row - prof_count, 1);
        }

        let Some(prof) = profiles
            .get(clamp_index(self.hygiene_profile_selected, prof_count))
            .cloned()
        else {
            return Vec::new();
        };
        let rows = crate::views::schedules::schedules_right_rows(&prof);
        let Some(&kind) = rows.get(clamp_index(self.schedules_right_row, rows.len())) else {
            return Vec::new();
        };
        use crate::views::schedules::SchedulesRightRow;
        match kind {
            SchedulesRightRow::ScheduleToggle => self.toggle_hygiene_profile_timer(&prof),
            SchedulesRightRow::Cadence
            | SchedulesRightRow::TimingMode
            | SchedulesRightRow::RunHour
            | SchedulesRightRow::RunWeekday
            | SchedulesRightRow::StaleDays => self.step_schedules_profile_row(&prof, kind, 1),
            SchedulesRightRow::Category(cat) => {
                if let Some(pos) = broomie_core::HYGIENE_SCHEDULE_CATEGORIES
                    .iter()
                    .position(|c| *c == cat)
                {
                    self.hygiene_category_selected = pos;
                }
                self.toggle_hygiene_profile_category(&prof)
            }
            SchedulesRightRow::DryRun => self.prompt_run_hygiene_profile(&prof, true),
            SchedulesRightRow::RunNow => self.prompt_run_hygiene_profile(&prof, false),
        }
    }

    pub(super) fn step_schedules_row(&mut self, dir: isize) -> Vec<TuiEffect> {
        let profiles = self.hygiene_profiles_list();
        let prof_count = profiles.len();
        if !self.schedules_focus_right {
            let left_len = prof_count + crate::views::schedules::SCHEDULES_SMART_CARE_ROWS;
            let row = clamp_index(self.schedules_left_row, left_len);
            if row >= prof_count {
                return self.toggle_schedules_smart_care_row(row - prof_count, dir);
            }
            return Vec::new();
        }
        let Some(prof) = profiles
            .get(clamp_index(self.hygiene_profile_selected, prof_count))
            .cloned()
        else {
            return Vec::new();
        };
        let rows = crate::views::schedules::schedules_right_rows(&prof);
        let Some(&kind) = rows.get(clamp_index(self.schedules_right_row, rows.len())) else {
            return Vec::new();
        };
        self.step_schedules_profile_row(&prof, kind, dir)
    }

    fn toggle_schedules_smart_care_row(&mut self, sc_idx: usize, dir: isize) -> Vec<TuiEffect> {
        let sc = &mut self.config.smart_care_schedule;
        match sc_idx {
            0 => sc.defer_on_battery = !sc.defer_on_battery,
            1 => sc.defer_when_agents_active = !sc.defer_when_agents_active,
            2 => {
                let presets: [(Option<u8>, Option<u8>); 4] = [
                    (None, None),
                    (Some(22), Some(7)),
                    (Some(23), Some(8)),
                    (Some(0), Some(6)),
                ];
                let cur = presets
                    .iter()
                    .position(|&(s, e)| s == sc.quiet_hours_start && e == sc.quiet_hours_end)
                    .unwrap_or(0);
                let next = if dir < 0 {
                    (cur + presets.len() - 1) % presets.len()
                } else {
                    (cur + 1) % presets.len()
                };
                sc.quiet_hours_start = presets[next].0;
                sc.quiet_hours_end = presets[next].1;
            }
            3 => {
                let thresholds: [u8; 5] = [0, 5, 10, 15, 20];
                let cur = thresholds
                    .iter()
                    .position(|&t| t == sc.low_disk_alert_free_percent)
                    .unwrap_or(0);
                let next = if dir < 0 {
                    (cur + thresholds.len() - 1) % thresholds.len()
                } else {
                    (cur + 1) % thresholds.len()
                };
                sc.low_disk_alert_free_percent = thresholds[next];
            }
            _ => return Vec::new(),
        }
        self.config_dirty = false;
        vec![TuiEffect::DispatchCore(CoreCommand::SaveConfig(Box::new(
            self.config.clone(),
        )))]
    }

    fn step_schedules_profile_row(
        &mut self,
        prof: &broomie_core::config::HygieneProfile,
        kind: crate::views::schedules::SchedulesRightRow,
        dir: isize,
    ) -> Vec<TuiEffect> {
        use crate::views::schedules::SchedulesRightRow;
        let installed = self
            .hygiene_timer_statuses
            .get(&prof.name)
            .is_some_and(|t| t.installed);
        let mut interval_hours = prof.interval_hours.max(1);
        let mut stale_days = prof.stale_days;
        let mut run_hour = prof.run_hour;
        let mut run_weekday = prof.run_weekday;

        match kind {
            SchedulesRightRow::Cadence => {
                let cadences = broomie_core::HYGIENE_CADENCE_HOURS;
                let cur = cadences
                    .iter()
                    .position(|&h| h == interval_hours)
                    .unwrap_or(0);
                let next = if dir < 0 {
                    (cur + cadences.len() - 1) % cadences.len()
                } else {
                    (cur + 1) % cadences.len()
                };
                interval_hours = cadences[next];
                if interval_hours >= 168 && run_hour.is_some() && run_weekday.is_none() {
                    run_weekday = Some(broomie_core::HYGIENE_DEFAULT_RUN_WEEKDAY);
                }
            }
            SchedulesRightRow::TimingMode => {
                if run_hour.is_some() {
                    run_hour = None;
                    run_weekday = None;
                } else {
                    run_hour = Some(broomie_core::HYGIENE_DEFAULT_RUN_HOUR);
                    if interval_hours >= 168 {
                        run_weekday = Some(broomie_core::HYGIENE_DEFAULT_RUN_WEEKDAY);
                    }
                }
            }
            SchedulesRightRow::RunHour => {
                let cur =
                    i32::from(run_hour.unwrap_or(broomie_core::HYGIENE_DEFAULT_RUN_HOUR) % 24);
                let next = (cur + if dir < 0 { -1 } else { 1 }).rem_euclid(24) as u8;
                run_hour = Some(next);
            }
            SchedulesRightRow::RunWeekday => {
                let cur = i32::from(
                    run_weekday
                        .unwrap_or(broomie_core::HYGIENE_DEFAULT_RUN_WEEKDAY)
                        .clamp(1, 7)
                        - 1,
                );
                let next = (cur + if dir < 0 { -1 } else { 1 }).rem_euclid(7) as u8 + 1;
                run_weekday = Some(next);
            }
            SchedulesRightRow::StaleDays => {
                let presets: [u64; 3] = [3, 7, 14];
                let current = prof.effective_stale_days(self.config.idle_days);
                let cur = presets.iter().position(|&d| d == current).unwrap_or(1);
                let next = if dir < 0 {
                    (cur + presets.len() - 1) % presets.len()
                } else {
                    (cur + 1) % presets.len()
                };
                stale_days = Some(presets[next]);
            }
            _ => return Vec::new(),
        }

        // Persist immediately; only re-install the OS timer if it is already installed so
        // drift warnings (`enabled = true`, timer missing) remain visible until user repairs it.
        if let Some(p) = self
            .config
            .hygiene_profiles
            .iter_mut()
            .find(|p| p.name == prof.name)
        {
            p.interval_hours = interval_hours;
            p.run_hour = run_hour;
            p.run_weekday = run_weekday;
            if let Some(d) = stale_days {
                p.stale_days = Some(d);
            }
        }
        if installed {
            self.start_busy(BusyOp::HygieneTimer, None);
            vec![TuiEffect::DispatchCore(CoreCommand::SetHygieneSchedule {
                profile_name: prof.name.clone(),
                enabled: true,
                interval_hours,
                stale_days,
                run_hour,
                run_weekday,
            })]
        } else {
            self.config_dirty = false;
            vec![TuiEffect::DispatchCore(CoreCommand::SaveConfig(Box::new(
                self.config.clone(),
            )))]
        }
    }
}
