use std::path::PathBuf;

use broomie_core::cleaners::RiskLevel;
use broomie_core::monitor::EcmpProbeConfig;
use broomie_core::{CoreCommand, DeletionMode};
use broomie_i18n::{format_number, tr, tr_fmt};

use crate::app::tasks::{SpawnOutcome, TaskSlot, build_section_commands};
use crate::app::tray_poll::RuneAppState;
use crate::state::{
    AppsSubView, GuiAction, GuiConfirmAction, GuiConfirmModal, GuiSection, GuiState, GuiToastLevel,
    build_batch_uninstall_confirm_modal, build_purge_quarantine_confirm_modal,
    build_quarantine_file_confirm_modal, build_restore_quarantine_confirm_modal,
    build_sleep_app_confirm_modal, build_wipe_free_space_confirm_modal,
};

use super::*;

#[inline(never)]
pub(in crate::app) fn apply_v13_sync_action(gui: &mut GuiState, action: &GuiAction) {
    let lang = gui.active_lang();
    match action {
        GuiAction::ToggleTrayPopover => {
            gui.tray_popover_open = !gui.tray_popover_open;
        }
        GuiAction::ShowTrayPopover => {
            gui.tray_popover_open = true;
        }
        GuiAction::HideTrayPopover => {
            gui.tray_popover_open = false;
        }
        GuiAction::ToggleTrayPopoverEnabled => {
            let next = !gui.config.tray_popover_enabled;
            gui.config.tray_popover_enabled = next;
            gui.settings_draft.tray_popover_enabled = next;
        }
        GuiAction::ToggleTrayFloatingWidget => {
            let next = !gui.config.tray_floating_widget_enabled;
            gui.config.tray_floating_widget_enabled = next;
            gui.settings_draft.tray_floating_widget_enabled = next;
        }
        GuiAction::ToggleTrayNotifications => {
            gui.tray_notifications_enabled = !gui.tray_notifications_enabled;
        }
        GuiAction::ToggleMenuBarModule(module) => {
            gui.config.menubar_stats.toggle_module(*module);
            gui.settings_draft.menubar_stats = gui.config.menubar_stats.clone();
        }
        GuiAction::MoveMenuBarModule { module, delta } => {
            gui.config.menubar_stats.move_module(*module, *delta);
            gui.settings_draft.menubar_stats = gui.config.menubar_stats.clone();
        }
        GuiAction::SetMenuBarWidgetStyle(style) => {
            gui.config.menubar_stats.widget_style = *style;
            gui.settings_draft.menubar_stats = gui.config.menubar_stats.clone();
        }
        GuiAction::ToggleMenuBarVisible => {
            gui.config.menubar_stats.show_in_menu_bar = !gui.config.menubar_stats.show_in_menu_bar;
            gui.settings_draft.menubar_stats = gui.config.menubar_stats.clone();
        }
        GuiAction::ToggleMenuBarTitleText => {
            gui.config.menubar_stats.show_title_text = !gui.config.menubar_stats.show_title_text;
            gui.settings_draft.menubar_stats = gui.config.menubar_stats.clone();
        }
        GuiAction::ToggleMenuBarSeparators => {
            gui.config.menubar_stats.show_separators = !gui.config.menubar_stats.show_separators;
            gui.settings_draft.menubar_stats = gui.config.menubar_stats.clone();
        }
        GuiAction::SetMenuBarTempUnit(unit) => {
            gui.config.menubar_stats.temperature_unit = *unit;
            gui.settings_draft.menubar_stats = gui.config.menubar_stats.clone();
        }
        GuiAction::SetMenuBarSpeedUnit(unit) => {
            gui.config.menubar_stats.network_speed_unit = *unit;
            gui.settings_draft.menubar_stats = gui.config.menubar_stats.clone();
        }
        GuiAction::SetMenuBarUpdateInterval(secs) => {
            gui.config.menubar_stats.update_interval_secs = (*secs).clamp(
                broomie_core::MIN_MENUBAR_UPDATE_INTERVAL_SECS,
                broomie_core::MAX_MENUBAR_UPDATE_INTERVAL_SECS,
            );
            gui.settings_draft.menubar_stats = gui.config.menubar_stats.clone();
        }
        GuiAction::ToggleMenuBarPaused => {
            gui.config.menubar_stats.paused = !gui.config.menubar_stats.paused;
            gui.settings_draft.menubar_stats = gui.config.menubar_stats.clone();
        }
        GuiAction::ToggleMenuBarWeekNumbers => {
            gui.config.menubar_stats.show_week_numbers =
                !gui.config.menubar_stats.show_week_numbers;
            gui.settings_draft.menubar_stats = gui.config.menubar_stats.clone();
        }
        GuiAction::AddWorldClock(entry) => {
            gui.config.menubar_stats.add_world_clock(entry.clone());
            gui.settings_draft.menubar_stats = gui.config.menubar_stats.clone();
        }
        GuiAction::RemoveWorldClock(idx) => {
            gui.config.menubar_stats.remove_world_clock(*idx);
            gui.settings_draft.menubar_stats = gui.config.menubar_stats.clone();
        }
        GuiAction::ToggleMenuBarAlerts => {
            gui.config.menubar_stats.alerts.enabled = !gui.config.menubar_stats.alerts.enabled;
            gui.settings_draft.menubar_stats = gui.config.menubar_stats.clone();
        }
        GuiAction::ToggleMenuBarPublicIp => {
            gui.config.menubar_stats.show_public_ip = !gui.config.menubar_stats.show_public_ip;
            gui.settings_draft.menubar_stats = gui.config.menubar_stats.clone();
        }
        GuiAction::ToggleMenuBarLatencyProbe => {
            gui.config.menubar_stats.show_latency_probe =
                !gui.config.menubar_stats.show_latency_probe;
            gui.settings_draft.menubar_stats = gui.config.menubar_stats.clone();
        }
        GuiAction::SetMenuBarModuleSpacing(n) => {
            gui.config.menubar_stats.module_spacing =
                (*n).min(broomie_core::MAX_MENUBAR_MODULE_SPACING);
            gui.settings_draft.menubar_stats = gui.config.menubar_stats.clone();
        }
        GuiAction::SetMenuBarTopProcessCount(n) => {
            gui.config.menubar_stats.top_process_count = if *n >= 8 { 10 } else { 5 };
            gui.settings_draft.menubar_stats = gui.config.menubar_stats.clone();
        }
        GuiAction::SetMenuBarNetResetSchedule(sched) => {
            gui.config.menubar_stats.net_reset_schedule = *sched;
            gui.settings_draft.menubar_stats = gui.config.menubar_stats.clone();
        }
        GuiAction::AdjustMenuBarAlertThreshold { kind, delta } => {
            let alerts = &mut gui.config.menubar_stats.alerts;
            let (slot, min, max, default) = match kind {
                crate::state::MenuBarAlertThresholdKind::Cpu => {
                    (&mut alerts.cpu_percent, 50u8, 99u8, 90u8)
                }
                crate::state::MenuBarAlertThresholdKind::Ram => {
                    (&mut alerts.ram_percent, 50u8, 99u8, 90u8)
                }
                crate::state::MenuBarAlertThresholdKind::DiskFree => {
                    (&mut alerts.disk_free_percent, 1u8, 50u8, 10u8)
                }
                crate::state::MenuBarAlertThresholdKind::Temp => {
                    (&mut alerts.temp_celsius, 50u8, 110u8, 90u8)
                }
                crate::state::MenuBarAlertThresholdKind::BatteryLow => {
                    (&mut alerts.battery_low_percent, 5u8, 50u8, 20u8)
                }
                crate::state::MenuBarAlertThresholdKind::BluetoothLow => {
                    (&mut alerts.bluetooth_low_percent, 5u8, 50u8, 15u8)
                }
            };
            let is_temp_f = *kind == crate::state::MenuBarAlertThresholdKind::Temp
                && gui.config.menubar_stats.temperature_unit
                    == broomie_core::TemperatureUnit::Fahrenheit;
            let effective_delta: i16 = if is_temp_f && *delta != 0 {
                let scaled = (f32::from(*delta) * 5.0 / 9.0).round() as i16;
                if scaled == 0 {
                    if *delta > 0 { 1 } else { -1 }
                } else {
                    scaled
                }
            } else {
                i16::from(*delta)
            };
            let next = (i16::from(slot.unwrap_or(default)) + effective_delta)
                .clamp(i16::from(min), i16::from(max)) as u8;
            *slot = Some(next);
            gui.settings_draft.menubar_stats = gui.config.menubar_stats.clone();
        }
        GuiAction::SetPopoverProcSort(sort) => {
            gui.popover_proc_sort = *sort;
        }
        GuiAction::StartScreenCleanMode => {
            gui.tray_popover_open = false;
            gui.screen_clean_active = true;
            gui.status_message = tr(lang, "screen_clean.title").to_string();
        }
        GuiAction::StopScreenCleanMode { cancelled } => {
            gui.screen_clean_active = false;
            let key = if *cancelled {
                "screen_clean.cancelled"
            } else {
                "screen_clean.completed"
            };
            gui.status_message = tr(lang, key).to_string();
        }
        GuiAction::KillProcessPid(pid) => {
            let modal_title = tr(lang, "gui_m.dispatch.kill_pid_title").to_string();
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Warn, modal_title, msg, None);
            } else {
                let action = broomie_core::monitor::ReapAction::GracefulKill { pid: *pid };
                let pid_str = pid.to_string();
                let message = match resolve_process_display_name(gui, *pid) {
                    Some(name) => tr_fmt(
                        lang,
                        "gui_m.dispatch.kill_named_pid_prompt",
                        &[("name", &name), ("pid", &pid_str)],
                    ),
                    None => tr_fmt(lang, "gui_m.dispatch.kill_pid_prompt", &[("pid", &pid_str)]),
                };
                gui.confirm_modal = Some(GuiConfirmModal {
                    title: modal_title,
                    message,
                    is_danger: true,
                    requires_checkbox: false,
                    danger_acknowledged: false,
                    item_count: 1,
                    total_bytes: 0,
                    mode: None,
                    action: GuiConfirmAction::ReapAgents {
                        action,
                        dry_run: false,
                    },
                });
            }
        }
        GuiAction::SafeRenicePid { pid, nice } => {
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "app_group.action_renice"),
                    msg,
                    None,
                );
            } else {
                gui.status_message = tr_fmt(
                    lang,
                    "gui_m.dispatch.renice_status",
                    &[("pid", &pid.to_string()), ("nice", &nice.to_string())],
                );
            }
        }
        GuiAction::SetMonitorAppsView(v) => {
            gui.monitor_apps_view = *v;
            gui.process_view_mode = if *v {
                crate::state::ProcessViewMode::GroupedApps
            } else {
                crate::state::ProcessViewMode::Flat
            };
        }
        GuiAction::RequestQuitMonitorProcess { pid, name, force } => {
            let lang = gui.active_lang();
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(
                        lang,
                        if *force {
                            "monitor.force_kill_btn"
                        } else {
                            "monitor.quit_btn"
                        },
                    ),
                    msg,
                    None,
                );
            } else if let Some(reason) = gui.monitor_process_protected_reason(*pid, name) {
                gui.status_message = reason.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "monitor.protected_pid_badge"),
                    reason,
                    None,
                );
            } else {
                gui.confirm_modal = Some(crate::state::build_quit_monitor_process_confirm_modal(
                    lang,
                    *pid,
                    name.clone(),
                    *force,
                ));
            }
        }
        GuiAction::JumpToFileLocksmithWithProcess { pid, name, path } => {
            let lang = gui.active_lang();
            super::auto_promote_to_power_for_target(
                gui,
                tr(lang, crate::state::MonitorSubView::Automation.i18n_key()),
            );
            gui.monitor_subview = crate::state::MonitorSubView::Automation;
            gui.automation_subtab = crate::state::AutomationSubTab::LocksSleep;
            gui.file_lock_inspect_path = path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("{name} (PID {pid})"));
            #[cfg(feature = "rune-ui")]
            {
                gui.v13_edits.file_lock_path.text = gui.file_lock_inspect_path.clone();
            }
            gui.status_message = tr_fmt(
                lang,
                "monitor.jump_locks_status",
                &[("target", &gui.file_lock_inspect_path)],
            );
        }
        GuiAction::ToggleMonitorShowBgServices => {
            gui.monitor_show_bg_services = !gui.monitor_show_bg_services;
        }
        GuiAction::SetMonitorPortFilter(q) => {
            gui.monitor_port_filter = q.clone();
            #[cfg(feature = "rune-ui")]
            if q.is_empty() && !gui.v13_edits.monitor_port_filter.text.is_empty() {
                gui.v13_edits.monitor_port_filter.clear();
            }
            gui.rebuild_process_cache();
        }
        GuiAction::TogglePinMonitorProcess { pid, name } => {
            let trimmed = name.trim();
            let was_pinned = gui.is_process_pinned(*pid, trimmed);
            if was_pinned {
                gui.pinned_pids.remove(pid);
                if !trimmed.is_empty() {
                    gui.pinned_process_names.remove(trimmed);
                }
            } else {
                gui.pinned_pids.insert(*pid);
                if !trimmed.is_empty() {
                    gui.pinned_process_names.insert(trimmed.to_string());
                }
            }
            gui.rebuild_process_cache();
        }
        GuiAction::ToggleProcessPinnedOnly => {
            gui.process_pinned_only = !gui.process_pinned_only;
            gui.rebuild_process_cache();
        }
        GuiAction::SetSocketStateFilter(filter) => {
            gui.socket_state_filter = *filter;
        }
        GuiAction::SetNetworkGroupBy(group_by) => {
            gui.network_group_by = *group_by;
        }
        GuiAction::SelectTelemetrySpike { chart, window_idx } => {
            let win_len = gui
                .monitor_window
                .sample_count()
                .min(gui.process_replay_ring.len());
            if let Some(resolved) = gui
                .process_replay_ring
                .resolve_windowed_sample(win_len, *window_idx)
            {
                gui.selected_spike_timestamp_ms = Some(resolved.captured_at_ms);
                gui.selected_spike_source = Some(chart);
            }
        }
        GuiAction::ClearTelemetrySpike => {
            gui.selected_spike_timestamp_ms = None;
            gui.selected_spike_source = None;
        }
        GuiAction::JumpSpikeToCausalForensics => {
            gui.section = GuiSection::JunkRadar;
            gui.radar_subview = crate::state::RadarSubView::CausalForensics;
        }
        GuiAction::SetDevPortsFilter(q) => {
            gui.dev_ports_filter = q.clone();
            #[cfg(feature = "rune-ui")]
            if q.is_empty() && !gui.v13_edits.dev_ports_filter.text.is_empty() {
                gui.v13_edits.dev_ports_filter.clear();
            }
        }
        GuiAction::JumpToProcessPortFilter(port) => {
            let filter_str = format!(":{port}");
            gui.active_filter_menu = None;
            gui.section = GuiSection::Monitor;
            gui.monitor_subview = crate::state::MonitorSubView::Processes;
            gui.monitor_port_filter = filter_str.clone();
            #[cfg(feature = "rune-ui")]
            {
                gui.v13_edits.monitor_port_filter.text = filter_str;
            }
            gui.rebuild_process_cache();
        }
        GuiAction::SetFileLockInspectPath(p) => {
            gui.file_lock_inspect_path = p.clone();
        }
        GuiAction::ToggleTriggersModal(open) => {
            gui.triggers_modal_open = *open;
        }
        GuiAction::SetTriggerDraftName(v) => {
            gui.trigger_draft.name = v.clone();
        }
        GuiAction::SetTriggerDraftMetric(v) => {
            gui.trigger_draft.metric = *v;
        }
        GuiAction::SetTriggerDraftComparator(v) => {
            gui.trigger_draft.comparator = *v;
        }
        GuiAction::SetTriggerDraftThreshold(v) => {
            gui.trigger_draft.threshold_str = v.clone();
        }
        GuiAction::SetTriggerDraftSustainedSecs(v) => {
            gui.trigger_draft.sustained_secs_str = v.clone();
        }
        GuiAction::SetTriggerDraftCooldownSecs(v) => {
            gui.trigger_draft.cooldown_secs_str = v.clone();
        }
        GuiAction::SetTriggerDraftActionKind(v) => {
            gui.trigger_draft.action_kind = *v;
        }
        GuiAction::SetTriggerDraftActionTarget(v) => {
            gui.trigger_draft.action_target = v.clone();
        }
        GuiAction::RequestSleepApp {
            app_id,
            display_name,
            pids,
            unit_names,
        } => {
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Warn, tr(lang, "sleep.sleep_btn"), msg, None);
            } else {
                gui.confirm_modal = Some(build_sleep_app_confirm_modal(
                    lang,
                    app_id.clone(),
                    display_name.clone(),
                    pids.clone(),
                    unit_names.clone(),
                ));
            }
        }
        GuiAction::ToggleProBalanceEnabled => {
            let next = !gui.config.probalance_policy.enabled;
            gui.config.probalance_policy.enabled = next;
            gui.settings_draft.probalance_policy.enabled = next;
        }
        GuiAction::SetProBalanceThreshold(pct) => {
            let clamped = pct.clamp(5.0, 100.0);
            gui.config.probalance_policy.cpu_hog_percent_threshold = clamped;
            gui.settings_draft
                .probalance_policy
                .cpu_hog_percent_threshold = clamped;
        }
        GuiAction::SetProBalanceSustainedSecs(secs) => {
            let clamped = (*secs).clamp(1, 3600);
            gui.config.probalance_policy.sustained_secs = clamped;
            gui.settings_draft.probalance_policy.sustained_secs = clamped;
        }
        GuiAction::SetProBalanceTargetNice(nice) => {
            let clamped = (*nice).clamp(1, 19);
            gui.config.probalance_policy.target_nice = clamped;
            gui.settings_draft.probalance_policy.target_nice = clamped;
        }
        GuiAction::ToggleProBalanceFgPressure => {
            let next = !gui.config.probalance_policy.require_foreground_pressure;
            gui.config.probalance_policy.require_foreground_pressure = next;
            gui.settings_draft
                .probalance_policy
                .require_foreground_pressure = next;
        }
        GuiAction::SetNetworkTimeMachineWindow(hours) => {
            gui.net_tm_since_hours = (*hours).clamp(1, 720);
            gui.net_tm_bucket_idx = None;
        }
        GuiAction::SetNetworkTimeMachineBucket(idx) => {
            gui.net_tm_bucket_idx = *idx;
        }
        GuiAction::SetNetworkTimeMachineProcessFilter(f) => {
            gui.net_tm_process_filter = f.clone();
        }
        GuiAction::SetNetworkTimeMachineCountryFilter(f) => {
            gui.net_tm_country_filter = f.clone();
        }
        GuiAction::ToggleNetworkSilentMode => {
            let next = !gui.config.network_silent_mode;
            gui.config.network_silent_mode = next;
            gui.settings_draft.network_silent_mode = next;
        }
        GuiAction::EmitCleanAuditScript { format } => {
            let selected: Vec<broomie_core::cleaners::traits::CleanItem> = gui
                .scan_summary
                .as_ref()
                .map(|s| {
                    let chosen: Vec<_> = s
                        .items
                        .iter()
                        .filter(|i| gui.selected_clean_ids.contains(&i.id))
                        .cloned()
                        .collect();
                    if chosen.is_empty() {
                        s.items
                            .iter()
                            .filter(|i| i.risk == RiskLevel::Safe)
                            .cloned()
                            .collect()
                    } else {
                        chosen
                    }
                })
                .unwrap_or_default();
            let actions = broomie_core::script_emit::clean_items_to_script_actions(
                &selected,
                gui.deletion_mode,
            );
            if let Ok(rendered) = broomie_core::script_emit::emit_script(
                *format,
                "Broomie Cleaner Audit Script",
                &actions,
            ) {
                let ext = match format {
                    broomie_core::script_emit::ScriptFormat::Sh => "sh",
                    broomie_core::script_emit::ScriptFormat::Ps1 => "ps1",
                };
                gui.emitted_script_preview = Some(Box::new((
                    *format,
                    PathBuf::from(format!("broomie-cleanup-audit.{ext}")),
                    rendered,
                )));
            }
        }
        GuiAction::ToggleWinapp2Panel(open) => {
            gui.winapp2_panel_open = *open;
        }
        GuiAction::SetWinapp2IniDraft(v) => {
            gui.winapp2_ini_draft = v.clone();
        }
        GuiAction::SetWinapp2Sha256Draft(v) => {
            gui.winapp2_sha256_draft = v.clone();
        }
        GuiAction::SetWipeFreeTargetDir(dir) => {
            gui.wipe_free_target_dir = dir.clone();
        }
        GuiAction::SetWipeFreeMaxMb(mb) => {
            gui.wipe_free_max_mb = (*mb).clamp(16, 65536);
        }
        GuiAction::ToggleWipeFreeZeroFill => {
            gui.wipe_free_zero_fill = !gui.wipe_free_zero_fill;
        }
        GuiAction::RequestWipeFreeSpace { dry_run } => {
            if !*dry_run && gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "cleaner.wipe_free_title"),
                    msg,
                    None,
                );
            } else {
                let target_dir = if gui.wipe_free_target_dir.as_os_str().is_empty() {
                    gui.disk_root.clone()
                } else {
                    gui.wipe_free_target_dir.clone()
                };
                let opts = broomie_core::cleaners::WipeFreeSpaceOptions {
                    target_dir,
                    max_bytes: Some(gui.wipe_free_max_mb.saturating_mul(1024 * 1024)),
                    zero_fill: gui.wipe_free_zero_fill,
                    dry_run: *dry_run,
                    ..Default::default()
                };
                gui.confirm_modal = Some(build_wipe_free_space_confirm_modal(lang, opts));
            }
        }
        GuiAction::ToggleExplainerAiOptIn => {
            let next = !gui.config.explainer_ai_opt_in;
            gui.config.explainer_ai_opt_in = next;
            gui.settings_draft.explainer_ai_opt_in = next;
            gui.config.llm.enabled = next;
            gui.settings_draft.llm.enabled = next;
        }
        GuiAction::ToggleWinapp2TrimInstalled => {
            let next = !gui.config.winapp2_trim_installed;
            gui.config.winapp2_trim_installed = next;
            gui.settings_draft.winapp2_trim_installed = next;
        }
        GuiAction::AddToBatchUninstallQueue(item) => {
            if !gui
                .batch_uninstall_queue
                .iter()
                .any(|x| x.app.identifier == item.app.identifier)
            {
                gui.batch_uninstall_queue.push(*item.clone());
            }
        }
        GuiAction::RemoveFromBatchUninstallQueue(identifier) => {
            gui.batch_uninstall_queue
                .retain(|x| &x.app.identifier != identifier);
        }
        GuiAction::ClearBatchUninstallQueue => {
            gui.batch_uninstall_queue.clear();
        }
        GuiAction::RequestRunBatchSilentUninstall { dry_run } => {
            if !*dry_run && gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "uninstaller.batch_title"),
                    msg,
                    None,
                );
            } else if !gui.batch_uninstall_queue.is_empty() {
                gui.confirm_modal = Some(build_batch_uninstall_confirm_modal(
                    lang,
                    gui.batch_uninstall_queue.clone(),
                    *dry_run,
                ));
            }
        }
        GuiAction::SetHygieneScanRoot(root) => {
            gui.hygiene_scan_root = root.clone();
        }
        GuiAction::RequestApplyFilenameSanitize { dry_run } => {
            if !*dry_run && gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "hygiene.sanitizer_apply_btn"),
                    msg,
                    None,
                );
            } else if let Some(ref rep) = gui.filename_sanitize_report {
                let count = rep.candidates.len();
                let target_str = rep.root.display().to_string();
                gui.confirm_modal = Some(GuiConfirmModal {
                    title: tr(lang, "hygiene.sanitizer_apply_btn").to_string(),
                    message: target_str,
                    is_danger: !*dry_run,
                    requires_checkbox: !*dry_run,
                    danger_acknowledged: false,
                    item_count: count,
                    total_bytes: 0,
                    mode: dry_run.then_some(DeletionMode::DryRun),
                    action: GuiConfirmAction::ApplyFilenameSanitize {
                        report: rep.clone(),
                        dry_run: *dry_run,
                    },
                });
            }
        }
        GuiAction::RequestQuarantineFile {
            path,
            reason,
            rule_id,
            severity,
        } => {
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Warn, tr(lang, "quarantine.title"), msg, None);
            } else {
                gui.confirm_modal = Some(build_quarantine_file_confirm_modal(
                    lang,
                    path.clone(),
                    reason.clone(),
                    rule_id.clone(),
                    severity.clone(),
                ));
            }
        }
        GuiAction::RequestRestoreQuarantinedFile {
            entry_id,
            original_path,
            dest_override,
            size_bytes,
            dry_run,
        } => {
            if !*dry_run && gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Warn, tr(lang, "quarantine.title"), msg, None);
            } else {
                gui.confirm_modal = Some(build_restore_quarantine_confirm_modal(
                    lang,
                    entry_id.clone(),
                    original_path.clone(),
                    dest_override.clone(),
                    *size_bytes,
                    *dry_run,
                ));
            }
        }
        GuiAction::RequestPurgeQuarantinedFile {
            entry_id,
            size_bytes,
        } => {
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Warn, tr(lang, "quarantine.title"), msg, None);
            } else {
                gui.confirm_modal = Some(build_purge_quarantine_confirm_modal(
                    lang,
                    entry_id.clone(),
                    *size_bytes,
                ));
            }
        }
        GuiAction::SetDatasetSelectedKind(kind) => {
            gui.dataset_selected_kind = *kind;
        }
        GuiAction::SetDatasetLocalPathDraft(v) => {
            gui.dataset_local_path_draft = v.clone();
        }
        GuiAction::SetDatasetUrlDraft(v) => {
            gui.dataset_url_draft = v.clone();
        }
        GuiAction::SetDatasetSha256Draft(v) => {
            gui.dataset_sha256_draft = v.clone();
        }
        _ => {
            super::recovery::apply_v14_sync_action(gui, action);
        }
    }
}

pub(super) fn try_dispatch_headless(gui: &mut GuiState, action: GuiAction) -> DispatchOutcome {
    match action {
        GuiAction::ToggleSentinelService => {
            let installed = gui
                .sentinel_status
                .as_ref()
                .is_some_and(|st| st.service_installed);
            gui.status_message = if installed {
                "Uninstalling Sentinel service...".to_string()
            } else {
                "Installing opt-in Sentinel service...".to_string()
            };
        }
        GuiAction::RefreshProcessBandwidth => {
            gui.status_message = tr(gui.active_lang(), "telemetry.bandwidth.title").to_string();
        }
        GuiAction::RefreshDeepSensors => {
            gui.status_message = tr(gui.active_lang(), "telemetry.sensors.title").to_string();
        }
        GuiAction::RefreshBootProfile => {
            gui.status_message = tr(gui.active_lang(), "telemetry.boot.title").to_string();
        }
        GuiAction::RefreshSpaceReclaimedAnalytics { days } => {
            let lang = gui.active_lang();
            gui.status_message = tr_fmt(
                lang,
                "gui_m.dispatch.analytics_loading",
                &[("days", &format_number(lang, days))],
            );
        }
        GuiAction::RunEcmpTraceroute => {
            gui.status_message = tr(gui.active_lang(), "ecmp.run_btn").to_string();
        }
        GuiAction::RenderPrometheusMetrics => {
            gui.status_message = tr(gui.active_lang(), "prometheus.preview_btn").to_string();
        }
        GuiAction::PushOtlpMetricsNow => {
            let lang = gui.active_lang();
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Warn, tr(lang, "otlp.card_title"), msg, None);
            } else {
                gui.status_message = tr(lang, "otlp.push_now_btn").to_string();
            }
        }
        GuiAction::TestAlertSinksNow => {
            let lang = gui.active_lang();
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "alert_sinks.title"),
                    msg,
                    None,
                );
            } else {
                gui.status_message = tr(lang, "alert_sinks.test_btn").to_string();
            }
        }
        GuiAction::SampleNetworkContext => {
            gui.status_message = tr(gui.active_lang(), "network.wifi_title").to_string();
        }
        GuiAction::RefreshSleepBlockers => {
            gui.status_message = tr(gui.active_lang(), "monitor.sleep_blockers.title").to_string();
        }
        GuiAction::RefreshSocketInspection => {
            gui.status_message = tr(gui.active_lang(), "network.sockets_title").to_string();
        }
        GuiAction::ExportBootProfileCsv => {
            let lang = gui.active_lang();
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "telemetry.boot.export_csv"),
                    msg,
                    None,
                );
            } else {
                gui.status_message = tr(lang, "telemetry.boot.export_csv").to_string();
            }
        }
        GuiAction::ExportMonitorSnapshot { format } => {
            let lang = gui.active_lang();
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "gui.monitor.export_snapshot"),
                    msg,
                    None,
                );
            } else {
                let fmt_str = match format {
                    broomie_core::MonitorExportFormat::Json => "JSON",
                    broomie_core::MonitorExportFormat::Markdown => "Markdown",
                };
                gui.status_message =
                    tr_fmt(lang, "monitor.exporting_status", &[("format", fmt_str)]);
            }
        }
        other => return DispatchOutcome::Unhandled(other),
    }
    DispatchOutcome::Handled
}

pub(super) fn try_dispatch_live(s: &mut RuneAppState, action: GuiAction) -> DispatchOutcome {
    match action {
        GuiAction::RefreshMonitorNow => {
            let (slot, cmds) = build_section_commands(&s.gui, &s.home_dir, GuiSection::Monitor);
            let _ = s.try_spawn_scan(slot, cmds, true);
        }
        GuiAction::SamplePredictiveSmart => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::MonitorInit,
                CoreCommand::SamplePredictiveSmart,
                true,
            );
        }
        GuiAction::RefreshProcessBandwidth => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::MonitorInit,
                CoreCommand::SampleProcessBandwidth {
                    enable_packet_probe: None,
                },
                true,
            );
        }
        GuiAction::RefreshDeepSensors => {
            let _ =
                s.try_spawn_scan_cmd(TaskSlot::MonitorInit, CoreCommand::SampleDeepSensors, true);
        }
        GuiAction::RefreshBootProfile => {
            let _ = s.try_spawn_scan(
                TaskSlot::MonitorInit,
                vec![
                    CoreCommand::ProfileBootTime,
                    CoreCommand::SampleBootProfileDeltas,
                ],
                true,
            );
        }
        GuiAction::SetRadarWindow(win) => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::Radar,
                CoreCommand::GenerateJunkReport {
                    since_hours: win.since_hours(),
                },
                true,
            );
        }
        GuiAction::TakeJunkSnapshot => {
            let _ = s.try_spawn_scan(
                TaskSlot::Radar,
                vec![
                    CoreCommand::TakeJunkSnapshot,
                    CoreCommand::GenerateJunkReport {
                        since_hours: s.gui.radar_since_hours,
                    },
                ],
                true,
            );
        }
        GuiAction::InstallRadarTimer => {
            let interval = s.gui.config.radar_interval_minutes.max(5);
            s.spawn_command(
                TaskSlot::Radar,
                CoreCommand::InstallRadarTimer {
                    interval_minutes: interval,
                },
            );
        }
        GuiAction::UninstallRadarTimer => {
            s.spawn_command(TaskSlot::Radar, CoreCommand::UninstallRadarTimer);
        }
        GuiAction::ToggleSentinelService => {
            let installed = s
                .gui
                .sentinel_status
                .as_ref()
                .is_some_and(|st| st.service_installed);
            let cmd = if installed {
                CoreCommand::UninstallSentinelService
            } else {
                CoreCommand::InstallSentinelService
            };
            s.spawn_command(TaskSlot::Radar, cmd);
        }
        GuiAction::AcknowledgeSentinelEvent(id) => {
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::AcknowledgeSentinelEvent { id },
            );
        }
        GuiAction::BuildSentinelLeftoverItems(event_id) => {
            s.spawn_command(
                TaskSlot::Radar,
                CoreCommand::BuildSentinelLeftoverItems { event_id },
            );
        }
        GuiAction::InspectSentinelAppInUninstaller(app_name) => {
            s.gui.section = GuiSection::AppsStartup;
            s.gui.apps_subview = AppsSubView::Uninstaller;
            s.gui.apps_search_query = app_name.clone();
            s.gui.list_pages.clear();
            s.gui.widgets.apps_search_edit.text = app_name;
            let (slot, cmds) = build_section_commands(&s.gui, &s.home_dir, GuiSection::AppsStartup);
            let _ = s.try_spawn_scan(slot, cmds, false);
        }
        GuiAction::RefreshAuditLogs => {
            s.spawn_command(TaskSlot::Radar, CoreCommand::ListAuditLogs { limit: 100 });
        }
        GuiAction::RefreshSpaceReclaimedAnalytics { days } => {
            s.spawn_command(
                TaskSlot::DashboardInit,
                CoreCommand::GetSpaceReclaimedAnalytics { days },
            );
        }
        GuiAction::KillProcessPid(_) => {}
        GuiAction::SafeRenicePid { pid, nice } => {
            let lang = s.gui.active_lang();
            if s.gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "app_group.action_renice"),
                    msg,
                    None,
                );
            } else {
                match broomie_core::platform::lower_process_priority_unprivileged(pid, nice) {
                    Ok(applied_nice) => {
                        let msg = tr_fmt(
                            lang,
                            "gui_m.dispatch.renice_applied",
                            &[
                                ("pid", &pid.to_string()),
                                ("nice", &applied_nice.to_string()),
                            ],
                        );
                        s.gui.status_message = msg.clone();
                        s.gui.push_toast(
                            GuiToastLevel::Success,
                            tr(lang, "app_group.action_renice"),
                            msg,
                            None,
                        );
                    }
                    Err(err) => {
                        let msg = format!("PID {pid}: {err}");
                        s.gui.status_message = msg.clone();
                        s.gui.push_toast(
                            GuiToastLevel::Warn,
                            tr(lang, "app_group.action_renice"),
                            msg,
                            None,
                        );
                    }
                }
            }
        }
        GuiAction::SetMonitorAppsView(v) => {
            s.gui.monitor_apps_view = v;
            s.gui.process_view_mode = if v {
                crate::state::ProcessViewMode::GroupedApps
            } else {
                crate::state::ProcessViewMode::Flat
            };
            if v {
                let inc = s.gui.monitor_show_bg_services;
                let _ = s.try_spawn_scan_cmd(
                    TaskSlot::MonitorProbe,
                    CoreCommand::SampleAggregatedApps {
                        include_background_services: inc,
                    },
                    false,
                );
            }
        }
        GuiAction::SetProcessViewMode(mode) => {
            if mode == crate::state::ProcessViewMode::GroupedApps
                && s.gui.aggregated_apps.is_empty()
            {
                let inc = s.gui.monitor_show_bg_services;
                let _ = s.try_spawn_scan_cmd(
                    TaskSlot::MonitorProbe,
                    CoreCommand::SampleAggregatedApps {
                        include_background_services: inc,
                    },
                    false,
                );
            }
        }
        GuiAction::SetMonitorSubView(sub) => match sub {
            crate::state::MonitorSubView::Hardware => {
                const ONE_SHOT_TTL: std::time::Duration = std::time::Duration::from_secs(60);
                let now = std::time::Instant::now();
                let mut cmds = Vec::new();
                if s.gui.deep_sensors.is_none() {
                    cmds.push(CoreCommand::SampleDeepSensors);
                }
                if s.gui
                    .monitor_one_shot_smart_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= ONE_SHOT_TTL)
                {
                    s.gui.monitor_one_shot_smart_at = Some(now);
                    cmds.push(CoreCommand::SamplePredictiveSmart);
                }
                if !s.gui.sleep_blockers_loaded {
                    cmds.push(CoreCommand::SampleSleepBlockers);
                }
                if !cmds.is_empty() {
                    let _ = s.try_spawn_scan(TaskSlot::MonitorInit, cmds, false);
                }
            }
            crate::state::MonitorSubView::Network => {
                let mut cmds = Vec::new();
                if s.gui.process_bandwidth.is_none() {
                    cmds.push(CoreCommand::SampleProcessBandwidth {
                        enable_packet_probe: None,
                    });
                }
                if s.gui.network_context.is_none() {
                    cmds.push(CoreCommand::SampleNetworkContext);
                }
                if s.gui.socket_inspection.is_none() {
                    cmds.push(CoreCommand::SampleSocketInspection);
                }
                if !cmds.is_empty() {
                    let _ = s.try_spawn_scan(TaskSlot::MonitorProbe, cmds, false);
                }
            }
            crate::state::MonitorSubView::Automation => {
                const ONE_SHOT_TTL: std::time::Duration = std::time::Duration::from_secs(60);
                let now = std::time::Instant::now();
                let mut cmds = Vec::new();
                if s.gui.boot_profile.is_none()
                    || s.gui
                        .monitor_one_shot_boot_at
                        .is_none_or(|t| now.saturating_duration_since(t) >= ONE_SHOT_TTL)
                {
                    s.gui.monitor_one_shot_boot_at = Some(now);
                    cmds.push(CoreCommand::ProfileBootTime);
                    cmds.push(CoreCommand::SampleBootProfileDeltas);
                } else if s.gui.boot_profile_deltas.is_empty() {
                    cmds.push(CoreCommand::SampleBootProfileDeltas);
                }
                if !cmds.is_empty() {
                    let _ = s.try_spawn_scan(TaskSlot::MonitorInit, cmds, false);
                }
            }
            _ => {}
        },
        GuiAction::SelectMonitorProcess(Some(pid)) => {
            s.spawn_command(
                TaskSlot::MonitorProcessInspect,
                CoreCommand::InspectProcessDetail { pid },
            );
        }
        GuiAction::JumpToFileLocksmithWithProcess {
            pid: _,
            name: _,
            path: Some(p),
        } if !p.trim().is_empty() => {
            s.spawn_command(
                TaskSlot::Startup,
                CoreCommand::InspectFileLocks {
                    target_paths: vec![std::path::PathBuf::from(p)],
                },
            );
        }
        GuiAction::ExportMonitorSnapshot { format } => {
            let lang = s.gui.active_lang();
            if s.gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "gui.monitor.export_snapshot"),
                    msg,
                    None,
                );
            } else {
                let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
                let ext = match format {
                    broomie_core::MonitorExportFormat::Json => "json",
                    broomie_core::MonitorExportFormat::Markdown => "md",
                };
                let dest = s
                    .backend
                    .paths()
                    .data_dir
                    .join("exports")
                    .join(format!("broomie-monitor-{ts}.{ext}"));
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::MonitorExport,
                    CoreCommand::ExportMonitorSnapshot { path: dest, format },
                );
            }
        }
        GuiAction::ExportBootProfileCsv => {
            let lang = s.gui.active_lang();
            if s.gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "telemetry.boot.export_csv"),
                    msg,
                    None,
                );
            } else {
                let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
                let dest = s
                    .backend
                    .paths()
                    .data_dir
                    .join("exports")
                    .join(format!("broomie-boot-{ts}.csv"));
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::MonitorExport,
                    CoreCommand::ExportBootProfileCsv { path: dest },
                );
            }
        }
        GuiAction::RefreshSleepBlockers => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::MonitorProbe,
                CoreCommand::SampleSleepBlockers,
                true,
            );
        }
        GuiAction::RefreshSocketInspection => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::MonitorProbe,
                CoreCommand::SampleSocketInspection,
                true,
            );
        }
        GuiAction::ToggleMonitorShowBgServices => {
            let inc = s.gui.monitor_show_bg_services;
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::MonitorProbe,
                CoreCommand::SampleAggregatedApps {
                    include_background_services: inc,
                },
                true,
            );
        }
        GuiAction::RefreshAggregatedApps => {
            let inc = s.gui.monitor_show_bg_services;
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::MonitorProbe,
                CoreCommand::SampleAggregatedApps {
                    include_background_services: inc,
                },
                true,
            );
        }
        GuiAction::InspectFileLocks(target_paths) => {
            s.spawn_command(
                TaskSlot::Startup,
                CoreCommand::InspectFileLocks { target_paths },
            );
        }
        GuiAction::ToggleTriggersModal(open) => {
            if open {
                s.spawn_command(TaskSlot::Startup, CoreCommand::ListTriggerRules);
            }
        }
        GuiAction::RefreshTriggerRules => {
            s.spawn_command(TaskSlot::Startup, CoreCommand::ListTriggerRules);
        }
        GuiAction::EvaluateTriggersNow => {
            s.spawn_command(TaskSlot::Startup, CoreCommand::EvaluateTriggersNow);
        }
        GuiAction::UpsertTriggerRule(rule) => {
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::UpsertTriggerRule { rule: *rule },
            );
        }
        GuiAction::DeleteTriggerRule(id) => {
            s.spawn_command(TaskSlot::Mutation, CoreCommand::DeleteTriggerRule { id });
        }
        GuiAction::SaveTriggerRuleDraft => {
            let now_ms = chrono::Utc::now().timestamp_millis();
            let threshold_value = s
                .gui
                .trigger_draft
                .threshold_str
                .trim()
                .parse::<f64>()
                .unwrap_or(90.0);
            let sustained_secs = s
                .gui
                .trigger_draft
                .sustained_secs_str
                .trim()
                .parse::<u64>()
                .unwrap_or(60);
            let cooldown_secs = s
                .gui
                .trigger_draft
                .cooldown_secs_str
                .trim()
                .parse::<u64>()
                .unwrap_or(300);
            let target = s.gui.trigger_draft.action_target.trim();
            let rule = broomie_core::storage::TriggerRuleRecord {
                id: format!("rule-{now_ms}"),
                name: if s.gui.trigger_draft.name.trim().is_empty() {
                    "Custom Rule".to_string()
                } else {
                    s.gui.trigger_draft.name.trim().to_string()
                },
                enabled: true,
                metric: s.gui.trigger_draft.metric.as_str().to_string(),
                comparator: s.gui.trigger_draft.comparator.as_str().to_string(),
                threshold_value,
                sustained_secs,
                action_kind: s.gui.trigger_draft.action_kind.as_str().to_string(),
                action_target: (!target.is_empty()).then(|| target.to_string()),
                cooldown_secs,
                last_triggered_ms: None,
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
            };
            s.spawn_command(TaskSlot::Mutation, CoreCommand::UpsertTriggerRule { rule });
        }
        GuiAction::WakeApp(app_id) => {
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::WakeApp {
                    app_id,
                    dry_run: false,
                },
            );
        }
        GuiAction::RestoreAllAppSleep => {
            if s.gui.backend_read_only {
                let lang = s.gui.active_lang();
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui
                    .push_toast(GuiToastLevel::Warn, tr(lang, "sleep.title"), msg, None);
            } else {
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::RestoreAllAppSleep { dry_run: false },
                );
            }
        }
        GuiAction::JumpSpikeToCausalForensics => {
            s.spawn_command(
                TaskSlot::Radar,
                CoreCommand::BuildCausalForensicsGraph { since_hours: 24 },
            );
        }
        GuiAction::RefreshAppSleepStates => {
            s.spawn_command(TaskSlot::Startup, CoreCommand::ListAppSleepStates);
        }
        GuiAction::ToggleProBalanceEnabled
        | GuiAction::SetProBalanceThreshold(_)
        | GuiAction::SetProBalanceSustainedSecs(_)
        | GuiAction::SetProBalanceTargetNice(_)
        | GuiAction::ToggleProBalanceFgPressure => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
        }
        GuiAction::RunProBalancePass { dry_run } => {
            if !dry_run && s.gui.backend_read_only {
                let lang = s.gui.active_lang();
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui
                    .push_toast(GuiToastLevel::Warn, tr(lang, "probalance.title"), msg, None);
            } else {
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::RunProBalancePass { dry_run },
                );
            }
        }
        GuiAction::SetNetworkTimeMachineWindow(_)
        | GuiAction::SetNetworkTimeMachineProcessFilter(_)
        | GuiAction::SetNetworkTimeMachineCountryFilter(_)
        | GuiAction::RefreshNetworkTimeMachine => {
            let proc_f = s.gui.net_tm_process_filter.trim();
            let country_f = s.gui.net_tm_country_filter.trim();
            let notify = matches!(
                action,
                GuiAction::SetNetworkTimeMachineWindow(_) | GuiAction::RefreshNetworkTimeMachine
            );
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::MonitorProbe,
                CoreCommand::SampleNetworkTimeline {
                    since_hours: s.gui.net_tm_since_hours,
                    bucket_secs: 60,
                    process_filter: (!proc_f.is_empty()).then(|| proc_f.to_string()),
                    country_filter: (!country_f.is_empty()).then(|| country_f.to_string()),
                },
                notify,
            );
        }
        GuiAction::RefreshNetworkAnomalies => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::MonitorProbe,
                CoreCommand::SampleNetworkAnomalies,
                true,
            );
        }
        GuiAction::ToggleNetworkSilentMode => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::MonitorProbe,
                CoreCommand::SampleNetworkAnomalies,
                false,
            );
        }
        GuiAction::ExportNetworkPcap {
            out_path,
            max_packets,
        } => {
            let dest = out_path.unwrap_or_else(|| {
                let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
                s.backend
                    .paths()
                    .data_dir
                    .join("exports")
                    .join(format!("broomie-net-{ts}.pcap"))
            });
            s.spawn_command(
                TaskSlot::MonitorExport,
                CoreCommand::ExportNetworkPcap {
                    out_path: dest,
                    max_packets,
                },
            );
        }
        GuiAction::InspectNetworkPcap { path, limit } => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::MonitorProbe,
                CoreCommand::InspectNetworkPcap { path, limit },
                true,
            );
        }
        GuiAction::RunEcmpTraceroute => {
            let target = s.gui.ecmp_target_host.trim().to_string();
            if !target.is_empty()
                && s.try_spawn_scan_cmd(
                    TaskSlot::MonitorProbe,
                    CoreCommand::RunEcmpTraceroute {
                        config: EcmpProbeConfig {
                            target,
                            flows: s.gui.ecmp_probe_count.clamp(1, 16),
                            ..EcmpProbeConfig::default()
                        },
                    },
                    true,
                ) == SpawnOutcome::Spawned
            {
                s.gui.busy = true;
            }
        }
        GuiAction::ApplyPrometheusBindSetting => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
        }
        GuiAction::RenderPrometheusMetrics => {
            if s.try_spawn_scan_cmd(
                TaskSlot::MonitorProbe,
                CoreCommand::RenderPrometheusMetrics,
                true,
            ) == SpawnOutcome::Spawned
            {
                s.gui.busy = true;
            }
        }
        GuiAction::PushOtlpMetricsNow => {
            let lang = s.gui.active_lang();
            if s.gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui
                    .push_toast(GuiToastLevel::Warn, tr(lang, "otlp.card_title"), msg, None);
            } else if s.try_spawn_scan_cmd(
                TaskSlot::MonitorProbe,
                CoreCommand::PushOtlpMetricsNow,
                true,
            ) == SpawnOutcome::Spawned
            {
                s.gui.busy = true;
            }
        }
        GuiAction::TestAlertSinksNow => {
            let lang = s.gui.active_lang();
            if s.gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "alert_sinks.title"),
                    msg,
                    None,
                );
            } else if s.try_spawn_scan_cmd(
                TaskSlot::MonitorProbe,
                CoreCommand::TestAlertSinksNow,
                true,
            ) == SpawnOutcome::Spawned
            {
                s.gui.busy = true;
            }
        }
        GuiAction::SampleNetworkContext => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::MonitorProbe,
                CoreCommand::SampleNetworkContext,
                true,
            );
        }
        other => return DispatchOutcome::Unhandled(other),
    }
    DispatchOutcome::Handled
}
