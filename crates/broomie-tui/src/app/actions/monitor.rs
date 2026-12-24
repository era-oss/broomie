use std::path::PathBuf;

use broomie_core::{CoreCommand, UiMode};

use crate::action::Action;
use crate::i18n::{tr, tr_fmt, tr_plural_fmt};

use crate::app::state::{
    AppState, BusyOp, ConfirmAction, ConfirmModal, FocusPane, MonitorPreset, MonitorSubView,
    ProcessQuickFilter, ProcessSort, ProcessViewMode, PromptAction, PromptModal, SortDirection,
    StatusLevel, TabId, ToolsSubView, TuiEffect, clamp_index,
};

use super::ActionDispatch;

impl AppState {
    pub(super) fn apply_monitor_action(&mut self, action: Action) -> ActionDispatch {
        let mut effects = Vec::new();
        match action {
            Action::SortProcesses => {
                self.process_sort = match self.process_sort {
                    ProcessSort::Cpu => ProcessSort::Ram,
                    ProcessSort::Ram => ProcessSort::DiskWrite,
                    ProcessSort::DiskWrite => ProcessSort::EnergyImpact,
                    ProcessSort::EnergyImpact => ProcessSort::Network,
                    ProcessSort::Network => ProcessSort::Pid,
                    ProcessSort::Pid => ProcessSort::Name,
                    ProcessSort::Name => ProcessSort::Cpu,
                };
                self.process_sort_dir = self.process_sort.default_direction();
                self.monitor_selected = 0;
            }
            Action::ToggleMonitorProcessSortDir => {
                self.process_sort_dir = self.process_sort_dir.flipped();
                self.monitor_selected = 0;
            }
            Action::ToggleMonitorPaused => {
                self.monitor_paused = !self.monitor_paused;
                self.set_banner_only(
                    StatusLevel::Info,
                    tr(
                        self.language,
                        if self.monitor_paused {
                            "gui.monitor.live_paused"
                        } else {
                            "gui.monitor.live_resumed"
                        },
                    )
                    .to_string(),
                );
            }
            Action::ToggleMonitorProcessTreeMode => {
                self.monitor_app_groups_mode = false;
                self.process_view_mode = match self.process_view_mode {
                    ProcessViewMode::Tree => ProcessViewMode::Flat,
                    ProcessViewMode::Flat | ProcessViewMode::GroupedApps => ProcessViewMode::Tree,
                };
                self.monitor_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            Action::CycleMonitorTimeWindow => {
                self.monitor_window = self.monitor_window.next();
            }
            Action::CycleMonitorRefreshCadence => {
                self.monitor_cadence = self.monitor_cadence.next();
            }
            Action::CycleProcessQuickFilter => {
                self.process_quick_filter = self.process_quick_filter.next();
                self.monitor_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            Action::ToggleMonitorProcessInspector => {
                self.process_inspector_open = !self.process_inspector_open;
                if self.process_inspector_open
                    && let Some((pid, _, _)) = self.selected_monitor_process_identity()
                {
                    if self.selected_process_pid != Some(pid) {
                        self.selected_process_pid = Some(pid);
                        self.selected_process_detail = None;
                        self.selected_process_cpu_history.clear();
                        self.selected_process_ram_history.clear();
                    }
                    effects.push(TuiEffect::DispatchCore(CoreCommand::InspectProcessDetail {
                        pid,
                    }));
                }
            }
            Action::RequestQuitMonitorProcess { force } => {
                if self.backend_read_only {
                    self.set_banner(
                        StatusLevel::Warning,
                        tr(self.language, "gui.cleaner.read_only_blocked").to_string(),
                    );
                } else if let Some((pid, name, _)) = self.selected_monitor_process_identity() {
                    if let Some(reason) = self.monitor_process_protected_reason(pid, &name) {
                        self.set_banner(StatusLevel::Warning, reason);
                    } else {
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(
                                self.language,
                                if force {
                                    "monitor.force_kill_confirm_title"
                                } else {
                                    "monitor.quit_confirm_title"
                                },
                            )
                            .to_string(),
                            message: tr_fmt(
                                self.language,
                                "monitor.quit_confirm_msg",
                                &[
                                    ("name", &name),
                                    ("pid", &pid.to_string()),
                                    ("signal", if force { "SIGKILL" } else { "SIGTERM" }),
                                ],
                            ),
                            action: ConfirmAction::QuitMonitorProcess { pid, name, force },
                        });
                    }
                }
            }
            Action::ReniceSelectedMonitorProcess => {
                if self.backend_read_only {
                    self.set_banner(
                        StatusLevel::Warning,
                        tr(self.language, "gui.cleaner.read_only_blocked").to_string(),
                    );
                } else if let Some((pid, name, _)) = self.selected_monitor_process_identity() {
                    if let Some(reason) = self.monitor_process_protected_reason(pid, &name) {
                        self.set_banner(StatusLevel::Warning, reason);
                    } else {
                        match broomie_core::platform::lower_process_priority_unprivileged(pid, 10) {
                            Ok(applied) => {
                                self.set_banner(
                                    StatusLevel::Success,
                                    tr_fmt(
                                        self.language,
                                        "gui_m.dispatch.renice_applied",
                                        &[
                                            ("pid", &pid.to_string()),
                                            ("nice", &applied.to_string()),
                                        ],
                                    ),
                                );
                            }
                            Err(err) => {
                                self.set_banner(StatusLevel::Warning, format!("PID {pid}: {err}"));
                            }
                        }
                    }
                }
            }
            Action::CopyMonitorProcessCmd => {
                if let Some((pid, name, _)) = self.selected_monitor_process_identity() {
                    let cmd = self
                        .selected_process_detail
                        .as_ref()
                        .filter(|d| d.pid == pid && !d.cmdline.is_empty())
                        .map(|d| d.cmdline.join(" "))
                        .unwrap_or_else(|| format!("{name} (PID {pid})"));
                    effects.push(TuiEffect::CopyClipboard(cmd));
                    self.set_banner(
                        StatusLevel::Success,
                        format!("{} PID {pid}", tr(self.language, "monitor.copy_cmd_btn")),
                    );
                }
            }
            Action::ApplyNamedMonitorPreset(preset) => {
                self.active_tab = TabId::Monitor;
                self.named_monitor_preset = Some(preset);
                let sub = match preset.default_subview() {
                    broomie_core::ui_model::MonitorSubView::Overview => MonitorSubView::Overview,
                    broomie_core::ui_model::MonitorSubView::Processes => MonitorSubView::Processes,
                    broomie_core::ui_model::MonitorSubView::Hardware => MonitorSubView::Hardware,
                    broomie_core::ui_model::MonitorSubView::Network => MonitorSubView::Network,
                    broomie_core::ui_model::MonitorSubView::Automation => {
                        MonitorSubView::Automation
                    }
                };
                if !sub.visible_in(self.ui_mode()) && !self.is_power_mode() {
                    let lbl = sub.label(self.language);
                    effects.extend(self.apply_ui_mode_change(UiMode::Power, Some(lbl)));
                }
                self.monitor_subview = sub;
                let (sort, dir) = preset.default_sort();
                self.process_sort = sort;
                self.process_sort_dir = dir;
                self.monitor_window = preset.default_window();
                if preset == MonitorPreset::DevHeavy {
                    self.process_view_mode = crate::app::ProcessViewMode::Tree;
                    self.monitor_app_groups_mode = false;
                } else if preset == MonitorPreset::Compact {
                    self.process_view_mode = crate::app::ProcessViewMode::Flat;
                    self.monitor_app_groups_mode = false;
                    self.process_inspector_open = false;
                }
                self.monitor_selected = 0;
                effects.extend(self.effects_for_monitor_subview());
                self.mark_dirty_and_clamp_selections();
            }
            Action::ExportMonitorSnapshot(format) => {
                if self.backend_read_only {
                    self.set_banner(
                        StatusLevel::Warning,
                        tr(self.language, "gui.cleaner.read_only_blocked").to_string(),
                    );
                } else {
                    let path = self.monitor_export_path(format);
                    self.start_busy(
                        BusyOp::ExportMonitorSnapshot,
                        Some(tr(self.language, "gui.monitor.export_snapshot").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ExportMonitorSnapshot { path, format },
                    ));
                }
            }
            Action::TogglePinSelectedMonitorProcess => {
                if let Some((pid, name, _)) = self.selected_monitor_process_identity() {
                    let trimmed = name.trim();
                    let was_pinned = self.is_process_pinned(pid, trimmed);
                    if was_pinned {
                        self.pinned_pids.remove(&pid);
                        if !trimmed.is_empty() {
                            self.pinned_process_names.remove(trimmed);
                        }
                    } else {
                        self.pinned_pids.insert(pid);
                        if !trimmed.is_empty() {
                            self.pinned_process_names.insert(trimmed.to_string());
                        }
                    }
                    self.mark_dirty_and_clamp_selections();
                }
            }
            Action::ToggleMonitorProcessPinnedOnly => {
                self.monitor_process_pinned_only = !self.monitor_process_pinned_only;
                self.monitor_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            Action::ToggleMonitorNetworkPortsView => {
                self.monitor_network_ports_view = !self.monitor_network_ports_view;
                self.listening_ports_selected = 0;
                if self.monitor_network_ports_view && self.socket_inspection.is_none() {
                    effects.push(TuiEffect::DispatchCore(CoreCommand::SampleSocketInspection));
                }
            }
            Action::CycleMonitorSocketStateFilter => {
                self.monitor_socket_state_filter = (self.monitor_socket_state_filter + 1) % 3;
                if self.socket_inspection.is_none() {
                    effects.push(TuiEffect::DispatchCore(CoreCommand::SampleSocketInspection));
                }
                let state_key = match self.monitor_socket_state_filter {
                    1 => "network.sock_state.listen",
                    2 => "network.sock_state.established",
                    _ => "network.sock_state.all",
                };
                self.set_banner(StatusLevel::Info, tr(self.language, state_key).to_string());
            }
            Action::CopySelectedListeningPortUrl => {
                let ports = self.filtered_listening_ports();
                if let Some(lp) = ports.get(
                    self.listening_ports_selected
                        .min(ports.len().saturating_sub(1)),
                ) {
                    let host = if lp.is_loopback
                        || lp.bind_addr == "0.0.0.0"
                        || lp.bind_addr == "::"
                        || lp.bind_addr == "*"
                    {
                        "localhost".to_string()
                    } else if lp.bind_addr.contains(':') && !lp.bind_addr.starts_with('[') {
                        format!("[{}]", lp.bind_addr)
                    } else {
                        lp.bind_addr.clone()
                    };
                    let scheme = if lp.port == 443 || lp.port == 8443 {
                        "https"
                    } else {
                        "http"
                    };
                    let url = format!("{scheme}://{host}:{}", lp.port);
                    self.set_banner(
                        StatusLevel::Success,
                        format!("{}: {url}", tr(self.language, "network.copy_url")),
                    );
                    effects.push(TuiEffect::CopyClipboard(url));
                }
            }
            Action::JumpToSelectedListeningPortProcess => {
                let port_opt = {
                    let ports = self.filtered_listening_ports();
                    ports
                        .get(
                            self.listening_ports_selected
                                .min(ports.len().saturating_sub(1)),
                        )
                        .map(|lp| lp.port)
                };
                if let Some(port) = port_opt {
                    let filter = format!(":{port}");
                    self.monitor_network_ports_view = false;
                    self.monitor_subview = MonitorSubView::Processes;
                    self.process_view_mode = ProcessViewMode::Flat;
                    self.monitor_app_groups_mode = false;
                    self.search_input = tui_input::Input::new(filter);
                    self.search_active = false;
                    self.monitor_selected = 0;
                    self.mark_dirty_and_clamp_selections();
                }
            }
            Action::ExportBootProfileCsv => {
                if self.backend_read_only {
                    self.set_banner(
                        StatusLevel::Warning,
                        tr(self.language, "gui.cleaner.read_only_blocked").to_string(),
                    );
                } else {
                    let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
                    let path = std::path::Path::new(&self.paths.data_dir)
                        .join("exports")
                        .join(format!("broomie-boot-{ts}.csv"));
                    self.start_busy(
                        BusyOp::ExportBootProfileCsv,
                        Some(tr(self.language, "telemetry.boot.export_csv").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ExportBootProfileCsv {
                        path,
                    }));
                }
            }
            Action::MonitorJumpProcessesByRam => {
                self.active_tab = TabId::Monitor;
                self.monitor_subview = MonitorSubView::Processes;
                self.monitor_app_groups_mode = false;
                self.process_view_mode = ProcessViewMode::Flat;
                self.process_sort = ProcessSort::Ram;
                self.process_sort_dir = SortDirection::Desc;
                self.process_quick_filter = ProcessQuickFilter::All;
                self.monitor_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            Action::SelectMonitorSubView(sub) => {
                if !sub.visible_in(self.ui_mode()) && !self.is_power_mode() {
                    let sub_label = sub.label(self.language);
                    effects.extend(self.apply_ui_mode_change(UiMode::Power, Some(sub_label)));
                }
                self.active_tab = TabId::Monitor;
                self.monitor_subview = sub;
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                self.record_nav_breadcrumb();
                effects.extend(self.effects_for_monitor_subview());
                self.mark_tab_selection_dirty(TabId::Monitor);
                self.clamp_selections();
            }
            // v0.13.0 actions
            Action::ToggleMonitorPresetMode => {
                if self.active_tab == TabId::Monitor {
                    self.monitor_preset_mode = !self.monitor_preset_mode;
                }
            }
            Action::MonitorPreset(preset) => {
                self.monitor_preset_mode = false;
                if self.active_tab == TabId::Monitor {
                    self.active_monitor_preset = preset;
                    match preset {
                        0 => {
                            self.monitor_subview = MonitorSubView::Overview;
                            self.monitor_app_groups_mode = false;
                            self.process_view_mode = ProcessViewMode::Flat;
                            self.monitor_include_bg_services = true;
                            self.process_sort = ProcessSort::Cpu;
                            self.process_sort_dir = SortDirection::Desc;
                        }
                        1 => {
                            self.monitor_subview = MonitorSubView::Overview;
                            self.monitor_app_groups_mode = false;
                            self.process_view_mode = ProcessViewMode::Flat;
                            self.process_sort = ProcessSort::Cpu;
                            self.process_sort_dir = SortDirection::Desc;
                        }
                        2 => {
                            self.monitor_subview = MonitorSubView::Processes;
                            self.monitor_app_groups_mode = false;
                            self.process_view_mode = ProcessViewMode::Flat;
                            self.process_sort = ProcessSort::Ram;
                            self.process_sort_dir = SortDirection::Desc;
                        }
                        3 => {
                            self.monitor_subview = MonitorSubView::Processes;
                            self.monitor_app_groups_mode = true;
                            self.process_view_mode = ProcessViewMode::GroupedApps;
                            self.monitor_include_bg_services = false;
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::SampleAggregatedApps {
                                    include_background_services: false,
                                },
                            ));
                        }
                        4 => {
                            self.monitor_subview = MonitorSubView::Processes;
                            self.monitor_app_groups_mode = true;
                            self.process_view_mode = ProcessViewMode::GroupedApps;
                            self.monitor_include_bg_services = true;
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::SampleAggregatedApps {
                                    include_background_services: true,
                                },
                            ));
                        }
                        5 => {
                            self.monitor_subview = MonitorSubView::Network;
                            self.process_sort = ProcessSort::Network;
                            self.process_sort_dir = SortDirection::Desc;
                            effects.extend(self.effects_for_monitor_subview());
                        }
                        6 => {
                            self.monitor_subview = MonitorSubView::Processes;
                            self.monitor_app_groups_mode = false;
                            self.process_view_mode = ProcessViewMode::Tree;
                            self.process_sort = ProcessSort::Cpu;
                            self.process_sort_dir = SortDirection::Desc;
                        }
                        7 => {
                            self.monitor_subview = MonitorSubView::Hardware;
                            effects.extend(self.effects_for_monitor_subview());
                        }
                        8 => {
                            if !self.is_power_mode() {
                                let lbl = MonitorSubView::Network.label(self.language);
                                effects.extend(self.apply_ui_mode_change(UiMode::Power, Some(lbl)));
                            }
                            self.monitor_subview = MonitorSubView::Network;
                            effects.extend(self.effects_for_monitor_subview());
                        }
                        9 => {
                            if !self.is_power_mode() {
                                let lbl = MonitorSubView::Automation.label(self.language);
                                effects.extend(self.apply_ui_mode_change(UiMode::Power, Some(lbl)));
                            }
                            self.monitor_subview = MonitorSubView::Automation;
                            effects.extend(self.effects_for_monitor_subview());
                        }
                        _ => {}
                    }
                    self.mark_dirty_and_clamp_selections();
                    self.set_banner(
                        StatusLevel::Info,
                        tr_fmt(
                            self.language,
                            "monitor.preset_applied",
                            &[("preset", &preset.to_string())],
                        ),
                    );
                }
            }
            Action::OpenPortFilter => {
                self.search_active = true;
                if self.search_input.value().is_empty() {
                    self.search_input = tui_input::Input::from(":");
                }
            }
            Action::ToggleMonitorAppGroups => {
                if self.active_tab == TabId::Monitor {
                    self.monitor_subview = MonitorSubView::Processes;
                    self.monitor_app_groups_mode = !self.monitor_app_groups_mode;
                    self.process_view_mode = if self.monitor_app_groups_mode {
                        ProcessViewMode::GroupedApps
                    } else {
                        ProcessViewMode::Flat
                    };
                    if self.monitor_app_groups_mode {
                        effects.push(TuiEffect::DispatchCore(CoreCommand::SampleAggregatedApps {
                            include_background_services: self.monitor_include_bg_services,
                        }));
                    }
                    self.mark_dirty_and_clamp_selections();
                }
            }
            Action::ToggleMonitorBgServices => {
                if self.active_tab == TabId::Monitor {
                    self.monitor_include_bg_services = !self.monitor_include_bg_services;
                    effects.push(TuiEffect::DispatchCore(CoreCommand::SampleAggregatedApps {
                        include_background_services: self.monitor_include_bg_services,
                    }));
                }
            }
            Action::PromptInspectFileLocks => {
                let default_path = self
                    .focused_clean_item()
                    .map(|i| i.path.display().to_string())
                    .unwrap_or_default();
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "locks.title"),
                    tr(self.language, "locks.path_placeholder"),
                    default_path,
                    false,
                    PromptAction::InspectFileLocksPath,
                ));
            }
            Action::InspectSelectedMonitorLocks => {
                let maybe_path = if self.monitor_app_groups_mode {
                    let apps = self.filtered_aggregated_apps();
                    apps.get(clamp_index(self.aggregated_apps_selected, apps.len()))
                        .map(|g| PathBuf::from(&g.display_name))
                } else {
                    let procs = self.filtered_top_processes();
                    procs
                        .get(clamp_index(self.monitor_selected, procs.len()))
                        .and_then(|p| {
                            if p.name.starts_with('/') {
                                Some(PathBuf::from(&p.name))
                            } else {
                                None
                            }
                        })
                };
                if let Some(target_path) = maybe_path.filter(|p| p.exists()) {
                    if !self.is_power_mode() {
                        let lbl = MonitorSubView::Automation.label(self.language);
                        effects.extend(self.apply_ui_mode_change(UiMode::Power, Some(lbl)));
                    }
                    self.monitor_subview = MonitorSubView::Automation;
                    self.mark_active_tab_dirty_and_clamp();
                    self.triggers_locks_focus = 2;
                    self.start_busy(BusyOp::FileLocks, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::InspectFileLocks {
                        target_paths: vec![target_path],
                    }));
                } else if let Some((pid, name, exe_opt)) = self.selected_monitor_process_identity()
                {
                    if !self.is_power_mode() {
                        let lbl = MonitorSubView::Automation.label(self.language);
                        effects.extend(self.apply_ui_mode_change(UiMode::Power, Some(lbl)));
                    }
                    self.monitor_subview = MonitorSubView::Automation;
                    self.mark_active_tab_dirty_and_clamp();
                    self.triggers_locks_focus = 2;
                    let seed = exe_opt.unwrap_or_else(|| format!("{name} (PID {pid})"));
                    if std::path::Path::new(&seed).exists() {
                        self.start_busy(BusyOp::FileLocks, None);
                        effects.push(TuiEffect::DispatchCore(CoreCommand::InspectFileLocks {
                            target_paths: vec![PathBuf::from(&seed)],
                        }));
                    } else {
                        self.prompt_modal = Some(PromptModal::new(
                            tr(self.language, "locks.title"),
                            tr(self.language, "locks.path_placeholder"),
                            seed,
                            false,
                            PromptAction::InspectFileLocksPath,
                        ));
                    }
                } else {
                    let seed = self
                        .focused_clean_item()
                        .map(|i| i.path.display().to_string())
                        .unwrap_or_default();
                    self.prompt_modal = Some(PromptModal::new(
                        tr(self.language, "locks.title"),
                        tr(self.language, "locks.path_placeholder"),
                        seed,
                        false,
                        PromptAction::InspectFileLocksPath,
                    ));
                }
            }
            Action::SleepSelectedApp => {
                if self.active_tab == TabId::Monitor && self.monitor_app_groups_mode {
                    let apps = self.filtered_aggregated_apps();
                    if let Some(group) =
                        apps.get(clamp_index(self.aggregated_apps_selected, apps.len()))
                    {
                        let msg = tr_plural_fmt(
                            self.language,
                            "tui_p.sleep_confirm",
                            group.pids.len(),
                            &[("name", &group.display_name)],
                        );
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "sleep.title").to_string(),
                            message: msg,
                            action: ConfirmAction::SleepApp {
                                app_id: group.group_id.clone(),
                                display_name: group.display_name.clone(),
                                pids: group.pids.clone(),
                                unit_names: Vec::new(),
                            },
                        });
                    }
                } else if self.active_tab == TabId::Monitor {
                    let procs = self.filtered_top_processes();
                    if let Some(proc) = procs.get(clamp_index(self.monitor_selected, procs.len())) {
                        let msg = tr_plural_fmt(
                            self.language,
                            "tui_p.sleep_confirm",
                            1,
                            &[("name", &proc.name)],
                        );
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "sleep.title").to_string(),
                            message: msg,
                            action: ConfirmAction::SleepApp {
                                app_id: proc.name.clone(),
                                display_name: proc.name.clone(),
                                pids: vec![proc.pid],
                                unit_names: Vec::new(),
                            },
                        });
                    }
                } else if self.active_tab == TabId::Apps
                    && self.tools_subview == ToolsSubView::Apps
                    && let Some(app) = self.selected_installed_app().cloned()
                {
                    let needle = app.name.to_ascii_lowercase();
                    let pids: Vec<u32> = self
                        .resources
                        .as_ref()
                        .map(|r| {
                            r.top_processes
                                .iter()
                                .filter(|p| p.name.to_ascii_lowercase().contains(&needle))
                                .map(|p| p.pid)
                                .collect()
                        })
                        .unwrap_or_default();
                    let count = pids.len().max(1);
                    let msg = tr_plural_fmt(
                        self.language,
                        "tui_p.sleep_confirm",
                        count,
                        &[("name", &app.name)],
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "sleep.title").to_string(),
                        message: msg,
                        action: ConfirmAction::SleepApp {
                            app_id: app.identifier,
                            display_name: app.name,
                            pids,
                            unit_names: Vec::new(),
                        },
                    });
                }
            }
            Action::WakeSelectedApp => {
                if self.active_tab == TabId::Monitor
                    && matches!(
                        self.monitor_subview,
                        MonitorSubView::Automation | MonitorSubView::Processes
                    )
                {
                    if let Some(app_id) = self
                        .app_sleep_states
                        .get(clamp_index(
                            self.app_sleep_selected,
                            self.app_sleep_states.len(),
                        ))
                        .map(|s| s.app_id.clone())
                    {
                        self.start_busy(
                            BusyOp::AppSleep,
                            Some(tr(self.language, "sleep.wake_btn").to_string()),
                        );
                        effects.push(TuiEffect::DispatchCore(CoreCommand::WakeApp {
                            app_id,
                            dry_run: false,
                        }));
                    } else {
                        self.set_banner(StatusLevel::Info, tr(self.language, "sleep.empty"));
                    }
                } else if let Some(app_id) = self
                    .app_sleep_states
                    .iter()
                    .find(|s| s.state == "sleeping")
                    .or_else(|| self.app_sleep_states.first())
                    .map(|s| s.app_id.clone())
                {
                    self.start_busy(
                        BusyOp::AppSleep,
                        Some(tr(self.language, "sleep.wake_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::WakeApp {
                        app_id,
                        dry_run: false,
                    }));
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "sleep.empty"));
                }
            }
            Action::RunProBalancePass { dry_run } => {
                self.start_busy(
                    BusyOp::ProBalance,
                    Some(tr(self.language, "probalance.run_pass_btn").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(CoreCommand::RunProBalancePass {
                    dry_run,
                }));
            }
            Action::ToggleProBalance => {
                self.config.probalance_policy.enabled = !self.config.probalance_policy.enabled;
                self.config_dirty = true;
                effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(Box::new(
                    self.config.clone(),
                ))));
                if self.config.probalance_policy.enabled
                    && self.guard_scan_not_active(BusyOp::ProBalance, None)
                {
                    self.start_busy(
                        BusyOp::ProBalance,
                        Some(tr(self.language, "probalance.run_pass_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::RunProBalancePass {
                        dry_run: false,
                    }));
                }
            }
            Action::CycleNetworkTimelineWindow => {
                self.network_timeline_hours = match self.network_timeline_hours {
                    24 => 24 * 7,
                    168 => 24 * 30,
                    _ => 24,
                };
                if self
                    .guard_scan_not_active(BusyOp::NetworkTimeline, Some("scan.network_timeline"))
                {
                    self.start_busy(BusyOp::NetworkTimeline, None);
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::SampleNetworkTimeline {
                            since_hours: self.network_timeline_hours,
                            bucket_secs: if self.network_timeline_hours <= 24 {
                                300
                            } else {
                                3600
                            },
                            process_filter: None,
                            country_filter: None,
                        },
                    ));
                }
            }
            Action::ToggleNetworkSilentMode => {
                self.config.network_silent_mode = !self.config.network_silent_mode;
                self.config_dirty = true;
                effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(Box::new(
                    self.config.clone(),
                ))));
                if self
                    .guard_scan_not_active(BusyOp::NetworkAnomalies, Some("scan.network_anomalies"))
                {
                    self.start_busy(BusyOp::NetworkAnomalies, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::SampleNetworkAnomalies));
                }
            }
            Action::PromptExportNetworkPcap => {
                let default_out = self
                    .disk_root
                    .join("broomie-capture.pcap")
                    .display()
                    .to_string();
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "pcap.export_btn"),
                    tr(self.language, "pcap.title"),
                    default_out,
                    false,
                    PromptAction::ExportNetworkPcapPath,
                ));
            }
            Action::PromptInspectNetworkPcap => {
                let default_in = self
                    .last_pcap_export
                    .as_ref()
                    .map(|p| p.0.display().to_string())
                    .unwrap_or_else(|| {
                        self.disk_root
                            .join("broomie-capture.pcap")
                            .display()
                            .to_string()
                    });
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "pcap.inspect_btn"),
                    tr(self.language, "pcap.title"),
                    default_in,
                    false,
                    PromptAction::InspectNetworkPcapPath,
                ));
            }
            Action::EvaluateTriggersNow => {
                self.start_busy(BusyOp::TriggersEvaluate, None);
                effects.push(TuiEffect::DispatchCore(CoreCommand::ListTriggerRules));
                effects.push(TuiEffect::DispatchCore(CoreCommand::EvaluateTriggersNow));
            }
            Action::PromptAddTriggerRule => {
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "triggers.add_btn"),
                    tr(self.language, "tui_m.trigger_rule_hint"),
                    "High CPU|cpu_percent|gt|90|os_notification",
                    false,
                    PromptAction::AddTriggerRuleSpec,
                ));
            }
            Action::DeleteSelectedTriggerRule => {
                if let Some(rule) = self.trigger_rules.get(clamp_index(
                    self.trigger_rule_selected,
                    self.trigger_rules.len(),
                )) {
                    let id = rule.id.clone();
                    self.start_busy(BusyOp::TriggerRules, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::DeleteTriggerRule {
                        id,
                    }));
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "triggers.empty"));
                }
            }
            Action::ProbeSmartStoryAndBenchmark => {
                if self.guard_scan_not_active(BusyOp::SmartStoryBenchmark, Some("scan.smart_story"))
                {
                    let device_id = self
                        .predictive_smart_reports
                        .first()
                        .map(|r| r.device_id.clone());
                    self.start_busy(
                        BusyOp::SmartStoryBenchmark,
                        Some(tr(self.language, "smart_story.title").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ProbeSmartStoryAndBenchmark {
                            device_id,
                            run_benchmark: false,
                            benchmark_dir: None,
                        },
                    ));
                }
            }
            Action::ProbeSsdReadBenchmark => {
                if self.backend_read_only {
                    self.set_banner(
                        StatusLevel::Warning,
                        tr(self.language, "gui.cleaner.read_only_blocked"),
                    );
                } else if self
                    .guard_scan_not_active(BusyOp::SmartStoryBenchmark, Some("scan.smart_story"))
                {
                    let device_id = self
                        .predictive_smart_reports
                        .first()
                        .map(|r| r.device_id.clone());
                    self.start_busy(
                        BusyOp::SmartStoryBenchmark,
                        Some(tr(self.language, "smart_story.run_bench_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ProbeSmartStoryAndBenchmark {
                            device_id,
                            run_benchmark: true,
                            benchmark_dir: Some(self.paths.home.clone()),
                        },
                    ));
                }
            }
            Action::PushOtlpMetricsNow => {
                if self.backend_read_only {
                    self.set_banner(
                        StatusLevel::Warning,
                        tr(self.language, "gui.cleaner.read_only_blocked"),
                    );
                } else if self.guard_scan_not_active(BusyOp::PushOtlpMetrics, None) {
                    self.start_busy(
                        BusyOp::PushOtlpMetrics,
                        Some(tr(self.language, "otlp.card_title").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::PushOtlpMetricsNow));
                }
            }
            Action::TestAlertSinksNow => {
                if self.backend_read_only {
                    self.set_banner(
                        StatusLevel::Warning,
                        tr(self.language, "gui.cleaner.read_only_blocked"),
                    );
                } else if self.guard_scan_not_active(BusyOp::TestAlertSinks, None) {
                    self.start_busy(
                        BusyOp::TestAlertSinks,
                        Some(tr(self.language, "alert_sinks.title").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::TestAlertSinksNow));
                }
            }
            Action::PromptExportRmaBundle => {
                let seed = self
                    .recovery_export_dest
                    .join("rma_bundle.zip")
                    .display()
                    .to_string();
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "rma.export_btn"),
                    tr(self.language, "smart_story.title"),
                    seed,
                    false,
                    PromptAction::MonitorRmaBundlePath,
                ));
            }
            Action::PromptEcmpTraceroute => {
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "ecmp.title"),
                    tr(self.language, "ecmp.target"),
                    "1.1.1.1",
                    false,
                    PromptAction::MonitorEcmpTarget,
                ));
            }
            Action::PreviewPrometheusMetrics => {
                if self.guard_scan_not_active(BusyOp::PrometheusMetrics, None) {
                    self.start_busy(
                        BusyOp::PrometheusMetrics,
                        Some(tr(self.language, "prometheus.title").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::RenderPrometheusMetrics,
                    ));
                }
            }
            Action::ForecastDiskExhaustion => {
                if self.guard_scan_not_active(BusyOp::DiskForecast, None) {
                    self.start_busy(
                        BusyOp::DiskForecast,
                        Some(tr(self.language, "tui_m.forecast.title").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ForecastDiskExhaustion {
                            mount: None,
                            lookback_days: None,
                        },
                    ));
                }
            }
            Action::InspectStoragePools => {
                if self.guard_scan_not_active(BusyOp::StoragePools, Some("scan.storage_pools")) {
                    self.start_busy(
                        BusyOp::StoragePools,
                        Some(tr(self.language, "tui_m.pools.title").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::InspectStoragePools));
                }
            }
            Action::RunFleetStatus => {
                if self.guard_scan_not_active(BusyOp::FleetStatus, None) {
                    self.start_busy(
                        BusyOp::FleetStatus,
                        Some(tr(self.language, "tui_m.fleet.title").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::RunFleetStatus {
                        inventory_path: self.config.fleet_inventory_path.clone(),
                        tag: None,
                    }));
                }
            }
            Action::RunFleetProposals => {
                if self.guard_scan_not_active(BusyOp::FleetProposals, None) {
                    self.start_busy(
                        BusyOp::FleetProposals,
                        Some(tr(self.language, "tui_m.fleet.title").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::RunFleetProposals {
                        inventory_path: self.config.fleet_inventory_path.clone(),
                        tag: None,
                    }));
                }
            }
            other => return ActionDispatch::Unhandled(other),
        }
        ActionDispatch::Handled(effects)
    }

    pub(super) fn effects_for_monitor_subview(&mut self) -> Vec<TuiEffect> {
        match self.monitor_subview {
            MonitorSubView::Overview => Vec::new(),
            MonitorSubView::Processes => {
                let mut cmds = Vec::new();
                if self.monitor_app_groups_mode
                    || self.process_view_mode == ProcessViewMode::GroupedApps
                {
                    cmds.push(TuiEffect::DispatchCore(CoreCommand::SampleAggregatedApps {
                        include_background_services: self.monitor_include_bg_services,
                    }));
                }
                if self.process_inspector_open
                    && let Some((pid, _, _)) = self.selected_monitor_process_identity()
                {
                    self.selected_process_pid = Some(pid);
                    cmds.push(TuiEffect::DispatchCore(CoreCommand::InspectProcessDetail {
                        pid,
                    }));
                }
                cmds
            }
            MonitorSubView::Hardware => {
                const ONE_SHOT_TTL: std::time::Duration = std::time::Duration::from_secs(60);
                let now = std::time::Instant::now();
                let mut cmds = Vec::new();
                if self.deep_sensors.is_none() {
                    cmds.push(TuiEffect::DispatchCore(CoreCommand::SampleDeepSensors));
                }
                if !self.sleep_blockers_loaded {
                    cmds.push(TuiEffect::DispatchCore(CoreCommand::SampleSleepBlockers));
                }
                if self
                    .monitor_one_shot_smart_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= ONE_SHOT_TTL)
                {
                    self.monitor_one_shot_smart_at = Some(now);
                    cmds.push(TuiEffect::DispatchCore(CoreCommand::SamplePredictiveSmart));
                }
                if self
                    .monitor_one_shot_pools_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= ONE_SHOT_TTL)
                {
                    self.monitor_one_shot_pools_at = Some(now);
                    cmds.push(TuiEffect::DispatchCore(CoreCommand::InspectStoragePools));
                }
                cmds
            }
            MonitorSubView::Network => {
                let mut cmds = vec![TuiEffect::DispatchCore(CoreCommand::SampleProcessNetwork {
                    top: 10,
                })];
                if self.process_bandwidth.is_none() {
                    cmds.push(TuiEffect::DispatchCore(
                        CoreCommand::SampleProcessBandwidth {
                            enable_packet_probe: Some(self.config.enable_packet_bandwidth_probe),
                        },
                    ));
                }
                if self.network_context.is_none() {
                    cmds.push(TuiEffect::DispatchCore(CoreCommand::SampleNetworkContext));
                }
                if self.socket_inspection.is_none() {
                    cmds.push(TuiEffect::DispatchCore(CoreCommand::SampleSocketInspection));
                }
                if self.is_power_mode() {
                    cmds.push(TuiEffect::DispatchCore(
                        CoreCommand::SampleNetworkTimeline {
                            since_hours: self.network_timeline_hours,
                            bucket_secs: if self.network_timeline_hours <= 24 {
                                300
                            } else {
                                3600
                            },
                            process_filter: None,
                            country_filter: None,
                        },
                    ));
                    cmds.push(TuiEffect::DispatchCore(CoreCommand::SampleNetworkAnomalies));
                }
                cmds
            }
            MonitorSubView::Automation => {
                let mut cmds = vec![
                    TuiEffect::DispatchCore(CoreCommand::ListTriggerRules),
                    TuiEffect::DispatchCore(CoreCommand::EvaluateTriggersNow),
                    TuiEffect::DispatchCore(CoreCommand::ListAppSleepStates),
                ];
                if self.boot_profile.is_none() {
                    cmds.push(TuiEffect::DispatchCore(CoreCommand::ProfileBootTime));
                }
                cmds.push(TuiEffect::DispatchCore(
                    CoreCommand::SampleBootProfileDeltas,
                ));
                cmds
            }
        }
    }
}
