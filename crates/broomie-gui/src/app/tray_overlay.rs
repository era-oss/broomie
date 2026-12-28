//! Ambient System Tray Live Popover, Floating Mini-Widget & 15s Screen Cleaning Mode overlays.
//!
//! Uses Rune's isolated `OverlayHandle<T>` surfaces with prewarming (`prewarm: true`) and
//! fingerprint-gated updates so idle overhead stays `< 1%` CPU and popover open latency stays
//! `< 80ms`. Overlay user actions bridge back to `RuneAppState` via `AppHandle<RuneAppState>`
//! (and optional `mpsc::UnboundedSender<TrayOverlayAction>` for isolated tests) through
//! `dispatch_live`.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::time::{Duration, Instant};

use broomie_core::{
    AGENT_BURN_DEFAULT_5H_QUOTA_USD, AgentBurnSnapshot, BurnThreshold, DaemonEvent, Language,
    NetworkUsageExportFormat, ThemeKind, pending_safe_updates_event,
};
use broomie_i18n::{tr, tr_fmt};
use chrono::Timelike;
use rune::{
    Align, AppHandle, Color, Cx, El, Key, KeyEvent, KeyPolicy, OverlayHandle, OverlayInput,
    OverlayLevel, OverlayOptions, OverlayPlacement, OverlaySpec, PhysicalInput, PhysicalKeyCode,
    ScreenEdge, Tx, WakeKey, col, el, row, spacer, text,
};
use rune_kit::{Button, ButtonVariant, ControlSize, Progress, glyphs};
use tokio::sync::mpsc;

use super::dispatch::dispatch_live;
use super::menubar_popover_tabs::{
    PopoverBatteryDetails, PopoverDiskVolume, PopoverFanEntry, PopoverGpuCard,
    PopoverInterfaceEntry, PopoverNetworkDetails, PopoverPowerRails, PopoverRamDetails,
    PopoverSleepBlocker, PopoverSmartDisk, PopoverStatsDetails, PopoverThermalEntry,
    TrayPopoverTab, render_module_tab, render_tab_bar,
};
use super::tray_poll::{RuneAppState, sync_live_or_tray_wakes};
use crate::state::{
    AppsSubView, GuiAction, GuiSection, GuiState, PopoverProcSort, TrayPendingUpdates,
    TraySentinelPrompt, format_bytes_localized, now_epoch_ms,
};

const MAX_SPARK_POINTS: usize = 24;
pub const SCREEN_CLEAN_DURATION_SECS: f32 = 15.0;
const WAKE_SCREEN_CLEAN: WakeKey = WakeKey::new(7);
pub const SCREEN_CLEAN_HOLD_ESC_SECS: f32 = 1.2;
pub const SCREEN_CLEAN_DOUBLE_ESC_WINDOW_MS: u64 = 450;

/// Actions emitted by the ambient tray overlays back to [`RuneAppState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayOverlayAction {
    SmartCareScan,
    KillProcess(u32),
    SafeRenice { pid: u32, nice: i8 },
    ToggleFloatingWidget,
    StartScreenClean,
    ExitScreenClean { cancelled: bool },
    OpenMainWindow,
    OpenPopoverFromMiniWidget,
    HidePopover,
    OpenAgentsBurn,
    InspectSentinelRemnants(String),
    DismissSentinelPrompt,
    OpenAppsUpdates,
    ToggleMenuBarPaused,
    OpenMenuBarSettings,
    CopyText { text: String, toast_message: String },
    RefreshPublicIp,
    ResetNetworkUsage,
    ExportNetworkUsage(NetworkUsageExportFormat),
    SetTopProcessCount(u8),
    SetTopProcessSort(PopoverProcSort),
    ToggleShowPublicIp,
}

/// Thread-safe command bridge connecting isolated overlay state types back to [`RuneAppState`].
#[derive(Clone)]
pub struct OverlayCommandBridge {
    app_handle: Option<AppHandle<RuneAppState>>,
    test_tx: Option<mpsc::UnboundedSender<TrayOverlayAction>>,
}

impl std::fmt::Debug for OverlayCommandBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OverlayCommandBridge")
            .field("has_app_handle", &self.app_handle.is_some())
            .field("has_test_tx", &self.test_tx.is_some())
            .finish()
    }
}

impl OverlayCommandBridge {
    pub fn from_app_handle(app_handle: AppHandle<RuneAppState>) -> Self {
        Self {
            app_handle: Some(app_handle),
            test_tx: None,
        }
    }

    pub fn from_channel(tx: mpsc::UnboundedSender<TrayOverlayAction>) -> Self {
        Self {
            app_handle: None,
            test_tx: Some(tx),
        }
    }

    pub fn send(&self, action: TrayOverlayAction) {
        if let Some(tx) = &self.test_tx
            && let Err(err) = tx.send(action.clone())
        {
            tracing::trace!(%err, "tray overlay test channel closed");
        }
        if let Some(handle) = &self.app_handle {
            handle.update(move |state: &mut RuneAppState, tx: &mut Tx| {
                handle_tray_overlay_action(state, tx, action);
            });
        }
    }
}

/// Dispatches an overlay-originated [`TrayOverlayAction`] into [`RuneAppState`] cleanly through
/// `dispatch_live`.
pub fn handle_tray_overlay_action(
    state: &mut RuneAppState,
    tx: &mut Tx,
    action: TrayOverlayAction,
) {
    match action {
        TrayOverlayAction::SmartCareScan => {
            state.tray_overlays.hide_popover(&mut state.gui);
            state.app_handle.open();
            state.app_handle.focus();
            state.window_visible = true;
            dispatch_live(state, tx, GuiAction::SmartCareScan);
            state.sync_tray_menu();
            sync_live_or_tray_wakes(state, tx, Instant::now());
        }
        TrayOverlayAction::KillProcess(pid) => {
            state.tray_overlays.hide_popover(&mut state.gui);
            state.app_handle.open();
            state.app_handle.focus();
            state.window_visible = true;
            dispatch_live(state, tx, GuiAction::KillProcessPid(pid));
            state.sync_tray_menu();
            sync_live_or_tray_wakes(state, tx, Instant::now());
        }
        TrayOverlayAction::SafeRenice { pid, nice } => {
            dispatch_live(state, tx, GuiAction::SafeRenicePid { pid, nice });
        }
        TrayOverlayAction::ToggleFloatingWidget => {
            dispatch_live(state, tx, GuiAction::ToggleTrayFloatingWidget);
        }
        TrayOverlayAction::StartScreenClean => {
            dispatch_live(state, tx, GuiAction::StartScreenCleanMode);
        }
        TrayOverlayAction::ExitScreenClean { cancelled } => {
            dispatch_live(state, tx, GuiAction::StopScreenCleanMode { cancelled });
        }
        TrayOverlayAction::OpenMainWindow => {
            state.tray_overlays.hide_popover(&mut state.gui);
            state.app_handle.open();
            state.app_handle.focus();
            state.window_visible = true;
            state.sync_tray_menu();
            sync_live_or_tray_wakes(state, tx, Instant::now());
        }
        TrayOverlayAction::OpenPopoverFromMiniWidget => {
            dispatch_live(state, tx, GuiAction::ShowTrayPopover);
        }
        TrayOverlayAction::HidePopover => {
            dispatch_live(state, tx, GuiAction::HideTrayPopover);
        }
        TrayOverlayAction::OpenAgentsBurn => {
            state.tray_overlays.hide_popover(&mut state.gui);
            state.app_handle.open();
            state.app_handle.focus();
            state.window_visible = true;
            dispatch_live(state, tx, GuiAction::Navigate(GuiSection::Agents));
            state.sync_tray_menu();
            sync_live_or_tray_wakes(state, tx, Instant::now());
        }
        TrayOverlayAction::InspectSentinelRemnants(app_name) => {
            state.tray_overlays.hide_popover(&mut state.gui);
            if let Some(prompt) = state.gui.tray_pushed_sentinel_app.take() {
                state.gui.tray_sentinel_dismissed_at_ms = Some(prompt.captured_at_ms);
            }
            state.app_handle.open();
            state.app_handle.focus();
            state.window_visible = true;
            dispatch_live(
                state,
                tx,
                GuiAction::InspectSentinelAppInUninstaller(app_name),
            );
            state.sync_tray_menu();
            sync_live_or_tray_wakes(state, tx, Instant::now());
        }
        TrayOverlayAction::DismissSentinelPrompt => {
            if let Some(prompt) = state.gui.tray_pushed_sentinel_app.take() {
                state.gui.tray_sentinel_dismissed_at_ms = Some(prompt.captured_at_ms);
            } else if let Some(ev) = state.gui.sentinel_events.iter().find(|ev| !ev.acknowledged) {
                state.gui.tray_sentinel_dismissed_at_ms = Some(ev.captured_at.timestamp_millis());
            }
            state.tray_overlays.sync_from_gui(&state.gui);
        }
        TrayOverlayAction::OpenAppsUpdates => {
            state.tray_overlays.hide_popover(&mut state.gui);
            state.app_handle.open();
            state.app_handle.focus();
            state.window_visible = true;
            dispatch_live(state, tx, GuiAction::Navigate(GuiSection::AppsStartup));
            dispatch_live(state, tx, GuiAction::SetAppsSubView(AppsSubView::Outdated));
            state.sync_tray_menu();
            sync_live_or_tray_wakes(state, tx, Instant::now());
        }
        TrayOverlayAction::ToggleMenuBarPaused => {
            dispatch_live(state, tx, GuiAction::ToggleMenuBarPaused);
        }
        TrayOverlayAction::OpenMenuBarSettings => {
            state.tray_overlays.hide_popover(&mut state.gui);
            state.app_handle.open();
            state.app_handle.focus();
            state.window_visible = true;
            dispatch_live(state, tx, GuiAction::Navigate(GuiSection::Settings));
            state.sync_tray_menu();
            sync_live_or_tray_wakes(state, tx, Instant::now());
        }
        TrayOverlayAction::CopyText {
            text,
            toast_message,
        } => {
            dispatch_live(
                state,
                tx,
                GuiAction::CopyText {
                    text,
                    toast_message,
                },
            );
        }
        TrayOverlayAction::RefreshPublicIp => {
            dispatch_live(state, tx, GuiAction::RefreshPublicIp);
        }
        TrayOverlayAction::ResetNetworkUsage => {
            dispatch_live(state, tx, GuiAction::ResetNetworkUsage);
        }
        TrayOverlayAction::ExportNetworkUsage(fmt) => {
            dispatch_live(state, tx, GuiAction::ExportNetworkUsage(fmt));
        }
        TrayOverlayAction::SetTopProcessCount(n) => {
            dispatch_live(state, tx, GuiAction::SetMenuBarTopProcessCount(n));
        }
        TrayOverlayAction::SetTopProcessSort(sort) => {
            dispatch_live(state, tx, GuiAction::SetPopoverProcSort(sort));
        }
        TrayOverlayAction::ToggleShowPublicIp => {
            dispatch_live(state, tx, GuiAction::ToggleMenuBarPublicIp);
        }
    }
}

/// Top resource consumer row displayed in the Tray Live Popover.
#[derive(Debug, Clone, PartialEq)]
pub struct TrayHogEntry {
    pub pid: u32,
    pub name: String,
    pub cpu_percent: f32,
    pub mem_bytes: u64,
    pub disk_bps: f64,
    pub energy_impact_score: Option<f32>,
}

/// Compact Bluetooth device battery summary displayed in [`TrayPopoverSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TrayBluetoothBattery {
    pub name: String,
    pub percent: Option<u8>,
    pub charging: bool,
}

/// Compact immutable snapshot shared by [`TrayPopoverState`] and [`FloatingMiniWidgetState`].
#[derive(Debug, Clone, PartialEq)]
pub struct TrayPopoverSnapshot {
    pub lang: Language,
    pub theme_kind: ThemeKind,
    pub ui_font_scale: f32,
    pub cpu_percent: f32,
    pub mem_percent: f32,
    pub mem_used_bytes: u64,
    pub mem_total_bytes: u64,
    pub net_rx_bps: f64,
    pub net_tx_bps: f64,
    pub cpu_temp_c: Option<f32>,
    pub nvme_temp_c: Option<f32>,
    pub fan_rpm: Option<u32>,
    pub health_score: Option<u8>,
    pub agent_5h_cost_usd: f64,
    pub agent_burn: AgentBurnSnapshot,
    pub sentinel_remnant_prompt: Option<TraySentinelPrompt>,
    pub pending_safe_updates: Option<TrayPendingUpdates>,
    pub floating_widget_enabled: bool,
    pub cpu_history: Vec<f32>,
    pub mem_history: Vec<f32>,
    pub net_history: Vec<f32>,
    pub top_hogs: Vec<TrayHogEntry>,
    pub bluetooth_batteries: Vec<TrayBluetoothBattery>,
    pub top_energy_hog: Option<(String, u32, f32)>,
    pub details: PopoverStatsDetails,
}

impl Default for TrayPopoverSnapshot {
    fn default() -> Self {
        Self {
            lang: Language::En,
            theme_kind: ThemeKind::Adaptive,
            ui_font_scale: crate::state::FONT_SCALE_DEFAULT,
            cpu_percent: 0.0,
            mem_percent: 0.0,
            mem_used_bytes: 0,
            mem_total_bytes: 0,
            net_rx_bps: 0.0,
            net_tx_bps: 0.0,
            cpu_temp_c: None,
            nvme_temp_c: None,
            fan_rpm: None,
            health_score: None,
            agent_5h_cost_usd: 0.0,
            agent_burn: AgentBurnSnapshot::from_window(
                0,
                5,
                0,
                0.0,
                0.0,
                AGENT_BURN_DEFAULT_5H_QUOTA_USD,
            ),
            sentinel_remnant_prompt: None,
            pending_safe_updates: None,
            floating_widget_enabled: false,
            cpu_history: Vec::new(),
            mem_history: Vec::new(),
            net_history: Vec::new(),
            top_hogs: Vec::new(),
            bluetooth_batteries: Vec::new(),
            top_energy_hog: None,
            details: PopoverStatsDetails::default(),
        }
    }
}

pub(crate) fn extract_fan_rpm(gui: &GuiState) -> Option<u32> {
    gui.fan_rpm.or_else(|| {
        gui.deep_sensors.as_ref().and_then(|ds| {
            ds.fans
                .iter()
                .filter(|f| f.rpm > 0)
                .map(|f| f.rpm)
                .max()
                .or_else(|| {
                    ds.notes.iter().find_map(|note| {
                        let lower = note.to_ascii_lowercase();
                        let rpm_idx = lower.find("rpm")?;
                        let before = note[..rpm_idx].trim_end();
                        before
                            .rsplit(|c: char| !c.is_ascii_digit())
                            .find(|s| !s.is_empty())
                            .and_then(|digits| digits.parse::<u32>().ok())
                    })
                })
        })
    })
}

fn normalize_top_process_count(n: u8) -> usize {
    if n >= 8 { 10 } else { 5 }
}

fn is_loopback_iface_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower == "lo" || lower == "lo0" || lower.starts_with("lo:")
}

fn finite_f32(v: f32) -> f32 {
    if v.is_finite() { v } else { 0.0 }
}

fn finite_f64(v: f64) -> f64 {
    if v.is_finite() { v } else { 0.0 }
}

fn proc_sort_cmp_for(
    sort: PopoverProcSort,
    a: &broomie_core::monitor::TopProcessEntry,
    b: &broomie_core::monitor::TopProcessEntry,
) -> std::cmp::Ordering {
    match sort {
        PopoverProcSort::Cpu => finite_f32(b.cpu_percent)
            .total_cmp(&finite_f32(a.cpu_percent))
            .then_with(|| b.mem_bytes.cmp(&a.mem_bytes)),
        PopoverProcSort::Ram => b
            .mem_bytes
            .cmp(&a.mem_bytes)
            .then_with(|| finite_f32(b.cpu_percent).total_cmp(&finite_f32(a.cpu_percent))),
        PopoverProcSort::Disk => {
            let da = finite_f64(a.disk_read_bytes_per_sec) + finite_f64(a.disk_write_bytes_per_sec);
            let db = finite_f64(b.disk_read_bytes_per_sec) + finite_f64(b.disk_write_bytes_per_sec);
            finite_f64(db)
                .total_cmp(&finite_f64(da))
                .then_with(|| b.mem_bytes.cmp(&a.mem_bytes))
        }
    }
}

fn select_top_n_indices(
    items: &[broomie_core::monitor::TopProcessEntry],
    n: usize,
    sort: PopoverProcSort,
) -> Vec<usize> {
    let limit = n.clamp(1, 10);
    let mut indices: Vec<usize> = (0..items.len()).collect();
    indices.sort_by(|&a, &b| proc_sort_cmp_for(sort, &items[a], &items[b]));
    indices.truncate(limit);
    indices
}

fn resolve_agent_burn_from_gui(gui: &GuiState) -> AgentBurnSnapshot {
    if let Some(pushed) = &gui.tray_pushed_agent_burn {
        return pushed.clone();
    }
    let active_agents = gui
        .agents
        .as_ref()
        .map_or(0, |a| u32::try_from(a.active_count).unwrap_or(u32::MAX));
    let (window_hours, window_tokens, window_usd, burn_rate) =
        gui.agent_usage.as_ref().map_or((5, 0, 0.0, 0.0), |u| {
            (
                u.rolling_window.window_hours,
                u.rolling_window.window_tokens,
                u.rolling_window.window_usd,
                u.rolling_window.burn_rate_usd_per_hour,
            )
        });
    AgentBurnSnapshot::from_window(
        active_agents,
        window_hours,
        window_tokens,
        window_usd,
        burn_rate,
        AGENT_BURN_DEFAULT_5H_QUOTA_USD,
    )
}

fn resolve_agent_5h_cost_usd_from_gui(gui: &GuiState) -> f64 {
    if let Some(pushed) = &gui.tray_pushed_agent_burn {
        return pushed.window_usd;
    }
    gui.agent_usage
        .as_ref()
        .map_or(0.0, |u| u.rolling_window.window_usd)
}

fn hash_agent_burn_from_gui(gui: &GuiState, h: &mut DefaultHasher) {
    if let Some(pushed) = &gui.tray_pushed_agent_burn {
        pushed.window_usd.to_bits().hash(h);
        pushed.active_agents.hash(h);
        pushed.window_tokens.hash(h);
        pushed.quota_usd.to_bits().hash(h);
        pushed.threshold.hash(h);
        return;
    }
    let active_agents = gui
        .agents
        .as_ref()
        .map_or(0, |a| u32::try_from(a.active_count).unwrap_or(u32::MAX));
    let (window_hours, window_tokens, window_usd, burn_rate) =
        gui.agent_usage.as_ref().map_or((5, 0, 0.0, 0.0), |u| {
            (
                u.rolling_window.window_hours,
                u.rolling_window.window_tokens,
                u.rolling_window.window_usd,
                u.rolling_window.burn_rate_usd_per_hour,
            )
        });
    let burn = AgentBurnSnapshot::from_window(
        active_agents,
        window_hours,
        window_tokens,
        window_usd,
        burn_rate,
        AGENT_BURN_DEFAULT_5H_QUOTA_USD,
    );
    burn.window_usd.to_bits().hash(h);
    burn.active_agents.hash(h);
    burn.window_tokens.hash(h);
    burn.quota_usd.to_bits().hash(h);
    burn.threshold.hash(h);
}

fn hash_sentinel_prompt_from_gui(gui: &GuiState, h: &mut DefaultHasher) {
    if let Some(pushed) = &gui.tray_pushed_sentinel_app {
        if gui
            .tray_sentinel_dismissed_at_ms
            .is_some_and(|ts| pushed.captured_at_ms <= ts)
        {
            false.hash(h);
        } else {
            true.hash(h);
            pushed.hash(h);
        }
        return;
    }
    if let Some(ev) = gui.sentinel_events.iter().find(|ev| {
        !ev.acknowledged
            && gui
                .tray_sentinel_dismissed_at_ms
                .is_none_or(|ts| ev.captured_at.timestamp_millis() > ts)
    }) {
        true.hash(h);
        ev.app_name.hash(h);
        ev.trigger_path.hash(h);
        ev.remnant_count.hash(h);
        ev.remnant_bytes.hash(h);
        ev.captured_at.timestamp_millis().hash(h);
    } else {
        false.hash(h);
    }
}

fn hash_pending_safe_updates_from_gui(gui: &GuiState, h: &mut DefaultHasher) {
    if let Some(pushed) = &gui.tray_pushed_pending_updates {
        if pushed.count > 0 {
            true.hash(h);
            pushed.hash(h);
        } else {
            false.hash(h);
        }
        return;
    }
    let Some(report) = gui.outdated_report.as_ref() else {
        false.hash(h);
        return;
    };
    let DaemonEvent::PendingSafeUpdates {
        count,
        sample_names,
    } = pending_safe_updates_event(report)
    else {
        false.hash(h);
        return;
    };
    if count > 0 {
        true.hash(h);
        count.hash(h);
        sample_names.hash(h);
    } else {
        false.hash(h);
    }
}

fn resolve_sentinel_prompt_from_gui(gui: &GuiState) -> Option<TraySentinelPrompt> {
    if let Some(pushed) = &gui.tray_pushed_sentinel_app {
        if gui
            .tray_sentinel_dismissed_at_ms
            .is_some_and(|ts| pushed.captured_at_ms <= ts)
        {
            return None;
        }
        return Some(pushed.clone());
    }
    gui.sentinel_events
        .iter()
        .find(|ev| {
            !ev.acknowledged
                && gui
                    .tray_sentinel_dismissed_at_ms
                    .is_none_or(|ts| ev.captured_at.timestamp_millis() > ts)
        })
        .map(|ev| TraySentinelPrompt {
            app_name: ev.app_name.clone(),
            trigger_path: ev.trigger_path.clone(),
            remnant_count: ev.remnant_count,
            remnant_bytes: ev.remnant_bytes,
            captured_at_ms: ev.captured_at.timestamp_millis(),
        })
}

fn resolve_pending_safe_updates_from_gui(gui: &GuiState) -> Option<TrayPendingUpdates> {
    if let Some(pushed) = &gui.tray_pushed_pending_updates {
        return (pushed.count > 0).then(|| pushed.clone());
    }
    let report = gui.outdated_report.as_ref()?;
    let DaemonEvent::PendingSafeUpdates {
        count,
        sample_names,
    } = pending_safe_updates_event(report)
    else {
        return None;
    };
    (count > 0).then_some(TrayPendingUpdates {
        count,
        sample_names,
    })
}

fn format_compact_tokens(tokens: u64) -> String {
    if tokens >= 1_000_000 {
        format!("{:.1}M", tokens as f64 / 1_000_000.0)
    } else if tokens >= 1_000 {
        format!("{:.1}K", tokens as f64 / 1_000.0)
    } else {
        tokens.to_string()
    }
}

impl TrayPopoverSnapshot {
    pub fn from_gui(gui: &GuiState) -> Self {
        let res = gui.resources.as_ref();
        let cpu_percent = res.map_or(0.0, |r| r.cpu_total_percent);
        let mem_used_bytes = res.map_or(0, |r| r.mem_used_bytes);
        let mem_total_bytes = res.map_or(0, |r| r.mem_total_bytes);
        let mem_percent = if mem_total_bytes > 0 {
            ((mem_used_bytes as f64 / mem_total_bytes as f64) * 100.0).clamp(0.0, 100.0) as f32
        } else {
            0.0
        };
        let net_rx_bps = res.map_or(0.0, |r| r.net_rx_bytes_per_sec);
        let net_tx_bps = res.map_or(0.0, |r| r.net_tx_bytes_per_sec);
        let cpu_temp_c = res.and_then(|r| r.cpu_temp_celsius).or_else(|| {
            gui.deep_sensors
                .as_ref()
                .and_then(|d| d.apple_silicon.as_ref().and_then(|a| a.cpu_temp_celsius))
        });
        let nvme_temp_c = gui
            .deep_sensors
            .as_ref()
            .and_then(|d| d.apple_silicon.as_ref().and_then(|a| a.nvme_temp_celsius))
            .or_else(|| {
                gui.hardware_health.as_ref().and_then(|h| {
                    h.smart_disks
                        .iter()
                        .filter_map(|d| d.temperature_celsius)
                        .next()
                })
            });
        let fan_rpm = extract_fan_rpm(gui);
        let health_score = gui.health_score().map(|h| h.score);
        let agent_burn = resolve_agent_burn_from_gui(gui);
        let agent_5h_cost_usd = agent_burn.window_usd;
        let sentinel_remnant_prompt = resolve_sentinel_prompt_from_gui(gui);
        let pending_safe_updates = resolve_pending_safe_updates_from_gui(gui);

        let top_n = normalize_top_process_count(gui.config.menubar_stats.top_process_count);
        let proc_sort = gui.popover_proc_sort;
        let top_hogs = res
            .map(|r| {
                select_top_n_indices(&r.top_processes, top_n, proc_sort)
                    .into_iter()
                    .map(|idx| {
                        let p = &r.top_processes[idx];
                        let energy_impact_score = r
                            .process_energy
                            .iter()
                            .find(|e| e.pid == p.pid)
                            .map(|e| e.power_score);
                        TrayHogEntry {
                            pid: p.pid,
                            name: p.name.clone(),
                            cpu_percent: p.cpu_percent,
                            mem_bytes: p.mem_bytes,
                            disk_bps: finite_f64(
                                (p.disk_read_bytes_per_sec + p.disk_write_bytes_per_sec).max(0.0),
                            ),
                            energy_impact_score,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        let bluetooth_batteries = gui
            .hardware_health
            .as_ref()
            .map(|hw| {
                hw.bluetooth_batteries
                    .iter()
                    .take(6)
                    .map(|b| TrayBluetoothBattery {
                        name: b.name.clone(),
                        percent: b.battery_percent,
                        charging: b.charging == Some(true),
                    })
                    .collect()
            })
            .unwrap_or_default();

        let top_energy_hog = res
            .and_then(|r| {
                r.process_energy.iter().max_by(|a, b| {
                    a.power_score
                        .partial_cmp(&b.power_score)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
            })
            .map(|e| (e.name.clone(), e.pid, e.power_score));

        let tail = |src: &std::collections::VecDeque<f32>| -> Vec<f32> {
            let skip = src.len().saturating_sub(MAX_SPARK_POINTS);
            src.iter().skip(skip).copied().collect()
        };

        let net_history: Vec<f32> = gui
            .net_rx_history
            .iter()
            .zip(gui.net_tx_history.iter())
            .rev()
            .take(MAX_SPARK_POINTS)
            .map(|(&rx, &tx)| (rx + tx).max(0.0))
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();

        let details = build_popover_stats_details(gui, &tail);

        Self {
            lang: gui.active_lang(),
            theme_kind: gui.active_theme(),
            ui_font_scale: gui.ui_font_scale,
            cpu_percent,
            mem_percent,
            mem_used_bytes,
            mem_total_bytes,
            net_rx_bps,
            net_tx_bps,
            cpu_temp_c,
            nvme_temp_c,
            fan_rpm,
            health_score,
            agent_5h_cost_usd,
            agent_burn,
            sentinel_remnant_prompt,
            pending_safe_updates,
            floating_widget_enabled: gui.config.tray_floating_widget_enabled,
            cpu_history: tail(&gui.cpu_history),
            mem_history: tail(&gui.mem_history),
            net_history,
            top_hogs,
            bluetooth_batteries,
            top_energy_hog,
            details,
        }
    }
}

fn build_popover_stats_details(
    gui: &GuiState,
    tail: &impl Fn(&std::collections::VecDeque<f32>) -> Vec<f32>,
) -> PopoverStatsDetails {
    let mb = &gui.config.menubar_stats;
    let res = gui.resources.as_ref();
    let ds = gui.deep_sensors.as_ref();
    let hw = gui.hardware_health.as_ref();

    let (cpu_brand, logical_cores, p_cores, e_cores, uptime_secs) = res
        .and_then(|r| r.hardware_spec.as_ref())
        .map(|s| {
            (
                s.cpu_brand.clone(),
                s.logical_cores,
                s.p_cores,
                s.e_cores,
                s.uptime_secs,
            )
        })
        .unwrap_or_default();
    let load_avg = res.map_or([0.0; 3], |r| r.load_avg);
    let cores = res
        .map(|r| PopoverStatsDetails::build_cores(&r.cpu_per_core, &r.cpu_core_clusters))
        .unwrap_or_default();

    let gpus = ds
        .map(|d| {
            d.gpus
                .iter()
                .take(3)
                .map(|g| PopoverGpuCard {
                    name: g.card.clone(),
                    vendor: g.vendor.clone(),
                    busy_percent: g.busy_percent,
                    vram_used_bytes: g.vram_used_bytes,
                    vram_total_bytes: g.vram_total_bytes,
                    temp_c: g.temp_celsius,
                    fan_percent: g.fan_percent,
                    fan_rpm: g.fan_rpm,
                    core_clock_mhz: g.core_clock_mhz,
                    mem_clock_mhz: g.mem_clock_mhz,
                    power_watts: g.power_watts,
                })
                .collect()
        })
        .unwrap_or_default();

    let (npu_label, npu_util_pct, npu_watts) = ds
        .and_then(|d| d.npu.as_ref())
        .filter(|n| n.available)
        .map(|n| {
            let lbl = n
                .model
                .clone()
                .or_else(|| n.vendor.clone())
                .or_else(|| n.driver.clone())
                .unwrap_or_else(|| "NPU".to_string());
            (Some(lbl), n.utilization_percent, n.power_watts)
        })
        .unwrap_or((None, None, None));

    let pressure_level = ds
        .and_then(|d| d.apple_silicon.as_ref())
        .and_then(|a| a.memory_pressure_level.clone());
    let ram = res.and_then(|r| {
        r.memory_composition.map(|mc| PopoverRamDetails {
            active_bytes: mc.active_bytes,
            wired_bytes: mc.wired_bytes,
            compressed_bytes: mc.compressed_bytes,
            cached_bytes: mc.cached_reclaimable_bytes,
            free_bytes: mc.free_bytes,
            swap_used_bytes: mc.swap_used_bytes,
            swap_total_bytes: mc.swap_total_bytes,
            pressure_level: pressure_level.clone(),
            page_ins_per_sec: mc.page_ins_per_sec,
            page_outs_per_sec: mc.page_outs_per_sec,
            swap_ins_per_sec: mc.swap_ins_per_sec,
            swap_outs_per_sec: mc.swap_outs_per_sec,
        })
    });

    let disks = res
        .map(|r| {
            r.disks
                .iter()
                .take(4)
                .map(|d| PopoverDiskVolume {
                    name: d.name.clone(),
                    mount_point: d.mount_point.display().to_string(),
                    total_bytes: d.total_bytes,
                    available_bytes: d.available_bytes,
                    read_bps: d.read_bytes_per_sec,
                    write_bps: d.write_bytes_per_sec,
                })
                .collect()
        })
        .unwrap_or_default();

    let smart_disks = hw
        .map(|h| {
            h.smart_disks
                .iter()
                .take(4)
                .map(|sd| PopoverSmartDisk {
                    device: sd.device.clone(),
                    model: sd.model.clone(),
                    temp_c: sd.temperature_celsius,
                    wear_pct: sd.wear_percent_used,
                    power_on_hours: sd.power_on_hours,
                    tbw: sd.data_units_written_tb,
                    healthy: sd.healthy,
                })
                .collect()
        })
        .unwrap_or_default();

    let network = if res.is_some() || gui.network_context.is_some() || gui.network_usage.is_some() {
        let ctx = gui.network_context.as_deref();
        let wifi = ctx.and_then(|c| c.wifi.iter().find(|w| w.is_connected).or(c.wifi.first()));
        let primary_iface = ctx.and_then(|c| {
            c.interfaces
                .iter()
                .filter(|i| !is_loopback_iface_name(&i.name))
                .find(|i| i.is_up)
                .or_else(|| {
                    c.interfaces
                        .iter()
                        .find(|i| !is_loopback_iface_name(&i.name))
                })
        });
        let interfaces: Vec<PopoverInterfaceEntry> = ctx
            .map(|c| {
                c.interfaces
                    .iter()
                    .filter(|i| !is_loopback_iface_name(&i.name))
                    .take(6)
                    .map(|i| PopoverInterfaceEntry {
                        name: i.name.clone(),
                        ipv4: i.ipv4.clone(),
                        ipv6: i.ipv6.clone(),
                        gateway: i.gateway.clone(),
                        mac_address: i.mac_address.clone(),
                        dns_servers: i.dns_servers.clone(),
                        link_speed_mbps: i.link_speed_mbps,
                        is_up: i.is_up,
                        is_wifi: i.is_wifi,
                        is_virtual: i.is_virtual,
                        rx_bytes: i.rx_bytes,
                        tx_bytes: i.tx_bytes,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let lang = gui.active_lang();
        let dns_encrypted_label = ctx.and_then(|c| {
            c.dns_posture.as_ref().map(|dp| {
                if dp.overall_encrypted {
                    format!(
                        "{} ({})",
                        tr(lang, "network.dns_posture.encrypted"),
                        dp.encrypted_count
                    )
                } else if dp.plaintext_count > 0 {
                    format!(
                        "{} ({})",
                        tr(lang, "network.dns_posture.plaintext"),
                        dp.plaintext_count
                    )
                } else {
                    dp.summary.clone()
                }
            })
        });
        let top_net_procs: Vec<(String, u32, f64)> = gui
            .process_bandwidth
            .as_ref()
            .map(|bw| {
                bw.processes
                    .iter()
                    .filter_map(|p| {
                        let bps = p.rx_bytes_per_sec.saturating_add(p.tx_bytes_per_sec) as f64;
                        (bps > 0.0).then(|| (p.process_name.clone(), p.pid, bps))
                    })
                    .take(5)
                    .collect()
            })
            .filter(|v: &Vec<_>| !v.is_empty())
            .unwrap_or_else(|| {
                res.map(|r| {
                    r.top_processes
                        .iter()
                        .filter_map(|p| {
                            p.network_bytes_per_sec
                                .filter(|&b| b > 0.0)
                                .map(|b| (p.name.clone(), p.pid, b))
                        })
                        .take(5)
                        .collect()
                })
                .unwrap_or_default()
            });
        let public_ip = if gui.public_ip_updated_at.is_some() {
            gui.public_ip.clone()
        } else {
            gui.public_ip
                .clone()
                .or_else(|| ctx.and_then(|c| c.public_ip.clone()))
        };
        let latency_ms = mb
            .show_latency_probe
            .then(|| ctx.and_then(|c| c.latency.as_ref().and_then(|l| l.rtt_ms)))
            .flatten();
        let is_online = mb
            .show_latency_probe
            .then(|| ctx.and_then(|c| c.latency.as_ref().map(|l| l.reachable)))
            .flatten();
        let usage = gui.network_usage.as_ref();
        Some(PopoverNetworkDetails {
            total_rx_bytes: res.map_or(0, |r| r.net_total_rx_bytes),
            total_tx_bytes: res.map_or(0, |r| r.net_total_tx_bytes),
            wifi_ssid: wifi.map(|w| w.ssid.clone()),
            wifi_rssi_dbm: wifi.and_then(|w| w.signal_dbm),
            wifi_security: wifi.and_then(|w| w.security.clone()),
            wifi_channel: wifi.and_then(|w| w.channel.map(|c| c.to_string())),
            iface_name: primary_iface.map(|i| i.name.clone()),
            ipv4: primary_iface.and_then(|i| i.ipv4.clone()),
            ipv6: primary_iface.and_then(|i| i.ipv6.clone()),
            gateway: primary_iface.and_then(|i| i.gateway.clone()),
            link_speed_mbps: primary_iface.and_then(|i| i.link_speed_mbps),
            dns_encrypted_label,
            public_ip,
            public_ip_refreshing: gui.public_ip_refreshing,
            latency_ms,
            is_online,
            interfaces,
            usage_session_rx: usage.map(|u| u.session_rx_bytes),
            usage_session_tx: usage.map(|u| u.session_tx_bytes),
            usage_cumulative_rx: usage.map(|u| u.cumulative_rx_bytes),
            usage_cumulative_tx: usage.map(|u| u.cumulative_tx_bytes),
            usage_since_date: usage.map(|u| u.last_reset_at.format("%Y-%m-%d").to_string()),
            usage_reset_schedule: usage
                .map(|u| u.reset_schedule)
                .unwrap_or(mb.net_reset_schedule),
            show_public_ip: mb.show_public_ip,
            show_latency_probe: mb.show_latency_probe,
            top_net_procs,
        })
    } else {
        None
    };

    let battery = hw.and_then(|h| {
        h.battery.as_ref().map(|b| PopoverBatteryDetails {
            present: b.present,
            percent: b.percent,
            charging: b.charging,
            cycle_count: b.cycle_count,
            max_capacity_percent: b.max_capacity_percent,
            power_watts: b.power_watts,
            adapter_watts: b.adapter_watts,
            time_remaining_mins: b.time_remaining_mins,
            temp_c: b.temp_celsius,
        })
    });

    let fans = ds
        .map(|d| {
            d.fans
                .iter()
                .take(4)
                .map(|f| PopoverFanEntry {
                    label: f.label.clone(),
                    rpm: f.rpm,
                    percent: f.percent,
                })
                .collect()
        })
        .unwrap_or_default();

    let thermals = ds
        .and_then(|d| d.apple_silicon.as_ref())
        .map(|a| {
            a.thermal_zones
                .iter()
                .take(5)
                .map(|t| PopoverThermalEntry {
                    label: t.label.clone(),
                    temp_c: t.celsius,
                })
                .collect()
        })
        .unwrap_or_default();

    let power_rails = ds
        .map(|d| PopoverPowerRails {
            soc_model: d.apple_silicon.as_ref().and_then(|a| a.soc_model.clone()),
            cpu_watts: d.apple_silicon.as_ref().and_then(|a| a.cpu_power_watts),
            gpu_watts: d.apple_silicon.as_ref().and_then(|a| a.gpu_power_watts),
            ane_watts: d.apple_silicon.as_ref().and_then(|a| a.ane_power_watts),
            pkg_watts: d.apple_silicon.as_ref().and_then(|a| a.package_power_watts),
            throttle_state: d.thermal_throttle,
        })
        .unwrap_or_default();

    let sleep_blockers = gui
        .sleep_blockers
        .iter()
        .take(4)
        .map(|sb| PopoverSleepBlocker {
            process_name: sb.process_name.clone(),
            assertion_type: sb.assertion_type.clone(),
            reason: sb.reason.clone(),
        })
        .collect();

    PopoverStatsDetails {
        cpu_brand,
        logical_cores,
        p_cores,
        e_cores,
        uptime_secs,
        load_avg,
        cores,
        gpus,
        npu_label,
        npu_util_pct,
        npu_watts,
        ram,
        disks,
        smart_disks,
        network,
        battery,
        fans,
        thermals,
        power_rails,
        sleep_blockers,
        net_rx_history: tail(&gui.net_rx_history),
        net_tx_history: tail(&gui.net_tx_history),
        temp_unit: mb.temperature_unit,
        speed_unit: mb.network_speed_unit,
        show_week_numbers: mb.show_week_numbers,
        paused: mb.paused,
        world_clocks: mb.world_clocks.clone(),
        top_process_count: if mb.top_process_count >= 8 { 10 } else { 5 },
        proc_sort: gui.popover_proc_sort,
    }
}

/// Compact fingerprint of overlay-visible state used to skip redundant `OverlayHandle::update` calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrayOverlayFingerprint {
    pub hash: u64,
    pub popover_open: bool,
    pub floating_enabled: bool,
    pub screen_clean_active: bool,
}

impl TrayOverlayFingerprint {
    pub fn from_gui(gui: &GuiState) -> Self {
        Self::from_gui_at(gui, chrono::Local::now())
    }

    pub fn from_gui_at(gui: &GuiState, now: chrono::DateTime<chrono::Local>) -> Self {
        let res = gui.resources.as_ref();
        let cpu_percent = res.map_or(0.0f32, |r| r.cpu_total_percent);
        let mem_used_bytes = res.map_or(0u64, |r| r.mem_used_bytes);
        let mem_total_bytes = res.map_or(0u64, |r| r.mem_total_bytes);
        let mem_percent = if mem_total_bytes > 0 {
            ((mem_used_bytes as f64 / mem_total_bytes as f64) * 100.0).clamp(0.0, 100.0) as f32
        } else {
            0.0
        };
        let net_rx_bps = res.map_or(0.0f64, |r| r.net_rx_bytes_per_sec);
        let net_tx_bps = res.map_or(0.0f64, |r| r.net_tx_bytes_per_sec);
        let cpu_temp_c = res.and_then(|r| r.cpu_temp_celsius).or_else(|| {
            gui.deep_sensors
                .as_ref()
                .and_then(|d| d.apple_silicon.as_ref().and_then(|a| a.cpu_temp_celsius))
        });

        let mut h = DefaultHasher::new();
        (gui.active_lang() as u8).hash(&mut h);
        (gui.active_theme() as u8).hash(&mut h);
        gui.ui_font_scale.to_bits().hash(&mut h);
        cpu_percent.to_bits().hash(&mut h);
        mem_percent.to_bits().hash(&mut h);
        net_rx_bps.to_bits().hash(&mut h);
        net_tx_bps.to_bits().hash(&mut h);
        cpu_temp_c.map(f32::to_bits).hash(&mut h);
        gui.config.tray_floating_widget_enabled.hash(&mut h);
        gui.config.menubar_stats.temperature_unit.hash(&mut h);
        gui.config.menubar_stats.network_speed_unit.hash(&mut h);

        if !gui.tray_popover_open {
            // Floating mini-widget only (or both closed): skip health_score(), sensor scans,
            // and popover-only clones.
            resolve_agent_5h_cost_usd_from_gui(gui)
                .to_bits()
                .hash(&mut h);
            return Self {
                hash: h.finish(),
                popover_open: false,
                floating_enabled: gui.config.tray_floating_widget_enabled,
                screen_clean_active: gui.screen_clean_active,
            };
        }

        let nvme_temp_c = gui
            .deep_sensors
            .as_ref()
            .and_then(|d| d.apple_silicon.as_ref().and_then(|a| a.nvme_temp_celsius))
            .or_else(|| {
                gui.hardware_health.as_ref().and_then(|h| {
                    h.smart_disks
                        .iter()
                        .filter_map(|d| d.temperature_celsius)
                        .next()
                })
            });
        let fan_rpm = extract_fan_rpm(gui);
        let health_score = gui.health_score().map(|h| h.score);

        nvme_temp_c.map(f32::to_bits).hash(&mut h);
        fan_rpm.hash(&mut h);
        health_score.hash(&mut h);
        hash_agent_burn_from_gui(gui, &mut h);
        hash_sentinel_prompt_from_gui(gui, &mut h);
        hash_pending_safe_updates_from_gui(gui, &mut h);
        gui.config.menubar_stats.paused.hash(&mut h);
        gui.config.menubar_stats.show_week_numbers.hash(&mut h);
        gui.config.menubar_stats.world_clocks.hash(&mut h);
        gui.config.menubar_stats.show_public_ip.hash(&mut h);
        gui.config.menubar_stats.show_latency_probe.hash(&mut h);
        gui.config.menubar_stats.top_process_count.hash(&mut h);
        gui.config.menubar_stats.net_reset_schedule.hash(&mut h);
        gui.popover_proc_sort.hash(&mut h);
        gui.cpu_history.len().min(MAX_SPARK_POINTS).hash(&mut h);

        {
            (now.hour(), now.minute()).hash(&mut h);
            let hash_tail = |src: &std::collections::VecDeque<f32>, hasher: &mut DefaultHasher| {
                let skip = src.len().saturating_sub(MAX_SPARK_POINTS);
                src.len().min(MAX_SPARK_POINTS).hash(hasher);
                for &v in src.iter().skip(skip) {
                    (v.round() as i32).hash(hasher);
                }
            };
            hash_tail(&gui.cpu_history, &mut h);
            hash_tail(&gui.mem_history, &mut h);
            hash_tail(&gui.net_rx_history, &mut h);
            hash_tail(&gui.net_tx_history, &mut h);
            gui.net_rx_history
                .iter()
                .zip(gui.net_tx_history.iter())
                .rev()
                .take(MAX_SPARK_POINTS)
                .for_each(|(&rx, &tx)| {
                    ((rx + tx).max(0.0).round() as i64).hash(&mut h);
                });
            if let Some(r) = res {
                r.hardware_spec.as_ref().map(|s| s.uptime_secs).hash(&mut h);
                for v in &r.load_avg {
                    (v * 100.0).round().to_bits().hash(&mut h);
                }
                r.cpu_per_core.len().hash(&mut h);
                for &c in &r.cpu_per_core {
                    (c.round() as i32).hash(&mut h);
                }
                r.cpu_core_clusters.hash(&mut h);
                let top_n = normalize_top_process_count(gui.config.menubar_stats.top_process_count);
                for idx in select_top_n_indices(&r.top_processes, top_n, gui.popover_proc_sort) {
                    let p = &r.top_processes[idx];
                    let energy = r
                        .process_energy
                        .iter()
                        .find(|e| e.pid == p.pid)
                        .map(|e| e.power_score);
                    p.pid.hash(&mut h);
                    p.name.hash(&mut h);
                    (p.cpu_percent.round() as i32).hash(&mut h);
                    p.mem_bytes.hash(&mut h);
                    ((p.disk_read_bytes_per_sec + p.disk_write_bytes_per_sec).round() as i64)
                        .hash(&mut h);
                    p.network_bytes_per_sec
                        .map(|v| v.round() as i64)
                        .hash(&mut h);
                    energy.map(|s| s.round() as i32).hash(&mut h);
                }
                for p in r
                    .top_processes
                    .iter()
                    .filter(|p| p.network_bytes_per_sec.is_some_and(|b| b > 0.0))
                    .take(5)
                {
                    (
                        p.pid,
                        &p.name,
                        p.network_bytes_per_sec.map(|v| v.round() as i64),
                    )
                        .hash(&mut h);
                }
            }
            if let Some(hw) = gui.hardware_health.as_ref() {
                let take_len = hw.bluetooth_batteries.len().min(6);
                take_len.hash(&mut h);
                for b in hw.bluetooth_batteries.iter().take(6) {
                    b.name.hash(&mut h);
                    b.battery_percent.hash(&mut h);
                    (b.charging == Some(true)).hash(&mut h);
                }
            } else {
                0usize.hash(&mut h);
            }
            if let Some(e) = res.and_then(|r| {
                r.process_energy.iter().max_by(|a, b| {
                    a.power_score
                        .partial_cmp(&b.power_score)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
            }) {
                e.name.hash(&mut h);
                e.pid.hash(&mut h);
                (e.power_score.round() as i32).hash(&mut h);
            }
            // Hash extended popover tab details so async sensor/hardware/network updates repaint.
            if let Some(r) = res {
                r.memory_composition
                    .map(|mc| {
                        (
                            mc.active_bytes,
                            mc.wired_bytes,
                            mc.compressed_bytes,
                            mc.cached_reclaimable_bytes,
                            mc.free_bytes,
                            mc.swap_used_bytes,
                            mc.swap_total_bytes,
                            mc.page_ins_per_sec.map(|v| v.round() as i64),
                            mc.page_outs_per_sec.map(|v| v.round() as i64),
                            mc.swap_ins_per_sec.map(|v| v.round() as i64),
                            mc.swap_outs_per_sec.map(|v| v.round() as i64),
                        )
                    })
                    .hash(&mut h);
                r.disks.len().min(4).hash(&mut h);
                for d in r.disks.iter().take(4) {
                    d.name.hash(&mut h);
                    d.mount_point.hash(&mut h);
                    d.total_bytes.hash(&mut h);
                    d.available_bytes.hash(&mut h);
                    (d.read_bytes_per_sec.round() as i64).hash(&mut h);
                    (d.write_bytes_per_sec.round() as i64).hash(&mut h);
                }
                (r.net_total_rx_bytes, r.net_total_tx_bytes).hash(&mut h);
            }
            if let Some(bw) = gui.process_bandwidth.as_ref() {
                let mut count = 0usize;
                for p in bw
                    .processes
                    .iter()
                    .filter(|p| p.rx_bytes_per_sec.saturating_add(p.tx_bytes_per_sec) > 0)
                    .take(5)
                {
                    count += 1;
                    (
                        p.pid,
                        &p.process_name,
                        p.rx_bytes_per_sec,
                        p.tx_bytes_per_sec,
                    )
                        .hash(&mut h);
                }
                count.hash(&mut h);
            } else {
                0usize.hash(&mut h);
            }
            if let Some(hw) = gui.hardware_health.as_ref() {
                hw.smart_disks.len().min(4).hash(&mut h);
                for sd in hw.smart_disks.iter().take(4) {
                    sd.device.hash(&mut h);
                    sd.model.hash(&mut h);
                    sd.temperature_celsius
                        .map(|t| t.round() as i32)
                        .hash(&mut h);
                    sd.wear_percent_used.hash(&mut h);
                    sd.power_on_hours.hash(&mut h);
                    sd.data_units_written_tb
                        .map(|v| (v * 10.0).round() as i64)
                        .hash(&mut h);
                    sd.healthy.hash(&mut h);
                }
                if let Some(bat) = hw.battery.as_ref() {
                    (
                        bat.present,
                        bat.percent.map(|p| p.round() as i32),
                        bat.charging,
                        bat.cycle_count,
                        bat.max_capacity_percent.map(|p| p.round() as i32),
                        bat.power_watts.map(|w| (w * 10.0).round() as i32),
                        bat.adapter_watts,
                        bat.time_remaining_mins,
                        bat.temp_celsius.map(|t| t.round() as i32),
                    )
                        .hash(&mut h);
                } else {
                    false.hash(&mut h);
                }
            } else {
                0usize.hash(&mut h);
            }
            if let Some(ds) = gui.deep_sensors.as_ref() {
                ds.gpus.len().min(3).hash(&mut h);
                for g in ds.gpus.iter().take(3) {
                    g.card.hash(&mut h);
                    g.vendor.hash(&mut h);
                    g.busy_percent.map(|p| p.round() as i32).hash(&mut h);
                    g.vram_used_bytes.hash(&mut h);
                    g.vram_total_bytes.hash(&mut h);
                    g.temp_celsius.map(|t| t.round() as i32).hash(&mut h);
                    g.fan_percent.hash(&mut h);
                    g.fan_rpm.hash(&mut h);
                    g.core_clock_mhz.hash(&mut h);
                    g.mem_clock_mhz.hash(&mut h);
                    g.power_watts
                        .map(|w| (w * 10.0).round() as i32)
                        .hash(&mut h);
                }
                if let Some(npu) = ds.npu.as_ref() {
                    (
                        npu.available,
                        npu.model.as_deref(),
                        npu.vendor.as_deref(),
                        npu.driver.as_deref(),
                        npu.utilization_percent.map(|p| p.round() as i32),
                        npu.power_watts.map(|w| (w * 10.0).round() as i32),
                    )
                        .hash(&mut h);
                } else {
                    false.hash(&mut h);
                }
                ds.fans.len().min(4).hash(&mut h);
                for f in ds.fans.iter().take(4) {
                    (&f.label, f.rpm, f.percent.map(|p| p.round() as i32)).hash(&mut h);
                }
                if let Some(a) = ds.apple_silicon.as_ref() {
                    a.soc_model.hash(&mut h);
                    a.thermal_zones.len().min(5).hash(&mut h);
                    for tz in a.thermal_zones.iter().take(5) {
                        (&tz.label, tz.celsius.round() as i32).hash(&mut h);
                    }
                    a.memory_pressure_level.hash(&mut h);
                    a.package_power_watts
                        .map(|w| (w * 10.0).round() as i32)
                        .hash(&mut h);
                    a.cpu_power_watts
                        .map(|w| (w * 10.0).round() as i32)
                        .hash(&mut h);
                    a.gpu_power_watts
                        .map(|w| (w * 10.0).round() as i32)
                        .hash(&mut h);
                    a.ane_power_watts
                        .map(|w| (w * 100.0).round() as i32)
                        .hash(&mut h);
                }
                ds.thermal_throttle.hash(&mut h);
            } else {
                0usize.hash(&mut h);
            }
            gui.public_ip.hash(&mut h);
            gui.public_ip_updated_at.is_some().hash(&mut h);
            gui.public_ip_refreshing.hash(&mut h);
            if let Some(u) = gui.network_usage.as_ref() {
                (
                    u.session_rx_bytes,
                    u.session_tx_bytes,
                    u.cumulative_rx_bytes,
                    u.cumulative_tx_bytes,
                    u.last_reset_at.timestamp(),
                    u.reset_schedule,
                )
                    .hash(&mut h);
            } else {
                false.hash(&mut h);
            }
            if let Some(net) = gui.network_context.as_deref() {
                net.wifi
                    .iter()
                    .find(|w| w.is_connected)
                    .or(net.wifi.first())
                    .map(|w| (&w.ssid, w.signal_dbm, &w.security, w.channel))
                    .hash(&mut h);
                let mut iface_count = 0usize;
                for i in net
                    .interfaces
                    .iter()
                    .filter(|i| !is_loopback_iface_name(&i.name))
                    .take(6)
                {
                    iface_count += 1;
                    (
                        &i.name,
                        &i.ipv4,
                        &i.ipv6,
                        &i.gateway,
                        i.link_speed_mbps,
                        &i.mac_address,
                        i.is_virtual,
                        i.is_up,
                        i.is_wifi,
                        i.rx_bytes,
                        i.tx_bytes,
                        &i.dns_servers,
                    )
                        .hash(&mut h);
                }
                iface_count.hash(&mut h);
                net.public_ip.hash(&mut h);
                net.latency
                    .as_ref()
                    .map(|l| (l.reachable, l.rtt_ms.map(|r| r.round() as i32)))
                    .hash(&mut h);
                net.dns_posture
                    .as_ref()
                    .map(|dp| {
                        (
                            dp.overall_encrypted,
                            dp.encrypted_count,
                            dp.plaintext_count,
                            &dp.summary,
                        )
                    })
                    .hash(&mut h);
            } else {
                0usize.hash(&mut h);
            }
            gui.sleep_blockers.len().min(4).hash(&mut h);
            for sb in gui.sleep_blockers.iter().take(4) {
                (&sb.process_name, &sb.assertion_type, &sb.reason).hash(&mut h);
            }
        }
        Self {
            hash: h.finish(),
            popover_open: gui.tray_popover_open,
            floating_enabled: gui.config.tray_floating_widget_enabled,
            screen_clean_active: gui.screen_clean_active,
        }
    }
}

/// Returns `true` when the overlay fingerprint changed and an overlay state sync is warranted.
pub fn should_sync_overlay(
    last_fingerprint: &mut Option<TrayOverlayFingerprint>,
    next: TrayOverlayFingerprint,
) -> bool {
    if *last_fingerprint == Some(next) {
        return false;
    }
    *last_fingerprint = Some(next);
    true
}

/// Isolated Rune overlay state for the Ambient Tray Live Popover (`< 80ms` warm/cold render).
#[derive(Debug, Clone, Default)]
pub struct TrayPopoverState {
    pub snapshot: TrayPopoverSnapshot,
    pub bridge: Option<OverlayCommandBridge>,
    pub visible: bool,
    pub active_tab: TrayPopoverTab,
    pub calendar_year: i32,
    pub calendar_month: u32,
    pub confirm_reset_usage: bool,
}

impl TrayPopoverState {
    pub fn from_gui(gui: &GuiState) -> Self {
        Self {
            snapshot: TrayPopoverSnapshot::from_gui(gui),
            bridge: None,
            visible: gui.tray_popover_open,
            active_tab: TrayPopoverTab::Overview,
            calendar_year: 0,
            calendar_month: 0,
            confirm_reset_usage: false,
        }
    }

    pub fn with_bridge(mut self, bridge: OverlayCommandBridge) -> Self {
        self.bridge = Some(bridge);
        self
    }

    pub fn apply_snapshot(&mut self, next: TrayPopoverSnapshot, visible: bool) -> bool {
        if self.snapshot == next && self.visible == visible {
            return false;
        }
        self.snapshot = next;
        self.visible = visible;
        true
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply_compact_metrics(
        &mut self,
        lang: Language,
        theme_kind: ThemeKind,
        ui_font_scale: f32,
        cpu_percent: f32,
        mem_percent: f32,
        net_rx_bps: f64,
        net_tx_bps: f64,
        cpu_temp_c: Option<f32>,
        agent_5h_cost_usd: f64,
        visible: bool,
    ) -> bool {
        let s = &mut self.snapshot;
        if self.visible == visible
            && s.lang == lang
            && s.theme_kind == theme_kind
            && s.ui_font_scale.to_bits() == ui_font_scale.to_bits()
            && s.cpu_percent.to_bits() == cpu_percent.to_bits()
            && s.mem_percent.to_bits() == mem_percent.to_bits()
            && s.net_rx_bps.to_bits() == net_rx_bps.to_bits()
            && s.net_tx_bps.to_bits() == net_tx_bps.to_bits()
            && s.cpu_temp_c.map(f32::to_bits) == cpu_temp_c.map(f32::to_bits)
            && s.agent_5h_cost_usd.to_bits() == agent_5h_cost_usd.to_bits()
            && s.floating_widget_enabled == visible
        {
            return false;
        }
        s.lang = lang;
        s.theme_kind = theme_kind;
        s.ui_font_scale = ui_font_scale;
        s.cpu_percent = cpu_percent;
        s.mem_percent = mem_percent;
        s.net_rx_bps = net_rx_bps;
        s.net_tx_bps = net_tx_bps;
        s.cpu_temp_c = cpu_temp_c;
        s.agent_5h_cost_usd = agent_5h_cost_usd;
        s.floating_widget_enabled = visible;
        self.visible = visible;
        true
    }
}

pub fn tray_popover_overlay_options() -> OverlayOptions {
    OverlayOptions {
        placement: Some(OverlayPlacement::Edge {
            edge: ScreenEdge::Top,
            margin: 12.0,
            align: Align::End,
            inset: 16.0,
        }),
        level: OverlayLevel::AboveStatus,
        keys: KeyPolicy::OnDemand,
        input: OverlayInput::All,
        prewarm: true,
        ..Default::default()
    }
}

fn render_sparkline_bars(points: &[f32], max_val: f32, bar_color: Color, track_color: Color) -> El {
    let mut strip = row().w_full().h(20.0).gap(2.0).items_end().a11y_hidden();
    if points.is_empty() {
        return strip.child(el().w_full().h(3.0).radius(1.5).fill(track_color));
    }
    let peak = max_val.max(1.0);
    for &val in points.iter().take(MAX_SPARK_POINTS) {
        let ratio = if val.is_finite() {
            (val / peak).clamp(0.08, 1.0)
        } else {
            0.08
        };
        strip = strip.child(
            el().grow(1.0)
                .min_w(2.0)
                .h((20.0 * ratio).max(2.0))
                .radius(1.5)
                .fill(bar_color),
        );
    }
    strip
}

/// Pure Rune view function for [`TrayPopoverState`].
pub fn view_tray_popover(state: &TrayPopoverState, cx: &mut Cx<TrayPopoverState>) -> El {
    let snap = &state.snapshot;
    let lang = snap.lang;
    let system_dark = cx.system_dark();
    super::tray_poll::record_system_dark(system_dark);
    let theme =
        super::resolve_cached_theme_scaled(snap.theme_kind, system_dark, snap.ui_font_scale);
    let k = &theme.kit;

    let health_label = snap
        .health_score
        .map(|s| {
            tr_fmt(
                lang,
                "tray.popover.health_score",
                &[("score", &s.to_string())],
            )
        })
        .unwrap_or_else(|| tr(lang, "tray.popover.title").to_string());
    let cost_label = tr_fmt(
        lang,
        "tray.popover.agent_5h_cost",
        &[("cost", &format!("${:.2}", snap.agent_5h_cost_usd))],
    );

    let header = row()
        .key("tray-popover-header")
        .w_full()
        .min_w(0.0)
        .flex_wrap()
        .shrink()
        .gap(6.0)
        .center_y()
        .child(
            text(tr(lang, "tray.popover.title"))
                .font(k.ty.ui_medium)
                .color(k.c.text_base)
                .truncate()
                .grow(1.0)
                .min_w(0.0),
        )
        .child(
            Button::new(if snap.details.paused {
                tr(lang, "menubar.action.resume")
            } else {
                tr(lang, "menubar.action.pause")
            })
            .variant(if snap.details.paused {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Ghost
            })
            .control_size(ControlSize::Mini)
            .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                if let Some(b) = &s.bridge {
                    b.send(TrayOverlayAction::ToggleMenuBarPaused);
                }
            })
            .build(k)
            .key("tray-popover-pause-btn"),
        )
        .child(
            Button::new(tr(lang, "menubar.action.settings"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                    if let Some(b) = &s.bridge {
                        b.send(TrayOverlayAction::OpenMenuBarSettings);
                    }
                })
                .build(k)
                .key("tray-popover-settings-btn"),
        )
        .child(
            el().px(7.0)
                .py(2.0)
                .radius(999.0)
                .fill(k.c.success.bg)
                .border(1.0, k.c.success.border)
                .child(
                    text(health_label)
                        .font(k.ty.small_medium)
                        .color(k.c.success.fg),
                ),
        );

    let tab_bar = render_tab_bar(state.active_tab, lang, &theme);
    if state.active_tab != TrayPopoverTab::Overview {
        return col()
            .key("tray-popover-card")
            .role("dialog")
            .label(tr(lang, "tray.popover.title"))
            .w_full()
            .padding(14.0)
            .gap(10.0)
            .radius(k.radius.lg)
            .continuous_corners()
            .fill(k.c.layer_01)
            .border(1.0, k.c.border_muted)
            .child(header)
            .child(tab_bar)
            .child(render_module_tab(state, &theme))
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .flex_wrap()
                    .shrink()
                    .gap(6.0)
                    .child(spacer())
                    .child(
                        Button::new(tr(lang, "tray.popover.open_main_btn"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Mini)
                            .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                                if let Some(b) = &s.bridge {
                                    b.send(TrayOverlayAction::OpenMainWindow);
                                }
                            })
                            .build(k)
                            .key("tray-popover-open-main-btn"),
                    ),
            );
    }

    let net_total_bps = snap.net_rx_bps + snap.net_tx_bps;
    let net_peak = snap.net_history.iter().copied().fold(128.0_f32, f32::max);

    let spark_row = row()
        .key("tray-popover-sparklines")
        .w_full()
        .gap(8.0)
        .child(
            col()
                .key("tray-popover-cpu-card")
                .grow(1.0)
                .min_w(0.0)
                .padding(8.0)
                .gap(4.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .child(
                    row()
                        .w_full()
                        .child(
                            text(tr(lang, "tray.popover.cpu"))
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                        )
                        .child(spacer())
                        .child(
                            text(format!("{:.0}%", snap.cpu_percent))
                                .font(theme.ty_mono_num)
                                .color(k.c.info.fg),
                        ),
                )
                .child(render_sparkline_bars(
                    &snap.cpu_history,
                    100.0,
                    k.c.info.fg,
                    k.c.layer_03,
                )),
        )
        .child(
            col()
                .key("tray-popover-ram-card")
                .grow(1.0)
                .min_w(0.0)
                .padding(8.0)
                .gap(4.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .child(
                    row()
                        .w_full()
                        .child(
                            text(tr(lang, "tray.popover.ram"))
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                        )
                        .child(spacer())
                        .child(
                            text(format!("{:.0}%", snap.mem_percent))
                                .font(theme.ty_mono_num)
                                .color(k.c.warning.fg),
                        ),
                )
                .child(render_sparkline_bars(
                    &snap.mem_history,
                    100.0,
                    k.c.warning.fg,
                    k.c.layer_03,
                )),
        )
        .child(
            col()
                .key("tray-popover-net-card")
                .grow(1.0)
                .min_w(0.0)
                .padding(8.0)
                .gap(4.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .child(
                    row()
                        .w_full()
                        .child(
                            text(tr(lang, "tray.popover.net"))
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                        )
                        .child(spacer())
                        .child(
                            text(snap.details.speed_unit.format_rate(net_total_bps))
                                .font(theme.ty_mono_num)
                                .color(k.c.success.fg)
                                .truncate(),
                        ),
                )
                .child(render_sparkline_bars(
                    &snap.net_history,
                    net_peak,
                    k.c.success.fg,
                    k.c.layer_03,
                )),
        );

    let temp_unit = snap.details.temp_unit;
    let temp_str = match (snap.cpu_temp_c, snap.nvme_temp_c) {
        (Some(c), Some(n)) => format!(
            "CPU {} · NVMe {}",
            temp_unit.format_celsius(c),
            temp_unit.format_celsius(n)
        ),
        (Some(c), None) => format!("CPU {}", temp_unit.format_celsius(c)),
        (None, Some(n)) => format!("NVMe {}", temp_unit.format_celsius(n)),
        (None, None) => "—".to_string(),
    };
    let fan_str = snap
        .fan_rpm
        .map(|rpm| format!("{rpm} RPM"))
        .unwrap_or_else(|| "—".to_string());

    let sensors_strip = row()
        .key("tray-popover-sensors")
        .w_full()
        .min_w(0.0)
        .flex_wrap()
        .px(8.0)
        .py(6.0)
        .gap(8.0)
        .center_y()
        .radius(k.radius.sm)
        .fill(k.c.layer_02)
        .child(
            text(format!("{}: {temp_str}", tr(lang, "tray.popover.temp")))
                .font(k.ty.small)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .grow(1.0)
                .min_w(0.0),
        )
        .child(
            text(format!("{}: {fan_str}", tr(lang, "tray.popover.fan")))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(
            text(cost_label)
                .font(k.ty.small_medium)
                .color(k.c.text_accent)
                .truncate()
                .shrink()
                .min_w(0.0),
        );

    let active_top_n = normalize_top_process_count(snap.details.top_process_count);
    let active_sort = snap.details.proc_sort;
    let hogs_header = row()
        .key("tray-popover-hogs-header")
        .w_full()
        .min_w(0.0)
        .flex_wrap()
        .shrink()
        .gap(4.0)
        .center_y()
        .child(
            text(tr(lang, "tray.popover.top_hogs"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .grow(1.0)
                .min_w(0.0),
        )
        .child(
            Button::new(tr_fmt(lang, "menubar.procs.top_n", &[("n", "5")]))
                .variant(if active_top_n == 5 {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Mini)
                .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                    if let Some(b) = &s.bridge {
                        b.send(TrayOverlayAction::SetTopProcessCount(5));
                    }
                })
                .build(k)
                .key("tray-popover-hogs-top-5"),
        )
        .child(
            Button::new(tr_fmt(lang, "menubar.procs.top_n", &[("n", "10")]))
                .variant(if active_top_n == 10 {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Mini)
                .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                    if let Some(b) = &s.bridge {
                        b.send(TrayOverlayAction::SetTopProcessCount(10));
                    }
                })
                .build(k)
                .key("tray-popover-hogs-top-10"),
        )
        .child(
            Button::new(tr(lang, "menubar.procs.sort_cpu"))
                .variant(if active_sort == PopoverProcSort::Cpu {
                    ButtonVariant::Outline
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Mini)
                .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                    if let Some(b) = &s.bridge {
                        b.send(TrayOverlayAction::SetTopProcessSort(PopoverProcSort::Cpu));
                    }
                })
                .build(k)
                .key("tray-popover-hogs-sort-cpu"),
        )
        .child(
            Button::new(tr(lang, "menubar.procs.sort_ram"))
                .variant(if active_sort == PopoverProcSort::Ram {
                    ButtonVariant::Outline
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Mini)
                .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                    if let Some(b) = &s.bridge {
                        b.send(TrayOverlayAction::SetTopProcessSort(PopoverProcSort::Ram));
                    }
                })
                .build(k)
                .key("tray-popover-hogs-sort-ram"),
        )
        .child(
            Button::new(tr(lang, "menubar.procs.sort_disk"))
                .variant(if active_sort == PopoverProcSort::Disk {
                    ButtonVariant::Outline
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Mini)
                .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                    if let Some(b) = &s.bridge {
                        b.send(TrayOverlayAction::SetTopProcessSort(PopoverProcSort::Disk));
                    }
                })
                .build(k)
                .key("tray-popover-hogs-sort-disk"),
        );

    let mut hogs_col = col()
        .key("tray-popover-hogs")
        .w_full()
        .min_w(0.0)
        .gap(4.0)
        .child(hogs_header);
    if snap.top_hogs.is_empty() {
        hogs_col = hogs_col.child(
            text(tr(lang, "tray.popover.top_hogs_empty"))
                .font(k.ty.small)
                .color(k.c.text_faint),
        );
    } else {
        let mut list = col().w_full().min_w(0.0).gap(4.0);
        for (idx, hog) in snap.top_hogs.iter().take(active_top_n).enumerate() {
            let pid_kill = hog.pid;
            let pid_renice = hog.pid;
            let metric_text = match active_sort {
                PopoverProcSort::Disk => format!(
                    "{} · {:.0}%",
                    snap.details.speed_unit.format_rate(hog.disk_bps),
                    hog.cpu_percent
                ),
                PopoverProcSort::Ram => format!(
                    "{} · {:.0}%",
                    format_bytes_localized(lang, hog.mem_bytes),
                    hog.cpu_percent
                ),
                PopoverProcSort::Cpu => match hog.energy_impact_score {
                    Some(score) => tr_fmt(
                        lang,
                        "gui_m.tray.pwr_chip",
                        &[
                            ("cpu", &format!("{:.0}", hog.cpu_percent)),
                            ("mem", &format_bytes_localized(lang, hog.mem_bytes)),
                            ("score", &format!("{score:.0}")),
                        ],
                    ),
                    None => format!(
                        "{:.0}% · {}",
                        hog.cpu_percent,
                        format_bytes_localized(lang, hog.mem_bytes)
                    ),
                },
            };
            list = list.child(
                row()
                    .key(format!("tray-popover-hog-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .px(8.0)
                    .py(5.0)
                    .gap(6.0)
                    .center_y()
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .child(
                        text(format!("{} ({})", hog.name, hog.pid))
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(
                        text(metric_text)
                            .font(theme.ty_mono_num)
                            .color(k.c.text_muted)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(
                        Button::new(tr(lang, "tray.popover.safe_renice_btn"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Mini)
                            .on_press(move |s: &mut TrayPopoverState, _tx: &mut Tx| {
                                if let Some(b) = &s.bridge {
                                    b.send(TrayOverlayAction::SafeRenice {
                                        pid: pid_renice,
                                        nice: 10,
                                    });
                                }
                            })
                            .build(k)
                            .key(format!("tray-popover-renice-{idx}")),
                    )
                    .child(
                        Button::new(tr(lang, "tray.popover.kill_btn"))
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Mini)
                            .on_press(move |s: &mut TrayPopoverState, _tx: &mut Tx| {
                                if let Some(b) = &s.bridge {
                                    b.send(TrayOverlayAction::KillProcess(pid_kill));
                                }
                            })
                            .build(k)
                            .key(format!("tray-popover-kill-{idx}")),
                    ),
            );
        }
        hogs_col = hogs_col.child(list);
    }

    let actions_row_1 = row()
        .w_full()
        .min_w(0.0)
        .flex_wrap()
        .shrink()
        .gap(6.0)
        .child(
            Button::new(tr(lang, "tray.popover.smart_care_btn"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .icon(&glyphs::SPARKLE)
                .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                    if let Some(b) = &s.bridge {
                        b.send(TrayOverlayAction::SmartCareScan);
                    }
                })
                .build(k)
                .key("tray-popover-smart-care-btn"),
        )
        .child(
            Button::new(tr(lang, "tray.popover.screen_clean_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                    if let Some(b) = &s.bridge {
                        b.send(TrayOverlayAction::StartScreenClean);
                    }
                })
                .build(k)
                .key("tray-popover-screen-clean-btn"),
        );

    let actions_row_2 = row()
        .w_full()
        .min_w(0.0)
        .flex_wrap()
        .shrink()
        .gap(6.0)
        .child(
            Button::new(tr(lang, "tray.popover.floating_toggle"))
                .variant(if snap.floating_widget_enabled {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                    if let Some(b) = &s.bridge {
                        b.send(TrayOverlayAction::ToggleFloatingWidget);
                    }
                })
                .build(k)
                .key("tray-popover-floating-toggle-btn"),
        )
        .child(spacer())
        .child(
            Button::new(tr(lang, "tray.popover.open_main_btn"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                    if let Some(b) = &s.bridge {
                        b.send(TrayOverlayAction::OpenMainWindow);
                    }
                })
                .build(k)
                .key("tray-popover-open-main-btn"),
        );

    let burn = &snap.agent_burn;
    let burn_ratio = (burn.quota_used_pct as f32 / 100.0).clamp(0.0, 1.0);
    let (badge_bg, badge_border, badge_fg, badge_label) = match burn.threshold {
        BurnThreshold::Critical95 => (
            k.c.danger.bg,
            k.c.danger.border,
            k.c.danger.fg,
            tr(lang, "tray.popover.ai_quota_crit95").to_string(),
        ),
        BurnThreshold::Warn80 => (
            k.c.warning.bg,
            k.c.warning.border,
            k.c.warning.fg,
            tr(lang, "tray.popover.ai_quota_warn80").to_string(),
        ),
        BurnThreshold::Normal => (
            k.c.layer_03,
            k.c.border_muted,
            k.c.text_muted,
            format!("{:.0}%", burn.quota_used_pct.min(100.0)),
        ),
    };
    let ai_burn_card = col()
        .key("tray-popover-ai-burn-card")
        .w_full()
        .min_w(0.0)
        .px(8.0)
        .py(6.0)
        .gap(5.0)
        .radius(k.radius.sm)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .flex_wrap()
                .shrink()
                .gap(6.0)
                .center_y()
                .child(
                    text(tr(lang, "tray.popover.ai_burn_title"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    el().key("tray-popover-ai-agents-pill")
                        .px(6.0)
                        .py(1.5)
                        .radius(999.0)
                        .fill(k.c.info.bg)
                        .border(1.0, k.c.info.border)
                        .child(
                            text(tr_fmt(
                                lang,
                                "tray.popover.ai_agents_active",
                                &[("count", &burn.active_agents.to_string())],
                            ))
                            .font(k.ty.small_medium)
                            .color(k.c.info.fg),
                        ),
                )
                .child(
                    el().key("tray-popover-ai-burn-threshold")
                        .px(6.0)
                        .py(1.5)
                        .radius(999.0)
                        .fill(badge_bg)
                        .border(1.0, badge_border)
                        .child(text(badge_label).font(k.ty.small_medium).color(badge_fg)),
                )
                .child(spacer())
                .child(
                    Button::new(tr(lang, "tray.popover.ai_inspect_btn"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                            if let Some(b) = &s.bridge {
                                b.send(TrayOverlayAction::OpenAgentsBurn);
                            }
                        })
                        .build(k)
                        .key("tray-popover-ai-burn-open-btn"),
                ),
        )
        .child(
            text(tr_fmt(
                lang,
                "tray.popover.ai_burn_metrics",
                &[
                    ("usd", &format!("${:.2}", burn.window_usd)),
                    ("quota", &format!("${:.0}", burn.quota_usd)),
                    ("tokens", &format_compact_tokens(burn.window_tokens)),
                ],
            ))
            .key("tray-popover-ai-burn-metrics")
            .font(theme.ty_mono_num)
            .color(k.c.text_muted)
            .wrap()
            .w_full()
            .min_w(0.0),
        )
        .child(
            Progress::new(Some(burn_ratio))
                .build(k)
                .key("tray-popover-ai-burn-gauge"),
        );

    let mut overview_body = col()
        .key("tray-popover-overview-body")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(spark_row)
        .child(sensors_strip);

    if let Some(net) = &snap.details.network {
        let online_state = super::menubar_popover_tabs::network_online_state(
            net,
            snap.net_rx_bps,
            snap.net_tx_bps,
        );
        let (status_dot_color, status_text) = match online_state {
            Some(true) => (k.c.success.fg, tr(lang, "menubar.net.status_online")),
            Some(false) => (k.c.danger.fg, tr(lang, "menubar.net.status_offline")),
            None => (k.c.text_muted, "—"),
        };
        let mut net_strip = row()
            .key("tray-popover-overview-net-strip")
            .w_full()
            .min_w(0.0)
            .flex_wrap()
            .shrink()
            .px(8.0)
            .py(5.0)
            .gap(8.0)
            .center_y()
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .child(
                el().size(6.0, 6.0)
                    .radius(3.0)
                    .fill(status_dot_color)
                    .shrink(),
            )
            .child(
                text(
                    if net.show_latency_probe
                        && let Some(rtt) = net.latency_ms
                    {
                        format!("{status_text} · {:.0} ms", rtt)
                    } else {
                        status_text.to_string()
                    },
                )
                .font(k.ty.small_medium)
                .color(status_dot_color)
                .truncate()
                .shrink()
                .min_w(0.0),
            );
        if let Some(ip4) = &net.ipv4 {
            net_strip = net_strip.child(
                text(ip4.clone())
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            );
        }
        if net.show_public_ip
            && let Some(pub_ip) = &net.public_ip
        {
            net_strip = net_strip.child(
                text(format!("{} {pub_ip}", tr(lang, "menubar.net.public_ip")))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_muted)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            );
        }
        if let (Some(rx), Some(tx)) = (net.usage_cumulative_rx, net.usage_cumulative_tx) {
            net_strip = net_strip.child(
                text(format!(
                    "↓{} · ↑{}",
                    format_bytes_localized(lang, rx),
                    format_bytes_localized(lang, tx)
                ))
                .font(theme.ty_mono_num)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
            );
        }
        overview_body = overview_body.child(net_strip);
    }

    overview_body = overview_body.child(ai_burn_card);

    if let Some(prompt) = &snap.sentinel_remnant_prompt {
        let inspect_app = prompt.app_name.clone();
        let prompt_text = tr_fmt(
            lang,
            "tray.popover.sentinel_trashed",
            &[
                ("app", &prompt.app_name),
                ("count", &prompt.remnant_count.to_string()),
                ("size", &format_bytes_localized(lang, prompt.remnant_bytes)),
            ],
        );
        overview_body = overview_body.child(
            col()
                .key("tray-popover-sentinel-remnant-pill")
                .w_full()
                .min_w(0.0)
                .px(8.0)
                .py(6.0)
                .gap(6.0)
                .radius(k.radius.sm)
                .fill(k.c.warning.bg)
                .border(1.0, k.c.warning.border)
                .child(
                    text(prompt_text)
                        .font(k.ty.small_medium)
                        .color(k.c.warning.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .flex_wrap()
                        .shrink()
                        .gap(6.0)
                        .child(
                            Button::new(tr(lang, "tray.popover.sentinel_inspect_btn"))
                                .variant(ButtonVariant::Submit)
                                .control_size(ControlSize::Mini)
                                .on_press(move |s: &mut TrayPopoverState, _tx: &mut Tx| {
                                    if let Some(b) = &s.bridge {
                                        b.send(TrayOverlayAction::InspectSentinelRemnants(
                                            inspect_app.clone(),
                                        ));
                                    }
                                })
                                .build(k)
                                .key("tray-popover-sentinel-inspect-btn"),
                        )
                        .child(
                            Button::new(tr(lang, "tray.popover.dismiss_btn"))
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Mini)
                                .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                                    if let Some(b) = &s.bridge {
                                        b.send(TrayOverlayAction::DismissSentinelPrompt);
                                    }
                                })
                                .build(k)
                                .key("tray-popover-sentinel-dismiss-btn"),
                        ),
                ),
        );
    }

    if let Some(updates) = &snap.pending_safe_updates
        && updates.count > 0
    {
        let headline = tr_fmt(
            lang,
            "tray.popover.safe_updates_ready",
            &[("count", &updates.count.to_string())],
        );
        let full_label = if updates.sample_names.is_empty() {
            headline
        } else {
            format!("{headline} ({})", updates.sample_names.join(", "))
        };
        overview_body = overview_body.child(
            row()
                .key("tray-popover-safe-updates-pill")
                .w_full()
                .min_w(0.0)
                .flex_wrap()
                .shrink()
                .px(8.0)
                .py(6.0)
                .gap(6.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(k.c.info.bg)
                .border(1.0, k.c.info.border)
                .child(
                    text(full_label)
                        .font(k.ty.small_medium)
                        .color(k.c.info.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    Button::new(tr(lang, "tray.popover.safe_updates_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                            if let Some(b) = &s.bridge {
                                b.send(TrayOverlayAction::OpenAppsUpdates);
                            }
                        })
                        .build(k)
                        .key("tray-popover-safe-updates-btn"),
                ),
        );
    }

    if !snap.bluetooth_batteries.is_empty() || snap.top_energy_hog.is_some() {
        let mut ext_strip = row()
            .key("tray-popover-v14-strip")
            .w_full()
            .min_w(0.0)
            .px(8.0)
            .py(5.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .shrink()
            .radius(k.radius.sm)
            .fill(k.c.layer_02);
        if !snap.bluetooth_batteries.is_empty() {
            let bt_summary: Vec<String> = snap
                .bluetooth_batteries
                .iter()
                .map(|b| {
                    let pct = b
                        .percent
                        .map(|p| format!("{p}%"))
                        .unwrap_or_else(|| "—".to_string());
                    format!("{}: {pct}", b.name)
                })
                .collect();
            ext_strip = ext_strip.child(
                text(format!(
                    "{}: {}",
                    tr(lang, "bluetooth.batteries_title"),
                    bt_summary.join(", ")
                ))
                .key("tray-popover-bluetooth-summary")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .grow(1.0)
                .min_w(0.0),
            );
        }
        if let Some((name, pid, score)) = &snap.top_energy_hog {
            ext_strip = ext_strip.child(
                text(format!(
                    "{}: {name} ({pid}) {}",
                    tr(lang, "energy.title"),
                    tr_fmt(lang, "energy.score", &[("score", &format!("{score:.1}"))])
                ))
                .key("tray-popover-energy-top")
                .font(k.ty.small_medium)
                .color(k.c.text_accent)
                .truncate()
                .shrink()
                .min_w(0.0),
            );
        }
        overview_body = overview_body.child(ext_strip);
    }

    overview_body = overview_body.child(hogs_col);

    col()
        .key("tray-popover-card")
        .role("dialog")
        .label(tr(lang, "tray.popover.title"))
        .w_full()
        .padding(14.0)
        .gap(10.0)
        .radius(k.radius.lg)
        .continuous_corners()
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_muted)
        .child(header)
        .child(tab_bar)
        .child(super::menubar_popover_tabs::scrollable_tab(
            overview_body,
            &theme,
        ))
        .child(actions_row_1)
        .child(actions_row_2)
}

/// Isolated state for the optional Floating Mini-Widget strip (`OverlayPlacement::Edge`,
/// `OverlayInput::All`, `KeyPolicy::None`).
#[derive(Debug, Clone, Default)]
pub struct FloatingMiniWidgetState {
    pub snapshot: TrayPopoverSnapshot,
    pub bridge: Option<OverlayCommandBridge>,
    pub visible: bool,
}

impl FloatingMiniWidgetState {
    pub fn from_gui(gui: &GuiState) -> Self {
        Self {
            snapshot: TrayPopoverSnapshot::from_gui(gui),
            bridge: None,
            visible: gui.config.tray_floating_widget_enabled,
        }
    }

    pub fn with_bridge(mut self, bridge: OverlayCommandBridge) -> Self {
        self.bridge = Some(bridge);
        self
    }

    pub fn apply_snapshot(&mut self, next: TrayPopoverSnapshot, visible: bool) -> bool {
        if self.snapshot == next && self.visible == visible {
            return false;
        }
        self.snapshot = next;
        self.visible = visible;
        true
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply_compact_metrics(
        &mut self,
        lang: Language,
        theme_kind: ThemeKind,
        ui_font_scale: f32,
        cpu_percent: f32,
        mem_percent: f32,
        net_rx_bps: f64,
        net_tx_bps: f64,
        cpu_temp_c: Option<f32>,
        agent_5h_cost_usd: f64,
        visible: bool,
    ) -> bool {
        let s = &mut self.snapshot;
        if self.visible == visible
            && s.lang == lang
            && s.theme_kind == theme_kind
            && s.ui_font_scale.to_bits() == ui_font_scale.to_bits()
            && s.cpu_percent.to_bits() == cpu_percent.to_bits()
            && s.mem_percent.to_bits() == mem_percent.to_bits()
            && s.net_rx_bps.to_bits() == net_rx_bps.to_bits()
            && s.net_tx_bps.to_bits() == net_tx_bps.to_bits()
            && s.cpu_temp_c.map(f32::to_bits) == cpu_temp_c.map(f32::to_bits)
            && s.agent_5h_cost_usd.to_bits() == agent_5h_cost_usd.to_bits()
            && s.floating_widget_enabled == visible
        {
            return false;
        }
        s.lang = lang;
        s.theme_kind = theme_kind;
        s.ui_font_scale = ui_font_scale;
        s.cpu_percent = cpu_percent;
        s.mem_percent = mem_percent;
        s.net_rx_bps = net_rx_bps;
        s.net_tx_bps = net_tx_bps;
        s.cpu_temp_c = cpu_temp_c;
        s.agent_5h_cost_usd = agent_5h_cost_usd;
        s.floating_widget_enabled = visible;
        self.visible = visible;
        true
    }
}

pub fn floating_mini_widget_overlay_options() -> OverlayOptions {
    OverlayOptions {
        placement: Some(OverlayPlacement::Edge {
            edge: ScreenEdge::Top,
            margin: 12.0,
            align: Align::End,
            inset: 12.0,
        }),
        level: OverlayLevel::Status,
        keys: KeyPolicy::None,
        input: OverlayInput::All,
        prewarm: true,
        ..Default::default()
    }
}

/// Pure Rune view function for [`FloatingMiniWidgetState`].
pub fn view_floating_mini_widget(
    state: &FloatingMiniWidgetState,
    cx: &mut Cx<FloatingMiniWidgetState>,
) -> El {
    let snap = &state.snapshot;
    let lang = snap.lang;
    let system_dark = cx.system_dark();
    super::tray_poll::record_system_dark(system_dark);
    let theme =
        super::resolve_cached_theme_scaled(snap.theme_kind, system_dark, snap.ui_font_scale);
    let k = &theme.kit;

    let rx_str = snap.details.speed_unit.format_rate(snap.net_rx_bps);
    let tx_str = snap.details.speed_unit.format_rate(snap.net_tx_bps);
    let strip = tr_fmt(
        lang,
        "tray.floating.strip_fmt",
        &[
            ("cpu", &format!("{:.0}", snap.cpu_percent)),
            ("ram", &format!("{:.0}", snap.mem_percent)),
            ("rx", &rx_str),
            ("tx", &tx_str),
        ],
    );
    let temp_badge = snap
        .cpu_temp_c
        .map(|t| snap.details.temp_unit.format_celsius(t))
        .unwrap_or_else(|| format!("${:.2}", snap.agent_5h_cost_usd));

    row()
        .key("tray-floating-mini-strip")
        .role("button")
        .label(tr(lang, "tray.floating.click_hint"))
        .hit()
        .px(12.0)
        .py(8.0)
        .gap(8.0)
        .center_y()
        .radius(999.0)
        .continuous_corners()
        .fill(k.c.layer_01.alpha(0.95))
        .border(1.0, k.c.border_muted)
        .hover_fill(k.c.layer_02)
        .on_press(|s: &mut FloatingMiniWidgetState, _tx: &mut Tx| {
            if let Some(b) = &s.bridge {
                b.send(TrayOverlayAction::OpenPopoverFromMiniWidget);
            }
        })
        .child(el().size(7.0, 7.0).radius(3.5).fill(k.c.success.fg))
        .child(
            text(strip)
                .font(theme.ty_mono_num)
                .color(k.c.text_base)
                .truncate(),
        )
        .child(
            text(temp_badge)
                .font(k.ty.small_medium)
                .color(k.c.text_accent),
        )
}

/// Completion/cancellation outcome for the 15-second Screen Cleaning Mode lock overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScreenCleanExitReason {
    Completed,
    Cancelled,
}

/// Isolated Rune overlay state and deterministic state machine for 15s Screen Cleaning Mode.
#[derive(Debug, Clone)]
pub struct ScreenCleanState {
    pub active: bool,
    pub total_secs: f32,
    pub remaining_secs: f32,
    pub esc_held_secs: f32,
    pub esc_is_down: bool,
    pub last_esc_tap_ms: Option<u64>,
    pub lang: Language,
    pub theme_kind: ThemeKind,
    pub unlocked_reason: Option<ScreenCleanExitReason>,
    pub bridge: Option<OverlayCommandBridge>,
    pub last_poll_clock: Option<f64>,
    pub last_esc_clock: Option<f64>,
    pub esc_event_since_poll: bool,
    pub needs_focus: bool,
}

impl Default for ScreenCleanState {
    fn default() -> Self {
        Self {
            active: false,
            total_secs: SCREEN_CLEAN_DURATION_SECS,
            remaining_secs: SCREEN_CLEAN_DURATION_SECS,
            esc_held_secs: 0.0,
            esc_is_down: false,
            last_esc_tap_ms: None,
            lang: Language::En,
            theme_kind: ThemeKind::Adaptive,
            unlocked_reason: None,
            bridge: None,
            last_poll_clock: None,
            last_esc_clock: None,
            esc_event_since_poll: false,
            needs_focus: false,
        }
    }
}

impl ScreenCleanState {
    pub fn with_bridge(mut self, bridge: OverlayCommandBridge) -> Self {
        self.bridge = Some(bridge);
        self
    }

    pub fn start(&mut self, lang: Language, theme_kind: ThemeKind) {
        self.active = true;
        self.total_secs = SCREEN_CLEAN_DURATION_SECS;
        self.remaining_secs = SCREEN_CLEAN_DURATION_SECS;
        self.esc_held_secs = 0.0;
        self.esc_is_down = false;
        self.last_esc_tap_ms = None;
        self.lang = lang;
        self.theme_kind = theme_kind;
        self.unlocked_reason = None;
        self.last_poll_clock = None;
        self.last_esc_clock = None;
        self.esc_event_since_poll = false;
        self.needs_focus = true;
    }

    /// Advances the countdown and Hold-`Esc` timer by `dt_secs`. Returns `Some(reason)` when the
    /// lock curtain completes or unlocks early via Hold-`Esc` (`>= 1.2s`).
    pub fn tick(&mut self, dt_secs: f32) -> Option<ScreenCleanExitReason> {
        if !self.active {
            return self.unlocked_reason;
        }
        let dt = if dt_secs.is_finite() {
            dt_secs.max(0.0)
        } else {
            0.0
        };
        if self.esc_is_down {
            self.esc_held_secs += dt;
            if self.esc_held_secs >= SCREEN_CLEAN_HOLD_ESC_SECS {
                self.active = false;
                self.unlocked_reason = Some(ScreenCleanExitReason::Cancelled);
                return self.unlocked_reason;
            }
        }
        self.remaining_secs = (self.remaining_secs - dt).max(0.0);
        if self.remaining_secs <= 0.0 {
            self.active = false;
            self.unlocked_reason = Some(ScreenCleanExitReason::Completed);
            return self.unlocked_reason;
        }
        None
    }

    /// Handles an `Esc` key press (both initial tap for Double-`Esc` cancel and repeat for Hold-`Esc`).
    pub fn on_esc_press(&mut self, now_ms: u64, is_repeat: bool) -> Option<ScreenCleanExitReason> {
        if !self.active {
            return self.unlocked_reason;
        }
        self.esc_is_down = true;
        self.esc_event_since_poll = true;
        if !is_repeat {
            if let Some(prev_ms) = self.last_esc_tap_ms
                && now_ms.saturating_sub(prev_ms) <= SCREEN_CLEAN_DOUBLE_ESC_WINDOW_MS
            {
                self.active = false;
                self.unlocked_reason = Some(ScreenCleanExitReason::Cancelled);
                return self.unlocked_reason;
            }
            self.last_esc_tap_ms = Some(now_ms);
        }
        None
    }

    pub fn on_esc_release(&mut self) {
        self.esc_is_down = false;
        self.esc_held_secs = 0.0;
        self.last_esc_clock = None;
        self.esc_event_since_poll = false;
    }
}

pub fn screen_clean_overlay_options() -> OverlayOptions {
    OverlayOptions {
        placement: Some(OverlayPlacement::FullScreen),
        level: OverlayLevel::AboveOverlays,
        keys: KeyPolicy::Exclusive,
        input: OverlayInput::All,
        prewarm: false,
        ..Default::default()
    }
}

pub fn handle_screen_clean_key(s: &mut ScreenCleanState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if !s.active {
        return false;
    }
    if ev.key == Key::Escape {
        if let Some(reason) = s.on_esc_press(now_epoch_ms(), tx.key_repeat()) {
            let cancelled = reason == ScreenCleanExitReason::Cancelled;
            if let Some(b) = &s.bridge {
                b.send(TrayOverlayAction::ExitScreenClean { cancelled });
            }
        }
        return true;
    }
    // Capture all other keystrokes while cleaning screen/keyboard!
    true
}

pub fn poll_screen_clean(s: &mut ScreenCleanState, elapsed_secs: f64, tx: &mut Tx) -> bool {
    if !s.active {
        tx.cancel_wake(WAKE_SCREEN_CLEAN);
        return false;
    }
    if s.needs_focus {
        s.needs_focus = false;
        tx.focus("screen-clean-curtain", false);
    }
    // Rune passes monotonic runtime uptime as `elapsed_secs`; derive per-poll delta.
    let dt_secs = if elapsed_secs.is_finite() {
        let dt = match s.last_poll_clock {
            Some(prev) => (elapsed_secs - prev).clamp(0.0, 0.5) as f32,
            None => 0.0,
        };
        s.last_poll_clock = Some(elapsed_secs);
        dt
    } else {
        0.0
    };
    // Watchdog in case a KeyUp event for Esc was missed by the overlay windowing layer:
    // if Esc appears held but no press/repeat arrived within 0.75s, clear the latch before 1.2s unlock.
    if s.esc_is_down && elapsed_secs.is_finite() {
        if s.esc_event_since_poll {
            s.esc_event_since_poll = false;
            s.last_esc_clock = Some(elapsed_secs);
        } else if let Some(last_esc) = s.last_esc_clock {
            if elapsed_secs - last_esc >= 0.75 {
                s.on_esc_release();
            }
        } else {
            s.last_esc_clock = Some(elapsed_secs);
        }
    }
    if let Some(reason) = s.tick(dt_secs) {
        let cancelled = reason == ScreenCleanExitReason::Cancelled;
        if let Some(b) = &s.bridge {
            b.send(TrayOverlayAction::ExitScreenClean { cancelled });
        }
        tx.cancel_wake(WAKE_SCREEN_CLEAN);
        return true;
    }
    tx.wake_after_key(WAKE_SCREEN_CLEAN, Duration::from_millis(100));
    true
}

/// Pure Rune view function for [`ScreenCleanState`].
pub fn view_screen_clean(state: &ScreenCleanState, cx: &mut Cx<ScreenCleanState>) -> El {
    let lang = state.lang;
    let system_dark = cx.system_dark();
    super::tray_poll::record_system_dark(system_dark);
    let theme = super::resolve_cached_theme(state.theme_kind, system_dark);
    let k = &theme.kit;

    let secs_left = state.remaining_secs.ceil().max(0.0) as u64;
    let progress = if state.total_secs > 0.0 {
        (1.0 - (state.remaining_secs / state.total_secs)).clamp(0.0, 1.0)
    } else {
        1.0
    };
    let hold_pct = ((state.esc_held_secs / SCREEN_CLEAN_HOLD_ESC_SECS) * 100.0).clamp(0.0, 100.0);

    let mut card = col()
        .key("screen-clean-card")
        .role("dialog")
        .label(tr(lang, "screen_clean.title"))
        .w(480.0)
        .max_w(520.0)
        .padding(28.0)
        .gap(14.0)
        .radius(k.radius.xl)
        .continuous_corners()
        .fill(k.c.layer_01)
        .border(1.5, k.c.border_muted)
        .child(
            text(tr(lang, "screen_clean.title"))
                .font(theme.ty_section)
                .color(k.c.text_base),
        )
        .child(
            text(tr_fmt(
                lang,
                "screen_clean.countdown",
                &[("secs", &secs_left.to_string())],
            ))
            .font(k.ty.ui_medium)
            .color(k.c.info.fg)
            .wrap()
            .w_full(),
        )
        .child(
            Progress::new(Some(progress))
                .show_value()
                .build(k)
                .key("screen-clean-countdown-bar"),
        )
        .child(
            text(tr(lang, "screen_clean.locked_notice"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            text(tr(lang, "screen_clean.cancel_hint"))
                .font(k.ty.small_medium)
                .color(k.c.warning.fg)
                .wrap()
                .w_full(),
        );

    if state.esc_held_secs > 0.01 {
        card = card.child(
            text(tr_fmt(
                lang,
                "screen_clean.unlock_progress",
                &[("pct", &format!("{hold_pct:.0}"))],
            ))
            .key("screen-clean-hold-esc-label")
            .font(k.ty.small_medium)
            .color(k.c.success.fg),
        );
    }

    el().key("screen-clean-curtain")
        .w_full()
        .h_full()
        .fill(Color::BLACK.alpha(0.92))
        .center()
        .focusable(true)
        .on_physical_input(
            |s: &mut ScreenCleanState, ev: &PhysicalInput, _tx: &mut Tx| match ev {
                PhysicalInput::Key {
                    key: PhysicalKeyCode::Escape,
                    pressed: false,
                    ..
                }
                | PhysicalInput::FocusLost => {
                    s.on_esc_release();
                    false
                }
                _ => false,
            },
        )
        .on_focus_lost(|s: &mut ScreenCleanState, _tx: &mut Tx| {
            s.on_esc_release();
        })
        .on_key_up(|s: &mut ScreenCleanState, ev: &KeyEvent, _tx: &mut Tx| {
            if ev.key == Key::Escape {
                s.on_esc_release();
                true
            } else {
                false
            }
        })
        .child(card)
}

/// Container holding prewarmed Rune overlay handles and fingerprint cache inside [`RuneAppState`].
#[derive(Default)]
pub struct TrayOverlays {
    pub popover: Option<OverlayHandle<TrayPopoverState>>,
    pub floating: Option<OverlayHandle<FloatingMiniWidgetState>>,
    pub screen_clean: Option<OverlayHandle<ScreenCleanState>>,
    pub last_overlay_fingerprint: Option<TrayOverlayFingerprint>,
    pub last_menubar_icon_fp: Option<u64>,
    pub last_menubar_dark_bar: Option<bool>,
    pub last_menubar_extra_poll: Option<Instant>,
    pub last_overlay_poll: Option<Instant>,
    pub last_highlighted: Option<bool>,
    pub menubar_icon_is_custom: bool,
    pub daemon_pubsub_active: bool,
    pub daemon_pubsub_cancel: Option<tokio_util::sync::CancellationToken>,
}

impl TrayOverlays {
    /// Returns `true` when any overlay is currently active or just transitioned to closed and needs
    /// one final sync to hide/update native overlay handles.
    pub fn should_sync_in_poll(&self, gui: &GuiState) -> bool {
        gui.tray_popover_open
            || gui.config.tray_floating_widget_enabled
            || gui.screen_clean_active
            || self.last_overlay_fingerprint.is_some_and(|prev| {
                prev.popover_open || prev.floating_enabled || prev.screen_clean_active
            })
    }

    pub fn ensure_prewarmed(&mut self, app_handle: &AppHandle<RuneAppState>, gui: &GuiState) {
        if self.popover.is_none() {
            let init_state = TrayPopoverState::from_gui(gui)
                .with_bridge(OverlayCommandBridge::from_app_handle(app_handle.clone()));
            let handle = app_handle.overlay(move || {
                let spec =
                    OverlaySpec::new("broomie-tray-popover", (420.0, 560.0), view_tray_popover)
                        .options(tray_popover_overlay_options())
                        .fit_content_height()
                        .max_size((440.0, 740.0))
                        .on_key(|s: &mut TrayPopoverState, ev: &KeyEvent, _tx: &mut Tx| {
                            if ev.key == Key::Escape {
                                if let Some(b) = &s.bridge {
                                    b.send(TrayOverlayAction::HidePopover);
                                }
                                return true;
                            }
                            false
                        });
                (spec, init_state)
            });
            self.popover = Some(handle);
        }

        if self.floating.is_none() {
            let init_state = FloatingMiniWidgetState::from_gui(gui)
                .with_bridge(OverlayCommandBridge::from_app_handle(app_handle.clone()));
            let show_now = init_state.visible;
            let handle = app_handle.overlay(move || {
                let spec = OverlaySpec::new(
                    "broomie-floating-mini",
                    (320.0, 40.0),
                    view_floating_mini_widget,
                )
                .options(floating_mini_widget_overlay_options())
                .sizing(rune::ContentSizing::Fit)
                .max_size((480.0, 56.0));
                (spec, init_state)
            });
            if show_now {
                handle.show();
            }
            self.floating = Some(handle);
        }

        if self.screen_clean.is_none() {
            let init_state = ScreenCleanState::default()
                .with_bridge(OverlayCommandBridge::from_app_handle(app_handle.clone()));
            let handle = app_handle.overlay(move || {
                let spec =
                    OverlaySpec::new("broomie-screen-clean", (1280.0, 800.0), view_screen_clean)
                        .options(screen_clean_overlay_options())
                        .on_key(handle_screen_clean_key)
                        .poll(poll_screen_clean);
                (spec, init_state)
            });
            self.screen_clean = Some(handle);
        }
    }

    /// Syncs overlay state only when [`TrayOverlayFingerprint`] changes, keeping idle CPU `< 1%`.
    pub fn sync_from_gui(&mut self, gui: &GuiState) -> bool {
        if !gui.tray_popover_open
            && !gui.config.tray_floating_widget_enabled
            && self.last_overlay_fingerprint.is_some_and(|prev| {
                !prev.popover_open
                    && !prev.floating_enabled
                    && prev.screen_clean_active == gui.screen_clean_active
            })
        {
            return false;
        }
        let next_fp = TrayOverlayFingerprint::from_gui(gui);
        if !should_sync_overlay(&mut self.last_overlay_fingerprint, next_fp) {
            return false;
        }
        let popover_visible = gui.tray_popover_open;
        let floating_visible = gui.config.tray_floating_widget_enabled;
        let sync_floating_compact = |flt: &OverlayHandle<FloatingMiniWidgetState>,
                                     gui: &GuiState| {
            let lang = gui.active_lang();
            let theme_kind = gui.active_theme();
            let ui_font_scale = gui.ui_font_scale;
            let res = gui.resources.as_ref();
            let cpu_percent = res.map_or(0.0, |r| r.cpu_total_percent);
            let mem_used_bytes = res.map_or(0, |r| r.mem_used_bytes);
            let mem_total_bytes = res.map_or(0, |r| r.mem_total_bytes);
            let mem_percent = if mem_total_bytes > 0 {
                ((mem_used_bytes as f64 / mem_total_bytes as f64) * 100.0).clamp(0.0, 100.0) as f32
            } else {
                0.0
            };
            let net_rx_bps = res.map_or(0.0, |r| r.net_rx_bytes_per_sec);
            let net_tx_bps = res.map_or(0.0, |r| r.net_tx_bytes_per_sec);
            let cpu_temp_c = res.and_then(|r| r.cpu_temp_celsius).or_else(|| {
                gui.deep_sensors
                    .as_ref()
                    .and_then(|d| d.apple_silicon.as_ref().and_then(|a| a.cpu_temp_celsius))
            });
            let agent_5h_cost_usd = resolve_agent_5h_cost_usd_from_gui(gui);
            let temp_unit = gui.config.menubar_stats.temperature_unit;
            let speed_unit = gui.config.menubar_stats.network_speed_unit;
            flt.update_if(move |s, _tx| {
                let units_changed = s.snapshot.details.temp_unit != temp_unit
                    || s.snapshot.details.speed_unit != speed_unit;
                s.snapshot.details.temp_unit = temp_unit;
                s.snapshot.details.speed_unit = speed_unit;
                let metrics_changed = s.apply_compact_metrics(
                    lang,
                    theme_kind,
                    ui_font_scale,
                    cpu_percent,
                    mem_percent,
                    net_rx_bps,
                    net_tx_bps,
                    cpu_temp_c,
                    agent_5h_cost_usd,
                    true,
                );
                units_changed || metrics_changed
            });
            flt.show();
        };
        if popover_visible {
            let snap = TrayPopoverSnapshot::from_gui(gui);
            if let Some(flt) = &self.floating {
                if floating_visible {
                    sync_floating_compact(flt, gui);
                } else {
                    flt.update_if(|s, _tx| {
                        if !s.visible {
                            return false;
                        }
                        s.visible = false;
                        true
                    });
                    flt.hide();
                }
            }
            if let Some(pop) = &self.popover {
                pop.update_if(move |s, _tx| s.apply_snapshot(snap, true));
            }
        } else {
            if let Some(pop) = &self.popover {
                pop.update_if(|s, _tx| {
                    if !s.visible && !s.confirm_reset_usage {
                        return false;
                    }
                    s.visible = false;
                    s.confirm_reset_usage = false;
                    true
                });
            }
            if let Some(flt) = &self.floating {
                if floating_visible {
                    sync_floating_compact(flt, gui);
                } else {
                    flt.update_if(|s, _tx| {
                        if !s.visible {
                            return false;
                        }
                        s.visible = false;
                        true
                    });
                    flt.hide();
                }
            }
        }
        true
    }

    pub fn show_popover(&mut self, gui: &mut GuiState) {
        gui.tray_popover_open = true;
        let snap = TrayPopoverSnapshot::from_gui(gui);
        if let Some(pop) = &self.popover {
            pop.update_if(move |s, _tx| s.apply_snapshot(snap, true));
            pop.show();
            pop.request_keys();
        }
        self.last_overlay_fingerprint = Some(TrayOverlayFingerprint::from_gui(gui));
    }

    pub fn hide_popover(&mut self, gui: &mut GuiState) {
        gui.tray_popover_open = false;
        if let Some(pop) = &self.popover {
            pop.update_if(|s, _tx| {
                if !s.visible && !s.confirm_reset_usage {
                    return false;
                }
                s.visible = false;
                s.confirm_reset_usage = false;
                true
            });
            pop.hide();
        }
        self.last_overlay_fingerprint = Some(TrayOverlayFingerprint::from_gui(gui));
    }

    pub fn toggle_popover(&mut self, gui: &mut GuiState) {
        if gui.tray_popover_open {
            self.hide_popover(gui);
        } else {
            self.show_popover(gui);
        }
    }

    pub fn start_screen_clean(&mut self, gui: &mut GuiState) {
        self.hide_popover(gui);
        gui.screen_clean_active = true;
        let lang = gui.active_lang();
        let theme = gui.active_theme();
        if let Some(sc) = &self.screen_clean {
            sc.update(move |s, tx| {
                s.start(lang, theme);
                tx.focus("screen-clean-curtain", false);
                tx.wake_after_key(WAKE_SCREEN_CLEAN, Duration::from_millis(100));
            });
            sc.show();
            sc.request_keys();
        }
        self.last_overlay_fingerprint = Some(TrayOverlayFingerprint::from_gui(gui));
    }

    pub fn stop_screen_clean(&mut self, gui: &mut GuiState) {
        gui.screen_clean_active = false;
        if let Some(sc) = &self.screen_clean {
            sc.release_keys();
            sc.update(|s, tx| {
                s.active = false;
                tx.cancel_wake(WAKE_SCREEN_CLEAN);
            });
            sc.hide();
        }
        self.last_overlay_fingerprint = Some(TrayOverlayFingerprint::from_gui(gui));
    }

    pub fn close_all(&mut self, gui: &mut GuiState) {
        self.stop_screen_clean(gui);
        self.hide_popover(gui);
        if let Some(pop) = &self.popover {
            pop.close();
        }
        if let Some(flt) = &self.floating {
            flt.update_if(|s, _tx| {
                if !s.visible {
                    return false;
                }
                s.visible = false;
                true
            });
            flt.close();
        }
        if let Some(sc) = &self.screen_clean {
            sc.close();
        }
        self.last_overlay_fingerprint = None;
    }
}

#[cfg(test)]
mod tests {
    use broomie_core::events::NetworkContextSnapshot;
    use broomie_core::monitor::{
        BandwidthCaptureMode, DeepSensorsSnapshot, DiskSmartHealth, GpuDeviceTelemetry,
        HardwareHealthSnapshot, ProcessBandwidthEntry, ProcessBandwidthSnapshot, ResourceSnapshot,
        SleepBlockerEntry, ThermalThrottleState, WifiConnectionObservation,
    };
    use broomie_core::platform::PlatformProfile;
    use broomie_core::{BroomieConfig, NetworkSpeedUnit, TemperatureUnit};
    use chrono::Utc;
    use rune::{Env, Runtime};

    use super::{
        FloatingMiniWidgetState, TrayOverlayFingerprint, TrayPopoverSnapshot,
        view_floating_mini_widget,
    };
    use crate::state::GuiState;

    #[test]
    fn fingerprint_tracks_extended_details_and_bandwidth_populates_top_net_procs() {
        let mut gui = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        gui.tray_popover_open = true;
        gui.resources = Some(ResourceSnapshot {
            captured_at: Utc::now(),
            cpu_total_percent: 0.0,
            cpu_per_core: Vec::new(),
            load_avg: [0.0; 3],
            mem_total_bytes: 0,
            mem_used_bytes: 0,
            mem_available_bytes: 0,
            swap_total_bytes: 0,
            swap_used_bytes: 0,
            net_rx_bytes_per_sec: 0.0,
            net_tx_bytes_per_sec: 0.0,
            net_total_rx_bytes: 0,
            net_total_tx_bytes: 0,
            disks: Vec::new(),
            top_processes: Vec::new(),
            cpu_temp_celsius: None,
            gpu_temp_celsius: None,
            gpu_usage_percent: None,
            process_energy: Vec::new(),
            memory_composition: None,
            cpu_core_clusters: Vec::new(),
            hardware_spec: None,
        });

        let base_fp = TrayOverlayFingerprint::from_gui(&gui);

        gui.hardware_health = Some(HardwareHealthSnapshot {
            battery: None,
            smart_disks: vec![DiskSmartHealth {
                device: "nvme0".to_string(),
                model: None,
                wear_percent_used: None,
                temperature_celsius: None,
                power_on_hours: Some(1234),
                data_units_written_tb: Some(12.5),
                healthy: Some(true),
                detail: String::new(),
            }],
            bluetooth_batteries: Vec::new(),
        });
        let hw_fp = TrayOverlayFingerprint::from_gui(&gui);
        assert_ne!(base_fp, hw_fp);

        gui.deep_sensors = Some(DeepSensorsSnapshot {
            captured_at: Utc::now(),
            platform: "linux".to_string(),
            apple_silicon: None,
            linux_psi: None,
            gpus: vec![GpuDeviceTelemetry {
                card: "card0".to_string(),
                busy_percent: Some(55.0),
                ..GpuDeviceTelemetry::default()
            }],
            process_gpu_usage: Vec::new(),
            npu: None,
            notes: Vec::new(),
            fans: Vec::new(),
            thermal_throttle: ThermalThrottleState::Nominal,
            fanless_hint: false,
        });
        let ds_fp = TrayOverlayFingerprint::from_gui(&gui);
        assert_ne!(hw_fp, ds_fp);

        gui.network_context = Some(Box::new(NetworkContextSnapshot {
            wifi: vec![WifiConnectionObservation {
                ssid: "StudioWiFi".to_string(),
                signal_dbm: Some(-52),
                is_connected: true,
                ..WifiConnectionObservation::default()
            }],
            lan_neighbors: Vec::new(),
            interfaces: Vec::new(),
            dns_posture: None,
            tailscale_exposures: Vec::new(),
            public_ip: None,
            public_ip_updated_at: None,
            latency: None,
            sampled_at: Utc::now(),
        }));
        let net_fp = TrayOverlayFingerprint::from_gui(&gui);
        assert_ne!(ds_fp, net_fp);

        gui.sleep_blockers.push(SleepBlockerEntry {
            pid: Some(777),
            process_name: "caffeinate".to_string(),
            assertion_type: "PreventUserIdleSystemSleep".to_string(),
            reason: "build".to_string(),
            duration_secs: None,
        });
        let sb_fp = TrayOverlayFingerprint::from_gui(&gui);
        assert_ne!(net_fp, sb_fp);

        gui.process_bandwidth = Some(ProcessBandwidthSnapshot {
            captured_at: Utc::now(),
            capture_mode: BandwidthCaptureMode::KernelZeroDriver,
            fallback_note: None,
            total_rx_bytes_per_sec: 2048,
            total_tx_bytes_per_sec: 512,
            processes: vec![ProcessBandwidthEntry {
                pid: 9001,
                process_name: "curl".to_string(),
                rx_bytes_total: 4096,
                tx_bytes_total: 1024,
                rx_bytes_per_sec: 2048,
                tx_bytes_per_sec: 512,
                active_sockets: 1,
                top_hosts: Vec::new(),
            }],
            top_remote_hosts: Vec::new(),
        });
        let bw_fp = TrayOverlayFingerprint::from_gui(&gui);
        assert_ne!(sb_fp, bw_fp);

        let snap = TrayPopoverSnapshot::from_gui(&gui);
        let net = snap.details.network.expect("network details");
        assert_eq!(net.top_net_procs.len(), 1);
        assert_eq!(net.top_net_procs[0].0, "curl");
        assert_eq!(net.top_net_procs[0].1, 9001);
        assert!((net.top_net_procs[0].2 - 2560.0).abs() < 0.01);
        assert_eq!(snap.details.sleep_blockers.len(), 1);
    }

    #[test]
    fn floating_mini_widget_honors_temp_and_speed_units() {
        let mut gui = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        gui.config.menubar_stats.temperature_unit = TemperatureUnit::Fahrenheit;
        gui.config.menubar_stats.network_speed_unit = NetworkSpeedUnit::BitsPerSec;
        gui.resources = Some(ResourceSnapshot {
            captured_at: Utc::now(),
            cpu_total_percent: 0.0,
            cpu_per_core: Vec::new(),
            load_avg: [0.0; 3],
            mem_total_bytes: 0,
            mem_used_bytes: 0,
            mem_available_bytes: 0,
            swap_total_bytes: 0,
            swap_used_bytes: 0,
            net_rx_bytes_per_sec: 125_000.0,
            net_tx_bytes_per_sec: 0.0,
            net_total_rx_bytes: 0,
            net_total_tx_bytes: 0,
            disks: Vec::new(),
            top_processes: Vec::new(),
            cpu_temp_celsius: Some(100.0),
            gpu_temp_celsius: None,
            gpu_usage_percent: None,
            process_energy: Vec::new(),
            memory_composition: None,
            cpu_core_clusters: Vec::new(),
            hardware_spec: None,
        });
        let flt = FloatingMiniWidgetState::from_gui(&gui);
        let mut rt = Runtime::new(
            flt,
            view_floating_mini_widget,
            (400.0, 56.0),
            Env::new(true, 1.0),
        );
        rt.frame(0.0);
        let joined: String = rt
            .elements()
            .iter()
            .filter_map(|e| e.text.as_deref())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            joined.contains("212°F"),
            "expected Fahrenheit temp in floating widget, got: {joined}"
        );
        assert!(
            joined.contains("bps") || joined.contains("Mbps") || joined.contains("Kbps"),
            "expected bit/s unit in floating widget, got: {joined}"
        );
    }

    #[test]
    fn tray_overlay_fingerprint_gates_on_popover_open_and_hashes_extended_fields() {
        use broomie_core::monitor::{
            GpuDeviceTelemetry, HardwareHealthSnapshot, NetworkInterfaceSummary, NpuTelemetry,
            ResourceSnapshot,
        };

        use super::{TrayPopoverState, TrayPopoverTab, view_tray_popover};

        let mut gui = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        gui.config.tray_floating_widget_enabled = false;
        gui.tray_popover_open = false;

        let base_closed = TrayOverlayFingerprint::from_gui(&gui);
        // When popover is closed, detail-only changes must not alter the fingerprint even when floating widget is off.
        gui.deep_sensors = Some(DeepSensorsSnapshot {
            captured_at: Utc::now(),
            platform: "linux".to_string(),
            apple_silicon: None,
            linux_psi: None,
            gpus: vec![GpuDeviceTelemetry {
                card: "card0".to_string(),
                vendor: "amd".to_string(),
                core_clock_mhz: Some(1200),
                ..Default::default()
            }],
            process_gpu_usage: Vec::new(),
            npu: None,
            notes: Vec::new(),
            fans: Vec::new(),
            thermal_throttle: broomie_core::monitor::ThermalThrottleState::Unknown,
            fanless_hint: false,
        });
        assert_eq!(base_closed, TrayOverlayFingerprint::from_gui(&gui));

        // Open popover -> extended fields now invalidate fingerprint.
        gui.tray_popover_open = true;
        let fp_open = TrayOverlayFingerprint::from_gui(&gui);
        gui.deep_sensors.as_mut().expect("ds").gpus[0].core_clock_mhz = Some(1800);
        let fp_clock = TrayOverlayFingerprint::from_gui(&gui);
        assert_ne!(fp_open, fp_clock);

        gui.deep_sensors.as_mut().expect("ds").gpus[0].fan_percent = Some(55);
        let fp_fan = TrayOverlayFingerprint::from_gui(&gui);
        assert_ne!(fp_clock, fp_fan);

        gui.deep_sensors.as_mut().expect("ds").gpus[0].vram_total_bytes =
            Some(8 * 1024 * 1024 * 1024);
        let fp_vram = TrayOverlayFingerprint::from_gui(&gui);
        assert_ne!(fp_fan, fp_vram);

        gui.deep_sensors.as_mut().expect("ds").npu = Some(NpuTelemetry {
            available: true,
            model: Some("XDNA".to_string()),
            utilization_percent: Some(30.0),
            ..Default::default()
        });
        let fp_npu = TrayOverlayFingerprint::from_gui(&gui);
        assert_ne!(fp_vram, fp_npu);

        // Network context prefers connected Wi-Fi and up interface, and tracks security/channel/ipv6.
        gui.network_context = Some(Box::new(NetworkContextSnapshot {
            wifi: vec![
                WifiConnectionObservation {
                    ssid: "Other".to_string(),
                    is_connected: false,
                    ..WifiConnectionObservation::default()
                },
                WifiConnectionObservation {
                    ssid: "Home".to_string(),
                    is_connected: true,
                    security: Some("WPA3".to_string()),
                    channel: Some(36),
                    ..WifiConnectionObservation::default()
                },
            ],
            lan_neighbors: Vec::new(),
            interfaces: vec![
                NetworkInterfaceSummary {
                    name: "lo0".to_string(),
                    ipv4: None,
                    ipv6: None,
                    gateway: None,
                    dns_servers: Vec::new(),
                    link_speed_mbps: None,
                    is_up: false,
                    is_wifi: false,
                    mac_address: None,
                    is_virtual: true,
                    rx_bytes: 0,
                    tx_bytes: 0,
                },
                NetworkInterfaceSummary {
                    name: "en0".to_string(),
                    ipv4: None,
                    ipv6: Some("fe80::1".to_string()),
                    gateway: None,
                    dns_servers: Vec::new(),
                    link_speed_mbps: None,
                    is_up: true,
                    is_wifi: true,
                    mac_address: Some("aa:bb:cc:dd:ee:ff".to_string()),
                    is_virtual: false,
                    rx_bytes: 0,
                    tx_bytes: 0,
                },
            ],
            dns_posture: None,
            tailscale_exposures: Vec::new(),
            public_ip: None,
            public_ip_updated_at: None,
            latency: None,
            sampled_at: Utc::now(),
        }));
        let fp_net1 = TrayOverlayFingerprint::from_gui(&gui);
        assert_ne!(fp_npu, fp_net1);
        gui.network_context.as_mut().expect("net").wifi[1].channel = Some(149);
        assert_ne!(fp_net1, TrayOverlayFingerprint::from_gui(&gui));
        let fp_net2 = TrayOverlayFingerprint::from_gui(&gui);
        gui.network_context.as_mut().expect("net").interfaces[1].ipv6 = Some("fe80::2".to_string());
        assert_ne!(fp_net2, TrayOverlayFingerprint::from_gui(&gui));

        // Resource per-core / load_avg changes invalidate fingerprint.
        gui.resources = Some(ResourceSnapshot {
            captured_at: Utc::now(),
            cpu_total_percent: 25.0,
            cpu_per_core: vec![10.0, 40.0],
            load_avg: [1.0, 0.5, 0.25],
            mem_total_bytes: 0,
            mem_used_bytes: 0,
            mem_available_bytes: 0,
            swap_total_bytes: 0,
            swap_used_bytes: 0,
            net_rx_bytes_per_sec: 0.0,
            net_tx_bytes_per_sec: 0.0,
            net_total_rx_bytes: 0,
            net_total_tx_bytes: 0,
            disks: Vec::new(),
            top_processes: Vec::new(),
            cpu_temp_celsius: None,
            gpu_temp_celsius: None,
            gpu_usage_percent: None,
            process_energy: Vec::new(),
            memory_composition: None,
            cpu_core_clusters: Vec::new(),
            hardware_spec: None,
        });
        let fp_res1 = TrayOverlayFingerprint::from_gui(&gui);
        gui.resources.as_mut().expect("res").cpu_per_core[0] = 85.0;
        assert_ne!(fp_res1, TrayOverlayFingerprint::from_gui(&gui));

        // Bluetooth batteries cap matches Power tab (up to 6).
        gui.hardware_health = Some(HardwareHealthSnapshot {
            battery: None,
            smart_disks: Vec::new(),
            bluetooth_batteries: (0..8)
                .map(|i| broomie_core::monitor::BluetoothBatteryDevice {
                    name: format!("BT-{i}"),
                    battery_percent: Some(50),
                    charging: Some(false),
                    ..Default::default()
                })
                .collect(),
        });
        let snap = TrayPopoverSnapshot::from_gui(&gui);
        assert_eq!(snap.bluetooth_batteries.len(), 6);
        let fp_bt = TrayOverlayFingerprint::from_gui(&gui);
        gui.hardware_health
            .as_mut()
            .expect("hw")
            .bluetooth_batteries[5]
            .battery_percent = Some(12);
        assert_ne!(fp_bt, TrayOverlayFingerprint::from_gui(&gui));

        // Empty sensors card hidden in Power tab.
        let mut state = TrayPopoverState::from_gui(&gui);
        state.active_tab = TrayPopoverTab::Power;
        let mut rt = Runtime::new(
            state,
            view_tray_popover,
            (400.0, 500.0),
            Env::new(true, 1.0),
        );
        rt.frame(0.0);
        assert!(
            rt.elements()
                .iter()
                .all(|e| e.key.as_deref() != Some("tray-popover-sensors-card")),
            "empty sensors card should be hidden"
        );
    }

    #[test]
    fn power_tab_hides_empty_sensors_card() {
        use super::{TrayPopoverState, TrayPopoverTab, view_tray_popover};

        let gui = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        let mut state = TrayPopoverState::from_gui(&gui);
        state.active_tab = TrayPopoverTab::Power;
        let mut rt = Runtime::new(
            state,
            view_tray_popover,
            (400.0, 500.0),
            Env::new(true, 1.0),
        );
        rt.frame(0.0);
        assert!(
            rt.elements()
                .iter()
                .all(|e| e.key.as_deref() != Some("tray-popover-sensors-card")),
            "empty sensors card should be hidden"
        );
    }

    #[test]
    fn tray_overlay_fingerprint_tracks_minute_and_all_rendered_tab_fields() {
        use broomie_core::monitor::{
            CoreClusterKind, DiskSmartHealth, DiskStats, DnsPostureAuditReport, FanSensorReading,
            GpuDeviceTelemetry, HardwareHealthSnapshot, MemoryComposition, ResourceSnapshot,
            TopProcessEntry,
        };
        use chrono::TimeZone;

        let mut gui = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        gui.tray_popover_open = true;
        let t1 = chrono::Local
            .with_ymd_and_hms(2026, 6, 15, 10, 30, 5)
            .single()
            .expect("t1");
        let t2 = chrono::Local
            .with_ymd_and_hms(2026, 6, 15, 10, 31, 0)
            .single()
            .expect("t2");

        // Minute boundary invalidates fingerprint when popover is open (Clock tab).
        assert_ne!(
            TrayOverlayFingerprint::from_gui_at(&gui, t1),
            TrayOverlayFingerprint::from_gui_at(&gui, t2)
        );
        gui.tray_popover_open = false;
        assert_eq!(
            TrayOverlayFingerprint::from_gui_at(&gui, t1),
            TrayOverlayFingerprint::from_gui_at(&gui, t2)
        );
        gui.tray_popover_open = true;

        gui.deep_sensors = Some(DeepSensorsSnapshot {
            captured_at: Utc::now(),
            platform: "linux".to_string(),
            apple_silicon: None,
            linux_psi: None,
            gpus: vec![GpuDeviceTelemetry {
                card: "card0".to_string(),
                vendor: "amd".to_string(),
                ..Default::default()
            }],
            process_gpu_usage: Vec::new(),
            npu: None,
            notes: Vec::new(),
            fans: vec![FanSensorReading {
                label: "fan0".to_string(),
                rpm: 1200,
                min_rpm: None,
                max_rpm: None,
                target_rpm: None,
                percent: Some(30.0),
            }],
            thermal_throttle: broomie_core::monitor::ThermalThrottleState::Unknown,
            fanless_hint: false,
        });
        let fp = TrayOverlayFingerprint::from_gui_at(&gui, t1);
        gui.deep_sensors.as_mut().expect("ds").fans[0].percent = Some(75.0);
        assert_ne!(fp, TrayOverlayFingerprint::from_gui_at(&gui, t1));
        let fp = TrayOverlayFingerprint::from_gui_at(&gui, t1);
        gui.deep_sensors.as_mut().expect("ds").gpus[0].vendor = "nvidia".to_string();
        assert_ne!(fp, TrayOverlayFingerprint::from_gui_at(&gui, t1));

        gui.network_context = Some(Box::new(NetworkContextSnapshot {
            wifi: Vec::new(),
            lan_neighbors: Vec::new(),
            interfaces: Vec::new(),
            dns_posture: Some(DnsPostureAuditReport {
                resolvers: Vec::new(),
                encrypted_count: 0,
                plaintext_count: 0,
                loopback_stub_count: 0,
                overall_encrypted: false,
                summary: "Unknown".to_string(),
            }),
            tailscale_exposures: Vec::new(),
            public_ip: None,
            public_ip_updated_at: None,
            latency: None,
            sampled_at: Utc::now(),
        }));
        let fp = TrayOverlayFingerprint::from_gui_at(&gui, t1);
        gui.network_context
            .as_mut()
            .expect("net")
            .dns_posture
            .as_mut()
            .expect("dns")
            .summary = "DoH active".to_string();
        assert_ne!(fp, TrayOverlayFingerprint::from_gui_at(&gui, t1));

        gui.resources = Some(ResourceSnapshot {
            captured_at: Utc::now(),
            cpu_total_percent: 20.0,
            cpu_per_core: vec![10.0, 20.0],
            load_avg: [0.5, 0.5, 0.5],
            mem_total_bytes: 16_000,
            mem_used_bytes: 8_000,
            mem_available_bytes: 8_000,
            swap_total_bytes: 4_000,
            swap_used_bytes: 0,
            net_rx_bytes_per_sec: 100.0,
            net_tx_bytes_per_sec: 50.0,
            net_total_rx_bytes: 1_000,
            net_total_tx_bytes: 500,
            disks: vec![DiskStats {
                name: "root".to_string(),
                mount_point: std::path::PathBuf::from("/"),
                total_bytes: 100_000,
                available_bytes: 50_000,
                read_bytes_per_sec: 0.0,
                write_bytes_per_sec: 0.0,
            }],
            top_processes: vec![TopProcessEntry {
                pid: 42,
                name: "curl".to_string(),
                cpu_percent: 5.0,
                mem_bytes: 1_024,
                network_bytes_per_sec: Some(250.0),
                ..Default::default()
            }],
            cpu_temp_celsius: None,
            gpu_temp_celsius: None,
            gpu_usage_percent: None,
            process_energy: Vec::new(),
            memory_composition: Some(MemoryComposition {
                active_bytes: 1_000,
                wired_bytes: 500,
                compressed_bytes: 200,
                cached_reclaimable_bytes: 300,
                free_bytes: 2_000,
                swap_used_bytes: 0,
                swap_total_bytes: 4_000,
                page_ins_per_sec: None,
                page_outs_per_sec: None,
                swap_ins_per_sec: None,
                swap_outs_per_sec: None,
            }),
            cpu_core_clusters: vec![CoreClusterKind::Performance, CoreClusterKind::Efficiency],
            hardware_spec: None,
        });
        let fp = TrayOverlayFingerprint::from_gui_at(&gui, t1);
        gui.resources.as_mut().expect("res").top_processes[0].network_bytes_per_sec = Some(9_000.0);
        assert_ne!(fp, TrayOverlayFingerprint::from_gui_at(&gui, t1));
        let fp = TrayOverlayFingerprint::from_gui_at(&gui, t1);
        gui.resources
            .as_mut()
            .expect("res")
            .memory_composition
            .as_mut()
            .expect("mc")
            .free_bytes = 3_500;
        assert_ne!(fp, TrayOverlayFingerprint::from_gui_at(&gui, t1));
        let fp = TrayOverlayFingerprint::from_gui_at(&gui, t1);
        gui.resources
            .as_mut()
            .expect("res")
            .memory_composition
            .as_mut()
            .expect("mc")
            .swap_total_bytes = 8_000;
        assert_ne!(fp, TrayOverlayFingerprint::from_gui_at(&gui, t1));
        let fp = TrayOverlayFingerprint::from_gui_at(&gui, t1);
        gui.resources.as_mut().expect("res").disks[0].mount_point =
            std::path::PathBuf::from("/home");
        assert_ne!(fp, TrayOverlayFingerprint::from_gui_at(&gui, t1));
        let fp = TrayOverlayFingerprint::from_gui_at(&gui, t1);
        gui.resources.as_mut().expect("res").disks[0].total_bytes = 200_000;
        assert_ne!(fp, TrayOverlayFingerprint::from_gui_at(&gui, t1));
        let fp = TrayOverlayFingerprint::from_gui_at(&gui, t1);
        gui.resources.as_mut().expect("res").cpu_core_clusters[0] = CoreClusterKind::Standard;
        assert_ne!(fp, TrayOverlayFingerprint::from_gui_at(&gui, t1));

        gui.hardware_health = Some(HardwareHealthSnapshot {
            battery: None,
            smart_disks: vec![DiskSmartHealth {
                device: "/dev/nvme0n1".to_string(),
                model: Some("WD Black".to_string()),
                wear_percent_used: None,
                temperature_celsius: None,
                power_on_hours: None,
                data_units_written_tb: None,
                healthy: None,
                detail: String::new(),
            }],
            bluetooth_batteries: Vec::new(),
        });
        let fp = TrayOverlayFingerprint::from_gui_at(&gui, t1);
        gui.hardware_health.as_mut().expect("hw").smart_disks[0].model =
            Some("Samsung 990".to_string());
        assert_ne!(fp, TrayOverlayFingerprint::from_gui_at(&gui, t1));

        // Sparkline tail value mutations invalidate fingerprint even when len is constant.
        gui.cpu_history.push_back(10.0);
        gui.mem_history.push_back(20.0);
        gui.net_rx_history.push_back(30.0);
        gui.net_tx_history.push_back(40.0);
        let fp = TrayOverlayFingerprint::from_gui_at(&gui, t1);
        gui.cpu_history[0] = 90.0;
        assert_ne!(fp, TrayOverlayFingerprint::from_gui_at(&gui, t1));
        let fp = TrayOverlayFingerprint::from_gui_at(&gui, t1);
        gui.mem_history[0] = 85.0;
        assert_ne!(fp, TrayOverlayFingerprint::from_gui_at(&gui, t1));
        let fp = TrayOverlayFingerprint::from_gui_at(&gui, t1);
        gui.net_rx_history[0] = 500.0;
        assert_ne!(fp, TrayOverlayFingerprint::from_gui_at(&gui, t1));
        let fp = TrayOverlayFingerprint::from_gui_at(&gui, t1);
        gui.net_tx_history[0] = 750.0;
        assert_ne!(fp, TrayOverlayFingerprint::from_gui_at(&gui, t1));
    }

    #[test]
    fn non_overview_popover_tabs_keep_footer_visible_at_scaled_font() {
        use super::{TrayPopoverState, TrayPopoverTab, view_tray_popover};

        let mut gui = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        gui.ui_font_scale = 1.15;
        for &tab in TrayPopoverTab::ALL {
            if tab == TrayPopoverTab::Overview {
                continue;
            }
            let mut state = TrayPopoverState::from_gui(&gui);
            state.active_tab = tab;
            let mut rt = Runtime::new(
                state,
                view_tray_popover,
                (420.0, 740.0),
                Env::new(true, 1.0),
            );
            rt.frame(0.0);
            let elems = rt.elements();
            let card = elems
                .iter()
                .find(|e| e.key.as_deref() == Some("tray-popover-card"))
                .unwrap_or_else(|| panic!("missing tray-popover-card on tab {tab:?}"));
            assert!(
                card.rect[3] >= 180.0,
                "non-overview card collapsed unexpectedly on tab {tab:?}: {:?}",
                card.rect
            );
            let open_btn = elems
                .iter()
                .find(|e| e.key.as_deref() == Some("tray-popover-open-main-btn"))
                .unwrap_or_else(|| panic!("missing open-main-btn on tab {tab:?}"));
            assert!(
                open_btn.rect[1] + open_btn.rect[3] <= 740.5,
                "footer clipped on tab {tab:?}: {:?}",
                open_btn.rect
            );
        }
    }

    #[test]
    fn overview_top_n_sorting_and_network_parity_fingerprint() {
        use broomie_core::monitor::{
            NetworkInterfaceSummary, NetworkLatencySnapshot, ResourceSnapshot, TopProcessEntry,
        };
        use broomie_core::{NetworkUsageResetSchedule, NetworkUsageSnapshot};

        use super::super::menubar_popover_tabs::TrayPopoverTab;
        use super::{TrayPopoverState, view_tray_popover};
        use crate::state::PopoverProcSort;

        let mut gui = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        gui.tray_popover_open = true;
        gui.config.menubar_stats.top_process_count = 10;
        gui.popover_proc_sort = PopoverProcSort::Cpu;
        gui.resources = Some(ResourceSnapshot {
            captured_at: Utc::now(),
            cpu_total_percent: 30.0,
            cpu_per_core: Vec::new(),
            load_avg: [0.5, 0.4, 0.3],
            mem_total_bytes: 16_000_000_000,
            mem_used_bytes: 8_000_000_000,
            mem_available_bytes: 8_000_000_000,
            swap_total_bytes: 0,
            swap_used_bytes: 0,
            net_rx_bytes_per_sec: 1024.0,
            net_tx_bytes_per_sec: 512.0,
            net_total_rx_bytes: 5_000_000,
            net_total_tx_bytes: 2_000_000,
            disks: Vec::new(),
            top_processes: (0..12u32)
                .map(|i| TopProcessEntry {
                    pid: 100 + i,
                    name: format!("proc-{i}"),
                    cpu_percent: i as f32 * 5.0,
                    mem_bytes: (12 - u64::from(i)) * 100_000_000,
                    disk_read_bytes_per_sec: if i == 3 { 9_000_000.0 } else { 100.0 },
                    disk_write_bytes_per_sec: if i == 3 { 3_000_000.0 } else { 50.0 },
                    ..Default::default()
                })
                .collect(),
            cpu_temp_celsius: None,
            gpu_temp_celsius: None,
            gpu_usage_percent: None,
            process_energy: Vec::new(),
            memory_composition: None,
            cpu_core_clusters: Vec::new(),
            hardware_spec: None,
        });

        let snap_cpu = TrayPopoverSnapshot::from_gui(&gui);
        assert_eq!(snap_cpu.top_hogs.len(), 10);
        assert_eq!(snap_cpu.top_hogs[0].pid, 111); // highest CPU

        let fp_cpu = TrayOverlayFingerprint::from_gui(&gui);
        gui.popover_proc_sort = PopoverProcSort::Ram;
        let snap_ram = TrayPopoverSnapshot::from_gui(&gui);
        assert_eq!(snap_ram.top_hogs[0].pid, 100); // highest RAM
        assert_ne!(fp_cpu, TrayOverlayFingerprint::from_gui(&gui));

        gui.popover_proc_sort = PopoverProcSort::Disk;
        let snap_disk = TrayPopoverSnapshot::from_gui(&gui);
        assert_eq!(snap_disk.top_hogs[0].pid, 103); // highest Disk I/O
        assert!((snap_disk.top_hogs[0].disk_bps - 12_000_000.0).abs() < 1.0);

        gui.config.menubar_stats.top_process_count = 5;
        let snap_5 = TrayPopoverSnapshot::from_gui(&gui);
        assert_eq!(snap_5.top_hogs.len(), 5);

        // Multi-interface (loopback excluded), public IP, latency & usage ledger.
        gui.public_ip = Some("203.0.113.42".to_string());
        gui.network_usage = Some(NetworkUsageSnapshot {
            started_at: Utc::now(),
            last_reset_at: Utc::now(),
            cumulative_rx_bytes: 90_000_000,
            cumulative_tx_bytes: 30_000_000,
            session_rx_bytes: 5_000_000,
            session_tx_bytes: 2_000_000,
            reset_schedule: NetworkUsageResetSchedule::Monthly,
            daily: Vec::new(),
        });
        gui.network_context = Some(Box::new(NetworkContextSnapshot {
            wifi: Vec::new(),
            lan_neighbors: Vec::new(),
            interfaces: vec![
                NetworkInterfaceSummary {
                    name: "lo".to_string(),
                    ipv4: Some("127.0.0.1".to_string()),
                    ipv6: None,
                    gateway: None,
                    dns_servers: Vec::new(),
                    link_speed_mbps: None,
                    is_up: true,
                    is_wifi: false,
                    mac_address: None,
                    is_virtual: true,
                    rx_bytes: 0,
                    tx_bytes: 0,
                },
                NetworkInterfaceSummary {
                    name: "wlan0".to_string(),
                    ipv4: Some("192.168.1.25".to_string()),
                    ipv6: Some("fe80::1".to_string()),
                    gateway: Some("192.168.1.1".to_string()),
                    dns_servers: vec!["1.1.1.1".to_string()],
                    link_speed_mbps: Some(866),
                    is_up: true,
                    is_wifi: true,
                    mac_address: Some("aa:bb:cc:dd:ee:01".to_string()),
                    is_virtual: false,
                    rx_bytes: 40_000,
                    tx_bytes: 10_000,
                },
                NetworkInterfaceSummary {
                    name: "wg0".to_string(),
                    ipv4: Some("10.0.0.2".to_string()),
                    ipv6: None,
                    gateway: None,
                    dns_servers: Vec::new(),
                    link_speed_mbps: None,
                    is_up: true,
                    is_wifi: false,
                    mac_address: None,
                    is_virtual: true,
                    rx_bytes: 8_000,
                    tx_bytes: 4_000,
                },
            ],
            dns_posture: None,
            tailscale_exposures: Vec::new(),
            public_ip: None,
            public_ip_updated_at: None,
            latency: Some(NetworkLatencySnapshot {
                target: "1.1.1.1:443".to_string(),
                rtt_ms: Some(18.0),
                reachable: true,
                sampled_at: Utc::now(),
            }),
            sampled_at: Utc::now(),
        }));

        let fp_net = TrayOverlayFingerprint::from_gui(&gui);
        let snap = TrayPopoverSnapshot::from_gui(&gui);
        let net = snap.details.network.expect("network details");
        assert_eq!(net.interfaces.len(), 2, "loopback must be filtered out");
        assert_eq!(net.public_ip.as_deref(), Some("203.0.113.42"));
        assert_eq!(net.latency_ms, Some(18.0));
        assert_eq!(net.is_online, Some(true));
        assert_eq!(net.usage_cumulative_rx, Some(90_000_000));
        assert_eq!(net.usage_reset_schedule, NetworkUsageResetSchedule::Monthly);

        // Mutating public_ip, latency, or second interface invalidates fingerprint.
        gui.public_ip = Some("203.0.113.99".to_string());
        assert_ne!(fp_net, TrayOverlayFingerprint::from_gui(&gui));
        let fp_net2 = TrayOverlayFingerprint::from_gui(&gui);
        gui.network_context.as_mut().expect("ctx").interfaces[2].rx_bytes = 99_999;
        assert_ne!(fp_net2, TrayOverlayFingerprint::from_gui(&gui));
        let fp_net3 = TrayOverlayFingerprint::from_gui(&gui);
        gui.network_usage
            .as_mut()
            .expect("usage")
            .cumulative_tx_bytes = 50_000_000;
        assert_ne!(fp_net3, TrayOverlayFingerprint::from_gui(&gui));

        // Network tab renders IP copy rows, usage card, all interfaces & Overview net strip.
        let mut pop = TrayPopoverState::from_gui(&gui);
        let mut ov_rt = Runtime::new(
            pop.clone(),
            view_tray_popover,
            (420.0, 740.0),
            Env::new(true, 1.0),
        );
        ov_rt.frame(0.0);
        assert!(ov_rt.find("tray-popover-overview-net-strip").is_some());
        assert!(ov_rt.find("tray-popover-hogs-top-5").is_some());
        assert!(ov_rt.find("tray-popover-hogs-top-10").is_some());
        assert!(ov_rt.find("tray-popover-hogs-sort-cpu").is_some());
        assert!(ov_rt.find("tray-popover-hogs-sort-ram").is_some());
        assert!(ov_rt.find("tray-popover-hogs-sort-disk").is_some());

        pop.active_tab = TrayPopoverTab::Network;
        pop.confirm_reset_usage = true;
        let mut net_rt = Runtime::new(pop, view_tray_popover, (420.0, 740.0), Env::new(true, 1.0));
        net_rt.frame(0.0);
        assert!(net_rt.find("tray-popover-net-ip-card").is_some());
        assert!(net_rt.find("tray-popover-net-pubip-row").is_some());
        assert!(net_rt.find("tray-popover-net-usage-card").is_some());
        assert!(net_rt.find("tray-popover-net-ifaces-card").is_some());
        assert!(net_rt.find("tray-popover-net-iface-0").is_some());
        assert!(net_rt.find("tray-popover-net-iface-1").is_some());
        assert!(net_rt.find("tray-popover-net-reset-btn").is_some());
        let reset_confirm_text: String = net_rt
            .elements()
            .iter()
            .filter_map(|e| e.text.as_deref())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            reset_confirm_text.contains("Confirm Reset"),
            "expected Confirm Reset label when confirm_reset_usage is true, got: {reset_confirm_text}"
        );
    }

    #[test]
    fn popover_overview_and_network_footer_visible_at_scaled_font_de_vi() {
        use broomie_core::Language;

        use super::{TrayPopoverState, TrayPopoverTab, view_tray_popover};

        for lang in [Language::De, Language::Vi] {
            let mut gui = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
            gui.config.lang = lang;
            gui.ui_font_scale = 1.15;
            for tab in [TrayPopoverTab::Overview, TrayPopoverTab::Network] {
                let mut state = TrayPopoverState::from_gui(&gui);
                state.active_tab = tab;
                let mut rt = Runtime::new(
                    state,
                    view_tray_popover,
                    (420.0, 740.0),
                    Env::new(true, 1.0),
                );
                rt.frame(0.0);
                let elems = rt.elements();
                let open_btn = elems
                    .iter()
                    .find(|e| e.key.as_deref() == Some("tray-popover-open-main-btn"))
                    .unwrap_or_else(|| panic!("missing open-main-btn on tab {tab:?} in {lang:?}"));
                assert!(
                    open_btn.rect[1] + open_btn.rect[3] <= 740.0,
                    "footer clipped on tab {tab:?} in {lang:?}: {:?}",
                    open_btn.rect
                );
            }
        }
    }
}
