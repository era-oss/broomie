//! Rich `exelban/stats`-inspired detail tabs rendered inside the Ambient Tray Live Popover:
//! CPU, GPU, RAM, Disk, Network, Power/Sensors/Bluetooth, and World Clock + Calendar.
//!
//! All text/bars wrap or truncate inside bounded width (`380..=440px`) at `ui_font_scale = 1.15`
//! across all 7 supported languages.

use broomie_core::monitor::{CoreClusterKind, ThermalThrottleState};
use broomie_core::{
    Language, NetworkSpeedUnit, NetworkUsageExportFormat, NetworkUsageResetSchedule,
    TemperatureUnit, WorldClockEntry, build_calendar_month, shift_year_month,
};
use broomie_i18n::{tr, tr_args, tr_fmt};
use chrono::{Datelike, Local, Utc};
use rune::{Color, El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Progress, ScrollBar};

use super::tray_overlay::{TrayOverlayAction, TrayPopoverSnapshot, TrayPopoverState};
use crate::state::{PopoverProcSort, format_bytes_localized};
use crate::theme::BroomieTheme;

/// Maximum height (pt) of the scrollable popover body so the popover stays within
/// `OverlaySpec::max_size((440.0, 740.0))` without collapsing under `ContentSizing::FitHeight`.
const POPOVER_TAB_MAX_HEIGHT: f32 = 430.0;

/// Active dashboard tab inside the Menu Bar Live Popover.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum TrayPopoverTab {
    #[default]
    Overview,
    Cpu,
    Gpu,
    Ram,
    Disk,
    Network,
    Power,
    Clock,
}

impl TrayPopoverTab {
    pub const ALL: &'static [Self] = &[
        Self::Overview,
        Self::Cpu,
        Self::Gpu,
        Self::Ram,
        Self::Disk,
        Self::Network,
        Self::Power,
        Self::Clock,
    ];

    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::Cpu => "cpu",
            Self::Gpu => "gpu",
            Self::Ram => "ram",
            Self::Disk => "disk",
            Self::Network => "network",
            Self::Power => "power",
            Self::Clock => "clock",
        }
    }

    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Overview => "menubar.tab.overview",
            Self::Cpu => "menubar.mod.cpu",
            Self::Gpu => "menubar.mod.gpu",
            Self::Ram => "menubar.mod.ram",
            Self::Disk => "menubar.mod.disk",
            Self::Network => "menubar.mod.network",
            Self::Power => "menubar.tab.power",
            Self::Clock => "menubar.mod.clock",
        }
    }
}

/// Compact per-core utilization entry.
#[derive(Debug, Clone, PartialEq)]
pub struct PopoverCoreEntry {
    pub percent: f32,
    pub is_efficiency: bool,
    pub is_performance: bool,
}

/// Compact GPU card data for the GPU tab.
#[derive(Debug, Clone, PartialEq)]
pub struct PopoverGpuCard {
    pub name: String,
    pub vendor: String,
    pub busy_percent: Option<f32>,
    pub vram_used_bytes: Option<u64>,
    pub vram_total_bytes: Option<u64>,
    pub temp_c: Option<f32>,
    pub fan_percent: Option<u8>,
    pub fan_rpm: Option<u32>,
    pub core_clock_mhz: Option<u32>,
    pub mem_clock_mhz: Option<u32>,
    pub power_watts: Option<f32>,
}

/// Compact memory composition breakdown for the RAM tab.
#[derive(Debug, Clone, PartialEq)]
pub struct PopoverRamDetails {
    pub active_bytes: u64,
    pub wired_bytes: u64,
    pub compressed_bytes: u64,
    pub cached_bytes: u64,
    pub free_bytes: u64,
    pub swap_used_bytes: u64,
    pub swap_total_bytes: u64,
    pub pressure_level: Option<String>,
    pub page_ins_per_sec: Option<f64>,
    pub page_outs_per_sec: Option<f64>,
    pub swap_ins_per_sec: Option<f64>,
    pub swap_outs_per_sec: Option<f64>,
}

/// Compact mounted volume row for the Disk tab.
#[derive(Debug, Clone, PartialEq)]
pub struct PopoverDiskVolume {
    pub name: String,
    pub mount_point: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub read_bps: f64,
    pub write_bps: f64,
}

/// Compact S.M.A.R.T. health row for the Disk tab.
#[derive(Debug, Clone, PartialEq)]
pub struct PopoverSmartDisk {
    pub device: String,
    pub model: Option<String>,
    pub temp_c: Option<f32>,
    pub wear_pct: Option<u8>,
    pub power_on_hours: Option<u64>,
    pub tbw: Option<f64>,
    pub healthy: Option<bool>,
}

/// Compact per-interface summary entry displayed in the Network tab.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PopoverInterfaceEntry {
    pub name: String,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub gateway: Option<String>,
    pub mac_address: Option<String>,
    pub dns_servers: Vec<String>,
    pub link_speed_mbps: Option<u64>,
    pub is_up: bool,
    pub is_wifi: bool,
    pub is_virtual: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Compact Wi-Fi, IP, usage ledger & interface details for the Network tab.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PopoverNetworkDetails {
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub wifi_ssid: Option<String>,
    pub wifi_rssi_dbm: Option<i32>,
    pub wifi_security: Option<String>,
    pub wifi_channel: Option<String>,
    pub iface_name: Option<String>,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub gateway: Option<String>,
    pub link_speed_mbps: Option<u64>,
    pub dns_encrypted_label: Option<String>,
    pub public_ip: Option<String>,
    pub public_ip_refreshing: bool,
    pub latency_ms: Option<f32>,
    pub is_online: Option<bool>,
    pub interfaces: Vec<PopoverInterfaceEntry>,
    pub usage_session_rx: Option<u64>,
    pub usage_session_tx: Option<u64>,
    pub usage_cumulative_rx: Option<u64>,
    pub usage_cumulative_tx: Option<u64>,
    pub usage_since_date: Option<String>,
    pub usage_reset_schedule: NetworkUsageResetSchedule,
    pub show_public_ip: bool,
    pub show_latency_probe: bool,
    pub top_net_procs: Vec<(String, u32, f64)>,
}

/// Compact battery & power telemetry for the Power/Sensors tab.
#[derive(Debug, Clone, PartialEq)]
pub struct PopoverBatteryDetails {
    pub present: bool,
    pub percent: Option<f32>,
    pub charging: bool,
    pub cycle_count: Option<u32>,
    pub max_capacity_percent: Option<f32>,
    pub power_watts: Option<f32>,
    pub adapter_watts: Option<u32>,
    pub time_remaining_mins: Option<u32>,
    pub temp_c: Option<f32>,
}

/// Compact cooling fan row for the Power/Sensors tab.
#[derive(Debug, Clone, PartialEq)]
pub struct PopoverFanEntry {
    pub label: String,
    pub rpm: u32,
    pub percent: Option<f32>,
}

/// Compact thermal zone row for the Power/Sensors tab.
#[derive(Debug, Clone, PartialEq)]
pub struct PopoverThermalEntry {
    pub label: String,
    pub temp_c: f32,
}

/// Compact power-rail snapshot for Apple Silicon / SoC sensors.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PopoverPowerRails {
    pub soc_model: Option<String>,
    pub cpu_watts: Option<f32>,
    pub gpu_watts: Option<f32>,
    pub ane_watts: Option<f32>,
    pub pkg_watts: Option<f32>,
    pub throttle_state: ThermalThrottleState,
}

/// Compact sleep-blocker entry rendered in the Power tab.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PopoverSleepBlocker {
    pub process_name: String,
    pub assertion_type: String,
    pub reason: String,
}

/// Extended Stats telemetry bundled into [`TrayPopoverSnapshot`].
#[derive(Debug, Clone, PartialEq)]
pub struct PopoverStatsDetails {
    pub cpu_brand: String,
    pub logical_cores: usize,
    pub p_cores: usize,
    pub e_cores: usize,
    pub uptime_secs: u64,
    pub load_avg: [f64; 3],
    pub cores: Vec<PopoverCoreEntry>,
    pub gpus: Vec<PopoverGpuCard>,
    pub npu_label: Option<String>,
    pub npu_util_pct: Option<f32>,
    pub npu_watts: Option<f32>,
    pub ram: Option<PopoverRamDetails>,
    pub disks: Vec<PopoverDiskVolume>,
    pub smart_disks: Vec<PopoverSmartDisk>,
    pub network: Option<PopoverNetworkDetails>,
    pub battery: Option<PopoverBatteryDetails>,
    pub fans: Vec<PopoverFanEntry>,
    pub thermals: Vec<PopoverThermalEntry>,
    pub power_rails: PopoverPowerRails,
    pub sleep_blockers: Vec<PopoverSleepBlocker>,
    pub net_rx_history: Vec<f32>,
    pub net_tx_history: Vec<f32>,
    pub temp_unit: TemperatureUnit,
    pub speed_unit: NetworkSpeedUnit,
    pub show_week_numbers: bool,
    pub paused: bool,
    pub world_clocks: Vec<WorldClockEntry>,
    pub top_process_count: u8,
    pub proc_sort: PopoverProcSort,
}

impl Default for PopoverStatsDetails {
    fn default() -> Self {
        Self {
            cpu_brand: String::new(),
            logical_cores: 0,
            p_cores: 0,
            e_cores: 0,
            uptime_secs: 0,
            load_avg: [0.0; 3],
            cores: Vec::new(),
            gpus: Vec::new(),
            npu_label: None,
            npu_util_pct: None,
            npu_watts: None,
            ram: None,
            disks: Vec::new(),
            smart_disks: Vec::new(),
            network: None,
            battery: None,
            fans: Vec::new(),
            thermals: Vec::new(),
            power_rails: PopoverPowerRails::default(),
            sleep_blockers: Vec::new(),
            net_rx_history: Vec::new(),
            net_tx_history: Vec::new(),
            temp_unit: TemperatureUnit::default(),
            speed_unit: NetworkSpeedUnit::default(),
            show_week_numbers: false,
            paused: false,
            world_clocks: Vec::new(),
            top_process_count: 5,
            proc_sort: PopoverProcSort::Cpu,
        }
    }
}

impl PopoverStatsDetails {
    /// Builds compact core entries from parallel percentage and cluster slices.
    #[must_use]
    pub fn build_cores(per_core: &[f32], clusters: &[CoreClusterKind]) -> Vec<PopoverCoreEntry> {
        per_core
            .iter()
            .take(32)
            .enumerate()
            .map(|(i, &pct)| {
                let kind = clusters.get(i).copied().unwrap_or_default();
                PopoverCoreEntry {
                    percent: if pct.is_finite() {
                        pct.clamp(0.0, 100.0)
                    } else {
                        0.0
                    },
                    is_efficiency: kind == CoreClusterKind::Efficiency,
                    is_performance: kind == CoreClusterKind::Performance,
                }
            })
            .collect()
    }
}

/// Renders the horizontal wrapping tab strip at the top of the popover.
pub fn render_tab_bar(active: TrayPopoverTab, lang: Language, theme: &BroomieTheme) -> El {
    let k = &theme.kit;
    let mut bar = row()
        .key("tray-popover-tab-bar")
        .w_full()
        .min_w(0.0)
        .flex_wrap()
        .shrink()
        .gap(4.0);
    for tab in TrayPopoverTab::ALL {
        let target = *tab;
        let selected = active == target;
        bar = bar.child(
            Button::new(tr(lang, target.label_key()))
                .variant(if selected {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut TrayPopoverState, _tx: &mut Tx| {
                    s.active_tab = target;
                    s.confirm_reset_usage = false;
                })
                .build(k)
                .key(format!("tray-popover-tab-{}", target.id())),
        );
    }
    bar
}

/// Resolves online connectivity without falsely showing "Offline" before the first
/// `SampleNetworkContext` response arrives when live byte counters are still zero.
pub(super) fn network_online_state(
    net: &PopoverNetworkDetails,
    rx_bps: f64,
    tx_bps: f64,
) -> Option<bool> {
    if let Some(online) = net.is_online {
        return Some(online);
    }
    if rx_bps > 0.0 || tx_bps > 0.0 {
        return Some(true);
    }
    if net.interfaces.is_empty() && net.ipv4.is_none() {
        return None;
    }
    Some(net.interfaces.iter().any(|i| i.is_up) || net.ipv4.is_some())
}

/// Wraps a popover tab panel in a naturally-sized scroll viewport capped at
/// [`POPOVER_TAB_MAX_HEIGHT`] so `OverlaySpec::fit_content_height()` never collapses the window.
pub(super) fn scrollable_tab(panel: El, theme: &BroomieTheme) -> El {
    let k = &theme.kit;
    el().key("tray-popover-tab-scroll")
        .w_full()
        .min_w(0.0)
        .max_h(POPOVER_TAB_MAX_HEIGHT)
        .shrink()
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .scroll_bar(k)
        .child(panel)
}

/// Dispatches rendering for any non-Overview tab.
pub fn render_module_tab(state: &TrayPopoverState, theme: &BroomieTheme) -> El {
    match state.active_tab {
        TrayPopoverTab::Overview => el().key("tray-popover-overview-empty"),
        TrayPopoverTab::Cpu => scrollable_tab(render_cpu_tab(&state.snapshot, theme), theme),
        TrayPopoverTab::Gpu => scrollable_tab(render_gpu_tab(&state.snapshot, theme), theme),
        TrayPopoverTab::Ram => scrollable_tab(render_ram_tab(&state.snapshot, theme), theme),
        TrayPopoverTab::Disk => scrollable_tab(render_disk_tab(&state.snapshot, theme), theme),
        TrayPopoverTab::Network => scrollable_tab(render_network_tab(state, theme), theme),
        TrayPopoverTab::Power => scrollable_tab(render_power_tab(&state.snapshot, theme), theme),
        TrayPopoverTab::Clock => scrollable_tab(render_clock_tab(state, theme), theme),
    }
}

// ---------------------------------------------------------------------------
// Reusable `exelban/stats`-inspired visual primitives
// ---------------------------------------------------------------------------

fn card_box(key: &'static str, theme: &BroomieTheme) -> El {
    let k = &theme.kit;
    col()
        .key(key)
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(7.0)
        .radius(k.radius.sm)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
}

fn status_pill(
    theme: &BroomieTheme,
    label: impl Into<String>,
    fg: Color,
    bg: Color,
    border: Color,
) -> El {
    let k = &theme.kit;
    el().px(6.0)
        .py(1.5)
        .radius(999.0)
        .fill(bg)
        .border(1.0, border)
        .shrink()
        .child(
            text(label.into())
                .font(k.ty.small_medium)
                .color(fg)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
}

fn section_header(
    theme: &BroomieTheme,
    title: impl Into<String>,
    accent: Color,
    right_slot: Option<El>,
) -> El {
    let k = &theme.kit;
    let mut header = row()
        .w_full()
        .min_w(0.0)
        .flex_wrap()
        .shrink()
        .gap(6.0)
        .center_y()
        .child(el().size(6.0, 6.0).radius(3.0).fill(accent).shrink())
        .child(
            text(title.into())
                .font(k.ty.small_medium)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .grow(1.0)
                .min_w(0.0),
        );
    if let Some(slot) = right_slot {
        header = header.child(slot);
    }
    header
}

fn hero_card(
    theme: &BroomieTheme,
    key: impl Into<String>,
    title: impl Into<String>,
    big_value: impl Into<String>,
    accent_color: Color,
    badge_opt: Option<El>,
    progress_opt: Option<f32>,
) -> El {
    let k = &theme.kit;
    let mut top = row()
        .w_full()
        .min_w(0.0)
        .flex_wrap()
        .shrink()
        .gap(6.0)
        .center_y()
        .child(el().size(7.0, 7.0).radius(3.5).fill(accent_color).shrink())
        .child(
            text(title.into())
                .font(k.ty.small_medium)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .grow(1.0)
                .min_w(0.0),
        );
    if let Some(badge) = badge_opt {
        top = top.child(badge);
    }

    let mut card = col()
        .key(key.into())
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(6.0)
        .radius(k.radius.sm)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(top)
        .child(
            text(big_value.into())
                .font(theme.ty_section)
                .color(accent_color)
                .truncate()
                .shrink()
                .min_w(0.0),
        );
    if let Some(ratio) = progress_opt {
        card = card.child(Progress::new(Some(ratio.clamp(0.0, 1.0))).build(k));
    }
    card
}

fn kv_tile(theme: &BroomieTheme, label: impl Into<String>, value: impl Into<String>) -> El {
    let k = &theme.kit;
    col()
        .grow(1.0)
        .shrink()
        .min_w(0.0)
        .px(7.0)
        .py(5.0)
        .gap(2.0)
        .radius(k.radius.xs)
        .fill(k.c.layer_03)
        .child(
            text(label.into())
                .font(k.ty.small)
                .color(k.c.text_faint)
                .truncate()
                .shrink()
                .w_full()
                .min_w(0.0),
        )
        .child(
            text(value.into())
                .font(theme.ty_mono_num)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .w_full()
                .min_w(0.0),
        )
}

fn kv_grid_pair(
    theme: &BroomieTheme,
    label1: impl Into<String>,
    val1: impl Into<String>,
    label2: impl Into<String>,
    val2: impl Into<String>,
) -> El {
    row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .child(kv_tile(theme, label1, val1))
        .child(kv_tile(theme, label2, val2))
}

fn stat_line(theme: &BroomieTheme, label: impl Into<String>, value: impl Into<String>) -> El {
    let k = &theme.kit;
    row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .child(
            text(label.into())
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(spacer())
        .child(
            text(value.into())
                .font(theme.ty_mono_num)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
}

fn mini_bars(
    points: &[f32],
    max_val: f32,
    bar_color: Color,
    track_color: Color,
    height: f32,
) -> El {
    let mut strip = row().w_full().h(height).gap(2.0).items_end().a11y_hidden();
    if points.is_empty() {
        return strip.child(el().w_full().h(3.0).radius(1.5).fill(track_color));
    }
    let peak = max_val.max(1.0);
    for &val in points.iter().take(24) {
        let ratio = if val.is_finite() {
            (val / peak).clamp(0.06, 1.0)
        } else {
            0.06
        };
        strip = strip.child(
            el().grow(1.0)
                .min_w(2.0)
                .h((height * ratio).max(2.0))
                .radius(1.5)
                .fill(bar_color),
        );
    }
    strip
}

fn format_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m")
    }
}

fn capitalize_first(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

// ---------------------------------------------------------------------------
// Tab 1: CPU
// ---------------------------------------------------------------------------

fn render_cpu_tab(snap: &TrayPopoverSnapshot, theme: &BroomieTheme) -> El {
    let k = &theme.kit;
    let lang = snap.lang;
    let d = &snap.details;
    let ratio = (snap.cpu_percent / 100.0).clamp(0.0, 1.0);
    let accent = if snap.cpu_percent >= 85.0 {
        k.c.danger.fg
    } else if snap.cpu_percent >= 65.0 {
        k.c.warning.fg
    } else {
        k.c.info.fg
    };

    let temp_badge = snap.cpu_temp_c.map(|c| {
        let (fg, bg, border) = if c >= 85.0 {
            (k.c.danger.fg, k.c.danger.bg, k.c.danger.border)
        } else if c >= 70.0 {
            (k.c.warning.fg, k.c.warning.bg, k.c.warning.border)
        } else {
            (k.c.info.fg, k.c.info.bg, k.c.info.border)
        };
        status_pill(theme, d.temp_unit.format_celsius(c), fg, bg, border)
    });

    let mut summary = hero_card(
        theme,
        "tray-popover-cpu-detail",
        tr(lang, "tray.popover.cpu"),
        format!("{:.1}%", snap.cpu_percent),
        accent,
        temp_badge,
        Some(ratio),
    )
    .child(mini_bars(
        &snap.cpu_history,
        100.0,
        accent,
        k.c.layer_03,
        28.0,
    ));

    if !d.cpu_brand.is_empty() {
        summary = summary.child(
            text(d.cpu_brand.clone())
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate()
                .w_full()
                .min_w(0.0),
        );
    }

    let cores_desc = if d.p_cores > 0 || d.e_cores > 0 {
        format!("{} ({}P+{}E)", d.logical_cores, d.p_cores, d.e_cores)
    } else {
        d.logical_cores.to_string()
    };
    let load_desc = format!(
        "{:.2} / {:.2} / {:.2}",
        d.load_avg[0], d.load_avg[1], d.load_avg[2]
    );
    let temp_desc = snap
        .cpu_temp_c
        .map(|c| d.temp_unit.format_celsius(c))
        .unwrap_or_else(|| "—".to_string());

    summary = summary
        .child(kv_grid_pair(
            theme,
            tr(lang, "menubar.cpu.cores"),
            cores_desc,
            tr(lang, "menubar.cpu.uptime"),
            format_uptime(d.uptime_secs),
        ))
        .child(kv_grid_pair(
            theme,
            tr(lang, "menubar.cpu.load_avg"),
            load_desc,
            tr(lang, "tray.popover.temp"),
            temp_desc,
        ));

    let mut root = col()
        .key("tray-popover-panel-cpu")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(summary);

    if !d.cores.is_empty() {
        let mut core_grid = row().w_full().h(38.0).gap(2.0).items_end().a11y_hidden();
        for c in d.cores.iter().take(24) {
            let color = if c.is_performance {
                k.c.warning.fg
            } else if c.is_efficiency {
                k.c.success.fg
            } else {
                k.c.info.fg
            };
            let h = (38.0 * (c.percent / 100.0).clamp(0.06, 1.0)).max(2.0);
            core_grid = core_grid.child(el().grow(1.0).min_w(3.0).h(h).radius(1.5).fill(color));
        }
        let legend = if d.p_cores > 0 || d.e_cores > 0 {
            Some(
                row()
                    .gap(4.0)
                    .shrink()
                    .child(status_pill(
                        theme,
                        "P",
                        k.c.warning.fg,
                        k.c.warning.bg,
                        k.c.warning.border,
                    ))
                    .child(status_pill(
                        theme,
                        "E",
                        k.c.success.fg,
                        k.c.success.bg,
                        k.c.success.border,
                    )),
            )
        } else {
            None
        };
        root = root.child(
            card_box("tray-popover-cpu-cores", theme)
                .child(section_header(
                    theme,
                    tr(lang, "menubar.cpu.per_core"),
                    k.c.info.fg,
                    legend,
                ))
                .child(core_grid),
        );
    }

    root.child(render_compact_hogs(snap, theme, false))
}

// ---------------------------------------------------------------------------
// Tab 2: GPU
// ---------------------------------------------------------------------------

fn render_gpu_tab(snap: &TrayPopoverSnapshot, theme: &BroomieTheme) -> El {
    let k = &theme.kit;
    let lang = snap.lang;
    let d = &snap.details;
    let mut root = col()
        .key("tray-popover-panel-gpu")
        .w_full()
        .min_w(0.0)
        .gap(8.0);

    if d.gpus.is_empty() {
        root = root.child(
            card_box("tray-popover-gpu-empty", theme)
                .child(section_header(
                    theme,
                    tr(lang, "menubar.mod.gpu"),
                    k.c.info.fg,
                    None,
                ))
                .child(
                    text(tr(lang, "menubar.gpu.none"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    } else {
        for (idx, gpu) in d.gpus.iter().take(3).enumerate() {
            let busy_str = gpu
                .busy_percent
                .map(|p| format!("{p:.0}%"))
                .unwrap_or_else(|| "—".to_string());
            let vendor_pill = (!gpu.vendor.is_empty()).then(|| {
                status_pill(
                    theme,
                    gpu.vendor.to_uppercase(),
                    k.c.info.fg,
                    k.c.info.bg,
                    k.c.info.border,
                )
            });
            let mut card = hero_card(
                theme,
                format!("tray-popover-gpu-{idx}"),
                gpu.name.clone(),
                busy_str,
                k.c.info.fg,
                vendor_pill,
                gpu.busy_percent.map(|b| (b / 100.0).clamp(0.0, 1.0)),
            );

            let vram_val = match (gpu.vram_used_bytes, gpu.vram_total_bytes) {
                (Some(used), Some(total)) if total > 0 => format!(
                    "{} / {}",
                    format_bytes_localized(lang, used),
                    format_bytes_localized(lang, total)
                ),
                _ => "—".to_string(),
            };
            let temp_val = gpu
                .temp_c
                .map(|t| d.temp_unit.format_celsius(t))
                .unwrap_or_else(|| "—".to_string());
            card = card.child(kv_grid_pair(
                theme,
                "VRAM",
                vram_val,
                tr(lang, "tray.popover.temp"),
                temp_val,
            ));

            if gpu.core_clock_mhz.is_some()
                || gpu.mem_clock_mhz.is_some()
                || gpu.power_watts.is_some()
            {
                let clock_txt = format!(
                    "{} / {} MHz",
                    gpu.core_clock_mhz
                        .map(|m| m.to_string())
                        .unwrap_or_else(|| "—".to_string()),
                    gpu.mem_clock_mhz
                        .map(|m| m.to_string())
                        .unwrap_or_else(|| "—".to_string()),
                );
                let pwr_txt = gpu
                    .power_watts
                    .map(|w| format!("{w:.1} W"))
                    .unwrap_or_else(|| "—".to_string());
                card = card.child(kv_grid_pair(
                    theme,
                    tr(lang, "menubar.gpu.clocks"),
                    clock_txt,
                    tr(lang, "menubar.power.draw"),
                    pwr_txt,
                ));
            }
            if gpu.fan_rpm.is_some() || gpu.fan_percent.is_some() {
                let fan_txt = match (gpu.fan_rpm, gpu.fan_percent) {
                    (Some(r), Some(p)) => format!("{r} RPM ({p}%)"),
                    (Some(r), None) => format!("{r} RPM"),
                    (None, Some(p)) => format!("{p}%"),
                    (None, None) => "—".to_string(),
                };
                card = card.child(stat_line(theme, tr(lang, "tray.popover.fan"), fan_txt));
            }
            root = root.child(card);
        }
    }

    if let Some(npu) = &d.npu_label {
        let util_str = d
            .npu_util_pct
            .map(|u| format!("{u:.0}%"))
            .unwrap_or_else(|| "—".to_string());
        let mut npu_card = hero_card(
            theme,
            "tray-popover-npu-card",
            format!("NPU / ANE · {npu}"),
            util_str,
            k.c.success.fg,
            None,
            d.npu_util_pct.map(|u| (u / 100.0).clamp(0.0, 1.0)),
        );
        if let Some(w) = d.npu_watts {
            npu_card = npu_card.child(kv_tile(
                theme,
                tr(lang, "menubar.power.draw"),
                format!("{w:.2} W"),
            ));
        }
        root = root.child(npu_card);
    }

    root
}

// ---------------------------------------------------------------------------
// Tab 3: RAM
// ---------------------------------------------------------------------------

fn render_ram_tab(snap: &TrayPopoverSnapshot, theme: &BroomieTheme) -> El {
    let k = &theme.kit;
    let lang = snap.lang;
    let d = &snap.details;
    let ratio = (snap.mem_percent / 100.0).clamp(0.0, 1.0);
    let accent = if snap.mem_percent >= 88.0 {
        k.c.danger.fg
    } else if snap.mem_percent >= 72.0 {
        k.c.warning.fg
    } else {
        k.c.info.fg
    };

    let pressure_pill = d
        .ram
        .as_ref()
        .and_then(|r| r.pressure_level.as_deref())
        .map(|lvl| {
            let lower = lvl.to_ascii_lowercase();
            let (fg, bg, border) = if lower.contains("crit") || lower.contains("red") {
                (k.c.danger.fg, k.c.danger.bg, k.c.danger.border)
            } else if lower.contains("warn") || lower.contains("yellow") {
                (k.c.warning.fg, k.c.warning.bg, k.c.warning.border)
            } else {
                (k.c.success.fg, k.c.success.bg, k.c.success.border)
            };
            status_pill(theme, lvl, fg, bg, border)
        });

    let mut summary = hero_card(
        theme,
        "tray-popover-ram-detail",
        format!(
            "{} · {} / {}",
            tr(lang, "tray.popover.ram"),
            format_bytes_localized(lang, snap.mem_used_bytes),
            format_bytes_localized(lang, snap.mem_total_bytes),
        ),
        format!("{:.0}%", snap.mem_percent),
        accent,
        pressure_pill,
        Some(ratio),
    )
    .child(mini_bars(
        &snap.mem_history,
        100.0,
        accent,
        k.c.layer_03,
        24.0,
    ));

    if let Some(ram) = &d.ram {
        let total = (ram.active_bytes
            + ram.wired_bytes
            + ram.compressed_bytes
            + ram.cached_bytes
            + ram.free_bytes)
            .max(1) as f32;
        let seg = |bytes: u64, color: Color| -> El {
            let pct = (bytes as f32 / total).max(0.0);
            if pct <= 0.005 {
                el().w(0.0).h(8.0)
            } else {
                el().grow(pct).h(8.0).fill(color)
            }
        };
        summary = summary
            .child(
                row()
                    .w_full()
                    .h(8.0)
                    .radius(4.0)
                    .gap(1.0)
                    .child(seg(ram.active_bytes, k.c.info.fg))
                    .child(seg(ram.wired_bytes, k.c.danger.fg))
                    .child(seg(ram.compressed_bytes, k.c.warning.fg))
                    .child(seg(ram.cached_bytes, k.c.success.fg))
                    .child(seg(ram.free_bytes, k.c.layer_03)),
            )
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .flex_wrap()
                    .shrink()
                    .gap(8.0)
                    .child(legend_dot(
                        theme,
                        tr(lang, "menubar.ram.active"),
                        k.c.info.fg,
                    ))
                    .child(legend_dot(
                        theme,
                        tr(lang, "menubar.ram.wired"),
                        k.c.danger.fg,
                    ))
                    .child(legend_dot(
                        theme,
                        tr(lang, "menubar.ram.compressed"),
                        k.c.warning.fg,
                    ))
                    .child(legend_dot(
                        theme,
                        tr(lang, "menubar.ram.cached"),
                        k.c.success.fg,
                    )),
            )
            .child(kv_grid_pair(
                theme,
                tr(lang, "menubar.ram.active"),
                format_bytes_localized(lang, ram.active_bytes),
                tr(lang, "menubar.ram.wired"),
                format_bytes_localized(lang, ram.wired_bytes),
            ))
            .child(kv_grid_pair(
                theme,
                tr(lang, "menubar.ram.compressed"),
                format_bytes_localized(lang, ram.compressed_bytes),
                tr(lang, "menubar.ram.cached"),
                format_bytes_localized(lang, ram.cached_bytes),
            ))
            .child(kv_grid_pair(
                theme,
                tr(lang, "menubar.ram.swap"),
                format!(
                    "{} / {}",
                    format_bytes_localized(lang, ram.swap_used_bytes),
                    format_bytes_localized(lang, ram.swap_total_bytes)
                ),
                tr(lang, "menubar.ram.pressure"),
                ram.pressure_level
                    .clone()
                    .unwrap_or_else(|| "—".to_string()),
            ));
        if ram.page_ins_per_sec.is_some()
            || ram.page_outs_per_sec.is_some()
            || ram.swap_ins_per_sec.is_some()
            || ram.swap_outs_per_sec.is_some()
        {
            let paging_txt = format!(
                "{:.0} / {:.0}/s",
                ram.page_ins_per_sec.unwrap_or(0.0),
                ram.page_outs_per_sec.unwrap_or(0.0)
            );
            let swap_rate_txt = format!(
                "{:.0} / {:.0}/s",
                ram.swap_ins_per_sec.unwrap_or(0.0),
                ram.swap_outs_per_sec.unwrap_or(0.0)
            );
            summary = summary.child(kv_grid_pair(
                theme,
                tr(lang, "menubar.ram.paging"),
                paging_txt,
                tr(lang, "menubar.ram.swap_rate"),
                swap_rate_txt,
            ));
        }
    }

    col()
        .key("tray-popover-panel-ram")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(summary)
        .child(render_compact_hogs(snap, theme, true))
}

fn legend_dot(theme: &BroomieTheme, label: impl Into<String>, color: Color) -> El {
    let k = &theme.kit;
    row()
        .gap(4.0)
        .center_y()
        .shrink()
        .child(el().size(6.0, 6.0).radius(3.0).fill(color).shrink())
        .child(
            text(label.into())
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
}

// ---------------------------------------------------------------------------
// Tab 4: Disk
// ---------------------------------------------------------------------------

fn render_disk_tab(snap: &TrayPopoverSnapshot, theme: &BroomieTheme) -> El {
    let k = &theme.kit;
    let lang = snap.lang;
    let d = &snap.details;
    let mut root = col()
        .key("tray-popover-panel-disk")
        .w_full()
        .min_w(0.0)
        .gap(8.0);

    if d.disks.is_empty() {
        root = root.child(
            card_box("tray-popover-disk-empty", theme)
                .child(section_header(
                    theme,
                    tr(lang, "menubar.mod.disk"),
                    k.c.warning.fg,
                    None,
                ))
                .child(
                    text(tr(lang, "menubar.disk.none"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    } else {
        let mut list = card_box("tray-popover-disk-volumes", theme).child(section_header(
            theme,
            tr(lang, "menubar.mod.disk"),
            k.c.warning.fg,
            Some(status_pill(
                theme,
                d.disks.len().to_string(),
                k.c.text_muted,
                k.c.layer_03,
                k.c.border_muted,
            )),
        ));
        for (idx, vol) in d.disks.iter().take(4).enumerate() {
            let used = vol.total_bytes.saturating_sub(vol.available_bytes);
            let ratio = if vol.total_bytes > 0 {
                (used as f64 / vol.total_bytes as f64).clamp(0.0, 1.0) as f32
            } else {
                0.0
            };
            let pct_str = format!("{:.0}%", ratio * 100.0);
            list = list.child(
                col()
                    .key(format!("tray-popover-disk-vol-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(7.0)
                    .gap(5.0)
                    .radius(k.radius.xs)
                    .fill(k.c.layer_03)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .center_y()
                            .child(
                                text(format!("{} ({})", vol.name, vol.mount_point))
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base)
                                    .truncate()
                                    .shrink()
                                    .grow(1.0)
                                    .min_w(0.0),
                            )
                            .child(status_pill(
                                theme,
                                pct_str,
                                if ratio >= 0.9 {
                                    k.c.danger.fg
                                } else if ratio >= 0.75 {
                                    k.c.warning.fg
                                } else {
                                    k.c.info.fg
                                },
                                k.c.layer_02,
                                k.c.border_muted,
                            )),
                    )
                    .child(Progress::new(Some(ratio)).build(k))
                    .child(kv_grid_pair(
                        theme,
                        tr(lang, "menubar.mod.disk"),
                        format!(
                            "{} / {}",
                            format_bytes_localized(lang, vol.available_bytes),
                            format_bytes_localized(lang, vol.total_bytes)
                        ),
                        tr(lang, "menubar.disk.io"),
                        format!(
                            "R {} · W {}",
                            d.speed_unit.format_rate(vol.read_bps),
                            d.speed_unit.format_rate(vol.write_bps)
                        ),
                    )),
            );
        }
        root = root.child(list);
    }

    if !d.smart_disks.is_empty() {
        let mut smart = card_box("tray-popover-disk-smart", theme).child(section_header(
            theme,
            "S.M.A.R.T.",
            k.c.success.fg,
            None,
        ));
        let wear_label = capitalize_first(tr_args(lang, "menubar.disk.smart_wear", &[""]).trim());
        for (idx, sd) in d.smart_disks.iter().take(4).enumerate() {
            let label = sd.model.as_deref().unwrap_or(&sd.device);
            let (health_lbl, fg, bg, border) = match sd.healthy {
                Some(true) => (
                    tr(lang, "menubar.disk.smart_ok"),
                    k.c.success.fg,
                    k.c.success.bg,
                    k.c.success.border,
                ),
                Some(false) => (
                    tr(lang, "menubar.disk.smart_fail"),
                    k.c.danger.fg,
                    k.c.danger.bg,
                    k.c.danger.border,
                ),
                None => ("?", k.c.text_muted, k.c.layer_02, k.c.border_muted),
            };
            let temp = sd
                .temp_c
                .map(|c| d.temp_unit.format_celsius(c))
                .unwrap_or_else(|| "—".to_string());
            let wear = sd
                .wear_pct
                .map(|w| format!("{w}%"))
                .unwrap_or_else(|| "—".to_string());

            let mut item = col()
                .key(format!("tray-popover-smart-disk-{idx}"))
                .w_full()
                .min_w(0.0)
                .padding(7.0)
                .gap(5.0)
                .radius(k.radius.xs)
                .fill(k.c.layer_03)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .center_y()
                        .child(
                            text(label.to_string())
                                .font(k.ty.small_medium)
                                .color(k.c.text_base)
                                .truncate()
                                .shrink()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(status_pill(theme, health_lbl, fg, bg, border)),
                )
                .child(kv_grid_pair(
                    theme,
                    tr(lang, "tray.popover.temp"),
                    temp,
                    wear_label.clone(),
                    wear,
                ));
            if sd.power_on_hours.is_some() || sd.tbw.is_some() {
                item = item.child(kv_grid_pair(
                    theme,
                    "POH",
                    sd.power_on_hours
                        .map(|h| format!("{h}h"))
                        .unwrap_or_else(|| "—".to_string()),
                    "TBW",
                    sd.tbw
                        .map(|t| format!("{t:.1} TB"))
                        .unwrap_or_else(|| "—".to_string()),
                ));
            }
            smart = smart.child(item);
        }
        root = root.child(smart);
    }

    root
}

// ---------------------------------------------------------------------------
// Tab 5: Network (Full `exelban/stats` parity)
// ---------------------------------------------------------------------------

fn ip_copy_row(
    theme: &BroomieTheme,
    lang: Language,
    key: &'static str,
    label: &'static str,
    value: &str,
    extra_btn: Option<El>,
) -> El {
    let k = &theme.kit;
    let copy_val = value.to_string();
    let toast = tr(lang, "menubar.net.copied_toast").to_string();
    let mut r = row()
        .key(key)
        .w_full()
        .min_w(0.0)
        .flex_wrap()
        .shrink()
        .px(7.0)
        .py(5.0)
        .gap(6.0)
        .center_y()
        .radius(k.radius.xs)
        .fill(k.c.layer_03)
        .child(
            text(label)
                .font(k.ty.small)
                .color(k.c.text_faint)
                .shrink()
                .min_w(0.0),
        )
        .child(
            text(value.to_string())
                .font(theme.ty_mono_num)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .grow(1.0)
                .min_w(0.0),
        )
        .child(
            Button::new(tr(lang, "menubar.net.copy_ip"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut TrayPopoverState, _tx: &mut Tx| {
                    if let Some(b) = &s.bridge {
                        b.send(TrayOverlayAction::CopyText {
                            text: copy_val.clone(),
                            toast_message: toast.clone(),
                        });
                    }
                })
                .build(k)
                .key(format!("{key}-copy")),
        );
    if let Some(btn) = extra_btn {
        r = r.child(btn);
    }
    r
}

fn render_network_tab(state: &TrayPopoverState, theme: &BroomieTheme) -> El {
    let k = &theme.kit;
    let snap = &state.snapshot;
    let lang = snap.lang;
    let d = &snap.details;

    let rx_peak = d.net_rx_history.iter().copied().fold(128.0_f32, f32::max);
    let tx_peak = d.net_tx_history.iter().copied().fold(128.0_f32, f32::max);

    // 1. Dual side-by-side Download / Upload hero cards
    let dual_heroes = row()
        .key("tray-popover-net-detail")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .padding(9.0)
                .gap(5.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(4.0)
                        .center_y()
                        .child(
                            el().size(6.0, 6.0)
                                .radius(3.0)
                                .fill(k.c.success.fg)
                                .shrink(),
                        )
                        .child(
                            text(format!("↓ {}", tr(lang, "menubar.net.download")))
                                .font(k.ty.small_medium)
                                .color(k.c.text_muted)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        ),
                )
                .child(
                    text(d.speed_unit.format_rate(snap.net_rx_bps))
                        .font(theme.ty_mono_num)
                        .color(k.c.success.fg)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(mini_bars(
                    &d.net_rx_history,
                    rx_peak,
                    k.c.success.fg,
                    k.c.layer_03,
                    22.0,
                )),
        )
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .padding(9.0)
                .gap(5.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(4.0)
                        .center_y()
                        .child(el().size(6.0, 6.0).radius(3.0).fill(k.c.info.fg).shrink())
                        .child(
                            text(format!("↑ {}", tr(lang, "menubar.net.upload")))
                                .font(k.ty.small_medium)
                                .color(k.c.text_muted)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        ),
                )
                .child(
                    text(d.speed_unit.format_rate(snap.net_tx_bps))
                        .font(theme.ty_mono_num)
                        .color(k.c.info.fg)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(mini_bars(
                    &d.net_tx_history,
                    tx_peak,
                    k.c.info.fg,
                    k.c.layer_03,
                    22.0,
                )),
        );

    let mut root = col()
        .key("tray-popover-panel-network")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(dual_heroes);

    if let Some(net) = &d.network {
        // 2. IP & Connectivity card
        let online_state = network_online_state(net, snap.net_rx_bps, snap.net_tx_bps);
        let mut status_badges = row().flex_wrap().shrink().min_w(0.0).gap(4.0).center_y();
        let (status_lbl, status_fg, status_bg, status_border) = match online_state {
            Some(true) => (
                tr(lang, "menubar.net.status_online"),
                k.c.success.fg,
                k.c.success.bg,
                k.c.success.border,
            ),
            Some(false) => (
                tr(lang, "menubar.net.status_offline"),
                k.c.danger.fg,
                k.c.danger.bg,
                k.c.danger.border,
            ),
            None => ("—", k.c.text_muted, k.c.layer_03, k.c.border_muted),
        };
        status_badges = status_badges.child(status_pill(
            theme,
            status_lbl,
            status_fg,
            status_bg,
            status_border,
        ));
        if net.show_latency_probe
            && let Some(rtt) = net.latency_ms
        {
            status_badges = status_badges.child(status_pill(
                theme,
                format!("{} {:.0} ms", tr(lang, "menubar.net.latency"), rtt),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            ));
        }

        let mut ip_card = card_box("tray-popover-net-ip-card", theme).child(section_header(
            theme,
            tr(lang, "menubar.mod.network"),
            k.c.success.fg,
            Some(status_badges),
        ));

        if let Some(ip4) = &net.ipv4 {
            ip_card = ip_card.child(ip_copy_row(
                theme,
                lang,
                "tray-popover-net-ipv4-row",
                tr(lang, "menubar.net.internal_ip"),
                ip4,
                None,
            ));
        }
        if let Some(ip6) = &net.ipv6 {
            ip_card = ip_card.child(ip_copy_row(
                theme,
                lang,
                "tray-popover-net-ipv6-row",
                "IPv6",
                ip6,
                None,
            ));
        }

        // Public IP row with Copy + Refresh (or Disabled / Unavailable state)
        if !net.show_public_ip {
            ip_card = ip_card.child(
                row()
                    .key("tray-popover-net-pubip-off")
                    .w_full()
                    .min_w(0.0)
                    .flex_wrap()
                    .shrink()
                    .px(7.0)
                    .py(5.0)
                    .gap(6.0)
                    .center_y()
                    .radius(k.radius.xs)
                    .fill(k.c.layer_03)
                    .child(
                        text(tr(lang, "menubar.net.public_ip"))
                            .font(k.ty.small)
                            .color(k.c.text_faint)
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(spacer())
                    .child(
                        Button::new(tr(lang, "menubar.net.public_ip_off"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Mini)
                            .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                                if let Some(b) = &s.bridge {
                                    b.send(TrayOverlayAction::ToggleShowPublicIp);
                                }
                            })
                            .build(k)
                            .key("tray-popover-net-enable-pubip-btn"),
                    ),
            );
        } else {
            let refresh_label = if net.public_ip_refreshing {
                format!("{}…", tr(lang, "menubar.net.refresh_ip"))
            } else {
                tr(lang, "menubar.net.refresh_ip").to_string()
            };
            let refresh_btn = Button::new(refresh_label)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .disabled(net.public_ip_refreshing)
                .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                    if let Some(b) = &s.bridge {
                        b.send(TrayOverlayAction::RefreshPublicIp);
                    }
                })
                .build(k)
                .key("tray-popover-net-refresh-ip-btn");

            if let Some(pub_ip) = &net.public_ip {
                ip_card = ip_card.child(ip_copy_row(
                    theme,
                    lang,
                    "tray-popover-net-pubip-row",
                    tr(lang, "menubar.net.public_ip"),
                    pub_ip,
                    Some(refresh_btn),
                ));
            } else {
                ip_card = ip_card.child(
                    row()
                        .key("tray-popover-net-pubip-unavailable")
                        .w_full()
                        .min_w(0.0)
                        .flex_wrap()
                        .shrink()
                        .px(7.0)
                        .py(5.0)
                        .gap(6.0)
                        .center_y()
                        .radius(k.radius.xs)
                        .fill(k.c.layer_03)
                        .child(
                            text(tr(lang, "menubar.net.public_ip"))
                                .font(k.ty.small)
                                .color(k.c.text_faint)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            text(tr(lang, "menubar.net.public_ip_unavailable"))
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .truncate()
                                .shrink()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(refresh_btn),
                );
            }
        }

        if net.gateway.is_some() || net.link_speed_mbps.is_some() {
            ip_card = ip_card.child(kv_grid_pair(
                theme,
                tr(lang, "menubar.net.gateway"),
                net.gateway.clone().unwrap_or_else(|| "—".to_string()),
                tr(lang, "menubar.net.link_speed"),
                net.link_speed_mbps
                    .map(|s| format!("{s} Mbps"))
                    .unwrap_or_else(|| "—".to_string()),
            ));
        }
        if net.dns_encrypted_label.is_some() || net.wifi_ssid.is_some() {
            let wifi_val = net
                .wifi_ssid
                .as_ref()
                .map(|ssid| {
                    net.wifi_rssi_dbm
                        .map(|r| format!("{ssid} ({r} dBm)"))
                        .unwrap_or_else(|| ssid.clone())
                })
                .unwrap_or_else(|| "—".to_string());
            ip_card = ip_card.child(kv_grid_pair(
                theme,
                tr(lang, "menubar.net.dns"),
                net.dns_encrypted_label
                    .clone()
                    .unwrap_or_else(|| "—".to_string()),
                "Wi-Fi",
                wifi_val,
            ));
        }
        if let Some(sec) = &net.wifi_security {
            let ch = net
                .wifi_channel
                .as_ref()
                .map(|c| format!(" · ch {c}"))
                .unwrap_or_default();
            ip_card = ip_card.child(stat_line(
                theme,
                tr(lang, "menubar.net.security"),
                format!("{sec}{ch}"),
            ));
        }
        root = root.child(ip_card);

        // 3. Data Usage card with Export (CSV/JSON/MD) & 2-step Reset confirm
        let since_badge = net.usage_since_date.as_deref().map(|date| {
            status_pill(
                theme,
                tr_fmt(lang, "menubar.net.usage_since", &[("date", date)]),
                k.c.text_muted,
                k.c.layer_03,
                k.c.border_muted,
            )
        });
        let session_rx = net.usage_session_rx.unwrap_or(net.total_rx_bytes);
        let session_tx = net.usage_session_tx.unwrap_or(net.total_tx_bytes);
        let cum_rx = net.usage_cumulative_rx.unwrap_or(net.total_rx_bytes);
        let cum_tx = net.usage_cumulative_tx.unwrap_or(net.total_tx_bytes);

        let reset_label = if state.confirm_reset_usage {
            tr(lang, "menubar.net.reset_confirm")
        } else {
            tr(lang, "menubar.net.reset_btn")
        };
        let reset_variant = if state.confirm_reset_usage {
            ButtonVariant::Danger
        } else {
            ButtonVariant::Outline
        };

        let mut action_row = row()
            .w_full()
            .min_w(0.0)
            .flex_wrap()
            .shrink()
            .gap(4.0)
            .center_y()
            .child(
                text(tr(lang, "menubar.net.export_btn"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .shrink()
                    .min_w(0.0),
            )
            .child(
                Button::new(tr(lang, "menubar.net.export_csv"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                        if let Some(b) = &s.bridge {
                            b.send(TrayOverlayAction::ExportNetworkUsage(
                                NetworkUsageExportFormat::Csv,
                            ));
                        }
                    })
                    .build(k)
                    .key("tray-popover-net-export-csv"),
            )
            .child(
                Button::new(tr(lang, "menubar.net.export_json"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                        if let Some(b) = &s.bridge {
                            b.send(TrayOverlayAction::ExportNetworkUsage(
                                NetworkUsageExportFormat::Json,
                            ));
                        }
                    })
                    .build(k)
                    .key("tray-popover-net-export-json"),
            )
            .child(
                Button::new(tr(lang, "menubar.net.export_md"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                        if let Some(b) = &s.bridge {
                            b.send(TrayOverlayAction::ExportNetworkUsage(
                                NetworkUsageExportFormat::Markdown,
                            ));
                        }
                    })
                    .build(k)
                    .key("tray-popover-net-export-md"),
            )
            .child(spacer());
        if state.confirm_reset_usage {
            action_row = action_row.child(
                Button::new(tr(lang, "jobs.cancel_task"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                        s.confirm_reset_usage = false;
                    })
                    .build(k)
                    .key("tray-popover-net-reset-cancel-btn"),
            );
        }
        action_row = action_row.child(
            Button::new(reset_label)
                .variant(reset_variant)
                .control_size(ControlSize::Mini)
                .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                    if s.confirm_reset_usage {
                        s.confirm_reset_usage = false;
                        if let Some(b) = &s.bridge {
                            b.send(TrayOverlayAction::ResetNetworkUsage);
                        }
                    } else {
                        s.confirm_reset_usage = true;
                    }
                })
                .build(k)
                .key("tray-popover-net-reset-btn"),
        );

        let usage_card = card_box("tray-popover-net-usage-card", theme)
            .child(section_header(
                theme,
                tr(lang, "menubar.net.usage_title"),
                k.c.info.fg,
                since_badge,
            ))
            .child(kv_grid_pair(
                theme,
                tr(lang, "menubar.net.usage_session"),
                format!(
                    "↓{} · ↑{}",
                    format_bytes_localized(lang, session_rx),
                    format_bytes_localized(lang, session_tx)
                ),
                tr(lang, "menubar.net.usage_cumulative"),
                format!(
                    "↓{} · ↑{}",
                    format_bytes_localized(lang, cum_rx),
                    format_bytes_localized(lang, cum_tx)
                ),
            ))
            .child(stat_line(
                theme,
                tr(lang, "menubar.net.totals"),
                format!(
                    "↓{} · ↑{}",
                    format_bytes_localized(lang, net.total_rx_bytes),
                    format_bytes_localized(lang, net.total_tx_bytes)
                ),
            ))
            .child(stat_line(
                theme,
                tr(lang, "menubar.net.reset_schedule"),
                tr(lang, net.usage_reset_schedule.i18n_key()),
            ))
            .child(action_row);
        root = root.child(usage_card);

        // 4. Interfaces card (ALL non-loopback interfaces up to 6)
        let mut ifaces_card =
            card_box("tray-popover-net-ifaces-card", theme).child(section_header(
                theme,
                tr(lang, "menubar.net.interfaces"),
                k.c.warning.fg,
                Some(status_pill(
                    theme,
                    net.interfaces.len().to_string(),
                    k.c.text_muted,
                    k.c.layer_03,
                    k.c.border_muted,
                )),
            ));
        if net.interfaces.is_empty() {
            ifaces_card = ifaces_card.child(
                text(tr(lang, "menubar.net.no_interfaces"))
                    .font(k.ty.small)
                    .color(k.c.text_faint)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        } else {
            for (idx, iface) in net.interfaces.iter().take(6).enumerate() {
                let (type_key, type_fg, type_bg, type_border) = if iface.is_wifi {
                    (
                        "menubar.net.iface_wifi",
                        k.c.info.fg,
                        k.c.info.bg,
                        k.c.info.border,
                    )
                } else if iface.is_virtual {
                    (
                        "menubar.net.iface_virtual",
                        k.c.warning.fg,
                        k.c.warning.bg,
                        k.c.warning.border,
                    )
                } else {
                    (
                        "menubar.net.iface_eth",
                        k.c.success.fg,
                        k.c.success.bg,
                        k.c.success.border,
                    )
                };
                let mut top = row()
                    .w_full()
                    .min_w(0.0)
                    .flex_wrap()
                    .shrink()
                    .gap(5.0)
                    .center_y()
                    .child(
                        el().size(6.0, 6.0)
                            .radius(3.0)
                            .fill(if iface.is_up {
                                k.c.success.fg
                            } else {
                                k.c.text_faint
                            })
                            .shrink(),
                    )
                    .child(
                        text(iface.name.clone())
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(status_pill(
                        theme,
                        tr(lang, type_key),
                        type_fg,
                        type_bg,
                        type_border,
                    ));
                if let Some(speed) = iface.link_speed_mbps {
                    top = top.child(spacer()).child(
                        text(format!("{speed} Mbps"))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_muted)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    );
                }

                let mut item = col()
                    .key(format!("tray-popover-net-iface-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(7.0)
                    .gap(4.0)
                    .radius(k.radius.xs)
                    .fill(k.c.layer_03)
                    .child(top);

                if let Some(ip4) = &iface.ipv4 {
                    item = item.child(stat_line(theme, "IPv4", ip4.clone()));
                }
                if let Some(ip6) = &iface.ipv6 {
                    item = item.child(stat_line(theme, "IPv6", ip6.clone()));
                }
                if let Some(mac) = &iface.mac_address {
                    item = item.child(stat_line(theme, tr(lang, "menubar.net.mac"), mac.clone()));
                }
                if !iface.dns_servers.is_empty() {
                    item = item.child(stat_line(
                        theme,
                        tr(lang, "menubar.net.dns"),
                        iface.dns_servers.join(", "),
                    ));
                }
                if iface.rx_bytes > 0 || iface.tx_bytes > 0 {
                    item = item.child(stat_line(
                        theme,
                        tr(lang, "menubar.net.usage_cumulative"),
                        format!(
                            "↓{} · ↑{}",
                            format_bytes_localized(lang, iface.rx_bytes),
                            format_bytes_localized(lang, iface.tx_bytes)
                        ),
                    ));
                }
                ifaces_card = ifaces_card.child(item);
            }
        }
        root = root.child(ifaces_card);

        // 5. Top Network Processes card (up to 5)
        if !net.top_net_procs.is_empty() {
            let mut procs = card_box("tray-popover-net-procs", theme).child(section_header(
                theme,
                tr(lang, "tray.popover.top_hogs"),
                k.c.success.fg,
                None,
            ));
            for (idx, (name, pid, bps)) in net.top_net_procs.iter().take(5).enumerate() {
                procs = procs.child(
                    stat_line(
                        theme,
                        format!("{name} ({pid})"),
                        d.speed_unit.format_rate(*bps),
                    )
                    .key(format!("tray-popover-net-proc-{idx}")),
                );
            }
            root = root.child(procs);
        }
    }

    root
}

// ---------------------------------------------------------------------------
// Tab 6: Power / Sensors / Bluetooth
// ---------------------------------------------------------------------------

fn render_power_tab(snap: &TrayPopoverSnapshot, theme: &BroomieTheme) -> El {
    let k = &theme.kit;
    let lang = snap.lang;
    let d = &snap.details;
    let mut root = col()
        .key("tray-popover-panel-power")
        .w_full()
        .min_w(0.0)
        .gap(8.0);

    if let Some(bat) = &d.battery
        && bat.present
    {
        let pct = bat.percent.unwrap_or(0.0).clamp(0.0, 100.0);
        let state_lbl = if bat.charging {
            tr(lang, "menubar.bat.charging")
        } else {
            tr(lang, "menubar.bat.discharging")
        };
        let (fg, bg, border) = if bat.charging {
            (k.c.success.fg, k.c.success.bg, k.c.success.border)
        } else if pct <= 20.0 {
            (k.c.danger.fg, k.c.danger.bg, k.c.danger.border)
        } else {
            (k.c.info.fg, k.c.info.bg, k.c.info.border)
        };
        let mut card = hero_card(
            theme,
            "tray-popover-battery-card",
            tr(lang, "menubar.mod.battery"),
            format!("{pct:.0}%"),
            fg,
            Some(status_pill(theme, state_lbl, fg, bg, border)),
            Some(pct / 100.0),
        );
        if bat.max_capacity_percent.is_some() || bat.cycle_count.is_some() {
            card = card.child(kv_grid_pair(
                theme,
                tr(lang, "menubar.bat.health"),
                bat.max_capacity_percent
                    .map(|h| format!("{h:.0}%"))
                    .unwrap_or_else(|| "—".to_string()),
                tr(lang, "menubar.bat.cycles"),
                bat.cycle_count
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "—".to_string()),
            ));
        }
        if bat.time_remaining_mins.is_some() || bat.power_watts.is_some() {
            card = card.child(kv_grid_pair(
                theme,
                tr(lang, "menubar.bat.time_left"),
                bat.time_remaining_mins
                    .map(|m| format!("{}h {:02}m", m / 60, m % 60))
                    .unwrap_or_else(|| "—".to_string()),
                tr(lang, "menubar.power.draw"),
                bat.power_watts
                    .map(|w| format!("{w:+.1} W"))
                    .unwrap_or_else(|| "—".to_string()),
            ));
        }
        if bat.adapter_watts.is_some() || bat.temp_c.is_some() {
            card = card.child(kv_grid_pair(
                theme,
                tr(lang, "menubar.bat.adapter"),
                bat.adapter_watts
                    .map(|w| format!("{w} W"))
                    .unwrap_or_else(|| "—".to_string()),
                tr(lang, "tray.popover.temp"),
                bat.temp_c
                    .map(|t| d.temp_unit.format_celsius(t))
                    .unwrap_or_else(|| "—".to_string()),
            ));
        }
        root = root.child(card);
    }

    // Power rails, fans, thermal throttle & thermal zones (hidden when empty!)
    let has_sensors_data = d.power_rails.soc_model.is_some()
        || d.power_rails.pkg_watts.is_some()
        || d.power_rails.cpu_watts.is_some()
        || d.power_rails.gpu_watts.is_some()
        || d.power_rails.ane_watts.is_some()
        || d.power_rails.throttle_state != ThermalThrottleState::Unknown
        || !d.fans.is_empty()
        || !d.thermals.is_empty();
    if has_sensors_data {
        let throttle_pill =
            (d.power_rails.throttle_state != ThermalThrottleState::Unknown).then(|| {
                let (key, fg, bg, border) = match d.power_rails.throttle_state {
                    ThermalThrottleState::Nominal => (
                        "monitor.throttle.nominal",
                        k.c.success.fg,
                        k.c.success.bg,
                        k.c.success.border,
                    ),
                    ThermalThrottleState::Fair => (
                        "monitor.throttle.fair",
                        k.c.warning.fg,
                        k.c.warning.bg,
                        k.c.warning.border,
                    ),
                    ThermalThrottleState::Serious | ThermalThrottleState::Critical => (
                        if d.power_rails.throttle_state == ThermalThrottleState::Serious {
                            "monitor.throttle.serious"
                        } else {
                            "monitor.throttle.critical"
                        },
                        k.c.danger.fg,
                        k.c.danger.bg,
                        k.c.danger.border,
                    ),
                    ThermalThrottleState::Unknown => (
                        "monitor.throttle.unknown",
                        k.c.text_muted,
                        k.c.layer_03,
                        k.c.border_muted,
                    ),
                };
                status_pill(
                    theme,
                    format!(
                        "{}: {}",
                        tr(lang, "menubar.sensors.throttle"),
                        tr(lang, key)
                    ),
                    fg,
                    bg,
                    border,
                )
            });
        let mut sensors = card_box("tray-popover-sensors-card", theme).child(section_header(
            theme,
            tr(lang, "menubar.mod.sensors"),
            k.c.warning.fg,
            throttle_pill,
        ));
        if let Some(soc) = &d.power_rails.soc_model {
            sensors = sensors.child(stat_line(theme, "SoC", soc.clone()));
        }
        if d.power_rails.pkg_watts.is_some() || d.power_rails.cpu_watts.is_some() {
            sensors = sensors.child(kv_grid_pair(
                theme,
                "Package",
                d.power_rails
                    .pkg_watts
                    .map(|w| format!("{w:.1} W"))
                    .unwrap_or_else(|| "—".to_string()),
                "CPU",
                d.power_rails
                    .cpu_watts
                    .map(|w| format!("{w:.1} W"))
                    .unwrap_or_else(|| "—".to_string()),
            ));
        }
        if d.power_rails.gpu_watts.is_some() || d.power_rails.ane_watts.is_some() {
            sensors = sensors.child(kv_grid_pair(
                theme,
                "GPU",
                d.power_rails
                    .gpu_watts
                    .map(|w| format!("{w:.1} W"))
                    .unwrap_or_else(|| "—".to_string()),
                "ANE",
                d.power_rails
                    .ane_watts
                    .map(|w| format!("{w:.2} W"))
                    .unwrap_or_else(|| "—".to_string()),
            ));
        }
        for (idx, fan) in d.fans.iter().take(4).enumerate() {
            let val = fan
                .percent
                .map(|p| format!("{} RPM ({p:.0}%)", fan.rpm))
                .unwrap_or_else(|| format!("{} RPM", fan.rpm));
            sensors = sensors
                .child(stat_line(theme, &fan.label, val).key(format!("tray-popover-fan-{idx}")));
            if let Some(pct) = fan.percent {
                sensors = sensors.child(
                    Progress::new(Some((pct / 100.0).clamp(0.0, 1.0)))
                        .build(k)
                        .key(format!("tray-popover-fan-bar-{idx}")),
                );
            }
        }
        for (idx, tz) in d.thermals.iter().take(5).enumerate() {
            sensors = sensors.child(
                stat_line(theme, &tz.label, d.temp_unit.format_celsius(tz.temp_c))
                    .key(format!("tray-popover-thermal-{idx}")),
            );
        }
        root = root.child(sensors);
    }

    if !d.sleep_blockers.is_empty() {
        let mut blockers =
            card_box("tray-popover-sleep-blockers-card", theme).child(section_header(
                theme,
                tr(lang, "monitor.sleep_blockers.title"),
                k.c.danger.fg,
                Some(status_pill(
                    theme,
                    d.sleep_blockers.len().to_string(),
                    k.c.danger.fg,
                    k.c.danger.bg,
                    k.c.danger.border,
                )),
            ));
        for (idx, sb) in d.sleep_blockers.iter().take(4).enumerate() {
            let desc = if sb.reason.trim().is_empty() {
                sb.assertion_type.clone()
            } else {
                sb.reason.clone()
            };
            blockers = blockers.child(
                stat_line(theme, &sb.process_name, desc)
                    .key(format!("tray-popover-sleep-blocker-{idx}")),
            );
        }
        root = root.child(blockers);
    }

    // Bluetooth peripheral batteries
    let mut ble = card_box("tray-popover-bluetooth-card", theme).child(section_header(
        theme,
        tr(lang, "bluetooth.batteries_title"),
        k.c.info.fg,
        None,
    ));
    if snap.bluetooth_batteries.is_empty() {
        ble = ble.child(
            text(tr(lang, "menubar.ble.none"))
                .font(k.ty.small)
                .color(k.c.text_faint),
        );
    } else {
        for (idx, dev) in snap.bluetooth_batteries.iter().take(6).enumerate() {
            let pct = dev
                .percent
                .map(|p| format!("{p}%{}", if dev.charging { "+" } else { "" }))
                .unwrap_or_else(|| "—".to_string());
            ble = ble.child(stat_line(theme, &dev.name, pct).key(format!("tray-popover-bt-{idx}")));
        }
    }
    root.child(ble)
}

// ---------------------------------------------------------------------------
// Tab 7: Clock + Calendar
// ---------------------------------------------------------------------------

fn render_clock_tab(state: &TrayPopoverState, theme: &BroomieTheme) -> El {
    let k = &theme.kit;
    let snap = &state.snapshot;
    let lang = snap.lang;
    let d = &snap.details;
    let now_local = Local::now();
    let now_utc = Utc::now();
    let today = now_local.date_naive();

    let (cal_year, cal_month) =
        if state.calendar_year > 0 && (1..=12).contains(&state.calendar_month) {
            (state.calendar_year, state.calendar_month)
        } else {
            (today.year(), today.month())
        };

    let mut clocks_card = hero_card(
        theme,
        "tray-popover-clocks-card",
        tr(lang, "menubar.clock.local"),
        now_local.format("%H:%M").to_string(),
        k.c.info.fg,
        Some(status_pill(
            theme,
            now_local.format("%Y-%m-%d").to_string(),
            k.c.text_muted,
            k.c.layer_03,
            k.c.border_muted,
        )),
        None,
    );

    for (idx, wc) in d.world_clocks.iter().take(8).enumerate() {
        let (hhmm, offset, delta) = wc.format_at(now_utc, today);
        let delta_pill = match delta {
            1 => Some("+1d"),
            -1 => Some("-1d"),
            _ => None,
        };
        let mut r = row()
            .key(format!("tray-popover-world-clock-{idx}"))
            .w_full()
            .min_w(0.0)
            .px(7.0)
            .py(4.0)
            .gap(6.0)
            .center_y()
            .radius(k.radius.xs)
            .fill(k.c.layer_03)
            .child(
                text(format!("{} ({offset})", wc.label))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .truncate()
                    .shrink()
                    .grow(1.0)
                    .min_w(0.0),
            );
        if let Some(tag) = delta_pill {
            r = r.child(status_pill(
                theme,
                tag,
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            ));
        }
        r = r.child(
            text(hhmm)
                .font(theme.ty_mono_num)
                .color(k.c.text_base)
                .shrink()
                .min_w(0.0),
        );
        clocks_card = clocks_card.child(r);
    }

    let cal = build_calendar_month(cal_year, cal_month, today);
    let mut cal_card = card_box("tray-popover-calendar-card", theme).child(
        row()
            .w_full()
            .min_w(0.0)
            .center_y()
            .gap(4.0)
            .child(
                Button::new("‹")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .on_press(move |s: &mut TrayPopoverState, _tx: &mut Tx| {
                        let (y, m) = shift_year_month(cal_year, cal_month, -1);
                        s.calendar_year = y;
                        s.calendar_month = m;
                    })
                    .build(k)
                    .key("tray-popover-cal-prev"),
            )
            .child(spacer())
            .child(
                text(format!("{cal_year}-{cal_month:02}"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base),
            )
            .child(spacer())
            .child(
                Button::new(tr(lang, "gui.charts.time_today"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .on_press(|s: &mut TrayPopoverState, _tx: &mut Tx| {
                        s.calendar_year = 0;
                        s.calendar_month = 0;
                    })
                    .build(k)
                    .key("tray-popover-cal-today"),
            )
            .child(
                Button::new("›")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .on_press(move |s: &mut TrayPopoverState, _tx: &mut Tx| {
                        let (y, m) = shift_year_month(cal_year, cal_month, 1);
                        s.calendar_year = y;
                        s.calendar_month = m;
                    })
                    .build(k)
                    .key("tray-popover-cal-next"),
            ),
    );

    let mut hdr = row().w_full().min_w(0.0).gap(2.0);
    if d.show_week_numbers {
        hdr = hdr.child(
            el().w(24.0)
                .center()
                .child(text("W").font(k.ty.small).color(k.c.text_faint)),
        );
    }
    for (idx, wd_key) in [
        "menubar.clock.wd_mon",
        "menubar.clock.wd_tue",
        "menubar.clock.wd_wed",
        "menubar.clock.wd_thu",
        "menubar.clock.wd_fri",
        "menubar.clock.wd_sat",
        "menubar.clock.wd_sun",
    ]
    .iter()
    .enumerate()
    {
        let is_weekend = idx >= 5;
        hdr = hdr.child(
            el().grow(1.0)
                .center()
                .child(
                    text(tr(lang, wd_key))
                        .font(k.ty.small)
                        .color(if is_weekend {
                            k.c.warning.fg
                        } else {
                            k.c.text_muted
                        }),
                ),
        );
    }
    cal_card = cal_card.child(hdr);

    for (w_idx, week) in cal.weeks.iter().enumerate() {
        let mut r = row()
            .key(format!("tray-popover-cal-week-{w_idx}"))
            .w_full()
            .min_w(0.0)
            .gap(2.0)
            .center_y();
        if d.show_week_numbers {
            r = r.child(
                el().w(24.0).center().child(
                    text(format!("{:02}", week.iso_week))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_faint),
                ),
            );
        }
        for (idx, day) in week.days.iter().enumerate() {
            let is_weekend = idx >= 5;
            let fg = if day.is_today {
                k.c.info.fg
            } else if day.in_month {
                if is_weekend {
                    k.c.text_muted
                } else {
                    k.c.text_base
                }
            } else {
                k.c.text_faint
            };
            let bg = if day.is_today {
                k.c.info.bg
            } else if is_weekend && day.in_month {
                k.c.layer_03.alpha(0.45)
            } else {
                Color::TRANSPARENT
            };
            let mut cell = el().grow(1.0).py(3.0).radius(5.0).fill(bg).center().child(
                text(format!("{}", day.day))
                    .font(theme.ty_mono_num)
                    .color(fg),
            );
            if day.is_today {
                cell = cell.border(1.0, k.c.info.border);
            }
            r = r.child(cell);
        }
        cal_card = cal_card.child(r);
    }

    col()
        .key("tray-popover-panel-clock")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(clocks_card)
        .child(cal_card)
}

// ---------------------------------------------------------------------------
// Shared compact top-processes list for CPU & RAM tabs
// ---------------------------------------------------------------------------

fn render_compact_hogs(snap: &TrayPopoverSnapshot, theme: &BroomieTheme, sort_by_ram: bool) -> El {
    let k = &theme.kit;
    let lang = snap.lang;
    let mut hogs_col = card_box("tray-popover-tab-hogs", theme).child(section_header(
        theme,
        tr(lang, "tray.popover.top_hogs"),
        k.c.info.fg,
        None,
    ));
    if snap.top_hogs.is_empty() {
        return hogs_col.child(
            text(tr(lang, "tray.popover.top_hogs_empty"))
                .font(k.ty.small)
                .color(k.c.text_faint),
        );
    }
    let mut sorted: Vec<_> = snap.top_hogs.iter().collect();
    sorted.sort_by(|a, b| {
        let ac = if a.cpu_percent.is_finite() {
            a.cpu_percent
        } else {
            0.0
        };
        let bc = if b.cpu_percent.is_finite() {
            b.cpu_percent
        } else {
            0.0
        };
        if sort_by_ram {
            b.mem_bytes
                .cmp(&a.mem_bytes)
                .then_with(|| bc.total_cmp(&ac))
        } else {
            bc.total_cmp(&ac)
                .then_with(|| b.mem_bytes.cmp(&a.mem_bytes))
        }
    });
    for (idx, hog) in sorted.into_iter().take(5).enumerate() {
        let pid_kill = hog.pid;
        let pid_renice = hog.pid;
        hogs_col = hogs_col.child(
            row()
                .key(format!("tray-popover-tab-hog-{idx}"))
                .w_full()
                .min_w(0.0)
                .px(6.0)
                .py(4.0)
                .gap(4.0)
                .center_y()
                .radius(k.radius.xs)
                .fill(k.c.layer_03)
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
                    text(format!(
                        "{:.0}% · {}",
                        hog.cpu_percent,
                        format_bytes_localized(lang, hog.mem_bytes)
                    ))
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
                        .key(format!("tray-popover-tab-renice-{idx}")),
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
                        .key(format!("tray-popover-tab-kill-{idx}")),
                ),
        );
    }
    hogs_col
}
