//! Rich `exelban/stats`-inspired detail tabs rendered inside the Ambient Tray Live Popover:
//! CPU, GPU, RAM, Disk, Network, Power/Sensors/Bluetooth, and World Clock + Calendar.
//!
//! All text/bars wrap or truncate inside bounded width (`380..=420px`) at `ui_font_scale = 1.15`
//! across all 7 supported languages.

use broomie_core::monitor::{CoreClusterKind, ThermalThrottleState};
use broomie_core::{
    Language, NetworkSpeedUnit, TemperatureUnit, WorldClockEntry, build_calendar_month,
    shift_year_month,
};
use broomie_i18n::{tr, tr_args};
use chrono::{Datelike, Local, Utc};
use rune::{Color, El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Progress, ScrollBar};

use super::tray_overlay::{TrayOverlayAction, TrayPopoverSnapshot, TrayPopoverState};
use crate::state::format_bytes_localized;
use crate::theme::BroomieTheme;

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

/// Compact Wi-Fi/interface details for the Network tab.
#[derive(Debug, Clone, PartialEq)]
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
#[derive(Debug, Clone, Default, PartialEq)]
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
                })
                .build(k)
                .key(format!("tray-popover-tab-{}", target.id())),
        );
    }
    bar
}

fn scrollable_tab(panel: El, theme: &BroomieTheme) -> El {
    let k = &theme.kit;
    el().w_full()
        .min_w(0.0)
        .min_h(0.0)
        .grow(1.0)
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
        TrayPopoverTab::Network => {
            scrollable_tab(render_network_tab(&state.snapshot, theme), theme)
        }
        TrayPopoverTab::Power => scrollable_tab(render_power_tab(&state.snapshot, theme), theme),
        TrayPopoverTab::Clock => scrollable_tab(render_clock_tab(state, theme), theme),
    }
}

fn card_box(key: &'static str, theme: &BroomieTheme) -> El {
    let k = &theme.kit;
    col()
        .key(key)
        .w_full()
        .min_w(0.0)
        .padding(8.0)
        .gap(6.0)
        .radius(k.radius.sm)
        .fill(k.c.layer_02)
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

fn render_cpu_tab(snap: &TrayPopoverSnapshot, theme: &BroomieTheme) -> El {
    let k = &theme.kit;
    let lang = snap.lang;
    let d = &snap.details;
    let ratio = (snap.cpu_percent / 100.0).clamp(0.0, 1.0);

    let mut summary = card_box("tray-popover-cpu-detail", theme)
        .child(
            row()
                .w_full()
                .gap(6.0)
                .center_y()
                .child(
                    text(tr(lang, "tray.popover.cpu"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base),
                )
                .child(spacer())
                .child(
                    text(format!("{:.1}%", snap.cpu_percent))
                        .font(theme.ty_mono_num)
                        .color(k.c.info.fg),
                ),
        )
        .child(Progress::new(Some(ratio)).build(k))
        .child(mini_bars(
            &snap.cpu_history,
            100.0,
            k.c.info.fg,
            k.c.layer_03,
            26.0,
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
        format!("{} ({}P + {}E)", d.logical_cores, d.p_cores, d.e_cores)
    } else {
        d.logical_cores.to_string()
    };
    summary = summary
        .child(stat_line(
            theme,
            tr(lang, "menubar.cpu.load_avg"),
            format!(
                "{:.2} / {:.2} / {:.2}",
                d.load_avg[0], d.load_avg[1], d.load_avg[2]
            ),
        ))
        .child(stat_line(theme, tr(lang, "menubar.cpu.cores"), cores_desc))
        .child(stat_line(
            theme,
            tr(lang, "tray.popover.temp"),
            snap.cpu_temp_c
                .map(|c| d.temp_unit.format_celsius(c))
                .unwrap_or_else(|| "—".to_string()),
        ))
        .child(stat_line(
            theme,
            tr(lang, "menubar.cpu.uptime"),
            format_uptime(d.uptime_secs),
        ));

    let mut root = col()
        .key("tray-popover-panel-cpu")
        .w_full()
        .gap(8.0)
        .child(summary);

    if !d.cores.is_empty() {
        let mut core_grid = row().w_full().h(34.0).gap(2.0).items_end().a11y_hidden();
        for c in d.cores.iter().take(24) {
            let color = if c.is_performance {
                k.c.warning.fg
            } else if c.is_efficiency {
                k.c.success.fg
            } else {
                k.c.info.fg
            };
            let h = (34.0 * (c.percent / 100.0).clamp(0.06, 1.0)).max(2.0);
            core_grid = core_grid.child(el().grow(1.0).min_w(3.0).h(h).radius(1.5).fill(color));
        }
        root = root.child(
            card_box("tray-popover-cpu-cores", theme)
                .child(
                    text(tr(lang, "menubar.cpu.per_core"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(core_grid),
        );
    }

    root.child(render_compact_hogs(snap, theme))
}

fn render_gpu_tab(snap: &TrayPopoverSnapshot, theme: &BroomieTheme) -> El {
    let k = &theme.kit;
    let lang = snap.lang;
    let d = &snap.details;
    let mut root = col().key("tray-popover-panel-gpu").w_full().gap(8.0);

    if d.gpus.is_empty() {
        root = root.child(
            card_box("tray-popover-gpu-empty", theme).child(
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
            let mut card = col()
                .key(format!("tray-popover-gpu-{idx}"))
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(5.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .child(
                    row()
                        .w_full()
                        .gap(6.0)
                        .center_y()
                        .child(
                            text(format!("{} ({})", gpu.name, gpu.vendor))
                                .font(k.ty.small_medium)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(
                            text(
                                gpu.busy_percent
                                    .map(|p| format!("{p:.0}%"))
                                    .unwrap_or_else(|| "—".to_string()),
                            )
                            .font(theme.ty_mono_num)
                            .color(k.c.info.fg),
                        ),
                );
            if let Some(busy) = gpu.busy_percent {
                card = card.child(Progress::new(Some((busy / 100.0).clamp(0.0, 1.0))).build(k));
            }
            if let (Some(used), Some(total)) = (gpu.vram_used_bytes, gpu.vram_total_bytes)
                && total > 0
            {
                card = card.child(stat_line(
                    theme,
                    "VRAM",
                    format!(
                        "{} / {}",
                        format_bytes_localized(lang, used),
                        format_bytes_localized(lang, total)
                    ),
                ));
            }
            if let Some(temp) = gpu.temp_c {
                card = card.child(stat_line(
                    theme,
                    tr(lang, "tray.popover.temp"),
                    d.temp_unit.format_celsius(temp),
                ));
            }
            if let Some(w) = gpu.power_watts {
                card = card.child(stat_line(
                    theme,
                    tr(lang, "menubar.power.draw"),
                    format!("{w:.1} W"),
                ));
            }
            if gpu.core_clock_mhz.is_some() || gpu.mem_clock_mhz.is_some() {
                let clock_txt = format!(
                    "{} / {} MHz",
                    gpu.core_clock_mhz
                        .map(|m| m.to_string())
                        .unwrap_or_else(|| "—".to_string()),
                    gpu.mem_clock_mhz
                        .map(|m| m.to_string())
                        .unwrap_or_else(|| "—".to_string()),
                );
                card = card.child(stat_line(theme, tr(lang, "menubar.gpu.clocks"), clock_txt));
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
        let mut npu_card = card_box("tray-popover-npu-card", theme).child(stat_line(
            theme,
            "NPU / ANE",
            npu.clone(),
        ));
        if let Some(util) = d.npu_util_pct {
            npu_card = npu_card.child(Progress::new(Some((util / 100.0).clamp(0.0, 1.0))).build(k));
        }
        if let Some(w) = d.npu_watts {
            npu_card = npu_card.child(stat_line(
                theme,
                tr(lang, "menubar.power.draw"),
                format!("{w:.2} W"),
            ));
        }
        root = root.child(npu_card);
    }

    root
}

fn render_ram_tab(snap: &TrayPopoverSnapshot, theme: &BroomieTheme) -> El {
    let k = &theme.kit;
    let lang = snap.lang;
    let d = &snap.details;
    let ratio = (snap.mem_percent / 100.0).clamp(0.0, 1.0);

    let mut summary = card_box("tray-popover-ram-detail", theme)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .flex_wrap()
                .gap(6.0)
                .center_y()
                .child(
                    text(tr(lang, "tray.popover.ram"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .shrink()
                        .min_w(0.0),
                )
                .child(spacer())
                .child(
                    text(format!(
                        "{} / {} ({:.0}%)",
                        format_bytes_localized(lang, snap.mem_used_bytes),
                        format_bytes_localized(lang, snap.mem_total_bytes),
                        snap.mem_percent
                    ))
                    .font(theme.ty_mono_num)
                    .color(k.c.warning.fg)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
                ),
        )
        .child(Progress::new(Some(ratio)).build(k))
        .child(mini_bars(
            &snap.mem_history,
            100.0,
            k.c.warning.fg,
            k.c.layer_03,
            24.0,
        ));

    if let Some(ram) = &d.ram {
        // Segmented composition bar (Active / Wired / Compressed / Cached / Free)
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
            .child(stat_line(
                theme,
                tr(lang, "menubar.ram.active"),
                format_bytes_localized(lang, ram.active_bytes),
            ))
            .child(stat_line(
                theme,
                tr(lang, "menubar.ram.wired"),
                format_bytes_localized(lang, ram.wired_bytes),
            ))
            .child(stat_line(
                theme,
                tr(lang, "menubar.ram.compressed"),
                format_bytes_localized(lang, ram.compressed_bytes),
            ))
            .child(stat_line(
                theme,
                tr(lang, "menubar.ram.cached"),
                format_bytes_localized(lang, ram.cached_bytes),
            ))
            .child(stat_line(
                theme,
                tr(lang, "menubar.ram.swap"),
                format!(
                    "{} / {}",
                    format_bytes_localized(lang, ram.swap_used_bytes),
                    format_bytes_localized(lang, ram.swap_total_bytes)
                ),
            ));
        if let Some(pressure) = &ram.pressure_level {
            summary = summary.child(stat_line(
                theme,
                tr(lang, "menubar.ram.pressure"),
                pressure.clone(),
            ));
        }
        if ram.page_ins_per_sec.is_some() || ram.page_outs_per_sec.is_some() {
            summary = summary.child(stat_line(
                theme,
                tr(lang, "menubar.ram.paging"),
                format!(
                    "in {:.0}/s · out {:.0}/s",
                    ram.page_ins_per_sec.unwrap_or(0.0),
                    ram.page_outs_per_sec.unwrap_or(0.0)
                ),
            ));
        }
        if ram.swap_ins_per_sec.is_some() || ram.swap_outs_per_sec.is_some() {
            summary = summary.child(stat_line(
                theme,
                tr(lang, "menubar.ram.swap_rate"),
                format!(
                    "in {:.0}/s · out {:.0}/s",
                    ram.swap_ins_per_sec.unwrap_or(0.0),
                    ram.swap_outs_per_sec.unwrap_or(0.0)
                ),
            ));
        }
    }

    col()
        .key("tray-popover-panel-ram")
        .w_full()
        .gap(8.0)
        .child(summary)
        .child(render_compact_hogs(snap, theme))
}

fn render_disk_tab(snap: &TrayPopoverSnapshot, theme: &BroomieTheme) -> El {
    let k = &theme.kit;
    let lang = snap.lang;
    let d = &snap.details;
    let mut root = col().key("tray-popover-panel-disk").w_full().gap(8.0);

    if d.disks.is_empty() {
        root = root.child(
            card_box("tray-popover-disk-empty", theme).child(
                text(tr(lang, "menubar.disk.none"))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            ),
        );
    } else {
        let mut list = card_box("tray-popover-disk-volumes", theme);
        for vol in d.disks.iter().take(4) {
            let used = vol.total_bytes.saturating_sub(vol.available_bytes);
            let ratio = if vol.total_bytes > 0 {
                (used as f64 / vol.total_bytes as f64).clamp(0.0, 1.0) as f32
            } else {
                0.0
            };
            list = list.child(
                col()
                    .w_full()
                    .gap(3.0)
                    .child(stat_line(
                        theme,
                        format!("{} ({})", vol.name, vol.mount_point),
                        format!(
                            "{} / {}",
                            format_bytes_localized(lang, vol.available_bytes),
                            format_bytes_localized(lang, vol.total_bytes)
                        ),
                    ))
                    .child(Progress::new(Some(ratio)).build(k))
                    .child(stat_line(
                        theme,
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
        let mut smart = card_box("tray-popover-disk-smart", theme).child(
            text("S.M.A.R.T.")
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
        for sd in d.smart_disks.iter().take(4) {
            let label = sd.model.as_deref().unwrap_or(&sd.device);
            let health = match sd.healthy {
                Some(true) => tr(lang, "menubar.disk.smart_ok"),
                Some(false) => tr(lang, "menubar.disk.smart_fail"),
                None => "?",
            };
            let temp = sd
                .temp_c
                .map(|c| d.temp_unit.format_celsius(c))
                .unwrap_or_else(|| "—".to_string());
            let wear = sd
                .wear_pct
                .map(|w| format!("{w}%"))
                .unwrap_or_else(|| "—".to_string());
            let mut summary_parts = vec![
                health.to_string(),
                temp,
                tr_args(lang, "menubar.disk.smart_wear", &[&wear]),
            ];
            if let Some(poh) = sd.power_on_hours {
                summary_parts.push(format!("{poh}h"));
            }
            if let Some(tbw) = sd.tbw {
                summary_parts.push(format!("{tbw:.1} TBW"));
            }
            smart = smart.child(stat_line(theme, label, summary_parts.join(" · ")));
        }
        root = root.child(smart);
    }

    root
}

fn render_network_tab(snap: &TrayPopoverSnapshot, theme: &BroomieTheme) -> El {
    let k = &theme.kit;
    let lang = snap.lang;
    let d = &snap.details;

    let rx_peak = d.net_rx_history.iter().copied().fold(128.0_f32, f32::max);
    let tx_peak = d.net_tx_history.iter().copied().fold(128.0_f32, f32::max);

    let mut summary = card_box("tray-popover-net-detail", theme)
        .child(stat_line(
            theme,
            format!("↓ {}", tr(lang, "menubar.net.download")),
            d.speed_unit.format_rate(snap.net_rx_bps),
        ))
        .child(mini_bars(
            &d.net_rx_history,
            rx_peak,
            k.c.success.fg,
            k.c.layer_03,
            18.0,
        ))
        .child(stat_line(
            theme,
            format!("↑ {}", tr(lang, "menubar.net.upload")),
            d.speed_unit.format_rate(snap.net_tx_bps),
        ))
        .child(mini_bars(
            &d.net_tx_history,
            tx_peak,
            k.c.info.fg,
            k.c.layer_03,
            18.0,
        ));

    if let Some(net) = &d.network {
        summary = summary.child(stat_line(
            theme,
            tr(lang, "menubar.net.totals"),
            format!(
                "↓{} · ↑{}",
                format_bytes_localized(lang, net.total_rx_bytes),
                format_bytes_localized(lang, net.total_tx_bytes)
            ),
        ));
        if let Some(ssid) = &net.wifi_ssid {
            let extra = net
                .wifi_rssi_dbm
                .map(|r| format!(" ({r} dBm)"))
                .unwrap_or_default();
            summary = summary.child(stat_line(theme, "Wi-Fi", format!("{ssid}{extra}")));
        }
        if let Some(sec) = &net.wifi_security {
            let ch = net
                .wifi_channel
                .as_ref()
                .map(|c| format!(" · ch {c}"))
                .unwrap_or_default();
            summary = summary.child(stat_line(
                theme,
                tr(lang, "menubar.net.security"),
                format!("{sec}{ch}"),
            ));
        }
        if let Some(ip4) = &net.ipv4 {
            let iface = net.iface_name.as_deref().unwrap_or("IPv4");
            summary = summary.child(stat_line(theme, iface, ip4.clone()));
        }
        if let Some(ip6) = &net.ipv6 {
            summary = summary.child(stat_line(theme, "IPv6", ip6.clone()));
        }
        if let Some(gw) = &net.gateway {
            summary = summary.child(stat_line(
                theme,
                tr(lang, "menubar.net.gateway"),
                gw.clone(),
            ));
        }
        if let Some(speed) = net.link_speed_mbps {
            summary = summary.child(stat_line(
                theme,
                tr(lang, "menubar.net.link_speed"),
                format!("{speed} Mbps"),
            ));
        }
        if let Some(dns) = &net.dns_encrypted_label {
            summary = summary.child(stat_line(theme, "DNS", dns.clone()));
        }
    }

    let mut root = col()
        .key("tray-popover-panel-network")
        .w_full()
        .gap(8.0)
        .child(summary);
    if let Some(net) = &d.network
        && !net.top_net_procs.is_empty()
    {
        let mut procs = card_box("tray-popover-net-procs", theme).child(
            text(tr(lang, "tray.popover.top_hogs"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
        for (name, pid, bps) in net.top_net_procs.iter().take(4) {
            procs = procs.child(stat_line(
                theme,
                format!("{name} ({pid})"),
                d.speed_unit.format_rate(*bps),
            ));
        }
        root = root.child(procs);
    }
    root
}

fn render_power_tab(snap: &TrayPopoverSnapshot, theme: &BroomieTheme) -> El {
    let k = &theme.kit;
    let lang = snap.lang;
    let d = &snap.details;
    let mut root = col().key("tray-popover-panel-power").w_full().gap(8.0);

    if let Some(bat) = &d.battery
        && bat.present
    {
        let pct = bat.percent.unwrap_or(0.0).clamp(0.0, 100.0);
        let state_lbl = if bat.charging {
            tr(lang, "menubar.bat.charging")
        } else {
            tr(lang, "menubar.bat.discharging")
        };
        let mut card = card_box("tray-popover-battery-card", theme)
            .child(stat_line(
                theme,
                tr(lang, "menubar.mod.battery"),
                format!("{pct:.0}% · {state_lbl}"),
            ))
            .child(Progress::new(Some(pct / 100.0)).build(k));
        if let Some(health) = bat.max_capacity_percent {
            card = card.child(stat_line(
                theme,
                tr(lang, "menubar.bat.health"),
                format!("{health:.0}%"),
            ));
        }
        if let Some(cycles) = bat.cycle_count {
            card = card.child(stat_line(
                theme,
                tr(lang, "menubar.bat.cycles"),
                cycles.to_string(),
            ));
        }
        if let Some(mins) = bat.time_remaining_mins {
            card = card.child(stat_line(
                theme,
                tr(lang, "menubar.bat.time_left"),
                format!("{}h {:02}m", mins / 60, mins % 60),
            ));
        }
        if let Some(w) = bat.power_watts {
            card = card.child(stat_line(
                theme,
                tr(lang, "menubar.power.draw"),
                format!("{w:+.1} W"),
            ));
        }
        if let Some(ad) = bat.adapter_watts {
            card = card.child(stat_line(
                theme,
                tr(lang, "menubar.bat.adapter"),
                format!("{ad} W"),
            ));
        }
        if let Some(t) = bat.temp_c {
            card = card.child(stat_line(
                theme,
                tr(lang, "tray.popover.temp"),
                d.temp_unit.format_celsius(t),
            ));
        }
        root = root.child(card);
    }

    // Power rails, fans, thermal throttle & thermal zones
    let has_sensors_data = d.power_rails.soc_model.is_some()
        || d.power_rails.pkg_watts.is_some()
        || d.power_rails.cpu_watts.is_some()
        || d.power_rails.gpu_watts.is_some()
        || d.power_rails.ane_watts.is_some()
        || d.power_rails.throttle_state != ThermalThrottleState::Unknown
        || !d.fans.is_empty()
        || !d.thermals.is_empty();
    if has_sensors_data {
        let mut sensors = card_box("tray-popover-sensors-card", theme).child(
            text(tr(lang, "menubar.mod.sensors"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
        if let Some(soc) = &d.power_rails.soc_model {
            sensors = sensors.child(stat_line(theme, "SoC", soc.clone()));
        }
        if let Some(w) = d.power_rails.pkg_watts {
            sensors = sensors.child(stat_line(theme, "Package", format!("{w:.1} W")));
        }
        if let Some(w) = d.power_rails.cpu_watts {
            sensors = sensors.child(stat_line(theme, "CPU Power", format!("{w:.1} W")));
        }
        if let Some(w) = d.power_rails.gpu_watts {
            sensors = sensors.child(stat_line(theme, "GPU Power", format!("{w:.1} W")));
        }
        if let Some(w) = d.power_rails.ane_watts {
            sensors = sensors.child(stat_line(theme, "ANE Power", format!("{w:.2} W")));
        }
        if d.power_rails.throttle_state != ThermalThrottleState::Unknown {
            let throttle_label = match d.power_rails.throttle_state {
                ThermalThrottleState::Nominal => tr(lang, "monitor.throttle.nominal"),
                ThermalThrottleState::Fair => tr(lang, "monitor.throttle.fair"),
                ThermalThrottleState::Serious => tr(lang, "monitor.throttle.serious"),
                ThermalThrottleState::Critical => tr(lang, "monitor.throttle.critical"),
                ThermalThrottleState::Unknown => tr(lang, "monitor.throttle.unknown"),
            };
            sensors = sensors.child(stat_line(
                theme,
                tr(lang, "menubar.sensors.throttle"),
                throttle_label,
            ));
        }
        for fan in d.fans.iter().take(4) {
            let val = fan
                .percent
                .map(|p| format!("{} RPM ({p:.0}%)", fan.rpm))
                .unwrap_or_else(|| format!("{} RPM", fan.rpm));
            sensors = sensors.child(stat_line(theme, &fan.label, val));
        }
        for tz in d.thermals.iter().take(5) {
            sensors = sensors.child(stat_line(
                theme,
                &tz.label,
                d.temp_unit.format_celsius(tz.temp_c),
            ));
        }
        root = root.child(sensors);
    }

    if !d.sleep_blockers.is_empty() {
        let mut blockers = card_box("tray-popover-sleep-blockers-card", theme).child(
            text(tr(lang, "monitor.sleep_blockers.title"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
        for sb in d.sleep_blockers.iter().take(4) {
            let desc = if sb.reason.trim().is_empty() {
                sb.assertion_type.clone()
            } else {
                sb.reason.clone()
            };
            blockers = blockers.child(stat_line(theme, &sb.process_name, desc));
        }
        root = root.child(blockers);
    }

    // Bluetooth peripheral batteries
    let mut ble = card_box("tray-popover-bluetooth-card", theme).child(
        text(tr(lang, "bluetooth.batteries_title"))
            .font(k.ty.small_medium)
            .color(k.c.text_muted),
    );
    if snap.bluetooth_batteries.is_empty() {
        ble = ble.child(
            text(tr(lang, "menubar.ble.none"))
                .font(k.ty.small)
                .color(k.c.text_faint),
        );
    } else {
        for dev in snap.bluetooth_batteries.iter().take(6) {
            let pct = dev
                .percent
                .map(|p| format!("{p}%{}", if dev.charging { "+" } else { "" }))
                .unwrap_or_else(|| "—".to_string());
            ble = ble.child(stat_line(theme, &dev.name, pct));
        }
    }
    root.child(ble)
}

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

    let mut clocks_card = card_box("tray-popover-clocks-card", theme).child(stat_line(
        theme,
        tr(lang, "menubar.clock.local"),
        now_local.format("%H:%M · %Y-%m-%d").to_string(),
    ));
    for wc in d.world_clocks.iter().take(8) {
        let (hhmm, offset, delta) = wc.format_at(now_utc, today);
        let delta_tag = match delta {
            1 => " (+1d)",
            -1 => " (-1d)",
            _ => "",
        };
        clocks_card = clocks_card.child(stat_line(
            theme,
            format!("{} ({offset})", wc.label),
            format!("{hhmm}{delta_tag}"),
        ));
    }

    let cal = build_calendar_month(cal_year, cal_month, today);
    let mut cal_card = card_box("tray-popover-calendar-card", theme).child(
        row()
            .w_full()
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

    let mut hdr = row().w_full().gap(2.0);
    if d.show_week_numbers {
        hdr = hdr.child(
            el().w(24.0)
                .center()
                .child(text("W").font(k.ty.small).color(k.c.text_faint)),
        );
    }
    for wd_key in [
        "menubar.clock.wd_mon",
        "menubar.clock.wd_tue",
        "menubar.clock.wd_wed",
        "menubar.clock.wd_thu",
        "menubar.clock.wd_fri",
        "menubar.clock.wd_sat",
        "menubar.clock.wd_sun",
    ] {
        hdr = hdr.child(
            el().grow(1.0).center().child(
                text(tr(lang, wd_key))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            ),
        );
    }
    cal_card = cal_card.child(hdr);

    for week in &cal.weeks {
        let mut r = row().w_full().gap(2.0).center_y();
        if d.show_week_numbers {
            r = r.child(
                el().w(24.0).center().child(
                    text(format!("{:02}", week.iso_week))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_faint),
                ),
            );
        }
        for day in &week.days {
            let fg = if day.is_today {
                k.c.info.fg
            } else if day.in_month {
                k.c.text_base
            } else {
                k.c.text_faint
            };
            let cell = el()
                .grow(1.0)
                .py(2.0)
                .radius(4.0)
                .fill(if day.is_today {
                    k.c.info.bg
                } else {
                    Color::TRANSPARENT
                })
                .center()
                .child(
                    text(format!("{}", day.day))
                        .font(theme.ty_mono_num)
                        .color(fg),
                );
            r = r.child(cell);
        }
        cal_card = cal_card.child(r);
    }

    col()
        .key("tray-popover-panel-clock")
        .w_full()
        .gap(8.0)
        .child(clocks_card)
        .child(cal_card)
}

fn render_compact_hogs(snap: &TrayPopoverSnapshot, theme: &BroomieTheme) -> El {
    let k = &theme.kit;
    let lang = snap.lang;
    let mut hogs_col = card_box("tray-popover-tab-hogs", theme).child(
        text(tr(lang, "tray.popover.top_hogs"))
            .font(k.ty.small_medium)
            .color(k.c.text_muted),
    );
    if snap.top_hogs.is_empty() {
        return hogs_col.child(
            text(tr(lang, "tray.popover.top_hogs_empty"))
                .font(k.ty.small)
                .color(k.c.text_faint),
        );
    }
    for (idx, hog) in snap.top_hogs.iter().take(3).enumerate() {
        let pid_kill = hog.pid;
        let pid_renice = hog.pid;
        hogs_col = hogs_col.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(4.0)
                .center_y()
                .child(
                    text(format!("{} ({})", hog.name, hog.pid))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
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
