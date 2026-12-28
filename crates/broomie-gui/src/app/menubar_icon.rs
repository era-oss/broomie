//! Pure-Rust live RGBA renderer and compact readout formatter for the OS menu bar / system tray.
//!
//! Renders self-contained frosted-glass Retina strips (`Bars`, `Rings`, `Sparkline`, `Dial`,
//! `CompactText`, `IconOnly`) with zero extra crate dependencies. On macOS it produces a multi-scale
//! `1×` + `2×` `TrayIcon` at `20.0 pt` logical height (`40 px @ 2×`, strictly under macOS
//! `NSStatusBar.thickness` to prevent downscale blur); on Linux/Windows it produces a crisp
//! `44×44` square tray icon. Both modes are parameterized and unit-tested unconditionally without
//! any `#[cfg]` gates.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use broomie_core::{MenuBarModule, MenuBarStatsConfig, MenuBarWidgetStyle, NetworkSpeedUnit};
use chrono::{Datelike, Timelike};
use rune::TrayIcon;

use super::menubar_font::{
    FontPreset, draw_arrow_down, draw_arrow_up, draw_battery_glyph, draw_text, draw_text_centered,
    draw_text_right, measure_text,
};

/// Logical height in points for macOS menu bar strips (`< 22 pt` `NSStatusBar.thickness` to avoid
/// `ScaleProportionallyDown` blur).
pub const MENUBAR_LOGICAL_HEIGHT_PT: f32 = 20.0;
/// `2×` Retina pixel height for macOS combined menu bar strips.
pub const MENUBAR_STRIP_PIXEL_HEIGHT: u32 = 40;
/// Square pixel height for Linux/Windows fallback tray icons.
pub const MENUBAR_PIXEL_HEIGHT: u32 = 44;
/// Maximum pixel width for a macOS combined menu bar widget strip (`320 pt @ 2×`).
pub const MENUBAR_MAX_STRIP_WIDTH: u32 = 640;

const CAPSULE_MARGIN: f32 = 2.0;
const CAPSULE_HEIGHT: f32 = 36.0;
const CAPSULE_RADIUS: f32 = 10.0;
const CAPSULE_PAD_X: f32 = 10.0; // 2 px margin + 8 px inner padding
const CONTENT_TOP: f32 = 6.0;
const CONTENT_H: f32 = 28.0;
const VALUE_COL_W: f32 = 46.0;
const NET_VALUE_BOX_W: f32 = 72.0;
const NET_ARROW_W: f32 = 9.0;
const NET_ARROW_GAP: f32 = 3.0;
const NET_COL_W: f32 = NET_ARROW_W + NET_ARROW_GAP + NET_VALUE_BOX_W; // 84 px
const CLOCK_COL_W: f32 = 52.0;
const LABEL_TOP_Y: f32 = 5.0;
const VALUE_TOP_Y: f32 = 17.0;
const NET_ROW1_Y: f32 = 3.0;
const NET_ROW2_Y: f32 = 21.0;

/// Compact live telemetry inputs used to draw the menu bar icon and format its title text.
#[derive(Debug, Clone, Default)]
pub struct MenuBarLiveSample {
    pub cpu_percent: f32,
    pub gpu_percent: Option<f32>,
    pub mem_percent: f32,
    pub disk_used_percent: Option<f32>,
    pub net_rx_bps: f64,
    pub net_tx_bps: f64,
    pub battery_percent: Option<f32>,
    pub battery_charging: bool,
    pub cpu_temp_c: Option<f32>,
    pub bluetooth_avg_percent: Option<u8>,
    pub cpu_history: Vec<f32>,
    pub mem_history: Vec<f32>,
    pub net_history: Vec<f32>,
    pub dark_bar: bool,
}

impl MenuBarLiveSample {
    /// Returns a stable quantized hash for skipping redundant `Tray::set_icon` IPC updates.
    #[must_use]
    pub fn visual_fingerprint(&self, cfg: &MenuBarStatsConfig, wide_strip: bool) -> u64 {
        self.visual_fingerprint_at(cfg, wide_strip, chrono::Local::now())
    }

    /// Returns a stable quantized hash evaluated against a caller-supplied local timestamp.
    #[must_use]
    pub fn visual_fingerprint_at(
        &self,
        cfg: &MenuBarStatsConfig,
        wide_strip: bool,
        now: chrono::DateTime<chrono::Local>,
    ) -> u64 {
        let mut h = DefaultHasher::new();
        wide_strip.hash(&mut h);
        self.dark_bar.hash(&mut h);
        cfg.widget_style.hash(&mut h);
        cfg.show_title_text.hash(&mut h);
        cfg.show_separators.hash(&mut h);
        cfg.module_spacing.hash(&mut h);
        cfg.paused.hash(&mut h);
        cfg.temperature_unit.hash(&mut h);
        cfg.network_speed_unit.hash(&mut h);
        cfg.enabled_modules.hash(&mut h);
        (clamp_pct(self.cpu_percent).round() as i32).hash(&mut h);
        (clamp_pct(self.cpu_percent) >= 85.0).hash(&mut h);
        (clamp_pct(self.cpu_percent) >= 70.0).hash(&mut h);
        let gpu_opt = self.gpu_percent.filter(|v| v.is_finite());
        gpu_opt.map(|v| clamp_pct(v).round() as i32).hash(&mut h);
        gpu_opt.is_some_and(|v| clamp_pct(v) >= 85.0).hash(&mut h);
        (clamp_pct(self.mem_percent).round() as i32).hash(&mut h);
        (clamp_pct(self.mem_percent) >= 88.0).hash(&mut h);
        let disk_opt = self.disk_used_percent.filter(|v| v.is_finite());
        disk_opt.map(|v| clamp_pct(v).round() as i32).hash(&mut h);
        disk_opt.is_some_and(|v| clamp_pct(v) >= 90.0).hash(&mut h);
        if cfg.is_module_enabled(MenuBarModule::Network) {
            hash_net_bucket(cfg.network_speed_unit, self.net_rx_bps, &mut h);
            hash_net_bucket(cfg.network_speed_unit, self.net_tx_bps, &mut h);
        }
        let bat_opt = self.battery_percent.filter(|v| v.is_finite());
        bat_opt.map(|v| clamp_pct(v).round() as i32).hash(&mut h);
        bat_opt.is_some_and(|v| clamp_pct(v) < 20.0).hash(&mut h);
        bat_opt.is_some_and(|v| clamp_pct(v) < 35.0).hash(&mut h);
        self.battery_charging.hash(&mut h);
        let temp_opt = self.cpu_temp_c.filter(|v| v.is_finite());
        temp_opt
            .map(|v| cfg.temperature_unit.convert_from_celsius(v).round() as i32)
            .hash(&mut h);
        temp_opt.is_some_and(|v| v >= 82.0).hash(&mut h);
        temp_opt.is_some_and(|v| v >= 68.0).hash(&mut h);
        self.bluetooth_avg_percent.hash(&mut h);
        if cfg.widget_style == MenuBarWidgetStyle::Sparkline {
            self.cpu_history.len().min(16).hash(&mut h);
            for &v in self.cpu_history.iter().rev().take(16) {
                (sanitize_finite(v, 0.0).round() as i32).hash(&mut h);
            }
            self.mem_history.len().min(16).hash(&mut h);
            for &v in self.mem_history.iter().rev().take(16) {
                (sanitize_finite(v, 0.0).round() as i32).hash(&mut h);
            }
            self.net_history.len().min(16).hash(&mut h);
            if cfg.is_module_enabled(MenuBarModule::Network) {
                for &v in self.net_history.iter().rev().take(16) {
                    hash_net_bucket(
                        cfg.network_speed_unit,
                        f64::from(sanitize_finite(v, 0.0)),
                        &mut h,
                    );
                }
            }
        }
        if cfg.is_module_enabled(MenuBarModule::Clock) {
            (
                now.weekday().num_days_from_monday(),
                now.hour(),
                now.minute(),
            )
                .hash(&mut h);
        }
        h.finish()
    }
}

/// Quantizes a network rate into `(unit_tag, tier, scaled)` using IEEE round-half-to-even so
/// [`hash_net_bucket`] and [`format_net_menubar`] share identical rounding and rollover boundaries.
fn quantize_net_rate(unit: NetworkSpeedUnit, bytes_per_sec: f64) -> (u8, u8, u32) {
    let unit_tag: u8 = match unit {
        NetworkSpeedUnit::BytesPerSec => 0,
        NetworkSpeedUnit::BitsPerSec => 1,
    };
    let safe = if bytes_per_sec.is_finite() && bytes_per_sec > 0.0 {
        bytes_per_sec
    } else {
        0.0
    };
    let value = match unit {
        NetworkSpeedUnit::BytesPerSec => safe,
        NetworkSpeedUnit::BitsPerSec => safe * 8.0,
    };
    let (tier, scaled): (u8, u32) = if value >= 1_000_000_000_000.0 {
        let t = (value / 1_000_000_000_000.0).min(999.0);
        if t < 9.95 {
            (8, (t * 10.0).round_ties_even() as u32)
        } else {
            (9, t.round_ties_even() as u32)
        }
    } else if value >= 1_000_000_000.0 {
        let g = value / 1_000_000_000.0;
        if g < 9.95 {
            (6, (g * 10.0).round_ties_even() as u32)
        } else if g < 999.5 {
            (7, g.round_ties_even() as u32)
        } else {
            (8, 10) // "1.0T"
        }
    } else if value >= 1_000_000.0 {
        let m = value / 1_000_000.0;
        if m < 9.95 {
            (4, (m * 10.0).round_ties_even() as u32)
        } else if m < 999.5 {
            (5, m.round_ties_even() as u32)
        } else {
            (6, 10) // "1.0G"
        }
    } else if value >= 1_000.0 {
        let k = value / 1_000.0;
        if k < 999.5 {
            (2, k.round_ties_even() as u32)
        } else {
            (4, 10) // "1.0M"
        }
    } else if value < 0.5 {
        (0, 0)
    } else if value < 999.5 {
        let n = value.round_ties_even() as u32;
        if n == 0 { (0, 0) } else { (1, n) }
    } else {
        (2, 1) // "1K"
    };
    (unit_tag, tier, scaled)
}

/// Zero-allocation quantized hash matching the exact unit & rounding boundaries of
/// [`format_net_menubar`] (including `BitsPerSec` vs `BytesPerSec` and `9.95`/`999.5` rollovers).
fn hash_net_bucket(unit: NetworkSpeedUnit, bytes_per_sec: f64, h: &mut impl Hasher) {
    let (unit_tag, tier, scaled) = quantize_net_rate(unit, bytes_per_sec);
    unit_tag.hash(h);
    tier.hash(h);
    scaled.hash(h);
}

/// Dual-mode frosted glass chrome tokens for the macOS Retina strip.
#[derive(Debug, Clone, Copy)]
struct ChromePalette {
    capsule_fill: [u8; 4],
    capsule_rim: [u8; 4],
    primary_text: [u8; 4],
    label_text: [u8; 4],
    track_fill: [u8; 4],
    track_rim: [u8; 4],
    divider: [u8; 4],
    alert_red: [u8; 4],
    alert_amber: [u8; 4],
    dark_bar: bool,
}

impl ChromePalette {
    const fn for_bar(dark_bar: bool) -> Self {
        if dark_bar {
            Self {
                capsule_fill: [18, 22, 31, 178],
                capsule_rim: [255, 255, 255, 44],
                primary_text: [248, 250, 252, 255],
                label_text: [176, 189, 206, 255],
                track_fill: [255, 255, 255, 28],
                track_rim: [255, 255, 255, 78],
                divider: [255, 255, 255, 44],
                alert_red: [248, 113, 113, 255],
                alert_amber: [251, 191, 36, 255],
                dark_bar: true,
            }
        } else {
            Self {
                capsule_fill: [250, 251, 253, 200],
                capsule_rim: [15, 23, 42, 42],
                primary_text: [15, 23, 42, 255],
                label_text: [71, 85, 105, 255],
                track_fill: [15, 23, 42, 22],
                track_rim: [15, 23, 42, 72],
                divider: [15, 23, 42, 42],
                alert_red: [220, 38, 38, 255],
                alert_amber: [217, 119, 6, 255],
                dark_bar: false,
            }
        }
    }

    const fn net_rx(self) -> [u8; 4] {
        if self.dark_bar {
            [52, 211, 153, 255]
        } else {
            [5, 150, 105, 255]
        }
    }

    const fn net_tx(self) -> [u8; 4] {
        if self.dark_bar {
            [244, 114, 182, 255]
        } else {
            [219, 39, 119, 255]
        }
    }

    const fn battery_ok(self) -> [u8; 4] {
        if self.dark_bar {
            [74, 222, 128, 255]
        } else {
            [22, 163, 74, 255]
        }
    }

    const fn clock(self) -> [u8; 4] {
        if self.dark_bar {
            [203, 213, 225, 255]
        } else {
            [71, 85, 105, 255]
        }
    }

    fn cpu_base(self) -> [u8; 4] {
        if self.dark_bar {
            [56, 189, 248, 255]
        } else {
            [2, 132, 199, 255]
        }
    }

    fn gpu_base(self) -> [u8; 4] {
        if self.dark_bar {
            [192, 132, 252, 255]
        } else {
            [147, 51, 234, 255]
        }
    }

    fn ram_base(self) -> [u8; 4] {
        if self.dark_bar {
            [251, 191, 36, 255]
        } else {
            [217, 119, 6, 255]
        }
    }

    fn disk_base(self) -> [u8; 4] {
        if self.dark_bar {
            [129, 140, 248, 255]
        } else {
            [79, 70, 229, 255]
        }
    }

    fn temp_base(self) -> [u8; 4] {
        if self.dark_bar {
            [45, 212, 191, 255]
        } else {
            [13, 148, 136, 255]
        }
    }

    fn ble_base(self) -> [u8; 4] {
        if self.dark_bar {
            [96, 165, 250, 255]
        } else {
            [37, 99, 235, 255]
        }
    }
}

/// Filters enabled modules to drop optional modules whose live sample is `None`, caps at 6,
/// and falls back to `[Cpu, Ram]` if empty. Used consistently by both rendering and labels.
#[must_use]
pub fn resolve_visible_modules(
    cfg: &MenuBarStatsConfig,
    sample: &MenuBarLiveSample,
) -> Vec<MenuBarModule> {
    let mut out = Vec::with_capacity(6);
    for &module in &cfg.enabled_modules {
        let present = match module {
            MenuBarModule::Cpu
            | MenuBarModule::Ram
            | MenuBarModule::Network
            | MenuBarModule::Clock => true,
            MenuBarModule::Gpu => sample.gpu_percent.is_some_and(f32::is_finite),
            MenuBarModule::Disk => sample.disk_used_percent.is_some_and(f32::is_finite),
            MenuBarModule::Battery => sample.battery_percent.is_some_and(f32::is_finite),
            MenuBarModule::Sensors => sample.cpu_temp_c.is_some_and(f32::is_finite),
            MenuBarModule::Bluetooth => sample.bluetooth_avg_percent.is_some(),
        };
        if present {
            out.push(module);
            if out.len() >= 6 {
                break;
            }
        }
    }
    if out.is_empty() {
        out.push(MenuBarModule::Cpu);
        out.push(MenuBarModule::Ram);
    }
    out
}

/// Formats a network throughput readout with explicit units for the menu bar
/// (`0 B/s`, `420 B/s`, `12 KB/s`, `999 KB/s`, `1.5 MB/s`, `12 MB/s`, `1.2 GB/s`, or
/// `b/s`, `Kb/s`, `Mb/s`, `Gb/s` when `BitsPerSec` is selected).
#[must_use]
pub fn format_net_menubar(unit: NetworkSpeedUnit, bytes_per_sec: f64) -> String {
    let (unit_tag, tier, scaled) = quantize_net_rate(unit, bytes_per_sec);
    let b_char = if unit_tag == 0 { 'B' } else { 'b' };
    match tier {
        0 => format!("0 {b_char}/s"),
        1 => format!("{scaled} {b_char}/s"),
        2 => format!("{scaled} K{b_char}/s"),
        4 => format!("{}.{} M{b_char}/s", scaled / 10, scaled % 10),
        5 => format!("{scaled} M{b_char}/s"),
        6 => format!("{}.{} G{b_char}/s", scaled / 10, scaled % 10),
        7 => format!("{scaled} G{b_char}/s"),
        8 => format!("{}.{} T{b_char}/s", scaled / 10, scaled % 10),
        _ => format!("{scaled} T{b_char}/s"),
    }
}

/// Guarantees a compact throughput readout `<= 4` ASCII characters with an explicit unit suffix
/// (`0B`/`0b`, `420B`, `12K`, `999K`, `1.5M`, `9.9M`, `12M`, `999M`, `1.2G`).
#[must_use]
pub fn format_net_compact_4char(unit: NetworkSpeedUnit, bytes_per_sec: f64) -> String {
    let safe = if bytes_per_sec.is_finite() && bytes_per_sec > 0.0 {
        bytes_per_sec
    } else {
        0.0
    };
    let (value, base_suffix) = match unit {
        NetworkSpeedUnit::BytesPerSec => (safe, 'B'),
        NetworkSpeedUnit::BitsPerSec => (safe * 8.0, 'b'),
    };
    if value >= 1_000_000_000_000.0 {
        let t = (value / 1_000_000_000_000.0).min(999.0);
        return if t < 9.95 {
            format!("{t:.1}T")
        } else {
            format!("{t:.0}T")
        };
    }
    if value >= 1_000_000_000.0 {
        let g = value / 1_000_000_000.0;
        return if g < 9.95 {
            format!("{g:.1}G")
        } else if g < 999.5 {
            format!("{g:.0}G")
        } else {
            "1.0T".to_string()
        };
    }
    if value >= 1_000_000.0 {
        let m = value / 1_000_000.0;
        return if m < 9.95 {
            format!("{m:.1}M")
        } else if m < 999.5 {
            format!("{m:.0}M")
        } else {
            "1.0G".to_string()
        };
    }
    if value >= 1_000.0 {
        let k = value / 1_000.0;
        return if k < 999.5 {
            format!("{k:.0}K")
        } else {
            "1.0M".to_string()
        };
    }
    if value < 0.5 {
        format!("0{base_suffix}")
    } else if value < 999.5 {
        let n = value.round() as u32;
        format!("{n}{base_suffix}")
    } else {
        "1K".to_string()
    }
}

/// Formats the tray title text for the target platform: returns `""` on `wide_strip = true`
/// (macOS draws all text inside the Retina capsule with zero duplicate AppKit `set_title`), and
/// returns the labeled compact readout on Linux/Windows.
#[must_use]
pub fn format_menubar_title_for_platform(
    cfg: &MenuBarStatsConfig,
    sample: &MenuBarLiveSample,
    wide_strip: bool,
) -> String {
    format_menubar_title_for_platform_at(cfg, sample, wide_strip, chrono::Local::now())
}

/// Formats the tray title text for the target platform against a caller-supplied timestamp.
pub(super) fn format_menubar_title_for_platform_at(
    cfg: &MenuBarStatsConfig,
    sample: &MenuBarLiveSample,
    wide_strip: bool,
    now: chrono::DateTime<chrono::Local>,
) -> String {
    if wide_strip {
        String::new()
    } else {
        format_menubar_title_at(cfg, sample, now)
    }
}

/// Formats the labeled compact live menu bar title text (`Tray::set_title` on Linux/Windows).
#[must_use]
pub fn format_menubar_title(cfg: &MenuBarStatsConfig, sample: &MenuBarLiveSample) -> String {
    format_menubar_title_at(cfg, sample, chrono::Local::now())
}

/// Formats the labeled compact live menu bar title text against a caller-supplied timestamp.
pub(super) fn format_menubar_title_at(
    cfg: &MenuBarStatsConfig,
    sample: &MenuBarLiveSample,
    now: chrono::DateTime<chrono::Local>,
) -> String {
    if !cfg.show_title_text || cfg.widget_style == MenuBarWidgetStyle::IconOnly {
        return String::new();
    }
    if cfg.paused {
        return "PAUSED".to_string();
    }
    let visible = resolve_visible_modules(cfg, sample);
    let mut parts = Vec::with_capacity(visible.len());
    for module in visible {
        match module {
            MenuBarModule::Cpu => parts.push(format!("CPU {:.0}%", clamp_pct(sample.cpu_percent))),
            MenuBarModule::Gpu => {
                if let Some(gpu) = sample.gpu_percent.filter(|v| v.is_finite()) {
                    parts.push(format!("GPU {:.0}%", clamp_pct(gpu)));
                }
            }
            MenuBarModule::Ram => parts.push(format!("RAM {:.0}%", clamp_pct(sample.mem_percent))),
            MenuBarModule::Disk => {
                if let Some(d) = sample.disk_used_percent.filter(|v| v.is_finite()) {
                    parts.push(format!("SSD {:.0}%", clamp_pct(d)));
                }
            }
            MenuBarModule::Network => {
                let rx = format_net_menubar(cfg.network_speed_unit, sample.net_rx_bps);
                let tx = format_net_menubar(cfg.network_speed_unit, sample.net_tx_bps);
                parts.push(format!("↓{rx} ↑{tx}"));
            }
            MenuBarModule::Battery => {
                if let Some(bat) = sample.battery_percent.filter(|v| v.is_finite()) {
                    let bolt = if sample.battery_charging { "+" } else { "" };
                    parts.push(format!("BAT {:.0}%{bolt}", clamp_pct(bat)));
                }
            }
            MenuBarModule::Sensors => {
                if let Some(temp) = sample.cpu_temp_c.filter(|v| v.is_finite()) {
                    parts.push(cfg.temperature_unit.format_celsius(temp));
                }
            }
            MenuBarModule::Bluetooth => {
                if let Some(ble) = sample.bluetooth_avg_percent {
                    parts.push(format!("BLE {}%", ble.min(100)));
                }
            }
            MenuBarModule::Clock => {
                parts.push(now.format("%H:%M").to_string());
            }
        }
    }
    if cfg.show_separators {
        parts.join(" · ")
    } else {
        parts.join(" ")
    }
}

/// Formats a clean spoken summary for VoiceOver / accessibility labels.
#[must_use]
pub fn format_menubar_accessibility_label(
    cfg: &MenuBarStatsConfig,
    sample: &MenuBarLiveSample,
) -> String {
    format_menubar_accessibility_label_at(cfg, sample, chrono::Local::now())
}

/// Formats a clean spoken summary for VoiceOver / accessibility labels against a timestamp.
pub(super) fn format_menubar_accessibility_label_at(
    cfg: &MenuBarStatsConfig,
    sample: &MenuBarLiveSample,
    now: chrono::DateTime<chrono::Local>,
) -> String {
    if cfg.paused {
        return "Broomie: Paused".to_string();
    }
    if cfg.widget_style == MenuBarWidgetStyle::IconOnly {
        return "Broomie".to_string();
    }
    let visible = resolve_visible_modules(cfg, sample);
    let mut parts = Vec::with_capacity(visible.len());
    for module in visible {
        match module {
            MenuBarModule::Cpu => parts.push(format!("CPU {:.0}%", clamp_pct(sample.cpu_percent))),
            MenuBarModule::Gpu => {
                if let Some(gpu) = sample.gpu_percent.filter(|v| v.is_finite()) {
                    parts.push(format!("GPU {:.0}%", clamp_pct(gpu)));
                }
            }
            MenuBarModule::Ram => parts.push(format!("RAM {:.0}%", clamp_pct(sample.mem_percent))),
            MenuBarModule::Disk => {
                if let Some(d) = sample.disk_used_percent.filter(|v| v.is_finite()) {
                    parts.push(format!("SSD {:.0}%", clamp_pct(d)));
                }
            }
            MenuBarModule::Network => {
                let rx = format_net_menubar(cfg.network_speed_unit, sample.net_rx_bps);
                let tx = format_net_menubar(cfg.network_speed_unit, sample.net_tx_bps);
                parts.push(format!("Down {rx}, Up {tx}"));
            }
            MenuBarModule::Battery => {
                if let Some(bat) = sample.battery_percent.filter(|v| v.is_finite()) {
                    let state = if sample.battery_charging {
                        " charging"
                    } else {
                        ""
                    };
                    parts.push(format!("Battery {:.0}%{state}", clamp_pct(bat)));
                }
            }
            MenuBarModule::Sensors => {
                if let Some(temp) = sample.cpu_temp_c.filter(|v| v.is_finite()) {
                    parts.push(format!(
                        "Temp {}",
                        cfg.temperature_unit.format_celsius(temp)
                    ));
                }
            }
            MenuBarModule::Bluetooth => {
                if let Some(ble) = sample.bluetooth_avg_percent {
                    parts.push(format!("Bluetooth {}%", ble.min(100)));
                }
            }
            MenuBarModule::Clock => {
                parts.push(now.format("%H:%M").to_string());
            }
        }
    }
    if parts.is_empty() {
        "Broomie".to_string()
    } else {
        format!("Broomie: {}", parts.join(", "))
    }
}

/// Premultiplied-alpha `2×2` box downsample with un-premultiply so transparent capsule edges stay
/// completely free of dark halos in the `1×` macOS representation.
#[must_use]
pub fn downsample_2x_to_1x_premul(w2: u32, h2: u32, rgba2: &[u8]) -> (u32, u32, Vec<u8>) {
    let w1 = (w2 / 2).max(1);
    let h1 = (h2 / 2).max(1);
    let mut out = vec![0u8; (w1 as usize) * (h1 as usize) * 4];
    for y in 0..h1 {
        for x in 0..w1 {
            let mut pr = 0.0_f32;
            let mut pg = 0.0_f32;
            let mut pb = 0.0_f32;
            let mut pa = 0.0_f32;
            for dy in 0..2u32 {
                let sy = (y * 2 + dy).min(h2.saturating_sub(1));
                for dx in 0..2u32 {
                    let sx = (x * 2 + dx).min(w2.saturating_sub(1));
                    let idx = ((sy * w2 + sx) * 4) as usize;
                    if idx + 3 < rgba2.len() {
                        let a = rgba2[idx + 3] as f32 / 255.0;
                        pr += (rgba2[idx] as f32 / 255.0) * a;
                        pg += (rgba2[idx + 1] as f32 / 255.0) * a;
                        pb += (rgba2[idx + 2] as f32 / 255.0) * a;
                        pa += a;
                    }
                }
            }
            let avg_a = pa * 0.25;
            let dst = ((y * w1 + x) * 4) as usize;
            let out_a = (avg_a * 255.0).round().clamp(0.0, 255.0) as u8;
            if out_a > 0 && avg_a > 0.0005 {
                let inv = 0.25 / avg_a;
                out[dst] = (pr * inv * 255.0).round().clamp(0.0, 255.0) as u8;
                out[dst + 1] = (pg * inv * 255.0).round().clamp(0.0, 255.0) as u8;
                out[dst + 2] = (pb * inv * 255.0).round().clamp(0.0, 255.0) as u8;
                out[dst + 3] = out_a;
            }
        }
    }
    (w1, h1, out)
}

/// Renders a live [`TrayIcon`] for the active [`MenuBarWidgetStyle`].
/// Returns `None` when [`MenuBarWidgetStyle::IconOnly`] is selected so the caller keeps the
/// static embedded brand icon.
#[must_use]
pub fn render_menubar_tray_icon(
    cfg: &MenuBarStatsConfig,
    sample: &MenuBarLiveSample,
    wide_strip: bool,
) -> Option<TrayIcon> {
    render_menubar_tray_icon_at(cfg, sample, wide_strip, chrono::Local::now())
}

/// Renders a live [`TrayIcon`] evaluated against a caller-supplied local timestamp.
pub(super) fn render_menubar_tray_icon_at(
    cfg: &MenuBarStatsConfig,
    sample: &MenuBarLiveSample,
    wide_strip: bool,
    now: chrono::DateTime<chrono::Local>,
) -> Option<TrayIcon> {
    if cfg.widget_style == MenuBarWidgetStyle::IconOnly {
        return None;
    }

    let (w2, h2, rgba2) = render_menubar_rgba_at(cfg, sample, wide_strip, now);
    if wide_strip {
        let (w1, h1, rgba1) = downsample_2x_to_1x_premul(w2, h2, &rgba2);
        Some(
            TrayIcon::rgba(w1, h1, rgba1)
                .with_rgba(w2, h2, rgba2)
                .point_size(w1 as f32, MENUBAR_LOGICAL_HEIGHT_PT),
        )
    } else {
        Some(TrayIcon::rgba(w2, h2, rgba2))
    }
}

/// Renders raw straight RGBA pixels (`width, height, rgba`) for testing and icon creation.
#[must_use]
pub fn render_menubar_rgba(
    cfg: &MenuBarStatsConfig,
    sample: &MenuBarLiveSample,
    wide_strip: bool,
) -> (u32, u32, Vec<u8>) {
    render_menubar_rgba_at(cfg, sample, wide_strip, chrono::Local::now())
}

/// Renders raw straight RGBA pixels evaluated against a single local timestamp.
pub(super) fn render_menubar_rgba_at(
    cfg: &MenuBarStatsConfig,
    sample: &MenuBarLiveSample,
    wide_strip: bool,
    now: chrono::DateTime<chrono::Local>,
) -> (u32, u32, Vec<u8>) {
    let pal = ChromePalette::for_bar(sample.dark_bar);
    if !wide_strip {
        return render_square_fallback(cfg, sample, pal, now);
    }

    let h = MENUBAR_STRIP_PIXEL_HEIGHT;
    if cfg.widget_style == MenuBarWidgetStyle::IconOnly {
        return (h, h, vec![0; (h as usize) * (h as usize) * 4]);
    }

    if cfg.paused {
        let w = if cfg.show_title_text { 96 } else { 40 };
        let mut canvas = RgbaCanvas::new(w, h);
        let pause_fill = if pal.dark_bar {
            [36, 28, 14, 190]
        } else {
            [254, 249, 235, 212]
        };
        let pause_rim = [245, 158, 11, 120];
        let amber = pal.alert_amber;
        canvas.fill_rounded_rect(
            CAPSULE_MARGIN,
            CAPSULE_MARGIN,
            w as f32 - CAPSULE_MARGIN * 2.0,
            CAPSULE_HEIGHT,
            CAPSULE_RADIUS,
            pause_fill,
        );
        canvas.stroke_rounded_rect(
            CAPSULE_MARGIN,
            CAPSULE_MARGIN,
            w as f32 - CAPSULE_MARGIN * 2.0,
            CAPSULE_HEIGHT,
            CAPSULE_RADIUS,
            1.2,
            pause_rim,
        );
        if cfg.show_title_text {
            // Crisp `||` pause bars + `PAUSED` micro-label.
            canvas.fill_rounded_rect(12.0, 12.0, 4.0, 16.0, 1.5, amber);
            canvas.fill_rounded_rect(19.0, 12.0, 4.0, 16.0, 1.5, amber);
            draw_text(&mut canvas, "PAUSED", 30.0, 15.5, FontPreset::Label, amber);
        } else {
            let cx = w as f32 * 0.5;
            canvas.fill_rounded_rect(cx - 6.0, 12.0, 4.0, 16.0, 1.5, amber);
            canvas.fill_rounded_rect(cx + 2.0, 12.0, 4.0, 16.0, 1.5, amber);
        }
        return (w, h, canvas.pixels);
    }

    let visible = resolve_visible_modules(cfg, sample);
    let base_gap = (u32::from(cfg.module_spacing.min(8)) * 2).max(6);
    let base_sep = if cfg.show_separators { 6 } else { 0 };

    match cfg.widget_style {
        MenuBarWidgetStyle::Bars => {
            render_wide_bars(cfg, sample, &visible, pal, base_gap, base_sep, now)
        }
        MenuBarWidgetStyle::Rings => {
            render_wide_rings(cfg, sample, &visible, pal, base_gap, base_sep, now)
        }
        MenuBarWidgetStyle::Sparkline => render_wide_sparkline(cfg, sample, &visible, pal, now),
        MenuBarWidgetStyle::Dial => {
            render_wide_dial(cfg, sample, &visible, pal, base_gap, base_sep, now)
        }
        MenuBarWidgetStyle::CompactText => {
            render_wide_compact_text(cfg, sample, &visible, pal, base_gap, base_sep, now)
        }
        MenuBarWidgetStyle::IconOnly => (h, h, vec![0; (h as usize) * (h as usize) * 4]),
    }
}

fn finish_strip_width(raw_w: u32) -> u32 {
    let mut w = raw_w.clamp(MENUBAR_STRIP_PIXEL_HEIGHT, MENUBAR_MAX_STRIP_WIDTH);
    if !w.is_multiple_of(2) {
        w = if w < MENUBAR_MAX_STRIP_WIDTH {
            w + 1
        } else {
            w - 1
        };
    }
    w
}

fn draw_capsule_chrome(canvas: &mut RgbaCanvas, pal: ChromePalette) {
    let cw = canvas.w as f32 - CAPSULE_MARGIN * 2.0;
    canvas.fill_rounded_rect(
        CAPSULE_MARGIN,
        CAPSULE_MARGIN,
        cw,
        CAPSULE_HEIGHT,
        CAPSULE_RADIUS,
        pal.capsule_fill,
    );
    canvas.stroke_rounded_rect(
        CAPSULE_MARGIN,
        CAPSULE_MARGIN,
        cw,
        CAPSULE_HEIGHT,
        CAPSULE_RADIUS,
        1.2,
        pal.capsule_rim,
    );
}

fn draw_separator(canvas: &mut RgbaCanvas, x: f32, pal: ChromePalette) {
    canvas.fill_rect(x.round(), 8.0, 1.0, 24.0, pal.divider);
}

/// Computes `(fitted_modules, gap, sep_slot, total_width)` that fits strictly inside
/// `MENUBAR_MAX_STRIP_WIDTH` by first tightening gaps/separators and then dropping trailing modules.
fn fit_modules_to_strip<F>(
    modules: &[MenuBarModule],
    base_gap: u32,
    base_sep: u32,
    slot_width: F,
) -> (Vec<MenuBarModule>, u32, u32, u32)
where
    F: Fn(MenuBarModule) -> u32,
{
    let pad = (CAPSULE_PAD_X as u32) * 2;
    let total_for = |mods: &[MenuBarModule], gap: u32, sep: u32| -> u32 {
        let content: u32 = mods.iter().map(|&m| slot_width(m)).sum();
        let gaps = (mods.len().saturating_sub(1) as u32) * (gap + sep);
        pad + content + gaps
    };

    let mut mods: Vec<MenuBarModule> = modules.to_vec();
    let mut gap = base_gap;
    let mut sep = base_sep;

    let total = total_for(&mods, gap, sep);
    if total <= MENUBAR_MAX_STRIP_WIDTH {
        return (mods, gap, sep, total);
    }

    // Tighten spacing before dropping any module.
    if gap > 6 {
        gap = 6;
        let t = total_for(&mods, gap, sep);
        if t <= MENUBAR_MAX_STRIP_WIDTH {
            return (mods, gap, sep, t);
        }
    }
    if sep > 4 {
        sep = 4;
        let t = total_for(&mods, gap, sep);
        if t <= MENUBAR_MAX_STRIP_WIDTH {
            return (mods, gap, sep, t);
        }
    }
    while mods.len() > 1 && total_for(&mods, gap, sep) > MENUBAR_MAX_STRIP_WIDTH {
        mods.pop();
    }
    let final_w = total_for(&mods, gap, sep).min(MENUBAR_MAX_STRIP_WIDTH);
    (mods, gap, sep, final_w)
}

fn bar_slot_width(module: MenuBarModule, show_text: bool) -> u32 {
    if !show_text {
        return match module {
            MenuBarModule::Network | MenuBarModule::Battery => 12,
            MenuBarModule::Clock => CLOCK_COL_W as u32,
            _ => 10,
        };
    }
    match module {
        MenuBarModule::Network => 18 + NET_COL_W as u32, // dual 5×28 (12) + 6 + NET_COL_W
        MenuBarModule::Battery => 18 + VALUE_COL_W as u32, // 12 + 6 + VALUE_COL_W
        MenuBarModule::Clock => CLOCK_COL_W as u32,
        _ => 16 + VALUE_COL_W as u32, // 10 + 6 + VALUE_COL_W
    }
}

fn render_wide_bars(
    cfg: &MenuBarStatsConfig,
    sample: &MenuBarLiveSample,
    visible: &[MenuBarModule],
    pal: ChromePalette,
    base_gap: u32,
    base_sep: u32,
    now: chrono::DateTime<chrono::Local>,
) -> (u32, u32, Vec<u8>) {
    let show_text = cfg.show_title_text;
    let (mods, gap, sep, raw_w) = fit_modules_to_strip(visible, base_gap, base_sep, |m| {
        bar_slot_width(m, show_text)
    });
    let w = finish_strip_width(raw_w);
    let mut canvas = RgbaCanvas::new(w, MENUBAR_STRIP_PIXEL_HEIGHT);
    draw_capsule_chrome(&mut canvas, pal);

    let extra_pad = (w.saturating_sub(raw_w) as f32) * 0.5;
    let mut x = CAPSULE_PAD_X + extra_pad;
    for (idx, &module) in mods.iter().enumerate() {
        let ratio = module_ratio(module, sample, now);
        let (color, alert_red) = module_color_and_alert(module, sample, pal);
        let slot_w = bar_slot_width(module, show_text) as f32;
        match module {
            MenuBarModule::Network => {
                let rx_r = net_ratio(sample.net_rx_bps);
                let tx_r = net_ratio(sample.net_tx_bps);
                draw_framed_bar(
                    &mut canvas,
                    x,
                    CONTENT_TOP,
                    5.0,
                    CONTENT_H,
                    rx_r,
                    pal.net_rx(),
                    pal,
                );
                draw_framed_bar(
                    &mut canvas,
                    x + 7.0,
                    CONTENT_TOP,
                    5.0,
                    CONTENT_H,
                    tx_r,
                    pal.net_tx(),
                    pal,
                );
                if show_text {
                    draw_net_stack(&mut canvas, x + 18.0, cfg.network_speed_unit, sample, pal);
                }
            }
            MenuBarModule::Battery => {
                let bolt_col = if pal.dark_bar {
                    if ratio >= 0.55 {
                        [15, 23, 42, 240]
                    } else {
                        [248, 250, 252, 255]
                    }
                } else if ratio >= 0.55 {
                    [255, 255, 255, 255]
                } else {
                    [15, 23, 42, 240]
                };
                draw_battery_glyph(
                    &mut canvas,
                    x,
                    CONTENT_TOP,
                    ratio,
                    sample.battery_charging,
                    color,
                    pal.track_fill,
                    pal.track_rim,
                    bolt_col,
                );
                if show_text {
                    let lbl = if sample.battery_charging {
                        "CHG"
                    } else {
                        "BAT"
                    };
                    let val = format!("{:.0}%", clamp_pct(sample.battery_percent.unwrap_or(0.0)));
                    draw_stacked_metric(&mut canvas, x + 18.0, lbl, &val, alert_red, pal);
                }
            }
            MenuBarModule::Clock => {
                draw_clock_stack(&mut canvas, x, CLOCK_COL_W, pal, now);
            }
            _ => {
                draw_framed_bar(
                    &mut canvas,
                    x,
                    CONTENT_TOP,
                    10.0,
                    CONTENT_H,
                    ratio,
                    color,
                    pal,
                );
                if show_text {
                    let val = format_module_value_short(module, cfg, sample, now);
                    draw_stacked_metric(
                        &mut canvas,
                        x + 16.0,
                        module.short_label(),
                        &val,
                        alert_red,
                        pal,
                    );
                }
            }
        }
        x += slot_w;
        if idx + 1 < mods.len() {
            if sep > 0 {
                let sx = x + (gap + sep) as f32 * 0.5 - 0.5;
                draw_separator(&mut canvas, sx, pal);
            }
            x += (gap + sep) as f32;
        }
    }

    (w, MENUBAR_STRIP_PIXEL_HEIGHT, canvas.pixels)
}

fn ring_slot_width(module: MenuBarModule, show_text: bool) -> u32 {
    if !show_text {
        return if module == MenuBarModule::Clock {
            CLOCK_COL_W as u32
        } else {
            28
        };
    }
    match module {
        MenuBarModule::Network => 34 + NET_COL_W as u32, // 28 + 6 + NET_COL_W
        MenuBarModule::Clock => CLOCK_COL_W as u32,
        _ => 34 + VALUE_COL_W as u32, // 28 + 6 + VALUE_COL_W
    }
}

fn render_wide_rings(
    cfg: &MenuBarStatsConfig,
    sample: &MenuBarLiveSample,
    visible: &[MenuBarModule],
    pal: ChromePalette,
    base_gap: u32,
    base_sep: u32,
    now: chrono::DateTime<chrono::Local>,
) -> (u32, u32, Vec<u8>) {
    let show_text = cfg.show_title_text;
    let (mods, gap, sep, raw_w) = fit_modules_to_strip(visible, base_gap, base_sep, |m| {
        ring_slot_width(m, show_text)
    });
    let w = finish_strip_width(raw_w);
    let mut canvas = RgbaCanvas::new(w, MENUBAR_STRIP_PIXEL_HEIGHT);
    draw_capsule_chrome(&mut canvas, pal);

    let extra_pad = (w.saturating_sub(raw_w) as f32) * 0.5;
    let mut x = CAPSULE_PAD_X + extra_pad;
    let cy = 20.0_f32;
    let r = 11.5_f32;
    let thick = 3.6_f32;

    for (idx, &module) in mods.iter().enumerate() {
        let ratio = module_ratio(module, sample, now);
        let (color, alert_red) = module_color_and_alert(module, sample, pal);
        let slot_w = ring_slot_width(module, show_text) as f32;
        if module == MenuBarModule::Clock {
            draw_clock_stack(&mut canvas, x, CLOCK_COL_W, pal, now);
        } else {
            let cx = x + 14.0;
            canvas.draw_arc_rounded(cx, cy, r, thick, -90.0, 360.0, pal.track_fill);
            canvas.draw_arc_rounded(
                cx,
                cy,
                r,
                thick,
                -90.0,
                (ratio.clamp(0.0, 1.0) * 360.0).max(6.0),
                color,
            );
            if show_text {
                if module == MenuBarModule::Network {
                    draw_net_stack(&mut canvas, x + 34.0, cfg.network_speed_unit, sample, pal);
                } else {
                    let lbl = if module == MenuBarModule::Battery && sample.battery_charging {
                        "CHG"
                    } else {
                        module.short_label()
                    };
                    let val = format_module_value_short(module, cfg, sample, now);
                    draw_stacked_metric(&mut canvas, x + 34.0, lbl, &val, alert_red, pal);
                }
            } else {
                let initial = module_ring_initial(module);
                draw_text_centered(
                    &mut canvas,
                    initial,
                    cx,
                    cy - FontPreset::MiniRing.cap_height() * 0.5,
                    FontPreset::MiniRing,
                    pal.primary_text,
                );
            }
        }
        x += slot_w;
        if idx + 1 < mods.len() {
            if sep > 0 {
                let sx = x + (gap + sep) as f32 * 0.5 - 0.5;
                draw_separator(&mut canvas, sx, pal);
            }
            x += (gap + sep) as f32;
        }
    }

    (w, MENUBAR_STRIP_PIXEL_HEIGHT, canvas.pixels)
}

fn render_wide_sparkline(
    cfg: &MenuBarStatsConfig,
    sample: &MenuBarLiveSample,
    visible: &[MenuBarModule],
    pal: ChromePalette,
    now: chrono::DateTime<chrono::Local>,
) -> (u32, u32, Vec<u8>) {
    let show_text = cfg.show_title_text;
    let primary = visible
        .iter()
        .copied()
        .find(|m| {
            matches!(
                m,
                MenuBarModule::Cpu | MenuBarModule::Ram | MenuBarModule::Network
            )
        })
        .unwrap_or(MenuBarModule::Cpu);
    let secondary = visible.iter().copied().find(|&m| {
        m != primary
            && matches!(
                m,
                MenuBarModule::Cpu | MenuBarModule::Ram | MenuBarModule::Network
            )
    });

    let plot_w = if show_text { 76.0 } else { 88.0 };
    let text_w = if show_text {
        if primary == MenuBarModule::Network {
            NET_COL_W + 6.0
        } else {
            VALUE_COL_W + 6.0
        }
    } else {
        0.0
    };
    let raw_w = (CAPSULE_PAD_X * 2.0 + plot_w + text_w).round() as u32;
    let w = finish_strip_width(raw_w);
    let mut canvas = RgbaCanvas::new(w, MENUBAR_STRIP_PIXEL_HEIGHT);
    draw_capsule_chrome(&mut canvas, pal);

    let plot_x = CAPSULE_PAD_X + (w.saturating_sub(raw_w) as f32) * 0.5;
    let plot_y = CONTENT_TOP;
    let plot_h = CONTENT_H;
    draw_sparkline_box(
        &mut canvas,
        plot_x,
        plot_y,
        plot_w,
        plot_h,
        primary,
        secondary,
        sample,
        pal,
        now,
    );

    if show_text {
        let tx = plot_x + plot_w + 6.0;
        if primary == MenuBarModule::Network {
            draw_net_stack(&mut canvas, tx, cfg.network_speed_unit, sample, pal);
        } else {
            let (_, alert_red) = module_color_and_alert(primary, sample, pal);
            let val = format_module_value_short(primary, cfg, sample, now);
            draw_stacked_metric(&mut canvas, tx, primary.short_label(), &val, alert_red, pal);
        }
    }

    (w, MENUBAR_STRIP_PIXEL_HEIGHT, canvas.pixels)
}

fn render_wide_dial(
    cfg: &MenuBarStatsConfig,
    sample: &MenuBarLiveSample,
    visible: &[MenuBarModule],
    pal: ChromePalette,
    base_gap: u32,
    base_sep: u32,
    now: chrono::DateTime<chrono::Local>,
) -> (u32, u32, Vec<u8>) {
    let show_text = cfg.show_title_text;
    let primary = visible.first().copied().unwrap_or(MenuBarModule::Cpu);
    let secondaries: Vec<MenuBarModule> = if show_text {
        visible.iter().copied().skip(1).take(2).collect()
    } else {
        Vec::new()
    };

    let primary_text_w = if show_text {
        if primary == MenuBarModule::Network {
            6.0 + NET_COL_W
        } else if primary == MenuBarModule::Clock {
            6.0 + CLOCK_COL_W
        } else {
            6.0 + VALUE_COL_W
        }
    } else {
        0.0
    };
    let dial_slot_w = (30.0 + primary_text_w).round() as u32;
    let sec_w: u32 = secondaries
        .iter()
        .map(|&m| match m {
            MenuBarModule::Network => NET_COL_W as u32,
            MenuBarModule::Clock => CLOCK_COL_W as u32,
            _ => VALUE_COL_W as u32,
        })
        .sum();
    let total_items = 1 + secondaries.len();
    let gap = base_gap;
    let sep = base_sep;
    let raw_w = (CAPSULE_PAD_X as u32) * 2
        + dial_slot_w
        + sec_w
        + (total_items.saturating_sub(1) as u32) * (gap + sep);
    let w = finish_strip_width(raw_w);
    let mut canvas = RgbaCanvas::new(w, MENUBAR_STRIP_PIXEL_HEIGHT);
    draw_capsule_chrome(&mut canvas, pal);

    let mut x = CAPSULE_PAD_X + (w.saturating_sub(raw_w) as f32) * 0.5;
    let cx = x + 15.0;
    let cy = 21.5_f32;
    let r = 11.5_f32;
    let thick = 3.6_f32;
    let start_deg = 135.0_f32;
    let sweep_deg = 270.0_f32;
    let ratio = module_ratio(primary, sample, now).clamp(0.0, 1.0);
    let (color, alert_red) = module_color_and_alert(primary, sample, pal);

    canvas.draw_arc_rounded(cx, cy, r, thick, start_deg, sweep_deg, pal.track_fill);
    canvas.draw_arc_rounded(
        cx,
        cy,
        r,
        thick,
        start_deg,
        (sweep_deg * ratio).max(8.0),
        color,
    );
    let needle_rad = (start_deg + sweep_deg * ratio).to_radians();
    let nx = cx + needle_rad.cos() * (r - 2.5);
    let ny = cy + needle_rad.sin() * (r - 2.5);
    let needle_col = pal.primary_text;
    canvas.draw_line(cx, cy, nx, ny, 2.0, needle_col);
    canvas.fill_circle(cx, cy, 2.6, needle_col);

    x += 30.0;
    if show_text {
        x += 6.0;
        if primary == MenuBarModule::Network {
            draw_net_stack(&mut canvas, x, cfg.network_speed_unit, sample, pal);
            x += NET_COL_W;
        } else if primary == MenuBarModule::Clock {
            draw_clock_stack(&mut canvas, x, CLOCK_COL_W, pal, now);
            x += CLOCK_COL_W;
        } else {
            let val = format_module_value_short(primary, cfg, sample, now);
            let lbl = module_display_label(primary, sample);
            draw_stacked_metric(&mut canvas, x, lbl, &val, alert_red, pal);
            x += VALUE_COL_W;
        }
        for sec in secondaries {
            if sep > 0 {
                let sx = x + (gap + sep) as f32 * 0.5 - 0.5;
                draw_separator(&mut canvas, sx, pal);
            }
            x += (gap + sep) as f32;
            match sec {
                MenuBarModule::Network => {
                    draw_net_stack(&mut canvas, x, cfg.network_speed_unit, sample, pal);
                    x += NET_COL_W;
                }
                MenuBarModule::Clock => {
                    draw_clock_stack(&mut canvas, x, CLOCK_COL_W, pal, now);
                    x += CLOCK_COL_W;
                }
                _ => {
                    let (_, s_alert) = module_color_and_alert(sec, sample, pal);
                    let val = format_module_value_short(sec, cfg, sample, now);
                    let lbl = module_display_label(sec, sample);
                    draw_stacked_metric(&mut canvas, x, lbl, &val, s_alert, pal);
                    x += VALUE_COL_W;
                }
            }
        }
    }

    (w, MENUBAR_STRIP_PIXEL_HEIGHT, canvas.pixels)
}

fn compact_slot_width(module: MenuBarModule) -> u32 {
    match module {
        MenuBarModule::Network => 8 + NET_COL_W as u32, // 3 pill + 5 gap + NET_COL_W
        MenuBarModule::Clock => CLOCK_COL_W as u32,
        _ => 8 + VALUE_COL_W as u32, // 3 pill + 5 gap + VALUE_COL_W
    }
}

fn render_wide_compact_text(
    cfg: &MenuBarStatsConfig,
    sample: &MenuBarLiveSample,
    visible: &[MenuBarModule],
    pal: ChromePalette,
    base_gap: u32,
    base_sep: u32,
    now: chrono::DateTime<chrono::Local>,
) -> (u32, u32, Vec<u8>) {
    if !cfg.show_title_text {
        let w = 40;
        let mut canvas = RgbaCanvas::new(w, MENUBAR_STRIP_PIXEL_HEIGHT);
        draw_capsule_chrome(&mut canvas, pal);
        let max_load = clamp_pct(sample.cpu_percent).max(clamp_pct(sample.mem_percent));
        let col = if max_load >= 85.0 {
            pal.alert_red
        } else if max_load >= 70.0 {
            pal.alert_amber
        } else {
            pal.battery_ok()
        };
        canvas.draw_arc_rounded(20.0, 20.0, 9.5, 2.2, 0.0, 360.0, col);
        canvas.fill_circle(20.0, 20.0, 4.5, col);
        return (w, MENUBAR_STRIP_PIXEL_HEIGHT, canvas.pixels);
    }

    let (mods, gap, sep, raw_w) =
        fit_modules_to_strip(visible, base_gap, base_sep, compact_slot_width);
    let w = finish_strip_width(raw_w);
    let mut canvas = RgbaCanvas::new(w, MENUBAR_STRIP_PIXEL_HEIGHT);
    draw_capsule_chrome(&mut canvas, pal);

    let mut x = CAPSULE_PAD_X + (w.saturating_sub(raw_w) as f32) * 0.5;
    for (idx, &module) in mods.iter().enumerate() {
        let slot_w = compact_slot_width(module) as f32;
        let (color, alert_red) = module_color_and_alert(module, sample, pal);
        match module {
            MenuBarModule::Network => {
                canvas.fill_rounded_rect(x, 8.0, 3.0, 11.0, 1.5, pal.net_rx());
                canvas.fill_rounded_rect(x, 21.0, 3.0, 11.0, 1.5, pal.net_tx());
                draw_net_stack(&mut canvas, x + 8.0, cfg.network_speed_unit, sample, pal);
            }
            MenuBarModule::Clock => {
                draw_clock_stack(&mut canvas, x, CLOCK_COL_W, pal, now);
            }
            _ => {
                canvas.fill_rounded_rect(x, 8.0, 3.0, 24.0, 1.5, color);
                let lbl = if module == MenuBarModule::Battery && sample.battery_charging {
                    "CHG"
                } else {
                    module.short_label()
                };
                let val = format_module_value_short(module, cfg, sample, now);
                draw_stacked_metric(&mut canvas, x + 8.0, lbl, &val, alert_red, pal);
            }
        }
        x += slot_w;
        if idx + 1 < mods.len() {
            if sep > 0 {
                let sx = x + (gap + sep) as f32 * 0.5 - 0.5;
                draw_separator(&mut canvas, sx, pal);
            }
            x += (gap + sep) as f32;
        }
    }

    (w, MENUBAR_STRIP_PIXEL_HEIGHT, canvas.pixels)
}

#[allow(clippy::too_many_arguments)]
fn draw_framed_bar(
    canvas: &mut RgbaCanvas,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    ratio: f32,
    fill_color: [u8; 4],
    pal: ChromePalette,
) {
    let r = (w * 0.3).clamp(1.5, 2.5);
    canvas.fill_rounded_rect(x, y, w, h, r, pal.track_fill);
    canvas.stroke_rounded_rect(x, y, w, h, r, 1.0, pal.track_rim);
    let clamped = if ratio.is_finite() {
        ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let inner_h = h - 2.0;
    let fill_h = (inner_h * clamped).max(if clamped > 0.01 { 2.5 } else { 0.0 });
    if fill_h > 0.0 && w > 2.0 {
        let ir = ((w - 2.0) * 0.25).clamp(1.0, 1.8);
        canvas.fill_rounded_rect(
            x + 1.0,
            y + 1.0 + (inner_h - fill_h),
            w - 2.0,
            fill_h,
            ir,
            fill_color,
        );
    }
}

fn draw_stacked_metric(
    canvas: &mut RgbaCanvas,
    x: f32,
    label: &str,
    value: &str,
    alert_red: bool,
    pal: ChromePalette,
) {
    let val_col = if alert_red {
        pal.alert_red
    } else {
        pal.primary_text
    };
    draw_text(
        canvas,
        label,
        x,
        LABEL_TOP_Y,
        FontPreset::Label,
        pal.label_text,
    );
    draw_text(canvas, value, x, VALUE_TOP_Y, FontPreset::Value, val_col);
}

fn draw_net_stack(
    canvas: &mut RgbaCanvas,
    x: f32,
    unit: NetworkSpeedUnit,
    sample: &MenuBarLiveSample,
    pal: ChromePalette,
) {
    let rx = format_net_menubar(unit, sample.net_rx_bps);
    let tx = format_net_menubar(unit, sample.net_tx_bps);
    draw_arrow_down(canvas, x, NET_ROW1_Y + 2.0, pal.net_rx());
    draw_text_right(
        canvas,
        &rx,
        x + NET_COL_W,
        NET_ROW1_Y,
        FontPreset::NetLine,
        pal.primary_text,
    );
    draw_arrow_up(canvas, x, NET_ROW2_Y + 2.0, pal.net_tx());
    draw_text_right(
        canvas,
        &tx,
        x + NET_COL_W,
        NET_ROW2_Y,
        FontPreset::NetLine,
        pal.primary_text,
    );
}

fn draw_clock_stack(
    canvas: &mut RgbaCanvas,
    x: f32,
    col_w: f32,
    pal: ChromePalette,
    now: chrono::DateTime<chrono::Local>,
) {
    let weekday = match now.weekday() {
        chrono::Weekday::Mon => "MON",
        chrono::Weekday::Tue => "TUE",
        chrono::Weekday::Wed => "WED",
        chrono::Weekday::Thu => "THU",
        chrono::Weekday::Fri => "FRI",
        chrono::Weekday::Sat => "SAT",
        chrono::Weekday::Sun => "SUN",
    };
    let hhmm = format!("{:02}:{:02}", now.hour(), now.minute());
    draw_text_centered(
        canvas,
        weekday,
        x + col_w * 0.5,
        LABEL_TOP_Y,
        FontPreset::Label,
        pal.label_text,
    );
    draw_text_centered(
        canvas,
        &hhmm,
        x + col_w * 0.5,
        VALUE_TOP_Y,
        FontPreset::Value,
        pal.primary_text,
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_sparkline_box(
    canvas: &mut RgbaCanvas,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    primary: MenuBarModule,
    secondary: Option<MenuBarModule>,
    sample: &MenuBarLiveSample,
    pal: ChromePalette,
    now: chrono::DateTime<chrono::Local>,
) {
    canvas.fill_rounded_rect(x, y, w, h, 4.0, pal.track_fill);
    canvas.stroke_rounded_rect(x, y, w, h, 4.0, 1.0, pal.track_rim);

    // Faint 50% midline reference.
    let mid_y = (y + h * 0.5).round();
    let mid_col = if pal.dark_bar {
        [255, 255, 255, 28]
    } else {
        [15, 23, 42, 24]
    };
    canvas.fill_rect(x + 2.0, mid_y, w - 4.0, 1.0, mid_col);

    let pad_x = 3.0_f32;
    let pad_y = 3.0_f32;
    let inner_x = x + pad_x;
    let inner_w = (w - pad_x * 2.0).max(4.0);
    let inner_h = (h - pad_y * 2.0).max(4.0);
    let baseline_y = y + h - pad_y;
    let clip = (x + 1.0, y + 1.0, w - 2.0, h - 2.0);

    let series_points = |module: MenuBarModule| -> (Vec<(f32, f32)>, [u8; 4]) {
        let (raw, max_v, col): (&[f32], f32, [u8; 4]) = match module {
            MenuBarModule::Ram => (&sample.mem_history, 100.0, pal.ram_base()),
            MenuBarModule::Network => {
                let peak = sample
                    .net_history
                    .iter()
                    .rev()
                    .take(16)
                    .copied()
                    .filter(|v| v.is_finite() && *v >= 0.0)
                    .fold(1024.0_f32, f32::max);
                (&sample.net_history, peak, pal.net_rx())
            }
            _ => (&sample.cpu_history, 100.0, pal.cpu_base()),
        };
        let take = raw.len().min(16);
        if take == 0 {
            let fallback_r = module_ratio(module, sample, now).clamp(0.05, 1.0);
            let py = baseline_y - fallback_r * inner_h;
            return (vec![(inner_x, py), (inner_x + inner_w, py)], col);
        }
        let start = raw.len() - take;
        if take == 1 {
            let r = (sanitize_finite(raw[start], 0.0) / max_v.max(1.0)).clamp(0.05, 1.0);
            let py = baseline_y - r * inner_h;
            return (vec![(inner_x, py), (inner_x + inner_w, py)], col);
        }
        let pts = (0..take)
            .map(|i| {
                let r = (sanitize_finite(raw[start + i], 0.0) / max_v.max(1.0)).clamp(0.05, 1.0);
                let px = inner_x + (i as f32 / (take - 1) as f32) * inner_w;
                let py = baseline_y - r * inner_h;
                (px, py)
            })
            .collect();
        (pts, col)
    };

    if let Some(sec) = secondary {
        let (sec_pts, sec_base) = series_points(sec);
        let sec_col = [sec_base[0], sec_base[1], sec_base[2], 140];
        for win in sec_pts.windows(2) {
            canvas.draw_line(win[0].0, win[0].1, win[1].0, win[1].1, 1.4, sec_col);
        }
    }

    let (pri_pts, pri_col) = series_points(primary);
    let top_fill = [pri_col[0], pri_col[1], pri_col[2], 107]; // ~42%
    let bot_fill = [pri_col[0], pri_col[1], pri_col[2], 15]; // ~6%
    canvas.fill_area_under_polyline(&pri_pts, baseline_y, top_fill, bot_fill, clip);
    for win in pri_pts.windows(2) {
        canvas.draw_line(win[0].0, win[0].1, win[1].0, win[1].1, 2.2, pri_col);
    }
    if let Some(&(hx, hy)) = pri_pts.last() {
        canvas.fill_circle(hx, hy, 2.5, pri_col);
    }
}

/// Renders the `44×44` square fallback icon for Linux/Windows system trays using the upgraded
/// dual-mode palette, crisp `1 px` frames, rounded-cap arcs, and gradient sparklines.
fn render_square_fallback(
    cfg: &MenuBarStatsConfig,
    sample: &MenuBarLiveSample,
    pal: ChromePalette,
    now: chrono::DateTime<chrono::Local>,
) -> (u32, u32, Vec<u8>) {
    let s = MENUBAR_PIXEL_HEIGHT;
    let mut canvas = RgbaCanvas::new(s, s);
    if cfg.widget_style == MenuBarWidgetStyle::IconOnly {
        return (s, s, canvas.pixels);
    }

    if cfg.paused {
        let pause_fill = if pal.dark_bar {
            [36, 28, 14, 210]
        } else {
            [254, 249, 235, 225]
        };
        canvas.fill_rounded_rect(4.0, 6.0, 36.0, 32.0, 8.0, pause_fill);
        canvas.stroke_rounded_rect(4.0, 6.0, 36.0, 32.0, 8.0, 1.2, [245, 158, 11, 140]);
        let cx = s as f32 * 0.5;
        canvas.fill_rounded_rect(cx - 7.5, 12.0, 5.0, 20.0, 2.0, pal.alert_amber);
        canvas.fill_rounded_rect(cx + 2.5, 12.0, 5.0, 20.0, 2.0, pal.alert_amber);
        return (s, s, canvas.pixels);
    }

    let active = resolve_visible_modules(cfg, sample);
    match cfg.widget_style {
        MenuBarWidgetStyle::Bars => {
            let count = active.len().clamp(1, 4);
            let top = 7.0_f32;
            let bar_h = 30.0_f32;
            let gap = 3.0_f32;
            let usable = 36.0_f32;
            let slot_w =
                ((usable - (count.saturating_sub(1) as f32) * gap) / count as f32).clamp(5.0, 14.0);
            let total_w = slot_w * count as f32 + (count.saturating_sub(1) as f32) * gap;
            let mut x = (s as f32 - total_w) * 0.5;
            for &module in active.iter().take(count) {
                let ratio = module_ratio(module, sample, now);
                let (col, _) = module_color_and_alert(module, sample, pal);
                if module == MenuBarModule::Network && slot_w >= 8.0 {
                    let sub_w = (slot_w - 2.0) * 0.5;
                    draw_framed_bar(
                        &mut canvas,
                        x,
                        top,
                        sub_w,
                        bar_h,
                        net_ratio(sample.net_rx_bps),
                        pal.net_rx(),
                        pal,
                    );
                    draw_framed_bar(
                        &mut canvas,
                        x + sub_w + 2.0,
                        top,
                        sub_w,
                        bar_h,
                        net_ratio(sample.net_tx_bps),
                        pal.net_tx(),
                        pal,
                    );
                } else {
                    draw_framed_bar(&mut canvas, x, top, slot_w, bar_h, ratio, col, pal);
                }
                x += slot_w + gap;
            }
        }
        MenuBarWidgetStyle::Rings => {
            let cx = s as f32 * 0.5;
            let cy = s as f32 * 0.5;
            let primary = active.first().copied().unwrap_or(MenuBarModule::Cpu);
            let p_ratio = module_ratio(primary, sample, now);
            let (p_col, _) = module_color_and_alert(primary, sample, pal);
            canvas.draw_arc_rounded(cx, cy, 16.5, 4.5, -90.0, 360.0, pal.track_fill);
            canvas.draw_arc_rounded(cx, cy, 16.5, 4.5, -90.0, (p_ratio * 360.0).max(8.0), p_col);
            if let Some(&secondary) = active.get(1) {
                let s_ratio = module_ratio(secondary, sample, now);
                let (s_col, _) = module_color_and_alert(secondary, sample, pal);
                canvas.draw_arc_rounded(cx, cy, 9.5, 3.8, -90.0, 360.0, pal.track_fill);
                canvas.draw_arc_rounded(cx, cy, 9.5, 3.8, -90.0, (s_ratio * 360.0).max(8.0), s_col);
            }
        }
        MenuBarWidgetStyle::Sparkline => {
            let primary = active
                .iter()
                .copied()
                .find(|m| {
                    matches!(
                        m,
                        MenuBarModule::Cpu | MenuBarModule::Ram | MenuBarModule::Network
                    )
                })
                .unwrap_or(MenuBarModule::Cpu);
            let secondary = active.iter().copied().find(|&m| {
                m != primary
                    && matches!(
                        m,
                        MenuBarModule::Cpu | MenuBarModule::Ram | MenuBarModule::Network
                    )
            });
            draw_sparkline_box(
                &mut canvas,
                3.0,
                6.0,
                38.0,
                32.0,
                primary,
                secondary,
                sample,
                pal,
                now,
            );
        }
        MenuBarWidgetStyle::Dial => {
            let cx = s as f32 * 0.5;
            let cy = 24.5_f32;
            let radius = 15.5_f32;
            let start_deg = 135.0_f32;
            let sweep_deg = 270.0_f32;
            let primary = active.first().copied().unwrap_or(MenuBarModule::Cpu);
            let ratio = module_ratio(primary, sample, now).clamp(0.0, 1.0);
            let (color, _) = module_color_and_alert(primary, sample, pal);
            canvas.draw_arc_rounded(cx, cy, radius, 4.2, start_deg, sweep_deg, pal.track_fill);
            canvas.draw_arc_rounded(
                cx,
                cy,
                radius,
                4.2,
                start_deg,
                (sweep_deg * ratio).max(8.0),
                color,
            );
            let needle_rad = (start_deg + sweep_deg * ratio).to_radians();
            let nx = cx + needle_rad.cos() * (radius - 3.5);
            let ny = cy + needle_rad.sin() * (radius - 3.5);
            canvas.draw_line(cx, cy, nx, ny, 2.2, pal.primary_text);
            canvas.fill_circle(cx, cy, 3.0, pal.primary_text);
        }
        MenuBarWidgetStyle::CompactText => {
            let max_load = clamp_pct(sample.cpu_percent).max(clamp_pct(sample.mem_percent));
            let dot_col = if max_load >= 85.0 {
                pal.alert_red
            } else if max_load >= 70.0 {
                pal.alert_amber
            } else {
                pal.battery_ok()
            };
            canvas.draw_arc_rounded(22.0, 22.0, 13.0, 3.0, 0.0, 360.0, dot_col);
            canvas.fill_circle(22.0, 22.0, 6.0, dot_col);
        }
        MenuBarWidgetStyle::IconOnly => {}
    }

    (s, s, canvas.pixels)
}

fn format_module_value_short(
    module: MenuBarModule,
    cfg: &MenuBarStatsConfig,
    sample: &MenuBarLiveSample,
    now: chrono::DateTime<chrono::Local>,
) -> String {
    match module {
        MenuBarModule::Cpu => format!("{:.0}%", clamp_pct(sample.cpu_percent)),
        MenuBarModule::Gpu => format!("{:.0}%", clamp_pct(sample.gpu_percent.unwrap_or(0.0))),
        MenuBarModule::Ram => format!("{:.0}%", clamp_pct(sample.mem_percent)),
        MenuBarModule::Disk => {
            format!("{:.0}%", clamp_pct(sample.disk_used_percent.unwrap_or(0.0)))
        }
        MenuBarModule::Battery => {
            format!("{:.0}%", clamp_pct(sample.battery_percent.unwrap_or(0.0)))
        }
        MenuBarModule::Sensors => {
            let c = sanitize_finite(sample.cpu_temp_c.unwrap_or(0.0), 0.0);
            let converted = cfg
                .temperature_unit
                .convert_from_celsius(c)
                .clamp(-99.0, 999.0);
            let rounded = converted.round();
            let norm = if rounded == 0.0 { 0.0 } else { rounded };
            let unit_suffix = match cfg.temperature_unit {
                broomie_core::TemperatureUnit::Celsius => "°C",
                broomie_core::TemperatureUnit::Fahrenheit => "°F",
            };
            let with_unit = format!("{norm:.0}{unit_suffix}");
            if measure_text(&with_unit, FontPreset::Value) <= VALUE_COL_W {
                with_unit
            } else {
                format!("{norm:.0}°")
            }
        }
        MenuBarModule::Bluetooth => {
            format!("{}%", sample.bluetooth_avg_percent.unwrap_or(0).min(100))
        }
        MenuBarModule::Network => format_net_menubar(cfg.network_speed_unit, sample.net_rx_bps),
        MenuBarModule::Clock => now.format("%H:%M").to_string(),
    }
}

fn module_display_label(module: MenuBarModule, sample: &MenuBarLiveSample) -> &'static str {
    if module == MenuBarModule::Battery && sample.battery_charging {
        "CHG"
    } else {
        module.short_label()
    }
}

const fn module_ring_initial(module: MenuBarModule) -> &'static str {
    match module {
        MenuBarModule::Cpu => "C",
        MenuBarModule::Gpu => "G",
        MenuBarModule::Ram => "R",
        MenuBarModule::Disk => "D",
        MenuBarModule::Network => "N",
        MenuBarModule::Battery => "B",
        MenuBarModule::Sensors => "T",
        MenuBarModule::Bluetooth => "L",
        MenuBarModule::Clock => "K",
    }
}

fn module_ratio(
    module: MenuBarModule,
    sample: &MenuBarLiveSample,
    now: chrono::DateTime<chrono::Local>,
) -> f32 {
    match module {
        MenuBarModule::Cpu => clamp_pct(sample.cpu_percent) / 100.0,
        MenuBarModule::Gpu => sample.gpu_percent.map_or(0.0, |v| clamp_pct(v) / 100.0),
        MenuBarModule::Ram => clamp_pct(sample.mem_percent) / 100.0,
        MenuBarModule::Disk => sample
            .disk_used_percent
            .map_or(0.0, |v| clamp_pct(v) / 100.0),
        MenuBarModule::Network => net_ratio(sample.net_rx_bps + sample.net_tx_bps),
        MenuBarModule::Battery => sample.battery_percent.map_or(0.0, |v| clamp_pct(v) / 100.0),
        MenuBarModule::Sensors => sample.cpu_temp_c.map_or(0.0, |t| {
            ((sanitize_finite(t, 25.0) - 25.0) / 75.0).clamp(0.05, 1.0)
        }),
        MenuBarModule::Bluetooth => sample
            .bluetooth_avg_percent
            .map_or(0.0, |p| (f32::from(p.min(100)) / 100.0).clamp(0.05, 1.0)),
        MenuBarModule::Clock => {
            let mins = now.minute() as f32;
            (mins / 60.0).clamp(0.05, 1.0)
        }
    }
}

/// Returns `(semantic_color, is_alert_red)`. When `is_alert_red` is true, primary value text is
/// tinted with `pal.alert_red` as well.
fn module_color_and_alert(
    module: MenuBarModule,
    sample: &MenuBarLiveSample,
    pal: ChromePalette,
) -> ([u8; 4], bool) {
    match module {
        MenuBarModule::Cpu => {
            let p = clamp_pct(sample.cpu_percent);
            if p >= 85.0 {
                (pal.alert_red, true)
            } else if p >= 70.0 {
                (pal.alert_amber, false)
            } else {
                (pal.cpu_base(), false)
            }
        }
        MenuBarModule::Gpu => {
            let p = clamp_pct(sample.gpu_percent.unwrap_or(0.0));
            if p >= 85.0 {
                (pal.alert_red, true)
            } else {
                (pal.gpu_base(), false)
            }
        }
        MenuBarModule::Ram => {
            let p = clamp_pct(sample.mem_percent);
            if p >= 88.0 {
                (pal.alert_red, true)
            } else {
                (pal.ram_base(), false)
            }
        }
        MenuBarModule::Disk => {
            let p = clamp_pct(sample.disk_used_percent.unwrap_or(0.0));
            if p >= 90.0 {
                (pal.alert_red, true)
            } else {
                (pal.disk_base(), false)
            }
        }
        MenuBarModule::Network => (pal.net_rx(), false),
        MenuBarModule::Battery => {
            let p = clamp_pct(sample.battery_percent.unwrap_or(100.0));
            if !sample.battery_charging && p < 20.0 {
                (pal.alert_red, true)
            } else if !sample.battery_charging && p < 35.0 {
                (pal.alert_amber, false)
            } else {
                (pal.battery_ok(), false)
            }
        }
        MenuBarModule::Sensors => {
            let t = sanitize_finite(sample.cpu_temp_c.unwrap_or(0.0), 0.0);
            if t >= 82.0 {
                (pal.alert_red, true)
            } else if t >= 68.0 {
                (pal.alert_amber, false)
            } else {
                (pal.temp_base(), false)
            }
        }
        MenuBarModule::Bluetooth => {
            let p = sample.bluetooth_avg_percent.unwrap_or(100);
            if p <= 20 {
                (pal.alert_red, true)
            } else {
                (pal.ble_base(), false)
            }
        }
        MenuBarModule::Clock => (pal.clock(), false),
    }
}

fn sanitize_finite(v: f32, fallback: f32) -> f32 {
    if v.is_finite() { v } else { fallback }
}

fn clamp_pct(v: f32) -> f32 {
    if v.is_finite() {
        let c = v.clamp(0.0, 100.0);
        if c == 0.0 { 0.0 } else { c }
    } else {
        0.0
    }
}

fn net_ratio(bps: f64) -> f32 {
    if !bps.is_finite() || bps <= 0.0 {
        return 0.06;
    }
    let norm = ((bps.max(100.0) / 100.0).log10() / 6.0) as f32;
    norm.clamp(0.08, 1.0)
}

pub(super) struct RgbaCanvas {
    pub(super) w: u32,
    pub(super) h: u32,
    pub(super) pixels: Vec<u8>,
}

impl RgbaCanvas {
    pub(super) fn new(w: u32, h: u32) -> Self {
        Self {
            w,
            h,
            pixels: vec![0; (w as usize) * (h as usize) * 4],
        }
    }

    pub(super) fn blend(&mut self, x: i32, y: i32, color: [u8; 4], coverage: f32) {
        if x < 0 || y < 0 || x >= self.w as i32 || y >= self.h as i32 {
            return;
        }
        let sa = (color[3] as f32 / 255.0) * coverage.clamp(0.0, 1.0);
        if sa <= 0.001 {
            return;
        }
        let idx = ((y as u32 * self.w + x as u32) * 4) as usize;
        let dr = self.pixels[idx] as f32 / 255.0;
        let dg = self.pixels[idx + 1] as f32 / 255.0;
        let db = self.pixels[idx + 2] as f32 / 255.0;
        let da = self.pixels[idx + 3] as f32 / 255.0;

        let sr = color[0] as f32 / 255.0;
        let sg = color[1] as f32 / 255.0;
        let sb = color[2] as f32 / 255.0;

        let out_a = sa + da * (1.0 - sa);
        if out_a <= 0.0001 {
            return;
        }
        let out_r = (sr * sa + dr * da * (1.0 - sa)) / out_a;
        let out_g = (sg * sa + dg * da * (1.0 - sa)) / out_a;
        let out_b = (sb * sa + db * da * (1.0 - sa)) / out_a;

        self.pixels[idx] = (out_r * 255.0).round().clamp(0.0, 255.0) as u8;
        self.pixels[idx + 1] = (out_g * 255.0).round().clamp(0.0, 255.0) as u8;
        self.pixels[idx + 2] = (out_b * 255.0).round().clamp(0.0, 255.0) as u8;
        self.pixels[idx + 3] = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
    }

    pub(super) fn fill_rect(&mut self, x: f32, y: f32, w: f32, h: f32, color: [u8; 4]) {
        if w <= 0.0 || h <= 0.0 || color[3] == 0 {
            return;
        }
        let x0 = (x.floor() as i32).max(0);
        let y0 = (y.floor() as i32).max(0);
        let x1 = ((x + w).ceil() as i32).min(self.w as i32);
        let y1 = ((y + h).ceil() as i32).min(self.h as i32);
        let rx1 = x + w;
        let ry1 = y + h;
        for py in y0..y1 {
            let cy_lo = (py as f32).max(y);
            let cy_hi = ((py + 1) as f32).min(ry1);
            let cov_y = (cy_hi - cy_lo).clamp(0.0, 1.0);
            if cov_y <= 0.0 {
                continue;
            }
            for px in x0..x1 {
                let cx_lo = (px as f32).max(x);
                let cx_hi = ((px + 1) as f32).min(rx1);
                let cov_x = (cx_hi - cx_lo).clamp(0.0, 1.0);
                let cov = cov_x * cov_y;
                if cov > 0.0 {
                    self.blend(px, py, color, cov);
                }
            }
        }
    }

    pub(super) fn fill_rounded_rect(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        color: [u8; 4],
    ) {
        if w <= 0.0 || h <= 0.0 {
            return;
        }
        let r = radius.min(w * 0.5).min(h * 0.5).max(0.0);
        let x0 = x.floor() as i32;
        let y0 = y.floor() as i32;
        let x1 = (x + w).ceil() as i32;
        let y1 = (y + h).ceil() as i32;
        for py in y0..=y1 {
            for px in x0..=x1 {
                let dist = sd_rounded_rect(px as f32 + 0.5, py as f32 + 0.5, x, y, w, h, r);
                let cov = (0.5 - dist).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend(px, py, color, cov);
                }
            }
        }
    }

    /// Exact outer-minus-inner rounded-rect SDF border stroke (inset inside `[x, y, w, h]`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn stroke_rounded_rect(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        thickness: f32,
        color: [u8; 4],
    ) {
        if w <= 0.0 || h <= 0.0 || thickness <= 0.0 {
            return;
        }
        let r = radius.min(w * 0.5).min(h * 0.5).max(0.0);
        let x0 = x.floor() as i32;
        let y0 = y.floor() as i32;
        let x1 = (x + w).ceil() as i32;
        let y1 = (y + h).ceil() as i32;
        for py in y0..=y1 {
            for px in x0..=x1 {
                let d_outer = sd_rounded_rect(px as f32 + 0.5, py as f32 + 0.5, x, y, w, h, r);
                let outer_cov = (0.5 - d_outer).clamp(0.0, 1.0);
                let inner_cov = (0.5 - (d_outer + thickness)).clamp(0.0, 1.0);
                let cov = (outer_cov - inner_cov).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend(px, py, color, cov);
                }
            }
        }
    }

    pub(super) fn fill_circle(&mut self, cx: f32, cy: f32, radius: f32, color: [u8; 4]) {
        let x0 = (cx - radius - 1.0).floor() as i32;
        let y0 = (cy - radius - 1.0).floor() as i32;
        let x1 = (cx + radius + 1.0).ceil() as i32;
        let y1 = (cy + radius + 1.0).ceil() as i32;
        for py in y0..=y1 {
            for px in x0..=x1 {
                let d = (px as f32 + 0.5 - cx).hypot(py as f32 + 0.5 - cy) - radius;
                let cov = (0.5 - d).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend(px, py, color, cov);
                }
            }
        }
    }

    /// True analytical SDF circular arc with smooth rounded end caps.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn draw_arc_rounded(
        &mut self,
        cx: f32,
        cy: f32,
        radius: f32,
        thickness: f32,
        start_deg: f32,
        sweep_deg: f32,
        color: [u8; 4],
    ) {
        if !sweep_deg.is_finite()
            || !start_deg.is_finite()
            || sweep_deg <= 0.1
            || radius <= 0.0
            || thickness <= 0.0
        {
            return;
        }
        let half_t = thickness * 0.5;
        let bound = radius + half_t + 1.5;
        let x0 = (cx - bound).floor() as i32;
        let y0 = (cy - bound).floor() as i32;
        let x1 = (cx + bound).ceil() as i32;
        let y1 = (cy + bound).ceil() as i32;
        let full = sweep_deg >= 359.5;
        let sr = start_deg.to_radians();
        let er = (start_deg + sweep_deg).to_radians();
        let sx = cx + radius * sr.cos();
        let sy = cy + radius * sr.sin();
        let ex = cx + radius * er.cos();
        let ey = cy + radius * er.sin();

        for py in y0..=y1 {
            for px in x0..=x1 {
                let pxf = px as f32 + 0.5;
                let pyf = py as f32 + 0.5;
                let dx = pxf - cx;
                let dy = pyf - cy;
                let dist_centerline = if full {
                    (dx.hypot(dy) - radius).abs()
                } else {
                    let ang = (dy.atan2(dx).to_degrees() - start_deg).rem_euclid(360.0);
                    if ang <= sweep_deg {
                        (dx.hypot(dy) - radius).abs()
                    } else {
                        let d0 = (pxf - sx).hypot(pyf - sy);
                        let d1 = (pxf - ex).hypot(pyf - ey);
                        d0.min(d1)
                    }
                };
                let cov = (0.5 - (dist_centerline - half_t)).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend(px, py, color, cov);
                }
            }
        }
    }

    /// Vertical linear-gradient translucent area fill under a polyline, clipped to `clip_rect`
    /// `(cx, cy, cw, ch)`.
    pub(super) fn fill_area_under_polyline(
        &mut self,
        pts: &[(f32, f32)],
        baseline_y: f32,
        top_rgba: [u8; 4],
        bottom_rgba: [u8; 4],
        clip_rect: (f32, f32, f32, f32),
    ) {
        if pts.len() < 2 {
            return;
        }
        let (cx, cy, cw, ch) = clip_rect;
        let min_y = pts.iter().map(|p| p.1).fold(baseline_y, f32::min).max(cy);
        let span_y = (baseline_y - min_y).max(1.0);
        let x0 = cx.floor() as i32;
        let x1 = (cx + cw).ceil() as i32;
        let y0 = cy.floor() as i32;
        let y1 = (cy + ch).ceil() as i32;

        for px in x0..=x1 {
            let pxf = px as f32 + 0.5;
            if pxf < cx || pxf > cx + cw || pxf < pts[0].0 || pxf > pts[pts.len() - 1].0 {
                continue;
            }
            let Some(seg) = pts.windows(2).find(|w| pxf >= w[0].0 && pxf <= w[1].0) else {
                continue;
            };
            let dx = seg[1].0 - seg[0].0;
            let t = if dx.abs() <= 1e-4 {
                0.0
            } else {
                ((pxf - seg[0].0) / dx).clamp(0.0, 1.0)
            };
            let line_y = seg[0].1 + (seg[1].1 - seg[0].1) * t;
            for py in y0..=y1 {
                let pyf = py as f32 + 0.5;
                if pyf < cy || pyf > cy + ch || pyf < line_y || pyf > baseline_y {
                    continue;
                }
                let gy = ((pyf - min_y) / span_y).clamp(0.0, 1.0);
                let col = [
                    lerp_u8(top_rgba[0], bottom_rgba[0], gy),
                    lerp_u8(top_rgba[1], bottom_rgba[1], gy),
                    lerp_u8(top_rgba[2], bottom_rgba[2], gy),
                    lerp_u8(top_rgba[3], bottom_rgba[3], gy),
                ];
                let cov = (pyf - line_y + 0.5).clamp(0.0, 1.0);
                self.blend(px, py, col, cov);
            }
        }
    }

    pub(super) fn draw_line(
        &mut self,
        x0: f32,
        y0: f32,
        x1: f32,
        y1: f32,
        thickness: f32,
        color: [u8; 4],
    ) {
        let half_t = thickness * 0.5;
        let min_x = x0.min(x1) - half_t - 1.0;
        let max_x = x0.max(x1) + half_t + 1.0;
        let min_y = y0.min(y1) - half_t - 1.0;
        let max_y = y0.max(y1) + half_t + 1.0;
        let vx = x1 - x0;
        let vy = y1 - y0;
        let len_sq = vx * vx + vy * vy;

        for py in min_y.floor() as i32..=max_y.ceil() as i32 {
            for px in min_x.floor() as i32..=max_x.ceil() as i32 {
                let pxf = px as f32 + 0.5;
                let pyf = py as f32 + 0.5;
                let t = if len_sq <= 1e-4 {
                    0.0
                } else {
                    (((pxf - x0) * vx + (pyf - y0) * vy) / len_sq).clamp(0.0, 1.0)
                };
                let d = (pxf - (x0 + vx * t)).hypot(pyf - (y0 + vy * t)) - half_t;
                let cov = (0.5 - d).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend(px, py, color, cov);
                }
            }
        }
    }
}

fn sd_rounded_rect(px: f32, py: f32, x: f32, y: f32, w: f32, h: f32, r: f32) -> f32 {
    let hw = w * 0.5;
    let hh = h * 0.5;
    let qx = (px - (x + hw)).abs() - (hw - r);
    let qy = (py - (y + hh)).abs() - (hh - r);
    qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - r
}

fn lerp_u8(a: u8, b: u8, t: f32) -> u8 {
    (a as f32 + (b as f32 - a as f32) * t)
        .round()
        .clamp(0.0, 255.0) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_live() -> MenuBarLiveSample {
        MenuBarLiveSample {
            cpu_percent: 42.0,
            gpu_percent: Some(31.0),
            mem_percent: 64.0,
            disk_used_percent: Some(55.0),
            net_rx_bps: 1_500_000.0,
            net_tx_bps: 250_000.0,
            battery_percent: Some(82.0),
            battery_charging: true,
            cpu_temp_c: Some(61.0),
            bluetooth_avg_percent: Some(90),
            cpu_history: vec![20.0, 35.0, 42.0, 50.0, 46.0, 42.0],
            mem_history: vec![60.0, 62.0, 63.0, 64.0, 64.0, 64.0],
            net_history: vec![100_000.0, 500_000.0, 1_200_000.0, 1_500_000.0],
            dark_bar: true,
        }
    }

    #[test]
    fn renders_all_styles_matrix_without_empty_pixels() {
        let sample_dark = sample_live();
        let mut sample_light = sample_dark.clone();
        sample_light.dark_bar = false;

        for style in MenuBarWidgetStyle::ALL {
            for show_text in [true, false] {
                let cfg = MenuBarStatsConfig {
                    widget_style: *style,
                    show_title_text: show_text,
                    ..MenuBarStatsConfig::default()
                };
                if *style == MenuBarWidgetStyle::IconOnly {
                    assert!(render_menubar_tray_icon(&cfg, &sample_dark, true).is_none());
                    assert!(render_menubar_tray_icon(&cfg, &sample_dark, false).is_none());
                    continue;
                }
                for wide in [true, false] {
                    for sample in [&sample_dark, &sample_light] {
                        let (w, h, rgba) = render_menubar_rgba(&cfg, sample, wide);
                        assert!(w > 0 && w <= MENUBAR_MAX_STRIP_WIDTH);
                        if wide {
                            assert_eq!(h, MENUBAR_STRIP_PIXEL_HEIGHT);
                            assert_eq!(w % 2, 0, "wide strip width must be even (got {w})");
                            assert!(w >= h, "style={style:?} show_text={show_text}: {w} < {h}");
                        } else {
                            assert_eq!(w, MENUBAR_PIXEL_HEIGHT);
                            assert_eq!(h, MENUBAR_PIXEL_HEIGHT);
                        }
                        assert_eq!(rgba.len(), (w as usize) * (h as usize) * 4);
                        let visible_px =
                            rgba.as_chunks::<4>().0.iter().filter(|p| p[3] > 0).count();
                        assert!(
                            visible_px > 20,
                            "style={style:?} wide={wide} show_text={show_text} dark={} too few visible px ({visible_px})",
                            sample.dark_bar
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn wide_strip_tray_icon_supplies_1x_and_2x_with_20pt_height() {
        let cfg = MenuBarStatsConfig::default();
        let sample = sample_live();
        let Some(icon) = render_menubar_tray_icon(&cfg, &sample, true) else {
            panic!("expected live tray icon");
        };
        assert_eq!(icon.height, MENUBAR_STRIP_PIXEL_HEIGHT / 2);
        assert_eq!(icon.bitmap_count(), 2);
        let size = icon.point_size.map(|p| p.as_f64());
        assert_eq!(
            size,
            Some((f64::from(icon.width), f64::from(MENUBAR_LOGICAL_HEIGHT_PT)))
        );
    }

    #[test]
    fn title_formatting_respects_platform_units_and_pause() {
        let sample = sample_live();
        let mut cfg = MenuBarStatsConfig {
            enabled_modules: vec![
                MenuBarModule::Cpu,
                MenuBarModule::Ram,
                MenuBarModule::Network,
                MenuBarModule::Battery,
            ],
            ..MenuBarStatsConfig::default()
        };

        assert_eq!(format_menubar_title_for_platform(&cfg, &sample, true), "");
        let title = format_menubar_title_for_platform(&cfg, &sample, false);
        assert!(title.contains("CPU 42%"));
        assert!(title.contains("RAM 64%"));
        assert!(title.contains("↓1.5 MB/s ↑250 KB/s"));
        assert!(title.contains("BAT 82%+"));

        cfg.paused = true;
        assert_eq!(format_menubar_title_for_platform(&cfg, &sample, true), "");
        assert_eq!(
            format_menubar_title_for_platform(&cfg, &sample, false),
            "PAUSED"
        );
    }

    #[test]
    fn accessibility_label_summarizes_visible_modules_and_pause() {
        let sample = sample_live();
        let mut cfg = MenuBarStatsConfig {
            enabled_modules: vec![MenuBarModule::Cpu, MenuBarModule::Ram, MenuBarModule::Disk],
            ..MenuBarStatsConfig::default()
        };
        assert_eq!(
            format_menubar_accessibility_label(&cfg, &sample),
            "Broomie: CPU 42%, RAM 64%, SSD 55%"
        );

        cfg.paused = true;
        assert_eq!(
            format_menubar_accessibility_label(&cfg, &sample),
            "Broomie: Paused"
        );

        cfg.paused = false;
        cfg.widget_style = MenuBarWidgetStyle::IconOnly;
        assert_eq!(format_menubar_accessibility_label(&cfg, &sample), "Broomie");
    }

    #[test]
    fn format_net_menubar_edge_cases_and_box_fit() {
        let bytes = NetworkSpeedUnit::BytesPerSec;
        let bits = NetworkSpeedUnit::BitsPerSec;
        let cases = [
            (bytes, 0.0, "0 B/s"),
            (bytes, -5.0, "0 B/s"),
            (bytes, f64::NAN, "0 B/s"),
            (bytes, f64::INFINITY, "0 B/s"),
            (bytes, 420.0, "420 B/s"),
            (bytes, 999.5, "1 KB/s"),
            (bytes, 12_300.0, "12 KB/s"),
            (bytes, 999_000.0, "999 KB/s"),
            (bytes, 999_900.0, "1.0 MB/s"),
            (bytes, 1_500_000.0, "1.5 MB/s"),
            (bytes, 9_900_000.0, "9.9 MB/s"),
            (bytes, 9_990_000.0, "10 MB/s"),
            (bytes, 12_000_000.0, "12 MB/s"),
            (bytes, 999_000_000.0, "999 MB/s"),
            (bytes, 1_200_000_000.0, "1.2 GB/s"),
            (bytes, 1_500_000_000_000.0, "1.5 TB/s"),
            (bits, 0.0, "0 b/s"),
            (bits, 124.9375, "1 Kb/s"),
            (bits, 12_500.0, "100 Kb/s"),
            (bits, 125_000.0, "1.0 Mb/s"),
            (bits, 125_000_000.0, "1.0 Gb/s"),
        ];
        for (unit, bps, expected) in cases {
            let got = format_net_menubar(unit, bps);
            assert_eq!(got, expected, "unit={unit:?} bps={bps}");
            let px_w = measure_text(&got, FontPreset::NetLine);
            assert!(
                px_w <= NET_VALUE_BOX_W,
                "{got:?} width {px_w} exceeds NET_VALUE_BOX_W {NET_VALUE_BOX_W}"
            );
        }
        // Explicitly verify widest possible formatted network speed strings fit NET_VALUE_BOX_W.
        for wide_net in [
            "999 KB/s", "888 MB/s", "999 MB/s", "999 Kb/s", "888 Mb/s", "999 GB/s", "999 TB/s",
            "9.9 MB/s",
        ] {
            let px_w = measure_text(wide_net, FontPreset::NetLine);
            assert!(
                px_w <= NET_VALUE_BOX_W,
                "{wide_net:?} width {px_w} exceeds NET_VALUE_BOX_W {NET_VALUE_BOX_W}"
            );
        }
        // Check vertical layout math inside y = 2..38 of the 40 px Retina canvas.
        const {
            let net_cap = FontPreset::NetLine.cap_height();
            assert!(
                NET_ROW1_Y >= 2.0,
                "NET_ROW1_Y must clear top capsule margin"
            );
            assert!(
                NET_ROW1_Y + net_cap < NET_ROW2_Y,
                "row 1 bottom must stay strictly above row 2 top"
            );
            assert!(
                NET_ROW2_Y + net_cap <= 38.0,
                "row 2 bottom must fit inside y = 38.0"
            );
        }
        // Check widest possible Value strings fit comfortably inside VALUE_COL_W / CLOCK_COL_W.
        for val in ["100%", "99%", "61°C", "100°C", "100°F", "999°"] {
            let w = measure_text(val, FontPreset::Value);
            assert!(
                w <= VALUE_COL_W,
                "{val:?} width {w} exceeds VALUE_COL_W {VALUE_COL_W}"
            );
        }
        let clock_w = measure_text("22:56", FontPreset::Value);
        assert!(
            clock_w <= CLOCK_COL_W,
            "clock width {clock_w} exceeds CLOCK_COL_W {CLOCK_COL_W}"
        );
    }

    #[test]
    fn format_net_compact_4char_edge_cases() {
        let bytes = NetworkSpeedUnit::BytesPerSec;
        let bits = NetworkSpeedUnit::BitsPerSec;
        let cases = [
            (bytes, 0.0, "0B"),
            (bytes, -5.0, "0B"),
            (bytes, f64::NAN, "0B"),
            (bytes, f64::INFINITY, "0B"),
            (bytes, 420.0, "420B"),
            (bytes, 999.5, "1K"),
            (bytes, 12_300.0, "12K"),
            (bytes, 999_000.0, "999K"),
            (bytes, 999_900.0, "1.0M"),
            (bytes, 1_500_000.0, "1.5M"),
            (bytes, 9_900_000.0, "9.9M"),
            (bytes, 9_990_000.0, "10M"),
            (bytes, 12_000_000.0, "12M"),
            (bytes, 999_000_000.0, "999M"),
            (bytes, 1_200_000_000.0, "1.2G"),
            (bits, 0.0, "0b"),
            (bits, 124.9375, "1K"),
            (bits, 125_000.0, "1.0M"),
        ];
        for (unit, bps, expected) in cases {
            let got = format_net_compact_4char(unit, bps);
            assert_eq!(got, expected, "unit={unit:?} bps={bps}");
            assert!(got.len() <= 4, "expected <= 4 chars, got {got:?}");
        }
    }

    #[test]
    fn none_optional_modules_are_omitted_consistently() {
        let mut sample = sample_live();
        sample.gpu_percent = None;
        sample.disk_used_percent = None;
        sample.battery_percent = None;
        sample.cpu_temp_c = None;
        sample.bluetooth_avg_percent = None;

        let cfg = MenuBarStatsConfig {
            enabled_modules: vec![
                MenuBarModule::Gpu,
                MenuBarModule::Cpu,
                MenuBarModule::Disk,
                MenuBarModule::Battery,
                MenuBarModule::Sensors,
                MenuBarModule::Bluetooth,
            ],
            ..MenuBarStatsConfig::default()
        };
        assert_eq!(
            resolve_visible_modules(&cfg, &sample),
            vec![MenuBarModule::Cpu]
        );
        assert_eq!(format_menubar_title(&cfg, &sample), "CPU 42%");
        assert_eq!(
            format_menubar_accessibility_label(&cfg, &sample),
            "Broomie: CPU 42%"
        );

        let only_none_cfg = MenuBarStatsConfig {
            enabled_modules: vec![MenuBarModule::Gpu, MenuBarModule::Battery],
            ..MenuBarStatsConfig::default()
        };
        assert_eq!(
            resolve_visible_modules(&only_none_cfg, &sample),
            vec![MenuBarModule::Cpu, MenuBarModule::Ram]
        );
    }

    #[test]
    fn high_load_triggers_alert_red_tinting() {
        let pal = ChromePalette::for_bar(true);
        let mut sample = sample_live();
        sample.cpu_percent = 85.0;
        sample.mem_percent = 88.0;
        sample.cpu_temp_c = Some(82.0);
        sample.battery_percent = Some(18.0);
        sample.battery_charging = false;

        assert!(module_color_and_alert(MenuBarModule::Cpu, &sample, pal).1);
        assert!(module_color_and_alert(MenuBarModule::Ram, &sample, pal).1);
        assert!(module_color_and_alert(MenuBarModule::Sensors, &sample, pal).1);
        assert!(module_color_and_alert(MenuBarModule::Battery, &sample, pal).1);

        let cfg = MenuBarStatsConfig {
            widget_style: MenuBarWidgetStyle::Bars,
            enabled_modules: vec![MenuBarModule::Cpu],
            ..MenuBarStatsConfig::default()
        };
        let (_, _, rgba) = render_menubar_rgba(&cfg, &sample, true);
        let has_red = rgba
            .as_chunks::<4>()
            .0
            .iter()
            .any(|p| p[3] > 200 && p[0] > 220 && p[1] < 140 && p[2] < 140);
        assert!(has_red, "expected Alert Red pixels at high CPU load");
    }

    #[test]
    fn paused_icon_renders_distinctly_from_active() {
        let sample = sample_live();
        let cfg_active = MenuBarStatsConfig::default();
        let mut cfg_paused = cfg_active.clone();
        cfg_paused.paused = true;
        assert_ne!(
            sample.visual_fingerprint(&cfg_active, true),
            sample.visual_fingerprint(&cfg_paused, true)
        );
        let (w_text, h_text, rgba_text) = render_menubar_rgba(&cfg_paused, &sample, true);
        assert_eq!((w_text, h_text), (96, 40));
        assert!(rgba_text.as_chunks::<4>().0.iter().any(|p| p[3] > 0));

        cfg_paused.show_title_text = false;
        let (w_icon, h_icon, _) = render_menubar_rgba(&cfg_paused, &sample, true);
        assert_eq!((w_icon, h_icon), (40, 40));
    }

    #[test]
    fn downsample_2x_to_1x_premul_halves_dimensions_without_dark_halo() {
        // Left half opaque red, right half fully transparent black `[0, 0, 0, 0]`.
        let rgba2 = vec![
            255, 0, 0, 255, 0, 0, 0, 0, // row 0
            255, 0, 0, 255, 0, 0, 0, 0, // row 1
        ];
        let (w1, h1, rgba1) = downsample_2x_to_1x_premul(2, 2, &rgba2);
        assert_eq!((w1, h1), (1, 1));
        assert_eq!(rgba1[0], 255, "red channel must stay pure (no dark halo)");
        assert_eq!(rgba1[1], 0);
        assert_eq!(rgba1[2], 0);
        assert!(rgba1[3] >= 127 && rgba1[3] <= 128);
    }

    #[test]
    fn max_width_overflow_clips_safely_with_six_wide_modules() {
        let sample = sample_live();
        let cfg = MenuBarStatsConfig {
            widget_style: MenuBarWidgetStyle::Rings,
            show_title_text: true,
            show_separators: true,
            module_spacing: 8,
            enabled_modules: vec![
                MenuBarModule::Cpu,
                MenuBarModule::Gpu,
                MenuBarModule::Ram,
                MenuBarModule::Disk,
                MenuBarModule::Network,
                MenuBarModule::Battery,
            ],
            ..MenuBarStatsConfig::default()
        };
        let (w, h, rgba) = render_menubar_rgba(&cfg, &sample, true);
        assert_eq!(h, MENUBAR_STRIP_PIXEL_HEIGHT);
        assert!(w <= MENUBAR_MAX_STRIP_WIDTH);
        assert_eq!(w % 2, 0);
        assert_eq!(rgba.len(), (w as usize) * (h as usize) * 4);

        // Default 5-module Bars strip stays well inside MENUBAR_MAX_STRIP_WIDTH.
        let default_cfg = MenuBarStatsConfig::default();
        let (dw, dh, _) = render_menubar_rgba(&default_cfg, &sample, true);
        assert_eq!(dh, MENUBAR_STRIP_PIXEL_HEIGHT);
        assert!(
            dw <= MENUBAR_MAX_STRIP_WIDTH,
            "default 5-module Bars strip width {dw} exceeds {MENUBAR_MAX_STRIP_WIDTH}"
        );
    }

    #[test]
    fn fingerprint_hashes_mem_and_net_history_tails() {
        let bars_cfg = MenuBarStatsConfig::default();
        let spark_cfg = MenuBarStatsConfig {
            widget_style: MenuBarWidgetStyle::Sparkline,
            ..MenuBarStatsConfig::default()
        };
        let base = sample_live();
        let mut mem_changed = base.clone();
        mem_changed.mem_history = vec![10.0, 20.0, 30.0, 40.0, 50.0];
        let mut net_changed = base.clone();
        net_changed.net_history = vec![100.0, 500.0, 99_000.0];
        // Non-Sparkline styles skip history hashing to avoid redundant redraws.
        assert_eq!(
            base.visual_fingerprint(&bars_cfg, true),
            mem_changed.visual_fingerprint(&bars_cfg, true)
        );
        assert_eq!(
            base.visual_fingerprint(&bars_cfg, true),
            net_changed.visual_fingerprint(&bars_cfg, true)
        );
        // Sparkline style invalidates when mem or net history tails change.
        assert_ne!(
            base.visual_fingerprint(&spark_cfg, true),
            mem_changed.visual_fingerprint(&spark_cfg, true)
        );
        assert_ne!(
            base.visual_fingerprint(&spark_cfg, true),
            net_changed.visual_fingerprint(&spark_cfg, true)
        );
    }

    #[test]
    fn sparkline_renders_net_history_in_distinct_green() {
        let cfg = MenuBarStatsConfig {
            widget_style: MenuBarWidgetStyle::Sparkline,
            enabled_modules: vec![MenuBarModule::Network, MenuBarModule::Cpu],
            ..MenuBarStatsConfig::default()
        };
        let mut no_net = sample_live();
        no_net.net_history.clear();
        let mut with_net = no_net.clone();
        with_net.net_history = vec![100_000.0, 400_000.0, 800_000.0, 1_200_000.0];

        let (_, _, px_no_net) = render_menubar_rgba(&cfg, &no_net, true);
        let (_, _, px_with_net) = render_menubar_rgba(&cfg, &with_net, true);
        assert_ne!(px_no_net, px_with_net);
        assert!(
            px_with_net
                .as_chunks::<4>()
                .0
                .iter()
                .any(|p| p[3] > 0 && p[1] > p[0] && p[1] > p[2])
        );
    }

    #[test]
    fn square_rings_and_dial_honor_primary_enabled_module() {
        let mut sample = sample_live();
        sample.cpu_percent = 10.0;
        sample.gpu_percent = Some(92.0);
        let cfg_cpu = MenuBarStatsConfig {
            widget_style: MenuBarWidgetStyle::Dial,
            enabled_modules: vec![MenuBarModule::Cpu],
            ..MenuBarStatsConfig::default()
        };
        let cfg_gpu = MenuBarStatsConfig {
            widget_style: MenuBarWidgetStyle::Dial,
            enabled_modules: vec![MenuBarModule::Gpu],
            ..MenuBarStatsConfig::default()
        };
        let (_, _, dial_cpu) = render_menubar_rgba(&cfg_cpu, &sample, false);
        let (_, _, dial_gpu) = render_menubar_rgba(&cfg_gpu, &sample, false);
        assert_ne!(dial_cpu, dial_gpu);

        let cfg_rings_cpu = MenuBarStatsConfig {
            widget_style: MenuBarWidgetStyle::Rings,
            enabled_modules: vec![MenuBarModule::Cpu, MenuBarModule::Ram],
            ..MenuBarStatsConfig::default()
        };
        let cfg_rings_gpu = MenuBarStatsConfig {
            widget_style: MenuBarWidgetStyle::Rings,
            enabled_modules: vec![MenuBarModule::Gpu, MenuBarModule::Disk],
            ..MenuBarStatsConfig::default()
        };
        let (_, _, rings_cpu) = render_menubar_rgba(&cfg_rings_cpu, &sample, false);
        let (_, _, rings_gpu) = render_menubar_rgba(&cfg_rings_gpu, &sample, false);
        assert_ne!(rings_cpu, rings_gpu);
    }

    #[test]
    fn format_menubar_title_allows_up_to_six_modules() {
        let sample = sample_live();
        let cfg = MenuBarStatsConfig {
            show_separators: true,
            enabled_modules: vec![
                MenuBarModule::Cpu,
                MenuBarModule::Gpu,
                MenuBarModule::Ram,
                MenuBarModule::Disk,
                MenuBarModule::Battery,
                MenuBarModule::Sensors,
                MenuBarModule::Bluetooth,
            ],
            ..MenuBarStatsConfig::default()
        };
        let title = format_menubar_title(&cfg, &sample);
        assert_eq!(title.split(" · ").count(), 6);
        assert!(title.contains("CPU 42%"));
        assert!(title.contains("GPU 31%"));
        assert!(title.contains("RAM 64%"));
        assert!(title.contains("SSD 55%"));
        assert!(title.contains("BAT 82%+"));
        assert!(!title.contains("BLE 90%"));
    }

    #[test]
    fn nan_and_infinite_inputs_do_not_panic_or_produce_empty_canvas() {
        let sample = MenuBarLiveSample {
            cpu_percent: f32::NAN,
            gpu_percent: Some(f32::INFINITY),
            mem_percent: -10.0,
            disk_used_percent: Some(f32::NEG_INFINITY),
            net_rx_bps: f64::NAN,
            net_tx_bps: f64::INFINITY,
            battery_percent: Some(f32::NAN),
            battery_charging: false,
            cpu_temp_c: Some(f32::NAN),
            bluetooth_avg_percent: Some(250),
            cpu_history: vec![f32::NAN, f32::INFINITY, -5.0],
            mem_history: vec![f32::NAN],
            net_history: vec![f32::INFINITY],
            dark_bar: true,
        };
        let cfg = MenuBarStatsConfig::default();
        let (w, h, rgba) = render_menubar_rgba(&cfg, &sample, true);
        assert_eq!(h, MENUBAR_STRIP_PIXEL_HEIGHT);
        assert!(w >= h && w <= MENUBAR_MAX_STRIP_WIDTH);
        assert!(rgba.as_chunks::<4>().0.iter().any(|p| p[3] > 0));
    }

    #[test]
    fn review_fixes_fingerprint_boundaries_temp_clamp_and_zero_alpha_downsample() {
        let cfg = MenuBarStatsConfig {
            temperature_unit: broomie_core::TemperatureUnit::Fahrenheit,
            ..MenuBarStatsConfig::default()
        };

        // 1. Alert boundary flips fingerprint even when rounded integer % is unchanged.
        let mut s1 = sample_live();
        s1.cpu_percent = 84.6;
        let mut s2 = s1.clone();
        s2.cpu_percent = 85.1;
        assert_ne!(
            s1.visual_fingerprint(&cfg, true),
            s2.visual_fingerprint(&cfg, true)
        );

        // 2. Fahrenheit rounding (50.0C=122F vs 50.4C=123F) flips fingerprint.
        let mut t1 = sample_live();
        t1.cpu_temp_c = Some(50.0);
        let mut t2 = t1.clone();
        t2.cpu_temp_c = Some(50.4);
        assert_ne!(
            t1.visual_fingerprint(&cfg, true),
            t2.visual_fingerprint(&cfg, true)
        );

        // 3. 16-point sparkline tail change flips fingerprint in Sparkline mode only.
        let mut h1 = sample_live();
        h1.cpu_history = vec![10.0; 16];
        let mut h2 = h1.clone();
        h2.cpu_history[0] = 95.0;
        let spark_cfg = MenuBarStatsConfig {
            widget_style: MenuBarWidgetStyle::Sparkline,
            ..cfg.clone()
        };
        assert_ne!(
            h1.visual_fingerprint(&spark_cfg, true),
            h2.visual_fingerprint(&spark_cfg, true)
        );
        let bars_cfg = MenuBarStatsConfig {
            widget_style: MenuBarWidgetStyle::Bars,
            ..cfg.clone()
        };
        assert_eq!(
            h1.visual_fingerprint(&bars_cfg, true),
            h2.visual_fingerprint(&bars_cfg, true)
        );

        // 4. Some(NaN) does not collide with Some(0.0).
        let mut n1 = sample_live();
        n1.gpu_percent = Some(f32::NAN);
        let mut n2 = n1.clone();
        n2.gpu_percent = Some(0.0);
        assert_ne!(
            n1.visual_fingerprint(&cfg, true),
            n2.visual_fingerprint(&cfg, true)
        );

        // 5. Extreme temperature clamps cleanly inside VALUE_COL_W (now fits "999°F"); -0.2C never formats "-0°C".
        let now = chrono::Local::now();
        let mut extreme = sample_live();
        extreme.cpu_temp_c = Some(1200.0);
        let s_ext = format_module_value_short(MenuBarModule::Sensors, &cfg, &extreme, now);
        assert_eq!(s_ext, "999°F");
        let cfg_c = MenuBarStatsConfig {
            temperature_unit: broomie_core::TemperatureUnit::Celsius,
            ..MenuBarStatsConfig::default()
        };
        extreme.cpu_temp_c = Some(-0.2);
        assert_eq!(
            format_module_value_short(MenuBarModule::Sensors, &cfg_c, &extreme, now),
            "0°C"
        );

        // 6. Downsample emits clean zero RGB when rounded alpha is 0.
        let tiny = vec![255, 100, 50, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let (_w1, _h1, out) = downsample_2x_to_1x_premul(2, 2, &tiny);
        assert_eq!(out, vec![0, 0, 0, 0]);
    }

    #[test]
    fn hash_net_bucket_matches_format_net_menubar_boundaries() {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::Hasher;

        let hash_of = |unit: NetworkSpeedUnit, bps: f64| -> u64 {
            let mut h = DefaultHasher::new();
            hash_net_bucket(unit, bps, &mut h);
            h.finish()
        };

        let samples: &[f64] = &[
            0.0,
            0.4,
            0.5,
            0.6,
            420.0,
            999.4,
            1_000.0,
            2_500.0,
            4_500.0,
            999_400.0,
            999_600.0,
            1_000_000.0,
            1_250_000.0,
            2_500_000.0,
            9_940_000.0,
            9_960_000.0,
            12_000_000.0,
            999_400_000.0,
            999_600_000.0,
            1_200_000_000.0,
            1_500_000_000_000.0,
        ];
        // Verify IEEE round-half-to-even ties match explicitly.
        assert_eq!(
            format_net_menubar(NetworkSpeedUnit::BytesPerSec, 2_500.0),
            "2 KB/s"
        );
        assert_eq!(
            format_net_menubar(NetworkSpeedUnit::BytesPerSec, 4_500.0),
            "4 KB/s"
        );
        assert_eq!(
            format_net_menubar(NetworkSpeedUnit::BytesPerSec, 1_250_000.0),
            "1.2 MB/s"
        );
        assert_eq!(
            format_net_menubar(NetworkSpeedUnit::BytesPerSec, 2_500_000.0),
            "2.5 MB/s"
        );
        for unit in [NetworkSpeedUnit::BytesPerSec, NetworkSpeedUnit::BitsPerSec] {
            for &a in samples {
                for &b in samples {
                    let fa = format_net_menubar(unit, a);
                    let fb = format_net_menubar(unit, b);
                    let ha = hash_of(unit, a);
                    let hb = hash_of(unit, b);
                    assert_eq!(
                        fa == fb,
                        ha == hb,
                        "unit={unit:?} a={a} ({fa}) b={b} ({fb})"
                    );
                }
            }
        }
        // BitsPerSec vs BytesPerSec never collide at the same raw rate.
        assert_ne!(
            hash_of(NetworkSpeedUnit::BytesPerSec, 0.0),
            hash_of(NetworkSpeedUnit::BitsPerSec, 0.0)
        );
    }
}
