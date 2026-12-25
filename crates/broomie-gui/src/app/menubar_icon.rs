//! Pure-Rust live RGBA renderer and compact readout formatter for the OS menu bar / system tray.
//!
//! Renders `exelban/stats`-inspired combined visual widgets (`Bars`, `Rings`, `Sparkline`, `Dial`,
//! `CompactText`, `IconOnly`) with zero extra crate dependencies. On macOS it produces a 2x Retina
//! wide strip sized via `TrayIcon::point_size(..., 22.0)`; on Linux/Windows it produces a crisp
//! `44x44` square tray icon. Both modes are parameterized and unit-tested unconditionally.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use broomie_core::{MenuBarModule, MenuBarStatsConfig, MenuBarWidgetStyle};
use rune::TrayIcon;

/// Standard logical height in points for macOS menu bar items.
pub const MENUBAR_LOGICAL_HEIGHT_PT: f32 = 22.0;
/// 2x Retina pixel height for rendered menu bar strips and square tray icons.
pub const MENUBAR_PIXEL_HEIGHT: u32 = 44;
/// Maximum pixel width for a macOS combined menu bar widget strip (`110pt @ 2x`).
pub const MENUBAR_MAX_STRIP_WIDTH: u32 = 220;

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
        (self.cpu_percent.round() as i32).hash(&mut h);
        self.gpu_percent.map(|v| v.round() as i32).hash(&mut h);
        (self.mem_percent.round() as i32).hash(&mut h);
        self.disk_used_percent
            .map(|v| v.round() as i32)
            .hash(&mut h);
        // Bucket network throughput at ~1 KB/s to avoid repainting on noise.
        ((self.net_rx_bps / 1024.0).round() as i64).hash(&mut h);
        ((self.net_tx_bps / 1024.0).round() as i64).hash(&mut h);
        self.battery_percent.map(|v| v.round() as i32).hash(&mut h);
        self.battery_charging.hash(&mut h);
        self.cpu_temp_c.map(|v| v.round() as i32).hash(&mut h);
        self.bluetooth_avg_percent.hash(&mut h);
        self.cpu_history.len().min(16).hash(&mut h);
        for &v in self.cpu_history.iter().rev().take(6) {
            (v.round() as i32).hash(&mut h);
        }
        self.mem_history.len().min(16).hash(&mut h);
        for &v in self.mem_history.iter().rev().take(6) {
            (v.round() as i32).hash(&mut h);
        }
        self.net_history.len().min(16).hash(&mut h);
        for &v in self.net_history.iter().rev().take(6) {
            ((v / 1024.0).round() as i64).hash(&mut h);
        }
        if cfg.is_module_enabled(MenuBarModule::Clock) {
            let now = chrono::Local::now();
            (now.hour(), now.minute()).hash(&mut h);
        }
        h.finish()
    }
}

/// Formats the compact live menu bar title text (`Tray::set_title` on macOS/Linux).
#[must_use]
pub fn format_menubar_title(cfg: &MenuBarStatsConfig, sample: &MenuBarLiveSample) -> String {
    if !cfg.show_title_text || cfg.widget_style == MenuBarWidgetStyle::IconOnly {
        return String::new();
    }
    if cfg.paused {
        return "⏸".to_string();
    }
    let mut parts = Vec::with_capacity(cfg.enabled_modules.len().min(6));
    for module in &cfg.enabled_modules {
        if parts.len() >= 6 {
            break;
        }
        match module {
            MenuBarModule::Cpu => parts.push(format!("{:.0}%", clamp_pct(sample.cpu_percent))),
            MenuBarModule::Gpu => {
                if let Some(gpu) = sample.gpu_percent {
                    parts.push(format!("G{:.0}%", clamp_pct(gpu)));
                }
            }
            MenuBarModule::Ram => parts.push(format!("R{:.0}%", clamp_pct(sample.mem_percent))),
            MenuBarModule::Disk => {
                if let Some(d) = sample.disk_used_percent {
                    parts.push(format!("D{:.0}%", clamp_pct(d)));
                }
            }
            MenuBarModule::Network => {
                let rx = cfg.network_speed_unit.format_compact(sample.net_rx_bps);
                let tx = cfg.network_speed_unit.format_compact(sample.net_tx_bps);
                parts.push(format!("↓{rx} ↑{tx}"));
            }
            MenuBarModule::Battery => {
                if let Some(bat) = sample.battery_percent {
                    let bolt = if sample.battery_charging { "+" } else { "" };
                    parts.push(format!("{:.0}%{bolt}", clamp_pct(bat)));
                }
            }
            MenuBarModule::Sensors => {
                if let Some(temp) = sample.cpu_temp_c {
                    parts.push(cfg.temperature_unit.format_celsius(temp));
                }
            }
            MenuBarModule::Bluetooth => {
                if let Some(ble) = sample.bluetooth_avg_percent {
                    parts.push(format!("B{ble}%"));
                }
            }
            MenuBarModule::Clock => {
                let local = chrono::Local::now();
                parts.push(local.format("%H:%M").to_string());
            }
        }
    }
    if cfg.show_separators {
        parts.join(" · ")
    } else {
        parts.join(" ")
    }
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
    if cfg.widget_style == MenuBarWidgetStyle::IconOnly {
        return None;
    }

    let (w, h, rgba) = render_menubar_rgba(cfg, sample, wide_strip);
    let icon = TrayIcon::rgba(w, h, rgba);
    if wide_strip {
        Some(icon.point_size(w as f32 / 2.0, MENUBAR_LOGICAL_HEIGHT_PT))
    } else {
        Some(icon)
    }
}

/// Renders raw straight RGBA pixels (`width, height, rgba`) for testing and icon creation.
#[must_use]
pub fn render_menubar_rgba(
    cfg: &MenuBarStatsConfig,
    sample: &MenuBarLiveSample,
    wide_strip: bool,
) -> (u32, u32, Vec<u8>) {
    let h = MENUBAR_PIXEL_HEIGHT;
    let active: Vec<MenuBarModule> = if cfg.enabled_modules.is_empty() {
        vec![MenuBarModule::Cpu, MenuBarModule::Ram]
    } else {
        cfg.enabled_modules.iter().copied().take(6).collect()
    };

    let spacing = u32::from(cfg.module_spacing.min(8)) * 2;
    let w = if !wide_strip {
        h
    } else {
        match cfg.widget_style {
            MenuBarWidgetStyle::Bars => {
                let per_mod = 16u32;
                let count = active.len() as u32;
                let seps = if cfg.show_separators {
                    count.saturating_sub(1) * 4
                } else {
                    0
                };
                (8 + count * per_mod + count.saturating_sub(1) * spacing.min(8) + seps)
                    .clamp(h, MENUBAR_MAX_STRIP_WIDTH)
            }
            MenuBarWidgetStyle::Rings => {
                let per_ring = 36u32;
                let count = active.len().min(4) as u32;
                (8 + count * per_ring + count.saturating_sub(1) * spacing.min(6))
                    .clamp(h, MENUBAR_MAX_STRIP_WIDTH)
            }
            MenuBarWidgetStyle::Sparkline => 84,
            MenuBarWidgetStyle::Dial => h,
            MenuBarWidgetStyle::CompactText => 28,
            MenuBarWidgetStyle::IconOnly => h,
        }
    };

    let mut canvas = RgbaCanvas::new(w, h);
    let track = if sample.dark_bar {
        [255, 255, 255, 48]
    } else {
        [0, 0, 0, 42]
    };
    let sep_col = if sample.dark_bar {
        [255, 255, 255, 65]
    } else {
        [0, 0, 0, 55]
    };

    if cfg.paused {
        // Draw crisp pause glyph (`||`) inside subtle rounded pill.
        let pill_col = if sample.dark_bar {
            [255, 255, 255, 36]
        } else {
            [0, 0, 0, 28]
        };
        canvas.fill_rounded_rect(4.0, 6.0, w as f32 - 8.0, h as f32 - 12.0, 8.0, pill_col);
        let bar_col = [245, 158, 11, 255];
        let cx = w as f32 * 0.5;
        canvas.fill_rounded_rect(cx - 8.0, 12.0, 5.0, 20.0, 2.0, bar_col);
        canvas.fill_rounded_rect(cx + 3.0, 12.0, 5.0, 20.0, 2.0, bar_col);
        return (w, h, canvas.pixels);
    }

    match cfg.widget_style {
        MenuBarWidgetStyle::Bars => {
            draw_bars_widget(
                &mut canvas,
                &active,
                sample,
                cfg,
                track,
                sep_col,
                wide_strip,
            );
        }
        MenuBarWidgetStyle::Rings => {
            draw_rings_widget(&mut canvas, &active, sample, cfg, track, wide_strip);
        }
        MenuBarWidgetStyle::Sparkline => {
            draw_sparkline_widget(&mut canvas, sample, track);
        }
        MenuBarWidgetStyle::Dial => {
            draw_dial_widget(&mut canvas, &active, sample, track);
        }
        MenuBarWidgetStyle::CompactText => {
            let dot_col = load_color(sample.cpu_percent.max(sample.mem_percent), sample.dark_bar);
            canvas.fill_circle(w as f32 * 0.5, h as f32 * 0.5, 9.0, dot_col);
        }
        MenuBarWidgetStyle::IconOnly => {}
    }

    (w, h, canvas.pixels)
}

fn draw_bars_widget(
    canvas: &mut RgbaCanvas,
    active: &[MenuBarModule],
    sample: &MenuBarLiveSample,
    cfg: &MenuBarStatsConfig,
    track: [u8; 4],
    sep_col: [u8; 4],
    wide_strip: bool,
) {
    let top = 7.0_f32;
    let bar_h = canvas.h as f32 - 14.0;
    let max_bars = if wide_strip {
        active.len()
    } else {
        active.len().min(4)
    };
    let count = max_bars.max(1);

    let pad_x = 4.0_f32;
    let usable_w = (canvas.w as f32 - pad_x * 2.0).max(8.0);
    let sep_gap = if wide_strip && cfg.show_separators {
        4.0
    } else {
        0.0
    };
    let inter_gap = if wide_strip {
        (f32::from(cfg.module_spacing.min(8)) * 1.5).min(8.0)
    } else {
        3.0
    };
    let total_gaps = (count.saturating_sub(1) as f32) * (inter_gap + sep_gap);
    let slot_w = ((usable_w - total_gaps) / count as f32).clamp(4.0, 18.0);

    let mut x = pad_x + ((usable_w - (slot_w * count as f32 + total_gaps)).max(0.0) * 0.5);
    for (idx, module) in active.iter().take(count).enumerate() {
        let ratio = module_ratio(*module, sample);
        let color = module_color(*module, ratio, sample);
        if *module == MenuBarModule::Network && slot_w >= 8.0 {
            let sub_w = (slot_w - 2.0) * 0.5;
            let rx_r = net_ratio(sample.net_rx_bps);
            let tx_r = net_ratio(sample.net_tx_bps);
            canvas.fill_rounded_rect(x, top, sub_w, bar_h, 1.5, track);
            let rh = (bar_h * rx_r).max(3.0);
            canvas.fill_rounded_rect(x, top + bar_h - rh, sub_w, rh, 1.5, [34, 197, 94, 255]);
            let tx_x = x + sub_w + 2.0;
            canvas.fill_rounded_rect(tx_x, top, sub_w, bar_h, 1.5, track);
            let th = (bar_h * tx_r).max(3.0);
            canvas.fill_rounded_rect(tx_x, top + bar_h - th, sub_w, th, 1.5, [56, 189, 248, 255]);
        } else {
            canvas.fill_rounded_rect(x, top, slot_w, bar_h, 2.5, track);
            let fill_h = (bar_h * ratio).max(3.0);
            canvas.fill_rounded_rect(x, top + bar_h - fill_h, slot_w, fill_h, 2.5, color);
        }
        x += slot_w;
        if idx + 1 < count {
            if wide_strip && cfg.show_separators {
                let sx = x + inter_gap * 0.5 + 1.0;
                canvas.fill_rect(sx, top + 3.0, 1.5, bar_h - 6.0, sep_col);
                x += sep_gap;
            }
            x += inter_gap;
        }
    }
}

fn draw_rings_widget(
    canvas: &mut RgbaCanvas,
    active: &[MenuBarModule],
    sample: &MenuBarLiveSample,
    cfg: &MenuBarStatsConfig,
    track: [u8; 4],
    wide_strip: bool,
) {
    let max_rings = if wide_strip { active.len().min(4) } else { 1 };
    let count = max_rings.max(1);
    let cy = canvas.h as f32 * 0.5;
    if !wide_strip {
        // Square icon: honor primary (outer) and optional secondary (inner) enabled modules.
        let cx = canvas.w as f32 * 0.5;
        let primary = active.first().copied().unwrap_or(MenuBarModule::Cpu);
        let p_ratio = module_ratio(primary, sample);
        let p_color = module_color(primary, p_ratio, sample);
        canvas.draw_ring(cx, cy, 16.5, 4.5, 1.0, track);
        canvas.draw_ring(cx, cy, 16.5, 4.5, p_ratio, p_color);
        if let Some(&secondary) = active.get(1) {
            let s_ratio = module_ratio(secondary, sample);
            let s_color = module_color(secondary, s_ratio, sample);
            canvas.draw_ring(cx, cy, 9.5, 3.8, 1.0, track);
            canvas.draw_ring(cx, cy, 9.5, 3.8, s_ratio, s_color);
        }
        return;
    }

    let gap = (f32::from(cfg.module_spacing.min(8)) * 1.5).min(6.0);
    let radius = 14.0_f32;
    let ring_d = radius * 2.0 + 6.0;
    let total_w = count as f32 * ring_d + (count.saturating_sub(1) as f32) * gap;
    let start_x = ((canvas.w as f32 - total_w) * 0.5).max(2.0);
    for (idx, module) in active.iter().take(count).enumerate() {
        let cx = start_x + idx as f32 * (ring_d + gap) + ring_d * 0.5;
        let ratio = module_ratio(*module, sample);
        let color = module_color(*module, ratio, sample);
        canvas.draw_ring(cx, cy, radius, 4.0, 1.0, track);
        canvas.draw_ring(cx, cy, radius, 4.0, ratio, color);
    }
}

fn draw_sparkline_widget(canvas: &mut RgbaCanvas, sample: &MenuBarLiveSample, track: [u8; 4]) {
    let pad = 4.0_f32;
    let plot_w = canvas.w as f32 - pad * 2.0;
    let plot_h = canvas.h as f32 - 12.0;
    let top = 6.0_f32;
    canvas.fill_rounded_rect(pad - 1.0, top, plot_w + 2.0, plot_h, 4.0, track);

    let series_len = sample.cpu_history.len().max(1);
    let draw_series = |canvas: &mut RgbaCanvas, pts: &[f32], max_v: f32, color: [u8; 4]| {
        if pts.is_empty() {
            return;
        }
        let peak = max_v.max(1.0);
        let take = pts.len().min(16);
        let start = pts.len() - take;
        if take == 1 {
            let r = (pts[start] / peak).clamp(0.05, 1.0);
            let y = top + plot_h - r * (plot_h - 4.0) - 2.0;
            canvas.draw_line(pad, y, pad + plot_w, y, 2.2, color);
            return;
        }
        for i in 0..(take - 1) {
            let r0 = (pts[start + i] / peak).clamp(0.05, 1.0);
            let r1 = (pts[start + i + 1] / peak).clamp(0.05, 1.0);
            let x0 = pad + (i as f32 / (take - 1) as f32) * plot_w;
            let x1 = pad + ((i + 1) as f32 / (take - 1) as f32) * plot_w;
            let y0 = top + plot_h - r0 * (plot_h - 4.0) - 2.0;
            let y1 = top + plot_h - r1 * (plot_h - 4.0) - 2.0;
            canvas.draw_line(x0, y0, x1, y1, 2.2, color);
        }
    };
    let _ = series_len;
    let net_peak = sample
        .net_history
        .iter()
        .rev()
        .take(16)
        .copied()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .fold(1024.0_f32, f32::max);
    if !sample.net_history.is_empty() {
        draw_series(canvas, &sample.net_history, net_peak, [34, 197, 94, 220]);
    }
    draw_series(canvas, &sample.mem_history, 100.0, [245, 158, 11, 210]);
    draw_series(canvas, &sample.cpu_history, 100.0, [56, 189, 248, 255]);
}

fn draw_dial_widget(
    canvas: &mut RgbaCanvas,
    active: &[MenuBarModule],
    sample: &MenuBarLiveSample,
    track: [u8; 4],
) {
    let cx = canvas.w as f32 * 0.5;
    let cy = canvas.h as f32 * 0.56;
    let radius = 15.5_f32;
    let start_deg = 135.0_f32;
    let sweep_deg = 270.0_f32;
    let primary = active.first().copied().unwrap_or(MenuBarModule::Cpu);
    let ratio = module_ratio(primary, sample).clamp(0.0, 1.0);
    let color = if primary == MenuBarModule::Cpu {
        load_color(sample.cpu_percent, sample.dark_bar)
    } else {
        module_color(primary, ratio, sample)
    };

    canvas.draw_arc(cx, cy, radius, 4.2, start_deg, sweep_deg, track);
    canvas.draw_arc(
        cx,
        cy,
        radius,
        4.2,
        start_deg,
        sweep_deg * ratio.max(0.04),
        color,
    );

    // Needle pointing to the primary module's current ratio.
    let needle_rad = (start_deg + sweep_deg * ratio).to_radians();
    let nx = cx + needle_rad.cos() * (radius - 3.5);
    let ny = cy + needle_rad.sin() * (radius - 3.5);
    let needle_col = if sample.dark_bar {
        [255, 255, 255, 245]
    } else {
        [15, 23, 42, 245]
    };
    canvas.draw_line(cx, cy, nx, ny, 2.2, needle_col);
    canvas.fill_circle(cx, cy, 3.0, needle_col);
}

fn module_ratio(module: MenuBarModule, sample: &MenuBarLiveSample) -> f32 {
    match module {
        MenuBarModule::Cpu => clamp_pct(sample.cpu_percent) / 100.0,
        MenuBarModule::Gpu => sample.gpu_percent.map_or(0.08, |v| clamp_pct(v) / 100.0),
        MenuBarModule::Ram => clamp_pct(sample.mem_percent) / 100.0,
        MenuBarModule::Disk => sample
            .disk_used_percent
            .map_or(0.1, |v| clamp_pct(v) / 100.0),
        MenuBarModule::Network => net_ratio(sample.net_rx_bps + sample.net_tx_bps),
        MenuBarModule::Battery => sample.battery_percent.map_or(0.5, |v| clamp_pct(v) / 100.0),
        MenuBarModule::Sensors => sample
            .cpu_temp_c
            .map_or(0.15, |t| ((t - 25.0) / 75.0).clamp(0.05, 1.0)),
        MenuBarModule::Bluetooth => sample
            .bluetooth_avg_percent
            .map_or(0.0, |p| (f32::from(p) / 100.0).clamp(0.05, 1.0)),
        MenuBarModule::Clock => {
            let mins = chrono::Local::now().minute() as f32;
            (mins / 60.0).clamp(0.05, 1.0)
        }
    }
}

fn module_color(module: MenuBarModule, ratio: f32, sample: &MenuBarLiveSample) -> [u8; 4] {
    match module {
        MenuBarModule::Cpu => [56, 189, 248, 255],
        MenuBarModule::Gpu => [168, 85, 247, 255],
        MenuBarModule::Ram => [245, 158, 11, 255],
        MenuBarModule::Disk => [99, 102, 241, 255],
        MenuBarModule::Network => [34, 197, 94, 255],
        MenuBarModule::Battery => {
            if sample.battery_charging || ratio >= 0.35 {
                [34, 197, 94, 255]
            } else if ratio >= 0.2 {
                [245, 158, 11, 255]
            } else {
                [239, 68, 68, 255]
            }
        }
        MenuBarModule::Sensors => {
            if ratio >= 0.8 {
                [239, 68, 68, 255]
            } else if ratio >= 0.55 {
                [245, 158, 11, 255]
            } else {
                [20, 184, 166, 255]
            }
        }
        MenuBarModule::Bluetooth => [59, 130, 246, 255],
        MenuBarModule::Clock => [148, 163, 184, 255],
    }
}

fn load_color(pct: f32, _dark_bar: bool) -> [u8; 4] {
    let p = clamp_pct(pct);
    if p >= 85.0 {
        [239, 68, 68, 255]
    } else if p >= 65.0 {
        [245, 158, 11, 255]
    } else {
        [34, 197, 94, 255]
    }
}

fn clamp_pct(v: f32) -> f32 {
    if v.is_finite() {
        v.clamp(0.0, 100.0)
    } else {
        0.0
    }
}

fn net_ratio(bps: f64) -> f32 {
    if !bps.is_finite() || bps <= 0.0 {
        return 0.06;
    }
    // Log scale from 1 KB/s to 100 MB/s so idle/burst traffic both stay legible.
    let norm = ((bps.max(100.0) / 100.0).log10() / 6.0) as f32;
    norm.clamp(0.08, 1.0)
}

use chrono::Timelike;

struct RgbaCanvas {
    w: u32,
    h: u32,
    pixels: Vec<u8>,
}

impl RgbaCanvas {
    fn new(w: u32, h: u32) -> Self {
        Self {
            w,
            h,
            pixels: vec![0; (w as usize) * (h as usize) * 4],
        }
    }

    fn blend(&mut self, x: i32, y: i32, color: [u8; 4], coverage: f32) {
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

    fn fill_rect(&mut self, x: f32, y: f32, w: f32, h: f32, color: [u8; 4]) {
        self.fill_rounded_rect(x, y, w, h, 0.0, color);
    }

    fn fill_rounded_rect(&mut self, x: f32, y: f32, w: f32, h: f32, radius: f32, color: [u8; 4]) {
        if w <= 0.0 || h <= 0.0 {
            return;
        }
        let r = radius.min(w * 0.5).min(h * 0.5).max(0.0);
        let x0 = x.floor() as i32;
        let y0 = y.floor() as i32;
        let x1 = (x + w).ceil() as i32;
        let y1 = (y + h).ceil() as i32;
        let hw = w * 0.5;
        let hh = h * 0.5;
        let cx = x + hw;
        let cy = y + hh;

        for py in y0..=y1 {
            for px in x0..=x1 {
                let qx = (px as f32 + 0.5 - cx).abs() - (hw - r);
                let qy = (py as f32 + 0.5 - cy).abs() - (hh - r);
                let dist = qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - r;
                let cov = (0.5 - dist).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend(px, py, color, cov);
                }
            }
        }
    }

    fn fill_circle(&mut self, cx: f32, cy: f32, radius: f32, color: [u8; 4]) {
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

    fn draw_ring(
        &mut self,
        cx: f32,
        cy: f32,
        radius: f32,
        thickness: f32,
        ratio: f32,
        color: [u8; 4],
    ) {
        let sweep = ratio.clamp(0.0, 1.0) * 360.0;
        self.draw_arc(cx, cy, radius, thickness, -90.0, sweep, color);
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_arc(
        &mut self,
        cx: f32,
        cy: f32,
        radius: f32,
        thickness: f32,
        start_deg: f32,
        sweep_deg: f32,
        color: [u8; 4],
    ) {
        if sweep_deg <= 0.1 {
            return;
        }
        let half_t = thickness * 0.5;
        let bound = radius + half_t + 1.5;
        let x0 = (cx - bound).floor() as i32;
        let y0 = (cy - bound).floor() as i32;
        let x1 = (cx + bound).ceil() as i32;
        let y1 = (cy + bound).ceil() as i32;
        for py in y0..=y1 {
            for px in x0..=x1 {
                let dx = px as f32 + 0.5 - cx;
                let dy = py as f32 + 0.5 - cy;
                let dist = (dx.hypot(dy) - radius).abs() - half_t;
                let radial_cov = (0.5 - dist).clamp(0.0, 1.0);
                if radial_cov <= 0.0 {
                    continue;
                }
                if sweep_deg >= 359.5 {
                    self.blend(px, py, color, radial_cov);
                    continue;
                }
                let mut ang = dy.atan2(dx).to_degrees() - start_deg;
                while ang < 0.0 {
                    ang += 360.0;
                }
                while ang >= 360.0 {
                    ang -= 360.0;
                }
                if ang <= sweep_deg {
                    self.blend(px, py, color, radial_cov);
                }
            }
        }
    }

    fn draw_line(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, thickness: f32, color: [u8; 4]) {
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
            cpu_history: vec![20.0, 35.0, 42.0, 50.0, 42.0],
            mem_history: vec![60.0, 62.0, 63.0, 64.0, 64.0],
            net_history: vec![100.0, 500.0, 1200.0],
            dark_bar: true,
        }
    }

    #[test]
    fn renders_all_styles_wide_and_square_without_empty_pixels() {
        let sample = sample_live();
        for style in MenuBarWidgetStyle::ALL {
            let cfg = MenuBarStatsConfig {
                widget_style: *style,
                ..MenuBarStatsConfig::default()
            };
            if *style == MenuBarWidgetStyle::IconOnly {
                assert!(render_menubar_tray_icon(&cfg, &sample, true).is_none());
                continue;
            }
            for wide in [true, false] {
                let (w, h, rgba) = render_menubar_rgba(&cfg, &sample, wide);
                assert!(w > 0 && w <= MENUBAR_MAX_STRIP_WIDTH);
                if *style != MenuBarWidgetStyle::CompactText {
                    assert!(
                        w >= h,
                        "style={style:?} wide={wide} expected w >= h ({w} < {h})"
                    );
                }
                assert_eq!(h, MENUBAR_PIXEL_HEIGHT);
                assert_eq!(rgba.len(), (w as usize) * (h as usize) * 4);
                let visible_px = rgba.as_chunks::<4>().0.iter().filter(|p| p[3] > 0).count();
                assert!(
                    visible_px > 20,
                    "style={style:?} wide={wide} produced too few visible pixels ({visible_px})"
                );
            }
        }
    }

    #[test]
    fn title_formatting_respects_units_and_pause() {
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
        let title = format_menubar_title(&cfg, &sample);
        assert!(title.contains("42%"));
        assert!(title.contains("R64%"));
        assert!(title.contains("↓1.5M ↑250K"));
        assert!(title.contains("82%+"));

        cfg.paused = true;
        assert_eq!(format_menubar_title(&cfg, &sample), "⏸");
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
        let (_, _, rgba) = render_menubar_rgba(&cfg_paused, &sample, true);
        assert!(rgba.as_chunks::<4>().0.iter().any(|p| p[3] > 0));
    }

    #[test]
    fn fingerprint_hashes_mem_and_net_history_tails() {
        let cfg = MenuBarStatsConfig::default();
        let base = sample_live();
        let mut mem_changed = base.clone();
        mem_changed.mem_history = vec![10.0, 20.0, 30.0, 40.0, 50.0];
        let mut net_changed = base.clone();
        net_changed.net_history = vec![100.0, 500.0, 99_000.0];
        assert_ne!(
            base.visual_fingerprint(&cfg, true),
            mem_changed.visual_fingerprint(&cfg, true)
        );
        assert_ne!(
            base.visual_fingerprint(&cfg, true),
            net_changed.visual_fingerprint(&cfg, true)
        );
    }

    #[test]
    fn sparkline_renders_net_history_in_distinct_green() {
        let cfg = MenuBarStatsConfig {
            widget_style: MenuBarWidgetStyle::Sparkline,
            ..MenuBarStatsConfig::default()
        };
        let mut no_net = sample_live();
        no_net.net_history.clear();
        let mut with_net = no_net.clone();
        with_net.net_history = vec![1000.0, 4000.0, 8000.0, 12000.0];

        let (_, _, px_no_net) = render_menubar_rgba(&cfg, &no_net, true);
        let (_, _, px_with_net) = render_menubar_rgba(&cfg, &with_net, true);
        assert_ne!(px_no_net, px_with_net);
        // Verify green network stroke pixels are present.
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
        assert!(title.contains("42%"));
        assert!(title.contains("G31%"));
        assert!(title.contains("R64%"));
        assert!(title.contains("D55%"));
        assert!(title.contains("82%+"));
        assert!(!title.contains("B90%"));
    }
}
