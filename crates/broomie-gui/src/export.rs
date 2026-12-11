//! Pure-Rust themed SVG & PNG snapshot exporter for Dashboard, Monitor, and Space Lens.
//!
//! Renders deterministic, headless-safe visual snapshots without requiring an active GPU window.
//! Supports all 8 Broomie theme presets, EN/VI localization in SVG, and clean bitmap-rendered
//! typography + vector primitives in PNG.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use broomie_core::ThemeKind;
use broomie_core::analyzer::DiskTreeNode;
use broomie_core::cleaners::CleanerCategory;
use broomie_core::monitor::HealthGrade;
use broomie_i18n::tr;
use chrono::{DateTime, Utc};

use crate::state::{
    GuiState, SnapshotExportFormat, SnapshotViewKind, atomic_write_bytes, format_bytes_localized,
    format_cleaner_category_localized, format_deletion_mode_localized, format_os,
};

/// Default logical snapshot width in pixels.
pub const SNAPSHOT_WIDTH: u32 = 1200;
/// Default logical snapshot height in pixels.
pub const SNAPSHOT_HEIGHT: u32 = 760;

/// RGBA color used by the snapshot renderer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl ExportColor {
    #[must_use]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    #[must_use]
    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    #[must_use]
    pub const fn with_alpha(self, a: u8) -> Self {
        Self { a, ..self }
    }

    #[must_use]
    pub fn svg_fill(self) -> String {
        format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b)
    }

    #[must_use]
    pub fn svg_opacity(self) -> f32 {
        self.a as f32 / 255.0
    }
}

/// Complete color palette resolved from a [`ThemeKind`] for SVG & PNG export.
#[derive(Debug, Clone)]
pub struct ExportPalette {
    pub dark: bool,
    pub bg_deep: ExportColor,
    pub bg_base: ExportColor,
    pub layer_01: ExportColor,
    pub layer_02: ExportColor,
    pub border_weak: ExportColor,
    pub border_base: ExportColor,
    pub text_base: ExportColor,
    pub text_muted: ExportColor,
    pub accent: ExportColor,
    pub success: ExportColor,
    pub warning: ExportColor,
    pub danger: ExportColor,
    pub info: ExportColor,
    pub treemap_palette: [ExportColor; 8],
}

impl ExportPalette {
    /// Resolves a deterministic [`ExportPalette`] matching [`ThemeKind`] and `system_dark`.
    #[must_use]
    pub fn from_theme_kind(kind: ThemeKind, system_dark: bool) -> Self {
        let is_light =
            matches!(kind, ThemeKind::StudioLight) || (kind == ThemeKind::Adaptive && !system_dark);
        let (
            bg_deep,
            bg_base,
            layer_01,
            layer_02,
            border_weak,
            border_base,
            text_base,
            text_muted,
            accent,
            success,
            warning,
            danger,
            info,
        ) = match kind {
            ThemeKind::StudioLight => (
                ExportColor::rgb(236, 239, 244),
                ExportColor::rgb(244, 246, 249),
                ExportColor::rgb(255, 255, 255),
                ExportColor::rgb(241, 244, 248),
                ExportColor::rgb(222, 228, 237),
                ExportColor::rgb(210, 218, 229),
                ExportColor::rgb(23, 27, 34),
                ExportColor::rgb(92, 102, 118),
                ExportColor::rgb(14, 116, 144),
                ExportColor::rgb(21, 128, 61),
                ExportColor::rgb(180, 105, 6),
                ExportColor::rgb(204, 34, 34),
                ExportColor::rgb(2, 118, 180),
            ),
            ThemeKind::Adaptive if !system_dark => (
                ExportColor::rgb(236, 239, 244),
                ExportColor::rgb(244, 246, 249),
                ExportColor::rgb(255, 255, 255),
                ExportColor::rgb(241, 244, 248),
                ExportColor::rgb(222, 228, 237),
                ExportColor::rgb(210, 218, 229),
                ExportColor::rgb(23, 27, 34),
                ExportColor::rgb(92, 102, 118),
                ExportColor::rgb(14, 116, 144),
                ExportColor::rgb(21, 128, 61),
                ExportColor::rgb(180, 105, 6),
                ExportColor::rgb(204, 34, 34),
                ExportColor::rgb(2, 118, 180),
            ),
            ThemeKind::Adaptive | ThemeKind::TokyoNight => (
                ExportColor::rgb(19, 21, 31),
                ExportColor::rgb(26, 27, 38),
                ExportColor::rgb(34, 36, 52),
                ExportColor::rgb(42, 46, 66),
                ExportColor::rgb(52, 57, 80),
                ExportColor::rgb(68, 75, 106),
                ExportColor::rgb(212, 218, 245),
                ExportColor::rgb(138, 148, 182),
                ExportColor::rgb(122, 162, 247),
                ExportColor::rgb(158, 206, 106),
                ExportColor::rgb(224, 175, 104),
                ExportColor::rgb(247, 118, 142),
                ExportColor::rgb(125, 207, 255),
            ),
            ThemeKind::Catppuccin => (
                ExportColor::rgb(24, 24, 37),
                ExportColor::rgb(30, 30, 46),
                ExportColor::rgb(38, 38, 58),
                ExportColor::rgb(49, 50, 68),
                ExportColor::rgb(69, 71, 90),
                ExportColor::rgb(88, 91, 112),
                ExportColor::rgb(205, 214, 244),
                ExportColor::rgb(166, 173, 200),
                ExportColor::rgb(137, 180, 250),
                ExportColor::rgb(166, 227, 161),
                ExportColor::rgb(249, 226, 175),
                ExportColor::rgb(243, 139, 168),
                ExportColor::rgb(137, 220, 235),
            ),
            ThemeKind::Gruvbox => (
                ExportColor::rgb(29, 32, 33),
                ExportColor::rgb(40, 40, 40),
                ExportColor::rgb(50, 48, 47),
                ExportColor::rgb(60, 56, 54),
                ExportColor::rgb(80, 73, 69),
                ExportColor::rgb(102, 92, 84),
                ExportColor::rgb(235, 219, 178),
                ExportColor::rgb(189, 174, 147),
                ExportColor::rgb(215, 153, 33),
                ExportColor::rgb(184, 187, 38),
                ExportColor::rgb(250, 189, 47),
                ExportColor::rgb(251, 73, 52),
                ExportColor::rgb(131, 165, 152),
            ),
            ThemeKind::Dracula => (
                ExportColor::rgb(30, 32, 42),
                ExportColor::rgb(40, 42, 54),
                ExportColor::rgb(49, 52, 67),
                ExportColor::rgb(60, 63, 81),
                ExportColor::rgb(72, 76, 97),
                ExportColor::rgb(98, 114, 164),
                ExportColor::rgb(248, 248, 242),
                ExportColor::rgb(180, 186, 212),
                ExportColor::rgb(189, 147, 249),
                ExportColor::rgb(80, 250, 123),
                ExportColor::rgb(241, 250, 140),
                ExportColor::rgb(255, 85, 85),
                ExportColor::rgb(139, 233, 253),
            ),
            ThemeKind::Nord => (
                ExportColor::rgb(36, 41, 51),
                ExportColor::rgb(46, 52, 64),
                ExportColor::rgb(54, 61, 76),
                ExportColor::rgb(64, 72, 89),
                ExportColor::rgb(76, 86, 106),
                ExportColor::rgb(94, 106, 128),
                ExportColor::rgb(236, 239, 244),
                ExportColor::rgb(184, 194, 210),
                ExportColor::rgb(136, 192, 208),
                ExportColor::rgb(163, 190, 140),
                ExportColor::rgb(235, 203, 139),
                ExportColor::rgb(191, 97, 106),
                ExportColor::rgb(129, 161, 193),
            ),
            ThemeKind::HighContrast => (
                ExportColor::rgb(0, 0, 0),
                ExportColor::rgb(8, 8, 12),
                ExportColor::rgb(18, 18, 24),
                ExportColor::rgb(30, 30, 38),
                ExportColor::rgb(172, 176, 188),
                ExportColor::rgb(255, 255, 255),
                ExportColor::rgb(255, 255, 255),
                ExportColor::rgb(224, 228, 236),
                ExportColor::rgb(0, 229, 255),
                ExportColor::rgb(0, 255, 128),
                ExportColor::rgb(255, 230, 0),
                ExportColor::rgb(255, 84, 84),
                ExportColor::rgb(0, 229, 255),
            ),
        };
        let treemap_palette = if !is_light {
            [
                ExportColor::rgb(56, 139, 200),
                ExportColor::rgb(99, 102, 201),
                ExportColor::rgb(45, 156, 134),
                ExportColor::rgb(180, 120, 48),
                ExportColor::rgb(147, 88, 198),
                ExportColor::rgb(196, 86, 114),
                ExportColor::rgb(64, 152, 82),
                ExportColor::rgb(198, 104, 58),
            ]
        } else {
            [
                ExportColor::rgb(37, 118, 178),
                ExportColor::rgb(86, 89, 190),
                ExportColor::rgb(28, 138, 118),
                ExportColor::rgb(186, 118, 28),
                ExportColor::rgb(134, 72, 188),
                ExportColor::rgb(190, 68, 98),
                ExportColor::rgb(46, 138, 68),
                ExportColor::rgb(194, 92, 42),
            ]
        };
        Self {
            dark: !is_light,
            bg_deep,
            bg_base,
            layer_01,
            layer_02,
            border_weak,
            border_base,
            text_base,
            text_muted,
            accent,
            success,
            warning,
            danger,
            info,
            treemap_palette,
        }
    }

    fn health_color(&self, grade: HealthGrade) -> ExportColor {
        match grade {
            HealthGrade::Healthy => self.success,
            HealthGrade::Fair => self.info,
            HealthGrade::Warning => self.warning,
            HealthGrade::Critical => self.danger,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TextAlign {
    Left,
    Center,
    Right,
}

trait SnapshotCanvas {
    fn fill_rect(&mut self, x: f32, y: f32, w: f32, h: f32, color: ExportColor);
    fn fill_rounded_rect(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        fill: ExportColor,
        stroke: Option<(f32, ExportColor)>,
    );
    fn draw_line(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, width: f32, color: ExportColor);
    fn draw_polyline(&mut self, pts: &[(f32, f32)], width: f32, color: ExportColor);
    fn fill_area_under_polyline(&mut self, pts: &[(f32, f32)], baseline_y: f32, color: ExportColor);
    fn draw_arc(
        &mut self,
        cx: f32,
        cy: f32,
        radius: f32,
        thickness: f32,
        start_rad: f32,
        sweep_rad: f32,
        color: ExportColor,
    );
    fn fill_annular_sector(
        &mut self,
        center: [f32; 2],
        radii: [f32; 2],
        start_rad: f32,
        sweep_rad: f32,
        fill: ExportColor,
        stroke: ExportColor,
    );
    fn draw_text(
        &mut self,
        x: f32,
        y: f32,
        text: &str,
        size: f32,
        bold: bool,
        color: ExportColor,
        align: TextAlign,
    );
}

struct SvgTarget {
    body: String,
}

impl SvgTarget {
    fn new(width: u32, height: u32) -> Self {
        let mut body = String::with_capacity(16 * 1024);
        let _ok = writeln!(
            body,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {width} {height}\" width=\"{width}\" height=\"{height}\">"
        );
        Self { body }
    }

    fn finish(mut self) -> String {
        self.body.push_str("</svg>\n");
        self.body
    }
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && c != ' ' => {}
            c => out.push(c),
        }
    }
    out
}

impl SnapshotCanvas for SvgTarget {
    fn fill_rect(&mut self, x: f32, y: f32, w: f32, h: f32, color: ExportColor) {
        let op = color.svg_opacity();
        let _ok = writeln!(
            self.body,
            "  <rect x=\"{x:.1}\" y=\"{y:.1}\" width=\"{w:.1}\" height=\"{h:.1}\" fill=\"{}\" fill-opacity=\"{op:.2}\"/>",
            color.svg_fill()
        );
    }

    fn fill_rounded_rect(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        fill: ExportColor,
        stroke: Option<(f32, ExportColor)>,
    ) {
        let r = radius.min(w * 0.5).min(h * 0.5).max(0.0);
        let op = fill.svg_opacity();
        if let Some((sw, sc)) = stroke {
            let sop = sc.svg_opacity();
            let _ok = writeln!(
                self.body,
                "  <rect x=\"{x:.1}\" y=\"{y:.1}\" width=\"{w:.1}\" height=\"{h:.1}\" rx=\"{r:.1}\" ry=\"{r:.1}\" fill=\"{}\" fill-opacity=\"{op:.2}\" stroke=\"{}\" stroke-opacity=\"{sop:.2}\" stroke-width=\"{sw:.1}\"/>",
                fill.svg_fill(),
                sc.svg_fill()
            );
        } else {
            let _ok = writeln!(
                self.body,
                "  <rect x=\"{x:.1}\" y=\"{y:.1}\" width=\"{w:.1}\" height=\"{h:.1}\" rx=\"{r:.1}\" ry=\"{r:.1}\" fill=\"{}\" fill-opacity=\"{op:.2}\"/>",
                fill.svg_fill()
            );
        }
    }

    fn draw_line(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, width: f32, color: ExportColor) {
        let op = color.svg_opacity();
        let _ok = writeln!(
            self.body,
            "  <line x1=\"{x0:.1}\" y1=\"{y0:.1}\" x2=\"{x1:.1}\" y2=\"{y1:.1}\" stroke=\"{}\" stroke-opacity=\"{op:.2}\" stroke-width=\"{width:.1}\" stroke-linecap=\"round\"/>",
            color.svg_fill()
        );
    }

    fn draw_polyline(&mut self, pts: &[(f32, f32)], width: f32, color: ExportColor) {
        if pts.len() < 2 {
            return;
        }
        let mut coords = String::new();
        for (i, (x, y)) in pts.iter().enumerate() {
            if i > 0 {
                coords.push(' ');
            }
            let _ok = write!(coords, "{x:.1},{y:.1}");
        }
        let op = color.svg_opacity();
        let _ok = writeln!(
            self.body,
            "  <polyline points=\"{coords}\" fill=\"none\" stroke=\"{}\" stroke-opacity=\"{op:.2}\" stroke-width=\"{width:.1}\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/>",
            color.svg_fill()
        );
    }

    fn fill_area_under_polyline(
        &mut self,
        pts: &[(f32, f32)],
        baseline_y: f32,
        color: ExportColor,
    ) {
        if pts.len() < 2 {
            return;
        }
        let mut coords = String::new();
        if let Some((first_x, _)) = pts.first() {
            let _ok = write!(coords, "{first_x:.1},{baseline_y:.1}");
        }
        for (x, y) in pts {
            let _ok = write!(coords, " {x:.1},{y:.1}");
        }
        if let Some((last_x, _)) = pts.last() {
            let _ok = write!(coords, " {last_x:.1},{baseline_y:.1}");
        }
        let op = color.svg_opacity();
        let _ok = writeln!(
            self.body,
            "  <polygon points=\"{coords}\" fill=\"{}\" fill-opacity=\"{op:.2}\"/>",
            color.svg_fill()
        );
    }

    fn draw_arc(
        &mut self,
        cx: f32,
        cy: f32,
        radius: f32,
        thickness: f32,
        start_rad: f32,
        sweep_rad: f32,
        color: ExportColor,
    ) {
        let sweep = sweep_rad.clamp(0.0, std::f32::consts::TAU);
        if sweep <= 0.001 {
            return;
        }
        let op = color.svg_opacity();
        if sweep >= std::f32::consts::TAU - 0.005 {
            let _ok = writeln!(
                self.body,
                "  <circle cx=\"{cx:.1}\" cy=\"{cy:.1}\" r=\"{radius:.1}\" fill=\"none\" stroke=\"{}\" stroke-opacity=\"{op:.2}\" stroke-width=\"{thickness:.1}\"/>",
                color.svg_fill()
            );
            return;
        }
        let x0 = cx + radius * start_rad.cos();
        let y0 = cy + radius * start_rad.sin();
        let end = start_rad + sweep;
        let x1 = cx + radius * end.cos();
        let y1 = cy + radius * end.sin();
        let large = u8::from(sweep > std::f32::consts::PI);
        let _ok = writeln!(
            self.body,
            "  <path d=\"M {x0:.2} {y0:.2} A {radius:.2} {radius:.2} 0 {large} 1 {x1:.2} {y1:.2}\" fill=\"none\" stroke=\"{}\" stroke-opacity=\"{op:.2}\" stroke-width=\"{thickness:.1}\" stroke-linecap=\"round\"/>",
            color.svg_fill()
        );
    }

    fn fill_annular_sector(
        &mut self,
        center: [f32; 2],
        radii: [f32; 2],
        start_rad: f32,
        sweep_rad: f32,
        fill: ExportColor,
        stroke: ExportColor,
    ) {
        let [cx, cy] = center;
        let [r_in, r_out] = radii;
        let sweep = sweep_rad.clamp(0.0, std::f32::consts::TAU - 0.002);
        if sweep <= 0.005 {
            return;
        }
        let end = start_rad + sweep;
        let ox0 = cx + r_out * start_rad.cos();
        let oy0 = cy + r_out * start_rad.sin();
        let ox1 = cx + r_out * end.cos();
        let oy1 = cy + r_out * end.sin();
        let in_x1 = cx + r_in * end.cos();
        let in_y1 = cy + r_in * end.sin();
        let in_x0 = cx + r_in * start_rad.cos();
        let in_y0 = cy + r_in * start_rad.sin();
        let large = u8::from(sweep > std::f32::consts::PI);
        let _ok = writeln!(
            self.body,
            "  <path d=\"M {ox0:.2} {oy0:.2} A {r_out:.2} {r_out:.2} 0 {large} 1 {ox1:.2} {oy1:.2} L {in_x1:.2} {in_y1:.2} A {r_in:.2} {r_in:.2} 0 {large} 0 {in_x0:.2} {in_y0:.2} Z\" fill=\"{}\" fill-opacity=\"{:.2}\" stroke=\"{}\" stroke-width=\"1.2\"/>",
            fill.svg_fill(),
            fill.svg_opacity(),
            stroke.svg_fill()
        );
    }

    fn draw_text(
        &mut self,
        x: f32,
        y: f32,
        text: &str,
        size: f32,
        bold: bool,
        color: ExportColor,
        align: TextAlign,
    ) {
        let anchor = match align {
            TextAlign::Left => "start",
            TextAlign::Center => "middle",
            TextAlign::Right => "end",
        };
        let weight = if bold { "600" } else { "400" };
        let baseline_y = y + size * 0.85;
        let _ok = writeln!(
            self.body,
            "  <text x=\"{x:.1}\" y=\"{baseline_y:.1}\" font-family=\"Inter, ui-sans-serif, system-ui, sans-serif\" font-size=\"{size:.1}\" font-weight=\"{weight}\" fill=\"{}\" fill-opacity=\"{:.2}\" text-anchor=\"{anchor}\">{}</text>",
            color.svg_fill(),
            color.svg_opacity(),
            xml_escape(text)
        );
    }
}

struct PngTarget {
    width: u32,
    height: u32,
    pixels: Vec<u8>,
}

impl PngTarget {
    fn new(width: u32, height: u32, bg: ExportColor) -> Self {
        let len = (width as usize) * (height as usize) * 4;
        let mut pixels = vec![0u8; len];
        for px in pixels.as_chunks_mut::<4>().0 {
            px[0] = bg.r;
            px[1] = bg.g;
            px[2] = bg.b;
            px[3] = 255;
        }
        Self {
            width,
            height,
            pixels,
        }
    }

    #[inline]
    fn blend_pixel(&mut self, x: i32, y: i32, color: ExportColor, coverage: f32) {
        if x < 0 || y < 0 || x >= self.width as i32 || y >= self.height as i32 {
            return;
        }
        let alpha = ((color.a as f32 / 255.0) * coverage).clamp(0.0, 1.0);
        if alpha <= 0.002 {
            return;
        }
        let idx = ((y as usize) * (self.width as usize) + (x as usize)) * 4;
        if alpha >= 0.998 {
            self.pixels[idx] = color.r;
            self.pixels[idx + 1] = color.g;
            self.pixels[idx + 2] = color.b;
            self.pixels[idx + 3] = 255;
            return;
        }
        let inv = 1.0 - alpha;
        self.pixels[idx] = (color.r as f32 * alpha + self.pixels[idx] as f32 * inv).round() as u8;
        self.pixels[idx + 1] =
            (color.g as f32 * alpha + self.pixels[idx + 1] as f32 * inv).round() as u8;
        self.pixels[idx + 2] =
            (color.b as f32 * alpha + self.pixels[idx + 2] as f32 * inv).round() as u8;
        self.pixels[idx + 3] = 255;
    }

    fn encode_png(self) -> Result<Vec<u8>, String> {
        encode_rgba_png(&self.pixels, self.width, self.height)
    }
}

#[cfg(feature = "rune-ui")]
fn encode_rgba_png(pixels: &[u8], width: u32, height: u32) -> Result<Vec<u8>, String> {
    use image::ImageEncoder;
    let mut out = Vec::new();
    let encoder = image::codecs::png::PngEncoder::new(&mut out);
    encoder
        .write_image(pixels, width, height, image::ExtendedColorType::Rgba8)
        .map_err(|e| format!("PNG encode error: {e}"))?;
    Ok(out)
}

#[cfg(not(feature = "rune-ui"))]
fn encode_rgba_png(pixels: &[u8], width: u32, height: u32) -> Result<Vec<u8>, String> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        !crc
    }

    fn adler32(data: &[u8]) -> u32 {
        let mut s1 = 1u32;
        let mut s2 = 0u32;
        for &b in data {
            s1 = (s1 + u32::from(b)) % 65521;
            s2 = (s2 + s1) % 65521;
        }
        (s2 << 16) | s1
    }

    fn push_chunk(out: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(tag);
        out.extend_from_slice(payload);
        let mut crc_buf = Vec::with_capacity(4 + payload.len());
        crc_buf.extend_from_slice(tag);
        crc_buf.extend_from_slice(payload);
        out.extend_from_slice(&crc32(&crc_buf).to_be_bytes());
    }

    let stride = (width as usize) * 4;
    let mut raw = Vec::with_capacity((stride + 1) * (height as usize));
    for row in pixels.chunks_exact(stride) {
        raw.push(0); // Filter type 0 (None)
        raw.extend_from_slice(row);
    }

    // Stored DEFLATE stream inside zlib wrapper.
    let mut zlib = Vec::with_capacity(raw.len() + 64);
    zlib.push(0x78);
    zlib.push(0x01);
    let mut offset = 0usize;
    while offset < raw.len() {
        let chunk_len = (raw.len() - offset).min(65535);
        let is_final = offset + chunk_len >= raw.len();
        zlib.push(u8::from(is_final));
        let len_le = (chunk_len as u16).to_le_bytes();
        let nlen_le = (!(chunk_len as u16)).to_le_bytes();
        zlib.extend_from_slice(&len_le);
        zlib.extend_from_slice(&nlen_le);
        zlib.extend_from_slice(&raw[offset..offset + chunk_len]);
        offset += chunk_len;
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut out = Vec::with_capacity(zlib.len() + 64);
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // RGBA
    push_chunk(&mut out, b"IHDR", &ihdr);
    push_chunk(&mut out, b"IDAT", &zlib);
    push_chunk(&mut out, b"IEND", &[]);
    Ok(out)
}

fn rounded_rect_sdf(px: f32, py: f32, x: f32, y: f32, w: f32, h: f32, r: f32) -> f32 {
    let cx = x + w * 0.5;
    let cy = y + h * 0.5;
    let hx = (w * 0.5 - r).max(0.0);
    let hy = (h * 0.5 - r).max(0.0);
    let dx = (px - cx).abs() - hx;
    let dy = (py - cy).abs() - hy;
    let outside = (dx.max(0.0).powi(2) + dy.max(0.0).powi(2)).sqrt();
    let inside = dx.max(dy).min(0.0);
    outside + inside - r
}

fn point_segment_dist(px: f32, py: f32, x0: f32, y0: f32, x1: f32, y1: f32) -> f32 {
    let vx = x1 - x0;
    let vy = y1 - y0;
    let len_sq = vx * vx + vy * vy;
    if len_sq <= 1e-6 {
        return ((px - x0).powi(2) + (py - y0).powi(2)).sqrt();
    }
    let t = (((px - x0) * vx + (py - y0) * vy) / len_sq).clamp(0.0, 1.0);
    let proj_x = x0 + t * vx;
    let proj_y = y0 + t * vy;
    ((px - proj_x).powi(2) + (py - proj_y).powi(2)).sqrt()
}

fn normalize_angle(a: f32) -> f32 {
    a.rem_euclid(std::f32::consts::TAU)
}

fn angle_in_arc(angle: f32, start: f32, sweep: f32) -> bool {
    let rel = normalize_angle(angle - start);
    rel <= sweep
}

impl SnapshotCanvas for PngTarget {
    fn fill_rect(&mut self, x: f32, y: f32, w: f32, h: f32, color: ExportColor) {
        let x0 = (x.floor() as i32).max(0);
        let y0 = (y.floor() as i32).max(0);
        let x1 = ((x + w).ceil() as i32).min(self.width as i32);
        let y1 = ((y + h).ceil() as i32).min(self.height as i32);
        for py in y0..y1 {
            for px in x0..x1 {
                self.blend_pixel(px, py, color, 1.0);
            }
        }
    }

    fn fill_rounded_rect(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        fill: ExportColor,
        stroke: Option<(f32, ExportColor)>,
    ) {
        let r = radius.min(w * 0.5).min(h * 0.5).max(0.0);
        let pad = stroke.map_or(1.0, |(sw, _)| sw + 1.0);
        let x0 = ((x - pad).floor() as i32).max(0);
        let y0 = ((y - pad).floor() as i32).max(0);
        let x1 = ((x + w + pad).ceil() as i32).min(self.width as i32);
        let y1 = ((y + h + pad).ceil() as i32).min(self.height as i32);
        for py in y0..y1 {
            for px in x0..x1 {
                let d = rounded_rect_sdf(px as f32 + 0.5, py as f32 + 0.5, x, y, w, h, r);
                let fill_cov = (0.5 - d).clamp(0.0, 1.0);
                if fill_cov > 0.0 {
                    self.blend_pixel(px, py, fill, fill_cov);
                }
                if let Some((sw, sc)) = stroke {
                    let half = sw * 0.5;
                    let border_cov = (half + 0.5 - d.abs()).clamp(0.0, 1.0);
                    if border_cov > 0.0 {
                        self.blend_pixel(px, py, sc, border_cov);
                    }
                }
            }
        }
    }

    fn draw_line(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, width: f32, color: ExportColor) {
        let half = (width * 0.5).max(0.5);
        let min_x = ((x0.min(x1) - half - 1.0).floor() as i32).max(0);
        let max_x = ((x0.max(x1) + half + 1.0).ceil() as i32).min(self.width as i32);
        let min_y = ((y0.min(y1) - half - 1.0).floor() as i32).max(0);
        let max_y = ((y0.max(y1) + half + 1.0).ceil() as i32).min(self.height as i32);
        for py in min_y..max_y {
            for px in min_x..max_x {
                let dist = point_segment_dist(px as f32 + 0.5, py as f32 + 0.5, x0, y0, x1, y1);
                let cov = (half + 0.5 - dist).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend_pixel(px, py, color, cov);
                }
            }
        }
    }

    fn draw_polyline(&mut self, pts: &[(f32, f32)], width: f32, color: ExportColor) {
        for pair in pts.windows(2) {
            self.draw_line(pair[0].0, pair[0].1, pair[1].0, pair[1].1, width, color);
        }
    }

    fn fill_area_under_polyline(
        &mut self,
        pts: &[(f32, f32)],
        baseline_y: f32,
        color: ExportColor,
    ) {
        for pair in pts.windows(2) {
            let (x0, y0) = pair[0];
            let (x1, y1) = pair[1];
            let span_x = (x1 - x0).max(0.001);
            let ix0 = (x0.floor() as i32).max(0);
            let ix1 = (x1.ceil() as i32).min(self.width as i32);
            for px in ix0..ix1 {
                let t = ((px as f32 + 0.5 - x0) / span_x).clamp(0.0, 1.0);
                let top_y = y0 + (y1 - y0) * t;
                let py0 = (top_y.floor() as i32).max(0);
                let py1 = (baseline_y.ceil() as i32).min(self.height as i32);
                for py in py0..py1 {
                    self.blend_pixel(px, py, color, 1.0);
                }
            }
        }
    }

    fn draw_arc(
        &mut self,
        cx: f32,
        cy: f32,
        radius: f32,
        thickness: f32,
        start_rad: f32,
        sweep_rad: f32,
        color: ExportColor,
    ) {
        let sweep = sweep_rad.clamp(0.0, std::f32::consts::TAU);
        if sweep <= 0.001 {
            return;
        }
        let half = thickness * 0.5;
        let bound = radius + half + 2.0;
        let x0 = ((cx - bound).floor() as i32).max(0);
        let x1 = ((cx + bound).ceil() as i32).min(self.width as i32);
        let y0 = ((cy - bound).floor() as i32).max(0);
        let y1 = ((cy + bound).ceil() as i32).min(self.height as i32);
        let full = sweep >= std::f32::consts::TAU - 0.005;
        let end = start_rad + sweep;
        let sx = cx + radius * start_rad.cos();
        let sy = cy + radius * start_rad.sin();
        let ex = cx + radius * end.cos();
        let ey = cy + radius * end.sin();

        for py in y0..y1 {
            for px in x0..x1 {
                let fx = px as f32 + 0.5 - cx;
                let fy = py as f32 + 0.5 - cy;
                let r = (fx * fx + fy * fy).sqrt();
                let ring_cov = (half + 0.5 - (r - radius).abs()).clamp(0.0, 1.0);
                if ring_cov <= 0.0 {
                    continue;
                }
                if full {
                    self.blend_pixel(px, py, color, ring_cov);
                } else {
                    let ang = fy.atan2(fx);
                    if angle_in_arc(ang, start_rad, sweep) {
                        self.blend_pixel(px, py, color, ring_cov);
                    } else {
                        let d_cap0 = ((px as f32 + 0.5 - sx).powi(2)
                            + (py as f32 + 0.5 - sy).powi(2))
                        .sqrt();
                        let d_cap1 = ((px as f32 + 0.5 - ex).powi(2)
                            + (py as f32 + 0.5 - ey).powi(2))
                        .sqrt();
                        let cap_cov = (half + 0.5 - d_cap0.min(d_cap1)).clamp(0.0, 1.0);
                        if cap_cov > 0.0 {
                            self.blend_pixel(px, py, color, cap_cov);
                        }
                    }
                }
            }
        }
    }

    fn fill_annular_sector(
        &mut self,
        center: [f32; 2],
        radii: [f32; 2],
        start_rad: f32,
        sweep_rad: f32,
        fill: ExportColor,
        stroke: ExportColor,
    ) {
        let [cx, cy] = center;
        let [r_in, r_out] = radii;
        let sweep = sweep_rad.clamp(0.0, std::f32::consts::TAU);
        if sweep <= 0.005 {
            return;
        }
        let bound = r_out + 2.0;
        let x0 = ((cx - bound).floor() as i32).max(0);
        let x1 = ((cx + bound).ceil() as i32).min(self.width as i32);
        let y0 = ((cy - bound).floor() as i32).max(0);
        let y1 = ((cy + bound).ceil() as i32).min(self.height as i32);
        let end = start_rad + sweep;

        for py in y0..y1 {
            for px in x0..x1 {
                let fx = px as f32 + 0.5 - cx;
                let fy = py as f32 + 0.5 - cy;
                let r = (fx * fx + fy * fy).sqrt();
                if r < r_in - 1.0 || r > r_out + 1.0 {
                    continue;
                }
                let ang = fy.atan2(fx);
                if !angle_in_arc(ang, start_rad, sweep) {
                    continue;
                }
                let cov_in = (r - r_in + 0.5).clamp(0.0, 1.0);
                let cov_out = (r_out - r + 0.5).clamp(0.0, 1.0);
                let cov = cov_in.min(cov_out);
                if cov > 0.0 {
                    let is_edge = (r - r_in).abs() < 1.1
                        || (r - r_out).abs() < 1.1
                        || normalize_angle(ang - start_rad) * r < 1.1
                        || normalize_angle(end - ang) * r < 1.1;
                    self.blend_pixel(px, py, if is_edge { stroke } else { fill }, cov);
                }
            }
        }
    }

    fn draw_text(
        &mut self,
        x: f32,
        y: f32,
        text: &str,
        size: f32,
        bold: bool,
        color: ExportColor,
        align: TextAlign,
    ) {
        let ascii = fold_to_bitmap_ascii(text);
        let scale = (size / 7.5).max(1.0);
        let char_adv = 6.0 * scale;
        let total_w = ascii.len() as f32 * char_adv;
        let start_x = match align {
            TextAlign::Left => x,
            TextAlign::Center => x - total_w * 0.5,
            TextAlign::Right => x - total_w,
        };
        let px_scale = scale.round().max(1.0) as i32;
        for (ci, byte) in ascii.bytes().enumerate() {
            let glyph = glyph_5x7(byte);
            let gx = (start_x + ci as f32 * char_adv).round() as i32;
            let gy = y.round() as i32;
            for (row_idx, &row_bits) in glyph.iter().enumerate() {
                for col_idx in 0..5 {
                    if (row_bits >> (4 - col_idx)) & 1 == 1 {
                        for dy in 0..px_scale {
                            for dx in 0..px_scale {
                                self.blend_pixel(
                                    gx + col_idx * px_scale + dx,
                                    gy + (row_idx as i32) * px_scale + dy,
                                    color,
                                    1.0,
                                );
                                if bold {
                                    self.blend_pixel(
                                        gx + col_idx * px_scale + dx + 1,
                                        gy + (row_idx as i32) * px_scale + dy,
                                        color,
                                        0.7,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn fold_to_bitmap_ascii(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            'á' | 'à' | 'ả' | 'ã' | 'ạ' | 'ă' | 'ắ' | 'ằ' | 'ẳ' | 'ẵ' | 'ặ' | 'â' | 'ấ' | 'ầ'
            | 'ẩ' | 'ẫ' | 'ậ' => out.push('a'),
            'Á' | 'À' | 'Ả' | 'Ã' | 'Ạ' | 'Ă' | 'Ắ' | 'Ằ' | 'Ẳ' | 'Ẵ' | 'Ặ' | 'Â' | 'Ấ' | 'Ầ'
            | 'Ẩ' | 'Ẫ' | 'Ậ' => out.push('A'),
            'đ' => out.push('d'),
            'Đ' => out.push('D'),
            'é' | 'è' | 'ẻ' | 'ẽ' | 'ẹ' | 'ê' | 'ế' | 'ề' | 'ể' | 'ễ' | 'ệ' => {
                out.push('e')
            }
            'É' | 'È' | 'Ẻ' | 'Ẽ' | 'Ẹ' | 'Ê' | 'Ế' | 'Ề' | 'Ể' | 'Ễ' | 'Ệ' => {
                out.push('E')
            }
            'í' | 'ì' | 'ỉ' | 'ĩ' | 'ị' => out.push('i'),
            'Í' | 'Ì' | 'Ỉ' | 'Ĩ' | 'Ị' => out.push('I'),
            'ó' | 'ò' | 'ỏ' | 'õ' | 'ọ' | 'ô' | 'ố' | 'ồ' | 'ổ' | 'ỗ' | 'ộ' | 'ơ' | 'ớ' | 'ờ'
            | 'ở' | 'ỡ' | 'ợ' => out.push('o'),
            'Ó' | 'Ò' | 'Ỏ' | 'Õ' | 'Ọ' | 'Ô' | 'Ố' | 'Ồ' | 'Ổ' | 'Ỗ' | 'Ộ' | 'Ơ' | 'Ớ' | 'Ờ'
            | 'Ở' | 'Ỡ' | 'Ợ' => out.push('O'),
            'ú' | 'ù' | 'ủ' | 'ũ' | 'ụ' | 'ư' | 'ứ' | 'ừ' | 'ử' | 'ữ' | 'ự' => {
                out.push('u')
            }
            'Ú' | 'Ù' | 'Ủ' | 'Ũ' | 'Ụ' | 'Ư' | 'Ứ' | 'Ừ' | 'Ử' | 'Ữ' | 'Ự' => {
                out.push('U')
            }
            'ý' | 'ỳ' | 'ỷ' | 'ỹ' | 'ỵ' => out.push('y'),
            'Ý' | 'Ỳ' | 'Ỷ' | 'Ỹ' | 'Ỵ' => out.push('Y'),
            '×' => out.push('x'),
            '—' | '–' => out.push('-'),
            '•' | '·' => out.push('*'),
            '…' => out.push_str("..."),
            c if c.is_ascii() && !c.is_control() => out.push(c),
            c if c.is_whitespace() => out.push(' '),
            _ => {}
        }
    }
    out
}

/// Compact 5x7 bitmap font (each byte encodes 5 columns in bits 4..0) for crisp PNG text.
fn glyph_5x7(ch: u8) -> [u8; 7] {
    match ch {
        b'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        b'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        b'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        b'D' => [0x1E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1E],
        b'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        b'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        b'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        b'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        b'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        b'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
        b'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        b'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        b'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        b'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        b'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        b'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        b'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        b'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        b'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        b'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        b'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        b'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        b'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        b'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        b'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        b'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        b'a' => [0x00, 0x00, 0x0E, 0x01, 0x0F, 0x11, 0x0F],
        b'b' => [0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x1E],
        b'c' => [0x00, 0x00, 0x0E, 0x10, 0x10, 0x11, 0x0E],
        b'd' => [0x01, 0x01, 0x0F, 0x11, 0x11, 0x11, 0x0F],
        b'e' => [0x00, 0x00, 0x0E, 0x11, 0x1F, 0x10, 0x0E],
        b'f' => [0x06, 0x09, 0x08, 0x1E, 0x08, 0x08, 0x08],
        b'g' => [0x00, 0x0F, 0x11, 0x0F, 0x01, 0x11, 0x0E],
        b'h' => [0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x11],
        b'i' => [0x04, 0x00, 0x0C, 0x04, 0x04, 0x04, 0x0E],
        b'j' => [0x02, 0x00, 0x06, 0x02, 0x02, 0x12, 0x0C],
        b'k' => [0x10, 0x10, 0x12, 0x14, 0x18, 0x14, 0x12],
        b'l' => [0x0C, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        b'm' => [0x00, 0x00, 0x1A, 0x15, 0x15, 0x11, 0x11],
        b'n' => [0x00, 0x00, 0x1E, 0x11, 0x11, 0x11, 0x11],
        b'o' => [0x00, 0x00, 0x0E, 0x11, 0x11, 0x11, 0x0E],
        b'p' => [0x00, 0x1E, 0x11, 0x1E, 0x10, 0x10, 0x10],
        b'q' => [0x00, 0x0F, 0x11, 0x0F, 0x01, 0x01, 0x01],
        b'r' => [0x00, 0x00, 0x16, 0x19, 0x10, 0x10, 0x10],
        b's' => [0x00, 0x00, 0x0F, 0x10, 0x0E, 0x01, 0x1E],
        b't' => [0x08, 0x08, 0x1E, 0x08, 0x08, 0x09, 0x06],
        b'u' => [0x00, 0x00, 0x11, 0x11, 0x11, 0x13, 0x0D],
        b'v' => [0x00, 0x00, 0x11, 0x11, 0x11, 0x0A, 0x04],
        b'w' => [0x00, 0x00, 0x11, 0x11, 0x15, 0x15, 0x0A],
        b'x' => [0x00, 0x00, 0x11, 0x0A, 0x04, 0x0A, 0x11],
        b'y' => [0x00, 0x11, 0x11, 0x0F, 0x01, 0x11, 0x0E],
        b'z' => [0x00, 0x00, 0x1F, 0x02, 0x04, 0x08, 0x1F],
        b'0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        b'1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        b'2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        b'3' => [0x1F, 0x02, 0x04, 0x06, 0x01, 0x11, 0x0E],
        b'4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        b'5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        b'6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        b'7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        b'8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        b'9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        b'.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        b',' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x08],
        b':' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
        b';' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x04, 0x08],
        b'-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        b'+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        b'/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        b'\\' => [0x10, 0x08, 0x08, 0x04, 0x02, 0x02, 0x01],
        b'(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        b')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        b'[' => [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E],
        b']' => [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E],
        b'%' => [0x18, 0x19, 0x02, 0x04, 0x08, 0x13, 0x03],
        b'_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        b'*' => [0x00, 0x04, 0x15, 0x0E, 0x15, 0x04, 0x00],
        b'~' => [0x00, 0x08, 0x15, 0x02, 0x00, 0x00, 0x00],
        b'!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        b'?' => [0x0E, 0x11, 0x01, 0x06, 0x04, 0x00, 0x04],
        b'=' => [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
        b'&' => [0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D],
        b'#' => [0x0A, 0x0A, 0x1F, 0x0A, 0x1F, 0x0A, 0x0A],
        b' ' => [0x00; 7],
        _ => [0x00, 0x0E, 0x0E, 0x0E, 0x0E, 0x00, 0x00],
    }
}

fn truncate_ascii_chars(input: &str, max_chars: usize) -> String {
    let mut chars = input.chars();
    let taken: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() && max_chars > 3 {
        let mut s: String = taken.chars().take(max_chars - 1).collect();
        s.push('…');
        s
    } else {
        taken
    }
}

fn render_snapshot_header<C: SnapshotCanvas>(
    canvas: &mut C,
    pal: &ExportPalette,
    title: &str,
    subtitle: &str,
    timestamp_label: &str,
) {
    canvas.fill_rect(
        0.0,
        0.0,
        SNAPSHOT_WIDTH as f32,
        SNAPSHOT_HEIGHT as f32,
        pal.bg_base,
    );
    canvas.fill_rounded_rect(
        24.0,
        20.0,
        (SNAPSHOT_WIDTH - 48) as f32,
        66.0,
        12.0,
        pal.layer_01,
        Some((1.0, pal.border_base)),
    );
    // Brand mark
    canvas.fill_rounded_rect(40.0, 34.0, 38.0, 38.0, 9.0, pal.accent, None);
    canvas.draw_text(59.0, 44.0, "B", 18.0, true, pal.bg_deep, TextAlign::Center);
    canvas.draw_text(
        90.0,
        32.0,
        title,
        18.0,
        true,
        pal.text_base,
        TextAlign::Left,
    );
    canvas.draw_text(
        90.0,
        56.0,
        subtitle,
        12.0,
        false,
        pal.text_muted,
        TextAlign::Left,
    );
    canvas.draw_text(
        (SNAPSHOT_WIDTH - 42) as f32,
        44.0,
        timestamp_label,
        12.0,
        false,
        pal.text_muted,
        TextAlign::Right,
    );
}

fn render_dashboard_scene<C: SnapshotCanvas>(
    canvas: &mut C,
    state: &GuiState,
    pal: &ExportPalette,
    generated_at: DateTime<Utc>,
) {
    let lang = state.active_lang();
    let ts = generated_at.format("%Y-%m-%d %H:%M UTC").to_string();
    let title = tr(lang, "gui_m.export.dashboard_title");
    let subtitle = format!(
        "Broomie · {} · {}",
        state.profile.hostname,
        format_os(&state.profile.os)
    );
    render_snapshot_header(canvas, pal, title, &subtitle, &ts);

    // Left top card: Health Score & 5 Factors
    let lx = 24.0;
    let ty = 102.0;
    let half_w = 566.0;
    let top_h = 276.0;
    canvas.fill_rounded_rect(
        lx,
        ty,
        half_w,
        top_h,
        12.0,
        pal.layer_01,
        Some((1.0, pal.border_base)),
    );
    let health = state.health_score();
    let score = health.as_ref().map_or(0, |h| h.score);
    let ring_color = health
        .as_ref()
        .map_or(pal.text_muted, |h| pal.health_color(h.grade));
    canvas.draw_text(
        lx + 20.0,
        ty + 18.0,
        tr(lang, "gui_m.export.health_label"),
        15.0,
        true,
        pal.text_base,
        TextAlign::Left,
    );

    let ring_cx = lx + 96.0;
    let ring_cy = ty + 150.0;
    let ring_r = 56.0;
    canvas.draw_arc(
        ring_cx,
        ring_cy,
        ring_r,
        11.0,
        0.0,
        std::f32::consts::TAU,
        pal.layer_02,
    );
    let frac = (score as f32 / 100.0).clamp(0.0, 1.0);
    canvas.draw_arc(
        ring_cx,
        ring_cy,
        ring_r,
        11.0,
        -std::f32::consts::FRAC_PI_2,
        frac * std::f32::consts::TAU,
        ring_color,
    );
    canvas.draw_text(
        ring_cx,
        ring_cy - 14.0,
        &score.to_string(),
        26.0,
        true,
        ring_color,
        TextAlign::Center,
    );
    canvas.draw_text(
        ring_cx,
        ring_cy + 16.0,
        "/ 100",
        11.0,
        false,
        pal.text_muted,
        TextAlign::Center,
    );

    if let Some(h) = &health {
        for (idx, factor) in h.factors.iter().take(5).enumerate() {
            let fy = ty + 54.0 + idx as f32 * 42.0;
            let fx = lx + 184.0;
            let fw = 358.0;
            let ratio = if factor.max_score == 0 {
                0.0
            } else {
                (factor.score as f32 / factor.max_score as f32).clamp(0.0, 1.0)
            };
            let f_col = if ratio >= 0.75 {
                pal.success
            } else if ratio >= 0.45 {
                pal.warning
            } else {
                pal.danger
            };
            canvas.draw_text(
                fx,
                fy,
                &truncate_ascii_chars(&factor.name, 26),
                12.0,
                true,
                pal.text_base,
                TextAlign::Left,
            );
            canvas.draw_text(
                fx + fw,
                fy,
                &format!("{}/{}", factor.score, factor.max_score),
                12.0,
                false,
                f_col,
                TextAlign::Right,
            );
            canvas.fill_rounded_rect(fx, fy + 18.0, fw, 8.0, 4.0, pal.layer_02, None);
            if ratio > 0.01 {
                canvas.fill_rounded_rect(
                    fx,
                    fy + 18.0,
                    (fw * ratio).max(8.0),
                    8.0,
                    4.0,
                    f_col,
                    None,
                );
            }
        }
    }

    // Right top card: Reclaim Summary
    let rx = lx + half_w + 20.0;
    canvas.fill_rounded_rect(
        rx,
        ty,
        half_w,
        top_h,
        12.0,
        pal.layer_01,
        Some((1.0, pal.border_base)),
    );
    let reclaim_bytes = state
        .smart_care_report
        .as_ref()
        .map(|r| r.safe_reclaimable_bytes)
        .or_else(|| state.scan_summary.as_ref().map(|s| s.total_bytes))
        .unwrap_or(0);
    let reclaim_count = state
        .smart_care_report
        .as_ref()
        .map(|r| r.safe_clean_items.len())
        .or_else(|| state.scan_summary.as_ref().map(|s| s.items.len()))
        .unwrap_or(0);

    canvas.draw_text(
        rx + 20.0,
        ty + 18.0,
        tr(lang, "gui_m.export.reclaimable_label"),
        15.0,
        true,
        pal.text_base,
        TextAlign::Left,
    );
    canvas.draw_text(
        rx + half_w - 20.0,
        ty + 18.0,
        format_deletion_mode_localized(lang, state.deletion_mode),
        12.0,
        false,
        pal.text_muted,
        TextAlign::Right,
    );
    canvas.draw_text(
        rx + 20.0,
        ty + 50.0,
        &format_bytes_localized(lang, reclaim_bytes),
        28.0,
        true,
        pal.accent,
        TextAlign::Left,
    );
    canvas.draw_text(
        rx + 20.0,
        ty + 86.0,
        &format!("{reclaim_count} items"),
        12.0,
        false,
        pal.text_muted,
        TextAlign::Left,
    );

    // Top category breakdown bars
    let mut by_cat: HashMap<CleanerCategory, u64> = HashMap::new();
    if let Some(scan) = &state.scan_summary {
        for item in &scan.items {
            *by_cat.entry(item.category).or_insert(0) += item.size_bytes;
        }
    }
    let mut cat_list: Vec<(CleanerCategory, u64)> = by_cat.into_iter().collect();
    cat_list.sort_by(|a, b| {
        b.1.cmp(&a.1).then_with(|| {
            format_cleaner_category_localized(lang, a.0)
                .cmp(format_cleaner_category_localized(lang, b.0))
        })
    });
    let max_cat = cat_list.first().map_or(1, |c| c.1.max(1));
    for (idx, (cat, bytes)) in cat_list.iter().take(4).enumerate() {
        let cy = ty + 114.0 + idx as f32 * 38.0;
        let bar_w = half_w - 40.0;
        let frac = (*bytes as f32 / max_cat as f32).clamp(0.02, 1.0);
        let col = pal.treemap_palette[idx % pal.treemap_palette.len()];
        canvas.draw_text(
            rx + 20.0,
            cy,
            &truncate_ascii_chars(format_cleaner_category_localized(lang, *cat), 28),
            12.0,
            false,
            pal.text_base,
            TextAlign::Left,
        );
        canvas.draw_text(
            rx + 20.0 + bar_w,
            cy,
            &format_bytes_localized(lang, *bytes),
            12.0,
            true,
            pal.text_muted,
            TextAlign::Right,
        );
        canvas.fill_rounded_rect(rx + 20.0, cy + 17.0, bar_w, 8.0, 4.0, pal.layer_02, None);
        canvas.fill_rounded_rect(
            rx + 20.0,
            cy + 17.0,
            (bar_w * frac).max(8.0),
            8.0,
            4.0,
            col,
            None,
        );
    }

    // Middle KPI strip (4 tiles)
    let ky = ty + top_h + 18.0;
    let kpi_h = 98.0;
    let kpi_w = (SNAPSHOT_WIDTH as f32 - 48.0 - 48.0) / 4.0;
    let disk_free = state
        .resources
        .as_ref()
        .and_then(|r| r.disks.first())
        .map(|d| format_bytes_localized(lang, d.available_bytes))
        .unwrap_or_else(|| "—".to_string());
    let agents_cnt = state
        .agents
        .as_ref()
        .map_or(0, |a| a.total_agents)
        .to_string();
    let cpu_str = state
        .resources
        .as_ref()
        .map(|r| format!("{:.1}%", r.cpu_total_percent))
        .unwrap_or_else(|| "—".to_string());
    let reclaimed_30d = state
        .space_reclaimed_analytics
        .as_ref()
        .map(|a| format_bytes_localized(lang, a.total_bytes))
        .unwrap_or_else(|| "0 B".to_string());

    let kpis = [
        (
            tr(lang, "gui_m.export.reclaimable_label"),
            format_bytes_localized(lang, reclaim_bytes),
            pal.accent,
        ),
        (tr(lang, "gui.dash.free_short"), disk_free, pal.info),
        (tr(lang, "nav.section.agents"), agents_cnt, pal.warning),
        (
            "CPU / 30d",
            format!("{cpu_str} · {reclaimed_30d}"),
            pal.success,
        ),
    ];
    for (idx, (k_title, k_val, k_col)) in kpis.iter().enumerate() {
        let kx = 24.0 + idx as f32 * (kpi_w + 16.0);
        canvas.fill_rounded_rect(
            kx,
            ky,
            kpi_w,
            kpi_h,
            10.0,
            pal.layer_01,
            Some((1.0, pal.border_base)),
        );
        canvas.draw_text(
            kx + 16.0,
            ky + 16.0,
            &truncate_ascii_chars(k_title, 22),
            12.0,
            false,
            pal.text_muted,
            TextAlign::Left,
        );
        canvas.draw_text(
            kx + 16.0,
            ky + 46.0,
            &truncate_ascii_chars(k_val, 22),
            20.0,
            true,
            *k_col,
            TextAlign::Left,
        );
    }

    // Bottom Volumes Card
    let by = ky + kpi_h + 18.0;
    let bh = (SNAPSHOT_HEIGHT as f32) - by - 22.0;
    canvas.fill_rounded_rect(
        24.0,
        by,
        (SNAPSHOT_WIDTH - 48) as f32,
        bh,
        12.0,
        pal.layer_01,
        Some((1.0, pal.border_base)),
    );
    canvas.draw_text(
        44.0,
        by + 16.0,
        tr(lang, "space_lens.volumes_label"),
        14.0,
        true,
        pal.text_base,
        TextAlign::Left,
    );
    if let Some(res) = &state.resources {
        let row_w = (SNAPSHOT_WIDTH - 88) as f32;
        for (idx, disk) in res.disks.iter().take(4).enumerate() {
            let dy = by + 48.0 + idx as f32 * 44.0;
            let used = disk.total_bytes.saturating_sub(disk.available_bytes);
            let frac = if disk.total_bytes == 0 {
                0.0
            } else {
                (used as f32 / disk.total_bytes as f32).clamp(0.0, 1.0)
            };
            let col = if frac >= 0.90 {
                pal.danger
            } else if frac >= 0.75 {
                pal.warning
            } else {
                pal.info
            };
            let mount = disk.mount_point.display().to_string();
            canvas.draw_text(
                44.0,
                dy,
                &truncate_ascii_chars(&format!("{mount} ({})", disk.name), 48),
                12.0,
                true,
                pal.text_base,
                TextAlign::Left,
            );
            canvas.draw_text(
                44.0 + row_w,
                dy,
                &format!(
                    "{:.0}% · {} / {}",
                    frac * 100.0,
                    format_bytes_localized(lang, used),
                    format_bytes_localized(lang, disk.total_bytes)
                ),
                12.0,
                false,
                pal.text_muted,
                TextAlign::Right,
            );
            canvas.fill_rounded_rect(44.0, dy + 18.0, row_w, 10.0, 5.0, pal.layer_02, None);
            if frac > 0.01 {
                canvas.fill_rounded_rect(
                    44.0,
                    dy + 18.0,
                    (row_w * frac).max(10.0),
                    10.0,
                    5.0,
                    col,
                    None,
                );
            }
        }
    }
}

fn draw_telemetry_chart<C: SnapshotCanvas>(
    canvas: &mut C,
    pal: &ExportPalette,
    rect: [f32; 4],
    title: &str,
    readout: &str,
    values: &[f32],
    line_color: ExportColor,
) {
    let [x, y, w, h] = rect;
    canvas.fill_rounded_rect(x, y, w, h, 12.0, pal.layer_01, Some((1.0, pal.border_base)));
    canvas.draw_text(
        x + 18.0,
        y + 16.0,
        title,
        14.0,
        true,
        pal.text_base,
        TextAlign::Left,
    );
    canvas.draw_text(
        x + w - 18.0,
        y + 16.0,
        readout,
        14.0,
        true,
        line_color,
        TextAlign::Right,
    );

    let plot_x = x + 22.0;
    let plot_y = y + 50.0;
    let plot_w = w - 44.0;
    let plot_h = h - 72.0;
    canvas.fill_rounded_rect(
        plot_x,
        plot_y,
        plot_w,
        plot_h,
        8.0,
        pal.bg_deep,
        Some((1.0, pal.border_weak)),
    );

    for step in 1..=3 {
        let gy = plot_y + plot_h * (step as f32 / 4.0);
        canvas.draw_line(
            plot_x + 4.0,
            gy,
            plot_x + plot_w - 4.0,
            gy,
            1.0,
            pal.border_weak,
        );
    }

    let series: Vec<f32> = if values.len() >= 2 {
        values.to_vec()
    } else if let Some(&single) = values.first() {
        vec![single, single]
    } else {
        vec![0.0, 0.0]
    };
    let n = series.len();
    let pts: Vec<(f32, f32)> = series
        .iter()
        .enumerate()
        .map(|(i, &v)| {
            let tx = if n <= 1 {
                0.0
            } else {
                i as f32 / (n - 1) as f32
            };
            let pct = (v.clamp(0.0, 100.0)) / 100.0;
            let px = plot_x + 6.0 + tx * (plot_w - 12.0);
            let py = plot_y + plot_h - 6.0 - pct * (plot_h - 14.0);
            (px, py)
        })
        .collect();
    canvas.fill_area_under_polyline(&pts, plot_y + plot_h - 4.0, line_color.with_alpha(48));
    canvas.draw_polyline(&pts, 2.5, line_color);
}

fn render_monitor_scene<C: SnapshotCanvas>(
    canvas: &mut C,
    state: &GuiState,
    pal: &ExportPalette,
    generated_at: DateTime<Utc>,
) {
    let lang = state.active_lang();
    let ts = generated_at.format("%Y-%m-%d %H:%M UTC").to_string();
    let title = tr(lang, "gui_m.export.monitor_title");
    let health = state.health_score();
    let subtitle = if let Some(h) = &health {
        format!("Broomie · {} · {}/100", state.profile.hostname, h.score)
    } else {
        format!("Broomie · {}", state.profile.hostname)
    };
    render_snapshot_header(canvas, pal, title, &subtitle, &ts);

    let cpu_vals: Vec<f32> = state.cpu_history.iter().copied().collect();
    let mem_vals: Vec<f32> = state.mem_history.iter().copied().collect();
    let cpu_now = state
        .resources
        .as_ref()
        .map(|r| format!("{:.1}%", r.cpu_total_percent))
        .unwrap_or_else(|| "0.0%".to_string());
    let mem_now = state
        .resources
        .as_ref()
        .map(|r| {
            let pct = if r.mem_total_bytes == 0 {
                0.0
            } else {
                (r.mem_used_bytes as f64 / r.mem_total_bytes as f64) * 100.0
            };
            format!(
                "{:.1}% ({}/{})",
                pct,
                format_bytes_localized(lang, r.mem_used_bytes),
                format_bytes_localized(lang, r.mem_total_bytes)
            )
        })
        .unwrap_or_else(|| "—".to_string());

    let card_w = 566.0;
    let chart_h = 288.0;
    draw_telemetry_chart(
        canvas,
        pal,
        [24.0, 102.0, card_w, chart_h],
        "CPU Telemetry",
        &cpu_now,
        &cpu_vals,
        pal.accent,
    );
    draw_telemetry_chart(
        canvas,
        pal,
        [24.0 + card_w + 20.0, 102.0, card_w, chart_h],
        "Memory & Swap Telemetry",
        &mem_now,
        &mem_vals,
        pal.success,
    );

    // Bottom Left: Disk Capacity & I/O
    let by = 102.0 + chart_h + 20.0;
    let bh = (SNAPSHOT_HEIGHT as f32) - by - 22.0;
    canvas.fill_rounded_rect(
        24.0,
        by,
        card_w,
        bh,
        12.0,
        pal.layer_01,
        Some((1.0, pal.border_base)),
    );
    canvas.draw_text(
        42.0,
        by + 16.0,
        tr(lang, "space_lens.volumes_label"),
        14.0,
        true,
        pal.text_base,
        TextAlign::Left,
    );
    if let Some(res) = &state.resources {
        let bar_w = card_w - 40.0;
        for (idx, disk) in res.disks.iter().take(5).enumerate() {
            let dy = by + 48.0 + idx as f32 * 52.0;
            let used = disk.total_bytes.saturating_sub(disk.available_bytes);
            let frac = if disk.total_bytes == 0 {
                0.0
            } else {
                (used as f32 / disk.total_bytes as f32).clamp(0.0, 1.0)
            };
            let col = if frac >= 0.90 {
                pal.danger
            } else if frac >= 0.75 {
                pal.warning
            } else {
                pal.info
            };
            canvas.draw_text(
                42.0,
                dy,
                &truncate_ascii_chars(&disk.mount_point.display().to_string(), 24),
                12.0,
                true,
                pal.text_base,
                TextAlign::Left,
            );
            canvas.draw_text(
                42.0 + bar_w,
                dy,
                &format!(
                    "{:.0}% · {} free",
                    frac * 100.0,
                    format_bytes_localized(lang, disk.available_bytes)
                ),
                12.0,
                false,
                pal.text_muted,
                TextAlign::Right,
            );
            canvas.fill_rounded_rect(42.0, dy + 18.0, bar_w, 10.0, 5.0, pal.layer_02, None);
            if frac > 0.01 {
                canvas.fill_rounded_rect(
                    42.0,
                    dy + 18.0,
                    (bar_w * frac).max(10.0),
                    10.0,
                    5.0,
                    col,
                    None,
                );
            }
        }
    }

    // Bottom Right: Disk Exhaustion Forecast
    let fx = 24.0 + card_w + 20.0;
    canvas.fill_rounded_rect(
        fx,
        by,
        card_w,
        bh,
        12.0,
        pal.layer_01,
        Some((1.0, pal.border_base)),
    );
    canvas.draw_text(
        fx + 18.0,
        by + 16.0,
        tr(lang, "gui_m.export.forecast_label"),
        14.0,
        true,
        pal.text_base,
        TextAlign::Left,
    );
    if let Some(fc) = &state.disk_forecast {
        let eta = fc
            .min_days_remaining
            .map(|d| format!("{d:.0}d ETA"))
            .unwrap_or_else(|| "Stable".to_string());
        canvas.draw_text(
            fx + card_w - 18.0,
            by + 16.0,
            &eta,
            14.0,
            true,
            if fc.min_days_remaining.is_some_and(|d| d < 14.0) {
                pal.danger
            } else {
                pal.warning
            },
            TextAlign::Right,
        );
        // Plot linear exhaustion projection for top volume
        if let Some(vol) = fc.volumes.first() {
            let used_pct = if vol.total_bytes == 0 {
                0.0
            } else {
                (vol.used_bytes as f32 / vol.total_bytes as f32) * 100.0
            };
            let proj_pct = if vol.total_bytes == 0 {
                used_pct
            } else {
                let thirty_day = vol.used_bytes as f64 + vol.daily_growth_bytes.max(0.0) * 30.0;
                ((thirty_day / vol.total_bytes as f64) * 100.0).clamp(0.0, 100.0) as f32
            };
            let proj_series = [used_pct, (used_pct + proj_pct) * 0.5, proj_pct];
            let plot_x = fx + 18.0;
            let plot_y = by + 50.0;
            let plot_w = card_w - 36.0;
            let plot_h = 120.0;
            canvas.fill_rounded_rect(
                plot_x,
                plot_y,
                plot_w,
                plot_h,
                8.0,
                pal.bg_deep,
                Some((1.0, pal.border_weak)),
            );
            let pts: Vec<(f32, f32)> = proj_series
                .iter()
                .enumerate()
                .map(|(i, &p)| {
                    let px = plot_x + 10.0 + (i as f32 / 2.0) * (plot_w - 20.0);
                    let py =
                        plot_y + plot_h - 10.0 - (p.clamp(0.0, 100.0) / 100.0) * (plot_h - 20.0);
                    (px, py)
                })
                .collect();
            canvas.fill_area_under_polyline(
                &pts,
                plot_y + plot_h - 4.0,
                pal.warning.with_alpha(48),
            );
            canvas.draw_polyline(&pts, 2.5, pal.warning);

            for (idx, v) in fc.volumes.iter().take(3).enumerate() {
                let vy = by + 186.0 + idx as f32 * 40.0;
                let days_txt = v
                    .days_remaining
                    .map(|d| format!("~{d:.0}d"))
                    .unwrap_or_else(|| "Stable".to_string());
                canvas.draw_text(
                    fx + 18.0,
                    vy,
                    &truncate_ascii_chars(&v.mount_point, 22),
                    12.0,
                    true,
                    pal.text_base,
                    TextAlign::Left,
                );
                canvas.draw_text(
                    fx + card_w - 18.0,
                    vy,
                    &format!(
                        "{days_txt} ({}/day)",
                        format_bytes_localized(lang, v.daily_growth_bytes.max(0.0) as u64)
                    ),
                    11.0,
                    false,
                    pal.text_muted,
                    TextAlign::Right,
                );
            }
        }
    } else {
        canvas.draw_text(
            fx + 18.0,
            by + 60.0,
            "No forecast telemetry collected yet.",
            12.0,
            false,
            pal.text_muted,
            TextAlign::Left,
        );
    }
}

#[derive(Debug, Clone)]
struct TreemapBox {
    name: String,
    size_bytes: u64,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    color_idx: usize,
}

fn layout_treemap_boxes(node: &DiskTreeNode, x: f32, y: f32, w: f32, h: f32) -> Vec<TreemapBox> {
    let mut children: Vec<(&str, u64)> = node
        .children
        .iter()
        .filter(|c| c.size_bytes > 0)
        .map(|c| (c.name.as_str(), c.size_bytes))
        .collect();
    if children.is_empty() && node.size_bytes > 0 {
        children.push((node.name.as_str(), node.size_bytes));
    }
    children.sort_by_key(|a| std::cmp::Reverse(a.1));

    let max_tiles = 11usize;
    let mut items: Vec<(String, u64)> = children
        .iter()
        .take(max_tiles)
        .map(|(n, s)| ((*n).to_string(), *s))
        .collect();
    if children.len() > max_tiles {
        let other_sum: u64 = children.iter().skip(max_tiles).map(|c| c.1).sum();
        if other_sum > 0 {
            items.push(("Other".to_string(), other_sum));
        }
    }

    let total: f64 = items.iter().map(|i| i.1 as f64).sum();
    if total <= 0.0 || w <= 2.0 || h <= 2.0 {
        return Vec::new();
    }

    // Recursive binary-split treemap layout for clean aspect ratios.
    fn split_recursive(
        slice: &[(String, u64)],
        offset_idx: usize,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        out: &mut Vec<TreemapBox>,
    ) {
        if slice.is_empty() || w <= 1.0 || h <= 1.0 {
            return;
        }
        if slice.len() == 1 {
            out.push(TreemapBox {
                name: slice[0].0.clone(),
                size_bytes: slice[0].1,
                x,
                y,
                w,
                h,
                color_idx: offset_idx,
            });
            return;
        }
        let sum: f64 = slice.iter().map(|s| s.1 as f64).sum();
        if sum <= 0.0 {
            return;
        }
        let half = sum * 0.5;
        let mut acc = 0.0;
        let mut split = 1usize;
        for (i, item) in slice.iter().enumerate() {
            acc += item.1 as f64;
            if acc >= half || i + 1 == slice.len() {
                split = (i + 1).min(slice.len() - 1);
                break;
            }
        }
        let left_sum: f64 = slice[..split].iter().map(|s| s.1 as f64).sum();
        let ratio = (left_sum / sum).clamp(0.05, 0.95) as f32;
        if w >= h {
            let lw = w * ratio;
            split_recursive(&slice[..split], offset_idx, x, y, lw, h, out);
            split_recursive(
                &slice[split..],
                offset_idx + split,
                x + lw,
                y,
                w - lw,
                h,
                out,
            );
        } else {
            let th = h * ratio;
            split_recursive(&slice[..split], offset_idx, x, y, w, th, out);
            split_recursive(
                &slice[split..],
                offset_idx + split,
                x,
                y + th,
                w,
                h - th,
                out,
            );
        }
    }

    let mut out = Vec::with_capacity(items.len());
    split_recursive(&items, 0, x, y, w, h, &mut out);
    out
}

fn render_space_lens_scene<C: SnapshotCanvas>(
    canvas: &mut C,
    state: &GuiState,
    pal: &ExportPalette,
    generated_at: DateTime<Utc>,
) {
    let lang = state.active_lang();
    let ts = generated_at.format("%Y-%m-%d %H:%M UTC").to_string();
    let title = tr(lang, "gui_m.export.space_lens_title");
    let root_str = state
        .disk_tree
        .as_ref()
        .map(|n| {
            format!(
                "{} · {} ({} files)",
                n.path.display(),
                format_bytes_localized(lang, n.size_bytes),
                n.file_count
            )
        })
        .unwrap_or_else(|| state.disk_root.display().to_string());
    render_snapshot_header(canvas, pal, title, &root_str, &ts);

    let top_y = 102.0;
    let body_h = (SNAPSHOT_HEIGHT as f32) - top_y - 24.0;
    let left_w = 604.0;
    let right_x = 24.0 + left_w + 20.0;
    let right_w = (SNAPSHOT_WIDTH as f32) - right_x - 24.0;

    // Left Card: Treemap
    canvas.fill_rounded_rect(
        24.0,
        top_y,
        left_w,
        body_h,
        12.0,
        pal.layer_01,
        Some((1.0, pal.border_base)),
    );
    canvas.draw_text(
        42.0,
        top_y + 16.0,
        tr(lang, "gui_m.export.treemap_label"),
        15.0,
        true,
        pal.text_base,
        TextAlign::Left,
    );

    // Right Card: Sunburst
    canvas.fill_rounded_rect(
        right_x,
        top_y,
        right_w,
        body_h,
        12.0,
        pal.layer_01,
        Some((1.0, pal.border_base)),
    );
    canvas.draw_text(
        right_x + 18.0,
        top_y + 16.0,
        tr(lang, "gui_m.export.sunburst_label"),
        15.0,
        true,
        pal.text_base,
        TextAlign::Left,
    );

    let Some(tree) = &state.disk_tree else {
        canvas.draw_text(
            42.0,
            top_y + 60.0,
            "No Space Lens scan data available.",
            13.0,
            false,
            pal.text_muted,
            TextAlign::Left,
        );
        canvas.draw_text(
            right_x + 18.0,
            top_y + 60.0,
            "Run Space Lens scan to populate Sunburst.",
            13.0,
            false,
            pal.text_muted,
            TextAlign::Left,
        );
        return;
    };

    // Draw Treemap Tiles
    let boxes = layout_treemap_boxes(tree, 40.0, top_y + 48.0, left_w - 32.0, body_h - 68.0);
    for bx in &boxes {
        let col = pal.treemap_palette[bx.color_idx % pal.treemap_palette.len()];
        let pad = 1.5;
        let rx = bx.x + pad;
        let ry = bx.y + pad;
        let rw = (bx.w - pad * 2.0).max(2.0);
        let rh = (bx.h - pad * 2.0).max(2.0);
        canvas.fill_rounded_rect(rx, ry, rw, rh, 4.0, col, Some((1.0, pal.bg_deep)));
        if rw >= 64.0 && rh >= 30.0 {
            let max_chars = ((rw - 12.0) / 7.0).floor().max(4.0) as usize;
            canvas.draw_text(
                rx + 8.0,
                ry + 8.0,
                &truncate_ascii_chars(&bx.name, max_chars),
                12.0,
                true,
                ExportColor::rgb(255, 255, 255),
                TextAlign::Left,
            );
            if rh >= 46.0 {
                canvas.draw_text(
                    rx + 8.0,
                    ry + 26.0,
                    &format_bytes_localized(lang, bx.size_bytes),
                    11.0,
                    false,
                    ExportColor::rgba(255, 255, 255, 220),
                    TextAlign::Left,
                );
            }
        }
    }

    // Draw Sunburst Rings (Depth 1 & Depth 2)
    let sb_cx = right_x + right_w * 0.5;
    let sb_cy = top_y + 215.0;
    let total = tree.size_bytes.max(1) as f32;
    let mut start = -std::f32::consts::FRAC_PI_2;
    let mut children: Vec<&DiskTreeNode> =
        tree.children.iter().filter(|c| c.size_bytes > 0).collect();
    children.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    let mut legend_items: Vec<(String, u64, ExportColor)> = Vec::new();

    for (idx, child) in children.iter().take(12).enumerate() {
        let sweep = (child.size_bytes as f32 / total) * std::f32::consts::TAU;
        if sweep <= 0.01 {
            continue;
        }
        let col = pal.treemap_palette[idx % pal.treemap_palette.len()];
        canvas.fill_annular_sector(
            [sb_cx, sb_cy],
            [62.0, 114.0],
            start,
            sweep,
            col,
            pal.bg_deep,
        );
        if legend_items.len() < 5 {
            legend_items.push((child.name.clone(), child.size_bytes, col));
        }

        // Depth 2 ring
        let mut sub_start = start;
        let child_total = child.size_bytes.max(1) as f32;
        let mut subs: Vec<&DiskTreeNode> =
            child.children.iter().filter(|c| c.size_bytes > 0).collect();
        subs.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
        for (sidx, sub) in subs.iter().take(5).enumerate() {
            let sub_sweep = (sub.size_bytes as f32 / child_total) * sweep;
            if sub_sweep <= 0.015 {
                continue;
            }
            let sub_col = ExportColor::rgb(
                col.r.saturating_add((sidx as u8) * 10),
                col.g.saturating_add((sidx as u8) * 8),
                col.b.saturating_add((sidx as u8) * 6),
            );
            canvas.fill_annular_sector(
                [sb_cx, sb_cy],
                [116.0, 154.0],
                sub_start,
                sub_sweep,
                sub_col,
                pal.bg_deep,
            );
            sub_start += sub_sweep;
        }
        start += sweep;
    }

    // Center Sunburst total readout
    canvas.draw_text(
        sb_cx,
        sb_cy - 12.0,
        &format_bytes_localized(lang, tree.size_bytes),
        16.0,
        true,
        pal.text_base,
        TextAlign::Center,
    );
    canvas.draw_text(
        sb_cx,
        sb_cy + 10.0,
        &format!("{} dirs", tree.dir_count),
        11.0,
        false,
        pal.text_muted,
        TextAlign::Center,
    );

    // Legend below Sunburst
    for (idx, (name, bytes, col)) in legend_items.iter().enumerate() {
        let ly = top_y + 392.0 + idx as f32 * 40.0;
        canvas.fill_rounded_rect(right_x + 24.0, ly + 3.0, 12.0, 12.0, 3.0, *col, None);
        canvas.draw_text(
            right_x + 44.0,
            ly,
            &truncate_ascii_chars(name, 26),
            12.0,
            true,
            pal.text_base,
            TextAlign::Left,
        );
        canvas.draw_text(
            right_x + right_w - 24.0,
            ly,
            &format_bytes_localized(lang, *bytes),
            12.0,
            false,
            pal.text_muted,
            TextAlign::Right,
        );
    }
}

fn render_view_into<C: SnapshotCanvas>(
    canvas: &mut C,
    state: &GuiState,
    view: SnapshotViewKind,
    pal: &ExportPalette,
    generated_at: DateTime<Utc>,
) {
    match view {
        SnapshotViewKind::Dashboard => render_dashboard_scene(canvas, state, pal, generated_at),
        SnapshotViewKind::Monitor => render_monitor_scene(canvas, state, pal, generated_at),
        SnapshotViewKind::SpaceLens => render_space_lens_scene(canvas, state, pal, generated_at),
    }
}

/// Renders a themed SVG snapshot of `view` from `state`.
#[must_use]
pub fn render_view_svg(state: &GuiState, view: SnapshotViewKind, system_dark: bool) -> String {
    render_view_svg_at(state, view, system_dark, Utc::now())
}

/// Renders a deterministic themed SVG snapshot at an explicit timestamp `generated_at`.
#[must_use]
pub fn render_view_svg_at(
    state: &GuiState,
    view: SnapshotViewKind,
    system_dark: bool,
    generated_at: DateTime<Utc>,
) -> String {
    let pal = ExportPalette::from_theme_kind(state.active_theme(), system_dark);
    let mut svg = SvgTarget::new(SNAPSHOT_WIDTH, SNAPSHOT_HEIGHT);
    render_view_into(&mut svg, state, view, &pal, generated_at);
    svg.finish()
}

/// Renders a themed PNG snapshot of `view` from `state` (`\x89PNG\r\n\x1a\n`).
pub fn render_view_png(
    state: &GuiState,
    view: SnapshotViewKind,
    system_dark: bool,
) -> Result<Vec<u8>, String> {
    render_view_png_at(state, view, system_dark, Utc::now())
}

/// Renders a deterministic themed PNG snapshot at an explicit timestamp `generated_at`.
pub fn render_view_png_at(
    state: &GuiState,
    view: SnapshotViewKind,
    system_dark: bool,
    generated_at: DateTime<Utc>,
) -> Result<Vec<u8>, String> {
    let pal = ExportPalette::from_theme_kind(state.active_theme(), system_dark);
    let mut png = PngTarget::new(SNAPSHOT_WIDTH, SNAPSHOT_HEIGHT, pal.bg_base);
    render_view_into(&mut png, state, view, &pal, generated_at);
    png.encode_png()
}

/// Computes a non-colliding snapshot filename inside `export_dir`.
#[must_use]
pub fn next_snapshot_path(
    export_dir: &Path,
    view: SnapshotViewKind,
    format: SnapshotExportFormat,
    generated_at: DateTime<Utc>,
) -> PathBuf {
    let slug = match view {
        SnapshotViewKind::Dashboard => "dashboard",
        SnapshotViewKind::Monitor => "monitor",
        SnapshotViewKind::SpaceLens => "space-lens",
    };
    let ext = match format {
        SnapshotExportFormat::Svg => "svg",
        SnapshotExportFormat::Png => "png",
    };
    let stamp = generated_at.format("%Y%m%d-%H%M%S");
    let primary = export_dir.join(format!("broomie-{slug}-{stamp}.{ext}"));
    if !primary.exists() {
        return primary;
    }
    for n in 1..1000 {
        let candidate = export_dir.join(format!("broomie-{slug}-{stamp}-{n}.{ext}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    primary
}

/// Prepares rendered snapshot bytes and destination path for atomic saving.
pub fn prepare_view_snapshot_bytes(
    state: &GuiState,
    export_dir: &Path,
    view: SnapshotViewKind,
    format: SnapshotExportFormat,
    system_dark: bool,
) -> Result<(PathBuf, Vec<u8>), String> {
    let now = Utc::now();
    let bytes = match format {
        SnapshotExportFormat::Svg => render_view_svg_at(state, view, system_dark, now).into_bytes(),
        SnapshotExportFormat::Png => render_view_png_at(state, view, system_dark, now)?,
    };
    let dest = next_snapshot_path(export_dir, view, format, now);
    Ok((dest, bytes))
}

/// Renders and atomically saves an SVG or PNG snapshot of `view` into `export_dir`.
pub fn save_view_snapshot(
    state: &GuiState,
    export_dir: &Path,
    view: SnapshotViewKind,
    format: SnapshotExportFormat,
    system_dark: bool,
) -> Result<PathBuf, String> {
    let (dest, bytes) = prepare_view_snapshot_bytes(state, export_dir, view, format, system_dark)?;
    atomic_write_bytes(&dest, &bytes).map_err(|e| e.to_string())?;
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use broomie_core::{CoreBackend, MockCoreBackend};
    use std::sync::Arc;

    #[test]
    fn svg_and_png_snapshots_render_valid_headers_for_all_three_views() {
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let state = GuiState::from_backend(&*backend);

        for view in [
            SnapshotViewKind::Dashboard,
            SnapshotViewKind::Monitor,
            SnapshotViewKind::SpaceLens,
        ] {
            let svg = render_view_svg(&state, view, true);
            assert!(svg.contains("<svg "), "missing <svg tag for {view:?}");
            assert!(svg.contains("</svg>"), "missing </svg> tag for {view:?}");

            let png = render_view_png(&state, view, true).expect("png encode");
            assert!(
                png.starts_with(b"\x89PNG\r\n\x1a\n"),
                "missing PNG header for {view:?}"
            );
            let width = u32::from_be_bytes([png[16], png[17], png[18], png[19]]);
            let height = u32::from_be_bytes([png[20], png[21], png[22], png[23]]);
            assert_eq!((width, height), (SNAPSHOT_WIDTH, SNAPSHOT_HEIGHT));
        }
    }
}
