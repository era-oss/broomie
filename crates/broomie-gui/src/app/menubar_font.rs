//! Zero-dependency, pure-Rust pixel-hinted geometric sans vector/SDF font for the macOS menu bar
//! strip and system tray icons.
//!
//! Renders glyphs directly onto [`super::menubar_icon::RgbaCanvas`] using single-pass minimum-SDF
//! coverage so overlapping stroke joints never double-blend and vertical/horizontal stems snap to
//! crisp integer pixel boundaries inside the `40 px @ 2×` menu bar canvas.

use super::menubar_icon::RgbaCanvas;

/// Size and metric preset aligned to integer baselines inside `y = 2..38` of a `40 px` strip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FontPreset {
    /// Uppercase micro-labels (`CPU`, `GPU`, `RAM`, `SSD`, `BAT`, `CHG`, `TMP`, `BLE`, `PAUSED`).
    Label,
    /// Tabular metric readouts (`42%`, `100%`, `61°`, `14:32`).
    Value,
    /// Compact 2-row stacked Network lines (`1.5MB/s`, `250KB/s`).
    NetLine,
    /// Centered single-letter initial inside unlabeled `Rings` mode.
    MiniRing,
}

impl FontPreset {
    pub(super) const fn cap_height(self) -> f32 {
        match self {
            Self::Label => 9.0,
            Self::Value => 18.0,
            Self::NetLine => 16.0,
            Self::MiniRing => 8.0,
        }
    }

    pub(super) const fn stroke(self) -> f32 {
        match self {
            Self::Label => 1.65,
            Self::Value => 2.45,
            Self::NetLine => 2.1,
            Self::MiniRing => 1.5,
        }
    }

    pub(super) const fn tracking(self) -> f32 {
        match self {
            Self::Label => 1.6,
            Self::Value => 0.0,
            Self::NetLine => 0.0,
            Self::MiniRing => 0.0,
        }
    }

    /// Returns `(glyph_box_width, total_advance)` for `ch` under this preset.
    pub(super) fn char_metrics(self, ch: char) -> (f32, f32) {
        if ch == 's' && self == Self::NetLine {
            return (6.8, 7.5);
        }
        if ch == 'b' && self == Self::NetLine {
            return (7.4, 8.3);
        }
        let c = ch.to_ascii_uppercase();
        match self {
            Self::Label => {
                let w = match c {
                    'I' => 3.0,
                    'M' | 'W' => 8.5,
                    '.' => 3.0,
                    ':' => 3.0,
                    '°' => 4.0,
                    ' ' => 4.0,
                    '%' => 7.5,
                    _ => 6.5,
                };
                (w, w + self.tracking())
            }
            Self::Value => match c {
                '0'..='9' => (8.5, 10.0),
                '%' => (10.5, 11.5),
                '°' => (5.0, 6.5),
                ':' => (3.5, 5.5),
                '.' => (3.0, 4.5),
                '/' => (5.5, 6.5),
                'I' => (3.5, 5.0),
                'M' | 'W' => (10.0, 11.5),
                ' ' => (4.0, 4.0),
                '+' | '-' | '—' => (7.0, 8.5),
                _ => (8.5, 9.5),
            },
            Self::NetLine => match c {
                '0'..='9' => (8.2, 9.4),
                '.' => (2.9, 3.9),
                '/' => (5.3, 6.1),
                ' ' => (2.7, 2.7),
                'I' => (3.7, 4.7),
                'M' | 'W' => (10.2, 11.4),
                _ => (8.0, 9.1),
            },
            Self::MiniRing => {
                let w = match c {
                    'I' => 3.0,
                    'M' | 'W' => 7.0,
                    _ => 5.5,
                };
                (w, w)
            }
        }
    }
}

/// Measures the rendered pixel width of `text` for `preset` (without trailing tracking).
#[must_use]
pub(super) fn measure_text(text: &str, preset: FontPreset) -> f32 {
    let mut chars = text.chars().peekable();
    let mut width = 0.0_f32;
    while let Some(ch) = chars.next() {
        let (box_w, adv) = preset.char_metrics(ch);
        if chars.peek().is_some() {
            width += adv;
        } else {
            width += box_w;
        }
    }
    width
}

/// Draws `text` left-aligned at `(x, y)` where `y` is the top of the cap-height box.
pub(super) fn draw_text(
    canvas: &mut RgbaCanvas,
    text: &str,
    x: f32,
    y: f32,
    preset: FontPreset,
    color: [u8; 4],
) {
    let h = preset.cap_height();
    let stroke = preset.stroke();
    let mut cursor_x = x.round();
    let top_y = y.round();
    for ch in text.chars() {
        let (box_w, adv) = preset.char_metrics(ch);
        if ch != ' ' {
            draw_glyph(canvas, preset, ch, cursor_x, top_y, box_w, h, stroke, color);
        }
        cursor_x += adv;
    }
}

/// Draws `text` right-aligned so its last glyph ends at `right_x`.
pub(super) fn draw_text_right(
    canvas: &mut RgbaCanvas,
    text: &str,
    right_x: f32,
    y: f32,
    preset: FontPreset,
    color: [u8; 4],
) {
    let w = measure_text(text, preset);
    draw_text(canvas, text, right_x - w, y, preset, color);
}

/// Draws `text` horizontally centered around `cx`.
pub(super) fn draw_text_centered(
    canvas: &mut RgbaCanvas,
    text: &str,
    cx: f32,
    y: f32,
    preset: FontPreset,
    color: [u8; 4],
) {
    let w = measure_text(text, preset);
    draw_text(canvas, text, cx - w * 0.5, y, preset, color);
}

/// Draws a crisp `9×12 px` downward arrow (shaft + chevron) inside `[x, x+9] × [y, y+12]`.
pub(super) fn draw_arrow_down(canvas: &mut RgbaCanvas, x: f32, y: f32, color: [u8; 4]) {
    let cx = x.round() + 4.5;
    let top = y.round() + 1.0;
    let bot = y.round() + 11.0;
    let prims = [
        GlyphPrim::Line(cx, top, cx, bot - 0.6),
        GlyphPrim::Line(cx - 3.4, bot - 4.0, cx, bot - 0.4),
        GlyphPrim::Line(cx + 3.4, bot - 4.0, cx, bot - 0.4),
    ];
    rasterize_prims(canvas, &prims, x, y, 9.0, 12.0, 1.75, color);
}

/// Draws a crisp `9×12 px` upward arrow (shaft + chevron) inside `[x, x+9] × [y, y+12]`.
pub(super) fn draw_arrow_up(canvas: &mut RgbaCanvas, x: f32, y: f32, color: [u8; 4]) {
    let cx = x.round() + 4.5;
    let top = y.round() + 1.0;
    let bot = y.round() + 11.0;
    let prims = [
        GlyphPrim::Line(cx, top + 0.6, cx, bot),
        GlyphPrim::Line(cx - 3.4, top + 4.0, cx, top + 0.4),
        GlyphPrim::Line(cx + 3.4, top + 4.0, cx, top + 0.4),
    ];
    rasterize_prims(canvas, &prims, x, y, 9.0, 12.0, 1.75, color);
}

/// Draws a vertical battery shell (`12×26` body + `6×2` positive cap) with interior fill and an
/// optional crisp lightning bolt when charging.
#[allow(clippy::too_many_arguments)]
pub(super) fn draw_battery_glyph(
    canvas: &mut RgbaCanvas,
    x: f32,
    y: f32,
    ratio: f32,
    charging: bool,
    fill_color: [u8; 4],
    track_fill: [u8; 4],
    track_rim: [u8; 4],
    bolt_color: [u8; 4],
) {
    let bx = x.round();
    let by = y.round();
    // Positive terminal cap centered above the 12×26 body (y = by..by+2).
    canvas.fill_rounded_rect(bx + 3.0, by, 6.0, 2.5, 1.0, track_rim);
    // Body outer frame (12×25 at y = by+3..by+28).
    let body_y = by + 3.0;
    let body_h = 25.0;
    canvas.fill_rounded_rect(bx, body_y, 12.0, body_h, 2.5, track_fill);
    canvas.stroke_rounded_rect(bx, body_y, 12.0, body_h, 2.5, 1.1, track_rim);
    // Interior level bar (8 px wide, max 21 px tall).
    let inner_x = bx + 2.0;
    let inner_w = 8.0;
    let inner_max_h = body_h - 4.0;
    let clamped = if ratio.is_finite() {
        ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let fill_h = (inner_max_h * clamped).max(if clamped > 0.0 { 2.5 } else { 0.0 });
    if fill_h > 0.0 {
        let fill_y = body_y + 2.0 + (inner_max_h - fill_h);
        canvas.fill_rounded_rect(inner_x, fill_y, inner_w, fill_h, 1.2, fill_color);
    }
    if charging {
        draw_bolt_glyph(canvas, bx + 2.0, body_y + 6.5, 8.0, 12.0, bolt_color);
    }
}

/// Draws a crisp lightning bolt icon centered inside `[x, x+w] × [y, y+h]`.
pub(super) fn draw_bolt_glyph(
    canvas: &mut RgbaCanvas,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    color: [u8; 4],
) {
    let cx = x + w * 0.5;
    let cy = y + h * 0.5;
    let top_y = y + 0.8;
    let bot_y = y + h - 0.8;
    let prims = [
        GlyphPrim::Line(cx + 1.2, top_y, cx - 2.3, cy + 0.6),
        GlyphPrim::Line(cx - 2.3, cy + 0.6, cx + 2.3, cy - 0.6),
        GlyphPrim::Line(cx + 2.3, cy - 0.6, cx - 1.2, bot_y),
    ];
    rasterize_prims(canvas, &prims, x, y, w, h, 1.75, color);
}

#[derive(Debug, Clone, Copy)]
enum GlyphPrim {
    Line(f32, f32, f32, f32),
    Arc {
        cx: f32,
        cy: f32,
        r: f32,
        start_deg: f32,
        sweep_deg: f32,
    },
    Dot {
        cx: f32,
        cy: f32,
        r: f32,
    },
}

/// Helper to build a single primitive list in normalized `[0, 1] × [0, 1]` glyph space and
/// map it onto the snapped centerline box inside `[x, x+w] × [y, y+h]`.
struct GlyphBuilder {
    prims: [GlyphPrim; 10],
    len: usize,
    left: f32,
    right: f32,
    top: f32,
    bot: f32,
    stroke: f32,
}

impl GlyphBuilder {
    fn new(x: f32, y: f32, w: f32, h: f32, stroke: f32) -> Self {
        let half = stroke * 0.5;
        let left = x + half;
        let right = (x + w - half).max(left);
        let top = y + half;
        let bot = (y + h - half).max(top);
        Self {
            prims: [GlyphPrim::Dot {
                cx: 0.0,
                cy: 0.0,
                r: 0.0,
            }; 10],
            len: 0,
            left,
            right,
            top,
            bot,
            stroke,
        }
    }

    fn mx(&self, u: f32) -> f32 {
        self.left + u * (self.right - self.left)
    }

    fn my(&self, v: f32) -> f32 {
        self.top + v * (self.bot - self.top)
    }

    fn snap_hv(&self, val: f32) -> f32 {
        if self.stroke >= 1.65 {
            val.round()
        } else {
            val
        }
    }

    fn push(&mut self, p: GlyphPrim) {
        if self.len < self.prims.len() {
            self.prims[self.len] = p;
            self.len += 1;
        }
    }

    fn line(&mut self, u0: f32, v0: f32, u1: f32, v1: f32) {
        let mut x0 = self.mx(u0);
        let mut y0 = self.my(v0);
        let mut x1 = self.mx(u1);
        let mut y1 = self.my(v1);
        if (u0 - u1).abs() < 1e-4 {
            let sx = self.snap_hv(x0);
            x0 = sx;
            x1 = sx;
        }
        if (v0 - v1).abs() < 1e-4 {
            let sy = self.snap_hv(y0);
            y0 = sy;
            y1 = sy;
        }
        self.push(GlyphPrim::Line(x0, y0, x1, y1));
    }

    fn arc(&mut self, uc: f32, vc: f32, ur: f32, vr: f32, start_deg: f32, sweep_deg: f32) {
        let rx = ur * (self.right - self.left);
        let ry = vr * (self.bot - self.top);
        let r = rx.min(ry).max(0.5);
        self.push(GlyphPrim::Arc {
            cx: self.mx(uc),
            cy: self.my(vc),
            r,
            start_deg,
            sweep_deg,
        });
    }

    fn dot(&mut self, uc: f32, vc: f32, r_px: f32) {
        self.push(GlyphPrim::Dot {
            cx: self.mx(uc),
            cy: self.my(vc),
            r: r_px,
        });
    }

    fn slice(&self) -> &[GlyphPrim] {
        &self.prims[..self.len]
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_glyph(
    canvas: &mut RgbaCanvas,
    preset: FontPreset,
    ch: char,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    stroke: f32,
    color: [u8; 4],
) {
    let mut b = GlyphBuilder::new(x, y, w, h, stroke);
    // Aspect-ratio helper for circular caps fitting nicely inside rectangular glyph boxes.
    let rx = (b.right - b.left).max(1.0);
    let ry = (b.bot - b.top).max(1.0);
    let cap_v = ((rx * 0.5) / ry).clamp(0.22, 0.42);
    let half_stroke = stroke * 0.5;

    // Preserve lowercase 'b' and 's' only in NetLine so `char_metrics` and glyph shapes stay aligned.
    if preset == FontPreset::NetLine && ch == 'b' {
        let bowl_r = (rx * 0.5).max(0.5);
        let vr = bowl_r / ry;
        let bowl_v = 1.0 - vr;
        b.line(0.0, 0.0, 0.0, 1.0);
        b.arc(0.5, bowl_v, 0.5, vr, 0.0, 359.9);
        rasterize_prims(canvas, b.slice(), x, y, w, h, stroke, color);
        return;
    }
    if preset == FontPreset::NetLine && ch == 's' {
        let s_stroke = (stroke * 0.9).max(1.5);
        let mut sb = GlyphBuilder::new(x, y, w, h, s_stroke);
        let s_rx = (sb.right - sb.left).max(1.0);
        let s_ry = (sb.bot - sb.top).max(1.0);
        let r_top = (0.45 * s_rx).min(0.19 * s_ry).max(0.5);
        let r_bot = (0.47 * s_rx).min(0.20 * s_ry).max(0.5);
        // Sit the lower arc flush on the baseline and join the diagonal at actual arc endpoints.
        let cy_bot = 1.0 - r_bot / s_ry;
        let cy_top = (cy_bot - (r_top + r_bot + 0.5) / s_ry).clamp(r_top / s_ry, cy_bot);
        let top_start = 145.0_f32;
        let bot_start = -35.0_f32;
        let cx_px = sb.mx(0.5);
        let cy_top_px = sb.my(cy_top);
        let cy_bot_px = sb.my(cy_bot);
        sb.push(GlyphPrim::Arc {
            cx: cx_px,
            cy: cy_top_px,
            r: r_top,
            start_deg: top_start,
            sweep_deg: 210.0,
        });
        sb.push(GlyphPrim::Arc {
            cx: cx_px,
            cy: cy_bot_px,
            r: r_bot,
            start_deg: bot_start,
            sweep_deg: 215.0,
        });
        let ts = top_start.to_radians();
        let bs = bot_start.to_radians();
        sb.push(GlyphPrim::Line(
            cx_px + r_top * ts.cos(),
            cy_top_px + r_top * ts.sin(),
            cx_px + r_bot * bs.cos(),
            cy_bot_px + r_bot * bs.sin(),
        ));
        rasterize_prims(canvas, sb.slice(), x, y, w, h, s_stroke, color);
        return;
    }
    let c = ch.to_ascii_uppercase();

    match c {
        '0' => {
            b.arc(0.5, cap_v, 0.5, cap_v, 180.0, 180.0);
            b.arc(0.5, 1.0 - cap_v, 0.5, cap_v, 0.0, 180.0);
            b.line(0.0, cap_v, 0.0, 1.0 - cap_v);
            b.line(1.0, cap_v, 1.0, 1.0 - cap_v);
        }
        '1' => {
            b.line(0.58, 0.0, 0.58, 1.0);
            b.line(0.18, 0.22, 0.58, 0.0);
            b.line(0.16, 1.0, 0.94, 1.0);
        }
        '2' => {
            b.arc(0.5, cap_v * 0.92, 0.5, cap_v * 0.92, 190.0, 195.0);
            b.line(0.95, cap_v * 1.15, 0.0, 1.0);
            b.line(0.0, 1.0, 1.0, 1.0);
        }
        '3' => {
            b.arc(0.48, 0.25, 0.48, 0.25, 200.0, 250.0);
            b.arc(0.48, 0.74, 0.52, 0.26, -90.0, 255.0);
            b.line(0.32, 0.49, 0.52, 0.49);
        }
        '4' => {
            b.line(0.76, 0.0, 0.76, 1.0);
            b.line(0.76, 0.0, 0.0, 0.68);
            b.line(0.0, 0.68, 1.0, 0.68);
        }
        '5' => {
            b.line(0.92, 0.0, 0.1, 0.0);
            b.line(0.1, 0.0, 0.06, 0.46);
            b.line(0.06, 0.46, 0.52, 1.0 - 2.0 * cap_v);
            b.arc(0.5, 1.0 - cap_v, 0.5, cap_v, -88.0, 255.0);
        }
        '6' => {
            b.arc(0.52, cap_v, 0.48, cap_v, 180.0, 160.0);
            b.line(0.0, cap_v, 0.0, 1.0 - cap_v);
            b.arc(0.5, 1.0 - cap_v, 0.5, cap_v, 0.0, 359.9);
        }
        '7' => {
            b.line(0.0, 0.0, 1.0, 0.0);
            b.line(1.0, 0.0, 0.28, 1.0);
        }
        '8' => {
            b.arc(0.5, 0.23, 0.44, 0.23, 0.0, 359.9);
            b.arc(0.5, 0.73, 0.5, 0.27, 0.0, 359.9);
        }
        '9' => {
            b.arc(0.5, cap_v, 0.5, cap_v, 0.0, 359.9);
            b.line(1.0, cap_v, 1.0, 1.0 - cap_v);
            b.arc(0.48, 1.0 - cap_v, 0.52, cap_v, 0.0, 155.0);
        }
        'A' => {
            b.line(0.0, 1.0, 0.5, 0.0);
            b.line(0.5, 0.0, 1.0, 1.0);
            b.line(0.22, 0.65, 0.78, 0.65);
        }
        'B' => {
            b.line(0.0, 0.0, 0.0, 1.0);
            b.line(0.0, 0.0, 0.55, 0.0);
            b.line(0.0, 0.48, 0.58, 0.48);
            b.line(0.0, 1.0, 0.58, 1.0);
            b.arc(0.55, 0.24, 0.42, 0.24, -90.0, 180.0);
            b.arc(0.58, 0.74, 0.42, 0.26, -90.0, 180.0);
        }
        'C' => {
            b.arc(0.5, cap_v, 0.5, cap_v, 180.0, 155.0);
            b.arc(0.5, 1.0 - cap_v, 0.5, cap_v, 25.0, 155.0);
            b.line(0.0, cap_v, 0.0, 1.0 - cap_v);
        }
        'D' => {
            b.line(0.0, 0.0, 0.0, 1.0);
            b.line(0.0, 0.0, 0.5, 0.0);
            b.line(0.0, 1.0, 0.5, 1.0);
            b.arc(0.5, cap_v, 0.5, cap_v, -90.0, 90.0);
            b.arc(0.5, 1.0 - cap_v, 0.5, cap_v, 0.0, 90.0);
            b.line(1.0, cap_v, 1.0, 1.0 - cap_v);
        }
        'E' => {
            b.line(0.0, 0.0, 0.0, 1.0);
            b.line(0.0, 0.0, 0.96, 0.0);
            b.line(0.0, 0.5, 0.8, 0.5);
            b.line(0.0, 1.0, 0.96, 1.0);
        }
        'F' => {
            b.line(0.0, 0.0, 0.0, 1.0);
            b.line(0.0, 0.0, 0.96, 0.0);
            b.line(0.0, 0.5, 0.78, 0.5);
        }
        'G' => {
            b.arc(0.5, cap_v, 0.5, cap_v, 180.0, 155.0);
            b.arc(0.5, 1.0 - cap_v, 0.5, cap_v, 0.0, 180.0);
            b.line(0.0, cap_v, 0.0, 1.0 - cap_v);
            b.line(1.0, 1.0 - cap_v, 1.0, 0.54);
            b.line(0.54, 0.54, 1.0, 0.54);
        }
        'H' => {
            b.line(0.0, 0.0, 0.0, 1.0);
            b.line(1.0, 0.0, 1.0, 1.0);
            b.line(0.0, 0.5, 1.0, 0.5);
        }
        'I' => {
            b.line(0.5, 0.0, 0.5, 1.0);
        }
        'J' => {
            b.line(0.82, 0.0, 0.82, 1.0 - cap_v);
            b.arc(0.41, 1.0 - cap_v, 0.41, cap_v, 0.0, 175.0);
        }
        'K' => {
            b.line(0.0, 0.0, 0.0, 1.0);
            b.line(0.95, 0.0, 0.08, 0.56);
            b.line(0.36, 0.42, 0.98, 1.0);
        }
        'L' => {
            b.line(0.0, 0.0, 0.0, 1.0);
            b.line(0.0, 1.0, 0.96, 1.0);
        }
        'M' => {
            b.line(0.0, 1.0, 0.0, 0.0);
            b.line(1.0, 1.0, 1.0, 0.0);
            b.line(0.0, 0.0, 0.5, 0.72);
            b.line(1.0, 0.0, 0.5, 0.72);
        }
        'N' => {
            b.line(0.0, 1.0, 0.0, 0.0);
            b.line(1.0, 1.0, 1.0, 0.0);
            b.line(0.0, 0.0, 1.0, 1.0);
        }
        'O' => {
            b.arc(0.5, cap_v, 0.5, cap_v, 180.0, 180.0);
            b.arc(0.5, 1.0 - cap_v, 0.5, cap_v, 0.0, 180.0);
            b.line(0.0, cap_v, 0.0, 1.0 - cap_v);
            b.line(1.0, cap_v, 1.0, 1.0 - cap_v);
        }
        'P' => {
            b.line(0.0, 0.0, 0.0, 1.0);
            b.line(0.0, 0.0, 0.55, 0.0);
            b.line(0.0, 0.54, 0.55, 0.54);
            b.arc(0.55, 0.27, 0.45, 0.27, -90.0, 180.0);
        }
        'Q' => {
            b.arc(0.5, cap_v, 0.5, cap_v, 180.0, 180.0);
            b.arc(0.5, 1.0 - cap_v, 0.5, cap_v, 0.0, 180.0);
            b.line(0.0, cap_v, 0.0, 1.0 - cap_v);
            b.line(1.0, cap_v, 1.0, 1.0 - cap_v);
            b.line(0.58, 0.68, 1.0, 1.02);
        }
        'R' => {
            b.line(0.0, 0.0, 0.0, 1.0);
            b.line(0.0, 0.0, 0.55, 0.0);
            b.line(0.0, 0.52, 0.55, 0.52);
            b.arc(0.55, 0.26, 0.45, 0.26, -90.0, 180.0);
            b.line(0.52, 0.52, 1.0, 1.0);
        }
        'S' => {
            b.arc(0.5, 0.24, 0.48, 0.24, 145.0, 210.0);
            b.arc(0.5, 0.74, 0.5, 0.26, -35.0, 215.0);
            b.line(0.18, 0.43, 0.82, 0.56);
        }
        'T' => {
            b.line(0.0, 0.0, 1.0, 0.0);
            b.line(0.5, 0.0, 0.5, 1.0);
        }
        'U' => {
            b.line(0.0, 0.0, 0.0, 1.0 - cap_v);
            b.line(1.0, 0.0, 1.0, 1.0 - cap_v);
            b.arc(0.5, 1.0 - cap_v, 0.5, cap_v, 0.0, 180.0);
        }
        'V' => {
            b.line(0.0, 0.0, 0.5, 1.0);
            b.line(1.0, 0.0, 0.5, 1.0);
        }
        'W' => {
            b.line(0.0, 0.0, 0.24, 1.0);
            b.line(0.24, 1.0, 0.5, 0.34);
            b.line(0.5, 0.34, 0.76, 1.0);
            b.line(0.76, 1.0, 1.0, 0.0);
        }
        'X' => {
            b.line(0.0, 0.0, 1.0, 1.0);
            b.line(1.0, 0.0, 0.0, 1.0);
        }
        'Y' => {
            b.line(0.0, 0.0, 0.5, 0.52);
            b.line(1.0, 0.0, 0.5, 0.52);
            b.line(0.5, 0.52, 0.5, 1.0);
        }
        'Z' => {
            b.line(0.0, 0.0, 1.0, 0.0);
            b.line(1.0, 0.0, 0.0, 1.0);
            b.line(0.0, 1.0, 1.0, 1.0);
        }
        '%' => {
            // Render diagonal slash and two crisp hollow circles with thinner stroke so the
            // interior holes remain open and legible at 2× Retina.
            let ring_stroke = (stroke * 0.58).clamp(1.1, 1.5);
            let ring_r = (h * 0.14).clamp(1.9, 2.65);
            let slash = [GlyphPrim::Line(
                b.mx(0.92),
                b.my(0.05),
                b.mx(0.08),
                b.my(0.95),
            )];
            rasterize_prims(canvas, &slash, x, y, w, h, (stroke * 0.82).max(1.4), color);
            let rings = [
                GlyphPrim::Arc {
                    cx: x + ring_r + ring_stroke * 0.55,
                    cy: y + ring_r + ring_stroke * 0.55,
                    r: ring_r,
                    start_deg: 0.0,
                    sweep_deg: 360.0,
                },
                GlyphPrim::Arc {
                    cx: x + w - ring_r - ring_stroke * 0.55,
                    cy: y + h - ring_r - ring_stroke * 0.55,
                    r: ring_r,
                    start_deg: 0.0,
                    sweep_deg: 360.0,
                },
            ];
            rasterize_prims(canvas, &rings, x, y, w, h, ring_stroke, color);
            return;
        }
        '/' => {
            let slash = [GlyphPrim::Line(
                b.mx(0.88),
                b.my(0.06),
                b.mx(0.12),
                b.my(0.94),
            )];
            rasterize_prims(canvas, &slash, x, y, w, h, (stroke * 0.82).max(1.4), color);
            return;
        }
        '.' => {
            b.dot(0.5, 0.94, (half_stroke * 0.98).max(1.0));
        }
        ':' => {
            let r = (half_stroke * 0.85).max(0.95);
            b.dot(0.5, 0.30, r);
            b.dot(0.5, 0.78, r);
        }
        '°' => {
            let r = (w * 0.36).clamp(1.4, 2.5);
            b.push(GlyphPrim::Arc {
                cx: x + w * 0.5,
                cy: y + r + half_stroke * 0.6,
                r,
                start_deg: 0.0,
                sweep_deg: 360.0,
            });
            // Use slightly lighter ring for crisp hollow degree circle.
            rasterize_prims(
                canvas,
                b.slice(),
                x,
                y,
                w,
                h,
                (stroke * 0.68).max(1.2),
                color,
            );
            return;
        }
        '+' => {
            b.line(0.08, 0.5, 0.92, 0.5);
            b.line(0.5, 0.24, 0.5, 0.76);
        }
        '-' => {
            b.line(0.1, 0.5, 0.9, 0.5);
        }
        '—' => {
            b.line(0.0, 0.5, 1.0, 0.5);
        }
        _ => return,
    }

    rasterize_prims(canvas, b.slice(), x, y, w, h, stroke, color);
}

#[allow(clippy::too_many_arguments)]
fn rasterize_prims(
    canvas: &mut RgbaCanvas,
    prims: &[GlyphPrim],
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    stroke: f32,
    color: [u8; 4],
) {
    if prims.is_empty() {
        return;
    }
    let half_t = stroke * 0.5;
    let pad = half_t + 2.0;
    let x0 = (x - pad).floor() as i32;
    let y0 = (y - pad).floor() as i32;
    let x1 = (x + w + pad).ceil() as i32;
    let y1 = (y + h + pad).ceil() as i32;

    for py in y0..=y1 {
        for px in x0..=x1 {
            let pxf = px as f32 + 0.5;
            let pyf = py as f32 + 0.5;
            let mut min_d = f32::INFINITY;
            for prim in prims {
                let d = match *prim {
                    GlyphPrim::Line(ax, ay, bx, by) => seg_dist(pxf, pyf, ax, ay, bx, by) - half_t,
                    GlyphPrim::Arc {
                        cx,
                        cy,
                        r,
                        start_deg,
                        sweep_deg,
                    } => arc_dist(pxf, pyf, cx, cy, r, start_deg, sweep_deg) - half_t,
                    GlyphPrim::Dot { cx, cy, r } => (pxf - cx).hypot(pyf - cy) - r,
                };
                if d < min_d {
                    min_d = d;
                }
            }
            let cov = (0.5 - min_d).clamp(0.0, 1.0);
            if cov > 0.0 {
                canvas.blend(px, py, color, cov);
            }
        }
    }
}

fn seg_dist(px: f32, py: f32, x0: f32, y0: f32, x1: f32, y1: f32) -> f32 {
    let vx = x1 - x0;
    let vy = y1 - y0;
    let len_sq = vx * vx + vy * vy;
    let t = if len_sq <= 1e-5 {
        0.0
    } else {
        (((px - x0) * vx + (py - y0) * vy) / len_sq).clamp(0.0, 1.0)
    };
    (px - (x0 + vx * t)).hypot(py - (y0 + vy * t))
}

fn arc_dist(
    px: f32,
    py: f32,
    cx: f32,
    cy: f32,
    radius: f32,
    start_deg: f32,
    sweep_deg: f32,
) -> f32 {
    let dx = px - cx;
    let dy = py - cy;
    let dist_ring = (dx.hypot(dy) - radius).abs();
    if sweep_deg >= 359.5 {
        return dist_ring;
    }
    if !start_deg.is_finite() || !sweep_deg.is_finite() {
        return dist_ring;
    }
    let ang = (dy.atan2(dx).to_degrees() - start_deg).rem_euclid(360.0);
    if ang <= sweep_deg {
        return dist_ring;
    }
    let sr = start_deg.to_radians();
    let er = (start_deg + sweep_deg).to_radians();
    let d0 = (px - (cx + radius * sr.cos())).hypot(py - (cy + radius * sr.sin()));
    let d1 = (px - (cx + radius * er.cos())).hypot(py - (cy + radius * er.sin()));
    d0.min(d1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netline_lowercase_s_and_b_align_metrics_and_baseline() {
        // Non-NetLine presets keep uppercase metrics for 's'/'b' while NetLine narrows them.
        assert_ne!(
            FontPreset::NetLine.char_metrics('s'),
            FontPreset::NetLine.char_metrics('S')
        );
        assert_eq!(
            FontPreset::Label.char_metrics('s'),
            FontPreset::Label.char_metrics('S')
        );
        assert_eq!(
            FontPreset::Value.char_metrics('b'),
            FontPreset::Value.char_metrics('B')
        );

        // Render lowercase 's' in NetLine and verify ink reaches the bottom baseline row.
        let mut canvas = RgbaCanvas::new(16, 24);
        let top_y = 4.0_f32;
        let h = FontPreset::NetLine.cap_height();
        draw_text(
            &mut canvas,
            "s",
            2.0,
            top_y,
            FontPreset::NetLine,
            [255, 255, 255, 255],
        );
        let baseline_y = (top_y + h - 1.0) as usize;
        let row_has_ink = (0..canvas.w as usize).any(|x| {
            let idx = (baseline_y * canvas.w as usize + x) * 4 + 3;
            canvas.pixels[idx] > 64
        });
        assert!(
            row_has_ink,
            "lowercase 's' must touch baseline y={baseline_y}"
        );

        // Non-NetLine 's' renders identically to uppercase 'S'.
        let mut c_lower = RgbaCanvas::new(16, 24);
        let mut c_upper = RgbaCanvas::new(16, 24);
        draw_text(
            &mut c_lower,
            "s",
            2.0,
            4.0,
            FontPreset::Label,
            [255, 255, 255, 255],
        );
        draw_text(
            &mut c_upper,
            "S",
            2.0,
            4.0,
            FontPreset::Label,
            [255, 255, 255, 255],
        );
        assert_eq!(c_lower.pixels, c_upper.pixels);
    }

    #[test]
    fn netline_cap_height_stroke_and_glyphs_render_cleanly() {
        let h = FontPreset::NetLine.cap_height();
        let stroke = FontPreset::NetLine.stroke();
        assert!((15.5..=16.0).contains(&h), "unexpected cap_height {h}");
        assert!(
            stroke >= 2.0,
            "expected bolder NetLine stroke, got {stroke}"
        );

        // Ensure lowercase 'b' touches the baseline and arrows stay inside their 9×12 box.
        let mut canvas = RgbaCanvas::new(16, 24);
        let top_y = 4.0_f32;
        draw_text(
            &mut canvas,
            "b",
            2.0,
            top_y,
            FontPreset::NetLine,
            [255, 255, 255, 255],
        );
        let baseline_y = (top_y + h - 1.0) as usize;
        let b_has_baseline = (0..canvas.w as usize).any(|x| {
            let idx = (baseline_y * canvas.w as usize + x) * 4 + 3;
            canvas.pixels[idx] > 64
        });
        assert!(
            b_has_baseline,
            "lowercase 'b' must touch baseline y={baseline_y}"
        );

        let mut down = RgbaCanvas::new(12, 16);
        let mut up = RgbaCanvas::new(12, 16);
        draw_arrow_down(&mut down, 1.0, 2.0, [52, 211, 153, 255]);
        draw_arrow_up(&mut up, 1.0, 2.0, [244, 114, 182, 255]);
        assert_ne!(down.pixels, up.pixels);
        let down_solid = down
            .pixels
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|p| p[3] >= 200)
            .count();
        let up_solid = up
            .pixels
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|p| p[3] >= 200)
            .count();
        assert!(down_solid >= 16, "down arrow too thin ({down_solid} px)");
        assert!(up_solid >= 16, "up arrow too thin ({up_solid} px)");
    }
}
