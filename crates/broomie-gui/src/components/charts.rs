//! GPU-rendered charts: Health Ring 2.0 (`render_health_ring`), interactive `LineChart` &
//! `BarChart` wrappers, Compact Thermal Per-Core CPU Equalizer (`render_cpu_core_equalizer`),
//! and Interactive Squarified Treemap.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;

use broomie_core::Language;
use broomie_core::analyzer::{
    CollectorBasket, DiskColorMode, DiskSizeBasis, DiskTreeNode, FileAgeBucket, FileVisualCategory,
    NestedTreemapRect, NodeProvenanceFlags, SunburstArc, TreemapRect, classify_file_age_bucket,
    classify_file_visual_category,
};
use broomie_core::monitor::{HealthGrade, SystemHealthScore};
use broomie_i18n::{tr, tr_fmt};
use chrono::Utc;
use rune::{Align, Color, El, LineCap, Shape, Tx, canvas_with, col, el, row, spacer, text};
use rune_kit::{
    BarChart, Button, ButtonVariant, ControlSize, HoverCard, LineChart, MenuItem, Placement,
    RollingText, ScrollBar, context_menu, glyphs,
};

use crate::state::{GuiAction, GuiUiEphemeral, TreemapContextMenuState, format_bytes_localized};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

fn grade_text(lang: Language, grade: HealthGrade) -> &'static str {
    match grade {
        HealthGrade::Healthy => tr(lang, "gui.dash.health_grade_healthy"),
        HealthGrade::Fair => tr(lang, "gui.dash.health_grade_fair"),
        HealthGrade::Warning => tr(lang, "gui.dash.health_grade_warning"),
        HealthGrade::Critical => tr(lang, "gui.dash.health_grade_critical"),
    }
}

/// Renders Health Ring 2.0: a 0–100 radial gauge with a multi-stop gradient progress ring, subtle
/// radial ambient glow (disabled on `HighContrast`), and `RollingText` center score (honoring
/// `reduced_motion`) with localized grade labels.
pub fn render_health_ring_localized(
    theme: &BroomieTheme,
    lang: Language,
    health: Option<&SystemHealthScore>,
    reduced_motion: bool,
) -> El {
    let k = &theme.kit;
    let score = health.map(|h| h.score).unwrap_or(0);
    let grade_label = health
        .map(|h| grade_text(lang, h.grade))
        .unwrap_or_else(|| tr(lang, "gui.charts.pending"));
    let color = health
        .map(|h| theme.health_color(h.grade))
        .unwrap_or(k.c.text_faint);
    let high_contrast = theme.is_high_contrast();
    let dark = theme.dark;
    let track = k.c.layer_03;
    let tick_color = k.c.border_muted;
    let fraction = (score as f32 / 100.0).clamp(0.0, 1.0);

    // Gradient endpoints along the arc: subtle harmonious lead -> grade color -> luminous tip.
    let lead_color = if high_contrast {
        color
    } else {
        color.mix(k.c.bg_accent, if dark { 0.30 } else { 0.22 })
    };
    let tip_color = if high_contrast {
        color
    } else {
        color.mix(Color::WHITE, if dark { 0.28 } else { 0.14 })
    };

    let ring = canvas_with(move |size: [f32; 2], _scale: f32| {
        let cx = size[0] * 0.5;
        let cy = size[1] * 0.5;
        let radius = (size[0].min(size[1]) * 0.5 - 10.0).max(14.0);
        let start = -std::f32::consts::FRAC_PI_2;
        let steps = 64usize;

        let mut bg_pts = Vec::with_capacity(steps + 1);
        for i in 0..=steps {
            let angle = start + (i as f32 / steps as f32) * std::f32::consts::TAU;
            bg_pts.push([cx + radius * angle.cos(), cy + radius * angle.sin()]);
        }

        let mut shape = Shape::new().stroke_with(bg_pts, true, 9.0, LineCap::Round, track);

        // Subtle quadrant ticks inside the track for instrument precision.
        for q in 0..4 {
            let angle = start + (q as f32 / 4.0) * std::f32::consts::TAU;
            let inner = radius - 6.5;
            let outer = radius - 2.5;
            shape = shape.stroke_with(
                vec![
                    [cx + inner * angle.cos(), cy + inner * angle.sin()],
                    [cx + outer * angle.cos(), cy + outer * angle.sin()],
                ],
                false,
                1.4,
                LineCap::Round,
                tick_color,
            );
        }

        if fraction > 0.005 {
            if high_contrast {
                let active_steps = ((steps as f32 * fraction).ceil() as usize).max(2);
                let mut fg_pts = Vec::with_capacity(active_steps + 1);
                for i in 0..=active_steps {
                    let t = i as f32 / active_steps as f32;
                    let angle = start + t * fraction * std::f32::consts::TAU;
                    fg_pts.push([cx + radius * angle.cos(), cy + radius * angle.sin()]);
                }
                shape = shape.stroke_with(fg_pts, false, 9.0, LineCap::Round, color);
            } else {
                // Multi-segment color-interpolated gradient arc for silky GPU ring depth.
                let segments = ((36.0 * fraction).ceil() as usize).max(4);
                let sweep = fraction * std::f32::consts::TAU;
                for seg in 0..segments {
                    let t0 = seg as f32 / segments as f32;
                    let t1 = (seg + 1) as f32 / segments as f32;
                    let tm = (t0 + t1) * 0.5;
                    let seg_color = if tm < 0.5 {
                        lead_color.mix(color, tm * 2.0)
                    } else {
                        color.mix(tip_color, (tm - 0.5) * 2.0)
                    };
                    let a0 = start + t0 * sweep;
                    let am = start + tm * sweep;
                    let a1 = start + t1 * sweep;
                    shape = shape.stroke_with(
                        vec![
                            [cx + radius * a0.cos(), cy + radius * a0.sin()],
                            [cx + radius * am.cos(), cy + radius * am.sin()],
                            [cx + radius * a1.cos(), cy + radius * a1.sin()],
                        ],
                        false,
                        9.0,
                        LineCap::Round,
                        seg_color,
                    );
                }
                // Crisp luminous highlight bead at the arc tip.
                let end_angle = start + sweep;
                let ex = cx + radius * end_angle.cos();
                let ey = cy + radius * end_angle.sin();
                shape = shape.line([ex, ey], [ex + 0.01, ey], 5.0, LineCap::Round, tip_color);
            }
        }
        shape
    })
    .size(128.0, 128.0);

    let score_display = RollingText::new("health-ring-score", format!("{score}"))
        .font(theme.ty_display)
        .color(color)
        .duration(0.45)
        .reduced_motion(reduced_motion)
        .build(k);

    let score_str = score.to_string();
    let a11y_label = tr_fmt(
        lang,
        "gui.charts.health_score_100",
        &[("score", &score_str), ("grade_label", grade_label)],
    );
    let mut container = el()
        .key("health-radial-gauge")
        .role("img")
        .label(a11y_label)
        .size(128.0, 128.0)
        .radius(64.0);

    if theme.allows_glass() && health.is_some() {
        let glow = color.alpha(if dark { 0.16 } else { 0.10 });
        container = container.radial_gradient(
            [0.5, 0.5],
            64.0,
            [
                (0.0, glow),
                (0.62, glow.alpha(glow.a * 0.35)),
                (1.0, glow.alpha(0.0)),
            ],
        );
    }

    container.child(ring.absolute(0.0, 0.0)).child(
        col()
            .absolute(0.0, 0.0)
            .w(128.0)
            .h(128.0)
            .center()
            .gap(1.0)
            .child(score_display)
            .child(
                text(grade_label)
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            ),
    )
}

/// Renders Health Ring 2.0 using localized grade labels.
pub fn render_health_ring(
    theme: &BroomieTheme,
    lang: Language,
    health: Option<&SystemHealthScore>,
    reduced_motion: bool,
) -> El {
    render_health_ring_localized(theme, lang, health, reduced_motion)
}

/// Backward-compatible alias delegating to [`render_health_ring`] (`reduced_motion = false`).
pub fn health_radial_gauge(
    theme: &BroomieTheme,
    lang: Language,
    health: Option<&SystemHealthScore>,
) -> El {
    render_health_ring(theme, lang, health, false)
}

fn evenly_spaced_time_labels(max_len: usize) -> Vec<String> {
    if max_len == 0 {
        return Vec::new();
    }
    if max_len == 1 {
        return vec!["Now".to_string()];
    }
    let stride = max_len.div_ceil(12).max(1);
    let visible: Vec<usize> = (0..max_len).filter(|i| i % stride == 0).collect();
    let vlen = visible.len();
    let mut show = vec![false; max_len];
    if max_len == 2 {
        show[0] = true;
        show[1] = true;
    } else if max_len <= 4 {
        show[0] = true;
        show[max_len - 1] = true;
    } else if max_len <= 6 {
        show[0] = true;
        show[(max_len - 1) / 2] = true;
        show[max_len - 1] = true;
    } else if max_len <= 8 {
        show[0] = true;
        show[(max_len - 1) / 3] = true;
        show[(2 * (max_len - 1)) / 3] = true;
        show[max_len - 1] = true;
    } else if vlen >= 5 {
        for q in 0..=4 {
            let v_idx = ((q * (vlen - 1)) + 2) / 4;
            if let Some(&idx) = visible.get(v_idx) {
                show[idx] = true;
            }
        }
        show[max_len - 1] = true;
    } else {
        for &idx in &visible {
            show[idx] = true;
        }
        show[max_len - 1] = true;
    }

    (0..max_len)
        .map(|i| {
            if !show[i] {
                String::new()
            } else if i + 1 == max_len {
                "Now".to_string()
            } else {
                format!("-{}s", (max_len - 1 - i) * 2)
            }
        })
        .collect()
}

fn build_line_chart_base(
    key: &str,
    label: &str,
    series: &[(&str, &VecDeque<f32>, Color)],
    height: f32,
    range: Option<(f32, f32)>,
    x_labels: Option<Vec<String>>,
    unit_suffix: &'static str,
) -> LineChart {
    let mut chart = LineChart::new(key)
        .label(label)
        .height(height)
        .format(move |v| format!("{v:.1}{unit_suffix}"));
    if let Some((lo, hi)) = range {
        chart = chart.range(lo, hi);
    }
    if let Some(labels) = x_labels {
        chart = chart.labels(labels);
    } else {
        let max_len = series.iter().map(|(_, q, _)| q.len()).max().unwrap_or(0);
        if max_len > 0 {
            chart = chart.labels(evenly_spaced_time_labels(max_len));
        }
    }
    for (name, deque, color) in series {
        let values: Vec<f32> = if deque.is_empty() {
            vec![0.0]
        } else {
            let mut out = Vec::with_capacity(deque.len());
            let (front, back) = deque.as_slices();
            out.extend_from_slice(front);
            out.extend_from_slice(back);
            out
        };
        chart = chart.series_colored(*name, values, *color);
    }
    chart
}

/// Renders a live `rune_kit::LineChart` over bounded history samples.
pub fn sparkline_chart(
    theme: &BroomieTheme,
    key: &str,
    label: &str,
    series: &[(&str, &VecDeque<f32>, Color)],
    height: f32,
    range: Option<(f32, f32)>,
    unit_suffix: &'static str,
) -> El {
    build_line_chart_base(key, label, series, height, range, None, unit_suffix).build(&theme.kit)
}

/// Renders an interactive `rune_kit::LineChart` with live crosshair hover readout
/// (`.hovered(...)` + `.on_hover(...)`) for telemetry and dashboard charts.
#[allow(clippy::too_many_arguments)]
pub fn interactive_sparkline_chart<S: 'static>(
    theme: &BroomieTheme,
    key: &str,
    label: &str,
    series: &[(&str, &VecDeque<f32>, Color)],
    height: f32,
    range: Option<(f32, f32)>,
    x_labels: Option<Vec<String>>,
    unit_suffix: &'static str,
    hovered: Option<usize>,
    on_hover: impl Fn(&mut S, Option<usize>) + 'static,
) -> El {
    build_line_chart_base(key, label, series, height, range, x_labels, unit_suffix)
        .hovered(hovered)
        .on_hover(on_hover)
        .build(&theme.kit)
}

/// Ergonomic wrapper over [`rune_kit::BarChart`] for Space Reclaimed Analytics, Large File
/// Distribution Histograms, and Top Disk Writers / Junk Radar charts.
pub struct BroomieBarChart {
    inner: BarChart,
    has_custom_color: bool,
}

impl BroomieBarChart {
    pub fn new(key: impl Into<String>) -> Self {
        Self {
            inner: BarChart::new(key),
            has_custom_color: false,
        }
    }

    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.inner = self.inner.label(label);
        self
    }

    pub fn bar(mut self, name: impl Into<String>, value: f32) -> Self {
        self.inner = self.inner.bar(name, value);
        self
    }

    pub fn bars<I: IntoIterator<Item = (T, f32)>, T: Into<String>>(mut self, bars: I) -> Self {
        self.inner = self.inner.bars(bars);
        self
    }

    pub fn horizontal(mut self) -> Self {
        self.inner = self.inner.horizontal();
        self
    }

    pub fn range(mut self, lo: f32, hi: f32) -> Self {
        self.inner = self.inner.range(lo, hi);
        self
    }

    pub fn height(mut self, height: f32) -> Self {
        self.inner = self.inner.height(height);
        self
    }

    pub fn color(mut self, color: Color) -> Self {
        self.has_custom_color = true;
        self.inner = self.inner.color(color);
        self
    }

    pub fn format(mut self, f: impl Fn(f32) -> String + 'static) -> Self {
        self.inner = self.inner.format(f);
        self
    }

    pub fn hovered(mut self, idx: Option<usize>) -> Self {
        self.inner = self.inner.hovered(idx);
        self
    }

    pub fn on_hover<S: 'static>(mut self, f: impl Fn(&mut S, Option<usize>) + 'static) -> Self {
        self.inner = self.inner.on_hover(f);
        self
    }

    pub fn build(self, theme: &BroomieTheme) -> El {
        let chart = if self.has_custom_color {
            self.inner
        } else {
            self.inner.color(theme.chart_palette[0])
        };
        el().w_full().min_w(0.0).child(chart.build(&theme.kit))
    }
}

/// Convenience helper rendering a static vertical or horizontal [`rune_kit::BarChart`].
#[allow(clippy::too_many_arguments)]
pub fn bar_chart(
    theme: &BroomieTheme,
    key: &str,
    label: &str,
    bars: &[(String, f32)],
    horizontal: bool,
    height: f32,
    color: Option<Color>,
    format: impl Fn(f32) -> String + 'static,
) -> El {
    let mut chart = BroomieBarChart::new(key)
        .label(label)
        .bars(bars.iter().cloned())
        .height(height)
        .format(format);
    if horizontal {
        chart = chart.horizontal();
    }
    if let Some(c) = color {
        chart = chart.color(c);
    }
    chart.build(theme)
}

/// Convenience helper rendering an interactive [`rune_kit::BarChart`] with hover readout.
#[allow(clippy::too_many_arguments)]
pub fn interactive_bar_chart<S: 'static>(
    theme: &BroomieTheme,
    key: &str,
    label: &str,
    bars: &[(String, f32)],
    horizontal: bool,
    height: f32,
    color: Option<Color>,
    hovered: Option<usize>,
    format: impl Fn(f32) -> String + 'static,
    on_hover: impl Fn(&mut S, Option<usize>) + 'static,
) -> El {
    let mut chart = BroomieBarChart::new(key)
        .label(label)
        .bars(bars.iter().cloned())
        .height(height)
        .format(format)
        .hovered(hovered)
        .on_hover(on_hover);
    if horizontal {
        chart = chart.horizontal();
    }
    if let Some(c) = color {
        chart = chart.color(c);
    }
    chart.build(theme)
}

/// Maps a 0–100% CPU core utilization to a semantic thermal color (green -> amber -> red).
pub fn thermal_load_color(theme: &BroomieTheme, usage_pct: f32) -> Color {
    let k = &theme.kit;
    let u = if usage_pct.is_finite() {
        usage_pct.clamp(0.0, 100.0)
    } else {
        0.0
    };
    if theme.is_high_contrast() {
        if u >= 80.0 {
            return k.c.danger.fg;
        }
        if u >= 50.0 {
            return k.c.warning.fg;
        }
        return k.c.success.fg;
    }
    if u < 50.0 {
        k.c.success.fg
    } else if u < 80.0 {
        let t = (u - 50.0) / 30.0;
        k.c.success.fg.mix(k.c.warning.fg, t)
    } else {
        let t = (u - 80.0) / 20.0;
        k.c.warning.fg.mix(k.c.danger.fg, t)
    }
}

fn build_cpu_equalizer_canvas(
    theme: &BroomieTheme,
    key: &str,
    core_usages: &[f32],
    height: f32,
    hovered_core: Option<usize>,
) -> El {
    let k = &theme.kit;
    let clamped: Vec<f32> = core_usages
        .iter()
        .map(|&v| {
            if v.is_finite() {
                v.clamp(0.0, 100.0)
            } else {
                0.0
            }
        })
        .collect();
    let colors: Vec<Color> = clamped
        .iter()
        .map(|&u| thermal_load_color(theme, u))
        .collect();
    let track_fill = if theme.is_high_contrast() {
        k.c.bg_deep
    } else {
        k.c.layer_02
    };
    let grid_line = k.c.border_muted;
    let hover_ring = k.c.text_base;
    let high_contrast = theme.is_high_contrast();

    canvas_with(move |size: [f32; 2], _scale: f32| {
        let w = size[0].max(1.0);
        let h = size[1].max(1.0);
        let mut shape = Shape::new();

        // Subtle horizontal 50% and 80% load reference lines.
        for pct in [0.50_f32, 0.80_f32] {
            let y = (1.0 - pct) * (h - 4.0) + 2.0;
            shape = shape.line([0.0, y], [w, y], 1.0, LineCap::Butt, grid_line);
        }

        let n = clamped.len();
        if n == 0 {
            return shape;
        }
        let gap = if n > 24 {
            2.0
        } else if n > 12 {
            3.0
        } else {
            4.0
        };
        let total_gaps = gap * (n.saturating_sub(1) as f32);
        let bar_w = ((w - total_gaps) / n as f32).max(2.0);
        let radius = (bar_w * 0.35).min(3.5);
        let pad_y = 2.0;
        let usable_h = (h - pad_y * 2.0).max(8.0);

        for (idx, (&usage, &bar_color)) in clamped.iter().zip(colors.iter()).enumerate() {
            let x = idx as f32 * (bar_w + gap);
            let is_hovered = hovered_core == Some(idx);

            // Recessed track column
            shape = shape.rounded_rect([x, pad_y, bar_w, usable_h], radius, track_fill);

            // Active thermal bar anchored to the bottom
            let frac = usage / 100.0;
            let fill_h = (usable_h * frac).max(if usage > 0.2 { 3.0 } else { 0.0 });
            if fill_h > 0.0 {
                let y = pad_y + usable_h - fill_h;
                let alpha = if hovered_core.is_some() && !is_hovered && !high_contrast {
                    0.55
                } else {
                    0.96
                };
                shape = shape.rounded_rect([x, y, bar_w, fill_h], radius, bar_color.alpha(alpha));
            }

            if is_hovered {
                shape = shape.line(
                    [x + bar_w * 0.5, pad_y],
                    [x + bar_w * 0.5, pad_y + 2.0],
                    bar_w.min(6.0),
                    LineCap::Round,
                    hover_ring,
                );
            }
        }
        shape
    })
    .key(format!("{key}-canvas"))
    .w_full()
    .min_w(0.0)
    .h(height.max(40.0))
}

fn cpu_equalizer_header(
    theme: &BroomieTheme,
    key: &str,
    core_usages: &[f32],
    hovered_core: Option<usize>,
) -> El {
    let k = &theme.kit;
    let n = core_usages.len();
    let finite = |v: f32| {
        if v.is_finite() {
            v.clamp(0.0, 100.0)
        } else {
            0.0
        }
    };
    let avg = if n > 0 {
        core_usages.iter().map(|&v| finite(v)).sum::<f32>() / n as f32
    } else {
        0.0
    };
    let peak = core_usages
        .iter()
        .map(|&v| finite(v))
        .fold(0.0_f32, f32::max);

    let (readout, readout_color) = if let Some(idx) = hovered_core.filter(|&i| i < n) {
        let u = finite(core_usages[idx]);
        (format!("Core {idx}: {u:.1}%"), thermal_load_color(theme, u))
    } else {
        (
            format!("{n} cores · Avg {avg:.1}% · Peak {peak:.1}%"),
            k.c.text_muted,
        )
    };

    row()
        .key(format!("{key}-readout"))
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(
            text(readout)
                .font(theme.ty_mono_num)
                .color(readout_color)
                .truncate(),
        )
        .child(spacer())
        .child(
            row()
                .gap(8.0)
                .center_y()
                .a11y_hidden()
                .child(
                    row()
                        .gap(4.0)
                        .center_y()
                        .child(el().size(6.0, 6.0).radius(3.0).fill(k.c.success.fg))
                        .child(text("<50%").font(k.ty.small).color(k.c.text_faint)),
                )
                .child(
                    row()
                        .gap(4.0)
                        .center_y()
                        .child(el().size(6.0, 6.0).radius(3.0).fill(k.c.warning.fg))
                        .child(text("50–80%").font(k.ty.small).color(k.c.text_faint)),
                )
                .child(
                    row()
                        .gap(4.0)
                        .center_y()
                        .child(el().size(6.0, 6.0).radius(3.0).fill(k.c.danger.fg))
                        .child(text("≥80%").font(k.ty.small).color(k.c.text_faint)),
                ),
        )
}

/// Renders a compact GPU-accelerated thermal per-core CPU vertical-bar equalizer (`canvas_with`),
/// replacing bulky per-core grids with a crisp iStat Menus / btop-style instrument.
pub fn render_cpu_core_equalizer(
    theme: &BroomieTheme,
    key: &str,
    core_usages: &[f32],
    height: f32,
) -> El {
    let k = &theme.kit;
    let plot_h = height.max(48.0);
    let label = format!("Per-core CPU equalizer ({} cores)", core_usages.len());

    col()
        .key(key.to_string())
        .role("img")
        .label(label)
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .child(cpu_equalizer_header(theme, key, core_usages, None))
        .child(
            el().w_full()
                .min_w(0.0)
                .h(plot_h + 12.0)
                .px(8.0)
                .py(6.0)
                .radius(k.radius.md)
                .continuous_corners()
                .fill(k.c.bg_base)
                .border(1.0, k.c.border_weak)
                .child(build_cpu_equalizer_canvas(
                    theme,
                    key,
                    core_usages,
                    plot_h,
                    None,
                )),
        )
}

/// Interactive variant of [`render_cpu_core_equalizer`] with per-core pointer hover tracking and
/// live `Core N: XX.X%` readout.
pub fn render_cpu_core_equalizer_interactive<S: 'static>(
    theme: &BroomieTheme,
    key: &str,
    core_usages: &[f32],
    height: f32,
    hovered_core: Option<usize>,
    on_hover: impl Fn(&mut S, Option<usize>) + 'static,
) -> El {
    let k = &theme.kit;
    let plot_h = height.max(48.0);
    let label = format!("Per-core CPU equalizer ({} cores)", core_usages.len());
    let on_hover = std::rc::Rc::new(on_hover);

    let mut bands = row()
        .key(format!("{key}-hit-bands"))
        .absolute(0.0, 0.0)
        .w_full()
        .h_full();
    for (idx, &usage) in core_usages.iter().enumerate() {
        let cb = std::rc::Rc::clone(&on_hover);
        bands = bands.child(
            el().key(format!("{key}-core-{idx}"))
                .role("listitem")
                .label(format!("Core {idx}: {usage:.1}%"))
                .grow(1.0)
                .min_w(0.0)
                .h_full()
                .on_hover_change(move |s: &mut S, inside: bool, _tx: &mut Tx| {
                    if inside {
                        cb(s, Some(idx));
                    }
                }),
        );
    }

    let leave_cb = std::rc::Rc::clone(&on_hover);
    let inner_plot = el()
        .w_full()
        .min_w(0.0)
        .h(plot_h)
        .child(build_cpu_equalizer_canvas(
            theme,
            key,
            core_usages,
            plot_h,
            hovered_core,
        ))
        .child(bands);
    let plot_box = el()
        .key(format!("{key}-plot-box"))
        .w_full()
        .min_w(0.0)
        .h(plot_h + 12.0)
        .px(8.0)
        .py(6.0)
        .radius(k.radius.md)
        .continuous_corners()
        .fill(k.c.bg_base)
        .border(1.0, k.c.border_weak)
        .on_hover_change(move |s: &mut S, inside: bool, _tx: &mut Tx| {
            if !inside {
                leave_cb(s, None);
            }
        })
        .child(inner_plot);

    col()
        .key(key.to_string())
        .role("group")
        .label(label)
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .child(cpu_equalizer_header(theme, key, core_usages, hovered_core))
        .child(plot_box)
}

pub(crate) fn treemap_tile_color(
    theme: &BroomieTheme,
    rect: &TreemapRect,
    idx: usize,
    max_bytes: u64,
    color_mode: DiskColorMode,
    modified_at: Option<chrono::DateTime<Utc>>,
    now: chrono::DateTime<Utc>,
) -> Color {
    let k = &theme.kit;
    let palette = theme.treemap_palette;
    match color_mode {
        DiskColorMode::ByType => {
            if rect.is_dir {
                // Give sibling directories distinct vibrant jewel tones so neighboring tiles
                // never collapse into the same flat hue.
                palette[idx % palette.len()]
            } else {
                match classify_file_visual_category(&rect.path) {
                    FileVisualCategory::Media => palette[0 % palette.len()],
                    FileVisualCategory::Archive => palette[1 % palette.len()],
                    FileVisualCategory::Code => palette[2 % palette.len()],
                    FileVisualCategory::Document => palette[3 % palette.len()],
                    FileVisualCategory::AppOrBinary => palette[4 % palette.len()],
                    FileVisualCategory::SystemOrCache => palette[6 % palette.len()],
                    FileVisualCategory::Other => palette[idx % palette.len()],
                }
            }
        }
        DiskColorMode::ByAge => match classify_file_age_bucket(modified_at, now) {
            FileAgeBucket::FreshLt30d => k.c.success.fg,
            FileAgeBucket::Recent30To180d => k.c.info.fg,
            FileAgeBucket::Aging180To365d => k.c.warning.fg,
            FileAgeBucket::StaleGt1y => k.c.danger.fg,
            FileAgeBucket::Unknown => palette[idx % palette.len()],
        },
        DiskColorMode::BySize => {
            let ratio = rect.size_bytes as f32 / max_bytes.max(1) as f32;
            if ratio >= 0.45 {
                palette[5 % palette.len()]
            } else if ratio >= 0.18 {
                palette[3 % palette.len()]
            } else if ratio >= 0.06 {
                palette[0 % palette.len()]
            } else {
                palette[idx % palette.len()]
            }
        }
    }
}

fn tile_best_ink(bg: Color) -> (Color, Color) {
    let white = Color {
        r: 1.0,
        g: 1.0,
        b: 1.0,
        a: 0.97,
    };
    let dark = Color {
        r: 0.06,
        g: 0.08,
        b: 0.12,
        a: 0.96,
    };
    let c_white = BroomieTheme::contrast_ratio(bg, white);
    let c_dark = BroomieTheme::contrast_ratio(bg, dark);
    if c_white >= c_dark {
        (
            white,
            Color {
                r: 1.0,
                g: 1.0,
                b: 1.0,
                a: 0.82,
            },
        )
    } else {
        (
            dark,
            Color {
                r: 0.06,
                g: 0.08,
                b: 0.12,
                a: 0.78,
            },
        )
    }
}

fn format_tile_age(
    lang: Language,
    modified_at: Option<chrono::DateTime<Utc>>,
    now: chrono::DateTime<Utc>,
) -> String {
    let Some(mtime) = modified_at else {
        return "—".to_string();
    };
    let days = (now - mtime).num_days().max(0);
    if days == 0 {
        tr(lang, "gui.charts.time_today").to_string()
    } else if days == 1 {
        tr(lang, "gui.charts.time_one_day_ago").to_string()
    } else {
        tr_fmt(
            lang,
            "gui.charts.time_days_ago",
            &[("days", &days.to_string())],
        )
    }
}

fn truncate_label_for_width(s: &str, avail_w: f32, avg_char_w: f32) -> String {
    if avail_w <= 0.0 || s.is_empty() {
        return String::new();
    }
    let budget = (avail_w / avg_char_w.max(1.0)).floor().max(1.0) as usize;
    let char_count = s.chars().count();
    if char_count <= budget {
        return s.to_string();
    }
    if budget <= 1 {
        return "…".to_string();
    }
    let mut out: String = s.chars().take(budget - 1).collect();
    out.push('…');
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TreemapTileTextMode {
    TwoLine,
    SideBySide,
    NameOnly,
    Hidden,
}

struct TreemapTileHeaderMetrics {
    tile_pad: f32,
    mode: TreemapTileTextMode,
    show_staged_badge: bool,
    show_prov_tag: bool,
    size_text: Option<String>,
    size_small_font: bool,
    header_bottom: f32,
}

fn compute_treemap_tile_header_metrics(
    lang: Language,
    tile_w: f32,
    tile_h: f32,
    size_bytes: u64,
    pct: f64,
    is_staged: bool,
    prov_tag: Option<&str>,
) -> TreemapTileHeaderMetrics {
    let short_size = format_bytes_localized(lang, size_bytes);
    let full_size = format!("{short_size} ({pct:.0}%)");
    let short_chars = short_size.chars().count() as f32;
    let full_chars = full_size.chars().count() as f32;

    let show_staged_badge = is_staged && tile_w >= 110.0 && tile_h >= 52.0;
    let head_h = if show_staged_badge { 16.0 } else { 12.0 };
    let two_line_pad = if tile_w >= 88.0 && tile_h >= 52.0 {
        7.0
    } else {
        4.0
    };
    let min_two_line_mono_h = two_line_pad * 2.0 + head_h + 2.0 + 18.0;
    let min_two_line_small_h = two_line_pad * 2.0 + head_h + 2.0 + 12.0;

    if tile_w >= 80.0 && tile_h >= min_two_line_small_h {
        let tile_pad = two_line_pad;
        let avail_w = (tile_w - tile_pad * 2.0 - 2.0).max(0.0);
        let can_mono_h = tile_h >= min_two_line_mono_h;

        let (size_text, size_small_font) = if can_mono_h && avail_w >= full_chars * 7.8 + 4.0 {
            (Some(full_size), false)
        } else if can_mono_h && avail_w >= short_chars * 7.8 {
            (Some(short_size), false)
        } else if avail_w >= short_chars * 6.5 {
            (Some(short_size), true)
        } else {
            (None, true)
        };

        let size_h = match (&size_text, size_small_font) {
            (None, _) => 0.0,
            (Some(_), true) => 12.0,
            (Some(_), false) => 18.0,
        };
        let header_content_h = head_h
            + if size_text.is_some() {
                2.0 + size_h
            } else {
                0.0
            };
        let header_bottom = tile_pad + header_content_h + 6.0;

        let staged_w = if show_staged_badge { 28.0 } else { 0.0 };
        let show_prov_tag = prov_tag.is_some_and(|tag| {
            let tag_w = (tag.chars().count() as f32) * 6.4 + 8.0;
            avail_w - staged_w - tag_w >= 56.0
        });

        return TreemapTileHeaderMetrics {
            tile_pad,
            mode: TreemapTileTextMode::TwoLine,
            show_staged_badge,
            show_prov_tag,
            size_text,
            size_small_font,
            header_bottom,
        };
    }

    let compact_pad = 4.0;
    let avail_w = (tile_w - compact_pad * 2.0 - 2.0).max(0.0);
    let side_size_w = short_chars * 6.6 + 6.0;
    if tile_w >= 160.0 && tile_h >= 22.0 && avail_w - side_size_w - 8.0 >= 64.0 {
        return TreemapTileHeaderMetrics {
            tile_pad: compact_pad,
            mode: TreemapTileTextMode::SideBySide,
            show_staged_badge: false,
            show_prov_tag: false,
            size_text: Some(short_size),
            size_small_font: true,
            header_bottom: compact_pad + 12.0 + 4.0,
        };
    }

    if tile_w >= 46.0 && tile_h >= 20.0 {
        return TreemapTileHeaderMetrics {
            tile_pad: compact_pad,
            mode: TreemapTileTextMode::NameOnly,
            show_staged_badge: false,
            show_prov_tag: false,
            size_text: None,
            size_small_font: true,
            header_bottom: compact_pad + 12.0 + 4.0,
        };
    }

    TreemapTileHeaderMetrics {
        tile_pad: compact_pad,
        mode: TreemapTileTextMode::Hidden,
        show_staged_badge: false,
        show_prov_tag: false,
        size_text: None,
        size_small_font: true,
        header_bottom: compact_pad,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_treemap_tile_header(
    theme: &BroomieTheme,
    tile_w: f32,
    display_name: &str,
    prov_tag: Option<&str>,
    tile_fg: Color,
    tile_sub_fg: Color,
    border_staged: Color,
    metrics: &TreemapTileHeaderMetrics,
) -> Option<El> {
    let k = &theme.kit;
    let avail_w = (tile_w - metrics.tile_pad * 2.0 - 2.0).max(0.0);
    match metrics.mode {
        TreemapTileTextMode::Hidden => None,
        TreemapTileTextMode::NameOnly => {
            let bounded = truncate_label_for_width(display_name, avail_w, 5.4);
            Some(
                text(bounded)
                    .font(k.ty.small)
                    .color(tile_fg)
                    .w_full()
                    .min_w(0.0)
                    .truncate(),
            )
        }
        TreemapTileTextMode::SideBySide => {
            let size_str = metrics.size_text.as_deref()?;
            let size_est_w = (size_str.chars().count() as f32) * 6.6 + 6.0;
            let name_w = (avail_w - size_est_w - 8.0).max(12.0);
            let bounded = truncate_label_for_width(display_name, name_w, 5.4);
            Some(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .justify_between()
                    .child(
                        text(bounded)
                            .font(k.ty.small_medium)
                            .color(tile_fg)
                            .truncate()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(text(size_str).font(k.ty.small).color(tile_sub_fg).nowrap()),
            )
        }
        TreemapTileTextMode::TwoLine => {
            let staged_w = if metrics.show_staged_badge { 28.0 } else { 0.0 };
            let prov_w = if metrics.show_prov_tag {
                prov_tag
                    .map(|t| (t.chars().count() as f32) * 6.4 + 8.0)
                    .unwrap_or(0.0)
            } else {
                0.0
            };
            let name_avail_w = (avail_w - staged_w - prov_w).max(12.0);
            let bounded_name = truncate_label_for_width(display_name, name_avail_w, 5.4);

            let mut head = row().w_full().min_w(0.0).gap(4.0).center_y().child(
                text(bounded_name)
                    .font(k.ty.small_medium)
                    .color(tile_fg)
                    .truncate()
                    .grow(1.0)
                    .shrink()
                    .min_w(0.0),
            );
            if metrics.show_prov_tag
                && let Some(tag) = prov_tag
            {
                head = head.child(text(tag).font(k.ty.small).color(tile_sub_fg).nowrap());
            }
            if metrics.show_staged_badge {
                head = head.child(
                    row()
                        .h(16.0)
                        .px(5.0)
                        .center()
                        .radius(4.0)
                        .fill(Color::BLACK.alpha(0.45))
                        .border(1.0, border_staged)
                        .child(text("✓").font(k.ty.small_medium).color(border_staged)),
                );
            }

            let mut header_col = col().w_full().min_w(0.0).gap(2.0).child(head);
            if let Some(size_str) = &metrics.size_text {
                let size_font = if metrics.size_small_font {
                    k.ty.small
                } else {
                    theme.ty_mono_num
                };
                header_col = header_col.child(
                    text(size_str)
                        .font(size_font)
                        .color(tile_sub_fg)
                        .w_full()
                        .min_w(0.0)
                        .truncate(),
                );
            }
            Some(header_col)
        }
    }
}

fn map_treemap_child_preview_rect(
    r: &TreemapRect,
    tile_w: f32,
    tile_h: f32,
    metrics: &TreemapTileHeaderMetrics,
    sub: &TreemapRect,
) -> Option<[f32; 4]> {
    if tile_w < 117.0 || tile_h < 69.0 || metrics.mode != TreemapTileTextMode::TwoLine {
        return None;
    }
    let sub_area_left = metrics.tile_pad;
    let sub_area_right = tile_w - metrics.tile_pad;
    let sub_area_w = sub_area_right - sub_area_left;
    let sub_area_top = metrics.header_bottom;
    let sub_area_bottom = tile_h - 5.0;
    let sub_area_h = sub_area_bottom - sub_area_top;
    if sub_area_w < 26.0 || sub_area_h < 18.0 {
        return None;
    }

    let orig_x0 = r.x + 4.0;
    let orig_w = (r.w - 8.0).max(1.0);
    let orig_y0 = r.y + 20.0;
    let orig_h = (r.h - 24.0).max(1.0);

    let fx0 = ((sub.x - orig_x0) / orig_w).clamp(0.0, 1.0);
    let fx1 = ((sub.x + sub.w - orig_x0) / orig_w).clamp(fx0, 1.0);
    let fy0 = ((sub.y - orig_y0) / orig_h).clamp(0.0, 1.0);
    let fy1 = ((sub.y + sub.h - orig_y0) / orig_h).clamp(fy0, 1.0);

    let rx = sub_area_left + fx0 * sub_area_w + 1.0;
    let ry = sub_area_top + fy0 * sub_area_h + 1.0;
    let rw = (fx1 - fx0) * sub_area_w - 2.0;
    let rh = (fy1 - fy0) * sub_area_h - 2.0;
    if rw >= 24.0 && rh >= 16.0 {
        Some([rx, ry, rw, rh])
    } else {
        None
    }
}

/// Renders Treemap 2.0: responsive squarified treemap with subtle diagonal tile gradients
/// (disabled in HighContrast), crisp inner borders, gold staged highlight + diagonal hatch +
/// `✓` badge, lazy `rune_kit::HoverCard` preview built **only** for the single hovered tile,
/// and right-click `context_menu` (`Stage / Unstage`, `Reveal in File Manager`, `Copy Path`).
#[allow(clippy::too_many_arguments)]
pub fn interactive_treemap_v2<S: GuiHost>(
    theme: &BroomieTheme,
    lang: Language,
    rects: &[TreemapRect],
    tile_colors_rgba: Option<&[[f32; 4]]>,
    hovered_meta: Option<(u64, Option<chrono::DateTime<Utc>>)>,
    width: f32,
    height: f32,
    hovered_path: Option<&PathBuf>,
    color_mode: DiskColorMode,
    active_node: Option<&DiskTreeNode>,
    basket: &CollectorBasket,
    ephemeral: &GuiUiEphemeral,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let high_contrast = theme.is_high_contrast();
    let allows_glass = theme.allows_glass();
    let border_staged = k.c.warning.fg;
    let hatch_color = Color {
        r: 1.0,
        g: 0.88,
        b: 0.45,
        a: if theme.dark { 0.24 } else { 0.30 },
    };

    let rects_owned = rects.to_vec();
    let staged_flags: Vec<bool> = rects
        .iter()
        .map(|r| {
            basket
                .items()
                .iter()
                .any(|item| item.path == r.path || (item.is_dir && r.path.starts_with(&item.path)))
        })
        .collect();
    let max_bytes = rects.iter().map(|r| r.size_bytes).max().unwrap_or(1).max(1);
    let now = Utc::now();

    let fallback_colors: Vec<[f32; 4]> = if tile_colors_rgba.is_none() {
        let meta_map: HashMap<PathBuf, Option<chrono::DateTime<Utc>>> = active_node
            .map(|node| {
                node.children
                    .iter()
                    .map(|c| (c.path.clone(), c.modified_at))
                    .collect()
            })
            .unwrap_or_default();
        rects
            .iter()
            .enumerate()
            .map(|(idx, r)| {
                let mtime = meta_map.get(&r.path).copied().flatten();
                let c = treemap_tile_color(theme, r, idx, max_bytes, color_mode, mtime, now);
                [c.r, c.g, c.b, c.a]
            })
            .collect()
    } else {
        Vec::new()
    };
    let resolved_colors = tile_colors_rgba.unwrap_or(&fallback_colors);

    let bg_fill = k.c.bg_base;
    let bg_canvas = canvas_with(move |_size: [f32; 2], _scale: f32| {
        let mut shape = Shape::new();
        for r in &rects_owned {
            let pad = 1.5;
            let rw = (r.w - pad * 2.0).max(2.0);
            let rh = (r.h - pad * 2.0).max(2.0);
            // Crisp dark/base gutter backing under each tile
            shape = shape.rounded_rect([r.x + pad, r.y + pad, rw, rh], 5.0, bg_fill);
        }
        shape
    })
    .key("disk-treemap-canvas")
    .w(width)
    .h(height);

    let mut container = el()
        .key("disk-treemap")
        .w(width)
        .h(height)
        .radius(k.radius.md)
        .continuous_corners()
        .clip_rounded(k.radius.md)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(bg_canvas.absolute(0.0, 0.0));

    let ctx_state = ephemeral.treemap_ctx_menu();
    let ctx_open = ctx_state.is_some();
    let total_bytes: u64 = rects.iter().map(|r| r.size_bytes).sum::<u64>().max(1);

    for (idx, r) in rects.iter().enumerate() {
        let rgba = resolved_colors
            .get(idx)
            .copied()
            .unwrap_or([0.4, 0.5, 0.7, 1.0]);
        let base_color = Color {
            r: rgba[0],
            g: rgba[1],
            b: rgba[2],
            a: rgba[3],
        };
        let is_hovered = hovered_path == Some(&r.path);
        let is_staged = staged_flags.get(idx).copied().unwrap_or(false);
        let is_staged_direct = basket.items().iter().any(|item| item.path == r.path);
        let pct = (r.size_bytes as f64 / total_bytes as f64) * 100.0;

        let display_name = if is_staged {
            format!("✓ {}", r.name)
        } else {
            r.name.clone()
        };
        let tile_label = format!(
            "{display_name} — {} ({pct:.1}%)",
            format_bytes_localized(lang, r.size_bytes)
        );

        let path_click = r.path.clone();
        let path_hover = r.path.clone();
        let path_ctx = r.path.clone();
        let tile_bytes = r.size_bytes;
        let tile_is_dir = r.is_dir;

        let (tile_fg, tile_sub_fg) = tile_best_ink(base_color);
        let top_left = base_color
            .mix(Color::WHITE, if theme.dark { 0.10 } else { 0.14 })
            .alpha(if is_hovered || is_staged { 0.96 } else { 0.86 });
        let bot_right = base_color
            .mix(Color::BLACK, if theme.dark { 0.14 } else { 0.08 })
            .alpha(if is_hovered || is_staged { 0.94 } else { 0.82 });

        let pad = 1.5;
        let tile_w = (r.w - pad * 2.0).max(4.0);
        let tile_h = (r.h - pad * 2.0).max(4.0);
        let header_metrics = compute_treemap_tile_header_metrics(
            lang,
            tile_w,
            tile_h,
            r.size_bytes,
            pct,
            is_staged,
            None,
        );

        let mut tile = col()
            .key(format!("disk-treemap-tile-{idx}"))
            .role("button")
            .label(tile_label)
            .w_full()
            .h_full()
            .items_start()
            .padding(header_metrics.tile_pad)
            .radius(5.0)
            .continuous_corners()
            .clip_rounded(5.0)
            .on_hover_change(move |s: &mut S, inside: bool, tx: &mut Tx| {
                if inside {
                    if s.gui().treemap_hovered_path.as_ref() != Some(&path_hover) {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetDiskTreemapHover(Some(path_hover.clone())),
                        );
                    }
                } else if s.gui().treemap_hovered_path.as_ref() == Some(&path_hover)
                    && !s.gui().ephemeral.is_treemap_card_hovered(&path_hover)
                {
                    dispatch(s, tx, GuiAction::SetDiskTreemapHover(None));
                }
            })
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                s.gui().ephemeral.set_treemap_ctx_menu(None);
                dispatch(s, tx, GuiAction::DrillIntoDiskPath(path_click.clone()));
            })
            .on_secondary_press(move |s: &mut S, point, tx: &mut Tx| {
                s.gui()
                    .ephemeral
                    .set_treemap_ctx_menu(Some(TreemapContextMenuState {
                        path: path_ctx.clone(),
                        size_bytes: tile_bytes,
                        is_dir: tile_is_dir,
                        point,
                    }));
                dispatch(
                    s,
                    tx,
                    GuiAction::SetDiskTreemapHover(Some(path_ctx.clone())),
                );
            });

        if high_contrast {
            tile = tile.fill(base_color).border(
                if is_staged || is_hovered { 2.0 } else { 1.0 },
                if is_staged {
                    border_staged
                } else if is_hovered {
                    k.c.text_base
                } else {
                    k.c.border_strong
                },
            );
        } else {
            tile = tile
                .fill(base_color.alpha(if is_hovered || is_staged { 0.94 } else { 0.84 }))
                .linear_gradient(135.0, [(0.0, top_left), (1.0, bot_right)]);
            if is_staged {
                tile = tile.border(2.0, border_staged);
            } else if is_hovered {
                tile = tile.border(1.5, Color::WHITE.alpha(0.88));
            } else {
                tile = tile.border(
                    1.0,
                    Color::WHITE.alpha(if theme.dark { 0.16 } else { 0.28 }),
                );
            }
        }

        if is_staged && !high_contrast && tile_w >= 16.0 && tile_h >= 16.0 {
            let hatch_w = tile_w;
            let hatch_h = tile_h;
            let hatch_overlay = canvas_with(move |_size: [f32; 2], _scale: f32| {
                let mut shape = Shape::new();
                let step = 12.0;
                let span = hatch_w + hatch_h;
                let mut d = step;
                while d < span {
                    let sx = d.min(hatch_w);
                    let sy = (d - sx).max(0.0);
                    let ex = (d - hatch_h).max(0.0).min(hatch_w);
                    let ey = d.min(hatch_h);
                    if (sx - ex).abs() > 1.0 || (sy - ey).abs() > 1.0 {
                        shape = shape.line([sx, sy], [ex, ey], 1.25, LineCap::Butt, hatch_color);
                    }
                    d += step;
                }
                shape
            })
            .absolute(0.0, 0.0)
            .w(tile_w)
            .h(tile_h)
            .a11y_hidden();
            tile = tile.child(hatch_overlay);
        }

        if let Some(header_el) = build_treemap_tile_header(
            theme,
            tile_w,
            &display_name,
            None,
            tile_fg,
            tile_sub_fg,
            border_staged,
            &header_metrics,
        ) {
            tile = tile.child(header_el);
        }

        // Lazy HoverCard: construct body & overlay ONLY for the single hovered tile (`card_open`).
        let card_open = is_hovered && !ctx_open;
        let placed_tile = if card_open {
            let (file_count, modified_at) = hovered_meta.unwrap_or_else(|| {
                active_node
                    .and_then(|node| node.children.iter().find(|c| c.path == r.path))
                    .map(|c| (c.file_count, c.modified_at))
                    .unwrap_or((if r.is_dir { 0 } else { 1 }, None))
            });
            let path_card_hover = r.path.clone();
            let path_card_stage = r.path.clone();
            let path_card_drill = r.path.clone();

            let kind_str = if r.is_dir {
                tr(lang, "gui.charts.folder")
            } else {
                tr(lang, "disk.kind_file")
            };
            let age_str = format_tile_age(lang, modified_at, now);
            let stage_btn_label = if is_staged_direct {
                tr(lang, "gui.charts.unstage")
            } else {
                tr(lang, "space_lens.stage_btn")
            };
            let drill_btn_label = tr(lang, "gui.charts.drill_in");

            let mut card_actions = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .child(
                    Button::new(stage_btn_label)
                        .variant(if is_staged_direct {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::ToggleCollectorBasketItem {
                                    path: path_card_stage.clone(),
                                    size_bytes: tile_bytes,
                                    is_dir: tile_is_dir,
                                },
                            );
                        })
                        .build(k),
                );
            if r.is_dir {
                card_actions = card_actions.child(
                    Button::new(drill_btn_label)
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            s.gui().ephemeral.set_treemap_card_hovered(None);
                            dispatch(s, tx, GuiAction::DrillIntoDiskPath(path_card_drill.clone()));
                        })
                        .build(k),
                );
            }

            let file_count_str = file_count.to_string();
            let mut hover_body = col()
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(6.0)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .center_y()
                        .child(
                            el().size(8.0, 8.0)
                                .radius(4.0)
                                .fill(base_color)
                                .a11y_hidden(),
                        )
                        .child(
                            text(&r.name)
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(text(kind_str).font(k.ty.small).color(k.c.text_muted)),
                )
                .child(
                    text(r.path.display().to_string())
                        .font(theme.ty_mono_path)
                        .color(k.c.text_muted)
                        .wrap_anywhere()
                        .w_full(),
                )
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(10.0)
                        .center_y()
                        .flex_wrap()
                        .child(
                            text(format!(
                                "{} ({pct:.1}%)",
                                format_bytes_localized(lang, r.size_bytes)
                            ))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_accent),
                        )
                        .child(
                            text(tr_fmt(
                                lang,
                                "gui.charts.files",
                                &[("file_count", &file_count_str)],
                            ))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_muted),
                        )
                        .child(text(age_str).font(k.ty.small).color(k.c.text_faint)),
                );
            if is_staged {
                hover_body = hover_body.child(
                    text(tr(lang, "gui.charts.staged_in_collector_basket"))
                        .font(k.ty.small_medium)
                        .color(border_staged),
                );
            }
            hover_body = hover_body.child(card_actions);

            let mut hc = HoverCard::new(format!("disk-treemap-hover-{idx}"))
                .trigger(tile)
                .open(true)
                .placement(Placement::Top)
                .gutter(6.0)
                .min_width(230.0)
                .max_width(320.0)
                .label(r.name.clone())
                .on_hover_tx(move |s: &mut S, over: bool, tx: &mut Tx| {
                    if over {
                        s.gui()
                            .ephemeral
                            .set_treemap_card_hovered(Some(path_card_hover.clone()));
                    } else {
                        s.gui().ephemeral.set_treemap_card_hovered(None);
                        if s.gui().treemap_hovered_path.as_ref() == Some(&path_card_hover) {
                            dispatch(s, tx, GuiAction::SetDiskTreemapHover(None));
                        }
                    }
                })
                .child(hover_body);
            if allows_glass {
                hc = hc.backdrop_blur(18.0).surface_fill(theme.surface_glass);
            }

            hc.build(k, layer)
                .absolute(r.x + pad, r.y + pad)
                .w(tile_w)
                .h(tile_h)
        } else {
            tile.absolute(r.x + pad, r.y + pad).w(tile_w).h(tile_h)
        };

        container = container.child(placed_tile);
    }

    // Right-click context menu for any treemap tile
    let ctx_point = ctx_state.as_ref().map(|c| c.point);
    let mut menu = context_menu("disk-treemap-ctx-menu", container, ctx_point)
        .label(tr(lang, "gui.charts.space_lens_actions"))
        .on_close_tx(move |s: &mut S, tx: &mut Tx| {
            s.gui().ephemeral.set_treemap_ctx_menu(None);
            dispatch(s, tx, GuiAction::SetDiskTreemapHover(None));
        });
    if allows_glass {
        menu = menu.backdrop_blur(18.0).surface_fill(theme.surface_glass);
    }

    if let Some(ctx) = ctx_state {
        let already_staged = basket.items().iter().any(|item| item.path == ctx.path);
        let stage_path = ctx.path.clone();
        let stage_bytes = ctx.size_bytes;
        let stage_is_dir = ctx.is_dir;
        let stage_label = if already_staged {
            tr(lang, "gui.charts.remove_from_collector_basket")
        } else {
            tr(lang, "gui.charts.stage_to_collector_basket")
        };
        menu = menu.item(
            MenuItem::new(stage_label)
                .key("treemap-ctx-stage")
                .checked(already_staged)
                .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                    s.gui().ephemeral.set_treemap_ctx_menu(None);
                    dispatch(
                        s,
                        tx,
                        GuiAction::ToggleCollectorBasketItem {
                            path: stage_path.clone(),
                            size_bytes: stage_bytes,
                            is_dir: stage_is_dir,
                        },
                    );
                }),
        );

        if ctx.is_dir {
            let drill_path = ctx.path.clone();
            menu = menu.item(
                MenuItem::new(tr(lang, "gui.charts.drill_into_folder"))
                    .key("treemap-ctx-drill")
                    .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                        s.gui().ephemeral.set_treemap_ctx_menu(None);
                        dispatch(s, tx, GuiAction::DrillIntoDiskPath(drill_path.clone()));
                    }),
            );
        }

        let reveal_path = ctx.path.clone();
        let copy_path = ctx.path.clone();
        menu = menu
            .separator()
            .item(
                MenuItem::new(tr(lang, "gui.charts.reveal_in_file_manager"))
                    .key("treemap-ctx-reveal")
                    .icon(&glyphs::EYE)
                    .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                        s.gui().ephemeral.set_treemap_ctx_menu(None);
                        dispatch(s, tx, GuiAction::RevealPath(reveal_path.clone()));
                    }),
            )
            .item(
                MenuItem::new(tr(lang, "dev.inspector.copy_path"))
                    .key("treemap-ctx-copy")
                    .icon(&glyphs::COPY)
                    .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                        s.gui().ephemeral.set_treemap_ctx_menu(None);
                        dispatch(s, tx, GuiAction::CopyPathToClipboard(copy_path.clone()));
                    }),
            );
    }

    menu.build(k, layer)
}

/// Localized responsive squarified treemap entry point delegating to
/// [`interactive_treemap_v2`].
#[allow(clippy::too_many_arguments)]
pub fn interactive_treemap<S: GuiHost>(
    theme: &BroomieTheme,
    lang: Language,
    rects: &[TreemapRect],
    width: f32,
    height: f32,
    hovered_path: Option<&PathBuf>,
    color_mode: DiskColorMode,
    active_node: Option<&DiskTreeNode>,
    basket: &CollectorBasket,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let mut scratch_layer = Vec::new();
    let ephemeral = GuiUiEphemeral::default();
    interactive_treemap_v2(
        theme,
        lang,
        rects,
        None,
        None,
        width,
        height,
        hovered_path,
        color_mode,
        active_node,
        basket,
        &ephemeral,
        &mut scratch_layer,
        dispatch,
    )
}

pub fn provenance_short_tag(flags: NodeProvenanceFlags) -> Option<&'static str> {
    if flags.contains(NodeProvenanceFlags::PERMISSION_DENIED) {
        Some("[Denied]")
    } else if flags.contains(NodeProvenanceFlags::FIRMLINK_TWIN) {
        Some("[Firmlink]")
    } else if flags.contains(NodeProvenanceFlags::SKIPPED_MOUNT) {
        Some("[Mount]")
    } else if flags.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER) {
        Some("[Cloud-only]")
    } else if flags.contains(NodeProvenanceFlags::REFLINK_RECLAIMABLE) {
        Some("[Reflink]")
    } else if flags.contains(NodeProvenanceFlags::SPARSE_FILE) {
        Some("[Sparse]")
    } else if flags.contains(NodeProvenanceFlags::APFS_CLONE) {
        Some("[Clone]")
    } else if flags.contains(NodeProvenanceFlags::HARDLINK_DUPLICATE) {
        Some("[Hardlink]")
    } else {
        None
    }
}

/// Renders Treemap 3.0: 2-level nested folder previews (`child_previews`), Van Wijk cushion shading
/// (`cushion_rgb_scale`), clickable `"Other"` tail tile, bidirectional hover/selection sync,
/// provenance badges, and lazy `HoverCard` + `context_menu`.
#[allow(clippy::too_many_arguments)]
pub fn interactive_treemap_v3<S: GuiHost>(
    theme: &BroomieTheme,
    lang: Language,
    nested_rects: &[NestedTreemapRect],
    tile_colors_rgba: Option<&[[f32; 4]]>,
    hovered_meta: Option<(u64, Option<chrono::DateTime<Utc>>)>,
    width: f32,
    height: f32,
    hovered_path: Option<&PathBuf>,
    selected_path: Option<&PathBuf>,
    other_expanded: bool,
    color_mode: DiskColorMode,
    basis: DiskSizeBasis,
    active_node: Option<&DiskTreeNode>,
    provenance_by_path: Option<&std::collections::BTreeMap<PathBuf, NodeProvenanceFlags>>,
    basket: &CollectorBasket,
    ephemeral: &GuiUiEphemeral,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let high_contrast = theme.is_high_contrast();
    let allows_glass = theme.allows_glass();
    let border_staged = k.c.warning.fg;
    let border_selected = k.c.bg_accent;
    let hatch_color = Color {
        r: 1.0,
        g: 0.88,
        b: 0.45,
        a: if theme.dark { 0.24 } else { 0.30 },
    };

    let rects_owned: Vec<NestedTreemapRect> = nested_rects.to_vec();
    let staged_flags: Vec<bool> = nested_rects
        .iter()
        .map(|nr| {
            !nr.is_other
                && basket.items().iter().any(|item| {
                    item.path == nr.rect.path
                        || (item.is_dir && nr.rect.path.starts_with(&item.path))
                })
        })
        .collect();
    let max_bytes = nested_rects
        .iter()
        .map(|nr| nr.rect.size_bytes)
        .max()
        .unwrap_or(1)
        .max(1);
    let now = Utc::now();

    let fallback_colors: Vec<[f32; 4]> = if tile_colors_rgba.is_none() {
        let meta_map: HashMap<PathBuf, Option<chrono::DateTime<Utc>>> = active_node
            .map(|node| {
                node.children
                    .iter()
                    .map(|c| (c.path.clone(), c.modified_at))
                    .collect()
            })
            .unwrap_or_default();
        nested_rects
            .iter()
            .enumerate()
            .map(|(idx, nr)| {
                let mtime = meta_map.get(&nr.rect.path).copied().flatten();
                let c = treemap_tile_color(theme, &nr.rect, idx, max_bytes, color_mode, mtime, now);
                [c.r, c.g, c.b, c.a]
            })
            .collect()
    } else {
        Vec::new()
    };
    let resolved_colors = tile_colors_rgba.unwrap_or(&fallback_colors);

    let total_bytes: u64 = nested_rects
        .iter()
        .map(|nr| nr.rect.size_bytes)
        .sum::<u64>()
        .max(1);

    let bg_fill = k.c.bg_base;
    let sub_border = Color::WHITE.alpha(if theme.dark { 0.20 } else { 0.32 });
    let sub_fill = Color::BLACK.alpha(if theme.dark { 0.16 } else { 0.08 });
    let tile_metrics: Vec<TreemapTileHeaderMetrics> = nested_rects
        .iter()
        .enumerate()
        .map(|(idx, nr)| {
            let r = &nr.rect;
            let pad = 1.5;
            let tile_w = (r.w - pad * 2.0).max(4.0);
            let tile_h = (r.h - pad * 2.0).max(4.0);
            let pct = (r.size_bytes as f64 / total_bytes as f64) * 100.0;
            let is_staged = staged_flags.get(idx).copied().unwrap_or(false);
            let prov_flags = provenance_by_path
                .and_then(|m| m.get(&r.path).copied())
                .unwrap_or(NodeProvenanceFlags::NONE);
            let prov_tag = provenance_short_tag(prov_flags);
            compute_treemap_tile_header_metrics(
                lang,
                tile_w,
                tile_h,
                r.size_bytes,
                pct,
                is_staged,
                prov_tag,
            )
        })
        .collect();
    let canvas_sub_rects: Vec<[f32; 4]> = nested_rects
        .iter()
        .zip(tile_metrics.iter())
        .flat_map(|(nr, metrics)| {
            let r = &nr.rect;
            let pad = 1.5;
            let tile_w = (r.w - pad * 2.0).max(4.0);
            let tile_h = (r.h - pad * 2.0).max(4.0);
            nr.child_previews.iter().take(6).filter_map(move |sub| {
                map_treemap_child_preview_rect(r, tile_w, tile_h, metrics, sub)
                    .map(|[rx, ry, rw, rh]| [r.x + pad + rx, r.y + pad + ry, rw, rh])
            })
        })
        .collect();
    let bg_canvas = canvas_with(move |_size: [f32; 2], _scale: f32| {
        let mut shape = Shape::new();
        for nr in &rects_owned {
            let r = &nr.rect;
            let pad = 1.5;
            let rw = (r.w - pad * 2.0).max(2.0);
            let rh = (r.h - pad * 2.0).max(2.0);
            shape = shape.rounded_rect([r.x + pad, r.y + pad, rw, rh], 5.0, bg_fill);
        }
        for sub_box in &canvas_sub_rects {
            shape = shape.rounded_rect(*sub_box, 3.0, sub_fill);
            shape = shape.rounded_rect([sub_box[0], sub_box[1], sub_box[2], 1.0], 0.5, sub_border);
        }
        shape
    })
    .key("disk-treemap-canvas")
    .w(width)
    .h(height);

    let mut container = el()
        .key("disk-treemap")
        .w(width)
        .h(height)
        .radius(k.radius.md)
        .continuous_corners()
        .clip_rounded(k.radius.md)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(bg_canvas.absolute(0.0, 0.0));

    let ctx_state = ephemeral.treemap_ctx_menu();
    let ctx_open = ctx_state.is_some();

    for (idx, nr) in nested_rects.iter().enumerate() {
        let r = &nr.rect;
        let rgba = resolved_colors
            .get(idx)
            .copied()
            .unwrap_or([0.4, 0.5, 0.7, 1.0]);
        let cushion = nr.cushion_rgb_scale.clamp(0.65, 1.15);
        let base_color = if high_contrast {
            Color {
                r: rgba[0],
                g: rgba[1],
                b: rgba[2],
                a: rgba[3],
            }
        } else {
            Color {
                r: (rgba[0] * cushion).clamp(0.0, 1.0),
                g: (rgba[1] * cushion).clamp(0.0, 1.0),
                b: (rgba[2] * cushion).clamp(0.0, 1.0),
                a: rgba[3],
            }
        };
        let is_hovered = hovered_path == Some(&r.path);
        let is_selected = selected_path == Some(&r.path) || (nr.is_other && other_expanded);
        let is_staged = staged_flags.get(idx).copied().unwrap_or(false);
        let is_staged_direct =
            !nr.is_other && basket.items().iter().any(|item| item.path == r.path);
        let pct = (r.size_bytes as f64 / total_bytes as f64) * 100.0;

        let prov_flags = provenance_by_path
            .and_then(|m| m.get(&r.path).copied())
            .unwrap_or(NodeProvenanceFlags::NONE);
        let prov_tag = provenance_short_tag(prov_flags);

        let display_name = if nr.is_other {
            format!("⊕ {}", r.name)
        } else if is_staged {
            format!("✓ {}", r.name)
        } else {
            r.name.clone()
        };
        let tile_label = format!(
            "{display_name} — {} ({pct:.1}%)",
            format_bytes_localized(lang, r.size_bytes)
        );

        let path_click = r.path.clone();
        let path_hover = r.path.clone();
        let path_ctx = r.path.clone();
        let tile_bytes = if prov_flags.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER) {
            0
        } else {
            r.size_bytes
        };
        let tile_is_dir = r.is_dir;
        let is_other = nr.is_other;

        let (tile_fg, tile_sub_fg) = tile_best_ink(base_color);
        let top_left = base_color
            .mix(Color::WHITE, if theme.dark { 0.14 } else { 0.18 })
            .alpha(if is_hovered || is_staged || is_selected {
                0.96
            } else {
                0.88
            });
        let bot_right = base_color
            .mix(Color::BLACK, if theme.dark { 0.18 } else { 0.12 })
            .alpha(if is_hovered || is_staged || is_selected {
                0.94
            } else {
                0.84
            });

        let pad = 1.5;
        let tile_w = (r.w - pad * 2.0).max(4.0);
        let tile_h = (r.h - pad * 2.0).max(4.0);
        let header_metrics = &tile_metrics[idx];

        let mut tile = col()
            .key(format!("disk-treemap-tile-{idx}"))
            .role("button")
            .label(tile_label)
            .w_full()
            .h_full()
            .items_start()
            .padding(header_metrics.tile_pad)
            .radius(5.0)
            .continuous_corners()
            .clip_rounded(5.0)
            .on_hover_change(move |s: &mut S, inside: bool, tx: &mut Tx| {
                if is_other {
                    return;
                }
                if inside {
                    if s.gui().treemap_hovered_path.as_ref() != Some(&path_hover) {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetDiskTreemapHover(Some(path_hover.clone())),
                        );
                    }
                } else if s.gui().treemap_hovered_path.as_ref() == Some(&path_hover)
                    && !s.gui().ephemeral.is_treemap_card_hovered(&path_hover)
                {
                    dispatch(s, tx, GuiAction::SetDiskTreemapHover(None));
                }
            })
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                s.gui().ephemeral.set_treemap_ctx_menu(None);
                if is_other {
                    dispatch(s, tx, GuiAction::ToggleDiskTreemapOtherExpanded);
                } else if tile_is_dir {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetDiskSelectedPath(Some(path_click.clone())),
                    );
                    dispatch(s, tx, GuiAction::DrillIntoDiskPath(path_click.clone()));
                } else {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetDiskSelectedPath(Some(path_click.clone())),
                    );
                }
            })
            .on_secondary_press(move |s: &mut S, point, tx: &mut Tx| {
                if is_other {
                    return;
                }
                s.gui()
                    .ephemeral
                    .set_treemap_ctx_menu(Some(TreemapContextMenuState {
                        path: path_ctx.clone(),
                        size_bytes: tile_bytes,
                        is_dir: tile_is_dir,
                        point,
                    }));
                dispatch(
                    s,
                    tx,
                    GuiAction::SetDiskTreemapHover(Some(path_ctx.clone())),
                );
            });

        if high_contrast {
            tile = tile.fill(base_color).border(
                if is_staged || is_hovered || is_selected {
                    2.0
                } else {
                    1.0
                },
                if is_staged {
                    border_staged
                } else if is_selected {
                    border_selected
                } else if is_hovered {
                    k.c.text_base
                } else {
                    k.c.border_strong
                },
            );
        } else {
            tile = tile
                .fill(base_color.alpha(if is_hovered || is_staged || is_selected {
                    0.94
                } else {
                    0.86
                }))
                .linear_gradient(140.0, [(0.0, top_left), (1.0, bot_right)]);
            if is_staged {
                tile = tile.border(2.0, border_staged);
            } else if is_selected {
                tile = tile.border(2.0, border_selected);
            } else if is_hovered {
                tile = tile.border(1.5, Color::WHITE.alpha(0.88));
            } else {
                tile = tile.border(
                    1.0,
                    Color::WHITE.alpha(if theme.dark { 0.16 } else { 0.28 }),
                );
            }
        }

        if is_staged && !high_contrast && tile_w >= 16.0 && tile_h >= 16.0 {
            let hatch_w = tile_w;
            let hatch_h = tile_h;
            let hatch_overlay = canvas_with(move |_size: [f32; 2], _scale: f32| {
                let mut shape = Shape::new();
                let step = 12.0;
                let span = hatch_w + hatch_h;
                let mut d = step;
                while d < span {
                    let sx = d.min(hatch_w);
                    let sy = (d - sx).max(0.0);
                    let ex = (d - hatch_h).max(0.0).min(hatch_w);
                    let ey = d.min(hatch_h);
                    if (sx - ex).abs() > 1.0 || (sy - ey).abs() > 1.0 {
                        shape = shape.line([sx, sy], [ex, ey], 1.25, LineCap::Butt, hatch_color);
                    }
                    d += step;
                }
                shape
            })
            .absolute(0.0, 0.0)
            .w(tile_w)
            .h(tile_h)
            .a11y_hidden();
            tile = tile.child(hatch_overlay);
        }

        // Render 2-level nested folder preview overlay strictly below parent header (`header_bottom`)
        if !nr.child_previews.is_empty() {
            for (sidx, sub) in nr.child_previews.iter().take(6).enumerate() {
                if let Some([rx, ry, rw, rh]) =
                    map_treemap_child_preview_rect(r, tile_w, tile_h, header_metrics, sub)
                {
                    let mut sub_badge = el()
                        .key(format!("disk-treemap-sub-{idx}-{sidx}"))
                        .w(rw)
                        .h(rh)
                        .px(4.0)
                        .py(if rh >= 20.0 { 2.0 } else { 1.0 })
                        .radius(3.0)
                        .clip_rounded(3.0)
                        .fill(Color::BLACK.alpha(if theme.dark { 0.24 } else { 0.14 }))
                        .border(1.0, Color::WHITE.alpha(0.18))
                        .a11y_hidden();
                    if rw >= 34.0 && rh >= 16.0 {
                        let bounded_sub = truncate_label_for_width(&sub.name, rw - 8.0, 5.4);
                        sub_badge = sub_badge.child(
                            text(bounded_sub)
                                .font(k.ty.small)
                                .color(tile_fg)
                                .w_full()
                                .min_w(0.0)
                                .truncate(),
                        );
                    }
                    tile = tile.child(sub_badge.absolute(rx, ry));
                }
            }
        }

        if let Some(header_el) = build_treemap_tile_header(
            theme,
            tile_w,
            &display_name,
            prov_tag,
            tile_fg,
            tile_sub_fg,
            border_staged,
            header_metrics,
        ) {
            tile = tile.child(header_el);
        }

        let card_open = is_hovered && !ctx_open && !nr.is_other;
        let placed_tile = if card_open {
            let (file_count, modified_at) = hovered_meta.unwrap_or_else(|| {
                active_node
                    .and_then(|node| node.children.iter().find(|c| c.path == r.path))
                    .map(|c| (c.file_count, c.modified_at))
                    .unwrap_or((if r.is_dir { 0 } else { 1 }, None))
            });
            let path_card_hover = r.path.clone();
            let path_card_stage = r.path.clone();
            let path_card_drill = r.path.clone();

            let kind_str = if r.is_dir {
                tr(lang, "gui.charts.folder")
            } else {
                tr(lang, "disk.kind_file")
            };
            let age_str = format_tile_age(lang, modified_at, now);
            let stage_btn_label = if is_staged_direct {
                tr(lang, "gui.charts.unstage")
            } else {
                tr(lang, "space_lens.stage_btn")
            };
            let drill_btn_label = tr(lang, "gui.charts.drill_in");

            let mut card_actions = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .child(
                    Button::new(stage_btn_label)
                        .variant(if is_staged_direct {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::ToggleCollectorBasketItem {
                                    path: path_card_stage.clone(),
                                    size_bytes: tile_bytes,
                                    is_dir: tile_is_dir,
                                },
                            );
                        })
                        .build(k),
                );
            if r.is_dir {
                card_actions = card_actions.child(
                    Button::new(drill_btn_label)
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            s.gui().ephemeral.set_treemap_card_hovered(None);
                            dispatch(s, tx, GuiAction::DrillIntoDiskPath(path_card_drill.clone()));
                        })
                        .build(k),
                );
            }

            let file_count_str = file_count.to_string();
            let basis_label = match basis {
                DiskSizeBasis::Allocated => tr(lang, "space_lens.basis_allocated"),
                DiskSizeBasis::Apparent => tr(lang, "space_lens.basis_apparent"),
            };
            let mut hover_body = col()
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(6.0)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .center_y()
                        .child(
                            el().size(8.0, 8.0)
                                .radius(4.0)
                                .fill(base_color)
                                .a11y_hidden(),
                        )
                        .child(
                            text(&r.name)
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(text(kind_str).font(k.ty.small).color(k.c.text_muted)),
                )
                .child(
                    text(r.path.display().to_string())
                        .font(theme.ty_mono_path)
                        .color(k.c.text_muted)
                        .wrap_anywhere()
                        .w_full(),
                )
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(10.0)
                        .center_y()
                        .flex_wrap()
                        .child(
                            text(format!(
                                "{} ({pct:.1}%) • {basis_label}",
                                format_bytes_localized(lang, r.size_bytes)
                            ))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_accent),
                        )
                        .child(
                            text(tr_fmt(
                                lang,
                                "gui.charts.files",
                                &[("file_count", &file_count_str)],
                            ))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_muted),
                        )
                        .child(text(age_str).font(k.ty.small).color(k.c.text_faint)),
                );
            if let Some(tag) = prov_tag {
                let tag_color = if prov_flags.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER) {
                    k.c.info.fg
                } else {
                    k.c.warning.fg
                };
                hover_body = hover_body.child(text(tag).font(k.ty.small_medium).color(tag_color));
            }
            if is_staged {
                hover_body = hover_body.child(
                    text(tr(lang, "gui.charts.staged_in_collector_basket"))
                        .font(k.ty.small_medium)
                        .color(border_staged),
                );
            }
            hover_body = hover_body.child(card_actions);

            let mut hc = HoverCard::new(format!("disk-treemap-hover-{idx}"))
                .trigger(tile)
                .open(true)
                .placement(Placement::Top)
                .gutter(6.0)
                .min_width(230.0)
                .max_width(320.0)
                .label(r.name.clone())
                .on_hover_tx(move |s: &mut S, over: bool, tx: &mut Tx| {
                    if over {
                        s.gui()
                            .ephemeral
                            .set_treemap_card_hovered(Some(path_card_hover.clone()));
                    } else {
                        s.gui().ephemeral.set_treemap_card_hovered(None);
                        if s.gui().treemap_hovered_path.as_ref() == Some(&path_card_hover) {
                            dispatch(s, tx, GuiAction::SetDiskTreemapHover(None));
                        }
                    }
                })
                .child(hover_body);
            if allows_glass {
                hc = hc.backdrop_blur(18.0).surface_fill(theme.surface_glass);
            }

            hc.build(k, layer)
                .absolute(r.x + pad, r.y + pad)
                .w(tile_w)
                .h(tile_h)
        } else {
            tile.absolute(r.x + pad, r.y + pad).w(tile_w).h(tile_h)
        };

        container = container.child(placed_tile);
    }

    let ctx_point = ctx_state.as_ref().map(|c| c.point);
    let mut menu = context_menu("disk-treemap-ctx-menu", container, ctx_point)
        .label(tr(lang, "gui.charts.space_lens_actions"))
        .on_close_tx(move |s: &mut S, tx: &mut Tx| {
            s.gui().ephemeral.set_treemap_ctx_menu(None);
            dispatch(s, tx, GuiAction::SetDiskTreemapHover(None));
        });
    if allows_glass {
        menu = menu.backdrop_blur(18.0).surface_fill(theme.surface_glass);
    }

    if let Some(ctx) = ctx_state {
        let already_staged = basket.items().iter().any(|item| item.path == ctx.path);
        let stage_path = ctx.path.clone();
        let stage_bytes = ctx.size_bytes;
        let stage_is_dir = ctx.is_dir;
        let stage_label = if already_staged {
            tr(lang, "gui.charts.remove_from_collector_basket")
        } else {
            tr(lang, "gui.charts.stage_to_collector_basket")
        };
        menu = menu.item(
            MenuItem::new(stage_label)
                .key("treemap-ctx-stage")
                .checked(already_staged)
                .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                    s.gui().ephemeral.set_treemap_ctx_menu(None);
                    dispatch(
                        s,
                        tx,
                        GuiAction::ToggleCollectorBasketItem {
                            path: stage_path.clone(),
                            size_bytes: stage_bytes,
                            is_dir: stage_is_dir,
                        },
                    );
                }),
        );

        if ctx.is_dir {
            let drill_path = ctx.path.clone();
            menu = menu.item(
                MenuItem::new(tr(lang, "gui.charts.drill_into_folder"))
                    .key("treemap-ctx-drill")
                    .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                        s.gui().ephemeral.set_treemap_ctx_menu(None);
                        dispatch(s, tx, GuiAction::DrillIntoDiskPath(drill_path.clone()));
                    }),
            );
        }

        let reveal_path = ctx.path.clone();
        let copy_path = ctx.path.clone();
        menu = menu
            .separator()
            .item(
                MenuItem::new(tr(lang, "gui.charts.reveal_in_file_manager"))
                    .key("treemap-ctx-reveal")
                    .icon(&glyphs::EYE)
                    .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                        s.gui().ephemeral.set_treemap_ctx_menu(None);
                        dispatch(s, tx, GuiAction::RevealPath(reveal_path.clone()));
                    }),
            )
            .item(
                MenuItem::new(tr(lang, "dev.inspector.copy_path"))
                    .key("treemap-ctx-copy")
                    .icon(&glyphs::COPY)
                    .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                        s.gui().ephemeral.set_treemap_ctx_menu(None);
                        dispatch(s, tx, GuiAction::CopyPathToClipboard(copy_path.clone()));
                    }),
            );
    }

    menu.build(k, layer)
}

/// Renders Space Lens 3.0 concentric Sunburst rings (`3–5` rings via `canvas_with`, folding `< 1.5°`
/// slices) paired with an interactive ring slice selector for drill-in and basket staging.
#[allow(clippy::too_many_arguments)]
pub fn interactive_sunburst<S: GuiHost>(
    theme: &BroomieTheme,
    lang: Language,
    arcs: &[SunburstArc],
    active_node: &DiskTreeNode,
    basis: DiskSizeBasis,
    width: f32,
    height: f32,
    hovered_path: Option<&PathBuf>,
    selected_path: Option<&PathBuf>,
    can_go_up: bool,
    up_depth: usize,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let ring_size = width.min(height).clamp(200.0, 320.0);
    let arcs_owned = arcs.to_vec();
    let palette = theme.chart_palette;
    let track_bg = k.c.layer_03;
    let hovered_owned = hovered_path.cloned();
    let selected_owned = selected_path.cloned();
    let other_color = k.c.text_faint.alpha(0.55);

    let max_r = (ring_size * 0.5 - 8.0).max(40.0);
    let inner_hub = max_r * 0.28;
    let hub_w = (inner_hub * 1.75).max(52.0);
    let ring_canvas = canvas_with(move |size: [f32; 2], _scale: f32| {
        let cx = size[0] * 0.5;
        let cy = size[1] * 0.5;
        let max_r = (size[0].min(size[1]) * 0.5 - 8.0).max(40.0);
        let inner_hub = max_r * 0.28;
        let ring_count = arcs_owned
            .iter()
            .map(|a| a.depth)
            .max()
            .unwrap_or(1)
            .clamp(1, 5);
        let band_span = (max_r - inner_hub) / (ring_count as f32);
        let stroke_w = (band_span - 3.0).max(6.0);

        let mut shape = Shape::new();
        // Faint concentric guide rings
        for d in 1..=ring_count {
            let mid_r = inner_hub + (d as f32 - 0.5) * band_span;
            let steps = 48usize;
            let mut pts = Vec::with_capacity(steps + 1);
            for i in 0..=steps {
                let a = (i as f32 / steps as f32) * std::f32::consts::TAU;
                pts.push([cx + mid_r * a.cos(), cy + mid_r * a.sin()]);
            }
            shape = shape.stroke_with(pts, true, stroke_w, LineCap::Butt, track_bg.alpha(0.32));
        }

        for (idx, arc) in arcs_owned.iter().enumerate() {
            if arc.depth == 0 || arc.depth > 5 || arc.sweep_angle_rad <= 0.005 {
                continue;
            }
            let mid_r = inner_hub + (arc.depth as f32 - 0.5) * band_span;
            let steps = ((arc.sweep_angle_rad / 0.08).ceil() as usize).clamp(3, 64);
            let mut pts = Vec::with_capacity(steps + 1);
            for i in 0..=steps {
                let t = i as f32 / steps as f32;
                let a = arc.start_angle_rad + t * arc.sweep_angle_rad - std::f32::consts::FRAC_PI_2;
                pts.push([cx + mid_r * a.cos(), cy + mid_r * a.sin()]);
            }
            let base = if arc.is_other {
                other_color
            } else {
                palette[(idx + arc.depth) % palette.len()]
            };
            let is_hl = hovered_owned.as_ref() == Some(&arc.path)
                || selected_owned.as_ref() == Some(&arc.path);
            let col = if is_hl {
                base.mix(Color::WHITE, 0.25)
            } else {
                base.alpha(if arc.depth == 1 { 0.92 } else { 0.78 })
            };
            shape = shape.stroke_with(pts, false, stroke_w, LineCap::Butt, col);
        }
        shape
    })
    .key("disk-sunburst-canvas")
    .w(ring_size)
    .h(ring_size);

    let total_bytes = basis.node_bytes(active_node);
    let hub_name = truncate_label_for_width(&active_node.name, hub_w - 4.0, 5.4);
    let mut center_hub = col()
        .w(hub_w)
        .clip_rounded(hub_w * 0.5)
        .center()
        .gap(2.0)
        .child(
            text(hub_name)
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .w_full()
                .min_w(0.0)
                .align(Align::Center)
                .truncate(),
        )
        .child(
            text(format_bytes_localized(lang, total_bytes))
                .font(k.ty.small_medium)
                .color(k.c.text_accent)
                .w_full()
                .min_w(0.0)
                .align(Align::Center)
                .truncate(),
        );
    if can_go_up {
        center_hub = center_hub.child(
            Button::new(tr(lang, "gui.disk.up"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::NavigateDiskBreadcrumb(up_depth));
                })
                .build(k)
                .key("disk-sunburst-up-btn"),
        );
    }

    let wheel_box = el()
        .key("disk-sunburst")
        .w(ring_size)
        .h(ring_size)
        .center()
        .child(ring_canvas.absolute(0.0, 0.0))
        .child(center_hub);

    // Interactive slice chips for top depth-1..2 arcs (capped at 24 for 60fps)
    let mut slice_list = col().w_full().min_w(0.0).gap(4.0);
    for (idx, arc) in arcs.iter().filter(|a| a.depth <= 2).take(24).enumerate() {
        let p = arc.path.clone();
        let is_dir = arc.is_dir;
        let is_other = arc.is_other;
        let is_sel = selected_path == Some(&arc.path) || hovered_path == Some(&arc.path);
        let swatch = if arc.is_other {
            other_color
        } else {
            palette[(idx + arc.depth) % palette.len()]
        };
        let name_part = format!("{}{}", if arc.depth > 1 { "↳ " } else { "" }, arc.name);
        let size_part = format!(
            "{} ({:.1}%)",
            format_bytes_localized(lang, arc.size_bytes),
            arc.ratio * 100.0
        );
        let label = format!("{name_part} — {size_part}");
        let p_hover = arc.path.clone();
        slice_list = slice_list.child(
            row()
                .key(format!("disk-sunburst-slice-{idx}"))
                .role("button")
                .label(label)
                .w_full()
                .min_w(0.0)
                .padding(6.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.xs)
                .fill(if is_sel { k.c.layer_03 } else { k.c.layer_01 })
                .hover_fill(k.c.layer_02)
                .border(
                    1.0,
                    if is_sel {
                        k.c.bg_accent
                    } else {
                        k.c.border_muted
                    },
                )
                .on_hover_change(move |s: &mut S, over: bool, tx: &mut Tx| {
                    if !is_other {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetDiskTreemapHover(if over {
                                Some(p_hover.clone())
                            } else {
                                None
                            }),
                        );
                    }
                })
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    if is_other {
                        dispatch(s, tx, GuiAction::ToggleDiskTreemapOtherExpanded);
                    } else {
                        dispatch(s, tx, GuiAction::SetDiskSelectedPath(Some(p.clone())));
                        if is_dir {
                            dispatch(s, tx, GuiAction::DrillIntoDiskPath(p.clone()));
                        }
                    }
                })
                .child(el().size(10.0, 10.0).radius(3.0).fill(swatch).a11y_hidden())
                .child(
                    text(name_part)
                        .key(format!("disk-sunburst-slice-name-{idx}"))
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    text(size_part)
                        .key(format!("disk-sunburst-slice-size-{idx}"))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .nowrap(),
                ),
        );
    }

    row()
        .key("disk-sunburst-container")
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .items_start()
        .flex_wrap()
        .child(wheel_box)
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(200.0)
                .max_h(ring_size.max(260.0))
                .scroll(rune::ScrollSpec {
                    stick_bottom: false,
                })
                .scroll_bar(k)
                .child(slice_list),
        )
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use broomie_core::ThemeKind;
    use broomie_core::monitor::{HealthGrade, SystemHealthScore};
    use rune::{Cx, El, Env, Runtime, col};

    use super::{
        BroomieBarChart, bar_chart, interactive_bar_chart, interactive_sparkline_chart,
        render_cpu_core_equalizer, render_cpu_core_equalizer_interactive, render_health_ring,
        thermal_load_color,
    };
    use crate::theme::BroomieTheme;

    fn sample_health(score: u8, grade: HealthGrade) -> SystemHealthScore {
        SystemHealthScore {
            score,
            grade,
            factors: Vec::new(),
            warnings: Vec::new(),
            backup_readiness: None,
        }
    }

    #[test]
    fn health_ring_renders_with_rolling_score_across_themes_and_reduced_motion() {
        struct State {
            theme: BroomieTheme,
            health: Option<SystemHealthScore>,
            reduced_motion: bool,
        }
        fn view(s: &State, _: &mut Cx<State>) -> El {
            render_health_ring(
                &s.theme,
                broomie_core::Language::En,
                s.health.as_ref(),
                s.reduced_motion,
            )
        }

        for (kind, dark, score, grade, rm) in [
            (ThemeKind::Adaptive, true, 92, HealthGrade::Healthy, false),
            (ThemeKind::StudioLight, false, 74, HealthGrade::Fair, false),
            (
                ThemeKind::HighContrast,
                true,
                48,
                HealthGrade::Warning,
                false,
            ),
            (ThemeKind::TokyoNight, true, 22, HealthGrade::Critical, true),
        ] {
            let st = State {
                theme: BroomieTheme::resolve(kind, dark),
                health: Some(sample_health(score, grade)),
                reduced_motion: rm,
            };
            let mut rt = Runtime::new(st, view, (240.0, 240.0), Env::new(dark, 1.0));
            rt.frame(0.0);
            rt.frame(0.016);
            assert!(rt.find("health-radial-gauge").is_some());
            assert!(rt.find("health-ring-score").is_some());
        }
    }

    #[test]
    fn interactive_line_bar_and_cpu_equalizer_render_and_track_hover() {
        struct State {
            theme: BroomieTheme,
            cpu: VecDeque<f32>,
            cores: Vec<f32>,
            line_hover: Option<usize>,
            bar_hover: Option<usize>,
            core_hover: Option<usize>,
        }

        fn view(s: &State, _: &mut Cx<State>) -> El {
            let bars = vec![
                ("Mon".to_string(), 1.4),
                ("Tue".to_string(), 3.2),
                ("Wed".to_string(), 0.8),
                ("Thu".to_string(), 5.6),
            ];
            col()
                .w_full()
                .gap(12.0)
                .padding(12.0)
                .child(interactive_sparkline_chart(
                    &s.theme,
                    "test-line",
                    "CPU Usage",
                    &[("CPU", &s.cpu, s.theme.chart_palette[0])],
                    120.0,
                    Some((0.0, 100.0)),
                    None,
                    "%",
                    s.line_hover,
                    |st: &mut State, idx| st.line_hover = idx,
                ))
                .child(interactive_bar_chart(
                    &s.theme,
                    "test-bar-vert",
                    "Space Reclaimed",
                    &bars,
                    false,
                    120.0,
                    None,
                    s.bar_hover,
                    |v| format!("{v:.1} GB"),
                    |st: &mut State, idx| st.bar_hover = idx,
                ))
                .child(
                    BroomieBarChart::new("test-bar-horiz")
                        .label("Top Writers")
                        .bars(bars.clone())
                        .horizontal()
                        .format(|v| format!("{v:.1} GB"))
                        .build(&s.theme),
                )
                .child(bar_chart(
                    &s.theme,
                    "test-bar-static",
                    "Histogram",
                    &bars,
                    false,
                    100.0,
                    Some(s.theme.chart_palette[1]),
                    |v| format!("{v:.0}"),
                ))
                .child(render_cpu_core_equalizer(
                    &s.theme,
                    "test-eq-static",
                    &s.cores,
                    72.0,
                ))
                .child(render_cpu_core_equalizer_interactive(
                    &s.theme,
                    "test-eq-live",
                    &s.cores,
                    72.0,
                    s.core_hover,
                    |st: &mut State, idx| st.core_hover = idx,
                ))
        }

        let theme = BroomieTheme::resolve(ThemeKind::Adaptive, true);
        assert_eq!(thermal_load_color(&theme, 15.0), theme.kit.c.success.fg);
        assert_eq!(thermal_load_color(&theme, 100.0), theme.kit.c.danger.fg);
        assert_ne!(
            thermal_load_color(&theme, 20.0),
            thermal_load_color(&theme, 85.0)
        );

        let st = State {
            theme,
            cpu: VecDeque::from([12.0, 28.0, 44.0, 62.0, 35.0]),
            cores: (0..16).map(|i| (i as f32 * 6.2).min(98.0)).collect(),
            line_hover: Some(2),
            bar_hover: Some(1),
            core_hover: None,
        };
        let mut rt = Runtime::new(st, view, (920.0, 960.0), Env::new(true, 1.0));
        rt.frame(0.0);

        assert!(rt.find("test-line").is_some());
        assert!(rt.find("test-bar-vert").is_some());
        assert!(rt.find("test-bar-horiz").is_some());
        assert!(rt.find("test-bar-static").is_some());
        assert!(rt.find("test-eq-static").is_some());
        assert!(rt.find("test-eq-live").is_some());

        // Hovering Core 7 updates interactive equalizer readout.
        let (cx, cy) = rt.find("test-eq-live-core-7").expect("core 7 band");
        rt.pointer_move(cx, cy);
        rt.frame(0.0);
        assert_eq!(rt.state.core_hover, Some(7));
        let texts: Vec<String> = rt.elements().into_iter().filter_map(|e| e.text).collect();
        assert!(
            texts.iter().any(|t| t.starts_with("Core 7:")),
            "expected Core 7 readout on hover, got {texts:?}"
        );

        // Hit-bands box must stay strictly inside its padded plot container (no 8px right overflow).
        let eq_box = rt
            .elements()
            .into_iter()
            .find(|e| e.key.as_deref() == Some("test-eq-live-plot-box"))
            .expect("test-eq-live-plot-box");
        let eq_bands = rt
            .elements()
            .into_iter()
            .find(|e| e.key.as_deref() == Some("test-eq-live-hit-bands"))
            .expect("test-eq-live-hit-bands");
        assert!(
            eq_bands.rect[0] + eq_bands.rect[2] <= eq_box.rect[0] + eq_box.rect[2] + 0.5,
            "equalizer hit-bands {:?} overflowed plot box {:?}",
            eq_bands.rect,
            eq_box.rect
        );
    }

    #[test]
    fn line_chart_ticks_emit_evenly_spaced_labels_without_collision() {
        let labels_10 = super::evenly_spaced_time_labels(10);
        assert_eq!(labels_10.len(), 10);
        assert_eq!(labels_10[0], "-18s");
        assert_eq!(labels_10[9], "Now");
        let non_empty_10: Vec<(usize, &str)> = labels_10
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.is_empty())
            .map(|(i, s)| (i, s.as_str()))
            .collect();
        assert_eq!(non_empty_10.len(), 5);
        for w in non_empty_10.windows(2) {
            assert!(w[1].0 - w[0].0 >= 2, "adjacent ticks collided: {w:?}");
        }

        let labels_60 = super::evenly_spaced_time_labels(60);
        assert_eq!(labels_60.len(), 60);
        assert_eq!(labels_60[0], "-118s");
        assert_eq!(labels_60[59], "Now");
        let visible_60: Vec<usize> = labels_60
            .iter()
            .enumerate()
            .filter(|(i, s)| *i % 5 == 0 && !s.is_empty())
            .map(|(i, _)| i)
            .collect();
        assert_eq!(visible_60.len(), 5);
    }

    #[test]
    fn health_ring_localized_renders_vi_labels() {
        let theme = BroomieTheme::resolve(ThemeKind::Adaptive, true);
        let st = sample_health(95, HealthGrade::Healthy);
        let rt = Runtime::new(
            (theme, st),
            |(t, h), _| {
                super::render_health_ring_localized(t, broomie_core::Language::Vi, Some(h), true)
            },
            (200.0, 200.0),
            Env::new(true, 1.0),
        );
        let mut rt = rt;
        rt.frame(0.0);
        let texts: Vec<String> = rt.elements().into_iter().filter_map(|e| e.text).collect();
        assert!(
            texts.iter().any(|t| t == "Tốt"),
            "expected Vietnamese 'Tốt' in health ring, got {texts:?}"
        );
    }
}
