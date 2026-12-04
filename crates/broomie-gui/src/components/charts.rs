//! GPU-rendered charts: Health Radial Gauge, Sparkline LineChart, and Interactive Squarified Treemap.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;

use broomie_core::analyzer::{
    DiskColorMode, DiskTreeNode, FileAgeBucket, FileVisualCategory, TreemapRect,
    classify_file_age_bucket, classify_file_visual_category,
};
use broomie_core::monitor::{HealthGrade, SystemHealthScore};
use chrono::Utc;
use rune::{Color, El, LineCap, Shape, Tx, canvas_with, col, el, row, text};
use rune_kit::LineChart;

use crate::state::{GuiAction, format_bytes};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

fn grade_text(grade: HealthGrade) -> &'static str {
    match grade {
        HealthGrade::Healthy => "Healthy",
        HealthGrade::Fair => "Fair",
        HealthGrade::Warning => "Warning",
        HealthGrade::Critical => "Critical",
    }
}

/// Renders a 0–100 radial health gauge using GPU `canvas_with` vector strokes.
pub fn health_radial_gauge(theme: &BroomieTheme, health: Option<&SystemHealthScore>) -> El {
    let k = &theme.kit;
    let score = health.map(|h| h.score).unwrap_or(0);
    let grade_label = health.map(|h| grade_text(h.grade)).unwrap_or("Pending");
    let color = health
        .map(|h| theme.health_color(h.grade))
        .unwrap_or(k.c.text_faint);
    let track = k.c.layer_03;
    let tick_color = k.c.border_muted;
    let fraction = (score as f32 / 100.0).clamp(0.0, 1.0);

    let ring = canvas_with(move |size: [f32; 2], _scale: f32| {
        let cx = size[0] * 0.5;
        let cy = size[1] * 0.5;
        let radius = (size[0].min(size[1]) * 0.5 - 10.0).max(14.0);
        let start = -std::f32::consts::FRAC_PI_2;
        let steps = 56usize;

        let mut bg_pts = Vec::with_capacity(steps + 1);
        for i in 0..=steps {
            let angle = start + (i as f32 / steps as f32) * std::f32::consts::TAU;
            bg_pts.push([cx + radius * angle.cos(), cy + radius * angle.sin()]);
        }

        let mut shape = Shape::new().stroke_with(bg_pts, true, 9.0, LineCap::Round, track);

        // Subtle quadrant ticks inside the track for visual precision
        for q in 0..4 {
            let angle = start + (q as f32 / 4.0) * std::f32::consts::TAU;
            let inner = radius - 6.0;
            let outer = radius - 2.0;
            shape = shape.stroke_with(
                vec![
                    [cx + inner * angle.cos(), cy + inner * angle.sin()],
                    [cx + outer * angle.cos(), cy + outer * angle.sin()],
                ],
                false,
                1.5,
                LineCap::Round,
                tick_color,
            );
        }

        if fraction > 0.005 {
            let active_steps = ((steps as f32 * fraction).ceil() as usize).max(2);
            let mut fg_pts = Vec::with_capacity(active_steps + 1);
            for i in 0..=active_steps {
                let t = i as f32 / active_steps as f32;
                let angle = start + t * fraction * std::f32::consts::TAU;
                fg_pts.push([cx + radius * angle.cos(), cy + radius * angle.sin()]);
            }
            shape = shape.stroke_with(fg_pts, false, 9.0, LineCap::Round, color);
        }
        shape
    })
    .size(124.0, 124.0);

    el().key("health-radial-gauge")
        .role("img")
        .label(format!("Health Score {score}/100 ({grade_label})"))
        .size(124.0, 124.0)
        .child(ring.absolute(0.0, 0.0))
        .child(
            col()
                .absolute(0.0, 0.0)
                .w(124.0)
                .h(124.0)
                .center()
                .child(text(format!("{score}")).font(theme.ty_hero).color(color))
                .child(
                    text(grade_label)
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                ),
        )
}

/// Renders a live `rune_kit::LineChart` over bounded history samples.
pub fn sparkline_chart(
    theme: &BroomieTheme,
    key: &str,
    label: &str,
    series: &[(&str, &VecDeque<f32>, rune::Color)],
    height: f32,
    range: Option<(f32, f32)>,
    unit_suffix: &'static str,
) -> El {
    let mut chart = LineChart::new(key)
        .label(label)
        .height(height)
        .format(move |v| format!("{v:.1}{unit_suffix}"));
    if let Some((lo, hi)) = range {
        chart = chart.range(lo, hi);
    }
    let max_len = series.iter().map(|(_, q, _)| q.len()).max().unwrap_or(0);
    if max_len > 0 {
        let x_labels: Vec<String> = (0..max_len)
            .map(|i| {
                if i + 1 == max_len {
                    "Now".to_string()
                } else if i == 0 {
                    format!("-{}s", (max_len - 1) * 2)
                } else {
                    String::new()
                }
            })
            .collect();
        chart = chart.labels(x_labels);
    }
    for (name, deque, color) in series {
        let values: Vec<f32> = if deque.is_empty() {
            vec![0.0]
        } else {
            deque.iter().copied().collect()
        };
        chart = chart.series_colored(*name, values, *color);
    }
    chart.build(&theme.kit)
}

fn treemap_tile_color(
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

/// Renders a responsive, hover-highlighted, clickable squarified treemap.
pub fn interactive_treemap<S: GuiHost>(
    theme: &BroomieTheme,
    rects: &[TreemapRect],
    width: f32,
    height: f32,
    hovered_path: Option<&PathBuf>,
    color_mode: DiskColorMode,
    active_node: Option<&DiskTreeNode>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let border_normal = k.c.bg_base;
    let border_hover = k.c.text_base;
    let rects_owned = rects.to_vec();
    let hovered_clone = hovered_path.cloned();
    let max_bytes = rects.iter().map(|r| r.size_bytes).max().unwrap_or(1).max(1);
    let now = Utc::now();
    let modified_map: HashMap<PathBuf, Option<chrono::DateTime<Utc>>> = active_node
        .map(|node| {
            node.children
                .iter()
                .map(|c| (c.path.clone(), c.modified_at))
                .collect()
        })
        .unwrap_or_default();
    let tile_colors: Vec<Color> = rects
        .iter()
        .enumerate()
        .map(|(idx, r)| {
            let mtime = modified_map.get(&r.path).copied().flatten();
            treemap_tile_color(theme, r, idx, max_bytes, color_mode, mtime, now)
        })
        .collect();

    let bg_canvas = canvas_with(move |_size: [f32; 2], _scale: f32| {
        let mut shape = Shape::new();
        for (idx, r) in rects_owned.iter().enumerate() {
            let base_color = tile_colors[idx];
            let is_hovered = hovered_clone.as_ref() == Some(&r.path);
            let pad = if is_hovered { 1.0 } else { 2.0 };
            let rw = (r.w - pad * 2.0).max(2.0);
            let rh = (r.h - pad * 2.0).max(2.0);
            let border = if is_hovered {
                border_hover
            } else {
                border_normal
            };
            let fill = if is_hovered {
                base_color.alpha(0.92)
            } else {
                base_color.alpha(0.80)
            };
            shape = shape.rounded_rect(
                [r.x + pad * 0.5, r.y + pad * 0.5, rw + pad, rh + pad],
                4.0,
                border,
            );
            shape = shape.rounded_rect([r.x + pad, r.y + pad, rw, rh], 3.0, fill);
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
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(bg_canvas.absolute(0.0, 0.0));

    let total_bytes: u64 = rects.iter().map(|r| r.size_bytes).sum::<u64>().max(1);
    for (idx, r) in rects.iter().enumerate() {
        let path_click = r.path.clone();
        let path_hover = r.path.clone();
        let pct = (r.size_bytes as f64 / total_bytes as f64) * 100.0;
        let tile_label = format!("{} — {} ({pct:.1}%)", r.name, format_bytes(r.size_bytes));
        let mut tile = row()
            .key(format!("disk-treemap-tile-{idx}"))
            .role("button")
            .label(tile_label)
            .absolute(r.x, r.y)
            .w(r.w.max(4.0))
            .h(r.h.max(4.0))
            .padding(6.0)
            .on_hover_change(move |s: &mut S, inside: bool, tx: &mut Tx| {
                if inside {
                    if s.gui().treemap_hovered_path.as_ref() != Some(&path_hover) {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetDiskTreemapHover(Some(path_hover.clone())),
                        );
                    }
                } else if s.gui().treemap_hovered_path.as_ref() == Some(&path_hover) {
                    dispatch(s, tx, GuiAction::SetDiskTreemapHover(None));
                }
            })
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::DrillIntoDiskPath(path_click.clone()));
            });

        let tile_fg = Color {
            r: 1.0,
            g: 1.0,
            b: 1.0,
            a: 0.96,
        };
        let tile_sub_fg = Color {
            r: 1.0,
            g: 1.0,
            b: 1.0,
            a: 0.80,
        };
        if r.w >= 80.0 && r.h >= 38.0 {
            tile = tile.child(
                col()
                    .gap(2.0)
                    .child(
                        text(&r.name)
                            .font(k.ty.small_medium)
                            .color(tile_fg)
                            .truncate(),
                    )
                    .child(
                        text(format!("{} ({pct:.0}%)", format_bytes(r.size_bytes)))
                            .font(k.ty.small)
                            .color(tile_sub_fg)
                            .truncate(),
                    ),
            );
        } else if r.w >= 48.0 && r.h >= 22.0 {
            tile = tile.child(text(&r.name).font(k.ty.small).color(tile_fg).truncate());
        }
        container = container.child(tile);
    }

    container
}
