//! Pure-Rust squarified treemap and `dust`-style nested bar visualization data builders.

use std::cmp::Ordering;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::disk_tree::DiskTreeNode;

/// A single positioned rectangle produced by [`compute_squarified_treemap`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TreemapRect {
    /// Display name of the item (or `"Other (<N> items)"` for folded tail items).
    pub name: String,
    /// Path to the underlying filesystem entry (or parent path for folded bucket).
    pub path: PathBuf,
    /// Size in bytes represented by this rectangle.
    pub size_bytes: u64,
    /// Whether this item represents a directory.
    pub is_dir: bool,
    /// Left X coordinate in `[0.0, width]`.
    pub x: f32,
    /// Top Y coordinate in `[0.0, height]`.
    pub y: f32,
    /// Rectangle width (`> 0.0`).
    pub w: f32,
    /// Rectangle height (`> 0.0`).
    pub h: f32,
    /// Fraction of the total laid-out size (`0.0..=1.0`).
    pub ratio: f32,
    /// Depth relative to the root node passed to [`compute_squarified_treemap`].
    pub depth: usize,
}

/// A single row in a `dust`-style nested proportional bar view.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NestedBarRow {
    /// Entry display name.
    pub name: String,
    /// Full path to the entry.
    pub path: PathBuf,
    /// Size in bytes.
    pub size_bytes: u64,
    /// Whether this entry is a directory.
    pub is_dir: bool,
    /// Tree depth (`0` for the root node).
    pub depth: usize,
    /// Ratio of `size_bytes` relative to the root node's `size_bytes`.
    pub ratio: f32,
    /// Proportional bar string (`bar_width` character cells using `█`, `▓`, and `░`).
    pub bar: String,
    /// Whether this entry is the last sibling under its parent.
    pub is_last_sibling: bool,
}

#[derive(Debug, Clone)]
struct TreemapItem {
    name: String,
    path: PathBuf,
    size_bytes: u64,
    is_dir: bool,
    is_other: bool,
}

/// Computes a Bruls-Huizing-van Wijk squarified treemap over `node.children`.
///
/// Children are filtered to `size_bytes > 0` and sorted descending by `size_bytes`.
/// When `max_items >= 2` and the number of nonzero children exceeds `max_items`, tail
/// items are folded into a single `"Other (<N> items)"` bucket so micro-slices remain
/// legible.
///
/// Guarantees every returned rectangle lies within `[0.0, width] × [0.0, height]`,
/// has `w > 0.0 && h > 0.0`, is pairwise non-overlapping, and has total area covering
/// `width * height` (within floating-point epsilon) whenever there are nonzero items.
/// Returns an empty `Vec` if `width <= 0.0`, `height <= 0.0`, `max_items == 0`, or no
/// nonzero children exist.
pub fn compute_squarified_treemap(
    node: &DiskTreeNode,
    width: f32,
    height: f32,
    max_items: usize,
) -> Vec<TreemapRect> {
    if !width.is_finite() || !height.is_finite() || width <= 0.0 || height <= 0.0 || max_items == 0
    {
        return Vec::new();
    }

    let mut items: Vec<TreemapItem> = node
        .children
        .iter()
        .filter(|c| c.size_bytes > 0)
        .map(|c| TreemapItem {
            name: c.name.clone(),
            path: c.path.clone(),
            size_bytes: c.size_bytes,
            is_dir: c.is_dir,
            is_other: false,
        })
        .collect();

    if items.is_empty() {
        return Vec::new();
    }

    sort_items_desc(&mut items);

    if items.len() > max_items {
        if max_items >= 2 {
            let keep = max_items - 1;
            let tail = items.split_off(keep);
            let tail_count = tail.len();
            let tail_size = tail
                .iter()
                .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
            if tail_size > 0 {
                items.push(TreemapItem {
                    name: format!("Other ({tail_count} items)"),
                    path: node.path.clone(),
                    size_bytes: tail_size,
                    is_dir: false,
                    is_other: true,
                });
                sort_items_desc(&mut items);
            }
        } else {
            items.truncate(max_items);
        }
    }

    let total_size_u128: u128 = items.iter().map(|i| u128::from(i.size_bytes)).sum();
    if total_size_u128 == 0 {
        return Vec::new();
    }
    let total_size = total_size_u128 as f64;
    let total_area = f64::from(width) * f64::from(height);

    let areas: Vec<f64> = items
        .iter()
        .map(|i| (i.size_bytes as f64 / total_size) * total_area)
        .collect();

    let mut rects = Vec::with_capacity(items.len());
    let mut rx = 0.0_f64;
    let mut ry = 0.0_f64;
    let mut rw = f64::from(width);
    let mut rh = f64::from(height);
    let mut idx = 0usize;

    while idx < items.len() {
        let short_side = rw.min(rh);
        if short_side <= 0.0 {
            break;
        }

        let mut row_end = idx + 1;
        let mut row_area_sum = areas[idx];
        let mut current_worst = worst_aspect_ratio(&areas[idx..row_end], row_area_sum, short_side);

        while row_end < items.len() {
            let next_area = areas[row_end];
            let candidate_sum = row_area_sum + next_area;
            let candidate_worst =
                worst_aspect_ratio(&areas[idx..=row_end], candidate_sum, short_side);
            if candidate_worst <= current_worst {
                row_end += 1;
                row_area_sum = candidate_sum;
                current_worst = candidate_worst;
            } else {
                break;
            }
        }

        let remaining_area: f64 = areas[idx..].iter().sum();
        let row_fraction = if remaining_area > 0.0 {
            (row_area_sum / remaining_area).clamp(0.0, 1.0)
        } else {
            1.0
        };
        let is_final_row = row_end == items.len();

        if rw >= rh {
            // Lay out a vertical strip on the left side of the remaining box.
            let strip_w = if is_final_row { rw } else { rw * row_fraction };
            let next_rx = if is_final_row {
                f64::from(width)
            } else {
                rx + strip_w
            };
            let x1 = rx as f32;
            let x2 = (next_rx as f32).min(width);
            let w_f32 = shrink_to_non_overlap(x1, (x2 - x1).max(0.0), x2);

            let mut cur_y = ry;
            let end_y = ry + rh;
            for item_idx in idx..row_end {
                let is_last_in_row = item_idx + 1 == row_end;
                let item_frac = if row_area_sum > 0.0 {
                    areas[item_idx] / row_area_sum
                } else {
                    1.0 / (row_end - idx) as f64
                };
                let next_y = if is_last_in_row {
                    end_y
                } else {
                    (cur_y + rh * item_frac).min(end_y)
                };

                let y1 = cur_y as f32;
                let y2 = (next_y as f32).min(height);
                let h_f32 = shrink_to_non_overlap(y1, (y2 - y1).max(0.0), y2);

                if w_f32 > 0.0 && h_f32 > 0.0 {
                    let item = &items[item_idx];
                    rects.push(TreemapRect {
                        name: item.name.clone(),
                        path: item.path.clone(),
                        size_bytes: item.size_bytes,
                        is_dir: item.is_dir,
                        x: x1,
                        y: y1,
                        w: w_f32,
                        h: h_f32,
                        ratio: (item.size_bytes as f64 / total_size) as f32,
                        depth: 1,
                    });
                }
                cur_y = next_y;
            }

            rx = next_rx;
            rw = (f64::from(width) - rx).max(0.0);
        } else {
            // Lay out a horizontal strip at the top of the remaining box.
            let strip_h = if is_final_row { rh } else { rh * row_fraction };
            let next_ry = if is_final_row {
                f64::from(height)
            } else {
                ry + strip_h
            };
            let y1 = ry as f32;
            let y2 = (next_ry as f32).min(height);
            let h_f32 = shrink_to_non_overlap(y1, (y2 - y1).max(0.0), y2);

            let mut cur_x = rx;
            let end_x = rx + rw;
            for item_idx in idx..row_end {
                let is_last_in_row = item_idx + 1 == row_end;
                let item_frac = if row_area_sum > 0.0 {
                    areas[item_idx] / row_area_sum
                } else {
                    1.0 / (row_end - idx) as f64
                };
                let next_x = if is_last_in_row {
                    end_x
                } else {
                    (cur_x + rw * item_frac).min(end_x)
                };

                let x1 = cur_x as f32;
                let x2 = (next_x as f32).min(width);
                let w_f32 = shrink_to_non_overlap(x1, (x2 - x1).max(0.0), x2);

                if w_f32 > 0.0 && h_f32 > 0.0 {
                    let item = &items[item_idx];
                    rects.push(TreemapRect {
                        name: item.name.clone(),
                        path: item.path.clone(),
                        size_bytes: item.size_bytes,
                        is_dir: item.is_dir,
                        x: x1,
                        y: y1,
                        w: w_f32,
                        h: h_f32,
                        ratio: (item.size_bytes as f64 / total_size) as f32,
                        depth: 1,
                    });
                }
                cur_x = next_x;
            }

            ry = next_ry;
            rh = (f64::from(height) - ry).max(0.0);
        }

        idx = row_end;
    }

    rects
}

fn sort_items_desc(items: &mut [TreemapItem]) {
    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.is_other.cmp(&b.is_other))
            .then_with(|| a.name.cmp(&b.name))
    });
}

fn worst_aspect_ratio(row_areas: &[f64], area_sum: f64, side_length: f64) -> f64 {
    if row_areas.is_empty() || area_sum <= 0.0 || side_length <= 0.0 {
        return f64::INFINITY;
    }
    let w2 = side_length * side_length;
    let s2 = area_sum * area_sum;
    let mut worst = 0.0_f64;
    for &area in row_areas {
        if area <= 0.0 {
            return f64::INFINITY;
        }
        let r1 = (w2 * area) / s2;
        let r2 = s2 / (w2 * area);
        worst = worst.max(r1.max(r2));
    }
    worst
}

/// Ensures IEEE-754 `f32` rounding never causes `start + extent > limit`.
fn shrink_to_non_overlap(start: f32, mut extent: f32, limit: f32) -> f32 {
    while extent > 0.0 && start + extent > limit {
        extent = f32::from_bits(extent.to_bits().saturating_sub(1));
    }
    extent
}

/// Builds `dust`-style nested proportional bar rows from `root`.
///
/// Entries are sorted descending by `size_bytes` at each level up to `max_depth` and
/// truncated to `max_rows` rows. Bar cells are filled proportionally to `root.size_bytes`.
pub fn build_nested_bar_rows(
    root: &DiskTreeNode,
    max_depth: usize,
    max_rows: usize,
    bar_width: usize,
) -> Vec<NestedBarRow> {
    if max_rows == 0 {
        return Vec::new();
    }

    let root_size = root.size_bytes;
    let mut rows = Vec::new();
    push_nested_row(root, 0, true, root_size, bar_width, &mut rows);

    if max_depth == 0 || rows.len() >= max_rows {
        return rows;
    }

    collect_children_rows(
        root, 1, max_depth, max_rows, root_size, bar_width, &mut rows,
    );
    rows
}

fn collect_children_rows(
    parent: &DiskTreeNode,
    depth: usize,
    max_depth: usize,
    max_rows: usize,
    root_size: u64,
    bar_width: usize,
    rows: &mut Vec<NestedBarRow>,
) {
    if depth > max_depth || rows.len() >= max_rows || parent.children.is_empty() {
        return;
    }

    let mut sorted: Vec<&DiskTreeNode> = parent.children.iter().collect();
    sorted.sort_by(|a, b| compare_tree_nodes_desc(a, b));

    let total = sorted.len();
    for (idx, child) in sorted.into_iter().enumerate() {
        if rows.len() >= max_rows {
            break;
        }
        let is_last = idx + 1 == total;
        push_nested_row(child, depth, is_last, root_size, bar_width, rows);
        if depth < max_depth && rows.len() < max_rows {
            collect_children_rows(
                child,
                depth + 1,
                max_depth,
                max_rows,
                root_size,
                bar_width,
                rows,
            );
        }
    }
}

fn compare_tree_nodes_desc(a: &DiskTreeNode, b: &DiskTreeNode) -> Ordering {
    b.size_bytes
        .cmp(&a.size_bytes)
        .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
        .then_with(|| a.name.cmp(&b.name))
}

fn push_nested_row(
    node: &DiskTreeNode,
    depth: usize,
    is_last_sibling: bool,
    root_size: u64,
    bar_width: usize,
    rows: &mut Vec<NestedBarRow>,
) {
    let ratio_f64 = if root_size > 0 {
        (node.size_bytes as f64 / root_size as f64).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let bar = render_proportional_bar(ratio_f64, node.size_bytes > 0, bar_width);

    rows.push(NestedBarRow {
        name: node.name.clone(),
        path: node.path.clone(),
        size_bytes: node.size_bytes,
        is_dir: node.is_dir,
        depth,
        ratio: ratio_f64 as f32,
        bar,
        is_last_sibling,
    });
}

fn render_proportional_bar(ratio: f64, nonzero: bool, bar_width: usize) -> String {
    if bar_width == 0 {
        return String::new();
    }

    let exact_cells = ratio * bar_width as f64;
    let full_cells = (exact_cells.floor() as usize).min(bar_width);
    let remainder = exact_cells - full_cells as f64;

    let partial_cell =
        if full_cells < bar_width && (remainder >= 0.25 || (full_cells == 0 && nonzero)) {
            if remainder >= 0.75 {
                Some('█')
            } else {
                Some('▓')
            }
        } else {
            None
        };

    let mut bar = String::with_capacity(bar_width * 3);
    for _ in 0..full_cells {
        bar.push('█');
    }
    if let Some(ch) = partial_cell {
        bar.push(ch);
    }
    let used = full_cells + usize::from(partial_cell.is_some());
    for _ in used..bar_width {
        bar.push('░');
    }
    bar
}
