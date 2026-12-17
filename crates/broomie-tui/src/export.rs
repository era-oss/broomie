//! Pure-Rust TUI preferences (`reduced_motion`) and themed SVG snapshot exporter for
//! Dashboard, Monitor, and Space Lens (`[X]` shortcut).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use broomie_core::analyzer::DiskTreeNode;
use broomie_core::cleaners::CleanerCategory;
use broomie_core::monitor::HealthGrade;
use broomie_i18n::format_bytes;
use chrono::{DateTime, Utc};
use ratatui::style::Color;

use crate::app::{AppState, DiskSubView, TabId};
use crate::components::widgets::{
    format_category_label, format_health_grade_label, format_os_label,
};
use crate::i18n::tr;
use crate::theme::ThemePalette;

const TUI_PREFS_FILENAME: &str = "tui_prefs.json";
const SVG_WIDTH: u32 = 1200;
const SVG_HEIGHT: u32 = 760;
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Persisted TUI accessibility preferences stored in `paths.config_dir/tui_prefs.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TuiPreferences {
    /// Suppresses animated spinner frames and high-frequency UI ticks when enabled.
    pub reduced_motion: bool,
    /// Records whether the first-run welcome hint banner has been dismissed.
    pub first_run_hint_dismissed: bool,
}

/// Parses a boolean override from `BROOMIE_REDUCED_MOTION` or `PREFERS_REDUCED_MOTION`.
#[must_use]
pub fn parse_env_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Evaluates reduced-motion preference from an environment lookup closure.
#[must_use]
pub fn reduced_motion_from_env_with<F>(get: F) -> Option<bool>
where
    F: Fn(&str) -> Option<String>,
{
    for key in ["BROOMIE_REDUCED_MOTION", "PREFERS_REDUCED_MOTION"] {
        if let Some(val) = get(key)
            && let Some(parsed) = parse_env_bool(&val)
        {
            return Some(parsed);
        }
    }
    None
}

/// Reads reduced-motion override from `BROOMIE_REDUCED_MOTION` / `PREFERS_REDUCED_MOTION`.
#[must_use]
pub fn env_reduced_motion() -> Option<bool> {
    reduced_motion_from_env_with(|key| std::env::var(key).ok())
}

/// Returns the TUI preferences path inside `config_dir`.
#[must_use]
pub fn tui_prefs_path(config_dir: &Path) -> PathBuf {
    config_dir.join(TUI_PREFS_FILENAME)
}

/// Loads persisted [`TuiPreferences`] from `config_dir/tui_prefs.json` without creating files.
#[must_use]
pub fn load_tui_prefs(config_dir: &Path) -> TuiPreferences {
    let path = tui_prefs_path(config_dir);
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return TuiPreferences::default();
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return TuiPreferences::default();
    };
    TuiPreferences {
        reduced_motion: val
            .get("reduced_motion")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        first_run_hint_dismissed: val
            .get("first_run_hint_dismissed")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
    }
}

/// Atomically writes `bytes` to `dest` via sibling temp file + `sync_all` + `rename`.
pub fn atomic_write_bytes(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let pid = std::process::id();
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("broomie-tui");
    let tmp_path = parent.join(format!(".{file_name}.tmp-{pid}-{seq}"));
    let res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp_path, dest)?;
        Ok(())
    })();
    if res.is_err() {
        drop(std::fs::remove_file(&tmp_path));
    }
    res
}

/// Atomically persists [`TuiPreferences`] into `config_dir/tui_prefs.json`.
pub fn save_tui_prefs(config_dir: &Path, prefs: &TuiPreferences) -> std::io::Result<()> {
    let json = serde_json::json!({
        "reduced_motion": prefs.reduced_motion,
        "first_run_hint_dismissed": prefs.first_run_hint_dismissed,
    });
    let bytes = serde_json::to_vec_pretty(&json)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    atomic_write_bytes(&tui_prefs_path(config_dir), &bytes)
}

fn color_hex(c: Color, fallback: &str) -> String {
    match c {
        Color::Rgb(r, g, b) => format!("#{r:02x}{g:02x}{b:02x}"),
        _ => fallback.to_string(),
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

fn truncate_chars(input: &str, max_chars: usize) -> String {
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

struct SvgColors {
    bg: String,
    surface: String,
    surface_alt: String,
    border: String,
    fg: String,
    muted: String,
    accent: String,
    accent_2: String,
    success: String,
    warning: String,
    danger: String,
    info: String,
}

impl SvgColors {
    fn from_palette(pal: &ThemePalette) -> Self {
        let fallback = ThemePalette::from_kind(pal.kind);
        let pick = |c: Color, fb: Color, hex_fb: &str| {
            let resolved = if matches!(c, Color::Reset) { fb } else { c };
            color_hex(resolved, hex_fb)
        };
        Self {
            bg: pick(pal.bg, fallback.bg, "#1a1b26"),
            surface: pick(pal.surface, fallback.surface, "#222434"),
            surface_alt: pick(pal.surface_elevated, fallback.surface_elevated, "#2a2e42"),
            border: pick(pal.border, fallback.border, "#444b6a"),
            fg: pick(pal.fg, fallback.fg, "#d4daf5"),
            muted: pick(pal.fg_muted, fallback.fg_muted, "#8a94b6"),
            accent: pick(pal.accent, fallback.accent, "#7aa2f7"),
            accent_2: pick(pal.accent_secondary, fallback.accent_secondary, "#bb9af7"),
            success: pick(pal.success, fallback.success, "#9ece6a"),
            warning: pick(pal.warning, fallback.warning, "#e0af68"),
            danger: pick(pal.danger, fallback.danger, "#f7768e"),
            info: pick(pal.info, fallback.info, "#7dcfff"),
        }
    }
}

fn write_svg_header(out: &mut String, c: &SvgColors, title: &str, subtitle: &str, ts: &str) {
    let _ok = writeln!(
        out,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {SVG_WIDTH} {SVG_HEIGHT}\" width=\"{SVG_WIDTH}\" height=\"{SVG_HEIGHT}\">"
    );
    let _ok = writeln!(
        out,
        "  <rect x=\"0\" y=\"0\" width=\"{SVG_WIDTH}\" height=\"{SVG_HEIGHT}\" fill=\"{}\"/>",
        c.bg
    );
    let _ok = writeln!(
        out,
        "  <rect x=\"24\" y=\"20\" width=\"1152\" height=\"66\" rx=\"12\" fill=\"{}\" stroke=\"{}\" stroke-width=\"1\"/>",
        c.surface, c.border
    );
    let _ok = writeln!(
        out,
        "  <rect x=\"40\" y=\"34\" width=\"38\" height=\"38\" rx=\"9\" fill=\"{}\"/>",
        c.accent
    );
    let _ok = writeln!(
        out,
        "  <text x=\"59\" y=\"59\" font-family=\"ui-monospace, monospace\" font-size=\"18\" font-weight=\"700\" fill=\"{}\" text-anchor=\"middle\">B</text>",
        c.bg
    );
    let _ok = writeln!(
        out,
        "  <text x=\"92\" y=\"48\" font-family=\"Inter, system-ui, sans-serif\" font-size=\"18\" font-weight=\"600\" fill=\"{}\">{}</text>",
        c.fg,
        xml_escape(title)
    );
    let _ok = writeln!(
        out,
        "  <text x=\"92\" y=\"68\" font-family=\"Inter, system-ui, sans-serif\" font-size=\"12\" fill=\"{}\">{}</text>",
        c.muted,
        xml_escape(subtitle)
    );
    let _ok = writeln!(
        out,
        "  <text x=\"1156\" y=\"56\" font-family=\"ui-monospace, monospace\" font-size=\"12\" fill=\"{}\" text-anchor=\"end\">{}</text>",
        c.muted,
        xml_escape(ts)
    );
}

fn render_dashboard_svg(state: &AppState, c: &SvgColors, now: DateTime<Utc>) -> String {
    let mut out = String::with_capacity(8192);
    let lang = state.language;
    let ts = now.format("%Y-%m-%d %H:%M UTC").to_string();
    let title = format!("Broomie TUI — {}", tr(lang, "tab.dashboard"));
    let sub = format!(
        "{} · {}",
        state.profile.hostname,
        format_os_label(&state.profile.os)
    );
    write_svg_header(&mut out, c, &title, &sub, &ts);

    let health = state.system_health_score();
    let score = health.as_ref().map_or(0, |h| h.score);
    let grade_col = match health.as_ref().map(|h| h.grade) {
        Some(HealthGrade::Healthy) => &c.success,
        Some(HealthGrade::Fair) => &c.info,
        Some(HealthGrade::Warning) => &c.warning,
        Some(HealthGrade::Critical) => &c.danger,
        None => &c.muted,
    };
    let grade_label = health
        .as_ref()
        .map(|h| format_health_grade_label(h.grade, lang))
        .unwrap_or("—");

    // Left Card: Health Score
    let _ok = writeln!(
        out,
        "  <rect x=\"24\" y=\"104\" width=\"564\" height=\"280\" rx=\"12\" fill=\"{}\" stroke=\"{}\" stroke-width=\"1\"/>",
        c.surface, c.border
    );
    let _ok = writeln!(
        out,
        "  <text x=\"44\" y=\"132\" font-family=\"Inter, system-ui, sans-serif\" font-size=\"15\" font-weight=\"600\" fill=\"{}\">{} · {}</text>",
        c.fg,
        xml_escape(tr(lang, "hud.health")),
        xml_escape(grade_label)
    );
    let frac = (score as f32 / 100.0).clamp(0.0, 1.0);
    let r = 56.0_f32;
    let cx = 122.0_f32;
    let cy = 248.0_f32;
    let _ok = writeln!(
        out,
        "  <circle cx=\"{cx}\" cy=\"{cy}\" r=\"{r}\" fill=\"none\" stroke=\"{}\" stroke-width=\"11\"/>",
        c.surface_alt
    );
    if frac > 0.01 {
        let start = -std::f32::consts::FRAC_PI_2;
        let sweep = (frac * std::f32::consts::TAU).min(std::f32::consts::TAU - 0.01);
        let end = start + sweep;
        let x0 = cx + r * start.cos();
        let y0 = cy + r * start.sin();
        let x1 = cx + r * end.cos();
        let y1 = cy + r * end.sin();
        let large = u8::from(sweep > std::f32::consts::PI);
        let _ok = writeln!(
            out,
            "  <path d=\"M {x0:.2} {y0:.2} A {r:.2} {r:.2} 0 {large} 1 {x1:.2} {y1:.2}\" fill=\"none\" stroke=\"{grade_col}\" stroke-width=\"11\" stroke-linecap=\"round\"/>"
        );
    }
    let _ok = writeln!(
        out,
        "  <text x=\"{cx}\" y=\"{:.1}\" font-family=\"ui-monospace, monospace\" font-size=\"26\" font-weight=\"700\" fill=\"{grade_col}\" text-anchor=\"middle\">{score}</text>",
        cy + 8.0
    );

    if let Some(h) = &health {
        for (idx, factor) in h.factors.iter().take(5).enumerate() {
            let fy = 158.0 + idx as f32 * 42.0;
            let ratio = if factor.max_score == 0 {
                0.0
            } else {
                (factor.score as f32 / factor.max_score as f32).clamp(0.0, 1.0)
            };
            let bw = 340.0_f32;
            let fill_w = (bw * ratio).max(6.0);
            let _ok = writeln!(
                out,
                "  <text x=\"216\" y=\"{fy:.1}\" font-family=\"Inter, system-ui, sans-serif\" font-size=\"12\" font-weight=\"600\" fill=\"{}\">{}</text>",
                c.fg,
                xml_escape(&truncate_chars(&factor.name, 26))
            );
            let _ok = writeln!(
                out,
                "  <text x=\"556\" y=\"{fy:.1}\" font-family=\"ui-monospace, monospace\" font-size=\"12\" fill=\"{}\" text-anchor=\"end\">{}/{}</text>",
                c.muted, factor.score, factor.max_score
            );
            let _ok = writeln!(
                out,
                "  <rect x=\"216\" y=\"{:.1}\" width=\"{bw:.1}\" height=\"8\" rx=\"4\" fill=\"{}\"/>",
                fy + 7.0,
                c.surface_alt
            );
            let _ok = writeln!(
                out,
                "  <rect x=\"216\" y=\"{:.1}\" width=\"{fill_w:.1}\" height=\"8\" rx=\"4\" fill=\"{}\"/>",
                fy + 7.0,
                c.accent
            );
        }
    }

    // Right Card: Reclaimable Summary & Categories
    let _ok = writeln!(
        out,
        "  <rect x=\"608\" y=\"104\" width=\"568\" height=\"280\" rx=\"12\" fill=\"{}\" stroke=\"{}\" stroke-width=\"1\"/>",
        c.surface, c.border
    );
    let reclaim_bytes = state.scan_summary.as_ref().map_or(0, |s| s.total_bytes);
    let reclaim_items = state.scan_summary.as_ref().map_or(0, |s| s.items.len());
    let _ok = writeln!(
        out,
        "  <text x=\"628\" y=\"132\" font-family=\"Inter, system-ui, sans-serif\" font-size=\"15\" font-weight=\"600\" fill=\"{}\">{}</text>",
        c.fg,
        xml_escape(tr(lang, "tab.cleaner"))
    );
    let _ok = writeln!(
        out,
        "  <text x=\"628\" y=\"168\" font-family=\"ui-monospace, monospace\" font-size=\"26\" font-weight=\"700\" fill=\"{}\">{}</text>",
        c.accent,
        xml_escape(&format_bytes(lang, reclaim_bytes))
    );
    let _ok = writeln!(
        out,
        "  <text x=\"1154\" y=\"166\" font-family=\"Inter, system-ui, sans-serif\" font-size=\"12\" fill=\"{}\" text-anchor=\"end\">{reclaim_items} items</text>",
        c.muted
    );

    let mut by_cat: HashMap<CleanerCategory, u64> = HashMap::new();
    if let Some(scan) = &state.scan_summary {
        for item in &scan.items {
            *by_cat.entry(item.category).or_insert(0) += item.size_bytes;
        }
    }
    let mut cats: Vec<(CleanerCategory, u64)> = by_cat.into_iter().collect();
    cats.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| format_category_label(a.0, lang).cmp(format_category_label(b.0, lang)))
    });
    let max_cat = cats.first().map_or(1, |x| x.1.max(1));
    let bar_palette = [&c.accent, &c.info, &c.success, &c.warning];
    for (idx, (cat, bytes)) in cats.iter().take(4).enumerate() {
        let cy = 204.0 + idx as f32 * 42.0;
        let frac = (*bytes as f32 / max_cat as f32).clamp(0.02, 1.0);
        let col = bar_palette[idx % bar_palette.len()];
        let _ok = writeln!(
            out,
            "  <text x=\"628\" y=\"{cy:.1}\" font-family=\"Inter, system-ui, sans-serif\" font-size=\"12\" fill=\"{}\">{}</text>",
            c.fg,
            xml_escape(&truncate_chars(format_category_label(*cat, lang), 28))
        );
        let _ok = writeln!(
            out,
            "  <text x=\"1154\" y=\"{cy:.1}\" font-family=\"ui-monospace, monospace\" font-size=\"12\" fill=\"{}\" text-anchor=\"end\">{}</text>",
            c.muted,
            xml_escape(&format_bytes(lang, *bytes))
        );
        let _ok = writeln!(
            out,
            "  <rect x=\"628\" y=\"{:.1}\" width=\"526\" height=\"8\" rx=\"4\" fill=\"{}\"/>",
            cy + 8.0,
            c.surface_alt
        );
        let _ok = writeln!(
            out,
            "  <rect x=\"628\" y=\"{:.1}\" width=\"{:.1}\" height=\"8\" rx=\"4\" fill=\"{col}\"/>",
            cy + 8.0,
            (526.0 * frac).max(8.0)
        );
    }

    // Bottom Card: Volumes
    let _ok = writeln!(
        out,
        "  <rect x=\"24\" y=\"404\" width=\"1152\" height=\"334\" rx=\"12\" fill=\"{}\" stroke=\"{}\" stroke-width=\"1\"/>",
        c.surface, c.border
    );
    let _ok = writeln!(
        out,
        "  <text x=\"44\" y=\"434\" font-family=\"Inter, system-ui, sans-serif\" font-size=\"15\" font-weight=\"600\" fill=\"{}\">{}</text>",
        c.fg,
        xml_escape(tr(lang, "space_lens.volumes_label"))
    );
    if let Some(res) = &state.resources {
        for (idx, disk) in res.disks.iter().take(5).enumerate() {
            let dy = 468.0 + idx as f32 * 52.0;
            let used = disk.total_bytes.saturating_sub(disk.available_bytes);
            let frac = if disk.total_bytes == 0 {
                0.0
            } else {
                (used as f32 / disk.total_bytes as f32).clamp(0.0, 1.0)
            };
            let col = if frac >= 0.90 {
                &c.danger
            } else if frac >= 0.75 {
                &c.warning
            } else {
                &c.info
            };
            let _ok = writeln!(
                out,
                "  <text x=\"44\" y=\"{dy:.1}\" font-family=\"Inter, system-ui, sans-serif\" font-size=\"12\" font-weight=\"600\" fill=\"{}\">{} ({})</text>",
                c.fg,
                xml_escape(&disk.mount_point.display().to_string()),
                xml_escape(&disk.name)
            );
            let _ok = writeln!(
                out,
                "  <text x=\"1154\" y=\"{dy:.1}\" font-family=\"ui-monospace, monospace\" font-size=\"12\" fill=\"{}\" text-anchor=\"end\">{:.0}% · {} / {}</text>",
                c.muted,
                frac * 100.0,
                xml_escape(&format_bytes(lang, used)),
                xml_escape(&format_bytes(lang, disk.total_bytes))
            );
            let _ok = writeln!(
                out,
                "  <rect x=\"44\" y=\"{:.1}\" width=\"1110\" height=\"10\" rx=\"5\" fill=\"{}\"/>",
                dy + 9.0,
                c.surface_alt
            );
            let _ok = writeln!(
                out,
                "  <rect x=\"44\" y=\"{:.1}\" width=\"{:.1}\" height=\"10\" rx=\"5\" fill=\"{col}\"/>",
                dy + 9.0,
                (1110.0 * frac).max(8.0)
            );
        }
    }

    out.push_str("</svg>\n");
    out
}

fn write_svg_line_card(
    out: &mut String,
    c: &SvgColors,
    rect: [f32; 4],
    title: &str,
    readout: &str,
    values: &std::collections::VecDeque<u64>,
    line_col: &str,
) {
    let [x, y, w, h] = rect;
    let _ok = writeln!(
        out,
        "  <rect x=\"{x:.1}\" y=\"{y:.1}\" width=\"{w:.1}\" height=\"{h:.1}\" rx=\"12\" fill=\"{}\" stroke=\"{}\" stroke-width=\"1\"/>",
        c.surface, c.border
    );
    let _ok = writeln!(
        out,
        "  <text x=\"{:.1}\" y=\"{:.1}\" font-family=\"Inter, system-ui, sans-serif\" font-size=\"14\" font-weight=\"600\" fill=\"{}\">{}</text>",
        x + 18.0,
        y + 28.0,
        c.fg,
        xml_escape(title)
    );
    let _ok = writeln!(
        out,
        "  <text x=\"{:.1}\" y=\"{:.1}\" font-family=\"ui-monospace, monospace\" font-size=\"14\" font-weight=\"600\" fill=\"{line_col}\" text-anchor=\"end\">{}</text>",
        x + w - 18.0,
        y + 28.0,
        xml_escape(readout)
    );
    let px = x + 20.0;
    let py = y + 48.0;
    let pw = w - 40.0;
    let ph = h - 70.0;
    let _ok = writeln!(
        out,
        "  <rect x=\"{px:.1}\" y=\"{py:.1}\" width=\"{pw:.1}\" height=\"{ph:.1}\" rx=\"8\" fill=\"{}\" stroke=\"{}\" stroke-width=\"1\"/>",
        c.bg, c.border
    );
    let series: Vec<u64> = if values.len() >= 2 {
        values.iter().copied().collect()
    } else if let Some(&v) = values.front() {
        vec![v, v]
    } else {
        vec![0, 0]
    };
    let n = series.len();
    let mut coords = String::new();
    for (i, &val) in series.iter().enumerate() {
        let tx = if n <= 1 {
            0.0
        } else {
            i as f32 / (n - 1) as f32
        };
        let pct = (val.min(100) as f32) / 100.0;
        let cx = px + 6.0 + tx * (pw - 12.0);
        let cy = py + ph - 8.0 - pct * (ph - 16.0);
        if i > 0 {
            coords.push(' ');
        }
        let _ok = write!(coords, "{cx:.1},{cy:.1}");
    }
    let _ok = writeln!(
        out,
        "  <polyline points=\"{coords}\" fill=\"none\" stroke=\"{line_col}\" stroke-width=\"2.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/>"
    );
}

fn render_monitor_svg(state: &AppState, c: &SvgColors, now: DateTime<Utc>) -> String {
    let mut out = String::with_capacity(8192);
    let lang = state.language;
    let ts = now.format("%Y-%m-%d %H:%M UTC").to_string();
    let title = format!("Broomie TUI — {}", tr(lang, "tab.monitor"));
    let sub = format!(
        "{} · {}",
        state.profile.hostname,
        format_os_label(&state.profile.os)
    );
    write_svg_header(&mut out, c, &title, &sub, &ts);

    let cpu_now = state
        .resources
        .as_ref()
        .map(|r| format!("{:.1}%", r.cpu_total_percent))
        .unwrap_or_else(|| "0.0%".to_string());
    let mem_now = state
        .resources
        .as_ref()
        .map(|r| {
            format!(
                "{}/{}",
                format_bytes(lang, r.mem_used_bytes),
                format_bytes(lang, r.mem_total_bytes)
            )
        })
        .unwrap_or_else(|| "—".to_string());

    write_svg_line_card(
        &mut out,
        c,
        [24.0, 104.0, 566.0, 280.0],
        "CPU Telemetry",
        &cpu_now,
        &state.cpu_history,
        &c.accent,
    );
    write_svg_line_card(
        &mut out,
        c,
        [610.0, 104.0, 566.0, 280.0],
        "Memory Telemetry",
        &mem_now,
        &state.mem_history,
        &c.success,
    );

    // Bottom: Disks & Forecast
    let _ok = writeln!(
        out,
        "  <rect x=\"24\" y=\"404\" width=\"566\" height=\"334\" rx=\"12\" fill=\"{}\" stroke=\"{}\" stroke-width=\"1\"/>",
        c.surface, c.border
    );
    let _ok = writeln!(
        out,
        "  <text x=\"42\" y=\"434\" font-family=\"Inter, system-ui, sans-serif\" font-size=\"14\" font-weight=\"600\" fill=\"{}\">{}</text>",
        c.fg,
        xml_escape(tr(lang, "space_lens.volumes_label"))
    );
    if let Some(res) = &state.resources {
        for (idx, disk) in res.disks.iter().take(5).enumerate() {
            let dy = 468.0 + idx as f32 * 50.0;
            let used = disk.total_bytes.saturating_sub(disk.available_bytes);
            let frac = if disk.total_bytes == 0 {
                0.0
            } else {
                (used as f32 / disk.total_bytes as f32).clamp(0.0, 1.0)
            };
            let _ok = writeln!(
                out,
                "  <text x=\"42\" y=\"{dy:.1}\" font-family=\"Inter, system-ui, sans-serif\" font-size=\"12\" fill=\"{}\">{}</text>",
                c.fg,
                xml_escape(&truncate_chars(&disk.mount_point.display().to_string(), 24))
            );
            let _ok = writeln!(
                out,
                "  <text x=\"570\" y=\"{dy:.1}\" font-family=\"ui-monospace, monospace\" font-size=\"12\" fill=\"{}\" text-anchor=\"end\">{:.0}%</text>",
                c.muted,
                frac * 100.0
            );
            let _ok = writeln!(
                out,
                "  <rect x=\"42\" y=\"{:.1}\" width=\"528\" height=\"8\" rx=\"4\" fill=\"{}\"/>",
                dy + 8.0,
                c.surface_alt
            );
            let _ok = writeln!(
                out,
                "  <rect x=\"42\" y=\"{:.1}\" width=\"{:.1}\" height=\"8\" rx=\"4\" fill=\"{}\"/>",
                dy + 8.0,
                (528.0 * frac).max(8.0),
                c.info
            );
        }
    }

    let _ok = writeln!(
        out,
        "  <rect x=\"610\" y=\"404\" width=\"566\" height=\"334\" rx=\"12\" fill=\"{}\" stroke=\"{}\" stroke-width=\"1\"/>",
        c.surface, c.border
    );
    let _ok = writeln!(
        out,
        "  <text x=\"628\" y=\"434\" font-family=\"Inter, system-ui, sans-serif\" font-size=\"14\" font-weight=\"600\" fill=\"{}\">Disk Exhaustion Forecast</text>",
        c.fg
    );
    if let Some(fc) = &state.disk_forecast {
        for (idx, vol) in fc.volumes.iter().take(5).enumerate() {
            let vy = 472.0 + idx as f32 * 48.0;
            let eta = vol
                .days_remaining
                .map(|d| format!("~{d:.0}d ETA"))
                .unwrap_or_else(|| "Stable".to_string());
            let _ok = writeln!(
                out,
                "  <text x=\"628\" y=\"{vy:.1}\" font-family=\"Inter, system-ui, sans-serif\" font-size=\"12\" font-weight=\"600\" fill=\"{}\">{}</text>",
                c.fg,
                xml_escape(&truncate_chars(&vol.mount_point, 26))
            );
            let _ok = writeln!(
                out,
                "  <text x=\"1156\" y=\"{vy:.1}\" font-family=\"ui-monospace, monospace\" font-size=\"12\" fill=\"{}\" text-anchor=\"end\">{}</text>",
                c.warning,
                xml_escape(&eta)
            );
        }
    } else {
        let _ok = writeln!(
            out,
            "  <text x=\"628\" y=\"472\" font-family=\"Inter, system-ui, sans-serif\" font-size=\"12\" fill=\"{}\">No forecast samples collected yet.</text>",
            c.muted
        );
    }

    out.push_str("</svg>\n");
    out
}

fn render_space_lens_svg(state: &AppState, c: &SvgColors, now: DateTime<Utc>) -> String {
    let mut out = String::with_capacity(8192);
    let lang = state.language;
    let ts = now.format("%Y-%m-%d %H:%M UTC").to_string();
    let title = format!("Broomie TUI — {}", tr(lang, "disk.sub_tree"));
    let sub = state
        .disk_tree
        .as_ref()
        .map(|n| {
            format!(
                "{} · {} ({} files)",
                n.path.display(),
                format_bytes(lang, n.size_bytes),
                n.file_count
            )
        })
        .unwrap_or_else(|| state.disk_root.display().to_string());
    write_svg_header(&mut out, c, &title, &sub, &ts);

    let _ok = writeln!(
        out,
        "  <rect x=\"24\" y=\"104\" width=\"604\" height=\"634\" rx=\"12\" fill=\"{}\" stroke=\"{}\" stroke-width=\"1\"/>",
        c.surface, c.border
    );
    let _ok = writeln!(
        out,
        "  <text x=\"42\" y=\"134\" font-family=\"Inter, system-ui, sans-serif\" font-size=\"15\" font-weight=\"600\" fill=\"{}\">Treemap</text>",
        c.fg
    );
    let _ok = writeln!(
        out,
        "  <rect x=\"648\" y=\"104\" width=\"528\" height=\"634\" rx=\"12\" fill=\"{}\" stroke=\"{}\" stroke-width=\"1\"/>",
        c.surface, c.border
    );
    let _ok = writeln!(
        out,
        "  <text x=\"666\" y=\"134\" font-family=\"Inter, system-ui, sans-serif\" font-size=\"15\" font-weight=\"600\" fill=\"{}\">Sunburst</text>",
        c.fg
    );

    if let Some(tree) = &state.disk_tree {
        let tile_colors = [
            &c.accent,
            &c.accent_2,
            &c.info,
            &c.success,
            &c.warning,
            &c.danger,
        ];
        let mut children: Vec<&DiskTreeNode> =
            tree.children.iter().filter(|n| n.size_bytes > 0).collect();
        children.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
        if children.is_empty() && tree.size_bytes > 0 {
            children.push(tree);
        }

        // Stacked proportional bars / treemap tiles
        let total = tree.size_bytes.max(1) as f32;
        let mut cur_y = 154.0_f32;
        let box_h_avail = 564.0_f32;
        for (idx, child) in children.iter().take(10).enumerate() {
            let frac = (child.size_bytes as f32 / total).clamp(0.04, 1.0);
            let h = (box_h_avail * frac).clamp(26.0, box_h_avail - (cur_y - 154.0));
            if cur_y + h > 722.0 {
                break;
            }
            let col = tile_colors[idx % tile_colors.len()];
            let _ok = writeln!(
                out,
                "  <rect x=\"42\" y=\"{cur_y:.1}\" width=\"568\" height=\"{:.1}\" rx=\"6\" fill=\"{col}\" stroke=\"{}\" stroke-width=\"1\"/>",
                (h - 4.0).max(16.0),
                c.bg
            );
            let _ok = writeln!(
                out,
                "  <text x=\"54\" y=\"{:.1}\" font-family=\"Inter, system-ui, sans-serif\" font-size=\"12\" font-weight=\"600\" fill=\"#ffffff\">{}</text>",
                cur_y + 16.0,
                xml_escape(&truncate_chars(&child.name, 36))
            );
            let _ok = writeln!(
                out,
                "  <text x=\"598\" y=\"{:.1}\" font-family=\"ui-monospace, monospace\" font-size=\"12\" fill=\"#ffffff\" text-anchor=\"end\">{}</text>",
                cur_y + 16.0,
                xml_escape(&format_bytes(lang, child.size_bytes))
            );
            cur_y += h;
        }

        // Sunburst rings on right
        let sb_cx = 912.0_f32;
        let sb_cy = 340.0_f32;
        let r_in = 62.0_f32;
        let r_out = 138.0_f32;
        let mut start = -std::f32::consts::FRAC_PI_2;
        for (idx, child) in children.iter().take(10).enumerate() {
            let sweep = ((child.size_bytes as f32 / total) * std::f32::consts::TAU)
                .min(std::f32::consts::TAU - 0.01);
            if sweep <= 0.01 {
                continue;
            }
            let end = start + sweep;
            let ox0 = sb_cx + r_out * start.cos();
            let oy0 = sb_cy + r_out * start.sin();
            let ox1 = sb_cx + r_out * end.cos();
            let oy1 = sb_cy + r_out * end.sin();
            let in_x1 = sb_cx + r_in * end.cos();
            let in_y1 = sb_cy + r_in * end.sin();
            let in_x0 = sb_cx + r_in * start.cos();
            let in_y0 = sb_cy + r_in * start.sin();
            let large = u8::from(sweep > std::f32::consts::PI);
            let col = tile_colors[idx % tile_colors.len()];
            let _ok = writeln!(
                out,
                "  <path d=\"M {ox0:.2} {oy0:.2} A {r_out:.2} {r_out:.2} 0 {large} 1 {ox1:.2} {oy1:.2} L {in_x1:.2} {in_y1:.2} A {r_in:.2} {r_in:.2} 0 {large} 0 {in_x0:.2} {in_y0:.2} Z\" fill=\"{col}\" stroke=\"{}\" stroke-width=\"1.2\"/>",
                c.bg
            );
            start = end;
        }
        let _ok = writeln!(
            out,
            "  <text x=\"{sb_cx}\" y=\"{:.1}\" font-family=\"ui-monospace, monospace\" font-size=\"15\" font-weight=\"700\" fill=\"{}\" text-anchor=\"middle\">{}</text>",
            sb_cy + 5.0,
            c.fg,
            xml_escape(&format_bytes(lang, tree.size_bytes))
        );
    } else {
        let _ok = writeln!(
            out,
            "  <text x=\"42\" y=\"174\" font-family=\"Inter, system-ui, sans-serif\" font-size=\"13\" fill=\"{}\">No Space Lens scan data available.</text>",
            c.muted
        );
    }

    out.push_str("</svg>\n");
    out
}

/// Renders an SVG report for the active TUI view (`Dashboard`, `Monitor`, or `Space Lens`).
pub fn render_tui_view_svg(state: &AppState) -> Result<(String, &'static str), String> {
    render_tui_view_svg_at(state, Utc::now())
}

/// Renders a deterministic SVG report for the active TUI view at `now`.
pub fn render_tui_view_svg_at(
    state: &AppState,
    now: DateTime<Utc>,
) -> Result<(String, &'static str), String> {
    let pal = state.palette();
    let colors = SvgColors::from_palette(&pal);
    match state.active_tab {
        TabId::Dashboard => Ok((render_dashboard_svg(state, &colors, now), "dashboard")),
        TabId::Monitor => Ok((render_monitor_svg(state, &colors, now), "monitor")),
        TabId::Disk if state.disk_subview == DiskSubView::Tree => {
            Ok((render_space_lens_svg(state, &colors, now), "space-lens"))
        }
        _ => Err("SVG export is supported on Dashboard, Monitor, and Space Lens views".to_string()),
    }
}

/// Renders and atomically saves the active TUI view SVG snapshot into the Broomie exports dir.
pub fn save_tui_view_svg(state: &AppState) -> Result<PathBuf, String> {
    let now = Utc::now();
    let (svg, slug) = render_tui_view_svg_at(state, now)?;
    let base_dir = if state.paths.data_dir.is_absolute() {
        state.paths.data_dir.join("exports")
    } else if state.paths.home.is_absolute() {
        state.paths.home.join(".broomie-exports")
    } else {
        std::env::temp_dir().join("broomie-exports")
    };
    let stamp = now.format("%Y%m%d-%H%M%S");
    let mut dest = base_dir.join(format!("broomie-tui-{slug}-{stamp}.svg"));
    if dest.exists() {
        for n in 1..1000 {
            let candidate = base_dir.join(format!("broomie-tui-{slug}-{stamp}-{n}.svg"));
            if !candidate.exists() {
                dest = candidate;
                break;
            }
        }
    }
    atomic_write_bytes(&dest, svg.as_bytes()).map_err(|e| e.to_string())?;
    Ok(dest)
}
