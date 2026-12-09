use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

/// Minimum allowed GUI font scale multiplier (`0.9x`).
pub const FONT_SCALE_MIN: f32 = 0.9;
/// Maximum allowed GUI font scale multiplier (`1.3x`).
pub const FONT_SCALE_MAX: f32 = 1.3;
/// Default GUI font scale multiplier (`1.0x`).
pub const FONT_SCALE_DEFAULT: f32 = 1.0;
/// Discrete preset steps exposed in Appearance / Accessibility settings and shortcuts.
pub const FONT_SCALE_PRESETS: [f32; 5] = [0.9, 1.0, 1.1, 1.2, 1.3];

const GUI_PREFS_FILENAME: &str = "gui_prefs.json";
static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn default_font_scale() -> f32 {
    FONT_SCALE_DEFAULT
}

/// Persisted GUI accessibility & appearance preferences stored alongside `config.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuiUiPreferences {
    /// UI typography scale multiplier clamped to `[0.9, 1.3]`.
    #[serde(default = "default_font_scale")]
    pub font_scale: f32,
    /// When `true`, animated transitions, pulsing dots, and spinner ticks are suppressed.
    #[serde(default)]
    pub reduced_motion: bool,
}

impl Default for GuiUiPreferences {
    fn default() -> Self {
        Self {
            font_scale: FONT_SCALE_DEFAULT,
            reduced_motion: false,
        }
    }
}

/// Clamps a font scale factor to `[0.9, 1.3]` and normalizes floating-point noise.
#[must_use]
pub fn clamp_font_scale(scale: f32) -> f32 {
    if !scale.is_finite() {
        return FONT_SCALE_DEFAULT;
    }
    let clamped = scale.clamp(FONT_SCALE_MIN, FONT_SCALE_MAX);
    (clamped * 100.0).round() / 100.0
}

/// Steps the font scale by `delta_steps` increments of `0.1x` within `[0.9, 1.3]`.
#[must_use]
pub fn step_font_scale(current: f32, delta_steps: i32) -> f32 {
    let base_tenths = (clamp_font_scale(current) * 10.0).round() as i32;
    let next_tenths = base_tenths.saturating_add(delta_steps).clamp(9, 13);
    next_tenths as f32 / 10.0
}

/// Returns the matching preset index (`0..=4`) when `scale` aligns with a `0.1x` step.
#[must_use]
pub fn font_scale_preset_index(scale: f32) -> Option<usize> {
    let clamped = clamp_font_scale(scale);
    FONT_SCALE_PRESETS
        .iter()
        .position(|&p| (p - clamped).abs() <= 0.025)
}

/// Formats a font scale multiplier for display (e.g. `"1.0×"`).
#[must_use]
pub fn format_font_scale_label(scale: f32) -> String {
    format!("{:.1}×", clamp_font_scale(scale))
}

/// Parses a boolean flag from `BROOMIE_REDUCED_MOTION` or `PREFERS_REDUCED_MOTION`.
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

/// Returns the preferences file path inside `config_dir`.
#[must_use]
pub fn gui_prefs_path(config_dir: &Path) -> PathBuf {
    config_dir.join(GUI_PREFS_FILENAME)
}

/// Atomically writes `bytes` to `dest` via a sibling temporary file + `sync_all` + `rename`.
pub fn atomic_write_bytes(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let pid = std::process::id();
    let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("broomie");
    let tmp_path = parent.join(format!(".{file_name}.tmp-{pid}-{seq}"));
    let write_res = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, dest)?;
        Ok(())
    })();
    if write_res.is_err() {
        drop(std::fs::remove_file(&tmp_path));
    }
    write_res
}

/// Loads persisted [`GuiUiPreferences`] from `config_dir/gui_prefs.json`, returning defaults on
/// missing or unreadable files.
#[must_use]
pub fn load_gui_ui_prefs(config_dir: &Path) -> GuiUiPreferences {
    let path = gui_prefs_path(config_dir);
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return GuiUiPreferences::default();
    };
    let mut prefs: GuiUiPreferences = serde_json::from_str(&raw).unwrap_or_default();
    prefs.font_scale = clamp_font_scale(prefs.font_scale);
    prefs
}

/// Atomically saves [`GuiUiPreferences`] to `config_dir/gui_prefs.json`.
pub fn save_gui_ui_prefs(config_dir: &Path, prefs: &GuiUiPreferences) -> std::io::Result<()> {
    let normalized = GuiUiPreferences {
        font_scale: clamp_font_scale(prefs.font_scale),
        reduced_motion: prefs.reduced_motion,
    };
    let bytes = serde_json::to_vec_pretty(&normalized)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    atomic_write_bytes(&gui_prefs_path(config_dir), &bytes)
}
