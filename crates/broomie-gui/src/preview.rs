//! Headless UI preview scenes, pure-CPU PNG snapshot rendering (`CpuPainter`),
//! and automated layout/accessibility auditing for AI agents and visual regression checks.

#[cfg(feature = "rune-ui")]
use std::path::Path;

use broomie_core::platform::{LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel};
use broomie_core::{BroomieConfig, Language, ThemeKind};

use crate::state::{
    AppsSubView, DevCachesSubView, DiskSubView, GuiSection, GuiState, OptimizeSubView,
    RadarSubView, RecoverySubTab,
};

/// Metadata describing a named Rune preview scene.
#[derive(Debug, Clone, Copy)]
pub struct PreviewSceneMeta {
    pub id: &'static str,
    pub title: &'static str,
    pub viewport: (f32, f32),
    pub dark: bool,
}

/// Curated set of preview scenes covering every workspace, light/dark/VI themes, and narrow width.
pub const PREVIEW_SCENES: &[PreviewSceneMeta] = &[
    PreviewSceneMeta {
        id: "dashboard-dark",
        title: "Home Dashboard (Dark)",
        viewport: (1280.0, 820.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "dashboard-light",
        title: "Home Dashboard (Light)",
        viewport: (1280.0, 820.0),
        dark: false,
    },
    PreviewSceneMeta {
        id: "dashboard-vi",
        title: "Home Dashboard (Vietnamese)",
        viewport: (1280.0, 820.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "cleaner",
        title: "Cleanup / System & Junk",
        viewport: (1280.0, 820.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "dev-caches",
        title: "Cleanup / Developer Cleanup",
        viewport: (1280.0, 820.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "disk",
        title: "Storage / Space Lens Treemap",
        viewport: (1280.0, 820.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "recovery",
        title: "Recovery & CoW Vault",
        viewport: (1280.0, 820.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "monitor",
        title: "Monitor / Live Telemetry",
        viewport: (1280.0, 820.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "agents",
        title: "Monitor / Coding Agents (40+ Harnesses)",
        viewport: (1280.0, 820.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "apps",
        title: "Apps / Uninstaller & Inspector",
        viewport: (1280.0, 820.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "optimize",
        title: "Optimize & Utilities",
        viewport: (1280.0, 820.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "settings",
        title: "Settings",
        viewport: (1280.0, 820.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "update",
        title: "Update Center",
        viewport: (1280.0, 820.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "about",
        title: "About Broomie",
        viewport: (1280.0, 820.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "logs",
        title: "Activity & Error Logs",
        viewport: (1280.0, 820.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "narrow-960",
        title: "Narrow Viewport Check (960x620)",
        viewport: (960.0, 620.0),
        dark: true,
    },
];

/// Looks up a preview scene by id.
pub fn find_preview_scene(scene_id: &str) -> Option<&'static PreviewSceneMeta> {
    PREVIEW_SCENES.iter().find(|s| s.id == scene_id)
}

/// Applies a named preview scene preset onto an existing [`GuiState`].
pub fn apply_scene_preset(state: &mut GuiState, scene_id: &str) {
    state.busy = false;
    state.active_slot_count = 0;
    state.settings_dirty = false;
    state.config.theme = ThemeKind::Adaptive;
    state.config.lang = Language::En;
    state.settings_draft = state.config.clone();

    match scene_id {
        "dashboard-dark" | "default" => {
            state.section = GuiSection::Dashboard;
        }
        "dashboard-light" => {
            state.section = GuiSection::Dashboard;
            state.config.theme = ThemeKind::StudioLight;
            state.settings_draft.theme = ThemeKind::StudioLight;
        }
        "dashboard-vi" => {
            state.section = GuiSection::Dashboard;
            state.config.lang = Language::Vi;
            state.settings_draft.lang = Language::Vi;
        }
        "cleaner" => {
            state.section = GuiSection::Cleaner;
        }
        "dev-caches" => {
            state.section = GuiSection::DevCaches;
            state.dev_caches_subview = DevCachesSubView::DevCaches;
        }
        "disk" => {
            state.section = GuiSection::Disk;
            state.disk_subview = DiskSubView::SpaceLens;
        }
        "recovery" => {
            state.section = GuiSection::Recovery;
            state.recovery.sub_tab = RecoverySubTab::TrashUndo;
        }
        "monitor" => {
            state.section = GuiSection::Monitor;
        }
        "agents" => {
            state.section = GuiSection::Agents;
            if let Some(first) = state.flattened_agents().first() {
                state.selected_agent_pid = Some(first.pid);
                #[cfg(feature = "rune-ui")]
                state.widgets.inspector_pane.set_open(true);
            }
        }
        "apps" => {
            state.section = GuiSection::AppsStartup;
            state.apps_subview = AppsSubView::Uninstaller;
            #[cfg(feature = "rune-ui")]
            state.widgets.app_icons.preload_sync(&state.installed_apps);
            if let Some(first) = state.installed_apps.first() {
                state.selected_app_id = Some(first.identifier.clone());
                #[cfg(feature = "rune-ui")]
                state.widgets.inspector_pane.set_open(true);
            }
        }
        "optimize" => {
            state.section = GuiSection::Optimize;
            state.optimize_subview = OptimizeSubView::Rules;
            #[cfg(feature = "rune-ui")]
            state.widgets.inspector_pane.set_open(true);
        }
        "settings" => {
            state.section = GuiSection::Settings;
        }
        "update" => {
            state.section = GuiSection::Update;
        }
        "about" => {
            state.section = GuiSection::About;
        }
        "logs" => {
            state.section = GuiSection::Logs;
            state.radar_subview = RadarSubView::WritersGrowth;
            #[cfg(feature = "rune-ui")]
            state.widgets.inspector_pane.set_open(true);
        }
        "narrow-960" => {
            state.section = GuiSection::Dashboard;
        }
        _ => {
            state.section = GuiSection::Dashboard;
        }
    }
}

/// Constructs a lightweight deterministic [`GuiState`] for standalone headless CLI previews
/// (`broomie-gui --scene <name> --snap ...`) without touching the live daemon or host disk.
pub fn build_standalone_preview_state(scene_id: &str) -> GuiState {
    let profile = PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: std::env::consts::ARCH.to_string(),
        hostname: "broomie-preview".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: Some("Hyprland".to_string()),
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    };
    let mut state = GuiState::new(profile, BroomieConfig::default());
    state.status_message = "Preview mode (deterministic)".to_string();
    apply_scene_preset(&mut state, scene_id);
    state
}

/// Automated layout and accessibility inspection metrics computed from [`rune::Runtime::elements`].
#[derive(Debug, Clone, Default)]
pub struct LayoutAuditReport {
    pub total_elements: usize,
    pub toolbar_count: usize,
    pub overflow_elements: Vec<String>,
    pub empty_toolbars: usize,
    pub debug_leak_texts: Vec<String>,
    pub traffic_light_overlaps: Vec<String>,
}

/// Audits a settled [`rune::Runtime<GuiState>`] for common visual & layout defects.
#[cfg(feature = "rune-ui")]
pub fn audit_runtime_layout(
    rt: &rune::Runtime<GuiState>,
    viewport: (f32, f32),
) -> LayoutAuditReport {
    let elements = rt.elements();
    let mut report = LayoutAuditReport {
        total_elements: elements.len(),
        ..LayoutAuditReport::default()
    };

    for el in &elements {
        if el.exiting || el.opacity <= 0.01 {
            continue;
        }
        let [x, y, w, h] = el.rect;
        if el.role == "toolbar" || el.key.as_deref() == Some("toolbar") {
            report.toolbar_count += 1;
            if w > 0.0 && h > 0.0 && el.label.is_none() && el.text.is_none() {
                // Check if any visible child sits inside this toolbar rect
                let has_child_inside = elements.iter().any(|other| {
                    !other.exiting
                        && other.path != el.path
                        && other.path.starts_with(&el.path)
                        && (other.text.is_some()
                            || other.role == "button"
                            || other.role == "textbox")
                        && other.rect[2] > 0.0
                        && other.rect[3] > 0.0
                });
                if !has_child_inside {
                    report.empty_toolbars += 1;
                }
            }
        }
        // Horizontal overflow check (ignore off-screen elements inside scrolled viewports
        // that have negative x or are non-visible; flag visible elements extending past right edge)
        if w > 0.0 && h > 0.0 && x >= 0.0 && x + w > viewport.0 + 2.0 {
            let desc = format!(
                "{} (role={}, rect=[{:.1},{:.1},{:.1},{:.1}])",
                el.key.as_deref().unwrap_or(&el.path),
                el.role,
                x,
                y,
                w,
                h
            );
            if report.overflow_elements.len() < 12 {
                report.overflow_elements.push(desc);
            }
        }
        if let Some(txt) = &el.text
            && (txt.contains("Some(") || txt.contains("Err(") || txt.contains("GuiSection::"))
            && report.debug_leak_texts.len() < 12
        {
            report.debug_leak_texts.push(txt.clone());
        }
        // Interactive control overlapping macOS traffic light zone (0..74, 0..38) when titlebar inset active
        if el.focusable
            && el.key.as_deref() != Some("sidebar-toggle")
            && w > 0.0
            && h > 0.0
            && x < 68.0
            && y < 32.0
            && x + w > 4.0
            && y + h > 4.0
            && report.traffic_light_overlaps.len() < 8
        {
            report.traffic_light_overlaps.push(format!(
                "{} (rect=[{:.1},{:.1},{:.1},{:.1}])",
                el.key.as_deref().unwrap_or(&el.path),
                x,
                y,
                w,
                h
            ));
        }
    }

    report
}

/// Renders a settled [`rune::Runtime<GuiState>`] to a pixel-accurate PNG using Rune's pure-CPU
/// multi-threaded [`rune::render::cpu_boot::CpuPainter`] (zero GPU / zero Vulkan / zero display server).
#[cfg(feature = "rune-ui")]
pub fn render_runtime_png_cpu(
    rt: &mut rune::Runtime<GuiState>,
    out_path: &Path,
) -> Result<(u32, u32), String> {
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    let mut painter = rune::render::cpu_boot::CpuPainter::new(4);
    let pixels = painter.capture_subtree(rt, "broomie-root")?;

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }

    let dims = pixels
        .with_rgba(|w, h, rgba| {
            image::save_buffer_with_format(
                out_path,
                rgba,
                w,
                h,
                image::ColorType::Rgba8,
                image::ImageFormat::Png,
            )
            .map(|()| (w, h))
            .map_err(|e| format!("failed to encode PNG {}: {e}", out_path.display()))
        })
        .ok_or_else(|| "CpuPainter returned empty Pixels buffer".to_string())??;

    Ok(dims)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dashboard_light_preview_preset_uses_studio_light_theme() {
        let state = build_standalone_preview_state("dashboard-light");
        assert_eq!(state.section, GuiSection::Dashboard);
        assert_eq!(state.config.theme, ThemeKind::StudioLight);
        assert_eq!(state.settings_draft.theme, ThemeKind::StudioLight);
    }
}
