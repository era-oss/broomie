//! 5-group navigation sidebar with Overview anchor, crisp 16x16 SVG icons, single-purpose semantic
//! badges, clickable brand About trigger, quick Command Palette trigger, pinned Activity/Error Logs,
//! UI mode switcher, and Daemon status footer with opt-in native OS Sidebar vibrancy.

use broomie_core::monitor::SmartHealthGrade;
use broomie_core::{BackendMode, Language, OptimizationSeverity, ThemeKind};
use broomie_i18n::tr;
use rune::{
    Anim, Color, El, Icon, LoopSpec, SystemMaterial, TextStyle, Tx, col, el, icon, row, spacer,
    text,
};
use rune_kit::glyphs;
use rune_kit::shell::{Sidebar, SidebarRow};

use crate::components::inspector::h_divider;
use crate::state::{
    GuiAction, GuiSection, GuiSidebarGroup, GuiState, PermissionRequirement, PermissionStatus,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

/// Full-color vector Broomie app emblem loaded directly from the master SVG and rasterized
/// natively via Rune's `resvg` color icon pipeline at device pixel density.
pub(crate) static ICON_BRAND: Icon = Icon {
    name: "broomie-brand",
    view: 1024.0,
    body: include_str!("../../../../assets/icons/broomie.svg"),
};

static ICON_HOME: Icon = Icon {
    name: "broomie-home",
    view: 16.0,
    body: r#"<path d="M2.5 7.2L8 2.5L13.5 7.2V13H10V9.5H6V13H2.5V7.2Z" stroke="currentColor" stroke-width="1.25" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_CLEANUP: Icon = Icon {
    name: "broomie-cleanup",
    view: 16.0,
    body: r#"<path d="M9.5 2L14 6.5L6.5 14H2V9.5L9.5 2Z" stroke="currentColor" stroke-width="1.25" stroke-linejoin="round" fill="none"/><path d="M7.5 4L12 8.5" stroke="currentColor" stroke-width="1.25"/>"#,
};
static ICON_DEV_CACHES: Icon = Icon {
    name: "broomie-dev-caches",
    view: 16.0,
    body: r#"<path d="M5.2 4.5L2 8L5.2 11.5M10.8 4.5L14 8L10.8 11.5M9 3.2L7 12.8" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_STORAGE: Icon = Icon {
    name: "broomie-storage",
    view: 16.0,
    body: r#"<ellipse cx="8" cy="4.5" rx="5.5" ry="2.2" stroke="currentColor" stroke-width="1.25" fill="none"/><path d="M2.5 4.5V11.5C2.5 12.7 5 13.7 8 13.7C11 13.7 13.5 12.7 13.5 11.5V4.5" stroke="currentColor" stroke-width="1.25" fill="none"/>"#,
};
static ICON_SCHEDULES: Icon = Icon {
    name: "broomie-schedules",
    view: 16.0,
    body: r#"<rect x="2.2" y="3.2" width="11.6" height="10.6" rx="1.6" stroke="currentColor" stroke-width="1.25" fill="none"/><path d="M2.2 6.5H13.8M5.2 1.8V4.2M10.8 1.8V4.2" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/><path d="M8 8.6V10.6L9.6 11.6" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_APPS: Icon = Icon {
    name: "broomie-apps",
    view: 16.0,
    body: r#"<rect x="2.2" y="2.2" width="4.8" height="4.8" rx="1.2" stroke="currentColor" stroke-width="1.25" fill="none"/><rect x="9" y="2.2" width="4.8" height="4.8" rx="1.2" stroke="currentColor" stroke-width="1.25" fill="none"/><rect x="2.2" y="9" width="4.8" height="4.8" rx="1.2" stroke="currentColor" stroke-width="1.25" fill="none"/><rect x="9" y="9" width="4.8" height="4.8" rx="1.2" stroke="currentColor" stroke-width="1.25" fill="none"/>"#,
};
static ICON_OPTIMIZE: Icon = Icon {
    name: "broomie-optimize",
    view: 16.0,
    body: r#"<path d="M9.2 1.8L3.5 9H8L6.8 14.2L12.5 7H8L9.2 1.8Z" stroke="currentColor" stroke-width="1.25" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_RECOVERY: Icon = Icon {
    name: "broomie-recovery",
    view: 16.0,
    body: r#"<path d="M3.3 5.0A5.5 5.5 0 1 1 2.9 10.1" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" fill="none"/><path d="M2.8 2.4V5.3H5.7" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M8 5.2V8.2L10.2 9.5" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_MONITOR: Icon = Icon {
    name: "broomie-monitor",
    view: 16.0,
    body: r#"<path d="M1.5 8.5H4.2L6 4L9.5 12L11.5 8.5H14.5" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_AGENTS: Icon = Icon {
    name: "broomie-agents",
    view: 16.0,
    body: r#"<rect x="3.5" y="3.5" width="9" height="9" rx="2" stroke="currentColor" stroke-width="1.25" fill="none"/><path d="M6 1.5V3.5M10 1.5V3.5M6 12.5V14.5M10 12.5V14.5M1.5 6H3.5M1.5 10H3.5M12.5 6H14.5M12.5 10H14.5" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/><circle cx="8" cy="8" r="1.4" stroke="currentColor" stroke-width="1.25" fill="none"/>"#,
};
static ICON_RADAR: Icon = Icon {
    name: "broomie-radar",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="5.6" stroke="currentColor" stroke-width="1.25" fill="none"/><circle cx="8" cy="8" r="2.6" stroke="currentColor" stroke-width="1.25" fill="none"/><path d="M8 8L12 4" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/>"#,
};
static ICON_SETTINGS: Icon = Icon {
    name: "broomie-settings",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="2.4" stroke="currentColor" stroke-width="1.25" fill="none"/><path d="M8 1.8V3.4M8 12.6V14.2M1.8 8H3.4M12.6 8H14.2M3.6 3.6L4.7 4.7M11.3 11.3L12.4 12.4M12.4 3.6L11.3 4.7M4.7 11.3L3.6 12.4" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/>"#,
};
static ICON_UPDATE: Icon = Icon {
    name: "broomie-update",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="5.6" stroke="currentColor" stroke-width="1.25" fill="none"/><path d="M8 10.6V5.4M5.8 7.6L8 5.4L10.2 7.6" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_ABOUT: Icon = Icon {
    name: "broomie-about",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="5.6" stroke="currentColor" stroke-width="1.25" fill="none"/><path d="M8 7.2V11.2" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/><path d="M8 4.8V5.1" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>"#,
};
static ICON_LOGS: Icon = Icon {
    name: "broomie-logs",
    view: 16.0,
    body: r#"<rect x="2.5" y="2" width="11" height="12" rx="1.5" stroke="currentColor" stroke-width="1.25" fill="none"/><path d="M5 5.5H11M5 8.5H11M5 11.5H8.5" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/>"#,
};

pub(crate) fn section_icon(section: GuiSection) -> &'static Icon {
    match section {
        GuiSection::Dashboard => &ICON_HOME,
        GuiSection::Cleaner => &ICON_CLEANUP,
        GuiSection::DevCaches => &ICON_DEV_CACHES,
        GuiSection::Disk => &ICON_STORAGE,
        GuiSection::Schedules => &ICON_SCHEDULES,
        GuiSection::AppsStartup => &ICON_APPS,
        GuiSection::Optimize => &ICON_OPTIMIZE,
        GuiSection::Recovery => &ICON_RECOVERY,
        GuiSection::Monitor => &ICON_MONITOR,
        GuiSection::Agents => &ICON_AGENTS,
        GuiSection::JunkRadar => &ICON_RADAR,
        GuiSection::Settings => &ICON_SETTINGS,
        GuiSection::Update => &ICON_UPDATE,
        GuiSection::About => &ICON_ABOUT,
        GuiSection::Logs => &ICON_LOGS,
    }
}

fn sidebar_section_badge(
    state: &GuiState,
    theme: &BroomieTheme,
    section: GuiSection,
) -> Option<(String, Color, Color)> {
    let k = &theme.kit;
    match section {
        GuiSection::Dashboard | GuiSection::Recovery | GuiSection::About => None,
        GuiSection::Cleaner => {
            let count = state.scan_summary.as_ref().map_or(0, |s| {
                s.items.len().saturating_sub(state.dev_cache_items().len())
            });
            (count > 0).then(|| (count.to_string(), k.c.layer_03, k.c.text_muted))
        }
        GuiSection::DevCaches => {
            let count = state.dev_cache_items().len();
            (count > 0).then(|| (count.to_string(), k.c.layer_03, k.c.text_muted))
        }
        GuiSection::Disk => {
            let count = state.collector_basket.len();
            (count > 0).then(|| (count.to_string(), k.c.layer_03, k.c.text_muted))
        }
        GuiSection::Schedules => {
            let count = state
                .ensured_draft_hygiene_profiles()
                .iter()
                .filter(|p| p.enabled)
                .count();
            (count > 0).then(|| (count.to_string(), k.c.success.bg, k.c.success.fg))
        }
        GuiSection::AppsStartup => {
            let outdated = state
                .outdated_report
                .as_ref()
                .map_or(0, |r| r.packages.len());
            let total = outdated + state.orphaned_app_data.len();
            (total > 0).then(|| (total.to_string(), k.c.layer_03, k.c.text_muted))
        }
        GuiSection::Optimize => {
            let count = state.optimizations.as_ref().map_or(0, |r| {
                r.recommendations
                    .iter()
                    .filter(|rec| {
                        matches!(
                            rec.severity,
                            OptimizationSeverity::Critical | OptimizationSeverity::Warning
                        )
                    })
                    .count()
            });
            (count > 0).then(|| (count.to_string(), k.c.warning.bg, k.c.warning.fg))
        }
        GuiSection::Monitor => {
            let alerts = state
                .predictive_smart_reports
                .iter()
                .filter(|r| {
                    matches!(
                        r.grade,
                        SmartHealthGrade::Warning | SmartHealthGrade::Failing
                    )
                })
                .count();
            (alerts > 0).then(|| (alerts.to_string(), k.c.warning.bg, k.c.warning.fg))
        }
        GuiSection::Agents => state.agents.as_ref().and_then(|ag| {
            let anomalies = ag.zombie_count
                + ag.orphan_count
                + ag.runaway_count
                + ag.duplicate_mcp_alerts.len();
            (anomalies > 0).then(|| (anomalies.to_string(), k.c.warning.bg, k.c.warning.fg))
        }),
        GuiSection::JunkRadar => {
            let unack = state
                .sentinel_events
                .iter()
                .filter(|e| !e.acknowledged)
                .count();
            (unack > 0).then(|| (unack.to_string(), k.c.warning.bg, k.c.warning.fg))
        }
        GuiSection::Settings => {
            let missing_required = state.permissions_snapshot.entries.iter().any(|p| {
                p.requirement == PermissionRequirement::Required
                    && matches!(p.status, PermissionStatus::ActionRequired)
            });
            missing_required.then(|| ("!".to_string(), k.c.danger.bg, k.c.danger.fg))
        }
        GuiSection::Update => state.update_check.as_ref().and_then(|upd| {
            (upd.update_available && !state.config.is_update_version_skipped(&upd.latest_version))
                .then(|| {
                    (
                        format!("v{}", broomie_core::strip_v_prefix(&upd.latest_version)),
                        k.c.info.bg,
                        k.c.info.fg,
                    )
                })
        }),
        GuiSection::Logs => (state.unread_error_count > 0).then(|| {
            (
                state.unread_error_count.to_string(),
                k.c.danger.bg,
                k.c.danger.fg,
            )
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn sidebar_nav_row<S: GuiHost>(
    theme: &BroomieTheme,
    label: &str,
    a11y_label: Option<String>,
    icon_glyph: &'static Icon,
    nav_key: &'static str,
    selected: bool,
    detail: Option<String>,
    badge: Option<(String, Color, Color)>,
    on_select: impl Fn(&mut S, &mut Tx) + 'static,
) -> El {
    let k = &theme.kit;
    let c = &k.c;
    let high_contrast = theme.is_high_contrast();
    let height = k.text_size(28.0);
    let icon_color = if selected {
        if high_contrast {
            c.text_base
        } else {
            c.bg_accent
        }
    } else {
        c.icon_muted
    };
    let text_color = if selected { c.text_base } else { c.text_muted };
    let text_font = if selected {
        TextStyle {
            weight: 600.0,
            ..k.ty.ui
        }
    } else {
        k.ty.ui
    };
    let desc = [
        detail.as_deref(),
        badge.as_ref().map(|(text_val, _, _)| text_val.as_str()),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(", ");

    let mut r = row()
        .label(a11y_label.unwrap_or_else(|| label.to_string()))
        .description(desc)
        .w_full()
        .h(height)
        .pr(8.0)
        .gap(6.0)
        .center_y()
        .radius(k.radius.md)
        .motion(k.motion.control)
        .hover_group()
        .hover_motion(Anim::INSTANT, Anim::INSTANT)
        .focusable(true)
        .focus_selected(selected);

    r = if selected { r.pl(4.0) } else { r.pl(13.0) };
    r = k.interactive(r);
    if selected {
        r = r.fill(c.pressed);
        if high_contrast {
            r = r.border(1.5, c.border_strong);
        }
        r = r.child(
            el().key(format!("{nav_key}-accent-pill"))
                .w(3.0)
                .h(16.0)
                .radius(1.5)
                .fill(c.bg_accent)
                .a11y_hidden(),
        );
    }

    r = r
        .child(
            icon(icon_glyph, k.text_size(16.0))
                .key("icon")
                .color(icon_color)
                .a11y_hidden(),
        )
        .child(
            text(label.to_string())
                .key("label")
                .font(text_font)
                .color(text_color)
                .truncate()
                .grow(1.0)
                .shrink()
                .a11y_hidden(),
        );

    if let Some(d) = detail {
        r = r.child(
            text(d)
                .key("detail")
                .font(k.ty.small)
                .color(c.text_faint)
                .a11y_hidden(),
        );
    }

    if let Some((badge_text, badge_bg, badge_fg)) = badge {
        let mut pill = row()
            .a11y_hidden()
            .key("badge")
            .h(k.text_size(16.0))
            .px(5.0)
            .center()
            .radius(k.text_size(8.0))
            .fill(badge_bg)
            .child(text(badge_text).font(k.ty.small_medium).color(badge_fg));
        if high_contrast {
            pill = pill.border(1.0, badge_fg);
        }
        r = r.child(pill);
    }

    // Apply role("listitem") after on_press_tx so the sidebar's keyboard focus group tracks rows.
    r.on_press(on_select).role("listitem").key(nav_key)
}

fn render_section_row<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    section: GuiSection,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let selected = state.section == section;
    let detail = match section {
        GuiSection::About => Some(format!("v{}", env!("CARGO_PKG_VERSION"))),
        _ => None,
    };
    let badge = sidebar_section_badge(state, theme, section);
    sidebar_nav_row(
        theme,
        section.localized_label(lang),
        None,
        section_icon(section),
        section.nav_key(),
        selected,
        detail,
        badge,
        move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::Navigate(section));
        },
    )
}

/// Renders the 5-group navigation sidebar (`Overview` + 5 named groups + pinned footer containing
/// `Logs`, `UI Mode`, and `Daemon` runtime pill).
pub fn render_sidebar<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;

    let mut brand_header = row()
        .key("sidebar-brand")
        .role("button")
        .label(tr(lang, "nav.section.about"))
        .w_full()
        .py(4.0)
        .px(6.0)
        .gap(8.0)
        .center_y()
        .radius(k.radius.sm)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::Navigate(GuiSection::About));
        })
        .child(
            el().key("sidebar-brand-mark")
                .size(28.0, 28.0)
                .center()
                .a11y_hidden()
                .child(icon(&ICON_BRAND, 28.0)),
        )
        .child(
            col()
                .gap(1.0)
                .a11y_hidden()
                .child(text("Broomie").font(theme.ty_section).color(k.c.text_base))
                .child(
                    text(format!("v{}", env!("CARGO_PKG_VERSION")))
                        .font(k.ty.small)
                        .color(k.c.text_faint),
                ),
        );
    if !theme.is_high_contrast() {
        brand_header = brand_header.hover_fill(k.c.layer_02);
    }

    let shortcut_hint = if cfg!(target_os = "macos") {
        "⌘K"
    } else {
        "Ctrl+K"
    };
    let palette_row = SidebarRow::new(tr(lang, "nav.palette_btn"))
        .icon(&glyphs::SEARCH)
        .detail(shortcut_hint)
        .height(28.0)
        .on_select(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleCommandPalette);
        })
        .build(k)
        .key("sidebar-palette-btn");

    let mut sb = Sidebar::new()
        .label(tr(lang, "gui.palette.cat_navigation"))
        .header_gap(4.0)
        .header_padding(0.0, 4.0)
        .row_gap(1.0)
        .header(brand_header)
        .header(palette_row)
        .child(render_section_row(
            state,
            theme,
            lang,
            GuiSection::Dashboard,
            dispatch,
        ));

    for group in GuiSidebarGroup::ALL {
        let group_label = group.localized_label(lang);
        let group_header = row()
            .key(group.group_key())
            .role("heading")
            .label(group_label)
            .w_full()
            .pt(8.0)
            .pb(2.0)
            .px(10.0)
            .child(
                text(group_label.to_uppercase())
                    .font(theme.ty_overline)
                    .color(k.c.text_faint)
                    .truncate()
                    .a11y_hidden(),
            );
        sb = sb.child(group_header);
        for &section in group.sections() {
            sb = sb.child(render_section_row(state, theme, lang, section, dispatch));
        }
    }

    // Pinned Footer: 1-click Activity & Error Logs + Standard/Power Toggle + Daemon/Jobs Runtime Pill
    let logs_selected = state.section == GuiSection::Logs;
    let logs_label = tr(lang, "gui.sidebar.activity_logs");
    let logs_a11y = if state.unread_error_count > 0 {
        format!("{logs_label} ({})", state.unread_error_count)
    } else {
        logs_label.to_string()
    };
    let logs_row = sidebar_nav_row(
        theme,
        logs_label,
        Some(logs_a11y),
        &ICON_LOGS,
        GuiSection::Logs.nav_key(),
        logs_selected,
        None,
        sidebar_section_badge(state, theme, GuiSection::Logs),
        move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::Navigate(GuiSection::Logs));
        },
    );

    let active_jobs = state.active_jobs_and_tasks_count();
    let mode_base = match &state.runtime_info.mode {
        BackendMode::Standalone => tr(lang, "hud.mode_standalone").to_string(),
        BackendMode::Daemon {
            pid,
            active_jobs: daemon_active_jobs,
            ..
        } => {
            if *daemon_active_jobs == 0 || active_jobs > 0 {
                format!("Daemon • PID {pid}")
            } else {
                format!(
                    "Daemon • PID {pid} • {daemon_active_jobs} {}",
                    tr(lang, "gui.header.jobs").to_ascii_lowercase()
                )
            }
        }
    };
    let mode_label = if active_jobs > 0 {
        format!(
            "{mode_base} · {active_jobs} {}",
            tr(lang, "gui.header.activity_busy")
        )
    } else {
        mode_base
    };
    let is_daemon = matches!(state.runtime_info.mode, BackendMode::Daemon { .. });
    let (pill_fg, pill_bg, pill_border, dot_color) = if active_jobs > 0 {
        (k.c.info.fg, k.c.info.bg, k.c.info.border, k.c.bg_accent)
    } else if is_daemon {
        (
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
            k.c.success.fg,
        )
    } else {
        (
            k.c.text_muted,
            k.c.layer_02,
            k.c.border_weak,
            k.c.text_faint,
        )
    };
    let mut status_dot = el()
        .key("runtime-status-dot")
        .size(6.0, 6.0)
        .radius(3.0)
        .fill(dot_color)
        .a11y_hidden();
    if should_animate_runtime_status_dot(active_jobs, reduced_motion, state.active_theme()) {
        status_dot = status_dot.looping(LoopSpec::opacity(1.8, 0.0, 0.45, 1.0));
    }
    let runtime_pill = row()
        .key("runtime-mode-pill")
        .role("button")
        .label(mode_label.clone())
        .w_full()
        .min_w(0.0)
        .px(8.0)
        .py(4.0)
        .gap(6.0)
        .center_y()
        .radius(999.0)
        .fill(pill_bg)
        .border(1.0, pill_border)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleJobsDrawer);
        })
        .child(status_dot)
        .child(
            text(mode_label)
                .font(k.ty.small_medium)
                .color(pill_fg)
                .truncate()
                .shrink()
                .min_w(0.0)
                .a11y_hidden(),
        )
        .child(spacer())
        .child(
            icon(&glyphs::CHEVRON_RIGHT, 11.0)
                .color(pill_fg)
                .a11y_hidden(),
        );

    let is_power_mode = state.ui_mode == crate::state::GuiUiMode::Power;
    let ui_mode_toggle = row()
        .key("sidebar-ui-mode-toggle")
        .w_full()
        .gap(4.0)
        .padding(2.0)
        .radius(8.0)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child({
            let mut std_pill = row()
                .key("sidebar-ui-mode-standard")
                .role("button")
                .label(tr(lang, "ui_mode.standard"))
                .grow(1.0)
                .min_w(0.0)
                .justify_center()
                .center_y()
                .gap(4.0)
                .py(3.0)
                .px(6.0)
                .radius(6.0)
                .fill(if !is_power_mode {
                    k.c.info.bg
                } else {
                    k.c.layer_02
                })
                .border(
                    1.0,
                    if !is_power_mode {
                        k.c.info.border
                    } else {
                        k.c.layer_02
                    },
                )
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetUiMode(crate::state::GuiUiMode::Standard),
                    );
                });
            if is_power_mode {
                std_pill = std_pill.hover_fill(k.c.layer_03);
            }
            std_pill.child(
                text(tr(lang, "ui_mode.standard"))
                    .font(k.ty.small_medium)
                    .color(if !is_power_mode {
                        k.c.info.fg
                    } else {
                        k.c.text_muted
                    })
                    .truncate()
                    .a11y_hidden(),
            )
        })
        .child({
            let mut pwr_pill = row()
                .key("sidebar-ui-mode-power")
                .role("button")
                .label(tr(lang, "ui_mode.power"))
                .grow(1.0)
                .min_w(0.0)
                .justify_center()
                .center_y()
                .gap(4.0)
                .py(3.0)
                .px(6.0)
                .radius(6.0)
                .fill(if is_power_mode {
                    k.c.warning.bg
                } else {
                    k.c.layer_02
                })
                .border(
                    1.0,
                    if is_power_mode {
                        k.c.warning.border
                    } else {
                        k.c.layer_02
                    },
                )
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetUiMode(crate::state::GuiUiMode::Power));
                });
            if !is_power_mode {
                pwr_pill = pwr_pill.hover_fill(k.c.layer_03);
            } else {
                pwr_pill = pwr_pill.child(
                    el().size(5.0, 5.0)
                        .radius(2.5)
                        .fill(k.c.warning.fg)
                        .a11y_hidden(),
                );
            }
            pwr_pill.child(
                text(tr(lang, "ui_mode.power"))
                    .font(k.ty.small_medium)
                    .color(if is_power_mode {
                        k.c.warning.fg
                    } else {
                        k.c.text_muted
                    })
                    .truncate()
                    .a11y_hidden(),
            )
        });
    let footer = col()
        .key("sidebar-status-footer")
        .w_full()
        .pt(3.0)
        .pb(2.0)
        .gap(4.0)
        .child(h_divider(theme))
        .child(logs_row)
        .child(ui_mode_toggle)
        .child(runtime_pill);

    let mut container = el()
        .key("sidebar-container")
        .w_full()
        .h_full()
        .child(sb.footer(footer).build(k));

    if state.sidebar_vibrancy && theme.allows_glass() && !theme.is_high_contrast() {
        container = container
            .system_material(SystemMaterial::Sidebar)
            .fill(k.c.bg_deep.alpha(0.76));
    } else {
        container = container.fill(k.c.bg_deep);
    }

    container
}

/// Returns `true` only when the sidebar runtime status dot should attach a continuous
/// opacity loop (`active_jobs > 0`, reduced motion disabled, non-HighContrast theme).
/// Idle daemon mode (`active_jobs == 0`) stays static at 0 Hz.
pub(crate) fn should_animate_runtime_status_dot(
    active_jobs: usize,
    reduced_motion: bool,
    theme: ThemeKind,
) -> bool {
    active_jobs > 0 && !reduced_motion && theme != ThemeKind::HighContrast
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_daemon_status_dot_does_not_loop_when_zero_active_jobs() {
        assert!(!should_animate_runtime_status_dot(
            0,
            false,
            ThemeKind::Adaptive
        ));
        assert!(!should_animate_runtime_status_dot(
            0,
            false,
            ThemeKind::StudioLight
        ));
        assert!(should_animate_runtime_status_dot(
            1,
            false,
            ThemeKind::Adaptive
        ));
        assert!(!should_animate_runtime_status_dot(
            1,
            true,
            ThemeKind::Adaptive
        ));
        assert!(!should_animate_runtime_status_dot(
            1,
            false,
            ThemeKind::HighContrast
        ));
    }
}
