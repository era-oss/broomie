//! CleanMyMac-style 8-hub navigation sidebar with quick Command Palette trigger, live anomaly
//! and update badges, pinned Activity/Error Logs & Daemon status footer, and opt-in native OS
//! Sidebar vibrancy (`SystemMaterial::Sidebar`).

use broomie_core::{BackendMode, Language, ThemeKind};
use broomie_i18n::tr;
use rune::{El, Icon, LoopSpec, SystemMaterial, Tx, col, el, icon, row, spacer, text};
use rune_kit::glyphs;
use rune_kit::shell::{Sidebar, SidebarRow};

use crate::components::inspector::h_divider;
use crate::state::{
    GuiAction, GuiHub, GuiSection, GuiState, PermissionStatus, format_runtime_mode_badge,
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
static ICON_STORAGE: Icon = Icon {
    name: "broomie-storage",
    view: 16.0,
    body: r#"<ellipse cx="8" cy="4.5" rx="5.5" ry="2.2" stroke="currentColor" stroke-width="1.25" fill="none"/><path d="M2.5 4.5V11.5C2.5 12.7 5 13.7 8 13.7C11 13.7 13.5 12.7 13.5 11.5V4.5" stroke="currentColor" stroke-width="1.25" fill="none"/>"#,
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
static ICON_APPS_SEC: Icon = Icon {
    name: "broomie-apps-sec",
    view: 16.0,
    body: r#"<rect x="2.5" y="2.5" width="4.5" height="4.5" rx="1.2" stroke="currentColor" stroke-width="1.25" fill="none"/><rect x="9" y="2.5" width="4.5" height="4.5" rx="1.2" stroke="currentColor" stroke-width="1.25" fill="none"/><rect x="2.5" y="9" width="4.5" height="4.5" rx="1.2" stroke="currentColor" stroke-width="1.25" fill="none"/><path d="M9.5 11.2L11 12.7L13.8 9.6" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_OPTIMIZE: Icon = Icon {
    name: "broomie-optimize",
    view: 16.0,
    body: r#"<path d="M2.5 11.2A6 6 0 1 1 13.5 11.2" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" fill="none"/><path d="M8 9.2L10.8 5.8" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/><circle cx="8" cy="9.5" r="1.2" stroke="currentColor" stroke-width="1.2" fill="none"/>"#,
};
static ICON_SETTINGS: Icon = Icon {
    name: "broomie-settings",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="2.4" stroke="currentColor" stroke-width="1.25" fill="none"/><path d="M8 1.8V3.4M8 12.6V14.2M1.8 8H3.4M12.6 8H14.2M3.6 3.6L4.7 4.7M11.3 11.3L12.4 12.4M12.4 3.6L11.3 4.7M4.7 11.3L3.6 12.4" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/>"#,
};
static ICON_LOGS: Icon = Icon {
    name: "broomie-logs",
    view: 16.0,
    body: r#"<rect x="2.5" y="2" width="11" height="12" rx="1.5" stroke="currentColor" stroke-width="1.25" fill="none"/><path d="M5 5.5H11M5 8.5H11M5 11.5H8.5" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/>"#,
};

fn hub_icon(hub: GuiHub) -> &'static Icon {
    match hub {
        GuiHub::Home => &ICON_HOME,
        GuiHub::Cleanup => &ICON_CLEANUP,
        GuiHub::Storage => &ICON_STORAGE,
        GuiHub::Recovery => &ICON_RECOVERY,
        GuiHub::MonitorAgents => &ICON_MONITOR,
        GuiHub::AppsStartup => &ICON_APPS_SEC,
        GuiHub::Optimize => &ICON_OPTIMIZE,
        GuiHub::Settings => &ICON_SETTINGS,
    }
}

fn sidebar_hub_badge(state: &GuiState, hub: GuiHub) -> Option<String> {
    match hub {
        GuiHub::Cleanup => {
            let count = state.scan_summary.as_ref().map_or(0, |s| s.items.len());
            (count > 0).then(|| count.to_string())
        }
        GuiHub::MonitorAgents => state.agents.as_ref().and_then(|ag| {
            let anomalies = ag.zombie_count
                + ag.orphan_count
                + ag.runaway_count
                + ag.duplicate_mcp_alerts.len();
            (anomalies > 0).then(|| anomalies.to_string())
        }),
        GuiHub::AppsStartup => state
            .outdated_report
            .as_ref()
            .and_then(|r| (!r.packages.is_empty()).then(|| r.packages.len().to_string())),
        GuiHub::Settings => {
            if let Some(upd) = &state.update_check
                && upd.update_available
            {
                return Some(format!("v{}", upd.latest_version));
            }
            let missing_perm = state
                .permissions_snapshot
                .entries
                .iter()
                .any(|p| matches!(p.status, PermissionStatus::ActionRequired));
            missing_perm.then(|| "!".to_string())
        }
        _ => None,
    }
}

/// Renders the CleanMyMac-style 8-hub navigation sidebar grouped under 3 `ty_overline` headers
/// (`OVERVIEW`, `MAINTAIN`, `SYSTEM`) with live semantic badges and a Daemon Status Pill footer.
pub fn render_sidebar<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let active_hub = GuiHub::from_section(state.section);

    let brand_header = row()
        .key("sidebar-brand")
        .w_full()
        .py(4.0)
        .px(6.0)
        .gap(8.0)
        .center_y()
        .child(
            el().key("sidebar-brand-mark")
                .size(28.0, 28.0)
                .center()
                .child(icon(&ICON_BRAND, 28.0)),
        )
        .child(
            col()
                .gap(1.0)
                .child(text("Broomie").font(theme.ty_section).color(k.c.text_base))
                .child(
                    text(format!("v{}", env!("CARGO_PKG_VERSION")))
                        .font(k.ty.small)
                        .color(k.c.text_faint),
                ),
        );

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
        .header(palette_row);

    let groups: [(&str, &str, &[GuiHub]); 3] = [
        ("overview", tr(lang, "nav.group.overview"), &[GuiHub::Home]),
        (
            "maintain",
            tr(lang, "nav.group.maintain"),
            &[
                GuiHub::Cleanup,
                GuiHub::Storage,
                GuiHub::Recovery,
                GuiHub::Optimize,
            ],
        ),
        (
            "system",
            tr(lang, "nav.group.system"),
            &[GuiHub::MonitorAgents, GuiHub::AppsStartup, GuiHub::Settings],
        ),
    ];

    for (slug, group_label, hubs) in groups {
        sb = sb.child(
            text(group_label.to_ascii_uppercase())
                .key(format!("nav-group-{slug}"))
                .font(theme.ty_overline)
                .color(k.c.text_faint)
                .px(8.0)
                .pt(4.0)
                .pb(1.0)
                .truncate()
                .a11y_hidden(),
        );
        for &hub in hubs {
            let selected = active_hub == Some(hub);
            let target_section = hub.default_section();
            let mut row_builder = SidebarRow::new(hub.localized_label(lang))
                .icon(hub_icon(hub))
                .height(27.0)
                .selected(selected)
                .on_select(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::Navigate(target_section));
                });

            if let Some(badge) = sidebar_hub_badge(state, hub) {
                row_builder = row_builder.badge(badge);
            }

            sb = sb.child(row_builder.build(k).key(hub.nav_key()));
        }
    }

    // Pinned Footer: 1-click Activity & Error Logs + Daemon / Jobs Runtime Pill
    let logs_selected = state.section == GuiSection::Logs;
    let logs_label = match lang {
        Language::En => "Activity & Logs",
        Language::Vi => "Nhật ký & Lỗi",
    };
    let logs_a11y = if state.unread_error_count > 0 {
        format!("{logs_label} ({})", state.unread_error_count)
    } else {
        logs_label.to_string()
    };
    let mut logs_row = SidebarRow::new(logs_label)
        .icon(&ICON_LOGS)
        .height(28.0)
        .selected(logs_selected)
        .on_select(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::Navigate(GuiSection::Logs));
        });
    if state.unread_error_count > 0 {
        logs_row = logs_row.badge(state.unread_error_count.to_string());
    }

    let active_jobs = state.active_jobs_and_tasks_count();
    let mode_base = match (&state.runtime_info.mode, lang) {
        (BackendMode::Standalone, Language::Vi) => "Độc lập".to_string(),
        (
            BackendMode::Daemon {
                pid, active_jobs, ..
            },
            Language::Vi,
        ) if *active_jobs > 0 => format!("Daemon • PID {pid} • {active_jobs} tác vụ"),
        _ => format_runtime_mode_badge(&state.runtime_info.mode),
    };
    let mode_label = if active_jobs > 0 {
        match lang {
            Language::En => format!("{mode_base} · {active_jobs} running"),
            Language::Vi => format!("{mode_base} · {active_jobs} đang chạy"),
        }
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
    if (is_daemon || active_jobs > 0)
        && !reduced_motion
        && state.active_theme() != ThemeKind::HighContrast
    {
        status_dot = status_dot.looping(LoopSpec::opacity(1.8, 0.0, 0.45, 1.0));
    }
    let runtime_pill = row()
        .key("runtime-mode-pill")
        .role("button")
        .label(mode_label.clone())
        .w_full()
        .px(8.0)
        .py(4.0)
        .gap(6.0)
        .center_y()
        .radius(999.0)
        .fill(pill_bg)
        .border(1.0, pill_border)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleJobsDrawer);
        })
        .child(status_dot)
        .child(
            text(mode_label)
                .font(k.ty.small_medium)
                .color(pill_fg)
                .truncate()
                .shrink()
                .a11y_hidden(),
        )
        .child(spacer())
        .child(
            icon(&glyphs::CHEVRON_RIGHT, 11.0)
                .color(pill_fg)
                .a11y_hidden(),
        );

    let localized_status: std::borrow::Cow<'_, str> = if lang == Language::Vi {
        if state.status_message == "Ready" {
            "Sẵn sàng".into()
        } else if state.status_message == "Preview mode (deterministic)" {
            "Chế độ xem trước (cố định)".into()
        } else if let Some(rest) = state.status_message.strip_prefix("Boot profile: ") {
            format!("Hồ sơ khởi động: {rest}").into()
        } else {
            state.status_message.as_str().into()
        }
    } else {
        state.status_message.as_str().into()
    };
    let footer = col()
        .key("sidebar-status-footer")
        .w_full()
        .pt(3.0)
        .pb(2.0)
        .gap(4.0)
        .child(h_divider(theme))
        .child(logs_row.build(k).label(logs_a11y).key("nav-logs"))
        .child(runtime_pill)
        .child(
            text(localized_status.as_ref())
                .key("sidebar-status-msg")
                .font(k.ty.small)
                .color(k.c.text_faint)
                .px(4.0)
                .truncate()
                .w_full(),
        );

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
