//! CleanMyMac-style 6-hub navigation sidebar with quick Command Palette trigger, live anomaly
//! and update badges, pinned Activity/Error Logs & Daemon status footer, and opt-in native OS
//! Sidebar vibrancy (`SystemMaterial::Sidebar`).

use broomie_core::{BackendMode, Language};
use broomie_i18n::tr;
use rune::{El, Icon, SystemMaterial, Tx, col, el, icon, row, text};
use rune_kit::glyphs;
use rune_kit::shell::{Sidebar, SidebarRow};

use crate::components::inspector::{h_divider, status_pill};
use crate::state::{GuiAction, GuiHub, GuiSection, GuiState, format_runtime_mode_badge};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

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
        GuiHub::StorageRecovery => &ICON_STORAGE,
        GuiHub::MonitorAgents => &ICON_MONITOR,
        GuiHub::AppsSecurity => &ICON_APPS_SEC,
        GuiHub::Settings => &ICON_SETTINGS,
    }
}

/// Renders the CleanMyMac-style 6-hub navigation sidebar with a pinned Activity/Logs + Daemon footer.
pub fn render_sidebar<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let active_hub = GuiHub::from_section(state.section);

    let brand_header = row()
        .key("sidebar-brand")
        .w_full()
        .py(6.0)
        .px(6.0)
        .gap(10.0)
        .center_y()
        .child(
            el().size(26.0, 26.0)
                .radius(k.radius.md)
                .fill(k.c.bg_accent)
                .center()
                .child(icon(&ICON_CLEANUP, 14.0).color(k.c.submit_fg)),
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
        .height(30.0)
        .on_select(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleCommandPalette);
        })
        .build(k)
        .key("sidebar-palette-btn");

    let mut sb = Sidebar::new()
        .label(tr(lang, "gui.palette.cat_navigation"))
        .header_gap(6.0)
        .row_gap(3.0)
        .header(brand_header)
        .header(palette_row);

    for hub in GuiHub::ALL {
        let selected = active_hub == Some(hub);
        let target_section = hub.default_section();
        let mut row_builder = SidebarRow::new(hub.localized_label(lang))
            .icon(hub_icon(hub))
            .height(34.0)
            .selected(selected)
            .on_select(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::Navigate(target_section));
            });

        if hub == GuiHub::MonitorAgents
            && let Some(ag) = &state.agents
        {
            let anomalies = ag.zombie_count
                + ag.orphan_count
                + ag.runaway_count
                + ag.duplicate_mcp_alerts.len();
            if anomalies > 0 {
                row_builder = row_builder.badge(anomalies.to_string());
            }
        } else if hub == GuiHub::Settings
            && let Some(upd) = &state.update_check
            && upd.update_available
        {
            row_builder = row_builder.badge(format!("v{}", upd.latest_version));
        }

        sb = sb.child(row_builder.build(k).key(hub.nav_key()));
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
        .height(32.0)
        .selected(logs_selected)
        .on_select(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::Navigate(GuiSection::Logs));
        });
    if state.unread_error_count > 0 {
        logs_row = logs_row.badge(state.unread_error_count.to_string());
    }

    let active_jobs = state
        .background_jobs
        .iter()
        .filter(|j| j.state == broomie_core::BackgroundJobState::Running)
        .count();
    let mode_base = format_runtime_mode_badge(&state.runtime_info.mode);
    let mode_label = if active_jobs > 0 {
        format!("{mode_base} · {active_jobs} running")
    } else {
        mode_base
    };
    let (pill_fg, pill_bg, pill_border) = match &state.runtime_info.mode {
        BackendMode::Daemon { .. } => (k.c.success.fg, k.c.success.bg, k.c.success.border),
        BackendMode::Standalone => (k.c.text_muted, k.c.layer_02, k.c.border_weak),
    };
    let runtime_pill = row()
        .key("runtime-mode-pill")
        .role("button")
        .label(mode_label.clone())
        .w_full()
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleJobsDrawer);
        })
        .child(status_pill(theme, mode_label, pill_fg, pill_bg, pill_border).w_full());

    let footer = col()
        .key("sidebar-status-footer")
        .w_full()
        .pt(6.0)
        .pb(6.0)
        .gap(6.0)
        .child(h_divider(theme))
        .child(logs_row.build(k).label(logs_a11y).key("nav-logs"))
        .child(runtime_pill)
        .child(
            text(&state.status_message)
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

    if state.sidebar_vibrancy {
        container = container
            .system_material(SystemMaterial::Sidebar)
            .fill(k.c.bg_deep.alpha(0.76));
    } else {
        container = container.fill(k.c.bg_deep);
    }

    container
}
