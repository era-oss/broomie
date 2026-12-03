//! 5-group / 11-section source-list sidebar with unread badge, Runtime Pill, and Command Palette trigger.

use broomie_core::{BackendMode, Language};
use broomie_i18n::tr;
use rune::{El, Icon, Tx, col, el, icon, row, text};
use rune_kit::shell::{Sidebar, SidebarRow, SidebarSection};
use rune_kit::{Button, ButtonVariant, ControlSize, glyphs};

use crate::components::inspector::status_pill;
use crate::state::{GuiAction, GuiNavGroup, GuiSection, GuiState, format_runtime_mode_badge};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

static ICON_DASHBOARD: Icon = Icon {
    name: "broomie-dashboard",
    view: 16.0,
    body: r#"<rect x="2" y="2" width="5" height="5" rx="1" stroke="currentColor"/><rect x="9" y="2" width="5" height="5" rx="1" stroke="currentColor"/><rect x="2" y="9" width="5" height="5" rx="1" stroke="currentColor"/><rect x="9" y="9" width="5" height="5" rx="1" stroke="currentColor"/>"#,
};
static ICON_CLEANER: Icon = Icon {
    name: "broomie-cleaner",
    view: 16.0,
    body: r#"<path d="M9.5 2L14 6.5L6.5 14H2V9.5L9.5 2Z" stroke="currentColor" stroke-linejoin="round"/><path d="M7.5 4L12 8.5" stroke="currentColor"/>"#,
};
static ICON_DEV: Icon = Icon {
    name: "broomie-dev",
    view: 16.0,
    body: r#"<path d="M5.5 4.5L2 8L5.5 11.5M10.5 4.5L14 8L10.5 11.5M8.8 3.5L7.2 12.5" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"/>"#,
};
static ICON_DISK: Icon = Icon {
    name: "broomie-disk",
    view: 16.0,
    body: r#"<ellipse cx="8" cy="4.5" rx="5.5" ry="2.2" stroke="currentColor"/><path d="M2.5 4.5V11.5C2.5 12.7 5 13.7 8 13.7C11 13.7 13.5 12.7 13.5 11.5V4.5" stroke="currentColor"/>"#,
};
static ICON_RECOVERY: Icon = Icon {
    name: "broomie-recovery",
    view: 16.0,
    body: r#"<path d="M3 7.5A5 5 0 1 1 4.5 11.5M3 4.5V7.5H6" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"/><path d="M8 5.2V8.2L10 9.6" stroke="currentColor" stroke-linecap="round"/>"#,
};
static ICON_MONITOR: Icon = Icon {
    name: "broomie-monitor",
    view: 16.0,
    body: r#"<path d="M1.5 8.5H4.2L6 4L9.5 12L11.5 8.5H14.5" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"/>"#,
};
static ICON_AGENTS: Icon = Icon {
    name: "broomie-agents",
    view: 16.0,
    body: r#"<rect x="3" y="4.5" width="10" height="8" rx="2" stroke="currentColor"/><circle cx="6" cy="8.5" r="1" fill="currentColor"/><circle cx="10" cy="8.5" r="1" fill="currentColor"/><path d="M8 2V4.5" stroke="currentColor" stroke-linecap="round"/>"#,
};
static ICON_RADAR: Icon = Icon {
    name: "broomie-radar",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="6" stroke="currentColor"/><circle cx="8" cy="8" r="2.5" stroke="currentColor"/><path d="M8 8L12.5 3.5" stroke="currentColor" stroke-linecap="round"/>"#,
};
static ICON_APPS: Icon = Icon {
    name: "broomie-apps",
    view: 16.0,
    body: r#"<rect x="2.5" y="2.5" width="11" height="11" rx="2" stroke="currentColor"/><path d="M2.5 6.5H13.5M6.5 6.5V13.5" stroke="currentColor"/>"#,
};
static ICON_OPTIMIZE: Icon = Icon {
    name: "broomie-optimize",
    view: 16.0,
    body: r#"<path d="M8 2V4M8 12V14M2 8H4M12 8H14M3.8 3.8L5.2 5.2M10.8 10.8L12.2 12.2M12.2 3.8L10.8 5.2M5.2 10.8L3.8 12.2" stroke="currentColor" stroke-linecap="round"/><circle cx="8" cy="8" r="2.2" stroke="currentColor"/>"#,
};
static ICON_SETTINGS: Icon = Icon {
    name: "broomie-settings",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="2.5" stroke="currentColor"/><path d="M8 1.8V3.3M8 12.7V14.2M1.8 8H3.3M12.7 8H14.2M3.6 3.6L4.7 4.7M11.3 11.3L12.4 12.4M12.4 3.6L11.3 4.7M4.7 11.3L3.6 12.4" stroke="currentColor" stroke-linecap="round"/>"#,
};
static ICON_UPDATE: Icon = Icon {
    name: "broomie-update",
    view: 16.0,
    body: r#"<path d="M8 2.5V10M8 10L5 7M8 10L11 7M3 12.5H13" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"/>"#,
};
static ICON_LOGS: Icon = Icon {
    name: "broomie-logs",
    view: 16.0,
    body: r#"<rect x="2.5" y="2" width="11" height="12" rx="1.5" stroke="currentColor"/><path d="M5 5.5H11M5 8.5H11M5 11.5H8.5" stroke="currentColor" stroke-linecap="round"/>"#,
};

fn section_icon(section: GuiSection) -> &'static Icon {
    match section {
        GuiSection::Dashboard => &ICON_DASHBOARD,
        GuiSection::Cleaner => &ICON_CLEANER,
        GuiSection::DevCaches => &ICON_DEV,
        GuiSection::Disk => &ICON_DISK,
        GuiSection::Recovery => &ICON_RECOVERY,
        GuiSection::Monitor => &ICON_MONITOR,
        GuiSection::Agents => &ICON_AGENTS,
        GuiSection::JunkRadar => &ICON_RADAR,
        GuiSection::AppsStartup => &ICON_APPS,
        GuiSection::Optimize => &ICON_OPTIMIZE,
        GuiSection::Settings => &ICON_SETTINGS,
        GuiSection::Update => &ICON_UPDATE,
        GuiSection::Logs => &ICON_LOGS,
    }
}

/// Renders the 5-group / 13-section Broomie navigation sidebar.
pub fn render_sidebar<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;

    let brand_header = row()
        .key("sidebar-brand")
        .w_full()
        .py(8.0)
        .px(6.0)
        .gap(8.0)
        .center_y()
        .child(
            el().size(24.0, 24.0)
                .radius(k.radius.sm)
                .fill(k.c.bg_accent)
                .center()
                .child(icon(&ICON_CLEANER, 14.0).color(k.c.submit_fg)),
        )
        .child(
            col()
                .gap(1.0)
                .child(text("broomie").font(k.ty.ui_medium).color(k.c.text_base))
                .child(
                    text(format!("v{}", env!("CARGO_PKG_VERSION")))
                        .font(k.ty.small)
                        .color(k.c.text_faint),
                ),
        );

    let palette_btn = Button::new(tr(lang, "nav.palette_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .icon(&glyphs::SEARCH)
        .shortcut(if cfg!(target_os = "macos") {
            "Cmd+P"
        } else {
            "Ctrl+P"
        })
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleCommandPalette);
        })
        .build(k)
        .key("sidebar-palette-btn")
        .w_full();

    let mut sb = Sidebar::new()
        .label(tr(lang, "gui.palette.cat_navigation"))
        .header(brand_header)
        .header(palette_btn);

    for group in GuiNavGroup::ALL {
        let collapsed = state.collapsed_nav_groups.contains(&group);
        let mut sec = SidebarSection::new(tr(lang, group.i18n_key()))
            .key(format!("nav-group-{}", group.key_slug()))
            .collapsed(collapsed)
            .on_toggle(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleNavGroup(group));
            });

        for &section in group.sections() {
            let selected = state.section == section;
            let base_label = tr(lang, section.i18n_key());
            let row_label = if section == GuiSection::Logs && state.unread_error_count > 0 {
                format!("{base_label} ({})", state.unread_error_count)
            } else {
                base_label.to_string()
            };
            let mut row_builder = SidebarRow::new(row_label)
                .icon(section_icon(section))
                .selected(selected)
                .on_select(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::Navigate(section));
                });

            if section == GuiSection::Logs && state.unread_error_count > 0 {
                row_builder = row_builder.badge(state.unread_error_count.to_string());
            } else if section == GuiSection::Agents
                && let Some(ag) = &state.agents
            {
                let anomalies = ag.zombie_count + ag.orphan_count + ag.runaway_count;
                if anomalies > 0 {
                    row_builder = row_builder.badge(anomalies.to_string());
                }
            } else if section == GuiSection::Update
                && let Some(upd) = &state.update_check
                && upd.update_available
            {
                row_builder = row_builder.badge(format!("v{}", upd.latest_version));
            }

            sec = sec.row(row_builder.build(k).key(section.nav_key()));
        }

        sb = sb.section(sec);
    }

    let mode_label = format_runtime_mode_badge(&state.runtime_info.mode);
    let (pill_fg, pill_bg, pill_border) = match &state.runtime_info.mode {
        BackendMode::Daemon { .. } => (k.c.success.fg, k.c.success.bg, k.c.success.border),
        BackendMode::Standalone => (k.c.text_muted, k.c.layer_02, k.c.border_base),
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
        .gap(6.0)
        .child(runtime_pill)
        .child(
            text(&state.status_message)
                .key("sidebar-status-msg")
                .font(k.ty.small)
                .color(k.c.text_faint)
                .truncate()
                .w_full(),
        );

    el().key("sidebar-container")
        .w_full()
        .h_full()
        .fill(k.c.bg_deep)
        .child(sb.footer(footer).build(k))
}
