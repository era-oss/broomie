//! Settings view: Appearance (7 themes + EN/VI), Scanning & Safety, Agents & Radar,
//! Daemon / Auto-Start / Tray / Live Daemon Control, and About & Self-Update.

use broomie_core::{
    AutoStartMode, BackendMode, InstallPackaging, Language, ScanProfile, ThemeKind,
};
use broomie_i18n::tr;
use rune::{Color, Cx, El, Tx, col, el, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, SegmentedControl, Switch, TextInput, glyphs};

use crate::components::inspector::{kv_row, neutral_badge, section_card, status_pill};
use crate::state::{
    FilePickTarget, FolderPickTarget, GuiAction, GuiSection, GuiState, format_autostart_backend,
    format_autostart_mode, format_runtime_mode_badge, theme_i18n_key,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

const ALL_THEMES: [ThemeKind; 7] = [
    ThemeKind::Adaptive,
    ThemeKind::Catppuccin,
    ThemeKind::TokyoNight,
    ThemeKind::Gruvbox,
    ThemeKind::Dracula,
    ThemeKind::Nord,
    ThemeKind::HighContrast,
];

const ALL_PROFILES: [ScanProfile; 3] = [ScanProfile::Quick, ScanProfile::Dev, ScanProfile::Deep];

struct ThemeSwatch {
    bg: Color,
    fg: Color,
    accent: Color,
    border: Color,
}

fn swatch_rgb(r: u8, g: u8, b: u8) -> Color {
    Color {
        r: rune::theme::srgb_decode(r as f32 / 255.0),
        g: rune::theme::srgb_decode(g as f32 / 255.0),
        b: rune::theme::srgb_decode(b as f32 / 255.0),
        a: 1.0,
    }
}

/// Lightweight static swatch colors matching [`BroomieTheme::resolve`] without allocating a [`Kit`].
fn theme_swatch(kind: ThemeKind, system_dark: bool) -> ThemeSwatch {
    let (bg, fg, accent) = match kind {
        ThemeKind::Adaptive if !system_dark => (
            swatch_rgb(246, 247, 249),
            swatch_rgb(23, 27, 34),
            swatch_rgb(14, 116, 144),
        ),
        ThemeKind::Adaptive => (
            swatch_rgb(17, 20, 26),
            swatch_rgb(233, 237, 243),
            swatch_rgb(56, 189, 248),
        ),
        ThemeKind::Catppuccin => (
            swatch_rgb(30, 30, 46),
            swatch_rgb(205, 214, 244),
            swatch_rgb(137, 180, 250),
        ),
        ThemeKind::TokyoNight => (
            swatch_rgb(26, 27, 38),
            swatch_rgb(192, 202, 245),
            swatch_rgb(122, 162, 247),
        ),
        ThemeKind::Gruvbox => (
            swatch_rgb(40, 40, 40),
            swatch_rgb(235, 219, 178),
            swatch_rgb(250, 189, 47),
        ),
        ThemeKind::Dracula => (
            swatch_rgb(40, 42, 54),
            swatch_rgb(248, 248, 242),
            swatch_rgb(189, 147, 249),
        ),
        ThemeKind::Nord => (
            swatch_rgb(46, 52, 64),
            swatch_rgb(236, 239, 244),
            swatch_rgb(136, 192, 208),
        ),
        ThemeKind::HighContrast => (
            swatch_rgb(0, 0, 0),
            swatch_rgb(255, 255, 255),
            swatch_rgb(0, 229, 255),
        ),
    };
    ThemeSwatch {
        bg,
        fg,
        accent,
        border: bg.mix(fg, 0.25),
    }
}

pub fn render<S: GuiHost>(
    _host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    cx: &mut Cx<S>,
    _layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let draft = &state.settings_draft;

    let mut action_row = row()
        .key("settings-header-bar")
        .w_full()
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(
            Button::new(tr(lang, "settings.save"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(!state.settings_dirty)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SaveSettings);
                })
                .build(k)
                .key("settings-save-btn"),
        )
        .child(
            Button::new(tr(lang, "settings.reset"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(!state.settings_dirty)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ResetSettingsDraft);
                })
                .build(k)
                .key("settings-reset-btn"),
        );

    if state.settings_dirty {
        action_row = action_row.child(
            status_pill(
                theme,
                tr(lang, "settings.unsaved"),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            )
            .key("settings-unsaved-badge"),
        );
    }

    // 1. Appearance & Language (7 themes with color swatch preview + EN/VI)
    let system_dark = cx.system_dark();
    let color_motion = k.motion.control;
    let mut theme_cards_row = row()
        .key("settings-theme-cards")
        .w_full()
        .gap(8.0)
        .flex_wrap();
    for tk in ALL_THEMES {
        let swatch = theme_swatch(tk, system_dark);
        let active = draft.theme == tk;
        let label = tr(lang, theme_i18n_key(tk));
        theme_cards_row = theme_cards_row.child(
            row()
                .key(format!("settings-theme-{tk:?}"))
                .role("button")
                .label(label)
                .padding(8.0)
                .gap(6.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(if active { k.c.layer_02 } else { swatch.bg })
                .border(
                    if active { 2.0 } else { 1.0 },
                    if active {
                        k.c.border_focus
                    } else {
                        k.c.border_muted
                    },
                )
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    tx.color_motion(color_motion);
                    dispatch(s, tx, GuiAction::SetThemePreview(tk));
                })
                .child(
                    el().size(12.0, 12.0)
                        .radius(6.0)
                        .fill(swatch.accent)
                        .border(1.0, swatch.border),
                )
                .child(
                    text(label)
                        .font(if active {
                            k.ty.ui_medium
                        } else {
                            k.ty.small_medium
                        })
                        .color(if active { k.c.text_base } else { swatch.fg }),
                ),
        );
    }

    let lang_labels = ["English (EN)", "Tiếng Việt (VI)"];
    let lang_idx = Some(match draft.lang {
        Language::En => 0,
        Language::Vi => 1,
    });

    let appearance_card = section_card(
        theme,
        "settings-appearance",
        tr(lang, "settings.sec_appearance"),
        Some(tr(lang, "settings.theme_desc").to_string()),
        None,
        None,
        vec![],
        col().gap(10.0).child(theme_cards_row).child(
            row()
                .w_full()
                .gap(10.0)
                .center_y()
                .flex_wrap()
                .child(
                    text(tr(lang, "settings.lang_desc"))
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                )
                .child(
                    SegmentedControl::new(&lang_labels, lang_idx)
                        .fit()
                        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                            let next = if idx == 1 { Language::Vi } else { Language::En };
                            dispatch(s, tx, GuiAction::SetLanguagePreview(next));
                        })
                        .build(k)
                        .key("settings-language-picker"),
                ),
        ),
    );

    // 2. Scanning & Safety
    let profile_labels = [
        tr(lang, "settings.profile_quick"),
        tr(lang, "settings.profile_dev"),
        tr(lang, "settings.profile_deep"),
    ];
    let prof_idx = ALL_PROFILES
        .iter()
        .position(|&p| p == draft.default_profile);

    let mut idle_row = row().w_full().gap(6.0).center_y().flex_wrap().child(
        text(format!(
            "{}: {}d",
            tr(lang, "settings.idle_days_label"),
            draft.idle_days
        ))
        .font(k.ty.ui_medium)
        .color(k.c.text_base),
    );
    for &days in &[7u64, 14, 30, 60] {
        idle_row = idle_row.child(
            Button::new(format!("{days}d"))
                .variant(if draft.idle_days == days {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetSettingsIdleDays(days));
                })
                .build(k),
        );
    }
    let dec_idle = draft.idle_days.saturating_sub(1).max(1);
    let inc_idle = draft.idle_days.saturating_add(1);
    idle_row = idle_row
        .child(
            Button::new("-1d")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetSettingsIdleDays(dec_idle));
                })
                .build(k),
        )
        .child(
            Button::new("+1d")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetSettingsIdleDays(inc_idle));
                })
                .build(k),
        )
        .child(
            text(tr(lang, "settings.idle_days_desc"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );

    let mut excludes_col = col()
        .key("settings-excludes-editor")
        .w_full()
        .gap(6.0)
        .child(
            text(tr(lang, "settings.excludes_desc"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        )
        .child(
            row()
                .w_full()
                .gap(6.0)
                .center_y()
                .child(
                    TextInput::new(&state.widgets.exclude_edit)
                        .placeholder(tr(lang, "settings.add_exclude_placeholder"))
                        .width(None)
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.exclude_edit)
                        .on_submit(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().widgets.exclude_edit.text.trim().to_string();
                            if !val.is_empty() {
                                s.gui_mut().widgets.exclude_edit.clear();
                                dispatch(s, tx, GuiAction::AddExcludePattern(val));
                            }
                        })
                        .build(k)
                        .key("settings-exclude-input"),
                )
                .child(
                    Button::new(tr(lang, "settings.add_item"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().widgets.exclude_edit.text.trim().to_string();
                            if !val.is_empty() {
                                s.gui_mut().widgets.exclude_edit.clear();
                                dispatch(s, tx, GuiAction::AddExcludePattern(val));
                            }
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "picker.add_exclude"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::PickFolder(FolderPickTarget::SettingsExclude),
                            );
                        })
                        .build(k),
                ),
        );
    for (i, pat) in draft.excludes.iter().enumerate() {
        excludes_col = excludes_col.child(
            row()
                .key(format!("settings-exclude-row-{i}"))
                .w_full()
                .padding(6.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.xs)
                .fill(k.c.layer_02)
                .child(text(pat).font(k.ty.mono).color(k.c.text_base).grow(1.0))
                .child(
                    Button::new(format!("× {}", tr(lang, "settings.remove_item")))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RemoveExcludePattern(i));
                        })
                        .build(k),
                ),
        );
    }

    let mut whitelist_col = col()
        .key("settings-whitelist-editor")
        .w_full()
        .gap(6.0)
        .child(
            text(tr(lang, "settings.whitelist_desc"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        )
        .child(
            row()
                .w_full()
                .gap(6.0)
                .center_y()
                .child(
                    TextInput::new(&state.widgets.whitelist_edit)
                        .placeholder(tr(lang, "settings.add_domain_placeholder"))
                        .width(None)
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.whitelist_edit)
                        .on_submit(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().widgets.whitelist_edit.text.trim().to_string();
                            if !val.is_empty() {
                                s.gui_mut().widgets.whitelist_edit.clear();
                                dispatch(s, tx, GuiAction::AddWhitelistDomain(val));
                            }
                        })
                        .build(k)
                        .key("settings-whitelist-input"),
                )
                .child(
                    Button::new(tr(lang, "settings.add_item"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().widgets.whitelist_edit.text.trim().to_string();
                            if !val.is_empty() {
                                s.gui_mut().widgets.whitelist_edit.clear();
                                dispatch(s, tx, GuiAction::AddWhitelistDomain(val));
                            }
                        })
                        .build(k),
                ),
        );
    for (i, dom) in draft.whitelist_domains.iter().enumerate() {
        whitelist_col = whitelist_col.child(
            row()
                .key(format!("settings-whitelist-row-{i}"))
                .w_full()
                .padding(6.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.xs)
                .fill(k.c.layer_02)
                .child(text(dom).font(k.ty.mono).color(k.c.text_base).grow(1.0))
                .child(
                    Button::new(format!("× {}", tr(lang, "settings.remove_item")))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RemoveWhitelistDomain(i));
                        })
                        .build(k),
                ),
        );
    }

    let scanning_card = section_card(
        theme,
        "settings-scanning",
        tr(lang, "settings.sec_scanning"),
        Some(tr(lang, "settings.default_profile_desc").to_string()),
        None,
        None,
        vec![],
        col()
            .gap(10.0)
            .child(
                SegmentedControl::new(&profile_labels, prof_idx)
                    .fit()
                    .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                        if let Some(&p) = ALL_PROFILES.get(idx) {
                            dispatch(s, tx, GuiAction::SetDefaultScanProfile(p));
                        }
                    })
                    .build(k),
            )
            .child(idle_row)
            .child(excludes_col)
            .child(whitelist_col),
    );

    // 3. Agents & Junk Radar Thresholds
    let mut cpu_row = row().w_full().gap(6.0).center_y().flex_wrap().child(
        text(format!(
            "{}: {:.0}%",
            tr(lang, "settings.runaway_cpu_label"),
            draft.runaway_cpu_percent
        ))
        .font(k.ty.ui_medium)
        .color(k.c.text_base),
    );
    for &pct in &[75.0f32, 85.0, 90.0, 95.0] {
        let active = (draft.runaway_cpu_percent - pct).abs() < 0.5;
        cpu_row = cpu_row.child(
            Button::new(format!("{pct:.0}%"))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetRunawayCpuPercent(pct));
                })
                .build(k),
        );
    }
    cpu_row = cpu_row.child(
        text(tr(lang, "settings.runaway_cpu_desc"))
            .font(k.ty.small)
            .color(k.c.text_muted),
    );

    let mut rss_row = row().w_full().gap(6.0).center_y().flex_wrap().child(
        text(format!(
            "{}: {} MiB",
            tr(lang, "settings.runaway_ram_label"),
            draft.runaway_rss_mb
        ))
        .font(k.ty.ui_medium)
        .color(k.c.text_base),
    );
    for &mb in &[1024u64, 2048, 4096, 8192] {
        rss_row = rss_row.child(
            Button::new(format!("{mb} MiB"))
                .variant(if draft.runaway_rss_mb == mb {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetRunawayRssMb(mb));
                })
                .build(k),
        );
    }
    rss_row = rss_row.child(
        text(tr(lang, "settings.runaway_ram_desc"))
            .font(k.ty.small)
            .color(k.c.text_muted),
    );

    let mut radar_row = row().w_full().gap(6.0).center_y().flex_wrap().child(
        text(format!(
            "{}: {}m",
            tr(lang, "settings.radar_interval_label"),
            draft.radar_interval_minutes
        ))
        .font(k.ty.ui_medium)
        .color(k.c.text_base),
    );
    for &mins in &[15u64, 30, 60, 120] {
        radar_row = radar_row.child(
            Button::new(format!("{mins}m"))
                .variant(if draft.radar_interval_minutes == mins {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetRadarIntervalMinutes(mins));
                })
                .build(k),
        );
    }
    radar_row = radar_row.child(
        text(tr(lang, "settings.radar_interval_desc"))
            .font(k.ty.small)
            .color(k.c.text_muted),
    );

    let agents_radar_card = section_card(
        theme,
        "settings-agents-radar",
        tr(lang, "settings.sec_agents_radar"),
        None,
        None,
        None,
        vec![],
        col()
            .gap(8.0)
            .child(cpu_row)
            .child(rss_row)
            .child(radar_row),
    );

    // 4. Daemon, Auto-Start, System Tray & Live Daemon Control
    let timeout_options = [
        (60u64, "60s"),
        (300, "300s"),
        (900, "900s"),
        (0, tr(lang, "settings.timeout_persistent")),
    ];
    let mut timeout_row = row().w_full().gap(6.0).center_y().flex_wrap().child(
        text(tr(lang, "settings.daemon_idle_timeout_desc"))
            .font(k.ty.small)
            .color(k.c.text_muted),
    );
    for (secs, label) in timeout_options {
        timeout_row = timeout_row.child(
            Button::new(label)
                .variant(if draft.daemon_idle_timeout_secs == secs {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetDaemonIdleTimeoutSecs(secs));
                })
                .build(k),
        );
    }

    let auto_enabled = state
        .auto_start_status
        .as_ref()
        .map(|s| s.enabled)
        .unwrap_or(draft.start_with_system);
    let autostart_modes = [
        AutoStartMode::Daemon,
        AutoStartMode::Gui,
        AutoStartMode::Sentinel,
    ];
    let autostart_mode_labels = [
        tr(lang, "gui.dash.autostart_daemon"),
        tr(lang, "gui.dash.autostart_gui"),
        tr(lang, "gui.dash.autostart_sentinel"),
    ];
    let current_as_mode = state.selected_autostart_mode;
    let as_mode_idx = autostart_modes.iter().position(|&m| m == current_as_mode);

    let mut autostart_box = col()
        .key("settings-autostart-box")
        .w_full()
        .padding(10.0)
        .gap(8.0)
        .radius(k.radius.sm)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    Switch::new(auto_enabled)
                        .label(tr(lang, "tools.start_with_system"))
                        .description(tr(lang, "settings.start_with_system_desc"))
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleAutoStart);
                        })
                        .build(k)
                        .key("settings-autostart-switch"),
                )
                .child(
                    SegmentedControl::new(&autostart_mode_labels, as_mode_idx)
                        .fit()
                        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                            if let Some(&m) = autostart_modes.get(idx) {
                                dispatch(s, tx, GuiAction::SetAutoStartMode(m));
                            }
                        })
                        .build(k),
                ),
        );
    if let Some(st) = &state.auto_start_status {
        autostart_box = autostart_box
            .child(kv_row(
                theme,
                tr(lang, "settings.autostart_mechanism"),
                format!(
                    "{} ({})",
                    format_autostart_backend(st.backend),
                    format_autostart_mode(st.mode)
                ),
                false,
            ))
            .child(kv_row(
                theme,
                tr(lang, "tools.autostart_location_label"),
                &st.location,
                true,
            ));
    }

    let daemon_tray_card = section_card(
        theme,
        "settings-daemon-tray",
        tr(lang, "settings.sec_daemon_tray"),
        None,
        None,
        None,
        vec![],
        col()
            .gap(10.0)
            .child(
                Switch::new(draft.daemon_auto_start)
                    .label(tr(lang, "settings.daemon_auto_start"))
                    .description(tr(lang, "settings.daemon_auto_start_desc"))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleDaemonAutoStart);
                    })
                    .build(k),
            )
            .child(timeout_row)
            .child(
                Switch::new(draft.daemon_embed_sentinel)
                    .label(tr(lang, "settings.daemon_embed_sentinel"))
                    .description(tr(lang, "settings.daemon_embed_sentinel_desc"))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleDaemonEmbedSentinel);
                    })
                    .build(k),
            )
            .child(autostart_box)
            .child(
                Switch::new(draft.minimize_to_tray)
                    .label(tr(lang, "settings.minimize_to_tray"))
                    .description(tr(lang, "settings.minimize_to_tray_desc"))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleMinimizeToTray);
                    })
                    .build(k)
                    .key("settings-minimize-to-tray"),
            ),
    );

    // Live Daemon Control Card
    let is_daemon = matches!(state.runtime_info.mode, BackendMode::Daemon { .. });
    let mut daemon_ctrl_col = col().w_full().gap(6.0).child(kv_row(
        theme,
        tr(lang, "gui.modal.confirm_mode"),
        format_runtime_mode_badge(&state.runtime_info.mode),
        false,
    ));
    if let Some(info) = &state.daemon_status {
        daemon_ctrl_col = daemon_ctrl_col
            .child(kv_row(
                theme,
                tr(lang, "settings.daemon_pid_uptime"),
                format!(
                    "PID {} • {}s {}",
                    info.pid,
                    info.uptime_secs,
                    tr(lang, "settings.uptime_unit")
                ),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "settings.daemon_clients_jobs"),
                format!(
                    "{} {} • {} {} / {} {}",
                    info.connected_clients,
                    tr(lang, "settings.clients_unit"),
                    info.active_jobs,
                    tr(lang, "settings.active_unit"),
                    info.total_jobs,
                    tr(lang, "settings.total_jobs_unit")
                ),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "settings.daemon_socket"),
                &info.socket_path,
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "settings.daemon_warm_telemetry"),
                if info.warm_telemetry_ready {
                    tr(lang, "settings.warm_ready")
                } else {
                    tr(lang, "settings.warm_warming")
                },
                false,
            ));
    } else if let BackendMode::Daemon {
        pid,
        uptime_secs,
        active_jobs,
        socket_path,
        ..
    } = &state.runtime_info.mode
    {
        daemon_ctrl_col = daemon_ctrl_col
            .child(kv_row(
                theme,
                tr(lang, "settings.daemon_pid_uptime_active"),
                format!(
                    "PID {pid} • {uptime_secs}s • {active_jobs} {}",
                    tr(lang, "settings.active_unit")
                ),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "settings.daemon_socket"),
                socket_path,
                true,
            ));
    }
    let daemon_control_card = section_card(
        theme,
        "settings-daemon-control",
        tr(lang, "settings.sec_daemon_control"),
        None,
        Some(if is_daemon {
            k.c.success.fg
        } else {
            k.c.border_base
        }),
        None,
        vec![
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshDaemonJobs);
                })
                .build(k),
            Button::new(tr(lang, "nav.open_jobs_drawer"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleJobsDrawer);
                })
                .build(k),
            Button::new(tr(lang, "jobs.stop_daemon"))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .disabled(!is_daemon)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestStopDaemon);
                })
                .build(k),
        ],
        daemon_ctrl_col,
    );

    let vt_configured = draft
        .virustotal_api_key
        .as_deref()
        .is_some_and(|val| !val.trim().is_empty());
    let vt_status_badge = if vt_configured {
        status_pill(
            theme,
            "Configured (••••••••)",
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        )
        .key("settings-vt-status-pill")
    } else {
        neutral_badge(theme, "Not configured (Opt-In)").key("settings-vt-status-pill")
    };
    let security_card = section_card(
        theme,
        "settings-virustotal",
        "VirusTotal API Key (Opt-In)",
        Some(tr(lang, "persistence.vt_lookup").to_string()),
        None,
        Some(&glyphs::LOCK),
        vec![vt_status_badge],
        col()
            .gap(8.0)
            .child(
                text("Optional VirusTotal v3 API key used only when you explicitly click SHA-256 lookup in Persistence Audit. Raw keys are masked and never written to logs or diagnostics.")
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap(),
            )
            .child(
                row()
                    .w_full()
                    .gap(6.0)
                    .center_y()
                    .child(
                        TextInput::new(&state.widgets.vt_api_key_edit)
                            .placeholder("•••••••• (enter new API key)")
                            .secure()
                            .width(None)
                            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.vt_api_key_edit)
                            .on_submit(move |s: &mut S, tx: &mut Tx| {
                                let val = s.gui().widgets.vt_api_key_edit.text.clone();
                                s.gui_mut().widgets.clear_vt_api_key();
                                dispatch(s, tx, GuiAction::SetVirusTotalApiKey(val));
                            })
                            .build(k)
                            .key("settings-vt-api-key-input"),
                    )
                    .child(
                        Button::new(tr(lang, "settings.add_item"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                let val = s.gui().widgets.vt_api_key_edit.text.clone();
                                s.gui_mut().widgets.clear_vt_api_key();
                                dispatch(s, tx, GuiAction::SetVirusTotalApiKey(val));
                            })
                            .build(k)
                            .key("settings-vt-api-key-apply-btn"),
                    )
                    .child(
                        Button::new(tr(lang, "settings.remove_item"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .disabled(!vt_configured)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ClearVirusTotalApiKey);
                            })
                            .build(k)
                            .key("settings-vt-api-key-clear-btn"),
                    ),
            ),
    );

    // 5. Upgrades & Telemetry Policy (v0.5.0)
    let mut cooldown_row = row().w_full().gap(6.0).center_y().flex_wrap().child(
        text(format!(
            "Supply-chain cooldown: {}d",
            draft.min_release_age_days
        ))
        .font(k.ty.ui_medium)
        .color(k.c.text_base),
    );
    for &days in &[0u32, 3, 7, 14] {
        cooldown_row = cooldown_row.child(
            Button::new(format!("{days}d"))
                .variant(if draft.min_release_age_days == days {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetMinReleaseAgeDays(days));
                })
                .build(k)
                .key(format!("settings-cooldown-{days}d")),
        );
    }
    cooldown_row = cooldown_row.child(
        text(tr(lang, "upgrade.cooldown_note"))
            .font(k.ty.small)
            .color(k.c.text_muted),
    );

    let upgrades_telemetry_card = section_card(
        theme,
        "settings-upgrades-telemetry",
        tr(lang, "upgrade.title"),
        None,
        None,
        None,
        vec![],
        col()
            .gap(8.0)
            .child(cooldown_row)
            .child(
                Switch::new(draft.pre_upgrade_snapshot)
                    .label(tr(lang, "upgrade.snapshot_hook"))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::TogglePreUpgradeSnapshot);
                    })
                    .build(k)
                    .key("settings-pre-upgrade-snapshot"),
            )
            .child(
                Switch::new(draft.enable_packet_bandwidth_probe)
                    .label(tr(lang, "telemetry.bandwidth.cap_net_raw"))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::TogglePacketBandwidthProbe);
                    })
                    .build(k)
                    .key("settings-packet-bandwidth-probe"),
            ),
    );

    // 6. About
    let open_update_actions = vec![
        Button::new(tr(lang, "update.banner_action"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .icon(&glyphs::ARROW_RIGHT)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::Navigate(GuiSection::Update));
            })
            .build(k)
            .key("settings-open-update-tab-btn"),
    ];

    let mut about_col = col()
        .gap(6.0)
        .child(kv_row(
            theme,
            tr(lang, "update.current_version"),
            env!("CARGO_PKG_VERSION"),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "update.build_fingerprint"),
            &state.runtime_info.build_id,
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "settings.about_license"),
            "GPL-3.0-only (Broomie Contributors)",
            false,
        ))
        .child(kv_row(
            theme,
            tr(lang, "settings.about_packaging"),
            match state.update_packaging {
                InstallPackaging::StandaloneBinary => tr(lang, "settings.packaging_standalone"),
                InstallPackaging::PackagedBundle => tr(lang, "settings.packaging_bundle"),
            },
            false,
        ));

    if let Some(upd) = &state.update_check {
        about_col = about_col.child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(neutral_badge(
                    theme,
                    if upd.update_available {
                        format!("{}: v{}", tr(lang, "update.available"), upd.latest_version)
                    } else {
                        tr(lang, "update.up_to_date").to_string()
                    },
                ))
                .child(
                    text(tr(lang, "gui.update.open_tab_hint"))
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                ),
        );
    } else {
        about_col = about_col.child(
            text(tr(lang, "gui.update.open_tab_hint"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    }

    let about_card = section_card(
        theme,
        "settings-about",
        tr(lang, "settings.sec_about"),
        Some(tr(lang, "gui.update.open_tab_hint").to_string()),
        None,
        Some(&glyphs::SPARKLE),
        open_update_actions,
        about_col,
    );

    // 5b. Opt-In CoW Recovery Vault Policy (F18)
    let quota_mb = (draft.vault_config.max_total_bytes / (1024 * 1024)).max(64);
    let mut quota_row = row().w_full().gap(6.0).center_y().flex_wrap().child(
        text(format!("Max Quota: {quota_mb} MB"))
            .font(k.ty.ui_medium)
            .color(k.c.text_base),
    );
    for &mb in &[1024u64, 5120, 10240, 20480] {
        quota_row = quota_row.child(
            Button::new(format!("{mb} MB"))
                .variant(if quota_mb == mb {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetVaultMaxQuotaMb(mb));
                })
                .build(k)
                .key(format!("settings-vault-quota-{mb}mb")),
        );
    }

    let mut retention_row = row().w_full().gap(6.0).center_y().flex_wrap().child(
        text(format!("Retention: {}d", draft.vault_config.retention_days))
            .font(k.ty.ui_medium)
            .color(k.c.text_base),
    );
    for &days in &[7u32, 14, 30, 90] {
        retention_row = retention_row.child(
            Button::new(format!("{days}d"))
                .variant(if draft.vault_config.retention_days == days {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetVaultRetentionDays(days));
                })
                .build(k)
                .key(format!("settings-vault-retention-{days}d")),
        );
    }

    let vault_config_card = section_card(
        theme,
        "settings-vault-config",
        tr(lang, "vault.title"),
        Some(tr(lang, "vault.subtitle").to_string()),
        None,
        None,
        vec![],
        col()
            .gap(8.0)
            .child(
                Switch::new(draft.vault_config.enabled)
                    .label(tr(lang, "vault.title"))
                    .description(tr(lang, "vault.subtitle"))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleVaultEnabled);
                    })
                    .build(k)
                    .key("settings-vault-enabled-switch"),
            )
            .child(quota_row)
            .child(retention_row)
            .child(kv_row(
                theme,
                "Vault Root",
                draft.vault_config.vault_root.display().to_string(),
                true,
            )),
    );

    // 5c. Context-Aware Smart Care Schedule Policy (F21)
    let sched = &draft.smart_care_schedule;
    let quiet_presets: [(&str, Option<u8>, Option<u8>); 4] = [
        ("Off", None, None),
        ("22:00–07:00", Some(22), Some(7)),
        ("23:00–08:00", Some(23), Some(8)),
        ("00:00–06:00", Some(0), Some(6)),
    ];
    let mut quiet_row = row().w_full().gap(6.0).center_y().flex_wrap().child(
        text(tr(lang, "smart_care.defer_quiet_hours"))
            .font(k.ty.ui_medium)
            .color(k.c.text_base),
    );
    for (idx, (lbl, qs, qe)) in quiet_presets.into_iter().enumerate() {
        let active = sched.quiet_hours_start == qs && sched.quiet_hours_end == qe;
        quiet_row = quiet_row.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetSmartCareQuietHours { start: qs, end: qe },
                    );
                })
                .build(k)
                .key(format!("settings-quiet-hours-{idx}")),
        );
    }

    let mut threshold_row = row().w_full().gap(6.0).center_y().flex_wrap().child(
        text(format!(
            "{}: {}%",
            tr(lang, "smart_care.low_disk_alert"),
            sched.low_disk_alert_free_percent
        ))
        .font(k.ty.ui_medium)
        .color(k.c.text_base),
    );
    for &pct in &[0u8, 5, 10, 15, 20] {
        threshold_row = threshold_row.child(
            Button::new(if pct == 0 {
                "Off".to_string()
            } else {
                format!("{pct}%")
            })
            .variant(if sched.low_disk_alert_free_percent == pct {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Mini)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetSmartCareLowDiskThreshold(pct));
            })
            .build(k)
            .key(format!("settings-low-disk-threshold-{pct}")),
        );
    }

    let smart_care_policy_card = section_card(
        theme,
        "settings-smart-care-policy",
        tr(lang, "dash.smart_care_label"),
        Some(tr(lang, "smart_care.context_deferred").to_string()),
        None,
        None,
        vec![],
        col()
            .gap(8.0)
            .child(
                Switch::new(sched.enabled)
                    .label("Scheduled Smart Care")
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleSmartCareScheduleEnabled);
                    })
                    .build(k)
                    .key("settings-smart-care-enabled"),
            )
            .child(
                Switch::new(sched.defer_on_battery)
                    .label(tr(lang, "smart_care.defer_battery"))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleSmartCareDeferBattery);
                    })
                    .build(k)
                    .key("settings-smart-care-battery"),
            )
            .child(
                Switch::new(sched.defer_when_agents_active)
                    .label(tr(lang, "smart_care.defer_active_agents"))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleSmartCareDeferActiveAgents);
                    })
                    .build(k)
                    .key("settings-smart-care-agents"),
            )
            .child(quiet_row)
            .child(threshold_row),
    );

    // 5d. CleanerML & Community Rule Pack Linter Card (F22b)
    let mut rules_body = col()
        .w_full()
        .gap(10.0)
        .child(
            text(tr(lang, "rules.import_cleanerml"))
                .font(k.ty.small_medium)
                .color(k.c.text_base),
        )
        .child(
            row()
                .w_full()
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .child(
                    TextInput::new(&state.widgets.cleanerml_xml_edit)
                        .placeholder("<cleaner id=\"custom\"><label>Custom</label>...</cleaner>")
                        .width(Some(320.0))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.cleanerml_xml_edit)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().widgets.cleanerml_xml_edit.text.clone();
                            dispatch(s, tx, GuiAction::SetCleanerMlXml(val));
                        })
                        .build(k)
                        .key("settings-cleanerml-xml-input"),
                )
                .child(
                    Button::new(tr(lang, "picker.choose_folder"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::PickFile(FilePickTarget::CleanerMlXmlFile));
                        })
                        .build(k)
                        .key("settings-cleanerml-pick-btn"),
                )
                .child(
                    Button::new(tr(lang, "rules.import_cleanerml"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .disabled(state.cleanerml_xml_draft.trim().is_empty())
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let xml = s.gui().cleanerml_xml_draft.clone();
                            dispatch(
                                s,
                                tx,
                                GuiAction::ImportCleanerMlXml {
                                    source_label: "settings-editor".to_string(),
                                    xml,
                                },
                            );
                        })
                        .build(k)
                        .key("settings-cleanerml-import-btn"),
                ),
        );

    if let Some(rep) = &state.cleanerml_import_report {
        let mut rep_col = col()
            .key("settings-cleanerml-report")
            .w_full()
            .padding(8.0)
            .gap(6.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_muted)
            .child(kv_row(
                theme,
                &rep.source_label,
                format!(
                    "{} imported • {} warning(s) • {} rejected",
                    rep.imported_rules.len(),
                    rep.warnings.len(),
                    rep.rejected_entries.len(),
                ),
                true,
            ));
        for rule in &rep.imported_rules {
            rep_col = rep_col.child(
                text(format!(
                    "✓ {} ({}) — {} target(s)",
                    rule.id,
                    rule.name,
                    rule.targets.len()
                ))
                .font(k.ty.mono)
                .color(k.c.success.fg),
            );
        }
        for warn in &rep.warnings {
            rep_col = rep_col.child(
                text(format!("⚠ {warn}"))
                    .font(k.ty.small)
                    .color(k.c.warning.fg)
                    .wrap(),
            );
        }
        if !rep.rejected_entries.is_empty() {
            let mut rej_box = col()
                .key("settings-cleanerml-rejected")
                .w_full()
                .padding(8.0)
                .gap(4.0)
                .radius(k.radius.xs)
                .fill(k.c.danger.bg)
                .border(1.0, k.c.danger.border)
                .child(
                    text(tr(lang, "rules.linter_rejected"))
                        .font(k.ty.small_medium)
                        .color(k.c.danger.fg),
                );
            for rej in &rep.rejected_entries {
                rej_box = rej_box.child(text(rej).font(k.ty.mono).color(k.c.text_base).wrap());
            }
            rep_col = rep_col.child(rej_box);
        }
        rules_body = rules_body.child(rep_col);
    }

    rules_body = rules_body
        .child(
            text(tr(lang, "rules.community_packs"))
                .font(k.ty.small_medium)
                .color(k.c.text_base),
        )
        .child(
            row()
                .w_full()
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .child(
                    TextInput::new(&state.widgets.community_rule_filename_edit)
                        .placeholder("pack-name.toml")
                        .width(Some(180.0))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.community_rule_filename_edit)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().widgets.community_rule_filename_edit.text.clone();
                            dispatch(s, tx, GuiAction::SetCommunityRuleFilename(val));
                        })
                        .build(k)
                        .key("settings-rule-pack-filename-input"),
                )
                .child(
                    TextInput::new(&state.widgets.community_rule_toml_edit)
                        .placeholder("TOML rule definition...")
                        .width(Some(280.0))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.community_rule_toml_edit)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().widgets.community_rule_toml_edit.text.clone();
                            dispatch(s, tx, GuiAction::SetCommunityRuleToml(val));
                        })
                        .build(k)
                        .key("settings-rule-pack-toml-input"),
                )
                .child(
                    Button::new(tr(lang, "recovery.confirm.dry_run"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(
                            state.community_rule_filename.trim().is_empty()
                                || state.community_rule_toml_draft.trim().is_empty(),
                        )
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::InstallCommunityRulePack {
                                    filename: s.gui().community_rule_filename.clone(),
                                    raw_toml: s.gui().community_rule_toml_draft.clone(),
                                    dry_run: true,
                                },
                            );
                        })
                        .build(k)
                        .key("settings-rule-pack-dry-run-btn"),
                )
                .child(
                    Button::new(tr(lang, "settings.add_item"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .disabled(
                            state.community_rule_filename.trim().is_empty()
                                || state.community_rule_toml_draft.trim().is_empty(),
                        )
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::InstallCommunityRulePack {
                                    filename: s.gui().community_rule_filename.clone(),
                                    raw_toml: s.gui().community_rule_toml_draft.clone(),
                                    dry_run: false,
                                },
                            );
                        })
                        .build(k)
                        .key("settings-rule-pack-install-btn"),
                ),
        );

    if let Some((path, rule_id, warnings, dry_run)) = &state.community_rule_install_outcome {
        let mut out_box = col()
            .key("settings-rule-pack-outcome")
            .w_full()
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.success.border)
            .child(kv_row(
                theme,
                rule_id,
                format!(
                    "{}{}",
                    path.display(),
                    if *dry_run { " [Dry-Run]" } else { "" }
                ),
                true,
            ));
        for w in warnings {
            out_box = out_box.child(text(w).font(k.ty.small).color(k.c.warning.fg).wrap());
        }
        rules_body = rules_body.child(out_box);
    }

    let rules_linter_card = section_card(
        theme,
        "settings-rules-linter-card",
        tr(lang, "rules.community_packs"),
        Some(tr(lang, "rules.import_cleanerml").to_string()),
        Some(k.c.info.fg),
        None,
        vec![],
        rules_body,
    );

    col()
        .key("view-settings")
        .w_full()
        .min_h(0.0)
        .gap(12.0)
        .child(action_row)
        .child(appearance_card)
        .child(scanning_card)
        .child(agents_radar_card)
        .child(daemon_tray_card)
        .child(daemon_control_card)
        .child(vault_config_card)
        .child(smart_care_policy_card)
        .child(rules_linter_card)
        .child(security_card)
        .child(upgrades_telemetry_card)
        .child(about_card)
}
