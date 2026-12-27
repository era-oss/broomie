//! Settings view: 7-tab full-width layout (`Appearance`, `Cleaning & Vault`, `Smart Care & Rules`,
//! `Daemon & Startup`, `Permissions`, and Power-only `Datasets` & `System Helper`). Update and
//! About live in their own top-level sidebar sections.

use broomie_core::platform::OsKind;
use broomie_core::{
    AutoStartMode, BackendMode, DatasetPackKind, ElevationPreference, Language,
    PolicyEnvelopeStatus, ScanProfile, ThemeKind,
};
use broomie_i18n::{tr, tr_fmt, tr_plural_fmt};
use rune::{Cx, El, Transition, Tx, col, el, icon, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, SegmentedControl, Switch, TextInput, glyphs};

use crate::components::inspector::{
    HubTabItem, StickyActionDock, bento_card, callout_banner, grouped_section,
    hub_tabs_bar_with_badges, kv_row, neutral_badge, setting_row, status_pill,
};
use crate::state::{
    FilePickTarget, FolderPickTarget, GuiAction, GuiState, MacosSigningKindSummary,
    MenuBarAlertThresholdKind, PermissionEntry, PermissionId, PermissionRequirement,
    PermissionStatus, SettingsTab, format_autostart_backend, format_autostart_mode_localized,
    format_os, format_runtime_mode_badge_localized, theme_i18n_key,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

const ALL_THEMES: [ThemeKind; 8] = [
    ThemeKind::Adaptive,
    ThemeKind::StudioLight,
    ThemeKind::Catppuccin,
    ThemeKind::TokyoNight,
    ThemeKind::Gruvbox,
    ThemeKind::Dracula,
    ThemeKind::Nord,
    ThemeKind::HighContrast,
];

const ALL_PROFILES: [ScanProfile; 3] = [ScanProfile::Quick, ScanProfile::Dev, ScanProfile::Deep];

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
    let reduced_motion = cx.is_reduced_motion();

    let tab_items: Vec<HubTabItem<'_>> = SettingsTab::ALL
        .iter()
        .copied()
        .filter(|tab| tab.visible_in(state.ui_mode))
        .map(|tab| {
            let mut item = HubTabItem::new(
                tab.label(lang),
                state.settings_tab == tab,
                GuiAction::SetSettingsTab(tab),
            );
            if tab == SettingsTab::Permissions {
                let missing = state.permissions_snapshot.missing_required_count();
                if missing > 0 {
                    item = item.badge(missing.to_string()).badge_color(k.c.warning.fg);
                }
            }
            item
        })
        .collect();

    let header_controls = if state.settings_dirty {
        row().key("settings-header-bar").gap(6.0).center_y().child(
            status_pill(
                theme,
                tr(lang, "settings.unsaved"),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            )
            .key("settings-header-dirty-dot"),
        )
    } else {
        row()
            .key("settings-header-bar")
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(
                Button::new(tr(lang, "settings.reset"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(true)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ResetSettingsDraft);
                    })
                    .build(k)
                    .key("settings-reset-btn"),
            )
            .child(
                Button::new(tr(lang, "settings.save"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(true)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SaveSettings);
                    })
                    .build(k)
                    .key("settings-save-btn"),
            )
    };

    let hidden_power = SettingsTab::ALL
        .iter()
        .filter(|tab| !tab.visible_in(state.ui_mode))
        .count();
    let trailing_controls = if let Some(power_chip) =
        crate::components::inspector::show_power_tools_chip(
            theme,
            lang,
            "settings-show-power-chip",
            hidden_power,
            state.ui_mode.is_power(),
            dispatch,
        ) {
        row()
            .gap(6.0)
            .center_y()
            .flex_wrap()
            .shrink()
            .min_w(0.0)
            .child(power_chip)
            .child(header_controls)
    } else {
        header_controls
    };

    let top_bar = hub_tabs_bar_with_badges(
        theme,
        "settings-tabs",
        &tab_items,
        Some(trailing_controls),
        reduced_motion,
        dispatch,
    );

    let active_body = match state.settings_tab {
        SettingsTab::Appearance => render_appearance_tab(
            state,
            theme,
            cx.system_dark(),
            cx.is_reduced_motion(),
            dispatch,
        ),
        SettingsTab::CleaningVault => render_cleaning_vault_tab(state, theme, dispatch),
        SettingsTab::SmartCareRules => render_smart_care_rules_tab(state, theme, dispatch),
        SettingsTab::DaemonStartup => render_daemon_startup_tab(state, theme, dispatch),
        SettingsTab::Permissions => render_permissions_tab(state, theme, dispatch),
        SettingsTab::Datasets => render_datasets_tab(state, theme, dispatch),
        SettingsTab::SystemHelper => render_system_helper_tab(state, theme, dispatch),
    };

    let mut root = col()
        .key("view-settings")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(16.0)
        .child(top_bar)
        .child(active_body);

    if state.settings_dirty {
        let mut dock = StickyActionDock::new("settings-sticky-save-dock")
            .leading(
                status_pill(
                    theme,
                    tr(lang, "settings.unsaved"),
                    k.c.warning.fg,
                    k.c.warning.bg,
                    k.c.warning.border,
                )
                .key("settings-unsaved-badge"),
            )
            .center(
                text(tr(lang, "gui.settings.review_changes_or_save_to"))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            )
            .trailing_items(vec![
                Button::new(tr(lang, "settings.reset"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ResetSettingsDraft);
                    })
                    .build(k)
                    .key("settings-reset-btn"),
                Button::new(tr(lang, "settings.save"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SaveSettings);
                    })
                    .build(k)
                    .key("settings-save-btn"),
            ])
            .build(theme)
            .role("region");

        if !reduced_motion && theme.allows_glass() {
            dock = dock.transition(Transition::offset(0.0, 24.0).combined(Transition::opacity()));
        }
        root = root.child(dock);
    }

    root
}

fn render_theme_mini_window(
    preview: &BroomieTheme,
    parent_theme: &BroomieTheme,
    tk: ThemeKind,
    active: bool,
    label: &str,
) -> El {
    let pk = &preview.kit;
    let k = &parent_theme.kit;

    let sidebar = col()
        .w(32.0)
        .h_full()
        .px(5.0)
        .py(6.0)
        .gap(4.0)
        .fill(pk.c.bg_deep)
        .a11y_hidden()
        .child(
            row()
                .gap(2.5)
                .child(el().size(3.5, 3.5).radius(2.0).fill(pk.c.danger.fg))
                .child(el().size(3.5, 3.5).radius(2.0).fill(pk.c.warning.fg))
                .child(el().size(3.5, 3.5).radius(2.0).fill(pk.c.success.fg)),
        )
        .child(el().w_full().h(4.0).radius(2.0).fill(pk.c.bg_accent))
        .child(
            el().w(16.0)
                .h(3.0)
                .radius(1.5)
                .fill(pk.c.text_muted.alpha(0.35)),
        )
        .child(
            el().w(18.0)
                .h(3.0)
                .radius(1.5)
                .fill(pk.c.text_muted.alpha(0.25)),
        );

    let canvas = col()
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .padding(6.0)
        .gap(5.0)
        .fill(pk.c.bg_base)
        .a11y_hidden()
        .child(
            row()
                .w_full()
                .h(24.0)
                .px(6.0)
                .gap(4.0)
                .center_y()
                .radius(4.0)
                .fill(pk.c.layer_01)
                .border(1.0, pk.c.border_weak)
                .child(
                    el().w(34.0)
                        .h(4.0)
                        .radius(2.0)
                        .fill(pk.c.text_base.alpha(0.75)),
                )
                .child(spacer())
                .child(el().w(20.0).h(8.0).radius(3.0).fill(pk.c.bg_accent)),
        )
        .child(
            col()
                .w_full()
                .grow(1.0)
                .px(6.0)
                .py(5.0)
                .gap(4.0)
                .radius(4.0)
                .fill(pk.c.layer_01)
                .border(1.0, pk.c.border_weak)
                .child(el().w_frac(0.75).h(4.0).radius(2.0).fill(pk.c.layer_02))
                .child(
                    el().w_frac(0.55)
                        .h(3.5)
                        .radius(2.0)
                        .fill(pk.c.text_muted.alpha(0.35)),
                ),
        );

    let mini_window = row()
        .w_full()
        .h(74.0)
        .padding(2.0)
        .gap(2.0)
        .radius(6.0)
        .continuous_corners()
        .fill(pk.c.bg_base)
        .border(1.0, pk.c.border_weak)
        .child(sidebar.radius(4.0))
        .child(canvas.radius(4.0));

    let mut footer = row().w_full().min_w(0.0).gap(6.0).center_y().child(
        text(label)
            .font(if active {
                k.ty.small_medium
            } else {
                k.ty.small
            })
            .color(if active {
                k.c.text_base
            } else {
                k.c.text_muted
            })
            .truncate()
            .grow(1.0)
            .shrink()
            .min_w(0.0),
    );

    if active {
        footer = footer.child(
            el().key(format!("settings-theme-active-{tk:?}"))
                .size(16.0, 16.0)
                .shrink()
                .center()
                .radius(999.0)
                .fill(k.c.bg_accent)
                .a11y_hidden()
                .child(icon(&glyphs::CHECK, 10.0).color(k.c.bg_deep)),
        );
    }

    col()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .child(mini_window)
        .child(footer)
}

fn render_appearance_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    system_dark: bool,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let draft = &state.settings_draft;
    let color_motion = k.motion.control;

    let mut theme_cards_row = row()
        .key("settings-theme-cards")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .flex_wrap();
    for tk in ALL_THEMES {
        let preview = BroomieTheme::resolve(tk, system_dark);
        let active = draft.theme == tk;
        let label = tr(lang, theme_i18n_key(tk));
        let mut card = el()
            .key(format!("settings-theme-{tk:?}"))
            .role("button")
            .label(label)
            .focusable(true)
            .focus_selected(active)
            .w(152.0)
            .shrink()
            .min_w(136.0)
            .padding(8.0)
            .radius(k.radius.lg)
            .continuous_corners()
            .fill(if active { k.c.layer_02 } else { k.c.layer_01 })
            .border(
                if active { 2.0 } else { 1.0 },
                if active {
                    k.c.border_focus
                } else {
                    k.c.border_weak
                },
            )
            .hover_fill(k.c.layer_02)
            .hover_border(k.c.border_base)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                if !reduced_motion {
                    tx.color_motion(color_motion);
                }
                dispatch(s, tx, GuiAction::SetThemePreview(tk));
            })
            .child(render_theme_mini_window(&preview, theme, tk, active, label));
        if active && theme.allows_glass() {
            card = card.radial_gradient(
                [0.5, 0.2],
                120.0,
                [
                    (0.0, theme.accent_glow),
                    (1.0, theme.accent_glow.alpha(0.0)),
                ],
            );
        }
        theme_cards_row = theme_cards_row.child(card);
    }

    let theme_card = bento_card(
        theme,
        "settings-appearance",
        tr(lang, "settings.sec_appearance"),
        Some(tr(lang, "settings.theme_desc").to_string()),
        None,
        None,
        vec![neutral_badge(theme, tr(lang, "gui.settings.8_themes"))],
        theme_cards_row,
    );

    let mut lang_btns = row()
        .key("settings-language-picker")
        .gap(6.0)
        .center_y()
        .flex_wrap();
    for option_lang in Language::ALL {
        let active = draft.lang == option_lang;
        lang_btns = lang_btns.child(
            Button::new(option_lang.display_name())
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetLanguagePreview(option_lang));
                })
                .build(k)
                .label(option_lang.display_name())
                .key(format!("settings-lang-{}", option_lang.code())),
        );
    }
    let ui_mode_labels = [tr(lang, "ui_mode.standard"), tr(lang, "ui_mode.power")];
    let ui_mode_idx = Some(match state.ui_mode {
        crate::state::GuiUiMode::Standard => 0,
        crate::state::GuiUiMode::Power => 1,
    });

    let prefs_group = grouped_section(
        theme,
        "settings-appearance-prefs",
        tr(lang, "gui.settings.language_window_material_setup"),
        vec![
            setting_row(
                theme,
                "settings-row-language",
                tr(lang, "gui.settings.display_language"),
                Some(tr(lang, "settings.lang_desc").to_string()),
                lang_btns,
            ),
            setting_row(
                theme,
                "settings-row-ui-mode",
                tr(lang, "ui_mode.label"),
                Some(
                    if state.ui_mode == crate::state::GuiUiMode::Power {
                        tr(lang, "ui_mode.power_desc")
                    } else {
                        tr(lang, "ui_mode.standard_desc")
                    }
                    .to_string(),
                ),
                SegmentedControl::new(&ui_mode_labels, ui_mode_idx)
                    .fit()
                    .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                        let next = if idx == 1 {
                            crate::state::GuiUiMode::Power
                        } else {
                            crate::state::GuiUiMode::Standard
                        };
                        dispatch(s, tx, GuiAction::SetUiMode(next));
                    })
                    .build(k)
                    .key("settings-ui-mode-picker"),
            ),
            el().key("settings-ui-mode-summary")
                .w_full()
                .min_w(0.0)
                .shrink()
                .px(16.0)
                .pb(8.0)
                .child(
                    text(tr(
                        lang,
                        if state.ui_mode.is_power() {
                            "ui_mode.settings_summary_power"
                        } else {
                            "ui_mode.settings_summary_standard"
                        },
                    ))
                    .font(k.ty.small)
                    .color(if state.ui_mode.is_power() {
                        k.c.warning.fg
                    } else {
                        k.c.text_muted
                    })
                    .w_full()
                    .wrap(),
                ),
            setting_row(
                theme,
                "settings-row-vibrancy",
                tr(lang, "gui.settings.native_sidebar_vibrancy"),
                Some(tr(lang, "gui.settings.session_only_toggle_applying_translu").to_string()),
                Switch::new(state.sidebar_vibrancy && theme.allows_glass())
                    .disabled(theme.is_high_contrast())
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleSidebarVibrancy);
                    })
                    .build(k)
                    .label(tr(lang, "gui.settings.native_sidebar_vibrancy"))
                    .key("settings-sidebar-vibrancy-switch"),
            ),
            setting_row(
                theme,
                "settings-row-onboarding",
                tr(lang, "gui.settings.first_run_setup_wizard"),
                Some(tr(lang, "gui.settings.walk_through_safety_defaults_os").to_string()),
                Button::new(tr(lang, "gui.settings.re_open_setup_wizard"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::OpenOnboarding);
                    })
                    .build(k)
                    .key("settings-open-onboarding-btn"),
            ),
        ],
    );

    let font_scale_labels = ["0.9×", "1.0×", "1.1×", "1.2×", "1.3×"];
    let font_scale_idx = crate::state::font_scale_preset_index(state.ui_font_scale);
    let is_default_font_scale =
        (state.ui_font_scale - crate::state::FONT_SCALE_DEFAULT).abs() <= 0.005;
    let can_dec_font = state.ui_font_scale > crate::state::FONT_SCALE_MIN + 0.01;
    let can_inc_font = state.ui_font_scale < crate::state::FONT_SCALE_MAX - 0.01;

    let font_scale_controls = row()
        .key("settings-font-scale-controls")
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(
            Button::new("−")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .disabled(!can_dec_font)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::StepUiFontScale(-1));
                })
                .build(k)
                .label(tr(lang, "gui_m.settings.font_scale_decrease"))
                .key("settings-font-scale-dec-btn"),
        )
        .child(
            SegmentedControl::new(&font_scale_labels, font_scale_idx)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    if let Some(&scale) = crate::state::FONT_SCALE_PRESETS.get(idx) {
                        dispatch(s, tx, GuiAction::SetUiFontScale(scale));
                    }
                })
                .build(k)
                .key("settings-font-scale-picker"),
        )
        .child(
            Button::new("+")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .disabled(!can_inc_font)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::StepUiFontScale(1));
                })
                .build(k)
                .label(tr(lang, "gui_m.settings.font_scale_increase"))
                .key("settings-font-scale-inc-btn"),
        )
        .child(
            Button::new(tr(lang, "settings.reset"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .disabled(is_default_font_scale)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ResetUiFontScale);
                })
                .build(k)
                .label(tr(lang, "gui_m.settings.font_scale_reset"))
                .key("settings-font-scale-reset-btn"),
        );

    let accessibility_group = grouped_section(
        theme,
        "settings-accessibility",
        tr(lang, "gui_m.settings.accessibility_section"),
        vec![
            setting_row(
                theme,
                "settings-row-font-scale",
                format!(
                    "{} ({})",
                    tr(lang, "gui_m.settings.font_scale"),
                    crate::state::format_font_scale_label(state.ui_font_scale)
                ),
                Some(tr(lang, "gui_m.settings.font_scale_desc").to_string()),
                font_scale_controls,
            ),
            setting_row(
                theme,
                "settings-row-reduced-motion",
                tr(lang, "gui_m.settings.reduced_motion"),
                Some(tr(lang, "gui_m.settings.reduced_motion_desc").to_string()),
                Switch::new(state.effective_reduced_motion(reduced_motion))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleUiReducedMotion);
                    })
                    .build(k)
                    .label(tr(lang, "gui_m.settings.reduced_motion"))
                    .key("settings-reduced-motion-switch"),
            ),
        ],
    );

    col()
        .w_full()
        .min_w(0.0)
        .gap(16.0)
        .child(theme_card)
        .child(prefs_group)
        .child(accessibility_group)
}

fn render_cleaning_vault_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let draft = &state.settings_draft;

    let profile_labels = [
        tr(lang, "settings.profile_quick"),
        tr(lang, "settings.profile_dev"),
        tr(lang, "settings.profile_deep"),
    ];
    let prof_idx = ALL_PROFILES
        .iter()
        .position(|&p| p == draft.default_profile);

    let mut idle_btns = row().gap(6.0).center_y().flex_wrap();
    for &days in &[7u64, 14, 30, 60] {
        idle_btns = idle_btns.child(
            Button::new(format!("{days}d"))
                .variant(if draft.idle_days == days {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetSettingsIdleDays(days));
                })
                .build(k),
        );
    }
    let dec_idle = draft.idle_days.saturating_sub(1).max(1);
    let inc_idle = draft.idle_days.saturating_add(1);
    idle_btns = idle_btns
        .child(
            Button::new("-1d")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetSettingsIdleDays(dec_idle));
                })
                .build(k),
        )
        .child(
            Button::new("+1d")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetSettingsIdleDays(inc_idle));
                })
                .build(k),
        );

    let defaults_group = grouped_section(
        theme,
        "settings-scanning",
        tr(lang, "settings.sec_scanning"),
        vec![
            setting_row(
                theme,
                "settings-row-profile",
                tr(lang, "settings.default_profile"),
                Some(tr(lang, "settings.default_profile_desc").to_string()),
                SegmentedControl::new(&profile_labels, prof_idx)
                    .fit()
                    .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                        if let Some(&p) = ALL_PROFILES.get(idx) {
                            dispatch(s, tx, GuiAction::SetDefaultScanProfile(p));
                        }
                    })
                    .build(k)
                    .key("settings-profile-picker"),
            ),
            setting_row(
                theme,
                "settings-row-idle-days",
                format!(
                    "{} ({}d)",
                    tr(lang, "settings.idle_days_label"),
                    draft.idle_days
                ),
                Some(tr(lang, "settings.idle_days_desc").to_string()),
                idle_btns,
            ),
        ],
    );

    // Excludes & Domain Whitelist (flex-safe input rows: NEVER overflow!)
    let mut excludes_col = col()
        .key("settings-excludes-editor")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(
            text(tr(lang, "settings.excludes_desc"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    el().grow(1.0).shrink().min_w(180.0).child(
                        TextInput::new(&state.widgets.exclude_edit)
                            .placeholder(tr(lang, "settings.add_exclude_placeholder"))
                            .label(tr(lang, "settings.add_exclude_placeholder"))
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
                    ),
                )
                .child(
                    Button::new(tr(lang, "settings.add_item"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press(move |s: &mut S, tx: &mut Tx| {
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
                .min_w(0.0)
                .px(10.0)
                .py(6.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .child(
                    text(pat)
                        .font(k.ty.mono)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0),
                )
                .child(
                    Button::new(format!("× {}", tr(lang, "settings.remove_item")))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RemoveExcludePattern(i));
                        })
                        .build(k),
                ),
        );
    }

    let mut whitelist_col = col()
        .key("settings-whitelist-editor")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(
            text(tr(lang, "settings.whitelist_desc"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    el().grow(1.0).shrink().min_w(180.0).child(
                        TextInput::new(&state.widgets.whitelist_edit)
                            .placeholder(tr(lang, "settings.add_domain_placeholder"))
                            .label(tr(lang, "settings.add_domain_placeholder"))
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
                    ),
                )
                .child(
                    Button::new(tr(lang, "settings.add_item"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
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
                .min_w(0.0)
                .px(10.0)
                .py(6.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .child(
                    text(dom)
                        .font(k.ty.mono)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0),
                )
                .child(
                    Button::new(format!("× {}", tr(lang, "settings.remove_item")))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RemoveWhitelistDomain(i));
                        })
                        .build(k),
                ),
        );
    }

    let protection_card = bento_card(
        theme,
        "settings-protection-card",
        tr(lang, "gui.settings.exclusions_cookie_allowlist"),
        None,
        None,
        None,
        vec![],
        col()
            .w_full()
            .min_w(0.0)
            .gap(14.0)
            .child(excludes_col)
            .child(whitelist_col),
    );

    // Opt-In CoW Recovery Vault Policy
    let quota_mb = (draft.vault_config.max_total_bytes / (1024 * 1024)).max(64);
    let mut quota_btns = row().gap(6.0).center_y().flex_wrap();
    for &mb in &[1024u64, 5120, 10240, 20480] {
        quota_btns = quota_btns.child(
            Button::new(format!("{mb} MB"))
                .variant(if quota_mb == mb {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetVaultMaxQuotaMb(mb));
                })
                .build(k)
                .key(format!("settings-vault-quota-{mb}mb")),
        );
    }

    let mut retention_btns = row().gap(6.0).center_y().flex_wrap();
    for &days in &[7u32, 14, 30, 90] {
        retention_btns = retention_btns.child(
            Button::new(format!("{days}d"))
                .variant(if draft.vault_config.retention_days == days {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetVaultRetentionDays(days));
                })
                .build(k)
                .key(format!("settings-vault-retention-{days}d")),
        );
    }

    let vault_group = grouped_section(
        theme,
        "settings-vault-config",
        tr(lang, "vault.title"),
        vec![
            setting_row(
                theme,
                "settings-vault-row-enabled",
                tr(lang, "vault.title"),
                Some(tr(lang, "vault.subtitle").to_string()),
                Switch::new(draft.vault_config.enabled)
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleVaultEnabled);
                    })
                    .build(k)
                    .label(tr(lang, "vault.title"))
                    .key("settings-vault-enabled-switch"),
            ),
            setting_row(
                theme,
                "settings-vault-row-quota",
                format!("Max Quota ({quota_mb} MB)"),
                None,
                quota_btns,
            ),
            setting_row(
                theme,
                "settings-vault-row-retention",
                tr_fmt(
                    lang,
                    "settings.vault_retention",
                    &[("days", &draft.vault_config.retention_days.to_string())],
                ),
                None,
                retention_btns,
            ),
            el().w_full().px(16.0).py(10.0).child(kv_row(
                theme,
                tr(lang, "settings.vault_root"),
                draft.vault_config.vault_root.display().to_string(),
                true,
            )),
        ],
    );

    let mut cleaning_col = col()
        .w_full()
        .min_w(0.0)
        .gap(16.0)
        .child(defaults_group)
        .child(protection_card)
        .child(crate::views::settings_llm::render_pre_mutation_policy_card(
            state, theme, dispatch,
        ));
    if state.ui_mode.is_power() {
        cleaning_col = cleaning_col.child(vault_group);
    }
    cleaning_col
}

fn render_smart_care_rules_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let draft = &state.settings_draft;
    let sched = &draft.smart_care_schedule;

    let quiet_presets: [(&str, Option<u8>, Option<u8>); 4] = [
        (tr(lang, "settings.quiet_hours_off"), None, None),
        ("22:00–07:00", Some(22), Some(7)),
        ("23:00–08:00", Some(23), Some(8)),
        ("00:00–06:00", Some(0), Some(6)),
    ];
    let mut quiet_btns = row().gap(6.0).center_y().flex_wrap();
    for (idx, (lbl, qs, qe)) in quiet_presets.into_iter().enumerate() {
        let active = sched.quiet_hours_start == qs && sched.quiet_hours_end == qe;
        quiet_btns = quiet_btns.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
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

    let mut threshold_btns = row().gap(6.0).center_y().flex_wrap();
    for &pct in &[0u8, 5, 10, 15, 20] {
        threshold_btns = threshold_btns.child(
            Button::new(if pct == 0 {
                tr(lang, "settings.quiet_hours_off").to_string()
            } else {
                format!("{pct}%")
            })
            .variant(if sched.low_disk_alert_free_percent == pct {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Mini)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetSmartCareLowDiskThreshold(pct));
            })
            .build(k)
            .key(format!("settings-low-disk-threshold-{pct}")),
        );
    }

    let smart_care_group = grouped_section(
        theme,
        "settings-smart-care-policy",
        tr(lang, "dash.smart_care_label"),
        vec![
            setting_row(
                theme,
                "settings-row-sc-enabled",
                tr(lang, "settings.scheduled_smart_care"),
                Some(tr(lang, "smart_care.context_deferred").to_string()),
                Switch::new(sched.enabled)
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleSmartCareScheduleEnabled);
                    })
                    .build(k)
                    .label(tr(lang, "settings.scheduled_smart_care"))
                    .key("settings-smart-care-enabled"),
            ),
            setting_row(
                theme,
                "settings-row-sc-battery",
                tr(lang, "smart_care.defer_battery"),
                None,
                Switch::new(sched.defer_on_battery)
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleSmartCareDeferBattery);
                    })
                    .build(k)
                    .label(tr(lang, "smart_care.defer_battery"))
                    .key("settings-smart-care-battery"),
            ),
            setting_row(
                theme,
                "settings-row-sc-agents",
                tr(lang, "smart_care.defer_active_agents"),
                None,
                Switch::new(sched.defer_when_agents_active)
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleSmartCareDeferActiveAgents);
                    })
                    .build(k)
                    .label(tr(lang, "smart_care.defer_active_agents"))
                    .key("settings-smart-care-agents"),
            ),
            setting_row(
                theme,
                "settings-row-sc-quiet",
                tr(lang, "smart_care.defer_quiet_hours"),
                None,
                quiet_btns,
            ),
            setting_row(
                theme,
                "settings-row-sc-lowdisk",
                format!(
                    "{} ({}%)",
                    tr(lang, "smart_care.low_disk_alert"),
                    sched.low_disk_alert_free_percent
                ),
                None,
                threshold_btns,
            ),
        ],
    );

    // Agents, Radar & Upgrade Policy
    let mut cpu_btns = row().gap(6.0).center_y().flex_wrap();
    for &pct in &[50.0f32, 70.0, 85.0, 95.0] {
        cpu_btns = cpu_btns.child(
            Button::new(format!("{pct:.0}%"))
                .variant(if (draft.runaway_cpu_percent - pct).abs() < 0.5 {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetRunawayCpuPercent(pct));
                })
                .build(k),
        );
    }

    let mut rss_btns = row().gap(6.0).center_y().flex_wrap();
    for &mb in &[1024u64, 2048, 4096, 8192] {
        rss_btns = rss_btns.child(
            Button::new(format!("{mb} MiB"))
                .variant(if draft.runaway_rss_mb == mb {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetRunawayRssMb(mb));
                })
                .build(k),
        );
    }

    let mut radar_btns = row().gap(6.0).center_y().flex_wrap();
    for &mins in &[15u64, 30, 60, 120] {
        radar_btns = radar_btns.child(
            Button::new(format!("{mins}m"))
                .variant(if draft.radar_interval_minutes == mins {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetRadarIntervalMinutes(mins));
                })
                .build(k),
        );
    }

    let mut cooldown_btns = row().gap(6.0).center_y().flex_wrap();
    for &days in &[0u32, 3, 7, 14] {
        cooldown_btns = cooldown_btns.child(
            Button::new(format!("{days}d"))
                .variant(if draft.min_release_age_days == days {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetMinReleaseAgeDays(days));
                })
                .build(k)
                .key(format!("settings-cooldown-{days}d")),
        );
    }

    let agents_upgrade_group = grouped_section(
        theme,
        "settings-agents-radar",
        tr(lang, "settings.sec_agents_radar"),
        vec![
            setting_row(
                theme,
                "settings-row-cpu",
                format!(
                    "{} ({:.0}%)",
                    tr(lang, "settings.runaway_cpu_label"),
                    draft.runaway_cpu_percent
                ),
                Some(tr(lang, "settings.runaway_cpu_desc").to_string()),
                cpu_btns,
            ),
            setting_row(
                theme,
                "settings-row-rss",
                format!(
                    "{} ({} MiB)",
                    tr(lang, "settings.runaway_ram_label"),
                    draft.runaway_rss_mb
                ),
                Some(tr(lang, "settings.runaway_ram_desc").to_string()),
                rss_btns,
            ),
            setting_row(
                theme,
                "settings-row-radar",
                format!(
                    "{} ({}m)",
                    tr(lang, "settings.radar_interval_label"),
                    draft.radar_interval_minutes
                ),
                Some(tr(lang, "settings.radar_interval_desc").to_string()),
                radar_btns,
            ),
            setting_row(
                theme,
                "settings-row-cooldown",
                format!("Supply-chain cooldown ({}d)", draft.min_release_age_days),
                Some(tr(lang, "upgrade.cooldown_note").to_string()),
                cooldown_btns,
            ),
            setting_row(
                theme,
                "settings-row-pre-upgrade",
                tr(lang, "upgrade.snapshot_hook"),
                None,
                Switch::new(draft.pre_upgrade_snapshot)
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::TogglePreUpgradeSnapshot);
                    })
                    .build(k)
                    .label(tr(lang, "upgrade.snapshot_hook"))
                    .key("settings-pre-upgrade-snapshot"),
            ),
            setting_row(
                theme,
                "settings-row-packet-probe",
                tr(lang, "telemetry.bandwidth.cap_net_raw"),
                None,
                Switch::new(draft.enable_packet_bandwidth_probe)
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::TogglePacketBandwidthProbe);
                    })
                    .build(k)
                    .label(tr(lang, "telemetry.bandwidth.cap_net_raw"))
                    .key("settings-packet-bandwidth-probe"),
            ),
        ],
    );

    // VirusTotal API Key (flex-safe!)
    let vt_configured = draft
        .virustotal_api_key
        .as_deref()
        .is_some_and(|val| !val.trim().is_empty());
    let vt_status_badge = if vt_configured {
        status_pill(
            theme,
            tr(lang, "settings.vt.configured"),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        )
        .key("settings-vt-status-pill")
    } else {
        neutral_badge(theme, tr(lang, "settings.vt.not_configured")).key("settings-vt-status-pill")
    };

    let security_card = bento_card(
        theme,
        "settings-virustotal",
        tr(lang, "settings.vt.title"),
        Some(tr(lang, "persistence.vt_lookup").to_string()),
        None,
        Some(&glyphs::LOCK),
        vec![vt_status_badge],
        col()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .child(
                text(tr(lang, "settings.vt.desc"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap(),
            )
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        el().grow(1.0).shrink().min_w(180.0).child(
                            TextInput::new(&state.widgets.vt_api_key_edit)
                                .placeholder(tr(lang, "settings.vt.placeholder"))
                                .label(tr(lang, "settings.vt.placeholder"))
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
                        ),
                    )
                    .child(
                        Button::new(tr(lang, "settings.add_item"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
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
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ClearVirusTotalApiKey);
                            })
                            .build(k)
                            .key("settings-vt-api-key-clear-btn"),
                    ),
            ),
    );

    // CleanerML & Community Rule Pack Linter
    let mut rules_body = col()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(
            text(tr(lang, "rules.import_cleanerml"))
                .font(k.ty.small_medium)
                .color(k.c.text_base),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    el().grow(1.0).shrink().min_w(200.0).child(
                        TextInput::new(&state.widgets.cleanerml_xml_edit)
                            .placeholder(
                                "<cleaner id=\"custom\"><label>Custom</label>...</cleaner>",
                            )
                            .label(tr(lang, "rules.import_cleanerml"))
                            .width(None)
                            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.cleanerml_xml_edit)
                            .on_change(move |s: &mut S, tx: &mut Tx| {
                                let val = s.gui().widgets.cleanerml_xml_edit.text.clone();
                                dispatch(s, tx, GuiAction::SetCleanerMlXml(val));
                            })
                            .build(k)
                            .key("settings-cleanerml-xml-input"),
                    ),
                )
                .child(
                    Button::new(tr(lang, "picker.choose_file"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press(move |s: &mut S, tx: &mut Tx| {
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
            .min_w(0.0)
            .padding(10.0)
            .gap(6.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_weak)
            .child(kv_row(
                theme,
                &rep.source_label,
                tr_plural_fmt(
                    lang,
                    "gui_p.settings.rules_import_summary",
                    rep.warnings.len(),
                    &[
                        ("imported", &rep.imported_rules.len().to_string()),
                        ("rejected", &rep.rejected_entries.len().to_string()),
                    ],
                ),
                true,
            ));
        for rule in &rep.imported_rules {
            rep_col = rep_col.child(
                text(tr_plural_fmt(
                    lang,
                    "gui_p.settings.rule_targets",
                    rule.targets.len(),
                    &[("id", &rule.id), ("name", &rule.name)],
                ))
                .font(k.ty.mono)
                .color(k.c.success.fg)
                .wrap(),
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
                .min_w(0.0)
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
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    el().w(170.0).shrink().min_w(120.0).child(
                        TextInput::new(&state.widgets.community_rule_filename_edit)
                            .placeholder("pack-name.toml")
                            .label(tr(lang, "rules.community_packs"))
                            .width(None)
                            .on_edit(|s: &mut S| {
                                &mut s.gui_mut().widgets.community_rule_filename_edit
                            })
                            .on_change(move |s: &mut S, tx: &mut Tx| {
                                let val = s.gui().widgets.community_rule_filename_edit.text.clone();
                                dispatch(s, tx, GuiAction::SetCommunityRuleFilename(val));
                            })
                            .build(k)
                            .key("settings-rule-pack-filename-input"),
                    ),
                )
                .child(
                    el().grow(1.0).shrink().min_w(180.0).child(
                        TextInput::new(&state.widgets.community_rule_toml_edit)
                            .placeholder(tr(lang, "settings.rules.toml_placeholder"))
                            .label(tr(lang, "settings.rules.toml_placeholder"))
                            .width(None)
                            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.community_rule_toml_edit)
                            .on_change(move |s: &mut S, tx: &mut Tx| {
                                let val = s.gui().widgets.community_rule_toml_edit.text.clone();
                                dispatch(s, tx, GuiAction::SetCommunityRuleToml(val));
                            })
                            .build(k)
                            .key("settings-rule-pack-toml-input"),
                    ),
                )
                .child(
                    Button::new(tr(lang, "recovery.confirm.dry_run"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(
                            state.community_rule_filename.trim().is_empty()
                                || state.community_rule_toml_draft.trim().is_empty(),
                        )
                        .on_press(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press(move |s: &mut S, tx: &mut Tx| {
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
            .min_w(0.0)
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

    let rules_linter_card = bento_card(
        theme,
        "settings-rules-linter-card",
        tr(lang, "rules.community_packs"),
        Some(tr(lang, "rules.import_cleanerml").to_string()),
        Some(k.c.info.fg),
        None,
        vec![],
        rules_body,
    );

    let policy_envelopes_card = render_policy_envelopes_card(state, theme, dispatch);
    let sign_policy_envelope_card =
        crate::views::policy_rules::render_sign_policy_envelope_card(state, theme, dispatch);
    let policy_as_code_card =
        crate::views::policy_rules::render_policy_as_code_card(state, theme, dispatch);
    let community_rule_pack_card =
        crate::views::policy_rules::render_community_rule_pack_card(state, theme, dispatch);

    let mut rules_tab = col()
        .w_full()
        .min_w(0.0)
        .gap(16.0)
        .child(smart_care_group)
        .child(policy_envelopes_card)
        .child(sign_policy_envelope_card)
        .child(policy_as_code_card)
        .child(community_rule_pack_card)
        .child(agents_upgrade_group);
    if state.ui_mode == crate::state::GuiUiMode::Power {
        rules_tab = rules_tab.child(security_card).child(rules_linter_card);
    }
    rules_tab
}

fn envelope_status_label(lang: Language, status: PolicyEnvelopeStatus) -> &'static str {
    match status {
        PolicyEnvelopeStatus::Active => tr(lang, "gui_m.envelope.status_active"),
        PolicyEnvelopeStatus::Disabled => tr(lang, "gui_m.envelope.status_disabled"),
        PolicyEnvelopeStatus::Expired => tr(lang, "gui_m.envelope.status_expired"),
        PolicyEnvelopeStatus::Revoked => tr(lang, "gui_m.envelope.status_revoked"),
        PolicyEnvelopeStatus::SignatureInvalid => tr(lang, "gui_m.envelope.sig_invalid"),
        PolicyEnvelopeStatus::PolicyViolation => tr(lang, "gui_m.envelope.status_policy_violation"),
    }
}

fn render_policy_envelopes_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let autonomous_active = state
        .policy_envelopes
        .as_ref()
        .is_some_and(|r| r.active_autonomous_enabled);

    let mode_badge = if autonomous_active {
        status_pill(
            theme,
            tr(lang, "gui_m.envelope.mode_autonomous"),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        )
        .key("settings-envelope-mode-pill")
    } else {
        neutral_badge(theme, tr(lang, "gui_m.envelope.mode_propose_only"))
            .key("settings-envelope-mode-pill")
    };

    let mut body = col().w_full().min_w(0.0).gap(10.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(
                Button::new(tr(lang, "gui_m.envelope.inspect_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::InspectPolicyEnvelopes);
                    })
                    .build(k)
                    .label(tr(lang, "gui_m.envelope.inspect_btn"))
                    .key("settings-envelope-inspect-btn"),
            ),
    );

    if let Some(report) = &state.policy_envelopes {
        let reclaimed = broomie_i18n::format_bytes(lang, report.reclaimed_today_bytes);
        body = body.child(
            text(tr_fmt(
                lang,
                "gui_m.envelope.reclaimed_today",
                &[("bytes", &reclaimed)],
            ))
            .font(k.ty.small)
            .color(k.c.text_muted),
        );

        if report.envelopes.is_empty() {
            body = body.child(
                text(tr(lang, "gui_m.envelope.empty"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap(),
            );
        } else {
            for env in &report.envelopes {
                let env_id = env.envelope_id.clone();
                let env_id_dry = env_id.clone();
                let env_id_rev = env_id.clone();
                let sig_lbl = tr(
                    lang,
                    if env.signature_valid {
                        "gui_m.envelope.sig_valid"
                    } else {
                        "gui_m.envelope.sig_invalid"
                    },
                );
                let status_lbl = envelope_status_label(lang, env.status);
                let cats = if env.allowed_categories.is_empty() {
                    "—".to_string()
                } else {
                    env.allowed_categories.join(", ")
                };
                let cap_str = broomie_i18n::format_bytes(lang, env.max_bytes_per_day);
                let dry_label = tr(lang, "gui_m.envelope.dry_run_btn");
                let rev_label = tr(lang, "gui_m.envelope.revoke_btn");

                let status_badge = match env.status {
                    PolicyEnvelopeStatus::Active => status_pill(
                        theme,
                        status_lbl,
                        k.c.success.fg,
                        k.c.success.bg,
                        k.c.success.border,
                    ),
                    PolicyEnvelopeStatus::SignatureInvalid
                    | PolicyEnvelopeStatus::PolicyViolation
                    | PolicyEnvelopeStatus::Revoked => status_pill(
                        theme,
                        status_lbl,
                        k.c.danger.fg,
                        k.c.danger.bg,
                        k.c.danger.border,
                    ),
                    PolicyEnvelopeStatus::Disabled | PolicyEnvelopeStatus::Expired => {
                        neutral_badge(theme, status_lbl)
                    }
                };

                let row_card = col()
                    .key(format!("settings-envelope-row-{env_id}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(10.0)
                    .gap(6.0)
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_weak)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(8.0)
                            .center_y()
                            .flex_wrap()
                            .child(
                                text(env.envelope_id.clone())
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base),
                            )
                            .child(status_badge)
                            .child(neutral_badge(theme, sig_lbl))
                            .child(spacer())
                            .child(
                                Button::new(dry_label)
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Mini)
                                    .on_press(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::EvaluatePolicyEnvelopeDryRun {
                                                envelope_id: env_id_dry.clone(),
                                            },
                                        );
                                    })
                                    .build(k)
                                    .label(format!("{dry_label}: {env_id}"))
                                    .key(format!("settings-envelope-dryrun-{env_id}")),
                            )
                            .child(
                                Button::new(rev_label)
                                    .variant(ButtonVariant::Ghost)
                                    .control_size(ControlSize::Mini)
                                    .disabled(env.revoked)
                                    .on_press(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::RevokePolicyEnvelope {
                                                envelope_id: env_id_rev.clone(),
                                            },
                                        );
                                    })
                                    .build(k)
                                    .label(format!("{rev_label}: {env_id}"))
                                    .key(format!("settings-envelope-revoke-{env_id}")),
                            ),
                    )
                    .child(
                        text(tr_fmt(
                            lang,
                            "gui_m.envelope.categories",
                            &[("cats", &cats)],
                        ))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap(),
                    )
                    .child(
                        text(tr_fmt(
                            lang,
                            "gui_m.envelope.daily_cap",
                            &[("cap", &cap_str)],
                        ))
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                    );
                body = body.child(row_card);
            }
        }
    } else {
        body = body.child(
            text(tr(lang, "gui_m.envelope.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        );
    }

    if let Some(eval) = &state.last_policy_envelope_eval {
        let remaining = broomie_i18n::format_bytes(lang, eval.remaining_budget_bytes);
        body = body.child(
            el().key("settings-envelope-dryrun-summary")
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_weak)
                .child(
                    text(tr_fmt(
                        lang,
                        "gui_m.envelope.dry_run_status",
                        &[
                            ("id", &eval.envelope_id),
                            ("eligible", &eval.eligible_count.to_string()),
                            ("candidates", &eval.candidate_count.to_string()),
                            ("remaining", &remaining),
                        ],
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_base)
                    .wrap(),
                ),
        );
    }

    bento_card(
        theme,
        "settings-policy-envelopes-card",
        tr(lang, "gui_m.envelope.title"),
        Some(tr(lang, "gui_m.envelope.desc").to_string()),
        Some(k.c.info.fg),
        Some(&glyphs::LOCK),
        vec![mode_badge],
        body,
    )
}

fn render_daemon_startup_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let draft = &state.settings_draft;

    // Start with System (moved cleanly from Home!)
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

    let is_power = state.ui_mode.is_power();
    let mut autostart_rows = vec![setting_row(
        theme,
        "settings-autostart-row",
        tr(lang, "tools.start_with_system"),
        Some(tr(lang, "settings.start_with_system_desc").to_string()),
        Switch::new(auto_enabled)
            .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleAutoStart);
            })
            .build(k)
            .label(tr(lang, "tools.start_with_system"))
            .key("settings-autostart-switch"),
    )];
    if is_power {
        autostart_rows.push(setting_row(
            theme,
            "settings-autostart-mode-row",
            tr(lang, "gui.dash.autostart_mode"),
            None,
            SegmentedControl::new(&autostart_mode_labels, as_mode_idx)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    if let Some(&m) = autostart_modes.get(idx) {
                        dispatch(s, tx, GuiAction::SetAutoStartMode(m));
                    }
                })
                .build(k),
        ));
    }

    if let Some(st) = &state.auto_start_status {
        autostart_rows.push(
            col()
                .w_full()
                .min_w(0.0)
                .px(16.0)
                .py(10.0)
                .gap(6.0)
                .child(kv_row(
                    theme,
                    tr(lang, "settings.autostart_mechanism"),
                    format!(
                        "{} ({})",
                        format_autostart_backend(st.backend),
                        format_autostart_mode_localized(lang, st.mode)
                    ),
                    false,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "tools.autostart_location_label"),
                    &st.location,
                    true,
                )),
        );
    }

    let autostart_group = grouped_section(
        theme,
        "settings-autostart-box",
        tr(lang, "tools.start_with_system"),
        autostart_rows,
    );

    // User-Scope File-Manager Context Menus (zero root/admin)
    let ctx_enabled = state
        .context_menu_status
        .as_ref()
        .is_some_and(|st| st.installed);
    let mut ctx_rows = vec![setting_row(
        theme,
        "settings-context-menus-row",
        tr(lang, "settings.context_menus_toggle"),
        Some(tr(lang, "settings.context_menus_desc").to_string()),
        Switch::new(ctx_enabled)
            .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleContextMenus);
            })
            .build(k)
            .label(tr(lang, "settings.context_menus_toggle"))
            .key("settings-context-menus-switch"),
    )];
    let mut ctx_details = col()
        .w_full()
        .min_w(0.0)
        .px(16.0)
        .py(10.0)
        .gap(6.0)
        .child(kv_row(
            theme,
            tr(lang, "settings.context_menus_actions_label"),
            tr(lang, "settings.context_menus_actions_value"),
            false,
        ));
    if let Some(st) = &state.context_menu_status {
        let status_key = if st.installed {
            "settings.context_menus_status_installed"
        } else if st.partially_installed {
            "settings.context_menus_status_partial"
        } else {
            "settings.context_menus_status_disabled"
        };
        ctx_details = ctx_details.child(kv_row(
            theme,
            tr(lang, "settings.autostart_mechanism"),
            tr(lang, status_key),
            false,
        ));
        if !st.targets.is_empty() {
            let locations = st
                .targets
                .iter()
                .map(|t| t.location.as_str())
                .collect::<Vec<_>>()
                .join(" · ");
            ctx_details = ctx_details.child(kv_row(
                theme,
                tr(lang, "tools.autostart_location_label"),
                locations,
                true,
            ));
        }
    }
    ctx_rows.push(ctx_details);
    let context_menus_group = grouped_section(
        theme,
        "settings-context-menus-box",
        tr(lang, "settings.context_menus_section"),
        ctx_rows,
    );

    // Background Daemon & System Tray
    let timeout_options = [
        (60u64, "60s"),
        (300, "300s"),
        (900, "900s"),
        (0, tr(lang, "settings.timeout_persistent")),
    ];
    let mut timeout_btns = row().gap(6.0).center_y().flex_wrap();
    for (secs, label) in timeout_options {
        timeout_btns = timeout_btns.child(
            Button::new(label)
                .variant(if draft.daemon_idle_timeout_secs == secs {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetDaemonIdleTimeoutSecs(secs));
                })
                .build(k),
        );
    }

    let mut daemon_tray_rows = Vec::new();
    if is_power {
        daemon_tray_rows.extend([
            setting_row(
                theme,
                "settings-row-daemon-autostart",
                tr(lang, "settings.daemon_auto_start"),
                Some(tr(lang, "settings.daemon_auto_start_desc").to_string()),
                Switch::new(draft.daemon_auto_start)
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleDaemonAutoStart);
                    })
                    .build(k)
                    .label(tr(lang, "settings.daemon_auto_start")),
            ),
            setting_row(
                theme,
                "settings-row-daemon-timeout",
                tr(lang, "settings.daemon_idle_timeout"),
                Some(tr(lang, "settings.daemon_idle_timeout_desc").to_string()),
                timeout_btns,
            ),
            setting_row(
                theme,
                "settings-row-daemon-sentinel",
                tr(lang, "settings.daemon_embed_sentinel"),
                Some(tr(lang, "settings.daemon_embed_sentinel_desc").to_string()),
                Switch::new(draft.daemon_embed_sentinel)
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleDaemonEmbedSentinel);
                    })
                    .build(k)
                    .label(tr(lang, "settings.daemon_embed_sentinel")),
            ),
        ]);
    }
    daemon_tray_rows.extend([
        setting_row(
            theme,
            "settings-row-tray",
            tr(lang, "settings.minimize_to_tray"),
            Some(tr(lang, "settings.minimize_to_tray_desc").to_string()),
            Switch::new(draft.minimize_to_tray)
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleMinimizeToTray);
                })
                .build(k)
                .label(tr(lang, "settings.minimize_to_tray"))
                .key("settings-minimize-to-tray"),
        ),
        setting_row(
            theme,
            "settings-row-tray-popover",
            tr(lang, "tray.popover.title"),
            Some(tr(lang, "tray.floating.click_hint").to_string()),
            Switch::new(state.config.tray_popover_enabled)
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleTrayPopoverEnabled);
                })
                .build(k)
                .label(tr(lang, "tray.popover.title"))
                .key("settings-tray-popover-switch"),
        ),
        setting_row(
            theme,
            "settings-row-tray-notifications",
            tr(lang, "triggers.action_os_notification"),
            Some(tr(lang, "toast.notifications_label").to_string()),
            Switch::new(state.tray_notifications_enabled)
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleTrayNotifications);
                })
                .build(k)
                .label(tr(lang, "triggers.action_os_notification"))
                .key("settings-tray-notifications-switch"),
        ),
    ]);
    if is_power {
        daemon_tray_rows.extend([setting_row(
            theme,
            "settings-row-floating-widget",
            tr(lang, "tray.popover.floating_toggle"),
            Some(tr(lang, "tray.floating.title").to_string()),
            Switch::new(state.config.tray_floating_widget_enabled)
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleTrayFloatingWidget);
                })
                .build(k)
                .label(tr(lang, "tray.popover.floating_toggle"))
                .key("settings-floating-widget-switch"),
        )]);
    }

    let daemon_tray_group = grouped_section(
        theme,
        "settings-daemon-tray",
        tr(lang, "settings.sec_daemon_tray"),
        daemon_tray_rows,
    );

    // Menu Bar Stats (exelban/stats-inspired modules, widget styles, units & alerts)
    let mb = &state.config.menubar_stats;
    let mut style_pills = row().w_full().min_w(0.0).flex_wrap().shrink().gap(4.0);
    for style in broomie_core::MenuBarWidgetStyle::ALL {
        let target = *style;
        style_pills = style_pills.child(
            Button::new(tr(lang, target.i18n_key()))
                .variant(if mb.widget_style == target {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetMenuBarWidgetStyle(target));
                })
                .build(k)
                .key(format!("settings-mb-style-{}", target.id())),
        );
    }

    let mut module_pills = row().w_full().min_w(0.0).flex_wrap().shrink().gap(4.0);
    for module in broomie_core::MenuBarModule::ALL {
        let target = *module;
        let on = mb.is_module_enabled(target);
        module_pills = module_pills.child(
            Button::new(tr(lang, target.i18n_key()))
                .variant(if on {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleMenuBarModule(target));
                })
                .build(k)
                .key(format!("settings-mb-mod-{}", target.id())),
        );
    }

    let active_len = mb.enabled_modules.len();
    let mut active_order_row = row().w_full().min_w(0.0).flex_wrap().shrink().gap(4.0);
    for (idx, &module) in mb.enabled_modules.iter().enumerate() {
        let mod_id = module.id();
        active_order_row = active_order_row.child(
            row()
                .key(format!("settings-mb-order-chip-{mod_id}"))
                .px(6.0)
                .py(2.0)
                .gap(3.0)
                .center_y()
                .radius(k.radius.xs)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(
                    text(tr(lang, module.i18n_key()))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    Button::new("↑")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .disabled(idx == 0)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::MoveMenuBarModule { module, delta: -1 });
                        })
                        .build(k)
                        .key(format!("settings-mb-move-up-{mod_id}")),
                )
                .child(
                    Button::new("↓")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .disabled(idx + 1 >= active_len)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::MoveMenuBarModule { module, delta: 1 });
                        })
                        .build(k)
                        .key(format!("settings-mb-move-down-{mod_id}")),
                ),
        );
    }

    let mut world_clocks_col = col().w_full().min_w(0.0).gap(6.0);
    if !mb.world_clocks.is_empty() {
        let mut pinned_row = row().w_full().min_w(0.0).flex_wrap().shrink().gap(4.0);
        for (idx, wc) in mb.world_clocks.iter().enumerate() {
            pinned_row = pinned_row.child(
                row()
                    .key(format!("settings-mb-clock-pinned-{idx}"))
                    .px(6.0)
                    .py(2.0)
                    .gap(4.0)
                    .center_y()
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_muted)
                    .child(
                        text(format!("{} ({})", wc.label, wc.formatted_offset()))
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(
                        Button::new("×")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Mini)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::RemoveWorldClock(idx));
                            })
                            .build(k)
                            .key(format!("settings-mb-clock-rm-{idx}")),
                    ),
            );
        }
        world_clocks_col = world_clocks_col.child(pinned_row);
    }
    let mut presets_row = row().w_full().min_w(0.0).flex_wrap().shrink().gap(4.0);
    for preset in broomie_core::WorldClockEntry::presets() {
        let already_pinned = mb.world_clocks.iter().any(|w| {
            w.label.eq_ignore_ascii_case(&preset.label)
                && w.utc_offset_minutes == preset.utc_offset_minutes
        });
        let slug = preset.label.to_ascii_lowercase().replace(' ', "-");
        let add_entry = preset.clone();
        presets_row = presets_row.child(
            Button::new(format!("+ {}", preset.label))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .disabled(already_pinned)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::AddWorldClock(add_entry.clone()));
                })
                .build(k)
                .key(format!("settings-mb-clock-add-{slug}")),
        );
    }
    world_clocks_col = world_clocks_col.child(presets_row);

    let mut interval_pills = row().w_full().min_w(0.0).flex_wrap().shrink().gap(4.0);
    for &secs in broomie_core::MENUBAR_UPDATE_INTERVAL_OPTIONS_SECS {
        interval_pills = interval_pills.child(
            Button::new(format!("{secs}s"))
                .variant(if mb.update_interval_secs == secs {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetMenuBarUpdateInterval(secs));
                })
                .build(k)
                .key(format!("settings-mb-interval-{secs}")),
        );
    }

    let unit_temp_btns = row()
        .gap(4.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .child(
            Button::new("°C")
                .variant(
                    if mb.temperature_unit == broomie_core::TemperatureUnit::Celsius {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    },
                )
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetMenuBarTempUnit(broomie_core::TemperatureUnit::Celsius),
                    );
                })
                .build(k)
                .key("settings-mb-temp-c"),
        )
        .child(
            Button::new("°F")
                .variant(
                    if mb.temperature_unit == broomie_core::TemperatureUnit::Fahrenheit {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    },
                )
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetMenuBarTempUnit(broomie_core::TemperatureUnit::Fahrenheit),
                    );
                })
                .build(k)
                .key("settings-mb-temp-f"),
        );

    let unit_speed_btns = row()
        .gap(4.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .child(
            Button::new("B/s")
                .variant(
                    if mb.network_speed_unit == broomie_core::NetworkSpeedUnit::BytesPerSec {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    },
                )
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetMenuBarSpeedUnit(broomie_core::NetworkSpeedUnit::BytesPerSec),
                    );
                })
                .build(k)
                .key("settings-mb-speed-bytes"),
        )
        .child(
            Button::new("bit/s")
                .variant(
                    if mb.network_speed_unit == broomie_core::NetworkSpeedUnit::BitsPerSec {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    },
                )
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetMenuBarSpeedUnit(broomie_core::NetworkSpeedUnit::BitsPerSec),
                    );
                })
                .build(k)
                .key("settings-mb-speed-bits"),
        );

    let spacing = mb
        .module_spacing
        .min(broomie_core::MAX_MENUBAR_MODULE_SPACING);
    let spacing_stepper = row()
        .gap(4.0)
        .center_y()
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .child(
            Button::new("-")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .disabled(spacing == 0)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetMenuBarModuleSpacing(spacing.saturating_sub(1)),
                    );
                })
                .build(k)
                .key("settings-mb-spacing-dec"),
        )
        .child(
            text(format!("{spacing}px"))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .shrink()
                .min_w(0.0),
        )
        .child(
            Button::new("+")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .disabled(spacing >= broomie_core::MAX_MENUBAR_MODULE_SPACING)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetMenuBarModuleSpacing(
                            spacing
                                .saturating_add(1)
                                .min(broomie_core::MAX_MENUBAR_MODULE_SPACING),
                        ),
                    );
                })
                .build(k)
                .key("settings-mb-spacing-inc"),
        );

    let mut top_procs_pills = row().w_full().min_w(0.0).flex_wrap().shrink().gap(4.0);
    for count in [5u8, 10u8] {
        let count_str = count.to_string();
        let active = mb.top_process_count == count;
        top_procs_pills = top_procs_pills.child(
            Button::new(tr_fmt(
                lang,
                "menubar.procs.top_n",
                &[("n", count_str.as_str())],
            ))
            .variant(if active {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Mini)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetMenuBarTopProcessCount(count));
            })
            .build(k)
            .key(format!("settings-mb-top-procs-{count}")),
        );
    }

    let threshold_specs: [(&str, MenuBarAlertThresholdKind, &str, i8, String); 6] = [
        (
            "cpu",
            MenuBarAlertThresholdKind::Cpu,
            "menubar.settings.thresh_cpu",
            5,
            mb.alerts
                .cpu_percent
                .map_or_else(|| "—".to_string(), |v| format!("{v}%")),
        ),
        (
            "ram",
            MenuBarAlertThresholdKind::Ram,
            "menubar.settings.thresh_ram",
            5,
            mb.alerts
                .ram_percent
                .map_or_else(|| "—".to_string(), |v| format!("{v}%")),
        ),
        (
            "disk",
            MenuBarAlertThresholdKind::DiskFree,
            "menubar.settings.thresh_disk",
            1,
            mb.alerts
                .disk_free_percent
                .map_or_else(|| "—".to_string(), |v| format!("{v}%")),
        ),
        (
            "temp",
            MenuBarAlertThresholdKind::Temp,
            "menubar.settings.thresh_temp",
            5,
            mb.alerts.temp_celsius.map_or_else(
                || "—".to_string(),
                |v| mb.temperature_unit.format_celsius(f32::from(v)),
            ),
        ),
        (
            "bat",
            MenuBarAlertThresholdKind::BatteryLow,
            "menubar.settings.thresh_bat",
            5,
            mb.alerts
                .battery_low_percent
                .map_or_else(|| "—".to_string(), |v| format!("{v}%")),
        ),
        (
            "ble",
            MenuBarAlertThresholdKind::BluetoothLow,
            "menubar.settings.thresh_ble",
            5,
            mb.alerts
                .bluetooth_low_percent
                .map_or_else(|| "—".to_string(), |v| format!("{v}%")),
        ),
    ];
    let mut thresholds_row = row().w_full().min_w(0.0).flex_wrap().shrink().gap(4.0);
    for (slug, kind, label_key, step, display) in threshold_specs {
        let alerts_enabled = mb.alerts.enabled;
        thresholds_row = thresholds_row.child(
            row()
                .key(format!("settings-mb-thresh-chip-{slug}"))
                .px(6.0)
                .py(2.0)
                .gap(3.0)
                .center_y()
                .shrink()
                .min_w(0.0)
                .radius(k.radius.xs)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(
                    text(tr(lang, label_key))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    Button::new("-")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .disabled(!alerts_enabled)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::AdjustMenuBarAlertThreshold { kind, delta: -step },
                            );
                        })
                        .build(k)
                        .key(format!("settings-mb-thresh-dec-{slug}")),
                )
                .child(
                    text(display)
                        .font(k.ty.small_medium)
                        .color(if alerts_enabled {
                            k.c.text_base
                        } else {
                            k.c.text_muted
                        })
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    Button::new("+")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .disabled(!alerts_enabled)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::AdjustMenuBarAlertThreshold { kind, delta: step },
                            );
                        })
                        .build(k)
                        .key(format!("settings-mb-thresh-inc-{slug}")),
                ),
        );
    }

    let mut net_reset_pills = row()
        .w_full()
        .min_w(0.0)
        .flex_wrap()
        .shrink()
        .gap(4.0)
        .center_y()
        .child(
            text(tr(lang, "menubar.net.reset_schedule"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        );
    for &sched in broomie_core::NetworkUsageResetSchedule::ALL {
        net_reset_pills = net_reset_pills.child(
            Button::new(tr(lang, sched.i18n_key()))
                .variant(if mb.net_reset_schedule == sched {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetMenuBarNetResetSchedule(sched));
                })
                .build(k)
                .key(format!("settings-mb-net-reset-{}", sched.id())),
        );
    }

    let net_actions_row = row()
        .w_full()
        .min_w(0.0)
        .flex_wrap()
        .shrink()
        .gap(4.0)
        .center_y()
        .child(
            text(tr(lang, "menubar.net.export_btn"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(
            Button::new(tr(lang, "menubar.net.export_csv"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::ExportNetworkUsage(broomie_core::NetworkUsageExportFormat::Csv),
                    );
                })
                .build(k)
                .key("settings-mb-net-export-csv"),
        )
        .child(
            Button::new(tr(lang, "menubar.net.export_json"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::ExportNetworkUsage(broomie_core::NetworkUsageExportFormat::Json),
                    );
                })
                .build(k)
                .key("settings-mb-net-export-json"),
        )
        .child(
            Button::new(tr(lang, "menubar.net.export_md"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::ExportNetworkUsage(
                            broomie_core::NetworkUsageExportFormat::Markdown,
                        ),
                    );
                })
                .build(k)
                .key("settings-mb-net-export-md"),
        )
        .child(
            Button::new(tr(lang, "menubar.net.reset_btn"))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::PromptResetNetworkUsage);
                })
                .build(k)
                .key("settings-mb-net-reset-now"),
        );

    let data_usage_col = col()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .child(net_reset_pills)
        .child(net_actions_row);

    let menubar_stats_rows = vec![
        setting_row(
            theme,
            "settings-row-mb-visible",
            tr(lang, "menubar.settings.show_in_bar"),
            Some(tr(lang, "menubar.settings.show_in_bar_desc").to_string()),
            Switch::new(mb.show_in_menu_bar)
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleMenuBarVisible);
                })
                .build(k)
                .label(tr(lang, "menubar.settings.show_in_bar"))
                .key("settings-mb-visible-switch"),
        ),
        setting_row(
            theme,
            "settings-row-mb-style",
            tr(lang, "menubar.style.title"),
            Some(tr(lang, "menubar.style.desc").to_string()),
            style_pills,
        ),
        setting_row(
            theme,
            "settings-row-mb-modules",
            tr(lang, "menubar.modules.title"),
            Some(tr(lang, "menubar.modules.desc").to_string()),
            col()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .child(module_pills)
                .child(active_order_row),
        ),
        setting_row(
            theme,
            "settings-row-mb-spacing",
            tr(lang, "menubar.settings.spacing"),
            None,
            spacing_stepper,
        ),
        setting_row(
            theme,
            "settings-row-mb-title",
            tr(lang, "menubar.settings.show_title"),
            Some(tr(lang, "menubar.settings.show_title_desc").to_string()),
            Switch::new(mb.show_title_text)
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleMenuBarTitleText);
                })
                .build(k)
                .label(tr(lang, "menubar.settings.show_title"))
                .key("settings-mb-title-switch"),
        ),
        setting_row(
            theme,
            "settings-row-mb-sep",
            tr(lang, "menubar.settings.separators"),
            None,
            Switch::new(mb.show_separators)
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleMenuBarSeparators);
                })
                .build(k)
                .label(tr(lang, "menubar.settings.separators"))
                .key("settings-mb-sep-switch"),
        ),
        setting_row(
            theme,
            "settings-row-mb-interval",
            tr(lang, "menubar.settings.interval"),
            None,
            interval_pills,
        ),
        setting_row(
            theme,
            "settings-row-mb-top-procs",
            tr(lang, "menubar.settings.top_procs"),
            None,
            top_procs_pills,
        ),
        setting_row(
            theme,
            "settings-row-mb-temp-unit",
            tr(lang, "menubar.settings.temp_unit"),
            None,
            unit_temp_btns,
        ),
        setting_row(
            theme,
            "settings-row-mb-speed-unit",
            tr(lang, "menubar.settings.speed_unit"),
            None,
            unit_speed_btns,
        ),
        setting_row(
            theme,
            "settings-row-mb-public-ip",
            tr(lang, "menubar.settings.show_public_ip"),
            Some(tr(lang, "menubar.settings.show_public_ip_desc").to_string()),
            Switch::new(mb.show_public_ip)
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleMenuBarPublicIp);
                })
                .build(k)
                .label(tr(lang, "menubar.settings.show_public_ip"))
                .key("settings-mb-public-ip-switch"),
        ),
        setting_row(
            theme,
            "settings-row-mb-latency",
            tr(lang, "menubar.settings.show_latency"),
            Some(tr(lang, "menubar.settings.show_latency_desc").to_string()),
            Switch::new(mb.show_latency_probe)
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleMenuBarLatencyProbe);
                })
                .build(k)
                .label(tr(lang, "menubar.settings.show_latency"))
                .key("settings-mb-latency-switch"),
        ),
        setting_row(
            theme,
            "settings-row-mb-net-usage",
            tr(lang, "menubar.net.usage_title"),
            None,
            data_usage_col,
        ),
        setting_row(
            theme,
            "settings-row-mb-week-nums",
            tr(lang, "menubar.settings.week_numbers"),
            None,
            Switch::new(mb.show_week_numbers)
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleMenuBarWeekNumbers);
                })
                .build(k)
                .label(tr(lang, "menubar.settings.week_numbers"))
                .key("settings-mb-weeks-switch"),
        ),
        setting_row(
            theme,
            "settings-row-mb-world-clocks",
            tr(lang, "menubar.mod.clock"),
            None,
            world_clocks_col,
        ),
        setting_row(
            theme,
            "settings-row-mb-alerts",
            tr(lang, "menubar.settings.alerts"),
            Some(tr(lang, "menubar.settings.alerts_desc").to_string()),
            Switch::new(mb.alerts.enabled)
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleMenuBarAlerts);
                })
                .build(k)
                .label(tr(lang, "menubar.settings.alerts"))
                .key("settings-mb-alerts-switch"),
        ),
        setting_row(
            theme,
            "settings-row-mb-thresholds",
            tr(lang, "menubar.settings.thresholds"),
            None,
            thresholds_row,
        ),
    ];
    let menubar_stats_group = grouped_section(
        theme,
        "settings-menubar-stats",
        tr(lang, "menubar.settings.title"),
        menubar_stats_rows,
    );

    // Live Daemon Control
    let is_daemon = matches!(state.runtime_info.mode, BackendMode::Daemon { .. });
    let mut daemon_ctrl_col = col().w_full().min_w(0.0).gap(6.0).child(kv_row(
        theme,
        tr(lang, "gui.modal.confirm_mode"),
        format_runtime_mode_badge_localized(lang, &state.runtime_info.mode),
        false,
    ));
    if let Some(info) = &state.daemon_status {
        daemon_ctrl_col = daemon_ctrl_col
            .child(kv_row(
                theme,
                tr(lang, "settings.daemon_pid_uptime"),
                format!(
                    "PID {} · {}s {}",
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
                    "{} · {} {} / {}",
                    tr_plural_fmt(lang, "gui_p.settings.clients", info.connected_clients, &[]),
                    info.active_jobs,
                    tr(lang, "settings.active_unit"),
                    tr_plural_fmt(lang, "gui_p.settings.total_jobs", info.total_jobs, &[]),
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
                    "PID {pid} · {uptime_secs}s · {active_jobs} {}",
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

    let daemon_control_card = bento_card(
        theme,
        "settings-daemon-control",
        tr(lang, "settings.sec_daemon_control"),
        None,
        Some(if is_daemon {
            k.c.success.fg
        } else {
            k.c.text_muted
        }),
        None,
        vec![
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshDaemonJobs);
                })
                .build(k),
            Button::new(tr(lang, "nav.open_jobs_drawer"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleJobsDrawer);
                })
                .build(k),
            Button::new(tr(lang, "jobs.stop_daemon"))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .disabled(!is_daemon)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestStopDaemon);
                })
                .build(k),
        ],
        daemon_ctrl_col,
    );

    let mut daemon_col = col()
        .w_full()
        .min_w(0.0)
        .gap(16.0)
        .child(autostart_group)
        .child(context_menus_group)
        .child(daemon_tray_group)
        .child(menubar_stats_group)
        .child(crate::views::settings_llm::render_llm_byok_section(
            state, theme, dispatch,
        ));
    if is_power {
        daemon_col = daemon_col.child(daemon_control_card);
    }
    daemon_col
}

fn render_permissions_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let snap = &state.permissions_snapshot;
    let granted = snap.granted_count();
    let applicable = snap.applicable_count();
    let missing_req = snap.missing_required_count();
    let missing_any = snap.missing_actionable_count();
    let all_req_ok = snap.all_required_granted();
    let is_macos = matches!(state.profile.os, OsKind::MacOs { .. });

    let grant_all_label = if missing_any == 0 {
        tr(lang, "gui.settings.re_verify_all").to_string()
    } else {
        tr_fmt(
            lang,
            "gui.settings.grant_all_missing",
            &[("missing_any", &missing_any.to_string())],
        )
    };

    let readiness_pill = if all_req_ok {
        status_pill(
            theme,
            tr_fmt(
                lang,
                "gui.settings.ready_granted",
                &[
                    ("granted", &granted.to_string()),
                    ("applicable", &applicable.to_string()),
                ],
            ),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        )
    } else {
        status_pill(
            theme,
            tr_fmt(
                lang,
                "gui.settings.required_missing_granted",
                &[
                    ("missing_req", &missing_req.to_string()),
                    ("granted", &granted.to_string()),
                    ("applicable", &applicable.to_string()),
                ],
            ),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        )
    }
    .key("settings-permissions-readiness-pill");

    let mut summary_row = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(readiness_pill)
        .child(neutral_badge(theme, format_os(&state.profile.os)));
    if let Some(checked) = &snap.checked_at_label {
        summary_row = summary_row.child(
            text(tr_fmt(
                lang,
                "gui.settings.checked",
                &[("checked", checked)],
            ))
            .font(k.ty.small)
            .color(k.c.text_faint),
        );
    }

    let progress_fill = if all_req_ok {
        k.c.success.fg
    } else {
        k.c.warning.fg
    };
    let progress_bar = el().w_full().h(6.0).radius(3.0).fill(k.c.layer_02).child(
        el().w_frac(snap.readiness_fraction())
            .h(6.0)
            .radius(3.0)
            .fill(progress_fill),
    );

    let mut overview_body = col()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(summary_row)
        .child(progress_bar);

    if let Some(note) = &snap.last_action_note {
        overview_body = overview_body.child(
            row()
                .key("settings-permissions-action-note")
                .w_full()
                .min_w(0.0)
                .padding(10.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(k.c.info.bg)
                .border(1.0, k.c.info.border)
                .child(
                    text(note)
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full(),
                ),
        );
    }

    if is_macos && !all_req_ok {
        overview_body = overview_body.child(
            text(tr(lang, "gui.settings.tip_clicking_grant_all_prompts"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }

    let fda_failed = is_macos
        && snap
            .entry(PermissionId::FullDiskAccess)
            .is_some_and(|e| e.status == PermissionStatus::ActionRequired);
    if fda_failed || snap.stale_tcc_likely {
        overview_body = overview_body.child(callout_banner(
            theme,
            "settings-permissions-stale-tcc-hint",
            tr(lang, "gui.perm.full_disk_access"),
            tr(lang, "permissions.stale_tcc_hint"),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
            Vec::new(),
        ));
    }

    if is_macos && let Some(sig) = &snap.macos_signature {
        let (sig_msg, sig_role, show_stabilize) = match &sig.kind {
            MacosSigningKindSummary::AppleDeveloperId { .. } => (
                tr(lang, "permissions.signing_stable_dev_id").to_string(),
                k.c.success,
                false,
            ),
            MacosSigningKindSummary::LocalCertificate { authority, .. } => (
                tr_fmt(
                    lang,
                    "permissions.signing_stable_local",
                    &[("authority", authority)],
                ),
                k.c.success,
                false,
            ),
            MacosSigningKindSummary::AdHoc { .. } | MacosSigningKindSummary::Unsigned => (
                tr(lang, "permissions.signing_adhoc_warn").to_string(),
                k.c.warning,
                true,
            ),
        };
        let mut sig_actions = Vec::new();
        if show_stabilize {
            sig_actions.push(
                Button::new(tr(lang, "permissions.signing_stabilize_btn"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(state.permissions_busy)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::StabilizeMacosSigning);
                    })
                    .build(k)
                    .key("settings-permissions-stabilize-signing-btn"),
            );
        }
        overview_body = overview_body.child(callout_banner(
            theme,
            "settings-permissions-signing-card",
            tr(lang, "permissions.signing_title"),
            sig_msg,
            sig_role.fg,
            sig_role.bg,
            sig_role.border,
            sig_actions,
        ));
    }

    let overview_card = bento_card(
        theme,
        "settings-permissions-overview",
        tr(lang, "gui.settings.system_macos_permissions"),
        Some(tr(lang, "gui.settings.see_every_permission_broomie_needs").to_string()),
        Some(if all_req_ok {
            k.c.success.fg
        } else {
            k.c.warning.fg
        }),
        Some(&glyphs::LOCK),
        vec![
            Button::new(tr(lang, "gui.settings.setup_wizard"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenOnboarding);
                })
                .build(k)
                .key("settings-permissions-onboarding-btn"),
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(state.permissions_busy)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshPermissions);
                })
                .build(k)
                .key("settings-permissions-refresh-btn"),
            Button::new(grant_all_label)
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(state.permissions_busy)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::GrantAllPermissions);
                })
                .build(k)
                .key("settings-permissions-grant-all-btn"),
        ],
        overview_body,
    );

    let required_rows: Vec<El> = snap
        .entries
        .iter()
        .filter(|e| e.requirement == PermissionRequirement::Required)
        .map(|entry| render_permission_row(state, theme, entry, dispatch))
        .collect();

    let optional_rows: Vec<El> = snap
        .entries
        .iter()
        .filter(|e| e.requirement != PermissionRequirement::Required)
        .map(|entry| render_permission_row(state, theme, entry, dispatch))
        .collect();

    let required_group = grouped_section(
        theme,
        "settings-permissions-required",
        tr(lang, "gui.settings.required_permissions"),
        required_rows,
    );

    let optional_group = grouped_section(
        theme,
        "settings-permissions-optional",
        tr(lang, "gui.settings.recommended_optional_capabilities"),
        optional_rows,
    );

    let active_pref = state.active_elevation_preference();
    let mut pref_btns = row().w_full().min_w(0.0).gap(6.0).center_y().flex_wrap();
    for (pref, key_slug) in [
        (ElevationPreference::Auto, "auto"),
        (ElevationPreference::InAppPassword, "in-app"),
        (ElevationPreference::NativePrompt, "native"),
    ] {
        pref_btns = pref_btns.child(
            Button::new(state.elevation_preference_label(pref))
                .variant(if active_pref == pref {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetElevationPreference(pref));
                })
                .build(k)
                .key(format!("settings-elevation-pref-{key_slug}")),
        );
    }

    let sudo_pill = if state.profile.supports_password_elevation() {
        if state.passwordless_elevation_active {
            status_pill(
                theme,
                format!("✓ {}", tr(lang, "elevation.badge.sudo_active")),
                k.c.success.fg,
                k.c.success.bg,
                k.c.success.border,
            )
            .key("settings-elevation-sudo-pill")
        } else {
            neutral_badge(
                theme,
                tr(lang, "elevation.permissions.pref_status_inactive"),
            )
            .key("settings-elevation-sudo-pill")
        }
    } else {
        neutral_badge(theme, tr(lang, "elevation.hint.windows")).key("settings-elevation-sudo-pill")
    };

    let mut elevation_card_body = col()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    text(tr(lang, "elevation.pref.label"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base),
                )
                .child(pref_btns),
        )
        .child(
            text(state.elevation_preference_description(active_pref))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            text(state.elevation_platform_hint())
                .font(k.ty.small)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );

    if state.profile.supports_password_elevation() && state.has_cached_session_elevation_password()
    {
        elevation_card_body = elevation_card_body.child(
            row()
                .key("settings-elevation-session-row")
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    status_pill(
                        theme,
                        format!("✓ {}", tr(lang, "elevation.badge.session_cached")),
                        k.c.success.fg,
                        k.c.success.bg,
                        k.c.success.border,
                    )
                    .key("settings-elevation-session-pill"),
                )
                .child(spacer())
                .child(
                    Button::new(tr(lang, "elevation.session.lock_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ClearSessionElevationPassword);
                        })
                        .build(k)
                        .key("settings-clear-elevation-cache"),
                ),
        );
    }

    let elevation_card = bento_card(
        theme,
        "settings-elevation-preference",
        tr(lang, "gui.settings.elevation_section"),
        Some(tr(lang, "elevation.pref.desc").to_string()),
        None,
        Some(&glyphs::LOCK),
        vec![sudo_pill],
        elevation_card_body,
    );

    col()
        .w_full()
        .min_w(0.0)
        .gap(16.0)
        .child(overview_card)
        .child(required_group)
        .child(optional_group)
        .child(elevation_card)
}

fn render_permission_row<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    entry: &PermissionEntry,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let slug = entry.id.key_slug();
    let perm_id = entry.id;

    let status_badge = match entry.status {
        PermissionStatus::Granted => status_pill(
            theme,
            entry.status.label(lang),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        ),
        PermissionStatus::ActionRequired => {
            let role = if entry.requirement == PermissionRequirement::Required {
                k.c.danger
            } else {
                k.c.warning
            };
            status_pill(
                theme,
                entry.status.label(lang),
                role.fg,
                role.bg,
                role.border,
            )
        }
        PermissionStatus::PromptOnRequest => status_pill(
            theme,
            entry.status.label(lang),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        ),
        PermissionStatus::NotRequired => neutral_badge(theme, entry.status.label(lang)),
    }
    .key(format!("settings-perm-status-{slug}"));

    let left = col()
        .gap(4.0)
        .grow(1.0)
        .shrink()
        .min_w(0.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    text(broomie_i18n::permission_title(lang, entry.id))
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .wrap(),
                )
                .child(neutral_badge(theme, entry.requirement.label(lang)))
                .child(status_badge),
        )
        .child(
            text(broomie_i18n::permission_description(lang, entry.id))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            text(&entry.detail)
                .font(k.ty.mono)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );

    let btn_variant = if entry.status.is_actionable() {
        if entry.requirement == PermissionRequirement::Required {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Outline
        }
    } else if entry.can_grant {
        ButtonVariant::Outline
    } else {
        ButtonVariant::Ghost
    };

    let grant_btn = Button::new(entry.id.action_label(entry.status, lang))
        .variant(btn_variant)
        .control_size(ControlSize::Small)
        .disabled(state.permissions_busy || !entry.can_grant)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::GrantPermission(perm_id));
        })
        .build(k)
        .key(format!("settings-perm-grant-{slug}"));

    row()
        .key(format!("settings-perm-row-{slug}"))
        .w_full()
        .min_w(0.0)
        .px(16.0)
        .py(12.0)
        .gap(12.0)
        .center_y()
        .flex_wrap()
        .child(left)
        .child(el().shrink().min_w(0.0).child(grant_btn))
}

fn render_system_helper_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let (installed, running, service_name, endpoint, ebpf_mode, binary_path, caps) =
        if let Some(st) = &state.helper_status {
            (
                st.installed,
                st.running,
                st.service_name.as_str(),
                st.socket_endpoint.as_str(),
                st.ebpf_mode.as_str(),
                st.binary_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "—".to_string()),
                st.capabilities.as_ref(),
            )
        } else {
            (
                false,
                false,
                "broomie-helper",
                "—",
                "user_space_fallback",
                "—".to_string(),
                None,
            )
        };

    let install_pill = status_pill(
        theme,
        tr(
            lang,
            if installed {
                "helper.status_installed"
            } else {
                "helper.status_not_installed"
            },
        ),
        if installed {
            k.c.success.fg
        } else {
            k.c.text_muted
        },
        if installed {
            k.c.success.bg
        } else {
            k.c.layer_02
        },
        if installed {
            k.c.success.border
        } else {
            k.c.border_muted
        },
    );

    let running_pill = status_pill(
        theme,
        tr(
            lang,
            if state.helper_status.is_none() {
                "helper.status_unavailable"
            } else if running {
                "helper.status_running"
            } else {
                "helper.status_stopped"
            },
        ),
        if running {
            k.c.success.fg
        } else {
            k.c.warning.fg
        },
        if running {
            k.c.success.bg
        } else {
            k.c.warning.bg
        },
        if running {
            k.c.success.border
        } else {
            k.c.warning.border
        },
    );

    let refresh_btn = Button::new(tr(lang, "helper.refresh_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshHelperStatus);
        })
        .build(k)
        .key("settings-helper-refresh-btn");

    let dry_run_btn = Button::new(tr(lang, "helper.dry_run_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::DryRunInstallHelperService);
        })
        .build(k)
        .key("settings-helper-dryrun-btn");

    let install_btn = Button::new(tr(lang, "helper.install_btn"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .disabled(installed)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RequestInstallHelperService);
        })
        .build(k)
        .key("settings-helper-install-btn");

    let uninstall_btn = Button::new(tr(lang, "helper.uninstall_btn"))
        .variant(ButtonVariant::Danger)
        .control_size(ControlSize::Small)
        .disabled(!installed)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RequestUninstallHelperService);
        })
        .build(k)
        .key("settings-helper-uninstall-btn");

    let helper_card = bento_card(
        theme,
        "settings-system-helper-card",
        tr(lang, "helper.title"),
        Some(tr(lang, "helper.opt_in_desc").to_string()),
        Some(k.c.info.fg),
        Some(&glyphs::LOCK),
        vec![install_pill, running_pill],
        col()
            .w_full()
            .min_w(0.0)
            .gap(10.0)
            .child(setting_row(
                theme,
                "settings-helper-opt-in-row",
                tr(lang, "helper.opt_in_label"),
                Some(tr(lang, "helper.opt_in_desc").to_string()),
                Switch::new(state.config.helper_opt_in_enabled)
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleHelperOptIn);
                    })
                    .build(k)
                    .label(tr(lang, "helper.opt_in_label"))
                    .key("settings-helper-opt-in-switch"),
            ))
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
                    .child(refresh_btn)
                    .child(dry_run_btn)
                    .child(install_btn)
                    .child(uninstall_btn),
            )
            .child(kv_row(
                theme,
                tr(lang, "helper.status_label"),
                service_name,
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "settings.daemon_socket"),
                endpoint,
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "update.binary_label"),
                binary_path,
                true,
            ))
            .child(kv_row(
                theme,
                &format!("eBPF {}", tr(lang, "gui.modal.confirm_mode")),
                ebpf_mode,
                true,
            ))
            .child(
                text(tr(lang, "helper.ebpf_fallback_note"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            ),
    );

    let mut caps_row = row().w_full().min_w(0.0).gap(6.0).flex_wrap();
    for (label_key, supported) in [
        (
            "helper.cap_ebpf",
            caps.is_some() && ebpf_mode.starts_with("CoreEbpfActive"),
        ),
        (
            "helper.cap_locks",
            caps.is_some_and(|c| c.lock_inspection_supported),
        ),
        (
            "helper.cap_priority",
            caps.is_some_and(|c| c.priority_adjust_supported),
        ),
        (
            "helper.cap_sensors",
            caps.is_some_and(|c| c.sensor_read_supported),
        ),
    ] {
        caps_row = caps_row.child(status_pill(
            theme,
            tr(lang, label_key),
            if supported {
                k.c.success.fg
            } else {
                k.c.text_muted
            },
            if supported {
                k.c.success.bg
            } else {
                k.c.layer_02
            },
            if supported {
                k.c.success.border
            } else {
                k.c.border_muted
            },
        ));
    }

    let caps_card = bento_card(
        theme,
        "settings-helper-capabilities-card",
        tr(lang, "helper.capabilities_title"),
        Some(tr(lang, "helper.peer_auth_desc").to_string()),
        Some(k.c.success.fg),
        None,
        vec![],
        col()
            .w_full()
            .min_w(0.0)
            .gap(10.0)
            .child(kv_row(
                theme,
                tr(lang, "helper.peer_auth_label"),
                tr(lang, "helper.peer_auth_desc"),
                false,
            ))
            .child(caps_row)
            .child(callout_banner(
                theme,
                "settings-helper-guarantee-banner",
                tr(lang, "helper.capabilities_title"),
                tr(lang, "helper.zero_destructive_guarantee"),
                k.c.success.fg,
                k.c.success.bg,
                k.c.success.border,
                vec![],
            )),
    );

    col()
        .w_full()
        .min_w(0.0)
        .gap(16.0)
        .child(helper_card)
        .child(caps_card)
}

fn render_datasets_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let refresh_btn = Button::new(tr(lang, "datasets.refresh_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshDatasetStatuses);
        })
        .build(k)
        .key("settings-datasets-refresh-btn");

    let kinds = [
        (DatasetPackKind::GeoIpCountryMmdb, "GeoIP Country (.mmdb)"),
        (DatasetPackKind::GeoIpAsnMmdb, "GeoIP ASN (.mmdb)"),
        (DatasetPackKind::Winapp2Ini, "Winapp2.ini"),
        (
            DatasetPackKind::NsrlBloomFilter,
            "NSRL Bloom (nsrl_bloom.bin)",
        ),
        (DatasetPackKind::HomebrewCaskZap, "Homebrew Cask zap"),
        (DatasetPackKind::PupSignatures, "PUP Signatures Pack"),
    ];
    let kind_labels: Vec<&str> = kinds.iter().map(|(_, lbl)| *lbl).collect();
    let kind_idx = kinds
        .iter()
        .position(|(kd, _)| *kd == state.dataset_selected_kind);

    let embedded_packs: [(&str, Option<&str>, &[DatasetPackKind]); 8] = [
        ("datasets.pack_services_ports", Some("6,000+"), &[]),
        ("datasets.pack_app_blueprints", Some("300+"), &[]),
        ("datasets.pack_explainer_db", Some("500+"), &[]),
        (
            "datasets.pack_pup_signatures",
            None,
            &[DatasetPackKind::PupSignatures],
        ),
        (
            "datasets.pack_homebrew_zap",
            None,
            &[DatasetPackKind::HomebrewCaskZap],
        ),
        (
            "datasets.pack_winapp2",
            None,
            &[DatasetPackKind::Winapp2Ini],
        ),
        (
            "datasets.pack_geoip_mmdb",
            None,
            &[
                DatasetPackKind::GeoIpCountryMmdb,
                DatasetPackKind::GeoIpAsnMmdb,
            ],
        ),
        (
            "datasets.nsrl_pack_name",
            None,
            &[DatasetPackKind::NsrlBloomFilter],
        ),
    ];

    let mut body = col()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(
            text(tr(lang, "datasets.subtitle"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        )
        .child(callout_banner(
            theme,
            "settings-datasets-zero-network",
            tr(lang, "datasets.title"),
            tr(lang, "datasets.zero_startup_network_note"),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
            Vec::new(),
        ));

    for (idx, (key, count_badge, opt_in_kinds)) in embedded_packs.iter().enumerate() {
        let mut pack_row = row()
            .key(format!("dataset-embedded-{idx}"))
            .w_full()
            .padding(6.0)
            .gap(8.0)
            .center_y()
            .radius(k.radius.xs)
            .fill(k.c.layer_02)
            .child(
                text(tr(lang, key))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base),
            )
            .child(spacer());
        if opt_in_kinds.is_empty() {
            pack_row = pack_row.child(neutral_badge(theme, tr(lang, "datasets.status_embedded")));
            if let Some(count) = count_badge {
                pack_row = pack_row.child(neutral_badge(theme, *count));
            }
        } else {
            let installed = state
                .dataset_statuses
                .iter()
                .any(|ds| ds.installed && opt_in_kinds.contains(&ds.kind));
            let status_key = if installed {
                "datasets.status_installed"
            } else {
                "datasets.status_not_installed"
            };
            pack_row = pack_row
                .child(neutral_badge(theme, tr(lang, status_key)))
                .child(neutral_badge(theme, tr(lang, "datasets.badge_opt_in")));
        }
        body = body.child(pack_row);
    }

    for (idx, ds) in state.dataset_statuses.iter().enumerate() {
        let st_key = if ds.installed {
            "datasets.status_installed"
        } else {
            "datasets.status_not_installed"
        };
        let mut r = row()
            .key(format!("dataset-status-{idx}"))
            .w_full()
            .padding(6.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .radius(k.radius.xs)
            .fill(k.c.layer_02)
            .child(text(&ds.name).font(k.ty.small_medium).color(k.c.text_base))
            .child(neutral_badge(theme, tr(lang, st_key)));
        if let Some(sha) = &ds.sha256 {
            r = r.child(neutral_badge(
                theme,
                format!(
                    "{}: {}",
                    tr(lang, "datasets.verified_badge"),
                    sha.chars().take(12).collect::<String>()
                ),
            ));
        }
        body = body.child(r);
    }

    let winapp2_trim_switch = Switch::new(state.config.winapp2_trim_installed)
        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleWinapp2TrimInstalled);
        })
        .build(k)
        .label(tr(lang, "datasets.winapp2_trim_installed_label"))
        .key("settings-datasets-winapp2-trim-switch");

    body = body.child(
        col()
            .key("settings-datasets-winapp2-trim-box")
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.xs)
            .fill(k.c.layer_02)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .shrink()
                    .child(
                        text(tr(lang, "datasets.winapp2_trim_installed_label"))
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    )
                    .child(winapp2_trim_switch),
            )
            .child(
                text(tr(lang, "datasets.winapp2_trim_installed_hint"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            ),
    );

    let mut catalog_col = col()
        .key("settings-datasets-catalog-section")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(
            text(tr(lang, "datasets.catalog_title"))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
        .child(
            text(tr(lang, "datasets.catalog_desc"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );

    for entry in broomie_core::curated_dataset_catalog() {
        let entry_kind = entry.kind;
        let installed = state
            .dataset_statuses
            .iter()
            .any(|ds| ds.kind == entry_kind && ds.installed);
        let st_key = if installed {
            "datasets.status_installed"
        } else {
            "datasets.status_not_installed"
        };
        let mut header_row = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .center_y()
            .flex_wrap()
            .shrink()
            .child(
                text(&entry.name)
                    .font(k.ty.small_medium)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(neutral_badge(theme, tr(lang, st_key)))
            .child(neutral_badge(theme, &entry.version))
            .child(neutral_badge(theme, &entry.license));
        if entry.signature_required {
            header_row = header_row.child(status_pill(
                theme,
                tr(lang, "datasets.sig_required_badge"),
                k.c.success.fg,
                k.c.success.bg,
                k.c.success.border,
            ));
        }
        header_row = header_row.child(
            Button::new(tr(lang, "datasets.sync_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SyncCatalogDatasetPack(entry_kind));
                })
                .build(k)
                .key(format!(
                    "settings-datasets-catalog-sync-{}",
                    entry_kind.as_str()
                )),
        );

        let catalog_row = col()
            .key(format!("settings-datasets-catalog-{}", entry_kind.as_str()))
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.xs)
            .fill(k.c.layer_02)
            .child(header_row)
            .child(
                text(&entry.description)
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        catalog_col = catalog_col.child(catalog_row);
    }

    body = body.child(catalog_col);

    body = body
        .child(
            SegmentedControl::new(&kind_labels, kind_idx)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    if let Some(&(kd, _)) = kinds.get(idx) {
                        dispatch(s, tx, GuiAction::SetDatasetSelectedKind(kd));
                    }
                })
                .build(k)
                .key("settings-datasets-kind-select"),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(
                    el().w(220.0).child(
                        TextInput::new(&state.v13_edits.dataset_local_path)
                            .placeholder(tr(lang, "datasets.local_path_label"))
                            .label(tr(lang, "datasets.local_path_label"))
                            .width(None)
                            .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.dataset_local_path)
                            .on_change(move |s: &mut S, tx: &mut Tx| {
                                let v = s.gui().v13_edits.dataset_local_path.text.clone();
                                dispatch(s, tx, GuiAction::SetDatasetLocalPathDraft(v));
                            })
                            .build(k)
                            .key("settings-datasets-local-input"),
                    ),
                )
                .child(
                    Button::new(tr(lang, "picker.choose_file"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::PickFile(FilePickTarget::DatasetLocalPackFile),
                            );
                        })
                        .build(k)
                        .key("settings-datasets-pick-file"),
                )
                .child(
                    el().w(220.0).child(
                        TextInput::new(&state.v13_edits.dataset_url)
                            .placeholder(tr(lang, "datasets.download_url_label"))
                            .label(tr(lang, "datasets.download_url_label"))
                            .width(None)
                            .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.dataset_url)
                            .on_change(move |s: &mut S, tx: &mut Tx| {
                                let v = s.gui().v13_edits.dataset_url.text.clone();
                                dispatch(s, tx, GuiAction::SetDatasetUrlDraft(v));
                            })
                            .build(k)
                            .key("settings-datasets-url-input"),
                    ),
                )
                .child(
                    el().w(180.0).child(
                        TextInput::new(&state.v13_edits.dataset_sha256)
                            .placeholder(tr(lang, "datasets.sha256_pin_label"))
                            .label(tr(lang, "datasets.sha256_pin_label"))
                            .width(None)
                            .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.dataset_sha256)
                            .on_change(move |s: &mut S, tx: &mut Tx| {
                                let v = s.gui().v13_edits.dataset_sha256.text.clone();
                                dispatch(s, tx, GuiAction::SetDatasetSha256Draft(v));
                            })
                            .build(k)
                            .key("settings-datasets-sha256-input"),
                    ),
                )
                .child(
                    Button::new(tr(lang, "datasets.install_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::InstallSelectedDatasetPack);
                        })
                        .build(k)
                        .key("settings-datasets-install-btn"),
                ),
        );

    let datasets_card = bento_card(
        theme,
        "settings-datasets-card",
        tr(lang, "datasets.title"),
        None,
        Some(k.c.info.fg),
        None,
        vec![refresh_btn],
        body,
    );

    col().w_full().min_w(0.0).gap(16.0).child(datasets_card)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use broomie_core::{CoreBackend, Language, MockCoreBackend, ThemeKind};
    use rune::{Env, Runtime};

    use super::ALL_THEMES;
    use crate::GuiAdapter;
    use crate::app::view_gui;
    use crate::preview::audit_runtime_layout;
    use crate::state::{GuiSection, SettingsTab};

    async fn build_settings_mock_state() -> crate::GuiState {
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend);
        let mut state = adapter.initial_state();
        adapter
            .refresh_section(&mut state, GuiSection::Settings)
            .await
            .expect("refresh settings");
        state.section = GuiSection::Settings;
        state.settings_tab = SettingsTab::Appearance;
        state
    }

    #[tokio::test]
    async fn settings_theme_swatches_onboarding_and_sticky_save_dock_work_across_viewports() {
        let base = build_settings_mock_state().await;

        let mut rt = Runtime::new(base.clone(), view_gui, (1280.0, 820.0), Env::new(true, 1.0));
        rt.frame(0.0);
        rt.frame(0.05);

        // All 8 mini-window preview swatch cards (including StudioLight) are rendered
        for tk in ALL_THEMES {
            assert!(
                rt.find(&format!("settings-theme-{tk:?}")).is_some(),
                "missing theme swatch for {tk:?}"
            );
        }
        assert!(rt.find("settings-theme-active-Adaptive").is_some());
        assert!(rt.find("settings-save-btn").is_some());
        assert!(rt.find("settings-open-onboarding-btn").is_some());
        assert!(rt.find("settings-sticky-save-dock").is_none());

        // Clicking StudioLight theme swatch sets draft dirty & shows StickyActionDock
        let (sx, sy) = rt
            .find("settings-theme-StudioLight")
            .expect("StudioLight swatch");
        rt.pointer_down(sx, sy);
        rt.pointer_up(sx, sy);
        rt.frame(0.0);
        rt.frame(0.05);

        assert_eq!(rt.state.settings_draft.theme, ThemeKind::StudioLight);
        assert!(rt.state.settings_dirty);
        assert!(rt.find("settings-sticky-save-dock").is_some());
        assert!(rt.find("settings-unsaved-badge").is_some());
        assert!(rt.find("settings-save-btn").is_some());
        assert!(rt.find("settings-reset-btn").is_some());

        // Re-open First-Run Setup Wizard button dispatches GuiAction::OpenOnboarding
        let (ox, oy) = rt
            .find("settings-open-onboarding-btn")
            .expect("settings-open-onboarding-btn");
        rt.pointer_down(ox, oy);
        rt.pointer_up(ox, oy);
        rt.frame(0.0);
        assert!(rt.state.onboarding_open);

        // Permissions tab also exposes Re-open Setup Wizard button
        let mut perm_state = base.clone();
        perm_state.settings_tab = SettingsTab::Permissions;
        let mut perm_rt = Runtime::new(perm_state, view_gui, (1280.0, 820.0), Env::new(true, 1.0));
        perm_rt.frame(0.0);
        assert!(
            perm_rt
                .find("settings-permissions-onboarding-btn")
                .is_some()
        );

        // Zero overflows, 1 toolbar, zero debug leaks across viewports, themes, languages & reduced motion
        for (label, theme_kind, lang, vp, env, rm, dirty) in [
            (
                "settings-960-dark-dirty",
                ThemeKind::Adaptive,
                Language::En,
                (960.0, 620.0),
                Env::new(true, 1.0),
                false,
                true,
            ),
            (
                "settings-1280-studiolight-vi-clean",
                ThemeKind::StudioLight,
                Language::Vi,
                (1280.0, 820.0),
                Env::new(false, 1.0),
                true,
                false,
            ),
            (
                "settings-1728-hc-2x-dirty",
                ThemeKind::HighContrast,
                Language::En,
                (1728.0, 1117.0),
                Env::new(true, 2.0),
                false,
                true,
            ),
        ] {
            let mut st = base.clone();
            st.config.theme = theme_kind;
            st.settings_draft.theme = theme_kind;
            st.config.lang = lang;
            st.settings_draft.lang = lang;
            st.settings_dirty = dirty;
            let mut audit_rt = Runtime::new(st, view_gui, vp, env);
            audit_rt.set_system_reduced_motion(rm);
            audit_rt.frame(0.0);
            audit_rt.frame(0.05);
            let report = audit_runtime_layout(&audit_rt, vp);
            assert_eq!(report.toolbar_count, 1, "[{label}] toolbar_count");
            assert_eq!(report.empty_toolbars, 0, "[{label}] empty_toolbars");
            assert!(
                report.overflow_elements.is_empty(),
                "[{label}] overflows: {:#?}",
                report.overflow_elements
            );
            assert!(
                report.debug_leak_texts.is_empty(),
                "[{label}] debug leaks: {:#?}",
                report.debug_leak_texts
            );
        }
    }

    #[tokio::test]
    async fn settings_permissions_elevation_preference_controls_and_layout() {
        use broomie_core::ElevationPreference;

        let mut base = build_settings_mock_state().await;
        base.settings_tab = SettingsTab::Permissions;
        base.passwordless_elevation_active = true;

        let mut rt = Runtime::new(
            base.clone(),
            view_gui,
            (1280.0, 1200.0),
            Env::new(true, 1.0),
        );
        rt.frame(0.0);
        rt.frame(0.05);

        assert!(rt.find("settings-elevation-preference").is_some());
        assert!(rt.find("settings-elevation-sudo-pill").is_some());
        assert!(rt.find("settings-elevation-pref-auto").is_some());
        assert!(rt.find("settings-elevation-pref-in-app").is_some());
        assert!(rt.find("settings-elevation-pref-native").is_some());

        let scroll_click = |rt: &mut Runtime<crate::GuiState>, key: &str| {
            for _ in 0..10 {
                let Some((_, y)) = rt.find(key) else {
                    break;
                };
                if (40.0..=1140.0).contains(&y) {
                    break;
                }
                if let Some((sx, sy)) = rt.find("main-scroll") {
                    let delta = if y > 1140.0 { -240.0 } else { 240.0 };
                    rt.wheel(sx, sy, delta);
                    rt.settle_all();
                    rt.frame(0.0);
                } else {
                    break;
                }
            }
            let (px, py) = rt.find(key).expect("target elevation button");
            rt.pointer_down(px, py);
            rt.pointer_up(px, py);
            rt.frame(0.0);
            rt.frame(0.05);
        };

        scroll_click(&mut rt, "settings-elevation-pref-native");
        assert_eq!(
            rt.state.settings_draft.elevation_preference,
            ElevationPreference::NativePrompt
        );
        assert!(rt.state.settings_dirty);
        assert!(rt.find("settings-sticky-save-dock").is_some());

        scroll_click(&mut rt, "settings-elevation-pref-in-app");
        assert_eq!(
            rt.state.settings_draft.elevation_preference,
            ElevationPreference::InAppPassword
        );

        for (label, theme_kind, lang, vp, env, dirty) in [
            (
                "perm-960-adaptive-en",
                ThemeKind::Adaptive,
                Language::En,
                (960.0, 620.0),
                Env::new(true, 1.0),
                false,
            ),
            (
                "perm-1280-studiolight-vi-dirty",
                ThemeKind::StudioLight,
                Language::Vi,
                (1280.0, 820.0),
                Env::new(false, 1.0),
                true,
            ),
            (
                "perm-1728-hc-2x",
                ThemeKind::HighContrast,
                Language::En,
                (1728.0, 1117.0),
                Env::new(true, 2.0),
                false,
            ),
        ] {
            let mut st = base.clone();
            st.config.theme = theme_kind;
            st.settings_draft.theme = theme_kind;
            st.config.lang = lang;
            st.settings_draft.lang = lang;
            st.settings_dirty = dirty;
            let mut audit_rt = Runtime::new(st, view_gui, vp, env);
            audit_rt.frame(0.0);
            audit_rt.frame(0.05);
            let report = audit_runtime_layout(&audit_rt, vp);
            assert_eq!(report.toolbar_count, 1, "[{label}] toolbar_count");
            assert_eq!(report.empty_toolbars, 0, "[{label}] empty_toolbars");
            assert!(
                report.overflow_elements.is_empty(),
                "[{label}] overflows: {:#?}",
                report.overflow_elements
            );
            assert!(
                report.debug_leak_texts.is_empty(),
                "[{label}] debug leaks: {:#?}",
                report.debug_leak_texts
            );
        }
    }

    #[tokio::test]
    async fn settings_datasets_curated_catalog_and_narrow_layout_audit() {
        let mut base = build_settings_mock_state().await;
        base.ui_mode = crate::GuiUiMode::Power;
        base.settings_tab = SettingsTab::Datasets;
        base.ui_font_scale = 1.15;

        for (label, lang) in [
            ("datasets-960-en", Language::En),
            ("datasets-960-vi", Language::Vi),
        ] {
            let mut st = base.clone();
            st.config.lang = lang;
            st.settings_draft.lang = lang;
            let mut rt = Runtime::new(st, view_gui, (960.0, 620.0), Env::new(true, 1.0));
            rt.frame(0.0);
            rt.frame(0.05);

            assert!(rt.find("settings-datasets-catalog-section").is_some());
            assert!(
                rt.find("settings-datasets-catalog-sync-pup_signatures")
                    .is_some()
            );
            assert!(
                rt.find("settings-datasets-catalog-sync-homebrew_cask_zap")
                    .is_some()
            );
            let report = audit_runtime_layout(&rt, (960.0, 620.0));
            assert!(
                report.overflow_elements.is_empty(),
                "[{label}] overflows: {:#?}",
                report.overflow_elements
            );
            assert!(
                report.debug_leak_texts.is_empty(),
                "[{label}] debug leaks: {:#?}",
                report.debug_leak_texts
            );
        }
    }
}
