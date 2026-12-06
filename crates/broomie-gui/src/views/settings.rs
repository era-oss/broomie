//! Settings view: 6-tab full-width layout (`Appearance`, `Cleaning & Vault`, `Smart Care & Rules`,
//! `Daemon & Startup`, `Permissions`, `Updates & About`).
//!
//! Tabs:
//! 1. Appearance (7 Themes, EN/VI, Native Sidebar Vibrancy)
//! 2. Cleaning & Vault (Scan Profile, Stale Dev Idle Days, Excludes, Whitelist, Opt-In CoW Vault)
//! 3. Smart Care & Rules (Schedule Policy, Runaway/Radar/Upgrades, VirusTotal, CleanerML Linter)
//! 4. Daemon & Startup (Start with System, Daemon Auto-Start, Idle Timeout, Tray, Live Daemon Control)
//! 5. Permissions (macOS TCC / Full Disk Access, Personal Folders, App Management, Volumes, Touch ID)
//! 6. Updates & About (Self-Updater, Environment & Safety Summary, About/License)

use broomie_core::platform::OsKind;
use broomie_core::{
    AutoStartMode, BackendMode, ElevationPreference, Language, ScanProfile, ThemeKind,
};
use broomie_i18n::tr;
use rune::{Cx, El, Transition, Tx, col, el, icon, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, SegmentedControl, Switch, TextInput, glyphs};

use crate::components::inspector::{
    HubTabItem, StickyActionDock, bento_card, grouped_section, h_divider, hub_tabs_bar_with_badges,
    kv_row, neutral_badge, setting_row, status_pill,
};
use crate::components::sidebar::ICON_BRAND;
use crate::state::{
    FilePickTarget, FolderPickTarget, GuiAction, GuiState, PermissionEntry, PermissionRequirement,
    PermissionStatus, SettingsTab, format_autostart_backend, format_autostart_mode,
    format_deletion_mode, format_os, format_privilege_level, format_runtime_mode_badge,
    format_scan_profile, theme_i18n_key,
};
use crate::theme::BroomieTheme;
use crate::views::update;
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
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    cx: &mut Cx<S>,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let reduced_motion = cx.is_reduced_motion();

    let tab_items: Vec<HubTabItem<'_>> = SettingsTab::ALL
        .iter()
        .map(|&tab| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SaveSettings);
                    })
                    .build(k)
                    .key("settings-save-btn"),
            )
    };

    let top_bar = hub_tabs_bar_with_badges(
        theme,
        "settings-tabs",
        &tab_items,
        Some(header_controls),
        reduced_motion,
        dispatch,
    );

    let active_body = match state.settings_tab {
        SettingsTab::Appearance => {
            render_appearance_tab(state, theme, cx.system_dark(), reduced_motion, dispatch)
        }
        SettingsTab::CleaningVault => render_cleaning_vault_tab(state, theme, dispatch),
        SettingsTab::SmartCareRules => render_smart_care_rules_tab(state, theme, dispatch),
        SettingsTab::DaemonStartup => render_daemon_startup_tab(state, theme, dispatch),
        SettingsTab::Permissions => render_permissions_tab(state, theme, dispatch),
        SettingsTab::UpdatesAbout => {
            render_updates_about_tab(host, state, theme, cx, layer, dispatch)
        }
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
                text(match lang {
                    Language::En => "Review changes or save to apply across Broomie.",
                    Language::Vi => "Xem lại thay đổi hoặc nhấn Lưu để áp dụng.",
                })
                .font(k.ty.small)
                .color(k.c.text_muted),
            )
            .trailing_items(vec![
                Button::new(tr(lang, "settings.reset"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ResetSettingsDraft);
                    })
                    .build(k)
                    .key("settings-reset-btn"),
                Button::new(tr(lang, "settings.save"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        vec![neutral_badge(
            theme,
            match lang {
                Language::En => "8 Themes",
                Language::Vi => "8 Giao diện",
            },
        )],
        theme_cards_row,
    );

    let lang_labels = ["English (EN)", "Tiếng Việt (VI)"];
    let lang_idx = Some(match draft.lang {
        Language::En => 0,
        Language::Vi => 1,
    });

    let prefs_group = grouped_section(
        theme,
        "settings-appearance-prefs",
        match lang {
            Language::En => "Language, Window Material & Setup",
            Language::Vi => "Ngôn ngữ, Chất liệu cửa sổ & Thiết lập",
        },
        vec![
            setting_row(
                theme,
                "settings-row-language",
                match lang {
                    Language::En => "Display Language",
                    Language::Vi => "Ngôn ngữ hiển thị",
                },
                Some(tr(lang, "settings.lang_desc").to_string()),
                SegmentedControl::new(&lang_labels, lang_idx)
                    .fit()
                    .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                        let next = if idx == 1 { Language::Vi } else { Language::En };
                        dispatch(s, tx, GuiAction::SetLanguagePreview(next));
                    })
                    .build(k)
                    .key("settings-language-picker"),
            ),
            setting_row(
                theme,
                "settings-row-vibrancy",
                match lang {
                    Language::En => "Native Sidebar Vibrancy",
                    Language::Vi => "Hiệu ứng trong mờ thanh bên (OS Vibrancy)",
                },
                Some(
                    match lang {
                        Language::En => "Session-only toggle applying translucent OS sidebar material (macOS vibrancy / Windows Mica) when glass effects are enabled (disabled in High Contrast).",
                        Language::Vi => "Tùy chọn theo phiên làm việc: áp dụng nền kính mờ hệ thống (macOS Vibrancy / Windows Mica) khi bật hiệu ứng kính (tắt ở chế độ Tương phản cao).",
                    }
                    .to_string(),
                ),
                Switch::new(state.sidebar_vibrancy && theme.allows_glass())
                    .disabled(theme.is_high_contrast())
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleSidebarVibrancy);
                    })
                    .build(k)
                    .label(match lang {
                        Language::En => "Native Sidebar Vibrancy",
                        Language::Vi => "Hiệu ứng trong mờ thanh bên",
                    })
                    .key("settings-sidebar-vibrancy-switch"),
            ),
            setting_row(
                theme,
                "settings-row-onboarding",
                match lang {
                    Language::En => "First-Run Setup Wizard",
                    Language::Vi => "Trình hướng dẫn thiết lập ban đầu",
                },
                Some(
                    match lang {
                        Language::En => "Walk through safety defaults, OS permissions readiness, and run a guided quick scan.",
                        Language::Vi => "Xem lại chế độ an toàn mặc định, quyền hệ thống và chạy quét nhanh.",
                    }
                    .to_string(),
                ),
                Button::new(match lang {
                    Language::En => "Re-open Setup Wizard",
                    Language::Vi => "Mở lại Hướng dẫn thiết lập",
                })
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenOnboarding);
                })
                .build(k)
                .key("settings-open-onboarding-btn"),
            ),
        ],
    );

    col()
        .w_full()
        .min_w(0.0)
        .gap(16.0)
        .child(theme_card)
        .child(prefs_group)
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RemoveWhitelistDomain(i));
                        })
                        .build(k),
                ),
        );
    }

    let protection_card = bento_card(
        theme,
        "settings-protection-card",
        match lang {
            Language::En => "Exclusions & Cookie Allowlist",
            Language::Vi => "Đường dẫn loại trừ & Miền được giữ lại",
        },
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                format!("Retention ({}d)", draft.vault_config.retention_days),
                None,
                retention_btns,
            ),
            el().w_full().px(16.0).py(10.0).child(kv_row(
                theme,
                "Vault Root",
                draft.vault_config.vault_root.display().to_string(),
                true,
            )),
        ],
    );

    col()
        .w_full()
        .min_w(0.0)
        .gap(16.0)
        .child(defaults_group)
        .child(protection_card)
        .child(vault_group)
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
        ("Off", None, None),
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

    let mut threshold_btns = row().gap(6.0).center_y().flex_wrap();
    for &pct in &[0u8, 5, 10, 15, 20] {
        threshold_btns = threshold_btns.child(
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

    let smart_care_group = grouped_section(
        theme,
        "settings-smart-care-policy",
        tr(lang, "dash.smart_care_label"),
        vec![
            setting_row(
                theme,
                "settings-row-sc-enabled",
                "Scheduled Smart Care",
                Some(tr(lang, "smart_care.context_deferred").to_string()),
                Switch::new(sched.enabled)
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleSmartCareScheduleEnabled);
                    })
                    .build(k)
                    .label("Scheduled Smart Care")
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
            "Configured (••••••••)",
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        )
        .key("settings-vt-status-pill")
    } else {
        neutral_badge(theme, "Not configured (Opt-In)").key("settings-vt-status-pill")
    };

    let security_card = bento_card(
        theme,
        "settings-virustotal",
        "VirusTotal API Key (Opt-In)",
        Some(tr(lang, "persistence.vt_lookup").to_string()),
        None,
        Some(&glyphs::LOCK),
        vec![vt_status_badge],
        col()
            .w_full()
            .min_w(0.0)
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
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        el().grow(1.0).shrink().min_w(180.0).child(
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
                        ),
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
            .min_w(0.0)
            .padding(10.0)
            .gap(6.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_weak)
            .child(kv_row(
                theme,
                &rep.source_label,
                format!(
                    "{} imported · {} warning(s) · {} rejected",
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
                            .placeholder("TOML rule definition...")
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

    col()
        .w_full()
        .min_w(0.0)
        .gap(16.0)
        .child(smart_care_group)
        .child(agents_upgrade_group)
        .child(security_card)
        .child(rules_linter_card)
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

    let mut autostart_rows = vec![
        setting_row(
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
        ),
        setting_row(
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
        ),
    ];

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
                        format_autostart_mode(st.mode)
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetDaemonIdleTimeoutSecs(secs));
                })
                .build(k),
        );
    }

    let daemon_tray_group = grouped_section(
        theme,
        "settings-daemon-tray",
        tr(lang, "settings.sec_daemon_tray"),
        vec![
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
                "Daemon Idle Timeout",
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
        ],
    );

    // Live Daemon Control
    let is_daemon = matches!(state.runtime_info.mode, BackendMode::Daemon { .. });
    let mut daemon_ctrl_col = col().w_full().min_w(0.0).gap(6.0).child(kv_row(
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
                    "{} {} · {} {} / {} {}",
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

    col()
        .w_full()
        .min_w(0.0)
        .gap(16.0)
        .child(autostart_group)
        .child(daemon_tray_group)
        .child(daemon_control_card)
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
        match lang {
            Language::En => "Re-verify All".to_string(),
            Language::Vi => "Kiểm tra lại tất cả".to_string(),
        }
    } else {
        match lang {
            Language::En => format!("Grant All Missing ({missing_any})"),
            Language::Vi => format!("Xin tất cả ({missing_any})"),
        }
    };

    let readiness_pill = if all_req_ok {
        status_pill(
            theme,
            match lang {
                Language::En => format!("Ready ({granted}/{applicable} granted)"),
                Language::Vi => format!("Sẵn sàng ({granted}/{applicable} đã cấp)"),
            },
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        )
    } else {
        status_pill(
            theme,
            match lang {
                Language::En => {
                    format!("{missing_req} required missing ({granted}/{applicable} granted)")
                }
                Language::Vi => {
                    format!("Thiếu {missing_req} quyền bắt buộc ({granted}/{applicable} đã cấp)")
                }
            },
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
            text(match lang {
                Language::En => format!("Checked {checked}"),
                Language::Vi => format!("Kiểm tra lúc {checked}"),
            })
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
            text(match lang {
                Language::En => "Tip: Clicking Grant All prompts Desktop/Documents/Downloads dialogs natively and opens System Settings for Full Disk Access & App Management.",
                Language::Vi => "Mẹo: Nhấn Xin tất cả sẽ bật hộp thoại cấp quyền thư mục trực tiếp và mở Cài đặt hệ thống cho Truy cập toàn bộ ổ đĩa & Quản lý ứng dụng.",
            })
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
        );
    }

    let overview_card = bento_card(
        theme,
        "settings-permissions-overview",
        match lang {
            Language::En => "System & macOS Permissions",
            Language::Vi => "Quyền truy cập Hệ thống & macOS",
        },
        Some(
            match lang {
                Language::En => {
                    "See every permission Broomie needs, request all missing permissions at once, or grant each item individually."
                }
                Language::Vi => {
                    "Xem toàn bộ quyền Broomie cần dùng, xin tất cả quyền còn thiếu trong một lần hoặc cấp riêng từng mục."
                }
            }
            .to_string(),
        ),
        Some(if all_req_ok {
            k.c.success.fg
        } else {
            k.c.warning.fg
        }),
        Some(&glyphs::LOCK),
        vec![
            Button::new(match lang {
                Language::En => "Setup Wizard",
                Language::Vi => "Hướng dẫn thiết lập",
            })
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::OpenOnboarding);
            })
            .build(k)
            .key("settings-permissions-onboarding-btn"),
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(state.permissions_busy)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshPermissions);
                })
                .build(k)
                .key("settings-permissions-refresh-btn"),
            Button::new(grant_all_label)
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(state.permissions_busy)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        match lang {
            Language::En => "Required Permissions",
            Language::Vi => "Quyền bắt buộc",
        },
        required_rows,
    );

    let optional_group = grouped_section(
        theme,
        "settings-permissions-optional",
        match lang {
            Language::En => "Recommended & Optional Capabilities",
            Language::Vi => "Quyền khuyến nghị & Tùy chọn",
        },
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    text(entry.id.title(lang))
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .wrap(),
                )
                .child(neutral_badge(theme, entry.requirement.label(lang)))
                .child(status_badge),
        )
        .child(
            text(entry.id.description(lang))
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
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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

fn render_updates_about_tab<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    cx: &mut Cx<S>,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let draft = &state.settings_draft;

    let mut update_pref_rows = vec![setting_row(
        theme,
        "settings-row-auto-check-updates",
        tr(lang, "settings.auto_check_updates"),
        Some(tr(lang, "settings.auto_check_updates_desc").to_string()),
        Switch::new(draft.auto_check_updates)
            .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleAutoCheckUpdates);
            })
            .build(k)
            .label(tr(lang, "settings.auto_check_updates"))
            .key("settings-auto-check-updates-switch"),
    )];
    if let Some(skipped) = &state.config.skipped_update_version {
        update_pref_rows.push(setting_row(
            theme,
            "settings-row-skipped-update-version",
            tr(lang, "settings.skipped_update_version"),
            Some(format!("v{skipped}")),
            Button::new(tr(lang, "settings.clear_skipped_version_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ResetSkippedUpdateVersion);
                })
                .build(k)
                .key("settings-clear-skipped-version-btn"),
        ));
    }
    let update_prefs_group = grouped_section(
        theme,
        "settings-update-prefs",
        tr(lang, "update.tab_title"),
        update_pref_rows,
    );

    let update_el = update::render(host, state, theme, cx, layer, dispatch);

    // Environment & Safety Summary (moved cleanly from Home!)
    let env_card = bento_card(
        theme,
        "settings-env-card",
        tr(lang, "gui.dash.env_summary"),
        None,
        None,
        None,
        vec![],
        col()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .child(kv_row(theme, "OS", format_os(&state.profile.os), false))
            .child(kv_row(theme, "Architecture", &state.profile.arch, true))
            .child(kv_row(
                theme,
                "Privilege",
                format_privilege_level(state.profile.privilege),
                false,
            ))
            .child(kv_row(
                theme,
                "Runtime",
                format_runtime_mode_badge(&state.runtime_info.mode),
                false,
            ))
            .child(kv_row(
                theme,
                "Default Deletion",
                format_deletion_mode(state.deletion_mode),
                false,
            ))
            .child(kv_row(
                theme,
                "Default Profile",
                format_scan_profile(state.config.default_profile),
                false,
            )),
    );

    let k = &theme.kit;
    let about_tagline = match lang {
        Language::En => "Cross-platform developer & system utility suite",
        Language::Vi => "Bộ công cụ hệ thống & developer đa nền tảng",
    };
    let about_brand_hero = row()
        .key("settings-about-brand")
        .w_full()
        .min_w(0.0)
        .pb(6.0)
        .gap(14.0)
        .center_y()
        .child(
            el().key("settings-about-brand-mark")
                .size(52.0, 52.0)
                .shrink()
                .center()
                .child(icon(&ICON_BRAND, 52.0)),
        )
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(2.0)
                .child(
                    row()
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .child(text("Broomie").font(theme.ty_section).color(k.c.text_base))
                        .child(neutral_badge(
                            theme,
                            format!("v{}", env!("CARGO_PKG_VERSION")),
                        )),
                )
                .child(
                    text(about_tagline)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        );

    let about_card = bento_card(
        theme,
        "settings-about",
        tr(lang, "settings.sec_about"),
        None,
        None,
        None,
        vec![],
        col()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .child(about_brand_hero)
            .child(h_divider(theme))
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
                tr(lang, state.update_method.i18n_key()),
                false,
            )),
    );

    col()
        .w_full()
        .min_w(0.0)
        .gap(16.0)
        .child(update_prefs_group)
        .child(update_el)
        .child(env_card)
        .child(about_card)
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

        let (nx, ny) = rt
            .find("settings-elevation-pref-native")
            .expect("native elevation pref button");
        rt.pointer_down(nx, ny);
        rt.pointer_up(nx, ny);
        rt.frame(0.0);
        rt.frame(0.05);
        assert_eq!(
            rt.state.settings_draft.elevation_preference,
            ElevationPreference::NativePrompt
        );
        assert!(rt.state.settings_dirty);
        assert!(rt.find("settings-sticky-save-dock").is_some());

        let (in_app_x, in_app_y) = rt
            .find("settings-elevation-pref-in-app")
            .expect("in-app elevation pref button");
        rt.pointer_down(in_app_x, in_app_y);
        rt.pointer_up(in_app_x, in_app_y);
        rt.frame(0.0);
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
}
