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
    AutoStartMode, BackendMode, InstallPackaging, Language, ScanProfile, ThemeKind,
};
use broomie_i18n::tr;
use rune::{Color, Cx, El, Tx, col, el, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, SegmentedControl, Switch, TextInput, glyphs};

use crate::components::inspector::{
    bento_card, grouped_section, hub_tabs_bar, kv_row, neutral_badge, setting_row, status_pill,
};
use crate::state::{
    FilePickTarget, FolderPickTarget, GuiAction, GuiState, PermissionEntry, PermissionRequirement,
    PermissionStatus, SettingsTab, format_autostart_backend, format_autostart_mode,
    format_deletion_mode, format_os, format_privilege_level, format_runtime_mode_badge,
    format_scan_profile, theme_i18n_key,
};
use crate::theme::BroomieTheme;
use crate::views::update;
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
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    cx: &mut Cx<S>,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let tab_specs: Vec<(&str, bool, GuiAction)> = SettingsTab::ALL
        .iter()
        .map(|&tab| {
            (
                tab.label(lang),
                state.settings_tab == tab,
                GuiAction::SetSettingsTab(tab),
            )
        })
        .collect();

    let mut save_controls = row()
        .key("settings-header-bar")
        .gap(8.0)
        .center_y()
        .flex_wrap();
    if state.settings_dirty {
        save_controls = save_controls.child(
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
    save_controls = save_controls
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
        )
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
        );

    let top_bar = hub_tabs_bar(
        theme,
        "settings-tabs",
        &tab_specs,
        Some(save_controls),
        dispatch,
    );

    let active_body = match state.settings_tab {
        SettingsTab::Appearance => render_appearance_tab(state, theme, cx.system_dark(), dispatch),
        SettingsTab::CleaningVault => render_cleaning_vault_tab(state, theme, dispatch),
        SettingsTab::SmartCareRules => render_smart_care_rules_tab(state, theme, dispatch),
        SettingsTab::DaemonStartup => render_daemon_startup_tab(state, theme, dispatch),
        SettingsTab::Permissions => render_permissions_tab(state, theme, dispatch),
        SettingsTab::UpdatesAbout => {
            render_updates_about_tab(host, state, theme, cx, layer, dispatch)
        }
    };

    col()
        .key("view-settings")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(16.0)
        .child(top_bar)
        .child(active_body)
}

fn render_appearance_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    system_dark: bool,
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
                .px(10.0)
                .py(8.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.md)
                .fill(if active { k.c.layer_02 } else { swatch.bg })
                .border(
                    if active { 2.0 } else { 1.0 },
                    if active {
                        k.c.border_focus
                    } else {
                        k.c.border_weak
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

    let theme_card = bento_card(
        theme,
        "settings-appearance",
        tr(lang, "settings.sec_appearance"),
        Some(tr(lang, "settings.theme_desc").to_string()),
        None,
        None,
        vec![],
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
            Language::En => "Language & Window Material",
            Language::Vi => "Ngôn ngữ & Chất liệu cửa sổ",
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
                        Language::En => "Apply translucent OS sidebar material (macOS vibrancy / Windows Mica) behind navigation.",
                        Language::Vi => "Áp dụng nền kính mờ hệ thống (macOS Vibrancy / Windows Mica) cho thanh điều hướng.",
                    }
                    .to_string(),
                ),
                Switch::new(state.sidebar_vibrancy)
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

    col()
        .w_full()
        .min_w(0.0)
        .gap(16.0)
        .child(overview_card)
        .child(required_group)
        .child(optional_group)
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
    let lang = state.active_lang();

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

    let about_card = bento_card(
        theme,
        "settings-about",
        tr(lang, "settings.sec_about"),
        None,
        None,
        Some(&glyphs::SPARKLE),
        vec![],
        col()
            .w_full()
            .min_w(0.0)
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
            )),
    );

    col()
        .w_full()
        .min_w(0.0)
        .gap(16.0)
        .child(update_el)
        .child(env_card)
        .child(about_card)
}
