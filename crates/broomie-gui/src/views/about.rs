//! About view: Broomie brand hero with quick system actions, 2-column Environment & Safety
//! Summary, local-first Safety Pillars, and licensing & repository metadata.

use broomie_i18n::tr;
use rune::{Cx, El, Tx, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, glyphs};

use crate::components::inspector::{
    bento_card, copyable_command_box_localized, kv_row, neutral_badge,
};
use crate::components::sidebar::ICON_BRAND;
use crate::state::{
    GuiAction, GuiSection, GuiState, format_deletion_mode_localized, format_os,
    format_privilege_level_localized, format_runtime_mode_badge_localized,
    format_scan_profile_localized,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

fn render_pillar_card(theme: &BroomieTheme, key: &str, title: &str, description: &str) -> El {
    let k = &theme.kit;
    col()
        .key(key.to_string())
        .grow(1.0)
        .shrink()
        .min_w(210.0)
        .padding(12.0)
        .gap(4.0)
        .radius(k.radius.sm)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child(
            text(title)
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .wrap()
                .w_full(),
        )
        .child(
            text(description)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
}

pub fn render<S: GuiHost>(
    _host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    _cx: &mut Cx<S>,
    _layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let version = env!("CARGO_PKG_VERSION");

    let os_label = format_os(&state.profile.os);
    let priv_label = format_privilege_level_localized(lang, state.profile.privilege);
    let packaging_label = tr(lang, state.update_method.i18n_key());
    let runtime_label = format_runtime_mode_badge_localized(lang, &state.runtime_info.mode);
    let sysinfo_payload = format!(
        "Broomie v{version} ({})\nOS: {os_label}\nArch: {}\nPrivilege: {priv_label}\nPackaging: {packaging_label}\nRuntime: {runtime_label}",
        state.runtime_info.build_id, state.profile.arch
    );

    let brand_hero = col()
        .w_full()
        .min_w(0.0)
        .gap(14.0)
        .child(
            row()
                .key("settings-about-brand")
                .w_full()
                .min_w(0.0)
                .gap(16.0)
                .center_y()
                .child(
                    el().key("settings-about-brand-mark")
                        .size(56.0, 56.0)
                        .shrink()
                        .center()
                        .child(icon(&ICON_BRAND, 56.0)),
                )
                .child(
                    col()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .gap(4.0)
                        .child(
                            row()
                                .gap(8.0)
                                .center_y()
                                .flex_wrap()
                                .child(
                                    text("Broomie")
                                        .font(theme.ty_page_title)
                                        .color(k.c.text_base),
                                )
                                .child(neutral_badge(theme, format!("v{version}"))),
                        )
                        .child(
                            text(tr(
                                lang,
                                "gui.settings.cross_platform_developer_system_util",
                            ))
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full(),
                        ),
                ),
        )
        .child(
            row()
                .key("about-quick-actions")
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .child(
                    Button::new(tr(lang, "about.copy_sysinfo_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .icon(&glyphs::COPY)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::CopyText {
                                    text: sysinfo_payload.clone(),
                                    toast_message: tr(lang, "about.sysinfo_copied").to_string(),
                                },
                            );
                        })
                        .build(k)
                        .key("about-copy-sysinfo-btn"),
                )
                .child(
                    Button::new(tr(lang, "about.check_updates_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .icon(&glyphs::SPARKLE)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::Navigate(GuiSection::Update));
                            dispatch(s, tx, GuiAction::CheckForUpdates);
                        })
                        .build(k)
                        .key("about-check-updates-btn"),
                )
                .child(
                    Button::new(tr(lang, "about.shortcuts_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleShortcutsModal);
                        })
                        .build(k)
                        .key("about-shortcuts-btn"),
                )
                .child(
                    Button::new(tr(lang, "gui.settings.setup_wizard"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::OpenOnboarding);
                        })
                        .build(k)
                        .key("about-setup-wizard-btn"),
                ),
        );

    let hero_card = bento_card(
        theme,
        "about-hero-card",
        tr(lang, "nav.section.about"),
        None,
        Some(k.c.bg_accent),
        None,
        Vec::new(),
        brand_hero,
    );

    let env_card = bento_card(
        theme,
        "settings-env-card",
        tr(lang, "gui.dash.env_summary"),
        None,
        None,
        None,
        Vec::new(),
        row()
            .w_full()
            .min_w(0.0)
            .gap(16.0)
            .flex_wrap()
            .child(
                col()
                    .grow(1.0)
                    .shrink()
                    .min_w(260.0)
                    .gap(6.0)
                    .child(kv_row(theme, tr(lang, "settings.env.os"), os_label, false))
                    .child(kv_row(
                        theme,
                        tr(lang, "settings.env.arch"),
                        &state.profile.arch,
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "settings.env.privilege"),
                        priv_label,
                        false,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "settings.about_packaging"),
                        packaging_label,
                        false,
                    )),
            )
            .child(
                col()
                    .grow(1.0)
                    .shrink()
                    .min_w(260.0)
                    .gap(6.0)
                    .child(kv_row(
                        theme,
                        tr(lang, "settings.env.runtime"),
                        runtime_label,
                        false,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "settings.env.default_deletion"),
                        format_deletion_mode_localized(lang, state.deletion_mode),
                        false,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "settings.env.default_profile"),
                        format_scan_profile_localized(lang, state.config.default_profile),
                        false,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "update.build_fingerprint"),
                        &state.runtime_info.build_id,
                        true,
                    )),
            ),
    );

    let safety_card = bento_card(
        theme,
        "about-safety-card",
        tr(lang, "about.safety_title"),
        None,
        Some(k.c.success.fg),
        Some(&glyphs::LOCK),
        Vec::new(),
        row()
            .w_full()
            .min_w(0.0)
            .gap(12.0)
            .flex_wrap()
            .child(render_pillar_card(
                theme,
                "about-pillar-trash",
                tr(lang, "about.pillar_trash"),
                tr(lang, "about.pillar_trash_desc"),
            ))
            .child(render_pillar_card(
                theme,
                "about-pillar-readonly",
                tr(lang, "about.pillar_readonly"),
                tr(lang, "about.pillar_readonly_desc"),
            ))
            .child(render_pillar_card(
                theme,
                "about-pillar-offline",
                tr(lang, "about.pillar_offline"),
                tr(lang, "about.pillar_offline_desc"),
            )),
    );

    let license_card = bento_card(
        theme,
        "settings-about",
        tr(lang, "settings.about_license"),
        None,
        None,
        None,
        Vec::new(),
        col()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .child(kv_row(
                theme,
                tr(lang, "update.current_version"),
                version,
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
            .child(
                text(tr(lang, "about.source_repo"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            )
            .child(copyable_command_box_localized(
                theme,
                lang,
                "about-source-repo",
                "https://github.com/era-oss/broomie",
                tr(lang, "about.repo_copied"),
                dispatch,
            )),
    );

    col()
        .key("view-about")
        .w_full()
        .min_w(0.0)
        .gap(16.0)
        .child(hero_card)
        .child(env_card)
        .child(safety_card)
        .child(license_card)
}
