use broomie_core::Language;
use broomie_core::analyzer::RemnantConfidence;
use broomie_i18n::{tr, tr_args, tr_fmt, tr_plural_fmt};
use rune::{El, Tx, col, el, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Switch, glyphs};

use crate::components::inspector::{
    callout_banner, deletion_mode_bar_for_mode, empty_state, h_divider, kv_row, neutral_badge,
    status_pill,
};
use crate::state::{
    GuiAction, GuiState, format_app_source_localized, format_bytes_localized,
    format_remnant_confidence_localized, format_remnant_kind_detail, format_remnant_kind_localized,
    friendly_orphan_title_localized, orphan_location_root,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

pub(super) fn render_app_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let Some(app) = state.selected_installed_app() else {
        if let Some((target_path, forced_remnants)) = &state.forced_uninstall_preview {
            let total_forced_bytes: u64 = forced_remnants
                .iter()
                .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));
            let target_name = target_path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| target_path.display().to_string());
            let reveal_path = target_path.clone();
            let copy_path = target_path.clone();
            let mut fcol = col()
                .key("app-forced-uninstall-card")
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .child(
                    text(&target_name)
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .wrap(),
                )
                .child(kv_row(
                    theme,
                    tr(lang, "dev.inspector.path"),
                    target_path.display().to_string(),
                    true,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "gui.detail.remnants"),
                    tr_plural_fmt(
                        lang,
                        "gui_p.items_bytes",
                        forced_remnants.len(),
                        &[("bytes", &format_bytes_localized(lang, total_forced_bytes))],
                    ),
                    true,
                ))
                .child(
                    text(tr_plural_fmt(
                        lang,
                        "gui_p.title_remnants",
                        forced_remnants.len(),
                        &[("title", tr(lang, "apps.forced_uninstall"))],
                    ))
                    .font(k.ty.small_medium)
                    .color(k.c.danger.fg),
                )
                .child(
                    row()
                        .w_full()
                        .gap(6.0)
                        .flex_wrap()
                        .child(
                            Button::new(tr(lang, "apps.sentinel_clean_leftovers"))
                                .variant(ButtonVariant::Danger)
                                .control_size(ControlSize::Small)
                                .disabled(forced_remnants.is_empty())
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::RequestCleanForcedUninstallRemnants);
                                })
                                .build(k)
                                .key("apps-forced-uninstall-clean-btn"),
                        )
                        .child(
                            Button::new(tr(lang, "dev.inspector.reveal"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::RevealPath(reveal_path.clone()));
                                })
                                .build(k)
                                .key("app-forced-reveal-btn"),
                        )
                        .child(
                            Button::new(tr(lang, "dev.inspector.copy_path"))
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::CopyPathToClipboard(copy_path.clone()),
                                    );
                                })
                                .build(k)
                                .key("app-forced-copy-btn"),
                        ),
                );
            for (ri, rem) in forced_remnants.iter().take(8).enumerate() {
                fcol = fcol.child(
                    text(rem.path.display().to_string())
                        .key(format!("forced-uninstall-remnant-{ri}"))
                        .font(k.ty.mono)
                        .color(k.c.text_muted)
                        .truncate(),
                );
            }
            return fcol;
        }
        return empty_state(
            theme,
            "inspector-app-empty",
            tr(lang, "gui.detail.no_app_selected"),
            tr(lang, "gui.detail.pick_an_installed_application_to"),
        );
    };

    let remnants = state.remnants_for_app(app);
    let app_size = app.estimated_size_bytes.unwrap_or(0);
    let remnants_size: u64 = remnants
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));
    let total_footprint = app_size.saturating_add(remnants_size);
    let installed_str = app
        .installed_at
        .map(|dt| broomie_i18n::format_date(lang, dt))
        .unwrap_or_else(|| "—".to_string());

    let is_system_app = app.is_system_app();
    let system_reason = app.system_app_reason();

    let mut title_col = col()
        .grow(1.0)
        .shrink()
        .min_w(0.0)
        .gap(4.0)
        .child(
            text(&app.name)
                .font(theme.ty_page_title)
                .color(k.c.text_base)
                .wrap(),
        )
        .child(
            text(&app.identifier)
                .font(k.ty.mono)
                .color(k.c.text_muted)
                .wrap(),
        );
    if is_system_app {
        title_col = title_col.child(
            status_pill(
                theme,
                tr(lang, "gui.apps.system_app_badge"),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            )
            .key("inspector-app-system-badge"),
        );
    }

    let app_header = row()
        .key("inspector-app-header")
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .center_y()
        .child(crate::views::apps_startup::app_icon_or_monogram(
            state,
            theme,
            app,
            44.0,
            10.0,
            "inspector-app-avatar".to_string(),
            "inspector-app-icon".to_string(),
        ))
        .child(title_col);

    let mut content = col().w_full().min_w(0.0).gap(10.0).child(app_header);

    if is_system_app {
        let detail = match system_reason {
            Some(reason) => format!(
                "'{}' {} ({reason})",
                app.name,
                tr(lang, "gui.apps.system_app_warning_body")
            ),
            None => format!(
                "'{}' {}",
                app.name,
                tr(lang, "gui.apps.system_app_warning_body")
            ),
        };
        content = content.child(crate::components::inspector::callout_banner(
            theme,
            "inspector-app-system-warning",
            tr(lang, "gui.apps.system_app_warning_title"),
            detail,
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
            Vec::new(),
        ));
    }

    content = content
        .child(
            row()
                .w_full()
                .gap(8.0)
                .child(
                    col()
                        .grow(1.0)
                        .padding(10.0)
                        .gap(2.0)
                        .radius(k.radius.md)
                        .fill(k.c.layer_01)
                        .border(1.0, k.c.border_weak)
                        .child(
                            text(tr(lang, "gui.apps.col_app"))
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                        )
                        .child(
                            text(format_bytes_localized(lang, app_size))
                                .font(theme.ty_mono_num)
                                .color(k.c.text_accent),
                        ),
                )
                .child(
                    col()
                        .grow(1.0)
                        .padding(10.0)
                        .gap(2.0)
                        .radius(k.radius.md)
                        .fill(k.c.layer_01)
                        .border(1.0, k.c.border_weak)
                        .child(
                            text(tr(lang, "gui.agents.total"))
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                        )
                        .child(
                            text(format_bytes_localized(lang, total_footprint))
                                .font(theme.ty_mono_num)
                                .color(k.c.text_base),
                        ),
                ),
        )
        .child(h_divider(theme))
        .child(kv_row(
            theme,
            tr(lang, "gui.apps.filter_source"),
            format_app_source_localized(lang, app.source),
            false,
        ))
        .child(kv_row(
            theme,
            tr(lang, "tools.col_version"),
            app.version.as_deref().unwrap_or("—"),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "gui.apps.col_installed"),
            installed_str,
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "gui.detail.remnants"),
            tr_plural_fmt(
                lang,
                "gui_p.items_bytes",
                remnants.len(),
                &[("bytes", &format_bytes_localized(lang, remnants_size))],
            ),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "dev.inspector.path"),
            app.install_path
                .as_ref()
                .map(|p| wrap_breakable_token(&p.display().to_string()))
                .unwrap_or_else(|| "—".to_string()),
            true,
        ))
        .child(h_divider(theme))
        .child(deletion_mode_bar_for_mode(
            theme,
            lang,
            state.deletion_mode,
            state.ui_mode.is_power(),
            dispatch,
        ))
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(
                    text(tr(lang, "gui.apps.keep_personal_data"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base),
                )
                .child(
                    Switch::new(state.uninstall_keep_data)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleUninstallKeepData);
                        })
                        .build(k)
                        .label(tr(lang, "gui.apps.keep_personal_data"))
                        .key("apps-keep-personal-data"),
                ),
        )
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(
                    text(tr(lang, "gui.apps.remnants_only"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base),
                )
                .child(
                    Switch::new(state.uninstall_remnants_only)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleUninstallRemnantsOnly);
                        })
                        .build(k)
                        .label(tr(lang, "gui.apps.remnants_only"))
                        .key("apps-remnants-only"),
                ),
        )
        .child({
            let mut btns = col()
                .w_full()
                .gap(6.0)
                .child(
                    Button::new(if state.uninstall_remnants_only {
                        tr(lang, "gui.apps.remove_remnants")
                    } else {
                        tr(lang, "gui.apps.uninstall_app")
                    })
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Regular)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RequestUninstallApp);
                    })
                    .build(k)
                    .w_full()
                    .key("apps-uninstall-btn"),
                )
                .child(
                    Button::new(tr(lang, "apps.factory_reset"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ScanAppFactoryReset);
                        })
                        .build(k)
                        .w_full()
                        .key("apps-factory-reset-btn"),
                );
            if let Some(inst_path) = app.install_path.clone() {
                btns = btns.child(
                    Button::new(tr(lang, "apps.forced_uninstall"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ScanForcedUninstall(inst_path.clone()));
                        })
                        .build(k)
                        .w_full()
                        .key("apps-forced-uninstall-btn"),
                );
            }
            btns
        });

    if let Some((reset_app, reset_remnants)) = &state.factory_reset_preview
        && reset_app.identifier == app.identifier
    {
        let mut fcol = col().key("app-factory-reset-card").w_full().gap(6.0).child(
            text(tr_plural_fmt(
                lang,
                "gui_p.title_remnants",
                reset_remnants.len(),
                &[("title", tr(lang, "apps.factory_reset"))],
            ))
            .font(k.ty.small_medium)
            .color(k.c.warning.fg),
        );
        for (ri, rem) in reset_remnants.iter().take(6).enumerate() {
            fcol = fcol.child(
                row()
                    .key(format!("factory-reset-remnant-{ri}"))
                    .w_full()
                    .gap(6.0)
                    .center_y()
                    .child(neutral_badge(
                        theme,
                        format_remnant_kind_localized(lang, rem.kind),
                    ))
                    .child(
                        text(rem.path.display().to_string())
                            .font(k.ty.mono)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0),
                    ),
            );
        }
        fcol = fcol.child(
            Button::new(tr(lang, "apps.sentinel_clean_leftovers"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(reset_remnants.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestCleanFactoryResetRemnants);
                })
                .build(k)
                .w_full()
                .key("apps-factory-reset-clean-btn"),
        );
        content = content.child(h_divider(theme)).child(fcol);
    }

    if let Some((_target_path, forced_remnants)) = &state.forced_uninstall_preview {
        let mut fcol = col()
            .key("app-forced-uninstall-card")
            .w_full()
            .gap(6.0)
            .child(
                text(tr_plural_fmt(
                    lang,
                    "gui_p.title_remnants",
                    forced_remnants.len(),
                    &[("title", tr(lang, "apps.forced_uninstall"))],
                ))
                .font(k.ty.small_medium)
                .color(k.c.danger.fg),
            )
            .child(
                Button::new(tr(lang, "apps.sentinel_clean_leftovers"))
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Small)
                    .disabled(forced_remnants.is_empty())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RequestCleanForcedUninstallRemnants);
                    })
                    .build(k)
                    .w_full()
                    .key("apps-forced-uninstall-clean-btn"),
            );
        for (ri, rem) in forced_remnants.iter().take(6).enumerate() {
            fcol = fcol.child(
                text(rem.path.display().to_string())
                    .key(format!("forced-uninstall-remnant-{ri}"))
                    .font(k.ty.mono)
                    .color(k.c.text_muted)
                    .truncate(),
            );
        }
        content = content.child(h_divider(theme)).child(fcol);
    }

    let mut rem_col = col().key("app-remnants-card").w_full().gap(4.0).child(
        text(tr_args(
            lang,
            "gui.detail.correlated_remnants",
            &[&remnants.len().to_string()],
        ))
        .font(k.ty.small_medium)
        .color(k.c.text_muted),
    );
    if remnants.is_empty() {
        rem_col = rem_col.child(
            text(tr(lang, "gui.detail.no_correlated_leftover_caches_config"))
                .font(k.ty.small)
                .color(k.c.text_faint)
                .wrap(),
        );
    } else {
        for (ri, rem) in remnants.iter().take(8).enumerate() {
            rem_col = rem_col.child(
                row()
                    .key(format!("app-remnant-{ri}"))
                    .w_full()
                    .gap(6.0)
                    .center_y()
                    .child(
                        text(rem.path.display().to_string())
                            .font(k.ty.mono)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0),
                    )
                    .child(
                        text(format_bytes_localized(lang, rem.size_bytes))
                            .font(k.ty.small)
                            .color(k.c.text_muted),
                    ),
            );
        }
    }
    content = content.child(h_divider(theme)).child(rem_col);

    if let Some((ref_app, refs, warning)) = &state.last_uninstall_refs {
        let mut ref_col = col()
            .key("app-uninstall-refs-card")
            .w_full()
            .gap(6.0)
            .child(
                text(tr_fmt(
                    lang,
                    "gui_m.detail.post_uninstall_refs",
                    &[("app", ref_app)],
                ))
                .font(k.ty.small_medium)
                .color(k.c.warning.fg),
            );
        if let Some(warn_msg) = warning {
            ref_col = ref_col.child(
                row()
                    .key("app-official-uninstaller-warning")
                    .role("alert")
                    .label(warn_msg.clone())
                    .w_full()
                    .padding(8.0)
                    .radius(k.radius.sm)
                    .fill(k.c.warning.bg)
                    .border(1.0, k.c.warning.border)
                    .child(
                        text(warn_msg)
                            .font(k.ty.small)
                            .color(k.c.warning.fg)
                            .wrap()
                            .w_full(),
                    ),
            );
        }
        for (ci, cfg_ref) in refs.iter().take(6).enumerate() {
            ref_col = ref_col.child(
                text(format!(
                    "{}:{} ({})",
                    cfg_ref.file.display(),
                    cfg_ref.line,
                    cfg_ref.matched_token
                ))
                .key(format!("app-config-ref-{ci}"))
                .font(k.ty.mono)
                .color(k.c.text_muted)
                .truncate(),
            );
        }
        content = content.child(h_divider(theme)).child(ref_col);
    }

    content.key("app-inspector")
}

fn wrap_breakable_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 16);
    for ch in raw.chars() {
        out.push(ch);
        if matches!(ch, '/' | '\\' | '.' | '_' | '-') {
            out.push('\u{200B}');
        }
    }
    out
}

pub(super) fn render_orphan_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let Some(entry) = state.selected_orphan_entry() else {
        return empty_state(
            theme,
            "inspector-orphan-empty",
            tr(lang, "gui.apps.orphans_inspector_empty_title"),
            tr(lang, "gui.apps.orphans_inspector_empty_hint"),
        );
    };

    let checked = state.selected_orphan_ids.contains(&entry.id);
    let display_title = friendly_orphan_title_localized(lang, &entry.app_guess);
    let conf_label = format_remnant_confidence_localized(lang, entry.confidence);
    let kind_detail = format_remnant_kind_detail(lang, entry.kind);
    let location_root = orphan_location_root(&entry.path);
    let full_path = entry.path.display().to_string();
    let total_orphan_bytes: u64 = state
        .orphaned_app_data
        .iter()
        .fold(0u64, |acc, o| acc.saturating_add(o.size_bytes));
    let share_pct = if total_orphan_bytes > 0 {
        (entry.size_bytes as f64 / total_orphan_bytes as f64) * 100.0
    } else {
        0.0
    };
    let size_value = if total_orphan_bytes > 0 {
        format!(
            "{} ({:.1}%)",
            format_bytes_localized(lang, entry.size_bytes),
            share_pct
        )
    } else {
        format_bytes_localized(lang, entry.size_bytes)
    };

    let (conf_role, guidance_key) = match entry.confidence {
        RemnantConfidence::Definite => (k.c.success, "gui.apps.orphans_confidence_definite_guide"),
        RemnantConfidence::High => (k.c.success, "gui.apps.orphans_confidence_high_guide"),
        RemnantConfidence::Medium => (k.c.warning, "gui.apps.orphans_confidence_medium_guide"),
        RemnantConfidence::Low => (k.c.info, "gui.apps.orphans_confidence_low_guide"),
    };

    let age_signal = {
        let lower = entry.reason.to_ascii_lowercase();
        if lower.contains("> 30 days") || lower.contains(">30 days") {
            Some(tr(lang, "gui.detail.stale_30_days_unmodified"))
        } else if lower.contains("within 30 days") {
            Some(tr(lang, "gui.detail.modified_within_30_days"))
        } else {
            None
        }
    };

    let mut header_badges = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .center_y()
        .child(status_pill(
            theme,
            format!("{}: {conf_label}", tr(lang, "gui.apps.filter_confidence")),
            conf_role.fg,
            conf_role.bg,
            conf_role.border,
        ))
        .child(neutral_badge(
            theme,
            format_remnant_kind_localized(lang, entry.kind),
        ));
    if checked {
        header_badges = header_badges.child(status_pill(
            theme,
            tr(lang, "gui.detail.staged"),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        ));
    }

    let full_path_wrapped = wrap_breakable_token(&full_path);
    let app_guess_wrapped = wrap_breakable_token(&entry.app_guess);
    let location_root_wrapped = wrap_breakable_token(&location_root);

    let mut title_block = col().w_full().min_w(0.0).gap(4.0).child(
        text(&display_title)
            .font(theme.ty_section)
            .color(k.c.text_base)
            .wrap()
            .w_full(),
    );
    if !display_title.eq_ignore_ascii_case(&entry.app_guess) {
        title_block = title_block.child(
            text(&app_guess_wrapped)
                .font(theme.ty_mono_path)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }
    title_block = title_block.child(header_badges);

    let full_path_box = col()
        .key("orphan-inspector-full-path")
        .w_full()
        .min_w(0.0)
        .gap(4.0)
        .child(
            text(tr(lang, "dev.inspector.path"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(
            el().w_full()
                .min_w(0.0)
                .padding(8.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_weak)
                .child(
                    text(&full_path_wrapped)
                        .font(theme.ty_mono_path)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full(),
                ),
        );

    let localized_reason = crate::views::apps_startup::localize_orphan_reason(lang, &entry.reason);
    let reason_box = col()
        .key("orphan-inspector-reason")
        .w_full()
        .min_w(0.0)
        .gap(4.0)
        .child(
            text(tr(lang, "gui.detail.why_broomie_flagged_this"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(
            text(localized_reason.as_ref())
                .font(k.ty.small)
                .color(k.c.text_base)
                .wrap()
                .w_full(),
        );

    let guidance_banner = callout_banner(
        theme,
        "orphan-inspector-safety-guide",
        tr_fmt(
            lang,
            "gui.detail.confidence_guidance",
            &[("conf_label", conf_label)],
        ),
        tr(lang, guidance_key),
        conf_role.fg,
        conf_role.bg,
        conf_role.border,
        Vec::new(),
    );

    let id_toggle = entry.id.clone();
    let id_trash = entry.id.clone();
    let reveal_path = entry.path.clone();
    let copy_path = entry.path.clone();

    let primary_actions = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .child(
            Button::new(tr(
                lang,
                if checked {
                    "gui.apps.orphans_stage_remove"
                } else {
                    "gui.apps.orphans_stage_add"
                },
            ))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleOrphanEntry(id_toggle.clone()));
            })
            .build(k)
            .key("orphan-inspector-toggle-btn"),
        )
        .child(
            Button::new(tr(lang, "gui.apps.orphans_trash_single"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestCleanSingleOrphan(id_trash.clone()));
                })
                .build(k)
                .key("orphan-inspector-trash-btn"),
        );

    let secondary_actions = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .child(
            Button::new(tr(lang, "dev.inspector.reveal"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .icon(&glyphs::FOLDER)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RevealPath(reveal_path.clone()));
                })
                .build(k)
                .key("orphan-inspector-reveal-btn"),
        )
        .child(
            Button::new(tr(lang, "dev.inspector.copy_path"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .icon(&glyphs::COPY)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CopyPathToClipboard(copy_path.clone()));
                })
                .build(k)
                .key("orphan-inspector-copy-btn"),
        );

    let mut content = col()
        .key("orphan-inspector")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(title_block)
        .child(h_divider(theme))
        .child(kv_row(theme, tr(lang, "gui.sort.size"), size_value, true))
        .child(kv_row(
            theme,
            tr(lang, "gui.detail.former_app_id"),
            app_guess_wrapped,
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "gui.apps.orphans_filter_kind"),
            kind_detail,
            false,
        ))
        .child(kv_row(
            theme,
            tr(lang, "gui.detail.location"),
            location_root_wrapped,
            true,
        ));

    if let Some(age_label) = age_signal {
        content = content.child(kv_row(
            theme,
            tr(lang, "gui.detail.activity_age"),
            age_label,
            false,
        ));
    }

    content
        .child(kv_row(
            theme,
            tr(lang, "delete_mode.label"),
            tr(lang, "gui.apps.orphans_trash_safe_badge"),
            false,
        ))
        .child(h_divider(theme))
        .child(full_path_box)
        .child(reason_box)
        .child(guidance_banner)
        .child(h_divider(theme))
        .child(primary_actions)
        .child(secondary_actions)
}
